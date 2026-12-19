"""Worktree-bound approval preferences. No client, credentials or model calls."""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
from time import time_ns

from sheba.config import resolve_machine_config_path
from sheba.hosts import get_adapter
from sheba.hosts.base import ApprovalObservation
from sheba.policy import grant_covers_scope
from sheba.types import ConflictOrDeniedError, HostId, Visibility

from . import consent, inventory, planning, store


def matching_selection(cwd: str, selections: dict) -> str | None:
    if not selections:
        return None
    return next((hint for hint in consent.worktree_hints(cwd) if hint in selections), None)


def stale():
    return ConflictOrDeniedError(
        "select manual or renew review consent", code="preset_review_stale"
    )


def _labels(value):
    return type(value) is list and bool(value) and all(map(store.valid_id, value))


_SCOPE = {
    "installation_id": store.nonce,
    "binding": store.digest,
    "worktree": store.digest,
    "clone": store.nonce,
    "instance": store.digest,
    "policy": store.digest,
    "components": store.digest,
    "rules": store.digest,
    "provider": store.valid_id,
    "model": store.valid_id,
    "destination": store.digest,
    "actions": _labels,
    "categories": _labels,
    "timeout": lambda x: type(x) in (int, float) and x > 0,
    "per_turn_limit": lambda x: type(x) is int and x > 0,
    "fallback": lambda x: x in ("ask", "deny"),
}
_CONSENT = {
    **_SCOPE,
    "id": store.nonce,
    "generation": store.nonce,
    "confirmed_at": lambda x: type(x) is int and x > 0,
}


def _shared_components(manual, smart):
    """The smart tree can add a classifier, never replace the admitted manual framework."""
    return (
        manual.target == smart.target
        and manual.rule_digest == smart.rule_digest
        and smart.entry_points[1:] == manual.entry_points
        and set(manual.object.members) <= set(smart.object.members)
        and all(d in smart.dependency_tree for d in manual.dependency_tree)
        and set(manual.notices) <= set(smart.notices)
    )


def review_path(target, key):
    if not store.nonce(key):
        raise stale()
    return store.entry_path(target.state, target.path.name).parent / "consents" / (key + ".json")


@dataclass(frozen=True)
class Enrollment:
    setup: planning.Setup
    hint: str
    scope: dict
    generation: str | None
    selected: str | None
    current: bool
    machine: Path

    def summary(self):
        scope = self.scope
        report = ApprovalObservation(
            state="configured" if self.current else "stale" if self.selected else "unknown",
            requested=scope["model"],
        ).report()
        report["reviewer"]["provider"] = scope["provider"]
        return dict(
            approval="smart",
            **report,
            consent=dict(
                state="valid" if self.current else "stale" if self.selected else "none",
                worktree=self.hint[:12],
                categories=scope["categories"],
                actions=scope["actions"],
                fallback=scope["fallback"],
                limits=dict(timeout_seconds=scope["timeout"], per_turn=scope["per_turn_limit"]),
                duration=(
                    "From next launch until withdrawn or invalidated. "
                    "Old processes retain their snapshot."
                ),
                witness="Reuse current proof"
                if self.generation
                else "Create private proof beside Machine configuration",
                recovery="After proof loss, revoke and regrant before consenting again.",
                logging="No payload logging",
                cost="Extra model charges possible. Price unknown.",
            ),
        )


def resolve(
    base: planning.Setup, env: dict, *, reviewer: str | None = None, source: str | None = None
) -> Enrollment:
    target = base.target
    name = target.path.name
    entry = target.entry
    if (
        entry.get("binding") != base.key
        or entry.get("activation") != "active"
        or not base.launch
        or not base.instance_policy
        or base.blocker
    ):
        raise stale()
    config = base.launch.config
    cwd = base.cwd["path"]
    tree = consent.worktree_key(cwd, config)
    hint = tree["identity_hint"]
    grant = config.machine_config.grants[tree["clone_id"]]
    selections = entry["selections"]
    selected = selections.get(hint)
    if matching_selection(cwd, selections) != (hint if selected else None):
        raise stale()
    previous = store.load_record(review_path(target, selected), _CONSENT) if selected else None
    if reviewer is None:
        if not previous:
            raise stale()
        reviewer = previous["model"]
    model = config.models.get(reviewer)
    provider = config.providers.get(model.provider) if model else None
    if (
        not model
        or not provider
        or not model.remote_id
        or not provider.base_url
        or any(
            (item.hosts and HostId.PI not in item.hosts)
            or item.visibility == Visibility.PROJECT_OPT_IN
            or (
                item.visibility != Visibility.PUBLIC
                and not grant_covers_scope(grant, f"{kind}:{item.id}")
            )
            for kind, item in (("model", model), ("provider", provider))
        )
    ):
        raise stale()
    _, choices = planning.release(name, base.value["revision"], "smart")
    candidates = [(m, ids) for m, ids in choices if _shared_components(base.manifest, m)]
    if len(candidates) != 1:
        raise stale()
    manifest, ids = candidates[0]
    limits = manifest.review
    scope = dict(
        installation_id=entry["installation_id"],
        binding=base.key,
        worktree=store.fingerprint(tree),
        clone=grant.clone_id,
        instance=store.fingerprint(base.value["root"]),
        policy=store.fingerprint(base.instance_policy),
        components=store.fingerprint([base.evidence, ids, manifest.object.tree_digest]),
        rules=manifest.rule_digest,
        provider=provider.id,
        model=model.id,
        destination=store.fingerprint(
            [
                provider.protocol,
                provider.base_url,
                provider.auth_kind,
                provider.env_var,
                provider.allowed_origins,
                model.remote_id,
            ]
        ),
        actions=list(limits.allowed_actions),
        categories=list(limits.fields),
        timeout=limits.deadline,
        per_turn_limit=limits.per_turn_limit,
        fallback=limits.fallback,
    )
    if not store.matches(scope, _SCOPE):
        raise stale()
    # A release catalog cannot independently attest an actual, confined route.
    verify = getattr(get_adapter(HostId.PI), "verified_review_scope", None)
    if verify is None or verify(scope.copy()) is not True:
        raise stale()
    machine = resolve_machine_config_path(env)
    generation = consent.current_generation(target.state, machine, grant)
    current = bool(
        previous
        and generation
        and previous["id"] == selected
        and previous["generation"] == generation
        and all(previous[k] == v for k, v in scope.items())
    )
    destination = base.destination.with_name(manifest.object.tree_digest)
    src = Path(source).absolute() if source else None
    excluded = base.excluded
    if src:
        inventory.verify_object(manifest.object, src, excluded=(*excluded, destination.parent))
    cached = destination.exists()
    if cached:
        inventory.verify_object(manifest.object, destination, private=True, excluded=excluded)
    elif not src:
        raise stale()
    setup = replace(
        base,
        manifest=manifest,
        destination=destination,
        cached=cached,
        dependent=True,
        extensions=(*(destination / e.path for e in manifest.entry_points), base.extensions[-1]),
        evidence=(*base.evidence, *ids),
        source=src,
    )
    return Enrollment(setup, hint, scope, generation, selected, current, machine)


def enroll(intent: Enrollment, env: dict):
    """Hold both locks. Until the entry commit an orphan proof or record has no authority."""
    setup = intent.setup
    target = setup.target
    entry = target.entry
    if not setup.cached:
        inventory.import_object(
            setup.manifest.object,
            setup.source,
            setup.destination,
            excluded=setup.excluded,
        )
    grant = setup.launch.config.machine_config.grants[intent.scope["clone"]]
    generation = consent.current_generation(
        target.state, intent.machine, grant, create=not intent.current
    )
    if not generation:
        raise stale()
    from .publication import Target

    fresh = Target.read(env, target.path.name)
    if fresh != target:
        raise stale()
    fresh.require_current(env, entry["installation_id"])
    manual = planning.prepare(
        fresh,
        env,
        setup.cwd["path"],
        setup.value["revision"],
        setup.value["instance_id"],
        activating=True,
    )
    check = resolve(manual, env, reviewer=intent.scope["model"])
    if (
        check.scope != intent.scope
        or check.setup.context != setup.context
        or generation != check.generation
        or intent.generation not in (generation, None)
    ):
        raise stale()
    if intent.current:
        # Repairing the immutable object never renews an operator's consent.
        if not check.current or check.selected != intent.selected:
            raise stale()
        return
    key = store.new_id()
    record = dict(intent.scope, id=key, generation=generation, confirmed_at=time_ns())
    store.save_record(review_path(target, key), record, exclusive=True)
    store.transition(target.state, entry, selections=entry["selections"] | {intent.hint: key})


def for_launch(base: planning.Setup, env):
    selections = base.target.entry["selections"]
    if not matching_selection(base.cwd["path"], selections):
        return base, None
    approval = resolve(base, env)
    if not approval.current:
        raise stale()
    return approval.setup, store.fingerprint(
        [approval.scope, approval.generation, approval.selected]
    )
