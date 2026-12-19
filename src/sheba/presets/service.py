"""Transactional changes to a single installation. All questions precede locking."""

from __future__ import annotations

import os
from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path

from sheba import safeio, shim_state
from sheba.types import ConflictOrDeniedError, InvalidInputError, ShebaError

from . import inventory, planning, store
from .publication import Target, conflict


def denied(code: str):
    return ConflictOrDeniedError("check the proposed preset changes again", code=code)


def _path_warning(path: Path, env: dict, cwd: str):
    for element in env.get("PATH", "").split(os.pathsep):
        directory = os.path.abspath(os.path.join(cwd, element))
        if directory == str(path.parent):
            return "in PATH"
        other = Path(directory) / path.name
        if store.safe_path(str(other)) and os.access(other, os.X_OK) and other.is_file():
            return "shadowed by an earlier executable"
    return "outside PATH"


def _describe(t: Target, env, cwd):
    entry = t.entry
    return dict(
        id=t.path.name,
        activation=entry.get("activation", "absent"),
        launcher=t.status(),
        pending=(entry.get("pending") or {}).get("kind"),
        path=str(t.path),
        path_precedence=_path_warning(t.path, env, cwd),
        revision=None,
        instance=None,
        approval="manual",
        launch="blocked",
        components=[],
        affected_worktrees=[],
        policy=dict(requirement=None, source=None, valid=False),
        consent=dict(state="none", worktree=None, categories=[], fallback=None, limits=None),
        reviewer=dict(requested=None, observed=None, status="unverified"),
    )


@dataclass
class Plan:
    op: str
    target: Target
    preset: dict
    changes: list
    blockers: list
    setup: planning.Setup | None = None

    @property
    def needs_policy(self):
        return self.setup is not None and not self.setup.instance_policy

    @property
    def digest(self):
        setup = self.setup
        return store.fingerprint(
            dict(
                operation=self.op,
                entry=self.target.entry,
                path=str(self.target.path),
                file=self.target.file,
                row=self.target.row,
                collision=self.target.collision,
                changes=self.changes,
                context=setup.context if setup else None,
                source=str(setup.source) if setup and setup.source else None,
                policy=setup.instance_policy if setup else None,
            )
        )

    def report(self, status, next_action=None, *, code=0):
        can_apply = code == 0 and (status != "preview" or not self.needs_policy)
        return dict(
            schema_version=1,
            operation=self.op,
            name=self.target.path.name,
            status=status,
            can_apply=can_apply,
            plan_digest=self.digest if self.changes and status == "preview" and can_apply else None,
            preset=self.preset,
            changes=self.changes,
            blockers=self.blockers,
            next_action=next_action,
        )


def _resume(target: Target, env):
    item = target.entry
    pending = item["pending"]
    pre = pending["precondition"]
    proposed = pending["proposed_binding"]
    binding = store.binding(target.state, target.path.name, proposed)
    if (
        target.file != pending["after_file"]
        or not target.file
        or target.row not in (pending["before_row"], pending["after_row"])
        or target.expected_row() != pending["after_row"]
        or target.collision
    ):
        raise conflict()
    setup = planning.prepare(
        target, env, pre["cwd"]["path"], binding["revision"], binding["instance_id"]
    )
    if (
        setup.cwd != pre["cwd"]
        or setup.context != pre["context"]
        or setup.key != proposed
        or not setup.instance_policy
        or pre["policy_id"] != setup.instance_policy["decision_id"]
        or setup.dependent != pre["dependent"]
    ):
        raise denied("preset_context_changed")
    return setup


def _plan(args, cwd, env, plan):
    t = plan.target
    item = t.entry
    name = t.path.name
    op = plan.op
    pending = item.get("pending")

    def change(action, path, summary):
        plan.changes.append(dict(action=action, target=str(path), summary=summary))

    if op == "remove":
        if "launcher" in item:
            change(
                "disable",
                t.path,
                "Remove the verified launcher and row. Keep instance, policy and objects. "
                "Exit old processes separately.",
            )
            if t.status() == "conflict":
                plan.blockers.append("preset_cleanup_conflict")
        elif t.file or t.row:
            raise conflict()
        return
    if op == "recover":
        if not pending:
            return
        if pending["kind"] == "apply":
            plan.setup = _resume(t, env)
            plan.preset.update(plan.setup.summary())
        change("recover", t.path, "Complete the recorded " + pending["kind"] + " only.")
        return
    if pending:
        raise denied("preset_recovery_required")
    old = store.binding(t.state, name, item["binding"]) if item.get("binding") else {}
    revision = getattr(args, "revision", None) or old.get("revision", "1")
    instance = getattr(args, "instance", None) or old.get("instance_id")
    mode = getattr(args, "approval", None) or "manual"
    plan.preset.update(revision=revision, approval=mode)
    if old:
        t.require_current(env, item["installation_id"])
    elif t.status() != "absent":
        raise conflict()
    setup = planning.prepare(
        t, env, cwd, revision, instance, source=getattr(args, "source", None), mode=mode
    )
    plan.setup = setup
    plan.preset.update(setup.summary())
    if setup.blocker:
        plan.blockers.append(setup.blocker)
    if plan.needs_policy:
        change(
            "create",
            setup.policy_path,
            "Record operator acceptance of interactive assistance only.",
        )
    if not setup.cached:
        change(
            "import", setup.destination, "Verify the complete local dependency tree and notices."
        )
    if item.get("binding") != setup.key:
        change(
            "activate" if old else "install",
            t.path,
            "Activate this terminal entry. Preserve sessions and native settings.",
        )
    elif not plan.changes and not plan.blockers:
        plan.preset["launch"] = "ready"


def _intent(item, plan, launcher, policy_id):
    t = plan.target
    setup = plan.setup
    row = dict(
        name=t.path.name,
        host="pi",
        profile=t.path.name,
        sha256=launcher["digest"],
        sheba_bin=launcher["sheba_bin"],
    )
    return dict(
        kind="apply" if setup else "remove",
        id=store.new_id(),
        installation_id=item["installation_id"],
        accepted_digest=plan.digest,
        current_binding=item.get("binding"),
        proposed_binding=setup.key if setup else None,
        before_row=t.row if t.row == row else None,
        after_row=row if setup else None,
        before_file=t.file if t.file == launcher["identity"] else None,
        after_file=launcher["identity"] if setup else None,
        phase="staged" if setup else "disabling",
        withdrawals=[],
        precondition=dict(
            cwd=setup.cwd,
            context=setup.context,
            policy_id=policy_id,
            prior=t.entry.get("change_id"),
            provisional=plan.needs_policy,
            dependent=setup.dependent,
        )
        if setup
        else None,
    )


def _stage(plan: Plan, env: dict):
    setup = plan.setup
    target = plan.target
    path = target.path
    item = target.entry
    if not setup.cached:
        inventory.import_object(
            setup.manifest.object,
            setup.source,
            setup.destination,
            excluded=(target.state, path.parent, Path(setup.value["root"]["path"])),
        )
    store.binding(target.state, path.name, setup.key, create=setup.value)
    policy_id = store.new_id() if plan.needs_policy else setup.instance_policy["decision_id"]

    def intent(installation, launcher):
        if Target.read(env, path.name) != target:
            raise conflict()
        pending = _intent(installation, plan, launcher, policy_id)
        store.transition(target.state, installation, launcher=launcher, pending=pending)
        if plan.needs_policy:
            store.operator_policy(
                target.state, setup.value["instance_id"], setup.value["root"], create_id=policy_id
            )

    if item.get("activation") == "active":
        intent(item, item["launcher"])
        return
    token = store.new_id()
    script = shim_state.render_preset_launcher(setup.sheba, path.name, token)
    sha = safeio.sha256_bytes(script)

    def staged(info):
        identity = store.file_identity(path, info, sha)
        intent(
            dict(
                name=path.name,
                installation_id=token,
                activation="preparing",
                binding=None,
                selections={},
            ),
            dict(path=str(path), identity=identity, digest=sha, sheba_bin=setup.sheba),
        )

    with safeio.open_publish_dir(path.parent, create=True, require_exact_mode=0o700) as fd:
        safeio.atomic_write_at(
            fd, path.name, script, mode=0o700, allow_existing=False, on_staged=staged
        )


def _activate(plan: Plan, env):
    name = plan.target.path.name
    if plan.op == "apply":
        _stage(plan, env)
    target = Target.read(env, name)
    setup = _resume(target, env)
    target.merge()
    current = Target.read(env, name)
    if (
        current.entry != target.entry
        or current.status() != "verified"
        or _resume(current, env).key != setup.key
    ):
        raise conflict()
    store.transition(
        current.state, current.entry, binding=setup.key, pending=None, activation="active"
    )


def _disable(plan: Plan, env):
    t = plan.target
    item = t.entry
    if item["activation"] != "disabled":
        pending = _intent(item, plan, item["launcher"], None)
        store.transition(t.state, item, activation="disabled", pending=pending, selections={})
    current = Target.read(env, t.path.name)
    current.unlink()
    current = Target.read(env, t.path.name)
    current.merge(remove=True)
    current = Target.read(env, t.path.name)
    if current.file or current.row:
        raise conflict()
    store.transition(
        t.state,
        dict(name=t.path.name, activation="disabled", installation_id=item["installation_id"]),
    )


def _remedy(code, name):
    if code == "preset_recovery_required":
        return f"Run sheba preset recover {name} --dry-run."
    if code == "preset_manifest_unqualified":
        return "Keep using the native entry until a qualified release is available."
    if code == "preset_launcher_conflict":
        return "Restore the original launcher and its v1 row, or reconcile both before removal."
    if code == "preset_source_required":
        return "Supply the verified offline tree with --source DIR."
    if code == "preset_instance_required":
        return "Select a configured dedicated instance with --instance ID."
    if code == "preset_policy_missing":
        return "Restore the original operator policy or retire this installation."
    return f"Resolve the blocker and run sheba check --preset {name} --cwd DIR."


def _diagnostic(plan: Plan):
    t = plan.target
    p = plan.preset
    name = t.path.name
    if t.entry.get("activation") != "active":
        plan.blockers.append("preset_inactive")
    if plan.changes:
        plan.blockers.append("preset_drift")
    return dict(
        schema_version=1,
        host=name.split("-")[0],
        profile=name,
        declared=dict(provider=p.get("provider"), model=p.get("model"), instance=p["instance"]),
        resources=dict(catalog=[], effective=[], blockers=[]),
        on_disk=dict(status="unverified"),
        shim=dict(name=name, path=p["path"], status=p["launcher"]),
        preset=p,
        blockers=plan.blockers,
        next_action=_remedy(plan.blockers[0], name) if plan.blockers else None,
    )


def run_preset(
    args, cwd: str, env: dict[str, str], confirm: Callable[[str], bool]
) -> tuple[dict, int]:
    """Pure previews, interactive commit, or exact-digest automation."""
    diagnostic = args.command != "preset"
    name = args.preset if diagnostic else args.name
    if name not in ("pi-lite", "dsh-lite"):
        raise InvalidInputError("unknown preset", code="invalid_preset")
    op = "check" if diagnostic else args.operation

    def snapshot():
        t = Target.read(env, name)
        return Plan(op, t, _describe(t, env, cwd), [], [])

    plan = snapshot()
    try:
        _plan(args, cwd, env, plan)
    except ShebaError as exc:
        if exc.exit_code in (2, 6):
            raise
        plan.blockers.append(exc.code)
        if diagnostic:
            return _diagnostic(plan), 0
        if args.dry_run:
            return plan.report("preview", _remedy(exc.code, name), code=exc.exit_code), 0
        return plan.report("blocked", _remedy(exc.code, name), code=exc.exit_code), int(
            exc.exit_code
        )
    if diagnostic:
        return _diagnostic(plan), 0
    if args.dry_run:
        hint = (
            f"Run sheba preset {op} {name} interactively to establish policy."
            if plan.needs_policy
            else None
        )
        return plan.report("preview" if plan.changes else "unchanged", hint), 0
    try:
        if args.accept_plan is not None and (
            not plan.changes or plan.needs_policy or args.accept_plan != plan.digest
        ):
            raise denied("preset_plan_changed")
        if not plan.changes:
            return plan.report("unchanged"), 0
        if args.accept_plan is None:
            if args.json:
                raise denied("preset_confirmation_required")
            if plan.needs_policy and not confirm(
                "Prompt assistance may disappear on reload. Decline if continuous enforcement "
                "is required. Accept assistance for this dedicated instance?"
            ):
                raise denied("preset_confirmation_required")
            preview = store.canonical(plan.report("preview")).decode()
            if not confirm(preview + "\nConfirm these changes?"):
                raise denied("preset_confirmation_required")
        from sheba.config import resolve_machine_config_path

        guard = (
            safeio.machine_guard(resolve_machine_config_path(env).parent)
            if plan.setup and plan.setup.dependent
            else nullcontext()
        )
        with safeio.acquire_state_lock(plan.target.state), guard:
            fresh = snapshot()
            try:
                _plan(args, cwd, env, fresh)
            except ShebaError as exc:
                raise denied("preset_plan_changed") from exc
            if plan.digest != fresh.digest:
                raise denied("preset_plan_changed")
            if fresh.setup:
                _activate(fresh, env)
            else:
                _disable(fresh, env)
            refreshed = snapshot()
            plan.preset.update(refreshed.preset)
            if fresh.setup:
                plan.preset.update(fresh.setup.summary())
                plan.preset["policy"].update(requirement="assistance-ok", valid=True)
                plan.preset["launch"] = "blocked" if plan.blockers else "ready"
            else:
                plan.blockers.clear()
            return plan.report(
                {"remove": "removed", "apply": "applied", "recover": "recovered"}[op]
            ), 0
    except ShebaError as exc:
        plan.blockers.append(exc.code)
        if exc.code == "preset_launcher_conflict":
            plan.preset = snapshot().preset
        return plan.report("blocked", _remedy(exc.code, name), code=exc.exit_code), int(
            exc.exit_code
        )
