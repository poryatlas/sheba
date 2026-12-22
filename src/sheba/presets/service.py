"""Transactional changes to a single installation. All questions precede locking."""

from __future__ import annotations

import os
from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path

from sheba import safeio, shim_state
from sheba.hosts.base import ApprovalObservation
from sheba.types import ConflictOrDeniedError, ExitCode, InvalidInputError, ShebaError

from . import enrollment, inventory, planning, store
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
        comparison=planning.compare_entries(t.path.name),
        **ApprovalObservation().report(),
        policy=dict(requirement=None, source=None, valid=False),
        consent=dict(state="none", worktree=None, categories=[], fallback=None, limits=None),
    )


@dataclass
class Plan:
    op: str
    target: Target
    preset: dict
    changes: list
    blockers: list
    setup: planning.Setup | None = None
    withdraw: str | None = None
    review: enrollment.Enrollment | None = None

    @property
    def needs_consent(self):
        return self.review is not None and not self.review.current

    @property
    def needs_policy(self):
        return self.setup is not None and not self.setup.instance_policy

    @property
    def digest(self):
        setup = self.setup
        return store.fingerprint(
            dict(
                operation=self.op,
                withdraw=self.withdraw,
                review=[self.review.scope, self.review.generation] if self.review else None,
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
        can_apply = code == 0 and (
            status != "preview" or not (self.needs_policy or self.needs_consent)
        )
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
            affected = [key[:12] for key in item.get("selections", ())]
            plan.preset["affected_worktrees"] = affected
            change(
                "disable",
                t.path,
                "Remove the verified launcher and row. Keep instance, policy and objects. "
                "Exit old processes separately."
                + (" Withdraw review for all listed worktrees." if affected else ""),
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
            if plan.setup.blocker:
                plan.blockers.append(plan.setup.blocker)
        change("recover", t.path, "Complete the recorded " + pending["kind"] + " only.")
        return
    selection = None
    if item.get("selections"):
        selection = enrollment.matching_selection(cwd, item["selections"])
        if selection and getattr(args, "approval", None) != "manual":
            # Failure to revalidate a saved choice is distinct from no prior choice.
            plan.preset["consent"].update(state="stale", worktree=selection[:12])
            plan.preset["review_state"] = "stale"
        if selection and getattr(args, "approval", None) == "manual":
            plan.withdraw = selection
            plan.preset["approval"] = "manual"
            plan.preset["affected_worktrees"] = [selection[:12]]
            change(
                "withdraw",
                name,
                "Stop review on future launches here. Cancel, exit and restart all old processes.",
            )
            return
    if pending:
        raise denied("preset_recovery_required")
    old = store.binding(t.state, name, item["binding"]) if item.get("binding") else {}
    revision = getattr(args, "revision", None) or old.get("revision", "1")
    instance = getattr(args, "instance", None) or old.get("instance_id")
    mode = getattr(args, "approval", None) or ("smart" if selection else "manual")
    plan.preset.update(revision=revision, approval=mode)
    if old:
        t.require_current(env, item["installation_id"])
    elif t.status() != "absent":
        raise conflict()
    source = getattr(args, "source", None)
    if mode == "smart":
        planning.release(name, revision, "smart")
    setup = planning.prepare(
        t, env, cwd, revision, instance, source=source if mode == "manual" else None
    )
    if mode == "smart":
        reviewer = getattr(args, "review_model", None)
        if not selection and not reviewer:
            raise denied("preset_review_model_required")
        plan.preset.update(review_state="stale" if selection else "unknown")
        review = enrollment.resolve(setup, env, reviewer=reviewer, source=source)
        if not review.current:
            if not reviewer:
                raise enrollment.stale()
            change("enroll", name, "Bind review consent to this worktree and the verified grant.")
        plan.review = review
        plan.preset.update(review.summary())
        setup = review.setup
    elif item.get("selections") and item["binding"] != setup.key:
        plan.preset["affected_worktrees"] = [s[:12] for s in item["selections"]]
        change("withdraw", name, "Invalidate all worktree consents for the old binding.")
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
        withdrawals=sorted(item.get("selections", {}))
        if not setup or item.get("binding") != setup.key
        else [],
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
            excluded=setup.excluded,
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
        current.state,
        current.entry,
        binding=setup.key,
        pending=None,
        activation="active",
        selections={} if current.entry["binding"] != setup.key else current.entry["selections"],
    )


def _disable(plan: Plan, env):
    t = plan.target
    item = t.entry
    if item["activation"] != "disabled":
        pending = _intent(item, plan, item["launcher"], None)
        store.transition(t.state, item, activation="disabled", pending=pending, selections={})
    if t.collision:
        raise conflict()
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
    if code == "dsh_stable_artifact_unverified":
        return "Keep the native DSH entry. A verified stable binary, Core and TUI are required."
    if code == "dsh_core_tui_isolation_unverified":
        return "Keep the native DSH entry until its terminal isolation and approval checks pass."
    if code == "preset_review_stale":
        return f"Withdraw with sheba preset apply {name} --approval manual --cwd DIR."
    if code == "preset_approval_unqualified":
        return "Keep manual approval until this revision qualifies for review."
    if code == "preset_recovery_required":
        return f"Run sheba preset recover {name} --dry-run."
    if code == "preset_manifest_unqualified":
        return "Keep using the native entry until a qualified release is available."
    if code == "preset_host_mismatch":
        return "Restore the complete verified Pi distribution and check hosts.pi.preset_binary."
    if code == "preset_launcher_conflict":
        return "Restore the original launcher and its v1 row, or reconcile both before removal."
    if code == "preset_source_required":
        return "Supply the verified offline tree with --source DIR."
    if code == "preset_instance_required":
        return "Select a configured dedicated instance with --instance ID."
    if code == "preset_policy_missing":
        return "Restore the original operator policy or retire this installation."
    return f"Resolve the blocker and run sheba check --preset {name} --cwd DIR."


def _diagnostic(plan: Plan, *, next_action: str | None = None):
    t = plan.target
    p = plan.preset
    name = t.path.name
    if t.entry.get("activation") != "active":
        plan.blockers.append("preset_inactive")
    if plan.changes:
        plan.blockers.append("preset_drift")
    from dataclasses import asdict

    from sheba.types import ResourceFootprint

    declared = None
    resources = dict(catalog=[], effective=[], effective_footprint=asdict(ResourceFootprint()))
    launch = plan.setup.launch if plan.setup else None
    if launch:
        from sheba.cli import _declared_report, _resource_report
        from sheba.hosts import get_adapter
        from sheba.policy import visible_resources

        identity = launch.identity
        resolution = launch.resolution
        root = identity.worktree_root if identity and identity.reverse_gitdir_valid else None
        visible = visible_resources(launch.config, resolution, worktree_root=root)
        declared = _declared_report(resolution, launch.config, {(i.kind, i.id) for i in visible})
        resources = _resource_report(
            visible,
            resolution,
            get_adapter(resolution.host).capability(),
            p.get("host_version"),
            safeio.redact_secret_component,
        )
    return dict(
        schema_version=1,
        host=name.split("-")[0],
        profile=name,
        declared=declared,
        resources=resources,
        on_disk=dict(
            provider=None,
            model=None,
            source=None,
            config_observe_status="unverified",
            baseline_status="unverified",
            drifted=None,
            projected_generations=[],
            affected_instances=[],
        ),
        shim=dict(name=name, path=p["path"], status=p["launcher"]),
        preset=p,
        blockers=plan.blockers,
        next_action=(
            next_action
            if next_action is not None
            else _remedy("preset_review_stale", name)
            if p["consent"]["state"] == "stale"
            else _remedy(plan.blockers[0], name)
            if plan.blockers
            else None
        ),
    )


def _confirmation(plan: Plan) -> str:
    p = plan.preset
    lines = [f"{plan.op.capitalize()} {p['id']} at {p['path']} ({p['path_precedence']})."]
    if plan.setup:
        lines.extend(
            [
                f"Revision {p['revision']} · {p['platform']} · Pi {p['host_version']} · "
                f"instance {p['instance']} · approval {p['approval']}",
                f"Coding provider {p.get('provider') or 'unknown'}, "
                f"model {p.get('model') or 'unknown'}",
                p["login"],
                p["discovery"],
                p["coverage"],
            ]
        )
        for c in p["components"]:
            size = f"{c['bytes']} bytes" if c["bytes"] else "shared component tree"
            lines.append(f"{c['role']} {c['version']} ({size}) from {c['source']} to {c['path']}")
    if plan.review:
        reviewer, consent = p["reviewer"], p["consent"]
        lines.extend(
            [
                f"Review via {reviewer['provider']}/{reviewer['requested']} "
                f"for worktree {consent['worktree']}.",
                "Actions " + ", ".join(consent["actions"]),
                "May send " + ", ".join(consent["categories"]),
                f"Up to {consent['limits']['per_turn']} per turn, "
                f"{consent['limits']['timeout_seconds']} seconds each. "
                f"Fallback {consent['fallback']}.",
                *(consent[k] for k in ("duration", "witness", "recovery", "logging", "cost")),
            ]
        )
    if p.get("affected_worktrees"):
        lines.append("Affected worktrees " + ", ".join(p["affected_worktrees"]))
    lines.extend(f"{c['target']} — {c['summary']}" for c in plan.changes)
    lines.extend(f"Blocked launch · {b}" for b in plan.blockers)
    return "\n".join(lines)


def _operator_acceptance(plan: Plan) -> str:
    setup = plan.setup
    assert setup is not None
    disclosure = (
        plan.preset["coverage"]
        if setup.manifest.permissions_provider.name == "@aliou/pi-guardrails"
        else "Prompt assistance may disappear on reload."
    )
    return (
        f"For {plan.preset['instance']} at {setup.value['root']['path']}. "
        f"{disclosure} Decline if continuous enforcement is required. "
        "Accept assistance for this dedicated instance?"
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
        withdrawing = op == "remove" or (
            op == "apply" and getattr(args, "approval", None) == "manual"
        )
        t = Target.read(env, name, withdrawing=withdrawing)
        return Plan(op, t, _describe(t, env, cwd), [], [])

    plan = snapshot()
    try:
        _plan(args, cwd, env, plan)
    except ShebaError as exc:
        if exc.exit_code in (2, 6):
            raise
        plan.blockers.append(exc.code.partition(":")[0])
        if exc.code in ("preset_manifest_unqualified", "preset_approval_unqualified"):
            plan.preset.update(planning.candidate_details(name, plan.preset["revision"]))
        diagnostic_action = (
            f"{exc.message} {exc.hint}"
            if exc.hint
            and exc.code in ("preset_guardrails_override", "session_directory_outside_agent_root")
            else None
        )
        if diagnostic:
            return _diagnostic(plan, next_action=diagnostic_action), 0
        next_action = diagnostic_action or _remedy(exc.code, name)
        if args.dry_run:
            return plan.report("preview", next_action, code=exc.exit_code), 0
        return plan.report("blocked", next_action, code=exc.exit_code), int(exc.exit_code)
    if diagnostic:
        return _diagnostic(plan), 0
    if args.dry_run:
        hint = (
            f"Run sheba preset {op} {name} interactively to establish policy."
            if plan.needs_policy
            else "Select the reviewer and confirm disclosure interactively."
            if plan.needs_consent
            else None
        )
        return plan.report("preview" if plan.changes else "unchanged", hint), 0
    try:
        if args.accept_plan is not None and (
            not plan.changes
            or plan.needs_policy
            or plan.needs_consent
            or args.accept_plan != plan.digest
        ):
            raise denied("preset_plan_changed")
        if not plan.changes:
            return plan.report("unchanged"), 0
        if args.accept_plan is None:
            if args.json:
                raise denied("preset_confirmation_required")
            if plan.needs_policy and not confirm(_operator_acceptance(plan)):
                raise denied("preset_confirmation_required")
            preview = _confirmation(plan)
            if plan.needs_consent:
                if not confirm(preview + "\nAllow this disclosure until withdrawn or invalidated?"):
                    raise denied("preset_consent_required")
                preview = f"Review disclosure accepted provisionally for {name}."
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
                if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                    raise
                raise denied("preset_plan_changed") from exc
            if plan.digest != fresh.digest:
                raise denied("preset_plan_changed")
            if fresh.withdraw:
                item = fresh.target.entry
                selections = item["selections"].copy()
                del selections[fresh.withdraw]
                store.transition(fresh.target.state, item, selections=selections)
            elif fresh.review:
                enrollment.enroll(fresh.review, env)
            elif fresh.setup:
                _activate(fresh, env)
            else:
                _disable(fresh, env)
            refreshed = snapshot()
            plan.preset.update(refreshed.preset)
            if fresh.setup:
                plan.preset.update(fresh.setup.summary())
                if fresh.review:
                    plan.preset.update(fresh.review.summary())
                    plan.preset["consent"]["state"] = "valid"
                    plan.preset["review_state"] = "configured"
                plan.preset["policy"].update(requirement="assistance-ok", valid=True)
                plan.preset["launch"] = "blocked" if plan.blockers else "ready"
            elif fresh.withdraw:
                plan.blockers.append("preset_recheck_required")
                plan.preset["affected_worktrees"] = [fresh.withdraw[:12]]
            else:
                plan.blockers.clear()
            return plan.report(
                {"remove": "removed", "apply": "applied", "recover": "recovered"}[op]
            ), 0
    except ShebaError as exc:
        if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
            raise
        plan.blockers.append(exc.code.partition(":")[0])
        if exc.code == "preset_launcher_conflict":
            plan.preset = snapshot().preset
        return plan.report("blocked", _remedy(exc.code, name), code=exc.exit_code), int(
            exc.exit_code
        )
