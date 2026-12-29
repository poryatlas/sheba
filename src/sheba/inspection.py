"""Shared read-only configuration and host observation for diagnostics."""

from __future__ import annotations

from collections.abc import Callable, Collection, Mapping
from inspect import Parameter, signature

from sheba import config, git_identity, policy
from sheba.hosts import get_adapter
from sheba.hosts.base import HostAdapter, NativeObservation, ParsedHostArgs
from sheba.safeio import native_root_env_var
from sheba.surfaces import HOST_SURFACES, classify_surface
from sheba.types import (
    REUSED_DAEMON_ENTRY_MODES,
    EffectiveResolution,
    HostId,
    InvalidInputError,
    LoadedConfig,
    ResourceDeclaration,
    ResourceKind,
    Surface,
    SurfaceContext,
    WorktreeIdentity,
)

_PREVIEW_ARGS: dict[tuple[HostId, Surface], tuple[str, ...]] = {
    (HostId.PI, Surface.T3_RPC): ("--mode", "rpc"),
    (HostId.PI, Surface.HEADLESS_JSON): ("--mode", "json"),
    (HostId.PI, Surface.HEADLESS_PRINT): ("--print",),
    (HostId.CODEX, Surface.CODEX_APP_SERVER): ("app-server",),
    (HostId.CODEX, Surface.CODEX_EXEC): ("exec",),
    (HostId.AGY, Surface.AGY_ACP): ("acp", "--stdio"),
    (HostId.AGY, Surface.HEADLESS_PRINT): ("--print", "preview"),
}
_DAEMON_SURFACES = {Surface.CODEX_APP_SERVER, Surface.AGY_ACP}


def resolve_check_inspection(
    cwd: str,
    env: dict[str, str],
    *,
    host: HostId | None,
    profile: str | None,
    model: str | None,
    instance: str | None,
    surface: str | None,
    validate_config: Callable[[LoadedConfig | None, Mapping[str, str]], None],
) -> tuple[
    LoadedConfig | None, EffectiveResolution, tuple[WorktreeIdentity, str] | None, ParsedHostArgs
]:
    invalid_surface = InvalidInputError(
        "invalid surface for the selected host", code="invalid_surface"
    )
    try:
        requested = Surface(surface) if surface is not None else Surface.TERMINAL_TUI
    except ValueError:
        raise invalid_surface from None
    if host is not None and requested not in HOST_SURFACES.get(host, (Surface.TERMINAL_TUI,)):
        raise invalid_surface

    worktree = git_identity.resolve_worktree_details(cwd)
    identity = worktree[0] if worktree is not None else None
    public_preview = requested in _DAEMON_SURFACES
    config_options = {
        "worktree_root": identity.worktree_root if identity is not None else None,
        "defer_profile_defaults": True,
    }
    loaded_config = config.load_config(cwd, env, **config_options)
    inferred_host = host is None
    if host is None:
        host = policy.select_configured_host(loaded_config, identity, profile)
        if requested not in HOST_SURFACES.get(host, (Surface.TERMINAL_TUI,)):
            raise invalid_surface

    validate_config(loaded_config, env)
    adapter = get_adapter(host)
    parsed = adapter.parse_args(list(_PREVIEW_ARGS.get((host, requested), ())), cwd)
    tty = requested is Surface.TERMINAL_TUI
    context = (
        SurfaceContext(host, requested, "standalone", False, tty, tty)
        if host is HostId.DSH
        else classify_surface(host, parsed, stdin_tty=tty, stdout_tty=tty)
    )
    resolution = policy.resolve_effective(
        loaded_config,
        effective_cwd=cwd,
        env=env,
        host=None if inferred_host and public_preview else host,
        cli_profile=profile,
        cli_model=model,
        cli_instance_id=instance,
        subcommand=parsed.subcommand,
        surface_context=context,
        reused_daemon_public_only=public_preview,
        allow_short_profile=True,
        strict_missing_when_unconfigured=True,
        expected_host=host if inferred_host and public_preview else None,
    )
    if public_preview and loaded_config is not None and loaded_config.project_config is not None:
        from dataclasses import replace

        loaded_config = replace(loaded_config, project_config=None)
    return loaded_config, resolution, worktree, parsed


def launch_preview_report(
    resolution: EffectiveResolution,
    redact_label: Callable[[str], str],
    component_blockers: Mapping[str, str],
    *,
    pi_daily: object | None = None,
    is_pi_assistant: bool = False,
    pi_enhancement_blocker: str | None = None,
    blockers: Collection[str] = (),
) -> dict[str, object]:
    from sheba.pi_daily import PI_DAILY_GUARDRAILS_VERSION, PiDailyPlan, resolve_pi_intent
    from sheba.provenance import redact_scoped_label
    from sheba.types import CapabilityState

    context = resolution.surface_context
    assert context is not None
    active = bool(resolution.skills_enabled or resolution.mcps_enabled or resolution.rules_enabled)
    instance_scope = "native" if resolution.instance is None else "managed"
    reused = REUSED_DAEMON_ENTRY_MODES.get(context.host)
    if (
        active
        and context.entry_mode is not None
        and (context.host is HostId.CODEX or context.entry_mode == "acp")
    ):
        instance_scope = "isolated-generation"
    elif reused is not None and context.entry_mode == reused and resolution.instance is not None:
        instance_scope = "dedicated-public"
    approval_owner = (
        "rpc-client"
        if context.surface is Surface.T3_RPC
        else "native"
        if context.surface is Surface.TERMINAL_TUI
        else "none"
    )
    pi_plan = pi_daily if isinstance(pi_daily, PiDailyPlan) else None
    merged_decisions: dict[str, tuple[str, str]] = {}
    for item in resolution.surface_decisions:
        merged_decisions[item.scope] = (
            "blocked" if item.scope in component_blockers else item.action,
            component_blockers.get(item.scope, item.reason),
        )
    blocker_set = set(blockers)
    endpoint_blocked = "endpoint_lock_violation" in blocker_set
    asset_blocked = (
        "pi_daily_asset_invalid" in blocker_set or "pi_daily_store_overlap" in blocker_set
    )
    planned_asset_blocker = "pi_daily_asset_invalid" if asset_blocked else pi_enhancement_blocker
    enhancement_decision = (
        ("enabled", "surface_allowed")
        if pi_enhancement_blocker is None
        else ("blocked", pi_enhancement_blocker)
    )
    if pi_plan is not None:
        for item in pi_plan.decisions:
            if item.scope == "pi.guardrails":
                merged_decisions[item.scope] = (
                    "blocked" if item.scope in component_blockers else item.action,
                    component_blockers.get(item.scope, item.reason),
                )
            else:
                merged_decisions.setdefault(
                    item.scope,
                    (
                        "blocked" if item.scope in component_blockers else item.action,
                        component_blockers.get(item.scope, item.reason),
                    ),
                )
        if (
            pi_plan.intent.engineering_rules_requested
            and "pi.engineering_rules" not in merged_decisions
        ):
            if asset_blocked:
                merged_decisions["pi.engineering_rules"] = ("blocked", "pi_daily_asset_invalid")
            elif pi_plan.engineering_rules_planned:
                merged_decisions["pi.engineering_rules"] = enhancement_decision
        for template_id in pi_plan.intent.prompt_templates_requested:
            scope = f"pi.prompt:{template_id}"
            if scope in merged_decisions:
                continue
            if asset_blocked:
                merged_decisions[scope] = ("blocked", "pi_daily_asset_invalid")
            elif template_id in pi_plan.prompt_templates_planned:
                merged_decisions[scope] = enhancement_decision
        if pi_plan.intent.footer_requested and "pi.footer" not in merged_decisions:
            if endpoint_blocked:
                merged_decisions["pi.footer"] = ("blocked", "endpoint_lock_violation")
            elif asset_blocked:
                merged_decisions["pi.footer"] = ("blocked", "pi_daily_asset_invalid")
            elif pi_plan.footer_planned:
                merged_decisions["pi.footer"] = enhancement_decision

    guardrails_action = merged_decisions.get("pi.guardrails", (None,))[0]
    if guardrails_action in ("pending", "enabled"):
        if endpoint_blocked:
            merged_decisions["pi.guardrails"] = ("blocked", "endpoint_lock_violation")
        elif guardrails_action == "pending":
            merged_decisions["pi.guardrails"] = ("blocked", "pi_guardrails_unverified")
        elif planned_asset_blocker is not None:
            merged_decisions["pi.guardrails"] = ("blocked", planned_asset_blocker)

    report: dict[str, object] = {
        "surface": context.surface,
        "entry_mode": context.entry_mode,
        "public_only": context.public_only,
        "instance_scope": instance_scope,
        "approval_owner": approval_owner,
        "approval_verified": False,
        "components": [
            {
                "scope": redact_label(redact_scoped_label(scope)),
                "action": action,
                "reason": reason,
            }
            for scope, (action, reason) in merged_decisions.items()
        ],
    }
    if (
        context.host is HostId.PI
        and context.entry_mode is not None
        and (is_pi_assistant or pi_plan is not None)
    ):
        if pi_plan is not None:
            tools_planned = []
            tools_skipped = [
                {"tool": item.tool, "reason": item.reason} for item in pi_plan.tool_reasons
            ]
            for tool in pi_plan.tool_delta:
                tool_blocker = (
                    "endpoint_lock_violation"
                    if endpoint_blocked and tool == "+codemode"
                    else pi_enhancement_blocker
                )
                if tool_blocker is None:
                    tools_planned.append(tool)
                else:
                    tools_skipped.append({"tool": tool, "reason": tool_blocker})
            footer_planned = (
                pi_plan.footer_planned and not endpoint_blocked and planned_asset_blocker is None
            )
            rules_planned = pi_plan.engineering_rules_planned and planned_asset_blocker is None
            prompts_planned = (
                list(pi_plan.prompt_templates_planned) if planned_asset_blocker is None else []
            )
            guardrails_info = pi_plan.guardrails_state
            if guardrails_info is not None:
                gr_blocker = component_blockers.get("pi.guardrails")
                gr_planned = (
                    guardrails_info.planned
                    and not endpoint_blocked
                    and planned_asset_blocker is None
                    and gr_blocker is None
                )
                gr_detail = guardrails_info.detail
                if (
                    endpoint_blocked
                    and context.surface is Surface.TERMINAL_TUI
                    and guardrails_info.requested
                ):
                    gr_detail = "endpoint_lock_violation"
                elif gr_blocker is not None:
                    gr_detail = gr_blocker
                elif planned_asset_blocker is not None and guardrails_info.planned:
                    gr_detail = planned_asset_blocker
                guardrails_report = {
                    "requested": guardrails_info.requested,
                    "planned": gr_planned,
                    "version": guardrails_info.version,
                    "materialization": guardrails_info.materialization,
                    "qualification": guardrails_info.qualification,
                    "detail": gr_detail,
                }
            else:
                guardrails_report = {
                    "requested": pi_plan.intent.guardrails_requested,
                    "planned": False,
                    "version": PI_DAILY_GUARDRAILS_VERSION,
                    "materialization": "not_checked",
                    "qualification": CapabilityState.UNVERIFIED.value,
                    "detail": None,
                }
            report["pi"] = {
                "resource_loading": pi_plan.intent.resource_loading.value,
                "tools_add_requested": list(pi_plan.intent.tools_add_requested),
                "tools_add_planned": tools_planned,
                "tools_skipped": tools_skipped,
                "engineering_rules": rules_planned,
                "prompt_templates": prompts_planned,
                "footer": {
                    "requested": pi_plan.intent.footer_requested,
                    "planned": footer_planned,
                    "nerd_font": bool(footer_planned and pi_plan.footer_nerd_font),
                },
                "guardrails": guardrails_report,
            }
        else:
            intent = resolve_pi_intent(resolution, is_assistant=is_pi_assistant)
            report["pi"] = {
                "resource_loading": intent.resource_loading.value,
                "tools_add_requested": list(intent.tools_add_requested),
                "tools_add_planned": [],
                "tools_skipped": [],
                "engineering_rules": False,
                "prompt_templates": [],
                "footer": {
                    "requested": intent.footer_requested,
                    "planned": False,
                    "nerd_font": False,
                },
                "guardrails": {
                    "requested": intent.guardrails_requested,
                    "planned": False,
                    "version": PI_DAILY_GUARDRAILS_VERSION,
                    "materialization": "not_checked",
                    "qualification": CapabilityState.UNVERIFIED.value,
                    "detail": None,
                },
            }
    if resolution.instance_remapped:
        report.update(instance_remapped=True, instance_source="profile")
    return report


def surface_suppressed_resources(
    visible: tuple[ResourceDeclaration, ...],
    config: LoadedConfig | None,
    resolution: EffectiveResolution,
) -> set[tuple[ResourceKind, str]]:
    context = resolution.surface_context
    if context is None:
        return set()
    masked_assets = policy._surface_masked_assets(config, context.surface) if config else []
    suppressed = {
        decision.scope for decision in resolution.surface_decisions if decision.action != "enabled"
    }
    return {
        (item.kind, item.id)
        for item in visible
        if f"{item.kind}:{item.id}" in suppressed
        or (item.surfaces is not None and context.surface not in item.surfaces)
        or policy._overlaps_surface_mask(item, masked_assets)
    }


def resolve_inspection(
    cwd: str,
    env: dict[str, str],
    *,
    host: HostId | str | None = None,
    profile: str | None = None,
    model: str | None = None,
    raise_on_denied: bool = True,
    validate_config: Callable[[LoadedConfig | None, Mapping[str, str]], None] | None = None,
) -> tuple[LoadedConfig | None, EffectiveResolution, tuple[WorktreeIdentity, str] | None]:
    worktree = git_identity.resolve_worktree_details(cwd)
    worktree_root = worktree[0].worktree_root if worktree is not None else None
    loaded_config = config.load_config(cwd, env, worktree_root=worktree_root)
    if validate_config is not None:
        validate_config(loaded_config, env)
    resolution = policy.resolve_effective(
        loaded_config,
        effective_cwd=cwd,
        env=env,
        host=host,
        cli_profile=profile,
        cli_model=model,
        enforce_required_env_vars=False,
        raise_on_denied=raise_on_denied,
        strict_missing_when_unconfigured=True,
    )
    return loaded_config, resolution, worktree


def observe_host(
    adapter: HostAdapter,
    cwd: str,
    env: dict[str, str],
    loaded_config: LoadedConfig | None,
    resolution: EffectiveResolution,
    *,
    parsed: ParsedHostArgs | None = None,
) -> NativeObservation:
    if parsed is not None and (launch_observe := getattr(adapter, "observe_launch_readonly", None)):
        return launch_observe(cwd, env, loaded_config, resolution)
    observe = adapter.observe_readonly
    authorized_instance = resolution.instance
    host = resolution.host
    parameters = signature(observe).parameters
    accepts_kwargs = any(p.kind is Parameter.VAR_KEYWORD for p in parameters.values())
    if "authorized_instance" in parameters or accepts_kwargs:
        observe_kwargs: dict[str, object] = {"authorized_instance": authorized_instance}
        if "scrubbed_vars" in parameters or accepts_kwargs:
            observe_kwargs["scrubbed_vars"] = resolution.env_vars_to_scrub
        if "resolution" in parameters or accepts_kwargs:
            observe_kwargs["resolution"] = resolution
        observation = observe(cwd, env, loaded_config, **observe_kwargs)
    else:
        observation_env = env
        instance_var = native_root_env_var(host)
        if authorized_instance is not None and instance_var is not None:
            observation_env = env | {instance_var: authorized_instance.root_dir}
        observation = observe(cwd, observation_env, loaded_config)
    return observation
