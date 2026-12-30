"""Classify parsed native invocations and evaluate component surface limits."""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING

from sheba.pi_daily import PI_DAILY_FOOTER_PIN
from sheba.safeio import JS_TRIM_CHARS
from sheba.types import (
    CapabilityState,
    HostId,
    InvalidInputError,
    PluginDeclaration,
    ResourceDeclaration,
    Surface,
    SurfaceContext,
    SurfaceDecision,
)

if TYPE_CHECKING:
    from collections.abc import Collection

    from sheba.hosts.base import ParsedHostArgs

HOST_SURFACES = MappingProxyType(
    {
        HostId.PI: (
            Surface.TERMINAL_TUI,
            Surface.T3_RPC,
            Surface.HEADLESS_PRINT,
            Surface.HEADLESS_JSON,
        ),
        HostId.CODEX: (Surface.TERMINAL_TUI, Surface.CODEX_APP_SERVER, Surface.CODEX_EXEC),
        HostId.AGY: (Surface.TERMINAL_TUI, Surface.HEADLESS_PRINT, Surface.AGY_ACP),
    }
)
GUARDRAILS_PACKAGE = "@aliou/pi-guardrails"
GUARDRAILS_ENTRYPOINTS = (
    "extensions/guardrails/index.ts",
    "extensions/permission-gate/index.ts",
)
GUARDRAILS_ALL_ENTRYPOINTS = (
    *GUARDRAILS_ENTRYPOINTS,
    "extensions/path-access/index.ts",
    "extensions/herdr/index.ts",
)


@dataclass(frozen=True)
class BuiltinComponent:
    id: str
    host: HostId
    allowed_surfaces: tuple[Surface, ...]
    group: tuple[str, ...]
    qualification: CapabilityState
    content_digest: str | None = None
    content_size: int | None = None


PI_GUARDRAILS = BuiltinComponent(
    "pi.guardrails",
    HostId.PI,
    (Surface.TERMINAL_TUI,),
    GUARDRAILS_ENTRYPOINTS,
    CapabilityState.UNVERIFIED,
)
PI_FOOTER = BuiltinComponent(
    "pi.footer",
    HostId.PI,
    (Surface.TERMINAL_TUI,),
    ("pi-footer.ts",),
    CapabilityState.PASSED,
    content_digest="f842b1a74b4cb51f869062f840c19be4bb2f5009417c64581a92c7ead0482981",
    content_size=6588,
)
PI_DAILY_FOOTER = BuiltinComponent(
    "pi.footer",
    HostId.PI,
    (Surface.TERMINAL_TUI,),
    ("sheba-pi-footer.ts",),
    CapabilityState.PASSED,
    content_digest=PI_DAILY_FOOTER_PIN.sha256,
    content_size=PI_DAILY_FOOTER_PIN.bytes,
)
BUILTIN_COMPONENTS = (PI_GUARDRAILS, PI_FOOTER, PI_DAILY_FOOTER)


def guardrails_reference(ref: str) -> bool:
    """Identify the scoped package or any of its four entrypoint paths."""
    cleaned = ref.strip(JS_TRIM_CHARS)
    for prefix in ("npm:", "file://"):
        if cleaned.startswith(prefix):
            cleaned = cleaned.removeprefix(prefix).strip(JS_TRIM_CHARS)
    normalized = cleaned.rstrip("/")
    if normalized == GUARDRAILS_PACKAGE or normalized.startswith(GUARDRAILS_PACKAGE + "@"):
        return True
    if normalized.endswith("/" + GUARDRAILS_PACKAGE):
        return True
    for entry in GUARDRAILS_ALL_ENTRYPOINTS:
        base = entry.removesuffix("/index.ts")
        for ending in ("", "/index.ts", "/index.js"):
            if normalized == f"{GUARDRAILS_PACKAGE}/{base}{ending}" or normalized.endswith(
                f"/{GUARDRAILS_PACKAGE}/{base}{ending}"
            ):
                return True
    return False


def decide_daily_guardrails_intent(context: SurfaceContext) -> SurfaceDecision:
    """Evaluate Daily-profile Guardrails intent before host/tree qualification.

    Reuses ``PI_GUARDRAILS.allowed_surfaces`` without relaxing ``PI_GUARDRAILS.qualification``.
    Returns an internal ``pending`` decision on ``terminal-tui`` that must be resolved to
    ``enabled`` or ``blocked`` before planning completes.
    """
    if context.surface is None:
        return SurfaceDecision(PI_GUARDRAILS.id, "blocked", "unverified_launch_surface")
    if context.surface not in PI_GUARDRAILS.allowed_surfaces:
        return SurfaceDecision(PI_GUARDRAILS.id, "excluded", "terminal_ui_only")
    return SurfaceDecision(PI_GUARDRAILS.id, "pending", "daily_guardrails_pending")


def invalid_component_surfaces() -> InvalidInputError:
    return InvalidInputError(
        "component surfaces must match declared hosts and only narrow inherited limits",
        code="invalid_component_surfaces",
    )


def parse_surfaces(
    raw: object,
    hosts: Collection[HostId],
    inherited: tuple[Surface, ...] | None = None,
) -> tuple[Surface, ...] | None:
    target_hosts = hosts or HOST_SURFACES.keys()
    allowed = {surface for host in target_hosts for surface in HOST_SURFACES.get(host, ())}
    if raw is None:
        if inherited is None:
            return None
        narrowed = tuple(surface for surface in inherited if surface in allowed)
        if not narrowed or HostId.DSH in target_hosts:
            raise invalid_component_surfaces()
        return narrowed
    if (
        HostId.DSH in target_hosts
        or not isinstance(raw, list)
        or not raw
        or any(not isinstance(value, str) or value not in allowed for value in raw)
        or len(set(raw)) != len(raw)
        or (inherited is not None and not set(raw).issubset(inherited))
    ):
        raise invalid_component_surfaces()
    return tuple(surface for surface in Surface if surface in raw)


def classify_surface(
    host: HostId, parsed: ParsedHostArgs, *, stdin_tty: bool, stdout_tty: bool
) -> SurfaceContext:
    tty = stdin_tty and stdout_tty
    public_only = (
        parsed.subcommand_kind == "spawned_reused_daemon"
        or parsed.has_unverifiable_session_workspace
    )
    surface = None
    entry_mode = None
    if not parsed.is_standalone_probe:
        if host is HostId.PI and parsed.pi_assistant and parsed.subcommand is None:
            entry_mode = "standalone"
            if parsed.pi_mode == "rpc" or parsed.mode_rpc:
                entry_mode, surface = "rpc", Surface.T3_RPC
            elif parsed.pi_mode == "json":
                surface = Surface.HEADLESS_JSON
            elif parsed.pi_print or not tty:
                surface = Surface.HEADLESS_PRINT
            else:
                surface = Surface.TERMINAL_TUI
        elif host is HostId.CODEX:
            if parsed.codex_exec:
                surface = Surface.CODEX_EXEC
            elif (
                parsed.subcommand_kind == "spawned_reused_daemon"
                and parsed.subcommand == "app-server"
            ):
                entry_mode, surface = "app-server", Surface.CODEX_APP_SERVER
            elif parsed.subcommand is None and parsed.subcommand_kind == "requires_no_daemon":
                entry_mode, surface = "standalone", Surface.TERMINAL_TUI if tty else None
        elif host is HostId.AGY:
            if parsed.subcommand == "acp":
                entry_mode, surface = "acp", Surface.AGY_ACP
            else:
                entry_mode = "standalone"
                if parsed.agy_print:
                    surface = Surface.HEADLESS_PRINT
                elif tty:
                    surface = Surface.TERMINAL_TUI
    return SurfaceContext(host, surface, entry_mode, public_only, stdin_tty, stdout_tty)


def daemon_surface_context(host: HostId) -> SurfaceContext:
    if host is HostId.CODEX:
        return SurfaceContext(host, Surface.CODEX_APP_SERVER, "app-server", True, False, False)
    if host is HostId.AGY:
        return SurfaceContext(host, Surface.AGY_ACP, "acp", True, False, False)
    raise ValueError("host has no supported reused daemon")


def standalone_surface_contexts(host: HostId) -> tuple[SurfaceContext, ...]:
    daemon = {Surface.CODEX_APP_SERVER, Surface.CODEX_EXEC, Surface.AGY_ACP}
    return tuple(
        SurfaceContext(
            host,
            surface,
            "rpc" if surface is Surface.T3_RPC else "standalone",
            False,
            surface is Surface.TERMINAL_TUI,
            surface is Surface.TERMINAL_TUI,
        )
        for surface in HOST_SURFACES.get(host, ())
        if surface not in daemon
    )


def decide_component(
    context: SurfaceContext,
    declaration: PluginDeclaration | ResourceDeclaration | tuple[Surface, ...] | None,
    hard_limit: BuiltinComponent | None,
    *,
    scope: str = "",
) -> SurfaceDecision:
    surfaces = declaration
    if isinstance(declaration, PluginDeclaration):
        scope = scope or f"plugin:{declaration.id}"
        surfaces = declaration.surfaces
    elif isinstance(declaration, ResourceDeclaration):
        scope = scope or f"{declaration.kind}:{declaration.id}"
        surfaces = declaration.surfaces
    if hard_limit is not None:
        scope = scope or hard_limit.id
    if context.surface is None and (hard_limit is not None or surfaces is not None):
        return SurfaceDecision(scope, "blocked", "unverified_launch_surface")
    if hard_limit is not None and context.surface not in hard_limit.allowed_surfaces:
        return SurfaceDecision(scope, "excluded", "terminal_ui_only")
    if surfaces is not None and context.surface not in surfaces:
        return SurfaceDecision(scope, "excluded", "surface_excluded")
    if hard_limit is not None and hard_limit.qualification is CapabilityState.UNVERIFIED:
        return SurfaceDecision(scope, "blocked", "pi_guardrails_unverified")
    reason = (
        "non_tty_standalone"
        if context.surface is None and context.entry_mode == "standalone"
        else "surface_allowed"
    )
    return SurfaceDecision(scope, "enabled", reason)
