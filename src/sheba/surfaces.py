"""Classify parsed native invocations and evaluate component surface limits."""

from __future__ import annotations

from types import MappingProxyType
from typing import TYPE_CHECKING

from sheba.types import (
    HostId,
    Surface,
    SurfaceContext,
)

if TYPE_CHECKING:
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
