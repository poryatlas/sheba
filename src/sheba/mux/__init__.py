"""Terminal multiplexer adapters for Sheba."""

from __future__ import annotations

from sheba._errors import HostUnavailableError, InvalidInputError
from sheba.mux._types import MuxBackendId, MuxSelectionSource

TYPE_CHECKING = False
if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence
    from pathlib import Path

    from sheba.mux.base import MuxAdapter
    from sheba.types import MachineConfig

__all__ = ("create_mux_adapter", "select_backend")


def select_backend(
    cli_backend: str | MuxBackendId | None,
    machine_config: MachineConfig | None,
    env: Mapping[str, str],
) -> tuple[MuxBackendId, MuxSelectionSource]:
    """Select a backend and record the input that determined the selection."""
    if cli_backend is not None:
        try:
            return MuxBackendId(cli_backend), MuxSelectionSource.CLI
        except ValueError:
            raise InvalidInputError(
                "invalid mux backend; choose rex, tmux, or zellij", code="invalid_mux_backend"
            ) from None
    mux_config = machine_config.mux if machine_config is not None else None
    if mux_config is not None and mux_config.backend is not None:
        return mux_config.backend, MuxSelectionSource.MACHINE_CONFIG

    has_rex = bool(
        env.get("REX_SERVER") or env.get("REX_BLOCK") or env.get("TERM_PROGRAM") == "rex"
    )
    has_tmux = bool(env.get("TMUX"))
    if has_rex and has_tmux:
        raise HostUnavailableError(
            "ambiguous nested rex and tmux context; pass --backend or configure [mux].backend",
            code="ambiguous_mux_context",
        )
    if has_rex:
        return MuxBackendId.REX, MuxSelectionSource.ACTIVE_CONTEXT
    if has_tmux:
        return MuxBackendId.TMUX, MuxSelectionSource.ACTIVE_CONTEXT
    return MuxBackendId.TMUX, MuxSelectionSource.DEFAULT


def create_mux_adapter(
    cli_backend: str | MuxBackendId | None,
    machine_config: MachineConfig | None,
    env: Mapping[str, str],
    *,
    caller_cwd: str | Path | None = None,
    launcher_wrapper: Callable[[Sequence[str]], list[str]] | None = None,
) -> tuple[MuxAdapter, MuxSelectionSource]:
    """Construct the selected adapter without importing the other backends."""
    backend, source = select_backend(cli_backend, machine_config, env)
    mux_config = machine_config.mux if machine_config is not None else None
    editor_binary = mux_config.editor_binary if mux_config is not None else None
    if backend is MuxBackendId.REX:
        from sheba.mux.rex import RexAdapter

        return RexAdapter(
            config=mux_config.rex if mux_config is not None else None,
            env=env,
            selection_source=source,
            caller_cwd=caller_cwd,
            launcher_wrapper=launcher_wrapper,
            editor_binary=editor_binary,
        ), source
    if backend is MuxBackendId.TMUX:
        from sheba.mux.tmux import TmuxAdapter

        return TmuxAdapter(
            config=mux_config.tmux if mux_config is not None else None,
            env=env,
            selection_source=source,
            caller_cwd=caller_cwd,
            launcher_wrapper=launcher_wrapper,
            editor_binary=editor_binary,
        ), source

    from sheba.mux.zellij import ZellijAdapter

    return ZellijAdapter(), source
