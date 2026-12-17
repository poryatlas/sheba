"""Reserved adapter for the Zellij terminal multiplexer."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Never

from sheba.mux.base import MuxAdapter, MuxCapabilities, MuxStatus, PaneId, VisibleRunOutcome
from sheba.types import HostUnavailableError, MuxBackendId, MuxSplitDirection, MuxTargetMode

__all__ = ("ZellijAdapter",)


def _unavailable() -> Never:
    raise HostUnavailableError(
        "zellij backend is reserved and not implemented in v0.3",
        code="backend_unimplemented",
        hint="Choose --backend rex or --backend tmux.",
    )


class ZellijAdapter(MuxAdapter):
    """Reserved backend slot with no runtime operations in v0.3."""

    backend = MuxBackendId.ZELLIJ
    capabilities = MuxCapabilities(False, False, False)

    def status(self) -> MuxStatus:
        _unavailable()

    def open_pane(
        self,
        argv: Sequence[str],
        cwd: str | Path,
        *,
        split: MuxSplitDirection = MuxSplitDirection.RIGHT,
        size: int = 50,
        title: str | None = None,
        focus: bool = True,
        env: Mapping[str, str] | None = None,
        scrub_env_names: Sequence[str] = (),
    ) -> PaneId:
        _unavailable()

    def open_window(
        self,
        argv: Sequence[str],
        cwd: str | Path,
        *,
        title: str | None = None,
        focus: bool = True,
        env: Mapping[str, str] | None = None,
        scrub_env_names: Sequence[str] = (),
    ) -> PaneId:
        _unavailable()

    def open_editor(
        self,
        path: str | Path,
        *,
        line: int | None = None,
        col: int | None = None,
        target_mode: MuxTargetMode = MuxTargetMode.PANE,
        split: MuxSplitDirection = MuxSplitDirection.RIGHT,
        size: int = 50,
        title: str | None = None,
        focus: bool = True,
        cwd: str | Path | None = None,
        editor_binary: str | None = None,
        env: Mapping[str, str] | None = None,
        scrub_env_names: Sequence[str] = (),
    ) -> PaneId:
        _unavailable()

    def run_visible(
        self,
        argv: Sequence[str],
        cwd: str | Path,
        *,
        target_mode: MuxTargetMode = MuxTargetMode.PANE,
        split: MuxSplitDirection = MuxSplitDirection.RIGHT,
        size: int = 50,
        title: str | None = None,
        focus: bool = True,
        wait: bool = False,
        env: Mapping[str, str] | None = None,
        scrub_env_names: Sequence[str] = (),
    ) -> tuple[PaneId | None, VisibleRunOutcome | None]:
        _unavailable()

    def focus(self, pane_id: PaneId) -> None:
        _unavailable()

    def close(self, pane_id: PaneId) -> None:
        _unavailable()
