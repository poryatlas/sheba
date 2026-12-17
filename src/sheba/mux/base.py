"""Shared contracts for terminal multiplexer adapters."""

from __future__ import annotations

import os
import re
from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from enum import StrEnum
from pathlib import Path

from sheba import safeio
from sheba.types import (
    SPLIT_SIZE_RANGE,
    ConflictOrDeniedError,
    ExitCode,
    HostUnavailableError,
    InvalidInputError,
    MuxBackendId,
    MuxSelectionSource,
    MuxSplitDirection,
    MuxTargetMode,
    StateIOError,
    VisibleRunStatus,
)

__all__ = (
    "FakeMuxAdapter",
    "MuxAdapter",
    "MuxCapabilities",
    "MuxPaneSummary",
    "MuxSessionSummary",
    "MuxStatus",
    "MuxVersionInfo",
    "PaneId",
    "VisibleRunOutcome",
    "build_open_editor_argv",
    "parse_open_target_spec",
    "redact_server_instance",
    "validate_mux_title",
)


@dataclass(frozen=True)
class MuxCapabilities:
    wait_exit_code: bool
    structured_capture: bool
    remote_server: bool


def _redact_mux_label(value: str | None) -> str | None:
    """Apply the same component-aware secret screening used by `validate_mux_title`."""
    if value is None:
        return None
    return safeio.redact_secret_component(value)


def redact_server_instance(backend: MuxBackendId, server_instance: str | None) -> str | None:
    """Redact a server identity for display without changing the scoped handle."""
    if server_instance is None:
        return None
    if backend is MuxBackendId.TMUX:
        socket_path, separator, pid = server_instance.rpartition(":")
        if separator:
            return f"{safeio.redact_secret_path(socket_path)}:{_redact_mux_label(pid)}"
    return _redact_mux_label(safeio.redact_secret_path(server_instance))


def _public_native_id(backend: MuxBackendId, value: str | None) -> str | None:
    if backend is not MuxBackendId.REX or value is None:
        return value
    # Screen the data after the kind prefix. An ordinary Rex UUID can itself
    # start with "eaab" or contain mixed-case hex, both native token heuristics.
    suffix = value.split(":", 1)[-1]
    if not re.fullmatch(
        r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}", suffix
    ) and safeio.contains_native_label_credential(suffix):
        return "<redacted>"
    return _redact_mux_label(value)


@dataclass(frozen=True)
class PaneId:
    backend: MuxBackendId
    server_instance: str
    session: str
    native_id: str
    window_id: str | None = None

    def to_dict(self, *, redact: bool = True) -> dict[str, str | None]:
        return {
            "backend": self.backend.value,
            "server_instance": (
                redact_server_instance(self.backend, self.server_instance)
                if redact
                else self.server_instance
            ),
            "session": _public_native_id(self.backend, self.session) if redact else self.session,
            "native_id": (
                _public_native_id(self.backend, self.native_id) if redact else self.native_id
            ),
            "window_id": (
                _public_native_id(self.backend, self.window_id) if redact else self.window_id
            ),
        }


@dataclass(frozen=True)
class MuxVersionInfo:
    cli_version: str | None
    cli_api_revision: int | None = None
    server_version: str | None = None
    server_api_revision: int | None = None


@dataclass(frozen=True)
class MuxSessionSummary:
    session_id: str
    label: str | None
    window_count: int
    pane_count: int


@dataclass(frozen=True)
class MuxPaneSummary:
    pane_id: PaneId
    title: str | None
    cwd: str | None
    focused: bool | None


@dataclass(frozen=True)
class MuxStatus:
    backend: MuxBackendId
    selection_source: MuxSelectionSource
    available: bool
    capabilities: MuxCapabilities
    versions: MuxVersionInfo
    server_instance: str | None
    socket_path: str | None
    transport_verified: bool
    sessions: tuple[MuxSessionSummary, ...]
    panes: tuple[MuxPaneSummary, ...]
    tailscale_state: str | None = None
    next_action: str | None = None

    def to_public_dict(self) -> dict[str, object]:
        """Build the public status payload with redacted backend metadata."""
        versions = asdict(self.versions)
        for name in ("cli_version", "server_version"):
            if versions[name] is not None:
                versions[name] = safeio.redact_host_version(versions[name])
        return {
            "schema_version": 1,
            "backend": self.backend.value,
            "selection_source": self.selection_source.value,
            "available": self.available,
            "capabilities": asdict(self.capabilities),
            "versions": versions,
            "server_instance": redact_server_instance(self.backend, self.server_instance),
            "socket_path": (
                safeio.redact_secret_path(self.socket_path)
                if self.socket_path is not None
                else None
            ),
            "transport_verified": self.transport_verified,
            "sessions": [
                {
                    "session_id": _public_native_id(self.backend, session.session_id),
                    "label": _redact_mux_label(session.label),
                    "window_count": session.window_count,
                    "pane_count": session.pane_count,
                }
                for session in self.sessions
            ],
            "panes": [
                {
                    "pane_id": pane.pane_id.to_dict(redact=True),
                    "title": _redact_mux_label(pane.title),
                    "cwd": safeio.redact_secret_path(pane.cwd) if pane.cwd is not None else None,
                    "focused": pane.focused,
                }
                for pane in self.panes
            ],
            "tailscale_state": self.tailscale_state,
            "next_action": self.next_action,
        }


class MuxCleanupFailure(StrEnum):
    """Failed cleanup is separate from the observed command lifecycle."""

    PANE_REMAINS = "mux_cleanup_failed"
    SCOPE_CHANGED = "mux_cleanup_scope_changed"
    SCOPE_UNVERIFIED = "mux_cleanup_scope_unverified"
    SERVER_REPLACED = "mux_cleanup_server_replaced"
    SERVER_UNREACHABLE = "mux_cleanup_server_unreachable"

    @property
    def message(self) -> str:
        return {
            self.PANE_REMAINS: "The owned mux pane or block survived cleanup.",
            self.SCOPE_CHANGED: "The mux pane or block moved outside its original cleanup scope.",
            self.SCOPE_UNVERIFIED: "Could not verify the mux pane or block for cleanup.",
            self.SERVER_REPLACED: "The selected mux server was replaced during cleanup.",
            self.SERVER_UNREACHABLE: "The original mux server was unreachable during cleanup.",
        }[self]


@dataclass(frozen=True)
class VisibleRunOutcome:
    status: VisibleRunStatus
    pane_id: PaneId | None
    exit_code: int | None = None
    signal: int | str | None = None
    error_code: str | None = None
    error_errno: int | None = None
    cleanup_failure: MuxCleanupFailure | None = None

    def __post_init__(self) -> None:
        if self.status is VisibleRunStatus.EXITED:
            valid_exit_code = type(self.exit_code) is int and self.exit_code >= 0
        else:
            valid_exit_code = self.exit_code is None
        if self.status is VisibleRunStatus.SIGNALED:
            valid_signal = (type(self.signal) is int and self.signal > 0) or (
                isinstance(self.signal, str) and bool(self.signal)
            )
        else:
            valid_signal = self.signal is None
        valid_errno = self.error_errno is None or (
            self.status is VisibleRunStatus.SPAWN_FAILED
            and type(self.error_errno) is int
            and self.error_errno > 0
        )
        if not (valid_exit_code and valid_signal and valid_errno):
            raise StateIOError("invalid visible run outcome fields", code="invalid_mux_outcome")

    @property
    def cli_exit_code(self) -> ExitCode:
        if self.status in (VisibleRunStatus.EXITED, VisibleRunStatus.SIGNALED):
            return ExitCode.SUCCESS
        if self.status is VisibleRunStatus.SPAWN_FAILED:
            return ExitCode.HOST_UNAVAILABLE
        return ExitCode.IO_OR_CORRUPT_STATE

    def to_public_dict(self) -> dict[str, str | int | None]:
        """Build the outcome payload that accompanies the separate pane handle."""
        return {
            "status": self.status.value,
            "exit_code": self.exit_code,
            "signal": self.signal,
            "error_code": self.error_code,
            "error_errno": self.error_errno,
        }


def validate_mux_title(title: str | None) -> None:
    """Check an optional user-supplied pane title before sending it to a backend."""
    if title is None:
        return
    if not 0 < len(title) <= 128 or title.startswith("-") or not title.isprintable():
        raise InvalidInputError(
            "mux title must be 1 to 128 printable characters and cannot start with '-'",
            code="invalid_mux_title",
        )
    if safeio.contains_secret_component(title):
        raise InvalidInputError("mux title cannot contain credentials", code="invalid_mux_title")


def _parse_cursor_number(raw: str) -> int:
    try:
        number = int(raw) if raw.isascii() and raw.isdecimal() else 0
    except ValueError:
        number = 0
    if number < 1:
        raise InvalidInputError(
            "cursor line and column must be positive integers", code="invalid_open_cursor"
        )
    return number


def parse_open_target_spec(
    raw: str, authorized_root: str | Path
) -> tuple[Path, int | None, int | None]:
    """Resolve an authorized literal file or an authorized file with a cursor suffix."""
    try:
        return safeio.resolve_authorized_regular_file(authorized_root, raw), None, None
    except FileNotFoundError:
        pass

    filename, separator, last = raw.rpartition(":")
    if not separator:
        raise InvalidInputError("mux open target file does not exist", code="missing_open_target")
    line, col = _parse_cursor_number(last), 1
    prefix, separator, previous = filename.rpartition(":")
    if separator and re.fullmatch(r"[+-]?[0-9]*", previous):
        filename, line, col = prefix, _parse_cursor_number(previous), line

    try:
        path = safeio.resolve_authorized_regular_file(authorized_root, filename)
    except FileNotFoundError:
        raise InvalidInputError(
            "mux open target file does not exist", code="missing_open_target"
        ) from None
    return path, line, col


def build_open_editor_argv(
    file_path: str | Path,
    *,
    line: int | None = None,
    col: int | None = None,
    editor_binary: str | None = None,
    caller_env: Mapping[str, str],
    caller_cwd: str | Path,
) -> list[str]:
    """Build literal host-local Neovim arguments for a previously authorized file."""
    if line is not None and (type(line) is not int or line < 1):
        raise InvalidInputError(
            "cursor line must be a positive integer", code="invalid_open_cursor"
        )
    if col is not None and (line is None or type(col) is not int or col < 1):
        raise InvalidInputError(
            "cursor column requires a line and must be a positive integer",
            code="invalid_open_cursor",
        )

    binary = safeio.resolve_executable_in_caller_path(
        "nvim" if editor_binary is None else editor_binary, caller_env.get("PATH"), caller_cwd
    )
    if binary is None or not os.path.isabs(binary):
        raise HostUnavailableError("host-local Neovim is unavailable", code="editor_unavailable")
    argv = [os.path.abspath(binary)]
    if line is not None:
        argv.extend(("-c", f"call cursor({line},{col or 1})"))
    argv.extend(("--", os.path.abspath(os.path.join(caller_cwd, file_path))))
    return argv


class MuxAdapter(ABC):
    """Backend-neutral metadata and visible terminal operations."""

    backend: MuxBackendId
    capabilities: MuxCapabilities
    _editor_binary: str | None = None

    @abstractmethod
    def status(self) -> MuxStatus:
        raise NotImplementedError

    @abstractmethod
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
        raise NotImplementedError

    @abstractmethod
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
        raise NotImplementedError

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
        caller_cwd = getattr(self, "_caller_cwd", None) or os.getcwd()
        caller_env = env if env is not None else getattr(self, "_env", os.environ)
        if cwd is None:
            cwd = caller_cwd
        elif cwd and not isinstance(cwd, safeio.PinnedDirectory) and not os.path.isabs(cwd):
            cwd = os.path.join(caller_cwd, cwd)
        argv = build_open_editor_argv(
            os.path.join(cwd, path),
            line=line,
            col=col,
            editor_binary=self._editor_binary if editor_binary is None else editor_binary,
            caller_env=caller_env,
            caller_cwd=caller_cwd,
        )
        return self._open_target(
            argv,
            cwd,
            target_mode=target_mode,
            split=split,
            size=size,
            title=title,
            focus=focus,
            env=caller_env,
            scrub_env_names=scrub_env_names,
        )

    @abstractmethod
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
        raise NotImplementedError

    @abstractmethod
    def focus(self, pane_id: PaneId) -> None:
        raise NotImplementedError

    @abstractmethod
    def close(self, pane_id: PaneId) -> None:
        raise NotImplementedError

    def _open_target(
        self,
        argv: Sequence[str],
        cwd: str | Path,
        *,
        target_mode: MuxTargetMode,
        split: MuxSplitDirection,
        size: int,
        title: str | None,
        focus: bool,
        env: Mapping[str, str] | None,
        scrub_env_names: Sequence[str],
    ) -> PaneId:
        if target_mode == MuxTargetMode.WINDOW:
            return self.open_window(
                argv, cwd, title=title, focus=focus, env=env, scrub_env_names=scrub_env_names
            )
        if target_mode == MuxTargetMode.PANE:
            return self.open_pane(
                argv,
                cwd,
                split=split,
                size=size,
                title=title,
                focus=focus,
                env=env,
                scrub_env_names=scrub_env_names,
            )
        raise InvalidInputError("invalid mux target mode", code="invalid_mux_target_mode")


class FakeMuxAdapter(MuxAdapter):
    """In-memory adapter for exercising the contract without a server or child process."""

    capabilities = MuxCapabilities(
        wait_exit_code=True, structured_capture=False, remote_server=False
    )

    def __init__(
        self,
        *,
        backend: MuxBackendId = MuxBackendId.TMUX,
        server_instance: str = "fixture-server",
        session: str = "fixture-session",
        selection_source: MuxSelectionSource = MuxSelectionSource.DEFAULT,
    ) -> None:
        self.backend = backend
        self.server_instance = server_instance
        self.session = session
        self.selection_source = selection_source
        self._panes: dict[str, MuxPaneSummary] = {}
        self._focused_pane: str | None = None
        self._next_id = 1

    def status(self) -> MuxStatus:
        panes = tuple(
            replace(pane, focused=pane.pane_id.native_id == self._focused_pane)
            for pane in self._panes.values()
        )
        window_count = len({pane.pane_id.window_id for pane in panes})
        return MuxStatus(
            backend=self.backend,
            selection_source=self.selection_source,
            available=True,
            capabilities=self.capabilities,
            versions=MuxVersionInfo(cli_version=None),
            server_instance=self.server_instance,
            socket_path=None,
            transport_verified=True,
            sessions=(MuxSessionSummary(self.session, self.session, window_count, len(panes)),),
            panes=panes,
        )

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
        if split not in MuxSplitDirection or type(size) is not int or size not in SPLIT_SIZE_RANGE:
            raise InvalidInputError("invalid mux split direction or size", code="invalid_mux_split")
        if self._focused_pane is not None:
            current = self._panes[self._focused_pane]
        else:
            current = next(iter(self._panes.values()), None)
        window_id = current.pane_id.window_id if current is not None else None
        return self._create_pane(argv, cwd, title=title, focus=focus, window_id=window_id)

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
        return self._create_pane(argv, cwd, title=title, focus=focus, window_id=None)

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
        pane_id = self._open_target(
            argv,
            cwd,
            target_mode=target_mode,
            split=split,
            size=size,
            title=title,
            focus=focus,
            env=env,
            scrub_env_names=scrub_env_names,
        )
        outcome = VisibleRunOutcome(VisibleRunStatus.EXITED, pane_id, exit_code=0) if wait else None
        return pane_id, outcome

    def focus(self, pane_id: PaneId) -> None:
        self._require_pane(pane_id)
        self._focused_pane = pane_id.native_id

    def close(self, pane_id: PaneId) -> None:
        self._require_pane(pane_id)
        del self._panes[pane_id.native_id]
        if self._focused_pane == pane_id.native_id:
            self._focused_pane = None

    def _create_pane(
        self,
        argv: Sequence[str],
        cwd: str | Path,
        *,
        title: str | None,
        focus: bool,
        window_id: str | None,
    ) -> PaneId:
        validate_mux_title(title)
        if isinstance(argv, str) or not argv or not argv[0] or any("\0" in arg for arg in argv):
            raise InvalidInputError(
                "mux requires a non-empty literal argv", code="invalid_mux_argv"
            )
        pane_id = PaneId(
            self.backend,
            self.server_instance,
            self.session,
            f"pane-{self._next_id}",
            window_id if window_id is not None else f"window-{self._next_id}",
        )
        self._panes[pane_id.native_id] = MuxPaneSummary(pane_id, title, os.path.abspath(cwd), None)
        self._next_id += 1
        if focus:
            self._focused_pane = pane_id.native_id
        return pane_id

    def _require_pane(self, pane_id: PaneId) -> None:
        if (pane_id.backend, pane_id.server_instance, pane_id.session) != (
            self.backend,
            self.server_instance,
            self.session,
        ):
            raise ConflictOrDeniedError(
                "mux pane is outside the selected scope", code="pane_scope_mismatch"
            )
        current = self._panes.get(pane_id.native_id)
        if current is None:
            raise HostUnavailableError("mux pane no longer exists", code="mux_pane_unavailable")
        if pane_id.window_id is not None and pane_id.window_id != current.pane_id.window_id:
            raise ConflictOrDeniedError(
                "mux pane is outside the selected window", code="pane_scope_mismatch"
            )
