"""Visible pane operations for the tmux adapter."""

from __future__ import annotations

import os
import re
import subprocess
import time
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import ExitStack, suppress
from dataclasses import dataclass, replace
from pathlib import Path

from sheba import safeio
from sheba.mux import exec_helper, tmux
from sheba.mux._exec_parent import CompletionFile, resolve_launch_executable
from sheba.mux.base import (
    MuxAdapter,
    MuxCapabilities,
    MuxCleanupFailure,
    MuxPaneSummary,
    MuxSessionSummary,
    MuxStatus,
    MuxVersionInfo,
    PaneId,
    VisibleRunOutcome,
    validate_mux_title,
)
from sheba.mux.tmux import (
    _IDENTITY_FORMAT,
    _RPC_ERRORS,
    _VERSIONED_IDENTITY_FORMAT,
    _binary_unavailable,
    _decimal,
    _server_identity,
    _server_identity_fields,
    _server_unavailable,
    _TmuxControlTimeout,
    _TmuxEndpoint,
    _validate_binary_path,
    _verify_socket,
)
from sheba.types import (
    SPLIT_SIZE_RANGE,
    TMUX_SOCKET_NAME_RE,
    ConflictOrDeniedError,
    HostUnavailableError,
    InvalidInputError,
    MuxBackendId,
    MuxSelectionSource,
    MuxSplitDirection,
    MuxTargetMode,
    PathError,
    StateIOError,
    TmuxBackendConfig,
    VisibleRunStatus,
)

TYPE_CHECKING = False
if TYPE_CHECKING:
    from sheba.mux.tmux import _SocketPolicy


_SESSIONS_FORMAT = r"#{session_id}\t#{q:session_name}\t#{session_windows}"
_LAUNCH_SESSIONS_FORMAT = r"#{pid}\t#{version}\t#{q:socket_path}\t" + _SESSIONS_FORMAT
_PANE_FORMAT = r"#{session_id}\t#{window_id}\t#{pane_id}"
_PANE_STATE_FORMAT = _PANE_FORMAT + r"\t#{pane_dead}"
_PANE_SUMMARY_FORMAT = (
    _PANE_FORMAT + r"\t#{q:pane_title}\t#{q:pane_current_path}\t#{pane_active}\t#{window_active}"
)
_SESSION_ID_RE = re.compile(r"\$[0-9]+")
_WINDOW_ID_RE = re.compile(r"@[0-9]+")
_PANE_ID_RE = re.compile(r"%[0-9]+")
_PANE_SCOPE_CHANGED = "sheba-pane-changed"
_GUARDED_LAUNCH_VERSION_RE = re.compile(r"3\.(?:[2-9]|[1-9][0-9]+)[a-z]?")
_SPLIT_FLAGS = {
    MuxSplitDirection.RIGHT: ("-h",),
    MuxSplitDirection.LEFT: ("-h", "-b"),
    MuxSplitDirection.BELOW: ("-v",),
    MuxSplitDirection.ABOVE: ("-v", "-b"),
}


@dataclass(frozen=True)
class _TmuxServer:
    endpoint: _TmuxEndpoint
    pid: int
    version: str
    active_session: str | None
    launch_session_rows: tuple[tuple[str, ...], ...] | None = None
    native_metadata: bool = False

    @property
    def instance(self) -> str:
        return f"{self.endpoint.path}:{self.pid}"


def _rows(output: str, field_count: int) -> Iterator[list[str]]:
    for line in output.split("\n"):
        if not line:
            continue
        if "\t" not in line:
            line = re.sub(r"\\(.)", lambda match: "\t" if match[1] == "t" else match[1], line)
        fields = line.split("\t")
        if len(fields) != field_count:
            raise StateIOError("invalid tmux metadata", code="invalid_tmux_metadata")
        yield fields


def _session_rows(rows: Iterable[Sequence[str]]) -> Iterator[tuple[str, str, int]]:
    for sid, name, windows in rows:
        count = _decimal(windows)
        if not _SESSION_ID_RE.fullmatch(sid) or count is None:
            raise StateIOError("invalid tmux session metadata", code="invalid_tmux_metadata")
        yield sid, name, count


def _valid_pane_ids(session: str, window: str | None, pane: str) -> bool:
    return bool(
        isinstance(session, str)
        and _SESSION_ID_RE.fullmatch(session)
        and (window is None or (isinstance(window, str) and _WINDOW_ID_RE.fullmatch(window)))
        and isinstance(pane, str)
        and _PANE_ID_RE.fullmatch(pane)
    )


class TmuxAdapter(MuxAdapter):
    """Manage visible processes on a verified local tmux server."""

    backend = MuxBackendId.TMUX
    capabilities = MuxCapabilities(
        wait_exit_code=True, structured_capture=False, remote_server=False
    )

    def __init__(
        self,
        *,
        config: TmuxBackendConfig | None = None,
        env: Mapping[str, str] | None = None,
        selection_source: MuxSelectionSource = MuxSelectionSource.DEFAULT,
        startup_timeout: float = 10.0,
        rpc_timeout: float = 5.0,
        monitor_interval: float = 0.25,
        caller_cwd: str | Path | None = None,
        launcher_wrapper: Callable[[Sequence[str]], list[str]] | None = None,
        editor_binary: str | None = None,
    ) -> None:
        if not all(
            0 < value < float("inf") for value in (startup_timeout, rpc_timeout, monitor_interval)
        ):
            raise InvalidInputError(
                "tmux timeouts and monitor interval must be positive and finite"
            )
        self._config = config if config is not None else TmuxBackendConfig()
        self._env = dict(os.environ if env is None else env)
        self._caller_cwd = os.path.abspath(caller_cwd if caller_cwd is not None else os.getcwd())
        self._startup_timeout = startup_timeout
        self._rpc_timeout = rpc_timeout
        self._monitor_interval = monitor_interval
        self._launcher_wrapper = launcher_wrapper
        self._editor_binary = editor_binary
        self.selection_source = selection_source
        self.last_exec_peer_pid: int | None = None

    def _connect(
        self, *, expected_instance: str | None = None, launching: bool = False
    ) -> _TmuxServer:
        ambient = self._env.get("TMUX", "")
        parts = ambient.rsplit(",", 2)
        context_pid = _decimal(parts[1]) if len(parts) == 3 else None
        context_session = "$" + parts[-1].removeprefix("$")
        policy: _SocketPolicy = "tmux_explicit"
        using_context = False
        if self._config.socket is not None:
            path = self._config.socket
        elif self._config.socket_name is None and ambient:
            if not context_pid or not _SESSION_ID_RE.fullmatch(context_session):
                raise InvalidInputError("invalid TMUX context", code="invalid_tmux_context")
            path = parts[0]
            using_context = True
        else:
            name = self._config.socket_name if self._config.socket_name is not None else "default"
            if not TMUX_SOCKET_NAME_RE.fullmatch(name) or name in {".", ".."}:
                raise InvalidInputError("invalid tmux socket name", code="invalid_tmux_socket")
            path = safeio.resolve_named_tmux_socket_path(name, self._env, self._caller_cwd)
            policy = "tmux_named"
        _verify_socket(path, policy)
        binary = self._config.binary
        if binary is None:
            binary = safeio.resolve_executable_in_caller_path(
                "tmux", self._env.get("PATH"), self._caller_cwd
            )
        if binary is not None:
            _validate_binary_path(binary)
            safeio.reject_protected_path(os.path.realpath(binary))
        if binary is None or not safeio.is_executable_file(binary):
            raise _binary_unavailable()
        endpoint = _TmuxEndpoint(binary, path, policy)
        try:
            snapshot = self._launch_snapshot(endpoint) if launching else None
            if snapshot is None:
                identity = _server_identity(
                    self._rpc(endpoint, "display-message", "-p", _VERSIONED_IDENTITY_FORMAT),
                    versioned=True,
                )
                session_rows = None
                native_metadata = False
            else:
                identity, session_rows, native_metadata = snapshot
        except StateIOError as exc:
            if isinstance(exc, _TmuxControlTimeout) or exc.code != "server_disconnected":
                raise
            raise _server_unavailable() from None
        if identity is None or identity[1] != path:
            raise _server_unavailable()
        pid, _, version = identity
        active_session = (
            context_session
            if pid == context_pid and path == parts[0] and _SESSION_ID_RE.fullmatch(context_session)
            else None
        )
        server = _TmuxServer(endpoint, pid, version, active_session, session_rows, native_metadata)
        if expected_instance is not None and expected_instance != server.instance:
            raise ConflictOrDeniedError(
                "tmux pane belongs to a different server", code="pane_scope_mismatch"
            )
        if using_context and pid != context_pid:
            raise _server_unavailable("TMUX context server PID does not match")
        return server

    def _launch_snapshot(
        self, endpoint: _TmuxEndpoint
    ) -> tuple[tuple[int, str, str] | None, tuple[tuple[str, ...], ...], bool] | None:
        """Read identity and session selection inputs from the same tmux client."""
        args = ("list-sessions", "-F", _LAUNCH_SESSIONS_FORMAT)
        native = (
            tmux._query_metadata(endpoint, *args, timeout=self._rpc_timeout)
            if self._config.binary is None
            else None
        )
        if native is not None:
            # A PATH shim or another installed tmux client must handle its own commands.
            try:
                same_binary = os.path.samefile(endpoint.binary, f"/proc/{native[0]}/exe")
            except OSError:
                same_binary = False
            if not same_binary:
                native = None
        result = native[1] if native is not None else self._rpc(endpoint, *args)
        rows = [] if result.returncode else list(_rows(result.stdout, 6))
        if not rows:
            # Use the separate identity probe to classify an empty or unavailable session list.
            return None
        identity_fields = rows[0][:3]
        if any(row[:3] != identity_fields for row in rows[1:]):
            raise StateIOError("inconsistent tmux server identity", code="invalid_tmux_metadata")
        pid, version, path = identity_fields
        identity = _server_identity_fields(pid, path, version)
        if native is not None and identity is not None and identity[0] != native[0]:
            # A socket-activated server can inherit a listener from another process.
            return None
        return identity, tuple(tuple(row[3:]) for row in rows), native is not None

    def _rpc(
        self,
        endpoint: _TmuxEndpoint,
        *args: str,
        deadline: float | None = None,
        listing_identity: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        return tmux._run_rpc(
            endpoint,
            *args,
            timeout=self._rpc_timeout,
            deadline=deadline,
            env=self._env,
            cwd=self._caller_cwd,
            listing_identity=listing_identity,
        )

    def _checked_rpc(self, server: _TmuxServer, *args: str) -> str:
        return self._checked_reply(server, self._rpc(server.endpoint, *args))

    def _checked_reply(
        self,
        server: _TmuxServer,
        result: subprocess.CompletedProcess[str],
        *,
        deadline: float | None = None,
    ) -> str:
        if result.returncode:
            self._require_same_server(server, deadline=deadline)
            raise HostUnavailableError(
                "tmux command failed on the selected server", code="mux_command_failed"
            )
        return result.stdout

    def _server_cleanup_failure(
        self, server: _TmuxServer, *, deadline: float | None = None
    ) -> MuxCleanupFailure | None:
        try:
            result = self._rpc(
                server.endpoint, "display-message", "-p", _IDENTITY_FORMAT, deadline=deadline
            )
            identity = _server_identity(result)
        except tmux._TmuxStartupExpired:
            raise
        except _RPC_ERRORS:
            identity = None
        if identity is None:
            return MuxCleanupFailure.SERVER_UNREACHABLE
        if identity[:2] != (server.pid, server.endpoint.path):
            return MuxCleanupFailure.SERVER_REPLACED
        return None

    def _require_same_server(self, server: _TmuxServer, *, deadline: float | None = None) -> None:
        if self._server_cleanup_failure(server, deadline=deadline) is not None:
            raise StateIOError("tmux server disconnected", code="server_disconnected")

    def _verify_server_after_wait(self, server: _TmuxServer) -> None:
        if server.native_metadata:
            native = tmux._query_metadata(
                server.endpoint,
                "display-message",
                "-p",
                _IDENTITY_FORMAT,
                timeout=self._rpc_timeout,
            )
            if native is not None:
                peer_pid, result = native
                identity = _server_identity(result)
                if identity is not None and identity[0] == peer_pid:
                    if identity[:2] != (server.pid, server.endpoint.path):
                        raise StateIOError("tmux server disconnected", code="server_disconnected")
                    return
        self._require_same_server(server)

    def _sessions(self, server: _TmuxServer) -> Iterator[tuple[str, str, int]]:
        rows: Iterable[Sequence[str]] | None = server.launch_session_rows
        if rows is None:
            output = self._checked_rpc(server, "list-sessions", "-F", _SESSIONS_FORMAT)
            rows = _rows(output, 3)
        yield from _session_rows(rows)

    def _resolve_session(self, server: _TmuxServer) -> str:
        sessions = list(self._sessions(server))
        configured = self._config.session
        if configured is not None:
            if any(sid == configured for sid, _, _ in sessions):
                return configured
            matches = [sid for sid, name, _ in sessions if name == configured]
            if len(matches) == 1:
                return matches[0]
            raise HostUnavailableError(
                "configured tmux session is missing or ambiguous", code="mux_session_unavailable"
            )
        if server.active_session is not None:
            if any(sid == server.active_session for sid, _, _ in sessions):
                return server.active_session
            raise HostUnavailableError(
                "TMUX context session is unavailable", code="mux_session_unavailable"
            )
        if not sessions:
            raise HostUnavailableError(
                "no tmux session is available",
                code="no_mux_session",
                hint="start a session with tmux new-session",
            )
        if len(sessions) != 1:
            raise HostUnavailableError(
                "multiple tmux sessions are available",
                code="ambiguous_mux_session",
                hint="configure [mux.tmux].session",
            )
        return sessions[0][0]

    def status(self) -> MuxStatus:
        server = self._connect()
        version = self._checked_rpc(server, "-V").strip().removeprefix("tmux ")
        sessions = []
        panes = []
        session_output = self._status_listing(server, "list-sessions", "-F", _SESSIONS_FORMAT)
        for sid, name, windows in _session_rows(_rows(session_output, 3)):
            output = self._status_listing(
                server, "list-panes", "-s", "-t", sid, "-F", _PANE_SUMMARY_FORMAT
            )
            session_panes = [
                MuxPaneSummary(
                    self._pane_id(server, row_sid, wid, pane),
                    title or None,
                    cwd or None,
                    pane_active == "1" and window_active == "1",
                )
                for row_sid, wid, pane, title, cwd, pane_active, window_active in _rows(output, 7)
                if row_sid == sid
            ]
            sessions.append(MuxSessionSummary(sid, name, windows, len(session_panes)))
            panes.extend(session_panes)
        return MuxStatus(
            backend=self.backend,
            selection_source=self.selection_source,
            available=True,
            capabilities=self.capabilities,
            versions=MuxVersionInfo(
                cli_version=version or None, server_version=server.version or None
            ),
            server_instance=server.instance,
            socket_path=server.endpoint.path,
            transport_verified=True,
            sessions=tuple(sessions),
            panes=tuple(panes),
        )

    def _status_listing(self, server: _TmuxServer, *args: str) -> str:
        result, rows = self._verified_listing(server, *args)
        self._checked_reply(server, result)
        return rows

    def _verified_listing(
        self, server: _TmuxServer, *args: str
    ) -> tuple[subprocess.CompletedProcess[str], str]:
        result = self._rpc(server.endpoint, *args, listing_identity=True)
        header, _, rows = result.stdout.partition("\n")
        fields = next(_rows(header, 2), None)
        identity = _server_identity_fields(*fields, "") if fields else None
        if identity is None or identity[:2] != (server.pid, server.endpoint.path):
            raise StateIOError("tmux server disconnected", code="server_disconnected")
        return result, rows

    def _pane_id(self, server: _TmuxServer, session: str, window: str, pane: str) -> PaneId:
        if not _valid_pane_ids(session, window, pane):
            raise StateIOError("invalid tmux pane metadata", code="invalid_tmux_metadata")
        return PaneId(self.backend, server.instance, session, pane, window)

    def _pane_states(
        self, server: _TmuxServer, session: str | None
    ) -> Iterator[tuple[str, str, str, str]]:
        target = ("-s", "-t", session) if session is not None else ("-a",)
        result, rows = self._verified_listing(
            server, "list-panes", *target, "-F", _PANE_STATE_FORMAT
        )
        if result.returncode:
            if session is not None and result.stderr.strip() == f"can't find session: {session}":
                return
            raise StateIOError("unable to inspect tmux pane membership", code="server_disconnected")
        for sid, window, pane, dead in _rows(rows, 4):
            if not _valid_pane_ids(sid, window, pane) or dead not in {"0", "1"}:
                raise StateIOError("invalid tmux pane metadata", code="invalid_tmux_metadata")
            yield sid, window, pane, dead

    def _find_pane(self, server: _TmuxServer, pane_id: PaneId) -> tuple[str, str] | None:
        for sid, window, pane, dead in self._pane_states(server, pane_id.session):
            if sid == pane_id.session and pane == pane_id.native_id:
                return window, dead
        return None

    def _find_wait_pane(self, server: _TmuxServer, pane_id: PaneId) -> tuple[str, str] | None:
        live = self._find_pane(server, pane_id)
        if live is not None:
            return live
        # A session move leaves the pane ID and authenticated helper connection intact.
        return next(
            (
                (window, dead)
                for _, window, pane, dead in self._pane_states(server, None)
                if pane == pane_id.native_id
            ),
            None,
        )

    def _require_pane_scope(self, server: _TmuxServer, pane_id: PaneId, window: str | None) -> str:
        live = self._find_pane(server, pane_id)
        if live is not None:
            if window is None or live[0] == window:
                return live[0]
        elif not any(
            pane == pane_id.native_id for _, _, pane, _ in self._pane_states(server, None)
        ):
            raise HostUnavailableError("tmux pane no longer exists", code="mux_pane_unavailable")
        raise ConflictOrDeniedError(
            "tmux pane is outside its verified scope", code="pane_scope_mismatch"
        )

    def _require_pane(self, pane_id: PaneId) -> tuple[_TmuxServer, str]:
        if (
            pane_id.backend != self.backend
            or not isinstance(pane_id.server_instance, str)
            or not _valid_pane_ids(pane_id.session, pane_id.window_id, pane_id.native_id)
        ):
            raise ConflictOrDeniedError(
                "tmux pane is outside its verified scope", code="pane_scope_mismatch"
            )
        server = self._connect(expected_instance=pane_id.server_instance)
        window = self._require_pane_scope(server, pane_id, pane_id.window_id)
        self._require_same_server(server)
        return server, window

    def _guarded_pane_command(
        self,
        server: _TmuxServer,
        pane_id: PaneId,
        window: str,
        command: str,
        *,
        deadline: float | None = None,
    ) -> subprocess.CompletedProcess[str]:
        # tmux evaluates the guard and queues the scoped commands on the same
        # connection. Include the session link even when a window has a global ID.
        pane_target = f"{pane_id.session}:{window}.{pane_id.native_id}"
        identity = tmux._server_matches(server.pid, server.endpoint.path)
        session_match = f"#{{==:#{{session_id}},{pane_id.session}}}"
        window_match = f"#{{==:#{{window_id}},{window}}}"
        pane_match = f"#{{==:#{{pane_id}},{pane_id.native_id}}}"
        scope = f"#{{&&:{session_match},#{{&&:{window_match},{pane_match}}}}}"
        args = (
            "if-shell",
            "-F",
            "-t",
            pane_target,
            f"#{{&&:{identity},{scope}}}",
            command,
            f"display-message -p {_PANE_SCOPE_CHANGED}",
        )
        try:
            return self._rpc(server.endpoint, *args, deadline=deadline)
        except _TmuxControlTimeout as exc:
            if not exc.startup_limited:
                raise
            # Only the startup budget elapsed. Cleanup verifies the original server.
            raise tmux._TmuxStartupExpired() from None

    def _guarded_pane_mutation(
        self, server: _TmuxServer, pane_id: PaneId, window: str, *, focus: bool
    ) -> subprocess.CompletedProcess[str]:
        window_target = f"{pane_id.session}:{window}"
        pane_target = f"{window_target}.{pane_id.native_id}"
        command = (
            f"select-window -t '{window_target}' ; select-pane -t '{pane_target}'"
            if focus
            else f"kill-pane -t '{pane_target}'"
        )
        return self._guarded_pane_command(server, pane_id, window, command)

    def _set_pane_title(
        self, server: _TmuxServer, pane_id: PaneId, title: str, *, deadline: float
    ) -> None:
        window = pane_id.window_id
        assert window is not None
        target = f"{pane_id.session}:{window}.{pane_id.native_id}"
        literal_title = tmux._quote_command_argument(title.replace("#", "##"))
        result = self._guarded_pane_command(
            server,
            pane_id,
            window,
            f"select-pane -t '{target}' -T {literal_title}",
            deadline=deadline,
        )
        if result.returncode or result.stdout:
            # The launch failure path checks identity with a fresh cleanup budget.
            raise StateIOError("tmux could not confirm the pane title", code="indeterminate")

    def _mutate_pane(self, pane_id: PaneId, *, focus: bool) -> None:
        server, window = self._require_pane(pane_id)
        result = self._guarded_pane_mutation(server, pane_id, window, focus=focus)
        if result.returncode or _PANE_SCOPE_CHANGED in result.stdout.splitlines():
            self._require_same_server(server)
            self._require_pane_scope(server, pane_id, window)
            raise HostUnavailableError(
                "tmux command failed on the selected server", code="mux_command_failed"
            )

    def focus(self, pane_id: PaneId) -> None:
        self._mutate_pane(pane_id, focus=True)

    def close(self, pane_id: PaneId) -> None:
        self._mutate_pane(pane_id, focus=False)

    def _cleanup_scope(self, server: _TmuxServer, pane_id: PaneId) -> MuxCleanupFailure | None:
        failure = self._server_cleanup_failure(server)
        if failure is not None:
            return failure
        try:
            locations = {
                (session, window)
                for session, window, pane, _ in self._pane_states(server, None)
                if pane == pane_id.native_id
            }
        except _RPC_ERRORS:
            return self._server_cleanup_failure(server) or MuxCleanupFailure.SCOPE_UNVERIFIED
        failure = self._server_cleanup_failure(server)
        if failure is not None:
            return failure
        if (pane_id.session, pane_id.window_id) in locations:
            return MuxCleanupFailure.PANE_REMAINS
        return MuxCleanupFailure.SCOPE_CHANGED if locations else None

    def _cleanup_pane(self, server: _TmuxServer, pane_id: PaneId) -> MuxCleanupFailure | None:
        window = pane_id.window_id
        assert window is not None
        for _ in range(2):
            scope = self._cleanup_scope(server, pane_id)
            if scope is not MuxCleanupFailure.PANE_REMAINS:
                return scope
            try:
                result = self._guarded_pane_mutation(server, pane_id, window, focus=False)
                if result.returncode == 0 and not result.stdout.strip():
                    return None
            except _RPC_ERRORS:
                pass
        return self._cleanup_scope(server, pane_id)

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
        pane, _ = self._launch(
            argv,
            cwd,
            target_mode=MuxTargetMode.PANE,
            split=split,
            size=size,
            title=title,
            focus=focus,
            wait=False,
            env=env,
            scrub_env_names=scrub_env_names,
        )
        assert pane is not None
        return pane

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
        pane, _ = self._launch(
            argv,
            cwd,
            target_mode=MuxTargetMode.WINDOW,
            title=title,
            focus=focus,
            wait=False,
            env=env,
            scrub_env_names=scrub_env_names,
        )
        assert pane is not None
        return pane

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
        if not wait:
            return self._open_target(
                argv,
                cwd,
                target_mode=target_mode,
                split=split,
                size=size,
                title=title,
                focus=focus,
                env=env,
                scrub_env_names=scrub_env_names,
            ), None
        return self._launch(
            argv,
            cwd,
            target_mode=target_mode,
            split=split,
            size=size,
            title=title,
            focus=focus,
            wait=True,
            env=env,
            scrub_env_names=scrub_env_names,
        )

    def _launch(
        self,
        argv: Sequence[str],
        cwd: str | Path,
        *,
        target_mode: MuxTargetMode,
        split: MuxSplitDirection = MuxSplitDirection.RIGHT,
        size: int = 50,
        title: str | None,
        focus: bool,
        wait: bool,
        env: Mapping[str, str] | None,
        scrub_env_names: Sequence[str],
    ) -> tuple[PaneId | None, VisibleRunOutcome | None]:
        validate_mux_title(title)
        if target_mode not in MuxTargetMode:
            raise InvalidInputError("invalid mux target mode", code="invalid_mux_target_mode")
        if target_mode == MuxTargetMode.PANE and (
            split not in MuxSplitDirection or type(size) is not int or size not in SPLIT_SIZE_RANGE
        ):
            raise InvalidInputError("invalid mux split direction or size", code="invalid_mux_split")
        if (
            isinstance(argv, str)
            or not argv
            or not argv[0]
            or any(not isinstance(arg, str) or "\0" in arg for arg in argv)
        ):
            raise InvalidInputError(
                "mux requires a non-empty literal argv", code="invalid_mux_argv"
            )
        self.last_exec_peer_pid = None
        child_env = exec_helper.build_child_launch_env(
            self._env if env is None else env, scrub_env_names=scrub_env_names
        )
        with exec_helper.open_launch_cwd(cwd) as pinned, ExitStack() as stack:
            executable = resolve_launch_executable(
                argv[0],
                cwd=pinned.path,
                path_value=child_env.get("PATH"),
                caller_cwd=self._caller_cwd,
            )
            server = self._connect(launching=True)
            session_id = self._resolve_session(server)
            exec_dir, dir_fd = stack.enter_context(safeio.open_runtime_subdir(self._env, "exec"))
            session = stack.enter_context(
                exec_helper.ExecSession(exec_dir, launcher_wrapper=self._launcher_wrapper)
            )
            if wait:
                completion = CompletionFile(dir_fd, session)
                stack.callback(completion.remove)
                stack.callback(session.close_completion)
            else:
                completion = None
            if len(session.launcher_argv) < 2:
                raise StateIOError(
                    "tmux requires a multi-argument exec launcher", code="exec_launcher_error"
                )
            envelope = exec_helper.ExecEnvelope(
                schema_version=1,
                invocation_id=session.invocation_id,
                cwd=pinned.path,
                cwd_dev=pinned.dev,
                cwd_ino=pinned.ino,
                argv=(executable, *argv[1:]),
                env=child_env,
                scrub_env_names=tuple(scrub_env_names),
                mode="wait_supervised" if wait else "detached_supervised",
                status_dir=str(exec_dir) if wait else None,
                status_basename=session.status_basename if wait else None,
                notify_completion=wait,
            )
            deadline = time.monotonic() + self._startup_timeout
            pane_id = self._create_pane(
                server,
                session_id,
                envelope.cwd,
                session.launcher_argv,
                target_mode=target_mode,
                split=split,
                size=size,
                title=title,
                focus=focus,
                deadline=deadline,
            )

            reply = None
            disconnected = False
            try:
                if title is not None and target_mode == MuxTargetMode.PANE:
                    self._set_pane_title(server, pane_id, title, deadline=deadline)
                if time.monotonic() < deadline:
                    reply, _ = session.handshake(envelope, deadline=deadline, cwd_fd=pinned.fd)
            except _RPC_ERRORS as exc:
                if exc.code == "exec_provenance_mismatch":
                    with suppress(OSError):
                        session.close()
                    cleanup = self._cleanup_pane(server, pane_id)
                    if cleanup is not None:
                        exc.hint = cleanup.message
                    raise
                disconnected = exc.code == "server_disconnected"
            finally:
                self.last_exec_peer_pid = session.peer_pid

            if reply is None or reply.status != "spawned":
                cleanup = self._cleanup_pane(server, pane_id)
                if reply is not None and reply.status == "spawn_failed":
                    if not wait:
                        raise HostUnavailableError(
                            "target executable failed to start",
                            code="spawn_failed",
                            hint=cleanup.message if cleanup is not None else None,
                        )
                    return pane_id, VisibleRunOutcome(
                        VisibleRunStatus.SPAWN_FAILED,
                        pane_id,
                        error_code="spawn_failed",
                        error_errno=reply.errno,
                        cleanup_failure=cleanup,
                    )
                failure = (
                    VisibleRunStatus.SERVER_DISCONNECTED
                    if disconnected
                    or cleanup
                    in (MuxCleanupFailure.SERVER_REPLACED, MuxCleanupFailure.SERVER_UNREACHABLE)
                    else VisibleRunStatus.INDETERMINATE
                )
                if not wait:
                    raise StateIOError(
                        "tmux launch could not be verified",
                        code=failure.value,
                        hint=cleanup.message if cleanup is not None else None,
                    )
                return pane_id, replace(self._failure(failure, pane_id), cleanup_failure=cleanup)

            if not wait:
                return pane_id, None
            assert completion is not None
            return pane_id, self._wait_for_completion(server, pane_id, completion)

    def _create_pane(
        self,
        server: _TmuxServer,
        session: str,
        cwd: str,
        launcher: Sequence[str],
        *,
        target_mode: MuxTargetMode,
        split: MuxSplitDirection,
        size: int,
        title: str | None,
        focus: bool,
        deadline: float,
    ) -> PaneId:
        detached = [] if focus else ["-d"]
        if target_mode == MuxTargetMode.WINDOW:
            command = ["new-window", "-t", session, *detached]
            if title is not None:
                command.extend(("-n", title.replace("#", "##")))
        else:
            command = [
                "split-window",
                "-t",
                session,
                *detached,
                *_SPLIT_FLAGS[split],
                "-l",
                f"{size}%",
            ]
        command.extend(("-c", cwd.replace("#", "##"), "-P", "-F", _PANE_FORMAT, "--", *launcher))
        guarded = (
            tmux._guarded_launch(server.pid, server.endpoint.path, session, command)
            if server.launch_session_rows is not None
            and _GUARDED_LAUNCH_VERSION_RE.fullmatch(server.version)
            else None
        )
        if guarded is None:
            raise HostUnavailableError(
                "tmux could not establish a guarded launch", code="tmux_launch_unavailable"
            )
        try:
            reply = (
                tmux._launch_via_socket(
                    server.endpoint,
                    guarded,
                    server_pid=server.pid,
                    timeout=self._rpc_timeout,
                    deadline=deadline,
                )
                if server.native_metadata
                else None
            )
            if reply is None:
                reply = self._rpc(server.endpoint, *guarded, deadline=deadline)
        except _TmuxControlTimeout as exc:
            if not exc.startup_limited:
                raise
            # Creation may have succeeded. Without a confirmed pane ID we can
            # check the original server, but cannot retry or target a cleanup.
            self._require_same_server(server)
            raise tmux._TmuxStartupExpired() from None
        output = self._checked_reply(server, reply, deadline=deadline)
        if output.rstrip("\n") == tmux._LAUNCH_SERVER_CHANGED:
            raise StateIOError("tmux server disconnected", code="server_disconnected")
        rows = list(_rows(output, 3))
        if len(rows) != 1 or rows[0][0] != session:
            raise StateIOError(
                "tmux did not confirm the created pane scope", code="invalid_tmux_metadata"
            )
        # Retain confirmed scope for cleanup even when the create reply arrives late.
        return self._pane_id(server, *rows[0])

    @staticmethod
    def _failure(status: VisibleRunStatus, pane_id: PaneId | None) -> VisibleRunOutcome:
        return VisibleRunOutcome(status, pane_id, error_code=status.value)

    def _wait_for_completion(
        self,
        server: _TmuxServer,
        pane_id: PaneId,
        record_file: CompletionFile,
    ) -> VisibleRunOutcome:
        session = record_file.session
        completion = session.completion_socket
        assert completion is not None
        try:
            completion.settimeout(min(self._monitor_interval, 3600.0))
            while True:
                try:
                    if session.receive_publication():
                        continue
                except TimeoutError:
                    self._require_same_server(server)
                    # The record is visible before its directory sync finishes.
                    # A live helper still owns the pane and completion socket.
                    live = self._find_wait_pane(server, pane_id)
                    if live is not None and live[1] == "0":
                        continue
                except ConnectionResetError:
                    # A peer that dies with unread data can reset the stream.
                    # As with EOF, server and record checks decide the outcome.
                    pass
                break
            self._verify_server_after_wait(server)
            try:
                record = record_file.read()
            except FileNotFoundError:
                if session.publication_reported():
                    return self._failure(VisibleRunStatus.INDETERMINATE, pane_id)
                live = self._find_wait_pane(server, pane_id)
                return self._failure(
                    VisibleRunStatus.CLOSED_EXTERNALLY
                    if live is None
                    else VisibleRunStatus.INDETERMINATE,
                    pane_id,
                )
            except (InvalidInputError, PathError, StateIOError):
                return self._failure(VisibleRunStatus.INDETERMINATE, pane_id)
            if record.outcome == "exited":
                return VisibleRunOutcome(
                    VisibleRunStatus.EXITED, pane_id, exit_code=record.exit_code
                )
            return VisibleRunOutcome(VisibleRunStatus.SIGNALED, pane_id, signal=record.signal)
        except _RPC_ERRORS:
            return self._failure(VisibleRunStatus.SERVER_DISCONNECTED, pane_id)
        except OSError:
            return self._failure(VisibleRunStatus.INDETERMINATE, pane_id)
