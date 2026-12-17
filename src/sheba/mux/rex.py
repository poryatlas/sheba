"""Adapter for the rex terminal multiplexer."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from contextlib import ExitStack, suppress
from dataclasses import dataclass, field, replace
from pathlib import Path

from sheba import safeio
from sheba._process import waitable_children
from sheba.mux import exec_helper
from sheba.mux._exec_parent import CompletionFile as _CompletionFile
from sheba.mux._exec_parent import resolve_launch_executable
from sheba.mux._rex_control import RexControl, RexMethodError
from sheba.mux._rex_control import (
    invalid_metadata as _invalid_metadata,
)
from sheba.mux._rex_control import (
    json_object as _json_object,
)
from sheba.mux._rex_control import (
    server_unavailable as _server_unavailable,
)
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
from sheba.types import (
    SPLIT_SIZE_RANGE,
    ConflictOrDeniedError,
    HostUnavailableError,
    InvalidInputError,
    MuxBackendId,
    MuxSelectionSource,
    MuxSplitDirection,
    MuxTargetMode,
    PathError,
    RexBackendConfig,
    ShebaError,
    StateIOError,
    VisibleRunStatus,
)

__all__ = ("RexAdapter",)

# Rex do uses the selected CLI's control connection for every rex.call.
_CLI_MUTATION = """\
local args = rex.args
local server = rex.call("server.status")
if not server then return {error = "command_failed"} end
if type(server.instance_id) ~= "string" or type(server.listeners) ~= "table" then
  return {error = "invalid_metadata"}
end
if server.instance_id ~= args.instance_id then return {error = "scope_mismatch"} end
local admitted = false
for _, listener in ipairs(server.listeners) do
  if listener.endpoint == args.endpoint and listener.transport == "unix"
      and listener.admission == "peer_credentials" then
    admitted = true
    break
  end
end
if not admitted then return {error = "invalid_metadata"} end

local request = args.request
local attached = rex.call("session.attach_all", {event_scope = "session"})
if not attached then return {error = "command_failed"} end
local found = false
for _, session in ipairs(attached.sessions or {}) do
  if session.session_id == request.session_id then
    found = true
    break
  end
end
if not found then return {error = "command_failed"} end

local block_id = request.block_id or request.anchor_id
if block_id then
  local description = rex.call("session.describe_block", {
    session_id = request.session_id, block_id = block_id
  })
  if not description then return {error = "command_failed"} end
  local block = description.block
  if not block or block.block_id ~= block_id
      or (description.session_id and description.session_id ~= request.session_id)
      or (args.window_id and block.window_id ~= args.window_id) then
    return {error = "scope_mismatch"}
  end
end

local result = rex.call(args.method, request)
if not result then return {error = "command_failed"} end
-- new_split omits the window ID. Look it up on the connection that created the block.
if args.method == "session.new_split" and type(result.block_ids) == "table"
    and #result.block_ids == 1 then
  local description = rex.call("session.describe_block", {
    session_id = request.session_id, block_id = result.block_ids[1]
  })
  if description and description.block and description.block.block_id == result.block_ids[1] then
    result.window_id = description.block.window_id
  end
end
return {result = result}
"""


def _unverified_context() -> HostUnavailableError:
    return HostUnavailableError(
        "cannot verify the active Rex block on the default local socket",
        code="rex_context_socket_unverified",
        hint="Set REX_SERVER or configure [mux.rex].socket for the active server.",
    )


def _binary_unavailable() -> HostUnavailableError:
    return HostUnavailableError(
        "rex executable is unavailable",
        code="rex_unavailable",
        hint="Install Rex on the caller's PATH or configure [mux.rex].binary.",
    )


def _scope_mismatch() -> ConflictOrDeniedError:
    return ConflictOrDeniedError("rex pane scope does not match", code="pane_scope_mismatch")


def _native_id(value: object, kind: str) -> str | None:
    prefix = f"{kind}:"
    if (
        isinstance(value, str)
        and value.startswith(prefix)
        and len(value) > len(prefix)
        and value.isprintable()
    ):
        return value
    return None


def _metadata_rows(
    payload: dict[str, object], key: str, *, optional: bool = False
) -> list[dict[str, object]]:
    rows = payload.get(key)
    if optional and rows is None:
        return []
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise _invalid_metadata()
    return rows


def _required_version(payload: dict[str, object]) -> tuple[str, int]:
    version = payload.get("rex_version")
    revision = payload.get("api_revision")
    if not isinstance(version, str) or not version or type(revision) is not int:
        raise _invalid_metadata()
    return safeio.redact_host_version(version), revision


@dataclass(frozen=True)
class _WaitTarget:
    instance: str
    socket_path: str


@dataclass
class _RexClient:
    binary: str
    socket_path: str
    socket_identity: tuple[int, int]
    timeout_seconds: float
    env: Mapping[str, str]
    cwd: str
    _native: bool = field(default=False, init=False)
    _control: RexControl | None = field(default=None, init=False)
    _read_socket_path: str | None = field(default=None, init=False)

    def _verify_socket(self) -> None:
        socket_info = safeio.verify_local_unix_socket(self.socket_path, policy="rex")
        if (socket_info.st_dev, socket_info.st_ino) != self.socket_identity:
            raise _server_unavailable()

    def _connect_control(self, *, deadline: float | None = None) -> RexControl | None:
        return RexControl.connect(
            self.socket_path, self.timeout_seconds, self._verify_socket, deadline=deadline
        )

    def negotiate_control(self) -> None:
        self._control = self._connect_control()
        self._native = self._control is not None

    def close_control(self) -> None:
        if self._control is not None:
            self._control.close()
            self._control = None

    def _request(
        self, method: str, payload: dict[str, object], *, deadline: float | None = None
    ) -> dict[str, object]:
        budget = time.monotonic() + self.timeout_seconds
        deadline = budget if deadline is None else min(deadline, budget)
        self._verify_socket()
        if self._control is None:
            self._control = self._connect_control(deadline=deadline)
            if self._control is None:
                raise _server_unavailable()
        return self._control.request(method, payload, deadline=deadline)

    def _attach_all(self, *, deadline: float | None = None) -> dict[str, object]:
        result = self._request("session.attach_all", {"event_scope": "session"}, deadline=deadline)
        assert self._control is not None
        self._control.attached_all = True
        return result

    def pin_wait_socket(self, stack: ExitStack, instance: str) -> _WaitTarget:
        """Give the streaming client a stable name for the admitted listener."""
        return _WaitTarget(instance, self._read_socket_path or self._pin_socket(stack, wait=True))

    def pin_read_socket(self, stack: ExitStack, *, wait: bool = False) -> None:
        self._read_socket_path = self._pin_socket(stack, wait=wait)

    def _pin_socket(self, stack: ExitStack, *, wait: bool) -> str:
        unavailable = (
            HostUnavailableError(
                "rex wait requires a stable reference to the selected Unix socket",
                code="rex_wait_unavailable",
                hint="Check access to the socket through procfs on Linux or file IDs on macOS.",
            )
            if wait
            else _server_unavailable()
        )
        try:
            if sys.platform.startswith("linux"):
                # Keep the descriptor in Sheba across selected CLI wrappers.
                fd = os.open(self.socket_path, os.O_PATH | os.O_NOFOLLOW)
                stack.callback(os.close, fd)
                path = f"/proc/{os.getpid()}/fd/{fd}"
            elif sys.platform == "darwin":
                device, inode = self.socket_identity
                path = f"/.vol/{device}/{inode}"
            else:
                raise unavailable
            info = os.stat(path)
        except OSError:
            raise unavailable from None
        if (info.st_dev, info.st_ino) != self.socket_identity:
            raise unavailable
        return path

    def call(
        self, *args: str, streaming: _WaitTarget | None = None, deadline: float | None = None
    ) -> subprocess.CompletedProcess[bytes]:
        self._verify_socket()
        timeout = self.timeout_seconds
        if deadline is not None:
            timeout = min(timeout, deadline - time.monotonic())
            if timeout <= 0:
                raise _server_unavailable()
        # The mutation script authenticates its own connection using the logical endpoint.
        # Read-only CLI commands have no such guard, so route them to the pinned listener.
        pinned_read = self._read_socket_path if args[0] != "do" else None
        socket_path = pinned_read or self.socket_path
        if streaming is not None:
            socket_path = streaming.socket_path
        command = [
            self.binary,
            "--autostart=false",
            "-S",
            f"unix://{socket_path}",
            "--timeout",
            f"{self.timeout_seconds}s",
            *args,
        ]
        try:
            with waitable_children():
                if streaming is not None:
                    return self._stream_wait(command, streaming.instance)
                result = subprocess.run(
                    command,
                    cwd=self.cwd,
                    env=self.env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=timeout,
                    check=False,
                )
                if pinned_read is not None:
                    self._verify_socket()
                return result
        except OSError:
            raise _binary_unavailable() from None
        except subprocess.TimeoutExpired:
            raise _server_unavailable() from None

    def _stream_wait(self, command: list[str], instance: str) -> subprocess.CompletedProcess[bytes]:
        with subprocess.Popen(
            command,
            cwd=self.cwd,
            env=self.env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        ) as waiter:
            try:
                while True:
                    try:
                        stdout, stderr = waiter.communicate(timeout=0.25)
                        return subprocess.CompletedProcess(
                            command, waiter.returncode, stdout, stderr
                        )
                    except subprocess.TimeoutExpired:
                        if not self.same_server(instance):
                            raise StateIOError(
                                "rex server disconnected", code="server_disconnected"
                            ) from None
            finally:
                if waiter.returncode is None:
                    # A selected wrapper may be waiting for its own rex process.
                    # Signal only this waiter's private group, then reap the leader.
                    with suppress(ProcessLookupError):
                        os.killpg(waiter.pid, signal.SIGKILL)

    def query(self, *args: str, deadline: float | None = None) -> dict[str, object]:
        reply = self.call(*args, "--json", deadline=deadline)
        if reply.returncode != 0:
            raise _server_unavailable()
        return _json_object(reply.stdout)

    def _cli_mutate(
        self,
        method: str,
        payload: dict[str, object],
        instance: str,
        *,
        failure: HostUnavailableError,
        window_id: str | None = None,
        deadline: float | None = None,
    ) -> dict[str, object]:
        args = {
            "instance_id": instance,
            "endpoint": f"unix://{self.socket_path}",
            "method": method,
            "request": payload,
        }
        if window_id is not None:
            args["window_id"] = window_id
        reply = self.call(
            "do", "-e", _CLI_MUTATION, "--args", json.dumps(args), "--json", deadline=deadline
        )
        if reply.returncode != 0:
            raise failure
        response = _json_object(reply.stdout)
        if response.get("error") == "scope_mismatch":
            raise _scope_mismatch()
        if response.get("error") == "command_failed":
            raise failure
        result = response.get("result")
        if "error" in response or not isinstance(result, dict):
            raise _invalid_metadata()
        return result

    def server_status(self, *, deadline: float | None = None) -> tuple[str, dict[str, object]]:
        payload = (
            self._request("server.status", {}, deadline=deadline)
            if self._native
            else self.query("server", "status", deadline=deadline)
        )
        instance = payload.get("instance_id")
        if not isinstance(instance, str) or not instance:
            raise _invalid_metadata()
        for listener in _metadata_rows(payload, "listeners"):
            if (
                listener.get("transport") == "unix"
                and listener.get("admission") == "peer_credentials"
                and listener.get("endpoint") == f"unix://{self.socket_path}"
            ):
                return instance, payload
        raise _invalid_metadata()

    def same_server(self, instance: str) -> bool:
        # A lost control stream can leave the original server and its block alive.
        # Verify identity on a fresh peer before authorizing an outcome or cleanup.
        self.close_control()
        try:
            current, _ = self.server_status()
        except ShebaError:
            return False
        return current == instance

    def sessions(self, *, deadline: float | None = None) -> dict[str, str | None]:
        sessions = {}
        payload = (
            self._attach_all(deadline=deadline)
            if self._native
            else self.query("ls", deadline=deadline)
        )
        for row in _metadata_rows(payload, "sessions", optional=self._native):
            session = _native_id(row.get("session_id"), "session")
            if session is None or session in sessions:
                raise _invalid_metadata()
            label = row.get("label")
            sessions[session] = label if isinstance(label, str) else None
        return sessions

    def blocks(
        self, session: str, *, deadline: float | None = None
    ) -> dict[str, dict[str, object]]:
        blocks = {}
        payload = (
            self._request("session.list_blocks", {"session_id": session}, deadline=deadline)
            if self._native
            else self.query("block", "ls", "-s", session, deadline=deadline)
        )
        for row in _metadata_rows(payload, "blocks", optional=self._native):
            block = _native_id(row.get("block_id"), "block")
            if block is None or block in blocks or row.get("session_id", session) != session:
                raise _invalid_metadata()
            blocks[block] = row
        return blocks

    def inspect_block(
        self, pane: PaneId, *, deadline: float | None = None
    ) -> dict[str, object] | None:
        if self._native:
            try:
                if self._control is None or not self._control.attached_all:
                    self._attach_all(deadline=deadline)
                payload = self._request(
                    "session.describe_block",
                    {"session_id": pane.session, "block_id": pane.native_id},
                    deadline=deadline,
                )
            except RexMethodError:
                return None
            # The API scopes the result via the request's session, without echoing it.
            session = payload.get("session_id", pane.session)
        else:
            reply = self.call(
                "block", "inspect", "-s", pane.session, pane.native_id, "--json", deadline=deadline
            )
            if reply.returncode != 0:
                return None
            payload = _json_object(reply.stdout)
            session = payload.get("session_id")
        block = payload.get("block")
        if (
            session == pane.session
            and isinstance(block, dict)
            and block.get("block_id") == pane.native_id
            and (pane.window_id is None or block.get("window_id") == pane.window_id)
        ):
            return block
        return None

    def create_block(
        self,
        session: str,
        cwd: str,
        launcher: Sequence[str],
        *,
        instance: str,
        anchor_id: str | None,
        target_mode: MuxTargetMode,
        split: MuxSplitDirection,
        size: int,
        title: str | None,
        focus: bool,
        wait: bool,
        deadline: float,
    ) -> dict[str, object]:
        options: dict[str, object] = {
            "shell": "none",
            "login": False,
            "command": list(launcher),
            "cwd": cwd,
        }
        if wait:
            options["exit"] = {"on_completion": False}
        block: dict[str, object] = {
            "flavor": "com.superlogical.terminal.shell",
            "options": options,
        }
        if title is not None:
            block["label"] = title
        payload: dict[str, object] = {
            "session_id": session,
            "layout": {"block": block},
            "focus": focus,
        }
        method = "session.new_window"
        if target_mode == MuxTargetMode.PANE:
            before = split in (MuxSplitDirection.LEFT, MuxSplitDirection.ABOVE)
            horizontal = split in (MuxSplitDirection.LEFT, MuxSplitDirection.RIGHT)
            method = "session.new_split"
            if anchor_id is not None:
                payload["anchor_id"] = anchor_id
            payload.update(
                direction="horizontal" if horizontal else "vertical",
                side="before" if before else "after",
                ratio=(size if before else 100 - size) / 100,
            )
        if self._native:
            return self._request(method, payload, deadline=deadline)
        try:
            return self._cli_mutate(
                method, payload, instance, failure=_server_unavailable(), deadline=deadline
            )
        except ConflictOrDeniedError:
            raise _server_unavailable() from None

    def cli_pane_mutation(
        self,
        method: str,
        pane: PaneId,
        *,
        failure: HostUnavailableError,
        deadline: float | None = None,
    ) -> None:
        self._cli_mutate(
            method,
            {"session_id": pane.session, "block_id": pane.native_id},
            pane.server_instance,
            window_id=pane.window_id,
            failure=failure,
            deadline=deadline,
        )

    def close_owned_block(self, pane: PaneId, *, deadline: float | None = None) -> None:
        if self._native:
            self._request(
                "block.close",
                {"session_id": pane.session, "block_id": pane.native_id},
                deadline=deadline,
            )
        else:
            self.cli_pane_mutation(
                "block.close",
                pane,
                failure=HostUnavailableError("rex block close failed", code="mux_command_failed"),
                deadline=deadline,
            )

    def _cleanup_server_failure(
        self, instance: str, *, deadline: float
    ) -> MuxCleanupFailure | None:
        try:
            current, _ = self.server_status(deadline=deadline)
        except ShebaError:
            return MuxCleanupFailure.SERVER_UNREACHABLE
        if current != instance:
            return MuxCleanupFailure.SERVER_REPLACED
        return None

    def _fresh_cleanup_scope(self, pane: PaneId) -> MuxCleanupFailure | None:
        """Reverify ownership on a fresh peer and classify absence separately from failure."""
        self.close_control()
        deadline = time.monotonic() + self.timeout_seconds
        failure = self._cleanup_server_failure(pane.server_instance, deadline=deadline)
        if failure is not None:
            return failure
        try:
            if self.inspect_block(pane, deadline=deadline) is not None:
                if not self._native:
                    failure = self._cleanup_server_failure(pane.server_instance, deadline=deadline)
                return failure or MuxCleanupFailure.PANE_REMAINS
            # A failed or mismatched describe alone cannot prove that the block is gone.
            for session in self.sessions(deadline=deadline):
                block = self.blocks(session, deadline=deadline).get(pane.native_id)
                if block is None:
                    continue
                if session != pane.session or (
                    pane.window_id is not None and block.get("window_id") != pane.window_id
                ):
                    return MuxCleanupFailure.SCOPE_CHANGED
                return MuxCleanupFailure.SCOPE_UNVERIFIED
        except ShebaError:
            return MuxCleanupFailure.SCOPE_UNVERIFIED
        # Reconfirm the original instance after the separately connected CLI listing.
        if not self._native:
            return self._cleanup_server_failure(pane.server_instance, deadline=deadline)
        return None

    def cleanup_verified_block(self, pane: PaneId) -> MuxCleanupFailure | None:
        """Close a verified block with at most one retry after a failed close."""
        try:
            self.close_owned_block(pane)
            return None
        except ShebaError:
            pass
        scope = self._fresh_cleanup_scope(pane)
        if scope is not MuxCleanupFailure.PANE_REMAINS:
            return scope
        try:
            self.close_owned_block(pane)
        except ShebaError:
            return self._fresh_cleanup_scope(pane)
        return None


_INVALID_COMPLETION = (InvalidInputError, PathError, StateIOError, RecursionError)


class RexAdapter(MuxAdapter):
    """Run commands through a verified local Rex server using the trusted launcher."""

    backend = MuxBackendId.REX
    capabilities = MuxCapabilities(wait_exit_code=True, structured_capture=True, remote_server=True)

    def __init__(
        self,
        *,
        config: RexBackendConfig | None = None,
        env: Mapping[str, str] | None = None,
        selection_source: MuxSelectionSource = MuxSelectionSource.DEFAULT,
        startup_timeout: float | None = None,
        caller_cwd: str | Path | None = None,
        launcher_wrapper: Callable[[Sequence[str]], list[str]] | None = None,
        editor_binary: str | None = None,
    ) -> None:
        self._config = RexBackendConfig() if config is None else config
        self._env = dict(os.environ if env is None else env)
        self._selection_source = selection_source
        self._startup_timeout = (
            float(self._config.timeout_seconds) if startup_timeout is None else startup_timeout
        )
        if not 0 < self._startup_timeout < float("inf"):
            raise InvalidInputError("rex startup timeout must be positive and finite")
        self._caller_cwd = os.path.abspath(os.getcwd() if caller_cwd is None else caller_cwd)
        self._launcher_wrapper = launcher_wrapper
        self._editor_binary = editor_binary
        self.last_exec_peer_pid: int | None = None

    def _socket_selector(self) -> str:
        selector = self._config.socket
        if selector is None:
            selector = self._env.get("REX_SERVER")
        if selector is None:
            runtime_dir = self._env.get("XDG_RUNTIME_DIR")
            if not runtime_dir:
                raise _server_unavailable()
            selector = os.path.join(runtime_dir, "rex", "server.sock")
        return safeio.normalize_local_unix_socket_path(selector, allow_unix_url=True)

    @property
    def _requires_context(self) -> bool:
        return (
            bool(self._env.get("REX_BLOCK"))
            and self._config.socket is None
            and "REX_SERVER" not in self._env
        )

    def _connect(
        self,
        *,
        control_stack: ExitStack | None = None,
        read_stack: ExitStack | None = None,
        wait: bool = False,
    ) -> tuple[_RexClient, str, dict[str, object]]:
        binary = safeio.resolve_executable_in_caller_path(
            self._config.binary or "rex",
            self._env.get("PATH"),
            self._caller_cwd,
            screen_protected=True,
        )
        if binary is None or not os.path.isabs(binary):
            raise _binary_unavailable()
        try:
            socket_path = self._socket_selector()
            try:
                info = safeio.verify_local_unix_socket(socket_path, policy="rex")
            except HostUnavailableError:
                raise _server_unavailable() from None
            client = _RexClient(
                binary,
                socket_path,
                (info.st_dev, info.st_ino),
                self._config.timeout_seconds,
                self._env,
                self._caller_cwd,
            )
            if (
                control_stack is not None
                and self._config.binary is None
                and (sys.platform.startswith("linux") or sys.platform == "darwin")
            ):
                control_stack.callback(client.close_control)
                client.negotiate_control()
            pins = read_stack if read_stack is not None else control_stack
            if not client._native and pins is not None:
                # Bind all CLI evidence to the same listener, starting with server.status.
                client.pin_read_socket(pins, wait=wait)
            instance, metadata = client.server_status()
        except (HostUnavailableError, StateIOError):
            if self._requires_context:
                raise _unverified_context() from None
            raise
        return client, instance, metadata

    def _session_state(
        self, client: _RexClient, *, list_blocks: bool = False
    ) -> tuple[dict[str, str | None], dict[str, dict[str, dict[str, object]]], str | None]:
        require_context = self._requires_context
        try:
            sessions = client.sessions()
            blocks = (
                {session: client.blocks(session) for session in sessions}
                if list_blocks or require_context
                else {}
            )
        except (HostUnavailableError, StateIOError):
            if require_context:
                raise _unverified_context() from None
            raise
        active = self._env.get("REX_BLOCK")
        matches = [session for session, members in blocks.items() if active in members]
        if require_context and len(matches) != 1:
            raise _unverified_context()
        return sessions, blocks, matches[0] if len(matches) == 1 else None

    def _select_target(
        self, client: _RexClient, target_mode: MuxTargetMode
    ) -> tuple[str, str | None]:
        caller = self._env.get("REX_BLOCK")
        sessions, blocks, active = self._session_state(
            client, list_blocks=self._config.session is None and bool(caller)
        )
        session = self._select_session(sessions, active)
        if target_mode != MuxTargetMode.PANE or not caller:
            return session, None
        # An explicit session can override the caller's session. Only anchor within it.
        members = blocks[session] if session in blocks else client.blocks(session)
        return session, caller if caller in members else None

    def _select_session(self, sessions: Mapping[str, str | None], active: str | None) -> str:
        configured = self._config.session
        if configured is not None:
            if configured in sessions:
                return configured
            matches = [session for session, label in sessions.items() if label == configured]
            if len(matches) == 1:
                return matches[0]
            raise HostUnavailableError(
                "configured Rex session is missing or ambiguous",
                code="configured_mux_session_unavailable",
            )
        if active is not None:
            return active
        if len(sessions) == 1:
            return next(iter(sessions))
        if not sessions:
            raise HostUnavailableError(
                "no Rex session is available",
                code="no_mux_session",
                hint="Create one with rex new.",
            )
        raise HostUnavailableError(
            "multiple Rex sessions are available",
            code="ambiguous_mux_session",
            hint="Configure [mux.rex].session to select one.",
        )

    def status(self) -> MuxStatus:
        with ExitStack() as stack:
            return self._read_status(stack)

    def _read_status(self, stack: ExitStack) -> MuxStatus:
        client, instance, server = self._connect(read_stack=stack)
        cli_version, cli_revision = _required_version(client.query("version"))
        server_version, server_revision = _required_version(server)
        sessions, blocks, _ = self._session_state(client, list_blocks=True)
        summaries: list[MuxSessionSummary] = []
        panes: list[MuxPaneSummary] = []
        for session, label in sessions.items():
            window_data = client.query("window", "ls", "-s", session)
            active_window = _native_id(window_data.get("active_window_id"), "window")
            windows = {
                window_id: _native_id(row.get("focused_block_id"), "block")
                for row in _metadata_rows(window_data, "windows", optional=True)
                if (window_id := _native_id(row.get("window_id"), "window")) is not None
            }
            window_ids = set(windows)
            for block, row in blocks[session].items():
                window = _native_id(row.get("window_id"), "window")
                focused = None
                if window is not None:
                    window_ids.add(window)
                    if window in windows:
                        focused = (active_window is None or active_window == window) and (
                            windows[window] == block
                        )
                title, cwd = row.get("label"), row.get("cwd")
                panes.append(
                    MuxPaneSummary(
                        PaneId(self.backend, instance, session, block, window),
                        safeio.redact_secret_label(title) if isinstance(title, str) else None,
                        safeio.redact_secret_path(cwd) if isinstance(cwd, str) else None,
                        focused,
                    )
                )
            summaries.append(
                MuxSessionSummary(
                    session,
                    safeio.redact_secret_label(label) if label is not None else None,
                    len(window_ids),
                    len(blocks[session]),
                )
            )
        tailscale = server.get("tailscale")
        state = tailscale.get("state") if isinstance(tailscale, dict) else None
        return MuxStatus(
            backend=self.backend,
            selection_source=self._selection_source,
            available=True,
            capabilities=self.capabilities,
            versions=MuxVersionInfo(cli_version, cli_revision, server_version, server_revision),
            server_instance=instance,
            socket_path=client.socket_path,
            transport_verified=True,
            sessions=tuple(summaries),
            panes=tuple(panes),
            tailscale_state=safeio.redact_secret_label(state) if isinstance(state, str) else None,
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
        pane, _ = self._run(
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
        pane, _ = self._run(
            argv,
            cwd,
            target_mode=MuxTargetMode.WINDOW,
            title=title,
            focus=focus,
            wait=False,
            env=env,
            scrub_env_names=scrub_env_names,
        )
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
        return self._run(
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

    def _run(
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
    ) -> tuple[PaneId, VisibleRunOutcome | None]:
        self.last_exec_peer_pid = None
        validate_mux_title(title)
        if target_mode == MuxTargetMode.PANE:
            if (
                split not in MuxSplitDirection
                or type(size) is not int
                or size not in SPLIT_SIZE_RANGE
            ):
                raise InvalidInputError(
                    "invalid mux split direction or size", code="invalid_mux_split"
                )
        elif target_mode != MuxTargetMode.WINDOW:
            raise InvalidInputError("invalid mux target mode", code="invalid_mux_target_mode")

        if (
            isinstance(argv, str)
            or not argv
            or not all(isinstance(arg, str) and "\0" not in arg for arg in argv)
            or not argv[0]
        ):
            raise InvalidInputError(
                "expected a literal command argument list", code="invalid_mux_argv"
            )
        caller_env = self._env if env is None else env
        with exec_helper.open_launch_cwd(cwd) as pinned, ExitStack() as stack:
            executable = resolve_launch_executable(
                argv[0],
                cwd=pinned.path,
                path_value=caller_env.get("PATH"),
                caller_cwd=self._caller_cwd,
            )
            client, instance, _ = self._connect(control_stack=stack, wait=wait)
            session, anchor_id = self._select_target(client, target_mode)
            wait_target = client.pin_wait_socket(stack, instance) if wait else None
            exec_dir = safeio.resolve_runtime_subdir(self._env, "exec")
            child_env = exec_helper.build_child_launch_env(
                caller_env, scrub_env_names=scrub_env_names
            )

            pane = None
            completion = None
            cleanup = True
            outcome = None
            launch_error = None
            startup = stack.enter_context(
                exec_helper.ExecSession(exec_dir, launcher_wrapper=self._launcher_wrapper)
            )
            try:
                if wait:
                    fd = safeio.open_runtime_dir_fd(exec_dir)
                    stack.callback(os.close, fd)
                    completion = _CompletionFile(fd, startup)
                envelope = exec_helper.ExecEnvelope(
                    schema_version=1,
                    invocation_id=startup.invocation_id,
                    cwd=pinned.path,
                    cwd_dev=pinned.dev,
                    cwd_ino=pinned.ino,
                    argv=(executable, *argv[1:]),
                    env=child_env,
                    scrub_env_names=tuple(scrub_env_names),
                    mode="wait_supervised" if wait else "detached_supervised",
                    status_dir=str(exec_dir) if wait else None,
                    status_basename=startup.status_basename if wait else None,
                )
                deadline = time.monotonic() + self._startup_timeout
                payload = client.create_block(
                    session,
                    pinned.path,
                    startup.launcher_argv,
                    instance=instance,
                    anchor_id=anchor_id,
                    target_mode=target_mode,
                    split=split,
                    size=size,
                    title=title,
                    focus=focus,
                    wait=wait,
                    deadline=deadline,
                )
                ids = payload.get("block_ids")
                if not isinstance(ids, list) or len(ids) != 1:
                    raise _invalid_metadata()
                block_id = _native_id(ids[0], "block")
                if block_id is None:
                    raise _invalid_metadata()
                pane = PaneId(
                    self.backend,
                    instance,
                    session,
                    block_id,
                    _native_id(payload.get("window_id"), "window"),
                )
                if client._native and pane.window_id is None and target_mode == MuxTargetMode.PANE:
                    # Inspect while the helper is still waiting for its envelope.
                    with suppress(ShebaError):
                        block = client.inspect_block(pane, deadline=deadline)
                        if block is not None:
                            pane = replace(
                                pane, window_id=_native_id(block.get("window_id"), "window")
                            )
                try:
                    reply, _ = startup.handshake(envelope, deadline=deadline, cwd_fd=pinned.fd)
                except StateIOError as exc:
                    if exc.code == "exec_provenance_mismatch":
                        raise
                    reply = None
                finally:
                    self.last_exec_peer_pid = startup.peer_pid

                if reply is not None and reply.status == "spawn_failed":
                    if not wait:
                        raise HostUnavailableError(
                            "failed to start the target executable", code="spawn_failed"
                        )
                    outcome = VisibleRunOutcome(
                        VisibleRunStatus.SPAWN_FAILED,
                        pane,
                        error_code="spawn_failed",
                        error_errno=reply.errno,
                    )
                elif reply is None or reply.status != "spawned":
                    # The handshake also reports a late reply as unconfirmed startup.
                    cleanup = client.same_server(instance)
                    status = (
                        VisibleRunStatus.INDETERMINATE
                        if cleanup
                        else VisibleRunStatus.SERVER_DISCONNECTED
                    )
                    if not wait:
                        raise StateIOError(
                            "rex could not confirm target startup", code=status.value
                        )
                    outcome = VisibleRunOutcome(status, pane, error_code=status.value)
                elif not wait:
                    cleanup = False
                else:
                    assert completion is not None and wait_target is not None
                    # Drop the event subscription during the potentially long native wait.
                    client.close_control()
                    try:
                        result = client.call(
                            "wait",
                            "-s",
                            session,
                            block_id,
                            "--json",
                            streaming=wait_target,
                        )
                    except ShebaError as exc:
                        if exc.code == "child_status_unavailable":
                            raise
                        result = None
                        cleanup = exc.code != "server_disconnected"
                    cleanup = cleanup and client.same_server(instance)
                    if (
                        not cleanup
                        or result is None
                        or (not result.stdout and result.returncode == 4)
                    ):
                        status = VisibleRunStatus.SERVER_DISCONNECTED
                        outcome = VisibleRunOutcome(status, pane, error_code=status.value)
                    else:
                        outcome = self._finish_wait(client, pane, result, completion)
                        cleanup = outcome.status not in (
                            VisibleRunStatus.EXITED,
                            VisibleRunStatus.SIGNALED,
                            VisibleRunStatus.SERVER_DISCONNECTED,
                        )
            except ShebaError as exc:
                launch_error = exc
                raise
            finally:
                startup.close_completion()
                if pane is not None and cleanup:
                    failure = self._cleanup(client, pane, completion)
                    if failure is not None:
                        if launch_error is not None:
                            launch_error.hint = failure.message
                        elif outcome is not None:
                            outcome = replace(outcome, cleanup_failure=failure)
                elif completion is not None:
                    # Independently validate and remove only a verified Sheba-owned local
                    # completion record even when remote block cleanup was suppressed.
                    completion.remove()
            return pane, outcome

    def _finish_wait(
        self,
        client: _RexClient,
        pane: PaneId,
        result: subprocess.CompletedProcess[bytes],
        completion: _CompletionFile,
    ) -> VisibleRunOutcome:
        indeterminate = VisibleRunOutcome(
            VisibleRunStatus.INDETERMINATE, pane, error_code="indeterminate"
        )
        closed = VisibleRunOutcome(
            VisibleRunStatus.CLOSED_EXTERNALLY, pane, error_code="closed_externally"
        )
        if not result.stdout:
            if result.returncode == 3:
                try:
                    completion.read()
                except FileNotFoundError:
                    return closed
                except _INVALID_COMPLETION:
                    return indeterminate
            return indeterminate
        if len(result.stdout.splitlines()) != 1:
            return indeterminate

        try:
            payload = _json_object(result.stdout)
            if "exit_code" not in payload:
                return closed if payload.get("block_id") == pane.native_id else indeterminate
            exit_code = payload["exit_code"]
            if (
                type(exit_code) is not int
                or payload.get("block_id", pane.native_id) != pane.native_id
            ):
                return indeterminate
            if exit_code < 0:
                return indeterminate
            record = completion.read()
            if record.outcome == "exited" and record.exit_code == exit_code:
                outcome = VisibleRunOutcome(VisibleRunStatus.EXITED, pane, exit_code=exit_code)
            elif record.outcome == "signaled" and exit_code == 0:
                outcome = VisibleRunOutcome(VisibleRunStatus.SIGNALED, pane, signal=record.signal)
            else:
                return indeterminate
        except (FileNotFoundError, ShebaError, RecursionError):
            return indeterminate

        disconnected = VisibleRunOutcome(
            VisibleRunStatus.SERVER_DISCONNECTED, pane, error_code="server_disconnected"
        )
        # The original instance must still own the block after local record I/O.
        if not client.same_server(pane.server_instance):
            return disconnected
        try:
            block = client.inspect_block(pane)
        except (ShebaError, RecursionError):
            block = None
        # Native success stays on the authenticated connection. Recheck the CLI instance
        # after the pinned inspection, and distinguish a failed inspection from server loss.
        if (block is None or not client._native) and not client.same_server(pane.server_instance):
            return disconnected
        if block is None:
            return indeterminate

        failure = client.cleanup_verified_block(pane)
        return outcome if failure is None else replace(outcome, cleanup_failure=failure)

    def _cleanup(
        self, client: _RexClient, pane: PaneId, completion: _CompletionFile | None
    ) -> MuxCleanupFailure | None:
        try:
            scope = client._fresh_cleanup_scope(pane)
            if scope is MuxCleanupFailure.PANE_REMAINS:
                return client.cleanup_verified_block(pane)
            return scope
        finally:
            if completion is not None:
                completion.remove()

    def _scope_client(self, pane: PaneId, stack: ExitStack) -> _RexClient:
        if (
            pane.backend != self.backend
            or _native_id(pane.session, "session") is None
            or _native_id(pane.native_id, "block") is None
        ):
            raise _scope_mismatch()
        client, instance, _ = self._connect(read_stack=stack)
        if instance != pane.server_instance:
            raise _scope_mismatch()
        sessions, all_blocks, _ = self._session_state(client)
        if pane.session in sessions and pane.session not in all_blocks:
            all_blocks[pane.session] = client.blocks(pane.session)
        block = all_blocks.get(pane.session, {}).get(pane.native_id)
        if block is None:
            for session in sessions:
                if session not in all_blocks:
                    all_blocks[session] = client.blocks(session)
            if any(pane.native_id in blocks for blocks in all_blocks.values()):
                raise _scope_mismatch()
            raise HostUnavailableError("rex pane is unavailable", code="mux_pane_unavailable")
        if pane.window_id is not None and block.get("window_id") != pane.window_id:
            raise _scope_mismatch()
        current, _ = client.server_status()
        if current != instance:
            raise _scope_mismatch()
        return client

    def focus(self, pane_id: PaneId) -> None:
        with ExitStack() as stack:
            client = self._scope_client(pane_id, stack)
            client.cli_pane_mutation(
                "session.focus_block",
                pane_id,
                failure=HostUnavailableError(
                    "could not focus rex pane", code="mux_pane_unavailable"
                ),
            )

    def close(self, pane_id: PaneId) -> None:
        with ExitStack() as stack:
            client = self._scope_client(pane_id, stack)
            client.cli_pane_mutation(
                "block.close",
                pane_id,
                failure=HostUnavailableError(
                    "could not close rex pane", code="mux_pane_unavailable"
                ),
            )
