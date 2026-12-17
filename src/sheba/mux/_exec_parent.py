"""Parent-side launcher selection and management of the one-shot control socket."""

from __future__ import annotations

import contextlib
import os
import socket
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from secrets import token_hex
from typing import Any

from sheba import safeio
from sheba._errors import HostUnavailableError, InvalidInputError, PathError, StateIOError
from sheba._process import waitable_children
from sheba.mux.exec_helper import (
    _MAX_WIRE_LINE_BYTES,
    _PUBLICATION_ACK,
    _PUBLICATION_RECEIPT,
    _STATUS_BASENAME_PREFIX,
    _STATUS_BASENAME_SUFFIX,
    ExecCompletionRecord,
    ExecEnvelope,
    ExecHello,
    ExecStartupReply,
    _completion_cleanup,
    _expected_package_root,
    _get_peer_credentials,
    _is_strict_int,
    _is_valid_invocation_id,
    _send_json_line,
    _strict_loads_object,
)

# The helper needs only the stdlib and the caller's verified package. Keep the
# stdlib ahead of the package parent and skip venv/site startup hooks.
_EXEC_BOOTSTRAP = """\
import sys
sys.path.append(sys.argv[1])
from sheba.mux.exec_helper import _expected_package_root, exec_entrypoint
if len(sys.argv) == 2:
    import os
    sys.stdout.buffer.write(os.fsencode(_expected_package_root()) + b"\\n")
else:
    raise SystemExit(exec_entrypoint(sys.argv[2:]))
"""


def _decode_hello(cls: type[ExecHello], data: Mapping[str, Any]) -> ExecHello:
    if set(data.keys()) != set(cls._fields):
        raise StateIOError("unexpected keys in ExecHello", code="exec_provenance_mismatch")
    sv = data["schema_version"]
    inv_id = data["invocation_id"]
    exe = data["executable"]
    pkg = data["package_root"]
    if (
        not _is_strict_int(sv)
        or sv != 1
        or not _is_valid_invocation_id(inv_id)
        or not isinstance(exe, str)
        or not exe.startswith("/")
        or not isinstance(pkg, str)
        or not pkg.startswith("/")
    ):
        raise StateIOError("invalid field in ExecHello", code="exec_provenance_mismatch")
    return cls(schema_version=sv, invocation_id=inv_id, executable=exe, package_root=pkg)


def _decode_startup_reply(cls: type[ExecStartupReply], data: Mapping[str, Any]) -> ExecStartupReply:
    sv = data.get("schema_version")
    inv_id = data.get("invocation_id")
    status = data.get("status")
    if not _is_strict_int(sv) or sv != 1 or not _is_valid_invocation_id(inv_id):
        raise StateIOError("invalid ExecStartupReply header", code="invalid_exec_wire")
    if status == "spawned":
        if set(data.keys()) != {"schema_version", "invocation_id", "status", "child_pid"}:
            raise StateIOError("invalid keys in spawned reply", code="invalid_exec_wire")
        child_pid = data["child_pid"]
        if not _is_strict_int(child_pid) or child_pid <= 0:
            raise StateIOError("invalid child_pid in spawned reply", code="invalid_exec_wire")
        return cls(
            schema_version=sv,
            invocation_id=inv_id,
            status="spawned",
            child_pid=child_pid,
        )
    if status == "spawn_failed":
        if set(data.keys()) != {
            "schema_version",
            "invocation_id",
            "status",
            "errno",
            "reason",
        }:
            raise StateIOError("invalid keys in spawn_failed reply", code="invalid_exec_wire")
        err_no = data["errno"]
        reason = data["reason"]
        if (err_no is not None and not _is_strict_int(err_no)) or not isinstance(reason, str):
            raise StateIOError("invalid fields in spawn_failed reply", code="invalid_exec_wire")
        return cls(
            schema_version=sv,
            invocation_id=inv_id,
            status="spawn_failed",
            errno=err_no,
            reason=reason,
        )
    if status == "indeterminate":
        if set(data.keys()) != {"schema_version", "invocation_id", "status", "reason"}:
            raise StateIOError("invalid keys in indeterminate reply", code="invalid_exec_wire")
        reason = data["reason"]
        if reason not in ("exec_not_completed", "exec_proof_unavailable"):
            raise StateIOError("invalid reason in indeterminate reply", code="invalid_exec_wire")
        return cls(
            schema_version=sv,
            invocation_id=inv_id,
            status="indeterminate",
            reason=reason,
        )
    raise StateIOError("unknown status in ExecStartupReply", code="invalid_exec_wire")


def _decode_completion_record(
    cls: type[ExecCompletionRecord],
    data: Mapping[str, Any],
    *,
    expected_invocation_id: str | None = None,
) -> ExecCompletionRecord:
    if set(data.keys()) != set(cls._fields):
        raise StateIOError(
            "unexpected keys in ExecCompletionRecord",
            code="invalid_exec_completion_record",
        )
    sv = data["schema_version"]
    inv_id = data["invocation_id"]
    outcome = data["outcome"]
    exit_code = data["exit_code"]
    sig = data["signal"]
    if not _is_strict_int(sv) or sv != 1 or not _is_valid_invocation_id(inv_id):
        raise StateIOError(
            "invalid header in ExecCompletionRecord",
            code="invalid_exec_completion_record",
        )
    if expected_invocation_id is not None and inv_id != expected_invocation_id:
        raise StateIOError(
            "mismatched invocation_id in ExecCompletionRecord",
            code="invalid_exec_completion_record",
        )
    if outcome == "exited":
        if not _is_strict_int(exit_code) or not (0 <= exit_code <= 255) or sig is not None:
            raise StateIOError(
                "invalid exited ExecCompletionRecord",
                code="invalid_exec_completion_record",
            )
        return cls(
            schema_version=sv,
            invocation_id=inv_id,
            outcome="exited",
            exit_code=exit_code,
            signal=None,
        )
    if outcome == "signaled":
        if exit_code is not None or not _is_strict_int(sig) or sig <= 0:
            raise StateIOError(
                "invalid signaled ExecCompletionRecord",
                code="invalid_exec_completion_record",
            )
        return cls(
            schema_version=sv,
            invocation_id=inv_id,
            outcome="signaled",
            exit_code=None,
            signal=sig,
        )
    raise StateIOError(
        "invalid outcome in ExecCompletionRecord",
        code="invalid_exec_completion_record",
    )


def parse_completion_record(
    raw_bytes: bytes, *, expected_invocation_id: str
) -> ExecCompletionRecord:
    """Strictly parse and validate an `ExecCompletionRecord` payload."""
    parsed = _strict_loads_object(raw_bytes, context="ExecCompletionRecord")
    return ExecCompletionRecord.from_dict(parsed, expected_invocation_id=expected_invocation_id)


def _recv_line(sock: socket.socket, *, deadline: float) -> bytes | None:
    """Read a complete newline-terminated frame up to `_MAX_WIRE_LINE_BYTES` before `deadline`.

    Returns `None` only on clean 0-byte EOF before any frame bytes arrive. Raises `StateIOError`
    on truncated/non-newline EOF or oversized frames so incomplete messages are never accepted.
    """
    buf = bytearray()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("startup control socket deadline expired")
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(4096)
        except TimeoutError:
            raise TimeoutError("startup control socket deadline expired") from None
        if not chunk:
            if not buf:
                return None
            raise StateIOError(
                "incomplete control socket frame without newline",
                code="invalid_exec_wire",
            )
        nl = chunk.find(b"\n")
        if nl != -1:
            if nl + 1 != len(chunk):
                raise StateIOError("unexpected data after control frame", code="invalid_exec_wire")
            buf.extend(chunk[:nl])
            if len(buf) > _MAX_WIRE_LINE_BYTES:
                raise StateIOError("control socket message too large", code="invalid_exec_wire")
            return bytes(buf)
        buf.extend(chunk)
        if len(buf) > _MAX_WIRE_LINE_BYTES:
            raise StateIOError("control socket message too large", code="invalid_exec_wire")


def read_completion_record_at(
    dir_fd: int, status_basename: str, *, expected_invocation_id: str
) -> tuple[ExecCompletionRecord, os.stat_result]:
    """Non-blockingly read and validate a `0600` owner-only `ExecCompletionRecord` via `dir_fd`."""
    try:
        raw_bytes, read_stat = safeio.safe_read_bytes_at(
            dir_fd,
            status_basename,
            require_owner=True,
            required_mode=0o600,
            max_bytes=safeio.MAX_DATA_FILE_BYTES,
        )
    except FileNotFoundError:
        raise
    except (InvalidInputError, PathError, StateIOError) as exc:
        raise StateIOError(
            "unsafe or unreadable exec completion record",
            code="invalid_exec_completion_record",
        ) from exc
    record = parse_completion_record(raw_bytes, expected_invocation_id=expected_invocation_id)
    return record, read_stat


@dataclass
class CompletionFile:
    """Keep the identity of a validated record through outcome handling and cleanup."""

    dir_fd: int
    session: ExecSession
    read_attempted: bool = False
    read_stat: os.stat_result | None = None

    def read(self) -> ExecCompletionRecord:
        self.read_attempted = True
        try:
            record, info = read_completion_record_at(
                self.dir_fd,
                self.session.status_basename,
                expected_invocation_id=self.session.invocation_id,
            )
        except FileNotFoundError:
            # Cleanup after closing the socket can still find a racing publication.
            self.read_attempted = False
            raise
        if not self.session.published(info):
            raise StateIOError(
                "unconfirmed exec completion record", code="invalid_exec_completion_record"
            )
        self.read_stat = info
        return record

    def remove(self) -> None:
        with contextlib.suppress(
            OSError, InvalidInputError, PathError, StateIOError, RecursionError
        ):
            if not self.read_attempted:
                self.read()
            if self.read_stat is not None:
                name = self.session.status_basename
                with _completion_cleanup(self.dir_fd, name, self.read_stat) as owned:
                    if owned:
                        safeio.unlink_at_if_same_inode(self.dir_fd, name, self.read_stat)


@contextlib.contextmanager
def open_launch_cwd(
    cwd: str | Path | safeio.PinnedDirectory,
) -> Iterator[safeio.PinnedDirectory]:
    """Pin the launch directory and screen its path before mux metadata can record it."""
    if isinstance(cwd, safeio.PinnedDirectory):
        safeio.pin_authorized_directory(cwd)
        opener = contextlib.nullcontext((cwd, cwd.fd))
    else:
        opener = safeio.open_pinned_directory(cwd)
    with opener as (pinned, _):
        safeio.reject_secret_persisted_paths(pinned.path)
        yield pinned


def resolve_launch_executable(
    operand: str, *, cwd: str, path_value: str | None, caller_cwd: str | Path
) -> str:
    """Screen the executable path while preserving the operand passed to execve."""
    safeio.reject_protected_path(cwd, operand)
    if "/" in operand:
        # The helper will execute a relative operand after entering the pinned cwd.
        safeio.reject_protected_path(safeio.realpath_preserving_io(os.path.join(cwd, operand)))
        return operand

    entries = path_value.split(os.pathsep) if path_value is not None else ()
    for entry in entries:
        raw = os.path.join(caller_cwd, entry, operand)
        candidate = os.path.abspath(raw)
        if safeio.is_executable_file(candidate):
            safeio.reject_protected_path("/", raw)
            safeio.reject_protected_path(safeio.realpath_preserving_io(candidate))
            return candidate
    raise HostUnavailableError(
        "target executable is unavailable in caller PATH", code="spawn_failed"
    )


def _probe_package_origin(argv: Sequence[str], expected_pkg_root: str) -> bool:
    """Require both the expected package path and a waitable, successful probe."""
    try:
        with waitable_children():
            proc = subprocess.run(
                argv,
                env={},
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                timeout=10,
            )
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        return False
    # Text decoding or universal newlines would change valid POSIX path bytes.
    return proc.returncode == 0 and proc.stdout == os.fsencode(expected_pkg_root) + b"\n"


@lru_cache(maxsize=8)
def _probe_isolated_module_import(abs_py: str, expected_pkg_root: str) -> bool:
    return _probe_package_origin(
        [
            abs_py,
            "-B",
            "-I",
            "-c",
            "import os, sheba, sys; root = os.path.realpath(os.path.dirname(sheba.__file__)); "
            "sys.stdout.buffer.write(os.fsencode(root) + b'\\n')",
        ],
        expected_pkg_root,
    )


def _bootstrap_package_parent(expected_pkg_root: str) -> str:
    pkg_parent = os.path.dirname(expected_pkg_root)
    safeio.reject_secret_persisted_paths(pkg_parent)
    try:
        parent_stat = os.lstat(pkg_parent)
    except OSError as exc:
        raise StateIOError(
            "sheba package parent directory is inaccessible", code="exec_launcher_error"
        ) from exc
    if not stat.S_ISDIR(parent_stat.st_mode) or bool(parent_stat.st_mode & stat.S_IWOTH):
        raise StateIOError(
            "sheba package parent directory is unsafe for isolated launch",
            code="exec_launcher_error",
        )
    return pkg_parent


@lru_cache(maxsize=8)
def _verify_isolated_bootstrap(argv: tuple[str, ...], expected_pkg_root: str) -> None:
    """Use the selected bootstrap without endpoint arguments and cache successful probes."""
    if not _probe_package_origin(argv, expected_pkg_root):
        raise StateIOError(
            "isolated exec bootstrap verification failed", code="exec_launcher_error"
        )


def resolve_exec_launcher(
    endpoint: str,
    invocation_id: str,
    *,
    launcher_wrapper: Callable[[Sequence[str]], list[str]] | None = None,
) -> tuple[list[str], str, str]:
    """Resolve the provenance-bound `_exec` launcher command, expected python, and package root."""
    # Never call realpath(sys.executable): virtualenvs rely on symlinked interpreter paths.
    abs_py = os.path.abspath(sys.executable)
    safeio.reject_secret_persisted_paths(abs_py)
    if not os.path.isabs(abs_py) or not safeio.is_executable_file(abs_py):
        raise StateIOError("current Python executable is not usable", code="exec_launcher_error")
    expected_pkg_root = _expected_package_root()

    try:
        pkg_parent = _bootstrap_package_parent(expected_pkg_root)
    except (InvalidInputError, StateIOError):
        # Preserve the installed entry point when the package parent cannot
        # be supplied to the mux as an argument.
        if not _probe_isolated_module_import(abs_py, expected_pkg_root):
            raise
        argv = [abs_py, "-B", "-I", "-m", "sheba", "_exec"]
    else:
        argv = [abs_py, "-B", "-I", "-S", "-c", _EXEC_BOOTSTRAP, pkg_parent]
        _verify_isolated_bootstrap(tuple(argv), expected_pkg_root)

    argv.extend(("--endpoint", endpoint, "--id", invocation_id))
    if launcher_wrapper is not None:
        argv = list(launcher_wrapper(argv))
    return argv, abs_py, expected_pkg_root


class ExecSession:
    """Parent-side manager for a one-shot `0600` peer-UID `_exec` control socket."""

    def __init__(
        self,
        exec_dir: str | Path,
        *,
        launcher_wrapper: Callable[[Sequence[str]], list[str]] | None = None,
    ) -> None:
        self._exec_dir = Path(exec_dir)
        self._launcher_wrapper = launcher_wrapper
        self.invocation_id: str = token_hex(16)
        self.status_basename: str = (
            f"{_STATUS_BASENAME_PREFIX}{self.invocation_id}{_STATUS_BASENAME_SUFFIX}"
        )
        self.socket_path: Path | None = None
        self._disposable_dir: Path | None = None
        self._socket_stat: os.stat_result | None = None
        self._disposable_stat: os.stat_result | None = None
        self._listener: socket.socket | None = None
        self.completion_socket: socket.socket | None = None
        self._receipt = b""
        self.expected_abs_py: str = ""
        self.expected_pkg_root: str = ""
        self.launcher_argv: list[str] = []
        self.peer_pid: int | None = None

    def __enter__(self) -> ExecSession:
        sock_path, disposable_dir = safeio.allocate_short_unix_socket_path(self._exec_dir)
        self.socket_path = sock_path
        self._disposable_dir = disposable_dir
        try:
            if disposable_dir is not None:
                self._disposable_stat = disposable_dir.lstat()
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._listener = listener
            with safeio.scoped_private_umask():
                listener.bind(str(sock_path))
                info = sock_path.lstat()
                if not stat.S_ISSOCK(info.st_mode):
                    raise OSError("bound _exec socket pathname changed")
                self._socket_stat = info
                os.chmod(sock_path, 0o600)
            listener.listen(1)
        except OSError as exc:
            self.close()
            raise StateIOError(
                "failed to bind _exec control socket", code="exec_socket_error"
            ) from exc
        try:
            argv, abs_py, pkg_root = resolve_exec_launcher(
                str(sock_path),
                self.invocation_id,
                launcher_wrapper=self._launcher_wrapper,
            )
        except BaseException:
            # __exit__ will not run if the isolated launch probe is interrupted.
            self.close()
            raise
        self.launcher_argv = argv
        self.expected_abs_py = abs_py
        self.expected_pkg_root = pkg_root
        return self

    def handshake(
        self,
        envelope: ExecEnvelope,
        *,
        deadline: float,
        cwd_fd: int | None = None,
    ) -> tuple[ExecStartupReply | None, int | None]:
        """Authenticate `ExecHello`, deliver `ExecEnvelope`, and await explicit `ExecStartupReply`.

        Raises `StateIOError(..., code="exec_provenance_mismatch")` immediately on rejected
        `ExecHello` BEFORE sending `ExecEnvelope`. Returns `(None, peer_pid)` on timeout,
        unexpected EOF, or malformed startup reply (never treating EOF as spawn success).
        A returned reply has passed the deadline check and any required publication ACK.
        """
        if self._listener is None:
            raise StateIOError("_exec listener socket is not open", code="exec_socket_error")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None, None
        self._listener.settimeout(remaining)
        try:
            conn, _ = self._listener.accept()
        except TimeoutError:
            return None, None
        except OSError:
            return None, None

        try:
            try:
                peer_uid, peer_pid = _get_peer_credentials(conn)
            except OSError as exc:
                raise StateIOError(
                    "failed to verify _exec peer credentials",
                    code="exec_provenance_mismatch",
                ) from exc
            self.peer_pid = peer_pid
            if peer_uid != os.geteuid():
                raise StateIOError(
                    "rejected _exec peer with unexpected UID",
                    code="exec_provenance_mismatch",
                )

            try:
                hello_raw = _recv_line(conn, deadline=deadline)
            except (TimeoutError, OSError):
                return None, peer_pid
            except StateIOError:
                raise StateIOError(
                    "rejected malformed or oversized ExecHello provenance",
                    code="exec_provenance_mismatch",
                ) from None
            if hello_raw is None:
                return None, peer_pid
            try:
                hello_obj = _strict_loads_object(hello_raw, context="ExecHello")
                hello = ExecHello.from_dict(hello_obj)
            except StateIOError:
                raise StateIOError(
                    "rejected malformed ExecHello provenance",
                    code="exec_provenance_mismatch",
                ) from None

            if (
                hello.invocation_id != self.invocation_id
                or hello.executable != self.expected_abs_py
                or hello.package_root != self.expected_pkg_root
            ):
                raise StateIOError(
                    "rejected _exec helper with mismatched provenance",
                    code="exec_provenance_mismatch",
                )

            try:
                if cwd_fd is not None:
                    _send_json_line(conn, envelope.to_dict(), deadline=deadline, pass_fd=cwd_fd)
                else:
                    with safeio.open_pinned_directory(envelope.cwd) as (_pinned, fallback_fd):
                        _send_json_line(
                            conn, envelope.to_dict(), deadline=deadline, pass_fd=fallback_fd
                        )
                reply_raw = _recv_line(conn, deadline=deadline)
            except (TimeoutError, OSError, PathError, StateIOError):
                return None, peer_pid
            if reply_raw is None:
                return None, peer_pid
            try:
                reply_obj = _strict_loads_object(reply_raw, context="ExecStartupReply")
                reply = ExecStartupReply.from_dict(reply_obj)
            except StateIOError:
                return None, peer_pid
            if reply.invocation_id != self.invocation_id or time.monotonic() >= deadline:
                return None, peer_pid
            if reply.status == "spawned" and envelope.mode == "wait_supervised":
                try:
                    # Authorize publication without waiting for buffer space.
                    conn.setblocking(False)
                    if time.monotonic() >= deadline:
                        return None, peer_pid
                    conn.sendall(_PUBLICATION_ACK)
                except OSError:
                    return None, peer_pid
                self.completion_socket = conn
            return reply, peer_pid
        finally:
            if self.completion_socket is not conn:
                conn.close()

    @staticmethod
    def _remove_owned_path(path: Path, owned: os.stat_result) -> None:
        with contextlib.suppress(FileNotFoundError):
            info = path.lstat()
            if not os.path.samestat(info, owned):
                return
            if stat.S_ISSOCK(owned.st_mode) and stat.S_ISSOCK(info.st_mode):
                path.unlink()
            elif stat.S_ISDIR(owned.st_mode) and stat.S_ISDIR(info.st_mode):
                path.rmdir()

    def _cleanup_paths(self) -> None:
        # Retain ownership on a transient error so a later close can retry.
        if self.socket_path is not None and self._socket_stat is not None:
            with contextlib.suppress(OSError):
                self._remove_owned_path(self.socket_path, self._socket_stat)
                self._socket_stat = None
        if self._disposable_dir is not None and self._disposable_stat is not None:
            with contextlib.suppress(OSError):
                self._remove_owned_path(self._disposable_dir, self._disposable_stat)
                self._disposable_stat = None

    def receive_publication(self) -> bool:
        """Collect at most one fixed-size receipt. Only EOF ends a healthy tmux wait."""
        assert self.completion_socket is not None
        room = _PUBLICATION_RECEIPT.size + 1 - len(self._receipt)
        if room <= 0:
            return False
        data = self.completion_socket.recv(room)
        self._receipt += data
        return bool(data) and len(self._receipt) <= _PUBLICATION_RECEIPT.size

    def _drain_publication(self) -> None:
        if self.completion_socket is not None:
            with contextlib.suppress(OSError):
                self.completion_socket.setblocking(False)
                while self.receive_publication():
                    pass

    def publication_reported(self) -> bool:
        self._drain_publication()
        return bool(self._receipt)

    def published(self, info: os.stat_result) -> bool:
        self._drain_publication()
        return self._receipt == _PUBLICATION_RECEIPT.pack(info.st_dev, info.st_ino)

    def close_completion(self) -> None:
        if self.completion_socket is not None:
            # Signal departure before the parent looks for a completion record.
            with contextlib.suppress(OSError):
                self.completion_socket.shutdown(socket.SHUT_WR)
            self._drain_publication()
            with contextlib.suppress(OSError):
                self.completion_socket.close()
            self.completion_socket = None

    def close(self) -> None:
        self.close_completion()
        self._cleanup_paths()
        if self._listener is not None:
            try:
                self._listener.close()
            finally:
                self._listener = None

    def __exit__(self, *_exc_info: object) -> None:
        self.close()
