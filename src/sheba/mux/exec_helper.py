"""Backend-neutral authenticated `_exec` handoff and foreground PTY supervision."""

from __future__ import annotations

import array
import contextlib
import errno
import os
import socket
import stat
import struct
import sys
import time
from collections import namedtuple

from sheba._errors import InvalidInputError, PathError, StateIOError
from sheba._safe_path import (
    _directory_parts,
    normalize_local_unix_socket_path,
    open_directory_fd,
    reject_protected_path,
)
from sheba.mux._types import REX_TIMEOUT_RANGE

TYPE_CHECKING = False
if TYPE_CHECKING:
    import ctypes
    from collections.abc import Iterator, Mapping, Sequence
    from typing import Any, Literal

    from sheba.mux._exec_parent import (
        ExecSession as ExecSession,
    )
    from sheba.mux._exec_parent import (
        open_launch_cwd as open_launch_cwd,
    )
    from sheba.mux._exec_parent import (
        parse_completion_record as parse_completion_record,
    )
    from sheba.mux._exec_parent import (
        read_completion_record_at as read_completion_record_at,
    )
    from sheba.mux._exec_parent import (
        resolve_exec_launcher as resolve_exec_launcher,
    )

__all__ = (
    "PANE_TERMINAL_ENV_ALLOWLIST",
    "ExecCompletionRecord",
    "ExecEnvelope",
    "ExecHello",
    "ExecSession",
    "ExecStartupReply",
    "build_child_launch_env",
    "exec_entrypoint",
    "parse_completion_record",
    "read_completion_record_at",
    "resolve_exec_launcher",
)

_PUBLICATION_ACK = b"\x01"
_PUBLICATION_RECEIPT = struct.Struct("!QQ")

PANE_TERMINAL_ENV_ALLOWLIST: frozenset[str] = frozenset(
    {
        "TERM",
        "COLORTERM",
        "TERM_PROGRAM",
        "TERM_PROGRAM_VERSION",
        "REX_BLOCK",
        "REX_BIN_DIR",
        "TMUX",
        "TMUX_PANE",
    }
)


def __getattr__(name: str):
    if name in {
        "ExecSession",
        "_recv_line",
        "parse_completion_record",
        "open_launch_cwd",
        "read_completion_record_at",
        "resolve_exec_launcher",
    }:
        from sheba.mux import _exec_parent

        return getattr(_exec_parent, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


_INVOCATION_ID_LEN = 32
_STATUS_BASENAME_PREFIX = "exec_"
_STATUS_BASENAME_SUFFIX = ".status.json"
_MAX_WIRE_LINE_BYTES = 1024 * 1024  # 1 MiB cap for control-socket JSON lines

# Linux ptrace constants (x86_64 and aarch64 share identical values on Linux).
_PTRACE_TRACEME = 0
_PTRACE_CONT = 7
_PTRACE_DETACH = 17
_PTRACE_SETOPTIONS = 0x4200
_PTRACE_O_TRACEEXEC = 0x00000010
_PTRACE_O_EXITKILL = 0x00100000
_PTRACE_EVENT_EXEC = 4

# Peer-credential socket constants.
_SO_PEERCRED = getattr(socket, "SO_PEERCRED", 17)
_SOL_LOCAL = 0
_LOCAL_PEERCRED = 0x001
_LOCAL_PEERPID = 0x002
_MSG_CMSG_CLOEXEC = getattr(socket, "MSG_CMSG_CLOEXEC", 0)


def _is_strict_int(value: object) -> bool:
    return type(value) is int


def _is_valid_invocation_id(value: object) -> bool:
    if not isinstance(value, str) or len(value) != _INVOCATION_ID_LEN:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


def _is_valid_status_basename(value: object) -> bool:
    if not isinstance(value, str):
        return False
    if not (value.startswith(_STATUS_BASENAME_PREFIX) and value.endswith(_STATUS_BASENAME_SUFFIX)):
        return False
    stem = value[len(_STATUS_BASENAME_PREFIX) : -len(_STATUS_BASENAME_SUFFIX)]
    return _is_valid_invocation_id(stem)


def _strict_loads_object(raw_bytes: bytes, *, context: str) -> dict[str, Any]:
    """Decode strict UTF-8 JSON object rejecting duplicate keys and non-finite constants."""
    import json
    import math

    try:
        text = raw_bytes.decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise StateIOError(f"invalid UTF-8 in {context}", code="invalid_exec_wire") from exc

    def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, val in pairs:
            if key in obj:
                raise ValueError(f"duplicate key {key!r}")
            if isinstance(val, float) and not math.isfinite(val):
                raise ValueError("non-finite float")
            obj[key] = val
        return obj

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"non-finite JSON constant {token!r}")

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_dup_keys,
            parse_constant=_reject_constant,
        )
    except (ValueError, TypeError, RecursionError) as exc:
        raise StateIOError(f"malformed JSON in {context}", code="invalid_exec_wire") from exc
    if not isinstance(parsed, dict):
        raise StateIOError(f"expected JSON object in {context}", code="invalid_exec_wire")
    return parsed


# Fixed-layout records keep the isolated helper's startup imports small.
class ExecHello(
    namedtuple("ExecHello", ("schema_version", "invocation_id", "executable", "package_root"))
):
    """Provenance hello sent from `_exec` to parent before `ExecEnvelope` delivery."""

    __slots__ = ()
    schema_version: int
    invocation_id: str
    executable: str
    package_root: str

    def to_dict(self) -> dict[str, object]:
        return self._asdict()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExecHello:
        from sheba.mux._exec_parent import _decode_hello

        return _decode_hello(cls, data)


class ExecEnvelope(
    namedtuple(
        "ExecEnvelope",
        (
            "schema_version",
            "invocation_id",
            "cwd",
            "cwd_dev",
            "cwd_ino",
            "argv",
            "env",
            "scrub_env_names",
            "mode",
            "status_dir",
            "status_basename",
            "notify_completion",
        ),
        defaults=(None, None, False),
    )
):
    """Closed execution envelope sent from parent to `_exec` after `ExecHello` verification."""

    __slots__ = ()
    schema_version: int
    invocation_id: str
    cwd: str
    cwd_dev: int
    cwd_ino: int
    argv: tuple[str, ...]
    env: dict[str, str]
    scrub_env_names: tuple[str, ...]
    mode: Literal["detached_supervised", "wait_supervised"]
    status_dir: str | None
    status_basename: str | None
    notify_completion: bool

    def to_dict(self) -> dict[str, object]:
        data = self._asdict()
        data.update(
            argv=list(self.argv), env=dict(self.env), scrub_env_names=list(self.scrub_env_names)
        )
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExecEnvelope:
        if set(data.keys()) != set(cls._fields):
            raise StateIOError("unexpected keys in ExecEnvelope", code="invalid_exec_wire")
        sv = data["schema_version"]
        inv_id = data["invocation_id"]
        cwd = data["cwd"]
        cwd_dev = data["cwd_dev"]
        cwd_ino = data["cwd_ino"]
        raw_argv = data["argv"]
        raw_env = data["env"]
        raw_scrub = data["scrub_env_names"]
        mode = data["mode"]
        status_dir = data["status_dir"]
        status_basename = data["status_basename"]
        notify_completion = data["notify_completion"]

        if (
            not _is_strict_int(sv)
            or sv != 1
            or not _is_valid_invocation_id(inv_id)
            or not isinstance(cwd, str)
            or not cwd.startswith("/")
            or "\0" in cwd
            or not _is_strict_int(cwd_dev)
            or not _is_strict_int(cwd_ino)
            or not isinstance(raw_argv, list)
            or not raw_argv
            or not all(isinstance(arg, str) and "\0" not in arg for arg in raw_argv)
            or not raw_argv[0]
            or not isinstance(raw_env, dict)
            or not all(
                isinstance(k, str)
                and isinstance(v, str)
                and "\0" not in k
                and "\0" not in v
                and "=" not in k
                and bool(k)
                for k, v in raw_env.items()
            )
            or not isinstance(raw_scrub, list)
            or not all(isinstance(n, str) and bool(n) and "\0" not in n for n in raw_scrub)
            or mode not in ("detached_supervised", "wait_supervised")
            or type(notify_completion) is not bool
        ):
            raise StateIOError("invalid field in ExecEnvelope", code="invalid_exec_wire")

        if mode == "detached_supervised":
            if status_dir is not None or status_basename is not None or notify_completion:
                raise StateIOError(
                    "detached_supervised envelope forbids completion reporting",
                    code="invalid_exec_wire",
                )
        else:
            if (
                not isinstance(status_dir, str)
                or not status_dir.startswith("/")
                or "\0" in status_dir
                or not _is_valid_status_basename(status_basename)
            ):
                raise StateIOError(
                    "wait_supervised envelope requires valid status_dir and status_basename",
                    code="invalid_exec_wire",
                )

        return cls(
            schema_version=sv,
            invocation_id=inv_id,
            cwd=cwd,
            cwd_dev=cwd_dev,
            cwd_ino=cwd_ino,
            argv=tuple(raw_argv),
            env=dict(raw_env),
            scrub_env_names=tuple(raw_scrub),
            mode=mode,
            status_dir=status_dir,
            status_basename=status_basename,
            notify_completion=notify_completion,
        )


class ExecStartupReply(
    namedtuple(
        "ExecStartupReply",
        ("schema_version", "invocation_id", "status", "child_pid", "errno", "reason"),
        defaults=(None, None, None),
    )
):
    """Explicit startup outcome sent from `_exec` to parent over the control socket."""

    __slots__ = ()
    schema_version: int
    invocation_id: str
    status: Literal["spawned", "spawn_failed", "indeterminate"]
    child_pid: int | None
    errno: int | None
    reason: str | None

    def to_dict(self) -> dict[str, object]:
        if self.status == "spawned":
            return {
                "schema_version": self.schema_version,
                "invocation_id": self.invocation_id,
                "status": "spawned",
                "child_pid": self.child_pid,
            }
        if self.status == "spawn_failed":
            return {
                "schema_version": self.schema_version,
                "invocation_id": self.invocation_id,
                "status": "spawn_failed",
                "errno": self.errno,
                "reason": self.reason,
            }
        return {
            "schema_version": self.schema_version,
            "invocation_id": self.invocation_id,
            "status": "indeterminate",
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExecStartupReply:
        from sheba.mux._exec_parent import _decode_startup_reply

        return _decode_startup_reply(cls, data)


class ExecCompletionRecord(
    namedtuple(
        "ExecCompletionRecord",
        ("schema_version", "invocation_id", "outcome", "exit_code", "signal"),
    )
):
    """Atomic `0600` completion record written by `_exec` in `wait_supervised` mode."""

    __slots__ = ()
    schema_version: int
    invocation_id: str
    outcome: Literal["exited", "signaled"]
    exit_code: int | None
    signal: int | None

    def to_dict(self) -> dict[str, object]:
        return self._asdict()

    @classmethod
    def from_dict(
        cls, data: Mapping[str, Any], *, expected_invocation_id: str | None = None
    ) -> ExecCompletionRecord:
        from sheba.mux._exec_parent import _decode_completion_record

        return _decode_completion_record(cls, data, expected_invocation_id=expected_invocation_id)


def build_child_launch_env(
    caller_env: Mapping[str, str],
    *,
    scrub_env_names: Sequence[str] = (),
    extra_env: Mapping[str, str] | None = None,
    pane_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Construct the filtered child environment with unauthorized `scrub_env_names` removed LAST."""
    result: dict[str, str] = dict(caller_env)
    if extra_env:
        result.update(extra_env)
    if pane_env:
        for key in PANE_TERMINAL_ENV_ALLOWLIST:
            if key in pane_env:
                result[key] = pane_env[key]
    for name in scrub_env_names:
        result.pop(name, None)
    return result


def _expected_package_root() -> str:
    import sheba

    pkg_file = getattr(sheba, "__file__", None)
    if not pkg_file:
        raise StateIOError("unable to determine sheba package location", code="exec_launcher_error")
    return os.path.realpath(os.path.dirname(pkg_file))


def _get_peer_credentials(sock: socket.socket) -> tuple[int, int | None]:
    """Return `(peer_uid, peer_pid)` via `SO_PEERCRED` (Linux) or `LOCAL_PEERCRED` (Darwin)."""
    if sys.platform.startswith("linux"):
        raw = sock.getsockopt(socket.SOL_SOCKET, _SO_PEERCRED, struct.calcsize("3i"))
        pid, uid, _gid = struct.unpack("3i", raw)
        return uid, pid if pid > 0 else None
    if sys.platform == "darwin":
        # struct xucred { u_int cr_version; uid_t cr_uid; short cr_ngroups; gid_t cr_groups[16]; }
        raw = sock.getsockopt(_SOL_LOCAL, _LOCAL_PEERCRED, struct.calcsize("IIh2x16I"))
        _version, uid = struct.unpack_from("II", raw, 0)
        pid: int | None = None
        try:
            raw_pid = sock.getsockopt(_SOL_LOCAL, _LOCAL_PEERPID, struct.calcsize("i"))
            parsed_pid = struct.unpack("i", raw_pid)[0]
            if parsed_pid > 0:
                pid = parsed_pid
        except OSError:
            pid = None
        return uid, pid
    raise StateIOError(
        f"peer-credential verification is unsupported on {sys.platform}",
        code="exec_peercred_unsupported",
    )


def _close_fds(fds: Sequence[int]) -> None:
    for fd in fds:
        with contextlib.suppress(OSError):
            os.close(fd)


def _recv_line_with_fds(sock: socket.socket, *, deadline: float) -> tuple[bytes | None, list[int]]:
    """Read a newline-terminated frame and any `SCM_RIGHTS` file descriptors before `deadline`."""
    buf = bytearray()
    fds: list[int] = []
    cmsg_space = socket.CMSG_SPACE(array.array("i").itemsize * 4)
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("startup control socket deadline expired")
            sock.settimeout(remaining)
            try:
                chunk, ancdata, msg_flags, _addr = sock.recvmsg(4096, cmsg_space, _MSG_CMSG_CLOEXEC)
            except TimeoutError:
                raise TimeoutError("startup control socket deadline expired") from None
            for cmsg_level, cmsg_type, cmsg_data in ancdata:
                if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
                    received = array.array("i")
                    usable = len(cmsg_data) - (len(cmsg_data) % received.itemsize)
                    received.frombytes(cmsg_data[:usable])
                    for fd in received:
                        with contextlib.suppress(OSError):
                            os.set_inheritable(fd, False)
                        fds.append(fd)
            if msg_flags & getattr(socket, "MSG_CTRUNC", 0):
                raise StateIOError(
                    "truncated ancillary control data on _exec socket",
                    code="invalid_exec_wire",
                )
            if not chunk:
                if not buf:
                    _close_fds(fds)
                    return None, []
                raise StateIOError(
                    "incomplete control socket frame without newline",
                    code="invalid_exec_wire",
                )
            nl = chunk.find(b"\n")
            if nl != -1:
                buf.extend(chunk[:nl])
                if len(buf) > _MAX_WIRE_LINE_BYTES:
                    raise StateIOError("control socket message too large", code="invalid_exec_wire")
                return bytes(buf), fds
            buf.extend(chunk)
            if len(buf) > _MAX_WIRE_LINE_BYTES:
                raise StateIOError("control socket message too large", code="invalid_exec_wire")
    except BaseException:
        _close_fds(fds)
        raise


def _send_json_line(
    sock: socket.socket,
    payload: Mapping[str, object],
    *,
    deadline: float,
    pass_fd: int | None = None,
) -> None:
    import json

    raw = (json.dumps(payload, separators=(",", ":"), ensure_ascii=True) + "\n").encode("utf-8")
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("startup control socket deadline expired")
    sock.settimeout(remaining)
    if pass_fd is not None:
        anc = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [pass_fd]))]
        sent = sock.sendmsg([raw[:1]], anc)
        if sent <= 0:
            raise OSError(errno.EPIPE, "failed to transmit pinned cwd descriptor")
        if sent < len(raw):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("startup control socket deadline expired")
            sock.settimeout(remaining)
            sock.sendall(raw[sent:])
    else:
        sock.sendall(raw)


def _enter_pinned_cwd(
    cwd: str,
    expected_dev: int,
    expected_ino: int,
    *,
    pinned_fd: int,
) -> tuple[bool, int | None, str]:
    """Verify `(st_dev, st_ino)` while holding transferred `pinned_fd` open, then `fchdir`."""
    try:
        reject_protected_path(cwd)
    except PathError:
        return False, errno.EACCES, "cwd_protected"

    # Walk components relative to `/` with O_DIRECTORY | O_NOFOLLOW so no ancestor symlink slips in.
    root, parts = _directory_parts(cwd)
    if ".." in parts:
        return False, errno.EINVAL, "cwd_invalid"

    try:
        pinned_info = os.fstat(pinned_fd)
    except OSError as exc:
        return False, exc.errno, "cwd_open_failed"
    if not stat.S_ISDIR(pinned_info.st_mode):
        return False, errno.ENOTDIR, "cwd_not_directory"
    if pinned_info.st_dev != expected_dev or pinned_info.st_ino != expected_ino:
        return False, None, "cwd_identity_mismatch"

    dir_fd = -1
    try:
        dir_fd = open_directory_fd(root, allow_search_only=bool(parts))
        for index, part in enumerate(parts, start=1):
            next_fd = open_directory_fd(part, dir_fd=dir_fd, allow_search_only=index < len(parts))
            os.close(dir_fd)
            dir_fd = next_fd
        info = os.fstat(dir_fd)
        if not stat.S_ISDIR(info.st_mode):
            return False, errno.ENOTDIR, "cwd_not_directory"
        if info.st_dev != expected_dev or info.st_ino != expected_ino:
            return False, None, "cwd_identity_mismatch"
        os.fchdir(pinned_fd)
        return True, None, "ok"
    except OSError as exc:
        reason = "cwd_symlink_rejected" if exc.errno == errno.ELOOP else "cwd_open_failed"
        return False, exc.errno, reason
    finally:
        if dir_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(dir_fd)


def _load_libc() -> ctypes.CDLL:
    import ctypes

    # Resolve ptrace from the libc already loaded by the Linux interpreter.
    libc = ctypes.CDLL(None, use_errno=True)
    libc.ptrace.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
    libc.ptrace.restype = ctypes.c_long
    return libc


def _spawn_linux_ptrace_verified(
    argv: tuple[str, ...],
    final_env: dict[str, str],
    invocation_id: str,
) -> tuple[ExecStartupReply, int | None]:
    """Fork and prove completed `execve` on Linux via `PTRACE_EVENT_EXEC`, then `PTRACE_DETACH`."""
    # Load the Linux proof runtime only after the authenticated handoff, before
    # fork. The child must use no imports or filesystem opens before execve.
    import ctypes
    import signal

    libc = _load_libc()

    def ptrace_call(request: int, pid: int, addr: int, data: int) -> int:
        ctypes.set_errno(0)
        res = int(libc.ptrace(request, pid, ctypes.c_void_p(addr), ctypes.c_void_p(data)))
        if res == -1:
            err = ctypes.get_errno()
            if err != 0:
                raise OSError(err, os.strerror(err))
        return res

    err_r, err_w = os.pipe()
    os.set_inheritable(err_r, False)
    os.set_inheritable(err_w, False)
    # Keep err_w open across fork with O_CLOEXEC so successful execve closes it automatically.
    # (os.pipe() already sets O_CLOEXEC on Python 3.4+; set explicitly for defense-in-depth.)

    pid = os.fork()
    if pid == 0:
        # Pure-syscall post-fork child block: zero Python imports, zero file opens.
        os.close(err_r)
        try:
            ctypes.set_errno(0)
            rc = int(libc.ptrace(_PTRACE_TRACEME, 0, None, None))
            if rc == -1:
                err = ctypes.get_errno() or errno.EPERM
                os.write(err_w, f"PTRACE_ERR:{err}".encode("ascii"))
                os.close(err_w)
                os._exit(126)
            os.kill(os.getpid(), signal.SIGSTOP)
            # Python ignores SIGPIPE. Give the exec target the native default.
            signal.signal(signal.SIGPIPE, signal.SIG_DFL)
            os.execve(argv[0], list(argv), final_env)
        except OSError as exc:
            err = exc.errno or errno.ENOENT
            with contextlib.suppress(OSError):
                os.write(err_w, f"EXEC_ERR:{err}".encode("ascii"))
            with contextlib.suppress(OSError):
                os.close(err_w)
            os._exit(127)
        os._exit(127)

    # Parent `_exec` process.
    os.close(err_w)

    def _read_err_pipe() -> str:
        chunks = bytearray()
        try:
            while True:
                data = os.read(err_r, 256)
                if not data:
                    break
                chunks.extend(data)
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                os.close(err_r)
        return chunks.decode("ascii", "replace").strip()

    try:
        # Step 1: Wait for the initial SIGSTOP (or early child exit/death on PTRACE_ERR/SIGKILL).
        _, status = os.waitpid(pid, 0)
        if not os.WIFSTOPPED(status):
            msg = _read_err_pipe()
            if msg.startswith("PTRACE_ERR:"):
                return (
                    ExecStartupReply(
                        schema_version=1,
                        invocation_id=invocation_id,
                        status="indeterminate",
                        reason="exec_proof_unavailable",
                    ),
                    None,
                )
            if msg.startswith("EXEC_ERR:"):
                err_code = int(msg.split(":", 1)[1])
                return (
                    ExecStartupReply(
                        schema_version=1,
                        invocation_id=invocation_id,
                        status="spawn_failed",
                        errno=err_code,
                        reason=os.strerror(err_code),
                    ),
                    None,
                )
            return (
                ExecStartupReply(
                    schema_version=1,
                    invocation_id=invocation_id,
                    status="indeterminate",
                    reason="exec_not_completed",
                ),
                None,
            )

        # Step 2: Arm PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL and resume child into execve.
        try:
            ptrace_call(
                _PTRACE_SETOPTIONS,
                pid,
                0,
                _PTRACE_O_TRACEEXEC | _PTRACE_O_EXITKILL,
            )
            sig_to_deliver = 0 if os.WSTOPSIG(status) == signal.SIGSTOP else os.WSTOPSIG(status)
            ptrace_call(_PTRACE_CONT, pid, 0, sig_to_deliver)
        except OSError:
            with contextlib.suppress(OSError):
                os.kill(pid, signal.SIGKILL)
            with contextlib.suppress(OSError):
                os.waitpid(pid, 0)
            _read_err_pipe()
            return (
                ExecStartupReply(
                    schema_version=1,
                    invocation_id=invocation_id,
                    status="indeterminate",
                    reason="exec_proof_unavailable",
                ),
                None,
            )

        # Step 3: Loop until PTRACE_EVENT_EXEC (completed execve) or child death/error.
        while True:
            _, status = os.waitpid(pid, 0)
            if os.WIFSTOPPED(status):
                stop_sig = os.WSTOPSIG(status)
                event = status >> 16
                if stop_sig == signal.SIGTRAP and event == _PTRACE_EVENT_EXEC:
                    # exec_binprm() succeeded! Detach immediately clearing PTRACE_O_EXITKILL.
                    ptrace_call(_PTRACE_DETACH, pid, 0, 0)
                    _read_err_pipe()
                    return (
                        ExecStartupReply(
                            schema_version=1,
                            invocation_id=invocation_id,
                            status="spawned",
                            child_pid=pid,
                        ),
                        pid,
                    )
                # Forward any unrelated stop signal and keep waiting for PTRACE_EVENT_EXEC.
                deliver = 0 if stop_sig == signal.SIGSTOP else stop_sig
                try:
                    ptrace_call(_PTRACE_CONT, pid, 0, deliver)
                except OSError:
                    with contextlib.suppress(OSError):
                        os.kill(pid, signal.SIGKILL)
                    with contextlib.suppress(OSError):
                        os.waitpid(pid, 0)
                    _read_err_pipe()
                    return (
                        ExecStartupReply(
                            schema_version=1,
                            invocation_id=invocation_id,
                            status="indeterminate",
                            reason="exec_not_completed",
                        ),
                        None,
                    )
                continue
            # Child exited or was killed by signal (e.g., pre-exec _exit(23), SIGKILL, or
            # post-rename PT_LOAD SIGSEGV before fs/exec.c:1723) without PTRACE_EVENT_EXEC!
            msg = _read_err_pipe()
            if msg.startswith("EXEC_ERR:"):
                err_code = int(msg.split(":", 1)[1])
                return (
                    ExecStartupReply(
                        schema_version=1,
                        invocation_id=invocation_id,
                        status="spawn_failed",
                        errno=err_code,
                        reason=os.strerror(err_code),
                    ),
                    None,
                )
            if msg.startswith("PTRACE_ERR:"):
                return (
                    ExecStartupReply(
                        schema_version=1,
                        invocation_id=invocation_id,
                        status="indeterminate",
                        reason="exec_proof_unavailable",
                    ),
                    None,
                )
            return (
                ExecStartupReply(
                    schema_version=1,
                    invocation_id=invocation_id,
                    status="indeterminate",
                    reason="exec_not_completed",
                ),
                None,
            )
    except OSError:
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGKILL)
        with contextlib.suppress(OSError):
            os.waitpid(pid, 0)
        _read_err_pipe()
        return (
            ExecStartupReply(
                schema_version=1,
                invocation_id=invocation_id,
                status="indeterminate",
                reason="exec_not_completed",
            ),
            None,
        )


def _spawn_darwin_posix_spawn(
    argv: tuple[str, ...],
    final_env: dict[str, str],
    invocation_id: str,
) -> tuple[ExecStartupReply, int | None]:
    """Spawn on Darwin via atomic `os.posix_spawn` kernel syscall."""
    import signal

    try:
        child_pid = os.posix_spawn(argv[0], list(argv), final_env, setsigdef=(signal.SIGPIPE,))
    except OSError as exc:
        return (
            ExecStartupReply(
                schema_version=1,
                invocation_id=invocation_id,
                status="spawn_failed",
                errno=exc.errno,
                reason=os.strerror(exc.errno) if exc.errno else "posix_spawn_failed",
            ),
            None,
        )
    return (
        ExecStartupReply(
            schema_version=1,
            invocation_id=invocation_id,
            status="spawned",
            child_pid=child_pid,
        ),
        child_pid,
    )


def _spawn_verified_target(
    argv: tuple[str, ...],
    final_env: dict[str, str],
    invocation_id: str,
) -> tuple[ExecStartupReply, int | None]:
    if sys.platform == "darwin":
        return _spawn_darwin_posix_spawn(argv, final_env, invocation_id)
    if sys.platform.startswith("linux"):
        return _spawn_linux_ptrace_verified(argv, final_env, invocation_id)
    return (
        ExecStartupReply(
            schema_version=1,
            invocation_id=invocation_id,
            status="indeterminate",
            reason="exec_proof_unavailable",
        ),
        None,
    )


def _parent_departed(sock: socket.socket) -> bool:
    sock.setblocking(False)
    try:
        return sock.recv(1) == b""
    except BlockingIOError:
        return False
    except OSError:
        return True


@contextlib.contextmanager
def _completion_cleanup(dir_fd: int, name: str, expected: os.stat_result) -> Iterator[bool]:
    """Serialize the two possible cleaners on the published inode, without waiting."""
    import fcntl

    from sheba._safe_write import _stat_file_at

    current = _stat_file_at(dir_fd, name)
    if current is None or not os.path.samestat(current, expected):
        yield False
        return
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        yield os.path.samestat(os.fstat(fd), expected)
    finally:
        os.close(fd)


def _write_completion_record(
    status_dir: str,
    status_basename: str,
    record: ExecCompletionRecord,
    *,
    parent: socket.socket | None = None,
) -> None:
    import json

    from sheba._safe_path import _check_filename, _directory_fd
    from sheba._safe_write import _publish_staged_at, _staged_file, unlink_matching_file

    payload = (
        json.dumps(record.to_dict(), separators=(",", ":"), ensure_ascii=True) + "\n"
    ).encode("utf-8")
    _check_filename(status_basename)
    temp_name = ".sheba-tmp-" + os.urandom(8).hex()
    published = notified = False

    def mark_published() -> None:
        nonlocal published, notified
        published = True
        if parent is not None:
            # A correctly formatted file at the expected name is not evidence
            # of publication. Bind the record to this authenticated connection.
            with contextlib.suppress(OSError):
                parent.setblocking(False)
                parent.sendall(_PUBLICATION_RECEIPT.pack(info.st_dev, info.st_ino))
                notified = True

    with _directory_fd(status_dir, required_mode=0o700) as dir_fd:
        try:
            with _staged_file(
                dir_fd, temp_name, payload, 0o600, linked_target=status_basename
            ) as info:
                _publish_staged_at(
                    dir_fd,
                    temp_name,
                    status_basename,
                    (info.st_dev, info.st_ino),
                    allow_existing=False,
                    on_committed=mark_published,
                )
        finally:
            # If the parent checked before publication, its write end is already closed.
            # Otherwise the parent will find the record when it closes and checks.
            if published and parent is not None and (not notified or _parent_departed(parent)):
                with _completion_cleanup(dir_fd, status_basename, info) as owned:
                    if owned:
                        unlink_matching_file(
                            dir_fd,
                            status_basename,
                            expected_dev=info.st_dev,
                            expected_ino=info.st_ino,
                        )


def _wait_child_and_supervise(
    child_pid: int,
) -> tuple[Literal["exited", "signaled"], int | None, int | None, bool]:
    """Supervise foreground PTY child: ignore SIGINT/SIGQUIT, forward SIGTERM/SIGHUP.

    Returns `(outcome, exit_code, sig, received_sighup)` where `received_sighup` is
    `True` when `_exec` itself received `SIGHUP` (external pane/PTY closure).
    """
    import signal

    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGQUIT, signal.SIG_IGN)
    received_sighup = False

    def _forward(signum: int, _frame: Any) -> None:
        nonlocal received_sighup
        if signum == signal.SIGHUP:
            received_sighup = True
        with contextlib.suppress(OSError):
            os.kill(child_pid, signum)

    signal.signal(signal.SIGTERM, _forward)
    signal.signal(signal.SIGHUP, _forward)

    while True:
        try:
            _, status = os.waitpid(child_pid, 0)
            break
        except InterruptedError:
            continue

    if os.WIFEXITED(status):
        return "exited", os.WEXITSTATUS(status), None, received_sighup
    if os.WIFSIGNALED(status):
        return "signaled", None, os.WTERMSIG(status), received_sighup
    return "exited", 1, None, received_sighup


def _parse_exec_cli_args(argv: Sequence[str]) -> tuple[str, str] | None:
    endpoint: str | None = None
    invocation_id: str | None = None
    idx = 0
    while idx < len(argv):
        token = argv[idx]
        if token == "--endpoint" and idx + 1 < len(argv):
            endpoint = argv[idx + 1]
            idx += 2
        elif token == "--id" and idx + 1 < len(argv):
            invocation_id = argv[idx + 1]
            idx += 2
        else:
            return None
    if not endpoint or not _is_valid_invocation_id(invocation_id):
        return None
    try:
        endpoint = normalize_local_unix_socket_path(endpoint, allow_unix_url=False)
    except (InvalidInputError, PathError):
        return None
    return endpoint, invocation_id


def exec_entrypoint(argv: Sequence[str]) -> int:
    """Private early-dispatched `sheba _exec` helper runtime (zero config/credential reads)."""
    parsed = _parse_exec_cli_args(argv)
    if parsed is None:
        return 2
    endpoint, invocation_id = parsed

    # The parent enforces its configured deadline. Leave a margin above the longest startup.
    deadline = time.monotonic() + max(REX_TIMEOUT_RANGE) + 5.0
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(max(0.1, deadline - time.monotonic()))
        sock.connect(endpoint)
        peer_uid, _ = _get_peer_credentials(sock)
        if peer_uid != os.geteuid():
            return 6

        hello = ExecHello(
            schema_version=1,
            invocation_id=invocation_id,
            executable=os.path.abspath(sys.executable),
            package_root=_expected_package_root(),
        )
        _send_json_line(sock, hello.to_dict(), deadline=deadline)

        env_raw, received_fds = _recv_line_with_fds(sock, deadline=deadline)
        if env_raw is None or len(received_fds) != 1:
            _close_fds(received_fds)
            return 6
        received_cwd_fd = received_fds[0]
        try:
            env_obj = _strict_loads_object(env_raw, context="ExecEnvelope")
            envelope = ExecEnvelope.from_dict(env_obj)
            if envelope.invocation_id != invocation_id:
                return 6

            ok_cwd, cwd_errno, cwd_reason = _enter_pinned_cwd(
                envelope.cwd,
                envelope.cwd_dev,
                envelope.cwd_ino,
                pinned_fd=received_cwd_fd,
            )
        finally:
            with contextlib.suppress(OSError):
                os.close(received_cwd_fd)
        if not ok_cwd:
            reply = ExecStartupReply(
                schema_version=1,
                invocation_id=invocation_id,
                status="spawn_failed",
                errno=cwd_errno,
                reason=cwd_reason,
            )
            with contextlib.suppress(OSError):
                _send_json_line(sock, reply.to_dict(), deadline=deadline)
            return 5

        final_env = build_child_launch_env(
            envelope.env,
            scrub_env_names=envelope.scrub_env_names,
            pane_env=os.environ,
        )
        reply, child_pid = _spawn_verified_target(envelope.argv, final_env, invocation_id)
        with contextlib.suppress(OSError):
            _send_json_line(sock, reply.to_dict(), deadline=deadline)
        if reply.status != "spawned" or child_pid is None:
            return 5 if reply.status == "spawn_failed" else 6
        if envelope.mode == "detached_supervised":
            sock.close()

        outcome, exit_code, sig, received_sighup = _wait_child_and_supervise(child_pid)
        if envelope.mode == "detached_supervised":
            if outcome == "exited" and exit_code is not None:
                return exit_code
            return 128 + (sig or 1)

        if received_sighup:
            import signal

            # External pane/PTY closure (e.g. tmux kill-pane / rex block close): child was
            # forwarded SIGHUP and reaped; suppress ExecCompletionRecord so the parent observes
            # external closure rather than fabricating a normal SIGNALED(1) completion.
            return 128 + int(signal.SIGHUP)

        assert envelope.status_dir is not None and envelope.status_basename is not None
        record = ExecCompletionRecord(
            schema_version=1,
            invocation_id=invocation_id,
            outcome=outcome,
            exit_code=exit_code,
            signal=sig,
        )
        # Reap even if the parent rejected the proof. The acknowledgement is
        # already buffered after a long wait.
        publish = False
        with contextlib.suppress(OSError):
            sock.settimeout(max(0.0, deadline - time.monotonic()))
            publish = sock.recv(1) == _PUBLICATION_ACK
        if publish:
            _write_completion_record(
                envelope.status_dir, envelope.status_basename, record, parent=sock
            )
        if envelope.notify_completion:
            # Let process exit release the socket and PTY together. Closing
            # the socket before Python shutdown can wake the parent while
            # tmux still has our pane selected for the next split.
            os._exit(0)
        # For Rex (no wakeup): exit with target exit_code, or 0 on target signal so
        # rex wait exit_code == -1 unambiguously means `_exec` itself died abnormally.
        if outcome == "exited" and exit_code is not None:
            return exit_code
        return 0
    except Exception:
        return 6
    finally:
        # On failure, EOF still wakes the caller to verify the server and record.
        sock.close()
