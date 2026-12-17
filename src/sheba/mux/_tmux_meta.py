"""tmux metadata and guarded launch over the local imsg protocol."""

from __future__ import annotations

import os
import socket
import struct
import subprocess
import sys
import time

from sheba._errors import StateIOError
from sheba.mux.exec_helper import _get_peer_credentials

# tmux protocol 8, as defined in tmux-protocol.h and compat/imsg.h. For
# descriptor-free messages, the old and new headers agree on little-endian hosts.
_PROTOCOL_VERSION = 8
_HEADER = struct.Struct("=IIII")
_INT = struct.Struct("=i")
_WRITE_OPEN = struct.Struct("=iii")
_WRITE_READY = struct.Struct("=ii")
_MAX_MESSAGE = 16384
_MAX_OUTPUT = 4 * 1024 * 1024
_IDENTIFY_FLAGS = 100
_CLIENT_UTF8 = 0x10000
_IDENTIFY_TTY = 102
_IDENTIFY_DONE = 106
_IDENTIFY_PID = 107
_IDENTIFY_CWD = 108
_COMMAND = 200
_EXIT = 203
_OPEN = 303
_DATA = 304
_READY = 305


class _TmuxControlTimeout(StateIOError):
    def __init__(self, *, startup_limited: bool = False) -> None:
        super().__init__("tmux control command timed out", code="server_disconnected")
        self.startup_limited = startup_limited


class _TmuxStartupExpired(StateIOError):
    def __init__(self) -> None:
        super().__init__("tmux startup deadline expired", code="indeterminate")


def query(
    path: str,
    command: tuple[str, ...],
    *,
    timeout: float,
    launch_pid: int | None = None,
    deadline: float | None = None,
) -> tuple[int, subprocess.CompletedProcess[str]] | None:
    """Use the CLI fallback only when retrying cannot repeat a pane creation."""
    if sys.platform != "linux" or sys.byteorder != "little":
        return None
    if launch_pid is None:
        if len(command) != 3 or command[:2] not in {
            ("list-sessions", "-F"),
            ("display-message", "-p"),
        }:
            return None
    elif len(command) != 7 or command[:3] != ("if-shell", "-F", "-t"):
        return None
    request = _INT.pack(len(command)) + b"".join(os.fsencode(arg) + b"\0" for arg in command)
    if _HEADER.size + len(request) > _MAX_MESSAGE:
        return None
    caller_pid = os.getpid()
    rpc_deadline = time.monotonic() + timeout
    io_deadline = min(rpc_deadline, deadline) if deadline is not None else rpc_deadline

    try:
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    except OSError:
        return None
    with conn:

        def set_remaining_timeout() -> None:
            now = time.monotonic()
            if not launch_submitted and deadline is not None and now >= deadline:
                raise _TmuxStartupExpired()
            remaining = io_deadline - now
            if remaining <= 0:
                raise TimeoutError
            conn.settimeout(remaining)

        def pack(kind: int, payload: bytes = b"") -> bytes:
            return (
                _HEADER.pack(kind, _HEADER.size + len(payload), _PROTOCOL_VERSION, caller_pid)
                + payload
            )

        def receive(size: int) -> bytes:
            parts = bytearray()
            while len(parts) < size:
                set_remaining_timeout()
                part = conn.recv(size - len(parts))
                if not part:
                    raise EOFError
                parts.extend(part)
            return bytes(parts)

        launch_submitted = False
        try:
            set_remaining_timeout()
            conn.connect(path)
            peer_uid, peer_pid = _get_peer_credentials(conn)
            if peer_uid != os.geteuid() or not peer_pid or conn.getpeername() != path:
                raise StateIOError(
                    "tmux control peer could not be verified", code="server_disconnected"
                )
            if launch_pid is not None and peer_pid != launch_pid:
                raise StateIOError("tmux server disconnected", code="server_disconnected")
            frame = (
                pack(_IDENTIFY_FLAGS, _INT.pack(_CLIENT_UTF8))
                + pack(_IDENTIFY_TTY, b"\0")
                + pack(_IDENTIFY_PID, _INT.pack(caller_pid))
                + pack(_IDENTIFY_CWD, b"/\0")
                + pack(_IDENTIFY_DONE)
                + pack(_COMMAND, request)
            )
            set_remaining_timeout()
            # A failed send can have delivered the complete command already.
            launch_submitted = launch_pid is not None
            conn.sendall(frame)
            output: dict[int, bytearray] = {}
            total = 0
            while True:
                kind, length, version, _ = _HEADER.unpack(receive(_HEADER.size))
                if not _HEADER.size <= length <= _MAX_MESSAGE or version != _PROTOCOL_VERSION:
                    raise ValueError("unsupported tmux reply")
                data = receive(length - _HEADER.size)
                if kind == _OPEN:
                    stream, fd, flags = _WRITE_OPEN.unpack(data)
                    if fd != stream or stream not in {1, 2} or flags or stream in output:
                        raise ValueError("invalid tmux output stream")
                    output[stream] = bytearray()
                    set_remaining_timeout()
                    conn.sendall(pack(_READY, _WRITE_READY.pack(stream, 0)))
                elif kind == _DATA:
                    stream = _INT.unpack_from(data)[0]
                    total += len(data) - _INT.size
                    if stream not in output or total > _MAX_OUTPUT:
                        raise ValueError("invalid tmux output data")
                    output[stream].extend(data[_INT.size :])
                elif kind == _EXIT:
                    rc = _INT.unpack(data)[0] if data else 0
                    stdout, stderr = (
                        os.fsdecode(bytes(output.get(stream, b""))) for stream in (1, 2)
                    )
                    return peer_pid, subprocess.CompletedProcess(command, rc, stdout, stderr)
                else:
                    raise ValueError("unsupported tmux message")
        except TimeoutError:
            raise _TmuxControlTimeout(startup_limited=io_deadline < rpc_deadline) from None
        except (EOFError, OSError, OverflowError, ValueError, struct.error):
            if launch_submitted:
                raise StateIOError(
                    "tmux pane creation could not be confirmed", code="indeterminate"
                ) from None
            return None
