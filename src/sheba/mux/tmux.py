"""tmux control calls used by the visible pane adapter."""

from __future__ import annotations

import os
import subprocess
import time
import unicodedata
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass

from sheba import _safe_path
from sheba._errors import ExitCode, HostUnavailableError, InvalidInputError, PathError, StateIOError
from sheba._process import waitable_children
from sheba.mux import _tmux_meta
from sheba.mux._tmux_meta import _TmuxControlTimeout, _TmuxStartupExpired

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Literal

    from sheba.mux._tmux_adapter import TmuxAdapter as TmuxAdapter

    _SocketPolicy = Literal["tmux_explicit", "tmux_named"]

__all__ = ("TmuxAdapter",)


def __getattr__(name: str) -> type[TmuxAdapter]:
    if name == "TmuxAdapter":
        from sheba.mux._tmux_adapter import TmuxAdapter

        return TmuxAdapter
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


# tmux 3.5a sanitizes literal tabs in CLI output. Send printable separators and
# quote free-form fields so that literal backslashes in labels and paths round-trip.
_IDENTITY_FORMAT = r"#{pid}\t#{socket_path}"
_VERSIONED_IDENTITY_FORMAT = r"#{pid}\t#{version}\t#{socket_path}"
_RPC_ERRORS = (HostUnavailableError, InvalidInputError, PathError, StateIOError)
_LAUNCH_SERVER_CHANGED = "sheba-server-changed"


def _binary_unavailable() -> HostUnavailableError:
    return HostUnavailableError(
        "tmux executable is unavailable",
        code="mux_binary_unavailable",
        hint="Install tmux on the caller's PATH or configure [mux.tmux].binary.",
    )


def _server_unavailable(message: str = "local tmux server is unavailable") -> HostUnavailableError:
    return HostUnavailableError(
        message,
        code="mux_server_unavailable",
        hint="Start the selected private tmux server or set [mux.tmux].socket or socket_name.",
    )


def _validate_binary_path(path: str) -> None:
    if (
        not _safe_path.is_os_representable_path(path)
        or not path.startswith("/")
        or path.startswith("//")
        or path == "/"
        or os.path.normpath(path) != path
        or any(unicodedata.category(char) == "Cc" for char in path)
    ):
        raise InvalidInputError("expected a canonical absolute tmux executable path")
    _safe_path.reject_protected_path(path)


def _verify_socket(path: str, policy: _SocketPolicy) -> None:
    try:
        _safe_path.verify_local_unix_socket(path, policy=policy)
    except HostUnavailableError:
        raise _server_unavailable() from None
    except PathError as exc:
        if exc.exit_code == ExitCode.INVALID_INPUT_OR_SECURITY:
            raise InvalidInputError("unsafe tmux socket path", code="unsafe_tmux_socket") from None
        raise


@dataclass(frozen=True)
class _TmuxEndpoint:
    binary: str
    path: str
    policy: _SocketPolicy

    def command(self, *args: str) -> list[str]:
        _verify_socket(self.path, self.policy)
        # The tmux CLI parses a trailing semicolon as a command separator.
        escaped = [arg[:-1] + r"\;" if arg.endswith(";") else arg for arg in args]
        return [self.binary, "-S", self.path, *escaped]


def _quote_command_argument(value: str) -> str:
    # if-shell parses its command with tmux's config grammar. Encode special
    # bytes as quoted octal escapes so they reach the literal argv.
    encoded = "".join(
        chr(byte) if 32 <= byte < 127 and byte not in b'\\"$~' else f"\\{byte:03o}"
        for byte in os.fsencode(value)
    )
    return f'"{encoded}"'


def _server_matches(pid: int, path: str) -> str:
    literal_path = path.replace("#", "##").replace(",", "#,").replace("}", "#}")
    return f"#{{&&:#{{==:#{{pid}},{pid}}},#{{==:#{{socket_path}},{literal_path}}}}}"


def _guarded_launch(pid: int, path: str, session: str, argv: list[str]) -> list[str] | None:
    """Authorize the server and session on the connection executing creation."""
    command = " ".join(map(_quote_command_argument, argv))
    if len(command) > 8192:
        # Leave room for the guard and framing in the tmux client command message.
        return None
    identity = _server_matches(pid, path)
    session_match = f"#{{==:#{{session_id}},{session}}}"
    return [
        "if-shell",
        "-F",
        "-t",
        session,
        f"#{{&&:{identity},{session_match}}}",
        command,
        f"display-message -p {_LAUNCH_SERVER_CHANGED}",
    ]


def _query_metadata(
    endpoint: _TmuxEndpoint, *args: str, timeout: float
) -> tuple[int, subprocess.CompletedProcess[str]] | None:
    _verify_socket(endpoint.path, endpoint.policy)
    return _tmux_meta.query(endpoint.path, args, timeout=timeout)


def _startup_remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise _TmuxStartupExpired()
    return remaining


def _launch_via_socket(
    endpoint: _TmuxEndpoint, command: list[str], *, server_pid: int, timeout: float, deadline: float
) -> subprocess.CompletedProcess[str] | None:
    _startup_remaining(deadline)
    _verify_socket(endpoint.path, endpoint.policy)
    reply = _tmux_meta.query(
        endpoint.path, tuple(command), timeout=timeout, launch_pid=server_pid, deadline=deadline
    )
    return reply[1] if reply is not None else None


def _run_rpc(
    endpoint: _TmuxEndpoint,
    *args: str,
    timeout: float,
    deadline: float | None = None,
    env: Mapping[str, str] | None = None,
    cwd: str | None = None,
    listing_identity: bool = False,
) -> subprocess.CompletedProcess[str]:
    if deadline is not None:
        _startup_remaining(deadline)
    command = endpoint.command(*args)
    if listing_identity:
        # Query identity first so even a missing session has identity evidence
        # from the same command queue. A failed listing stops subsequent commands.
        command[3:3] = ("display-message", "-p", r"#{pid}\t#{q:socket_path}", ";")
    startup_limited = False
    try:
        with waitable_children():
            if deadline is not None:
                remaining = _startup_remaining(deadline)
                startup_limited = remaining < timeout
                timeout = min(timeout, remaining)
            return subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                errors="surrogateescape",
                check=False,
                timeout=timeout,
                env=env,
                cwd=cwd,
            )
    except subprocess.TimeoutExpired:
        raise _TmuxControlTimeout(startup_limited=startup_limited) from None
    except OSError:
        raise _binary_unavailable() from None


def _decimal(value: str) -> int | None:
    if value.isascii() and value.isdecimal():
        with suppress(ValueError):
            return int(value)
    return None


def _server_identity(
    result: subprocess.CompletedProcess[str], *, versioned: bool = False
) -> tuple[int, str, str] | None:
    if result.returncode:
        return None
    row = result.stdout.rstrip("\n")
    separator = "\t" if "\t" in row else r"\t"
    fields = row.split(separator, maxsplit=2 if versioned else 1)
    if len(fields) != (3 if versioned else 2):
        return None
    return _server_identity_fields(fields[0], fields[-1], fields[1] if versioned else "")


def _server_identity_fields(
    pid_text: str, socket_path: str, version: str
) -> tuple[int, str, str] | None:
    pid = _decimal(pid_text)
    if not pid:
        return None
    try:
        path = _safe_path.normalize_local_unix_socket_path(socket_path)
        return pid, os.path.realpath(path), version
    except InvalidInputError:
        return None
