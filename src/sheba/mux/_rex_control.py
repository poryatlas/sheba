"""A synchronous local client for Rex's documented revision 31 control API."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import socket
import struct
import time
from collections.abc import Callable
from contextlib import suppress

from sheba._errors import HostUnavailableError, StateIOError
from sheba.mux.exec_helper import _get_peer_credentials

_PROTOCOL = "rex.control.v1"
_REVISION = 31
_HTTP_LIMIT = 16 * 1024
_MESSAGE_LIMIT = 8 * 1024 * 1024
_WEBSOCKET_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def server_unavailable() -> HostUnavailableError:
    return HostUnavailableError(
        "rex server is unavailable on the selected local socket",
        code="mux_server_unavailable",
        hint="Start the selected private Rex server or configure [mux.rex].socket.",
    )


def invalid_metadata() -> StateIOError:
    return StateIOError("rex returned invalid metadata", code="invalid_rex_metadata")


def json_object(raw: bytes | bytearray) -> dict[str, object]:
    def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
        value = dict(pairs)
        if len(value) != len(pairs):
            raise ValueError("duplicate JSON key")
        return value

    def reject_constant(_value: str) -> None:
        raise ValueError("non-finite JSON constant")

    def finite_float(token: str) -> float:
        value = float(token)
        if not math.isfinite(value):
            raise ValueError("non-finite JSON number")
        return value

    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique_object,
            parse_constant=reject_constant,
            parse_float=finite_float,
        )
    except (ValueError, RecursionError):
        raise invalid_metadata() from None
    if not isinstance(value, dict):
        raise invalid_metadata()
    return value


class RexMethodError(HostUnavailableError):
    def __init__(self) -> None:
        super().__init__("rex declined a control request", code="mux_server_unavailable")


class RexControl:
    """Local, uncompressed Rex WebSocket; one bounded request at a time."""

    def __init__(self, conn: socket.socket, timeout: float) -> None:
        self._conn = conn
        self._timeout = timeout
        self._buffer = bytearray()
        self._limit = _MESSAGE_LIMIT
        self._next_id = 0
        self.attached_all = False

    @classmethod
    def connect(
        cls,
        path: str,
        timeout: float,
        verify_socket: Callable[[], None],
        *,
        deadline: float | None = None,
    ) -> RexControl | None:
        """Return None only for a verified negotiation below revision 31."""
        verify_socket()
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        control = cls(conn, timeout)
        budget = time.monotonic() + timeout
        deadline = budget if deadline is None else min(deadline, budget)
        keep = False
        try:
            control._set_deadline(deadline)
            conn.connect(path)
            uid, _ = _get_peer_credentials(conn)
            if uid != os.geteuid():
                raise server_unavailable()
            verify_socket()
            control._upgrade(deadline)
            control._send_json(
                {
                    "type": "hello",
                    "api_revision": _REVISION,
                    "client": {"kind": "cli", "name": "sheba"},
                },
                deadline,
            )
            welcome = control._read_message(deadline)
            revision = welcome.get("api_revision", 0)
            limits = welcome.get("limits")
            limit = limits.get("max_message_bytes") if isinstance(limits, dict) else None
            if (
                welcome.get("type") != "welcome"
                or welcome.get("protocol") != _PROTOCOL
                or type(revision) is not int
                or not 0 <= revision <= _REVISION
                or type(limit) is not int
                or limit < 65536
            ):
                raise invalid_metadata()
            control._limit = min(limit, _MESSAGE_LIMIT)
            if revision < _REVISION:
                control.close()
                return None
            keep = True
            return control
        except OSError:
            raise server_unavailable() from None
        finally:
            if not keep:
                conn.close()

    def close(self) -> None:
        with suppress(OSError):
            self._write_frame(8, b"\x03\xe8", time.monotonic() + 0.05)
        with suppress(OSError):
            self._conn.close()

    def request(
        self, method: str, payload: dict[str, object], *, deadline: float | None = None
    ) -> dict[str, object]:
        budget = time.monotonic() + self._timeout
        deadline = budget if deadline is None else min(deadline, budget)
        self._next_id += 1
        request_id = str(self._next_id)
        try:
            self._send_json(
                {"type": "request", "id": request_id, "method": method, "payload": payload},
                deadline,
            )
            while True:
                reply = self._read_message(deadline)
                if reply.get("type") == "response":
                    break
        except OSError:
            raise server_unavailable() from None
        if reply.get("id") != request_id:
            raise invalid_metadata()
        sequence = reply.get("seq")
        if type(sequence) is not int or sequence < 0:
            raise invalid_metadata()
        result = reply.get("payload")
        error = reply.get("error")
        if (
            isinstance(error, dict)
            and "payload" not in reply
            and isinstance(error.get("code"), str)
            and type(error.get("status")) is int
        ):
            raise RexMethodError()
        if error is not None or not isinstance(result, dict):
            raise invalid_metadata()
        return result

    def _set_deadline(self, deadline: float) -> None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        self._conn.settimeout(remaining)

    def _receive(self, deadline: float) -> None:
        self._set_deadline(deadline)
        data = self._conn.recv(16384)
        if not data:
            raise ConnectionError
        self._buffer.extend(data)

    def _take(self, size: int, deadline: float) -> bytes:
        while len(self._buffer) < size:
            self._receive(deadline)
        data = bytes(self._buffer[:size])
        del self._buffer[:size]
        return data

    def _upgrade(self, deadline: float) -> None:
        key = base64.b64encode(os.urandom(16))
        self._set_deadline(deadline)
        self._conn.sendall(
            b"GET /api/control HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
            b"Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: "
            + key
            + b"\r\nSec-WebSocket-Protocol: "
            + _PROTOCOL.encode("ascii")
            + b"\r\n\r\n"
        )
        end = self._buffer.find(b"\r\n\r\n")
        while end < 0 and len(self._buffer) < _HTTP_LIMIT:
            self._receive(deadline)
            end = self._buffer.find(b"\r\n\r\n")
        if not 0 < end < _HTTP_LIMIT:
            raise invalid_metadata()
        status, *fields, _, _ = self._take(end + 4, deadline).split(b"\r\n")
        if status.split(b" ", 2)[:2] != [b"HTTP/1.1", b"101"]:
            raise server_unavailable()
        headers = {}
        for line in fields:
            name, delimiter, value = line.partition(b":")
            name = name.lower()
            if not delimiter or name in headers:
                raise invalid_metadata()
            headers[name] = value.strip()
        digest = hashlib.sha1(key + _WEBSOCKET_GUID, usedforsecurity=False).digest()
        accept = base64.b64encode(digest)
        connection = headers.get(b"connection", b"").lower().split(b",")
        if (
            headers.get(b"upgrade", b"").lower() != b"websocket"
            or b"upgrade" not in (token.strip() for token in connection)
            or headers.get(b"sec-websocket-accept") != accept
            or headers.get(b"sec-websocket-protocol") != _PROTOCOL.encode("ascii")
            or b"sec-websocket-extensions" in headers
        ):
            raise invalid_metadata()

    def _send_json(self, obj: dict[str, object], deadline: float) -> None:
        payload = json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        if len(payload) > self._limit:
            raise invalid_metadata()
        self._write_frame(1, payload, deadline)

    def _write_frame(self, opcode: int, payload: bytes, deadline: float) -> None:
        size = len(payload)
        if size < 126:
            header = bytes((0x80 | opcode, 0x80 | size))
        elif size <= 65535:
            header = struct.pack("!BBH", 0x80 | opcode, 0xFE, size)
        else:
            header = struct.pack("!BBQ", 0x80 | opcode, 0xFF, size)
        mask = os.urandom(4)
        masked = bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))
        self._set_deadline(deadline)
        self._conn.sendall(header + mask + masked)

    def _read_message(self, deadline: float) -> dict[str, object]:
        message = bytearray()
        started = False
        while True:
            self._set_deadline(deadline)
            first, size = self._take(2, deadline)
            fin, opcode = bool(first & 0x80), first & 0x0F
            if first & 0x70 or size & 0x80:
                raise invalid_metadata()
            if opcode >= 8:
                if not fin or size > 125 or opcode not in {8, 9, 10}:
                    raise invalid_metadata()
                payload = self._take(size, deadline)
                if opcode == 8:
                    raise ConnectionError
                if opcode == 9:
                    self._write_frame(10, payload, deadline)
                continue
            if opcode != (0 if started else 1):
                raise invalid_metadata()
            if size >= 126:
                length_prefix = size
                size = int.from_bytes(self._take(2 if size == 126 else 8, deadline), "big")
                if size < (126 if length_prefix == 126 else 65536):
                    raise invalid_metadata()
            if size > self._limit - len(message):
                raise invalid_metadata()
            message.extend(self._take(size, deadline))
            if fin:
                return json_object(message)
            started = True
