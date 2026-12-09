"""Checked text output without loading filesystem or configuration helpers."""

from __future__ import annotations

import codecs
import errno
import os
import sys


def discard_broken_stream(stream: object) -> None:
    """Detach a failed real stdio fd so Python shutdown cannot override exit 6 to 120."""
    if stream is None or (stream is not sys.__stdout__ and stream is not sys.__stderr__):
        return
    try:
        fd = stream.fileno()  # type: ignore[attr-defined]
    except (AttributeError, OSError, ValueError):
        return
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return
    try:
        os.dup2(devnull, fd)
    except OSError:
        pass
    finally:
        os.close(devnull)


def write_text(stream: object, text: str) -> None:
    """Write text and verify every byte reaches the underlying stream."""
    try:
        if stream is None:
            raise OSError(errno.EBADF, "output stream is unavailable")
        buf = getattr(stream, "buffer", None)
        if buf is not None:
            stream.flush()  # type: ignore[attr-defined]
            encoding = getattr(stream, "encoding", None) or "utf-8"
            errors = getattr(stream, "errors", None) or "strict"
            if codecs.lookup(encoding).name in {"ascii", "utf-8"}:
                try:
                    data = text.encode("utf-8", errors="surrogateescape")
                except UnicodeEncodeError:
                    data = text.encode("utf-8", errors="backslashreplace")
            else:
                if errors == "strict":
                    errors = "surrogateescape"
                try:
                    data = text.encode(encoding, errors=errors)
                except UnicodeEncodeError:
                    data = text.encode(encoding, errors="backslashreplace")
            view = memoryview(data)
            while view:
                written = buf.write(view)
                if written is None or written <= 0:
                    raise OSError(errno.EAGAIN, "output stream write made no progress")
                view = view[written:]
            buf.flush()
        else:
            stream.write(text)  # type: ignore[attr-defined]
            stream.flush()  # type: ignore[attr-defined]
    except (OSError, ValueError):
        discard_broken_stream(stream)
        raise
