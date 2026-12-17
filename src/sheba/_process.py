"""Helpers for subprocesses whose exit status must be observable."""

from __future__ import annotations

import signal
import threading
from collections.abc import Iterator
from contextlib import contextmanager, suppress

from sheba._errors import StateIOError


@contextmanager
def waitable_children() -> Iterator[None]:
    """Keep SIGCHLD waitable through spawn and reap in a single-threaded caller."""
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_IGN:
        yield
        return
    # SIGCHLD ignore can auto-reap a child, and subprocess treats ECHILD as exit 0.
    # Limit the process-wide change to a single-threaded caller.
    previous = None
    if threading.active_count() == 1:
        with suppress(OSError, ValueError):
            previous = signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    if previous is None:
        raise StateIOError(
            "cannot observe child status with SIGCHLD ignored", code="child_status_unavailable"
        )
    try:
        yield
    finally:
        signal.signal(signal.SIGCHLD, previous)
