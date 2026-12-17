"""Redacted semantic errors shared by the CLI and its isolated helper."""

from __future__ import annotations

from enum import IntEnum


class ExitCode(IntEnum):
    SUCCESS = 0
    CI_POLICY_FAILURE = 1
    INVALID_INPUT_OR_SECURITY = 2
    MISSING_BINDING = 3
    CONFLICT_OR_DENIED = 4
    HOST_UNAVAILABLE = 5
    IO_OR_CORRUPT_STATE = 6


class ShebaError(Exception):
    """Base error carrying a semantic ExitCode and redacted user message."""

    exit_code: ExitCode = ExitCode.IO_OR_CORRUPT_STATE

    def __init__(
        self,
        message: str,
        *,
        exit_code: ExitCode | None = None,
        code: str = "sheba_error",
        hint: str | None = None,
    ) -> None:
        super().__init__(message)
        if exit_code is not None:
            self.exit_code = exit_code
        self.message = message
        self.code = code
        self.hint = hint


class InvalidInputError(ShebaError):
    exit_code = ExitCode.INVALID_INPUT_OR_SECURITY


class MissingBindingError(ShebaError):
    exit_code = ExitCode.MISSING_BINDING


class ConflictOrDeniedError(ShebaError):
    exit_code = ExitCode.CONFLICT_OR_DENIED


class LockBusyError(ConflictOrDeniedError):
    def __init__(self, message: str = "state lock is currently held by another process") -> None:
        super().__init__(message, code="lock_busy")


class HostUnavailableError(ShebaError):
    exit_code = ExitCode.HOST_UNAVAILABLE


class StateIOError(ShebaError):
    exit_code = ExitCode.IO_OR_CORRUPT_STATE


class PathError(ShebaError):
    """Redacted local I/O boundary error (never exposes raw paths or OS error text)."""

    exit_code = ExitCode.INVALID_INPUT_OR_SECURITY

    def __init__(
        self,
        reason: str,
        *,
        exit_code: ExitCode = ExitCode.INVALID_INPUT_OR_SECURITY,
        code: str = "unsafe_path",
    ) -> None:
        super().__init__(reason, exit_code=exit_code, code=code)
