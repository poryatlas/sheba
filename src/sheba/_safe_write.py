"""Descriptor-relative staging and atomic publication for Sheba data files."""

from __future__ import annotations

import errno
import os
import stat
import sys
from contextlib import ExitStack, contextmanager, nullcontext, suppress
from functools import cache

from sheba._errors import ExitCode, PathError
from sheba._safe_path import (
    _NOFOLLOW_FLAGS,
    _PRIVATE_FILE_MODE,
    _check_filename,
    _directory_fd,
    _parent_fd,
    _redact_os_errors,
    reject_protected_path,
    scoped_private_umask,
)

TYPE_CHECKING = False
if TYPE_CHECKING:
    from collections.abc import Callable, Iterator
    from pathlib import Path


_MAX_READ_BYTES = 4 * 1024 * 1024
_RENAME_NOREPLACE = 1
_RENAME_EXCL = 4


def _check_regular_file(info: os.stat_result) -> None:
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise PathError("expected a regular file with exactly one link")


def _stat_file_at(dir_fd: int, name: str) -> os.stat_result | None:
    try:
        info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    _check_regular_file(info)
    return info


def _identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _is_staged_link(info: os.stat_result, expected_identity: tuple[int, int]) -> bool:
    return (
        _identity(info) == expected_identity
        and stat.S_ISREG(info.st_mode)
        and info.st_nlink == 2
        and info.st_uid == os.geteuid()
    )


def _is_staged_link_at(dir_fd: int, name: str, expected_identity: tuple[int, int]) -> bool:
    try:
        info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return _is_staged_link(info, expected_identity)


def _matches_staged_links_at(
    dir_fd: int, target_name: str, temp_name: str, expected_identity: tuple[int, int]
) -> bool:
    _check_filename(target_name)
    _check_filename(temp_name)
    return (
        target_name != temp_name
        and _is_staged_link_at(dir_fd, target_name, expected_identity)
        and _is_staged_link_at(dir_fd, temp_name, expected_identity)
    )


def _unlink_regular_at(
    dir_fd: int,
    name: str,
    expected: tuple[int, int] | None,
    *,
    before_unlink: Callable[[], None] | None = None,
    backup_name: str | None = None,
    on_backup_created: Callable[[tuple[int, int]], None] | None = None,
    on_unlink_attempted: Callable[[], None] | None = None,
) -> bool:
    info = _stat_file_at(dir_fd, name)
    if info is None or (expected is not None and _identity(info) != expected):
        return False
    if before_unlink is not None:
        before_unlink()
    backed_up_identity: tuple[int, int] | None = None
    try:
        if backup_name is not None:
            _check_filename(backup_name)
            backed_up_identity = _identity(info)
            if on_backup_created is not None:
                on_backup_created(backed_up_identity)
            os.link(
                name,
                backup_name,
                src_dir_fd=dir_fd,
                dst_dir_fd=dir_fd,
                follow_symlinks=False,
            )
        if on_unlink_attempted is not None:
            on_unlink_attempted()
        try:
            os.unlink(name, dir_fd=dir_fd)
        except FileNotFoundError:
            if backed_up_identity is not None and backup_name is not None:
                with suppress(OSError, PathError):
                    unlink_matching_file(
                        dir_fd,
                        backup_name,
                        expected_dev=backed_up_identity[0],
                        expected_ino=backed_up_identity[1],
                    )
            return False
    except BaseException:
        if backed_up_identity is not None and backup_name is not None:
            for attempt in range(2):
                try:
                    if _matches_staged_links_at(dir_fd, name, backup_name, backed_up_identity):
                        os.unlink(backup_name, dir_fd=dir_fd)
                    break
                except (OSError, PathError):
                    if attempt == 0:
                        continue
        raise
    return True


def _write_all(fd: int, data: bytes, *, error_message: str) -> None:
    remaining = memoryview(data)
    while remaining:
        written = os.write(fd, remaining)
        if not written:
            raise PathError(error_message, exit_code=ExitCode.IO_OR_CORRUPT_STATE)
        remaining = remaining[written:]


def _check_write_size(data: bytes) -> None:
    if len(data) > _MAX_READ_BYTES:
        raise PathError(
            "file exceeds maximum supported size", exit_code=ExitCode.CONFLICT_OR_DENIED
        )


@contextmanager
def defer_termination_signals() -> Iterator[None]:
    """Defer SIGINT/SIGTERM across micro-second descriptor or cleanup critical sections."""
    import signal

    if not hasattr(signal, "pthread_sigmask"):
        yield
        return
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


@contextmanager
def _staged_file(
    dir_fd: int,
    name: str,
    data: bytes,
    mode: int,
    *,
    linked_target: str | None = None,
    before_create: Callable[[], None] | None = None,
) -> Iterator[os.stat_result]:
    _check_write_size(data)
    if before_create is not None:
        before_create()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW_FLAGS
    fd: int | None = None
    created = False
    initial_info = None
    try:
        try:
            with defer_termination_signals():
                fd = os.open(name, flags, mode, dir_fd=dir_fd)
                created = True
                initial_info = os.fstat(fd)
            _check_regular_file(initial_info)
            os.fchmod(fd, mode)
            _write_all(fd, data, error_message="temporary file write failed")
            os.fsync(fd)
            info = os.fstat(fd)
            _check_regular_file(info)
        finally:
            if fd is not None:
                if initial_info is None:
                    with suppress(OSError):
                        initial_info = os.fstat(fd)
                os.close(fd)
        yield info
    except BaseException:
        if created or fd is not None:
            for attempt in range(2):
                try:
                    if initial_info is None:
                        os.unlink(name, dir_fd=dir_fd)
                    else:
                        expected = _identity(initial_info)
                        if linked_target is not None and _matches_staged_links_at(
                            dir_fd, linked_target, name, expected
                        ):
                            os.unlink(name, dir_fd=dir_fd)
                        else:
                            _unlink_regular_at(dir_fd, name, expected)
                    break
                except (OSError, PathError):
                    if attempt == 0:
                        continue
        raise


def _fsync_directory(dir_fd: int, *, strict: bool = False) -> None:
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if strict or exc.errno not in (errno.EINVAL, errno.EBADF):
            raise


def _check_target_at(
    dir_fd: int,
    name: str,
    *,
    allow_existing: bool = True,
    expected_identity: tuple[int, int] | None = None,
) -> None:
    existing = _stat_file_at(dir_fd, name)
    if not allow_existing and existing is not None:
        raise PathError("unexpected file exists at target", exit_code=ExitCode.CONFLICT_OR_DENIED)
    if expected_identity is not None and (
        existing is None or _identity(existing) != expected_identity
    ):
        raise PathError(
            "target file changed during publication", exit_code=ExitCode.CONFLICT_OR_DENIED
        )


@cache
def _load_rename_function(symbol: str) -> Callable[[int, bytes, int, bytes, int], int] | None:
    try:
        from ctypes import CDLL, c_char_p, c_int, c_uint

        rename = getattr(CDLL(None, use_errno=True), symbol)
    except (ImportError, AttributeError, OSError):
        return None
    rename.argtypes = [c_int, c_char_p, c_int, c_char_p, c_uint]
    rename.restype = c_int
    return rename


def _load_renameat2() -> Callable[[int, bytes, int, bytes, int], int] | None:
    return _load_rename_function("renameat2") if sys.platform == "linux" else None


def _rename_noreplace_at(
    dir_fd: int,
    temp_name: str,
    target_name: str,
    *,
    before_replace: Callable[[], None] | None = None,
) -> bool:
    if sys.platform == "darwin":
        rename = _load_rename_function("renameatx_np")
        flag = _RENAME_EXCL
    else:
        rename = _load_renameat2()
        flag = _RENAME_NOREPLACE
    if rename is None:
        return False
    src = os.fsencode(temp_name)
    dst = os.fsencode(target_name)
    if before_replace is not None:
        before_replace()
    if rename(dir_fd, src, dir_fd, dst, flag) == 0:
        return True

    from ctypes import get_errno

    err = get_errno()
    if err in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP):
        return False
    raise OSError(err, os.strerror(err))


def _publish_staged_at(
    dir_fd: int,
    temp_name: str,
    target_name: str,
    expected_staged: tuple[int, int],
    *,
    allow_existing: bool = True,
    expected_identity: tuple[int, int] | None = None,
    target_conflict_message: str | None = None,
    before_replace: Callable[[], None] | None = None,
    backup_name: str | None = None,
    on_backup_created: Callable[[tuple[int, int]], None] | None = None,
    on_committed: Callable[[], None] | None = None,
) -> None:
    info = _stat_file_at(dir_fd, temp_name)
    if info is None or _identity(info) != expected_staged:
        raise PathError("staged file changed", exit_code=ExitCode.CONFLICT_OR_DENIED)
    committed = False
    if allow_existing:
        try:
            _check_target_at(dir_fd, target_name, expected_identity=expected_identity)
        except PathError as exc:
            if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE or target_conflict_message is None:
                raise
            raise PathError(
                target_conflict_message, exit_code=ExitCode.CONFLICT_OR_DENIED
            ) from None
        if before_replace is not None:
            before_replace()
        backed_up_identity: tuple[int, int] | None = None
        no_overwrite = False
        try:
            if backup_name is not None:
                _check_filename(backup_name)
                original = _stat_file_at(dir_fd, target_name)
                if original is not None:
                    backed_up_identity = _identity(original)
                    if on_backup_created is not None:
                        on_backup_created(backed_up_identity)
                    os.link(
                        target_name,
                        backup_name,
                        src_dir_fd=dir_fd,
                        dst_dir_fd=dir_fd,
                        follow_symlinks=False,
                    )
                else:
                    no_overwrite = True
            if no_overwrite:
                try:
                    if not _rename_noreplace_at(dir_fd, temp_name, target_name):
                        os.link(
                            temp_name,
                            target_name,
                            src_dir_fd=dir_fd,
                            dst_dir_fd=dir_fd,
                            follow_symlinks=False,
                        )
                        committed = True
                        if on_committed is not None:
                            on_committed()
                        os.unlink(temp_name, dir_fd=dir_fd)
                except FileExistsError:
                    raise PathError(
                        target_conflict_message or "unexpected file exists at target",
                        exit_code=ExitCode.CONFLICT_OR_DENIED,
                    ) from None
            else:
                os.replace(temp_name, target_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except BaseException:
            if backed_up_identity is not None and backup_name is not None:
                for attempt in range(2):
                    try:
                        if _matches_staged_links_at(
                            dir_fd, target_name, backup_name, backed_up_identity
                        ):
                            os.unlink(backup_name, dir_fd=dir_fd)
                        break
                    except (OSError, PathError):
                        if attempt == 0:
                            continue
            raise
    else:
        try:
            if not _rename_noreplace_at(
                dir_fd, temp_name, target_name, before_replace=before_replace
            ):
                if before_replace is not None:
                    before_replace()
                os.link(
                    temp_name,
                    target_name,
                    src_dir_fd=dir_fd,
                    dst_dir_fd=dir_fd,
                    follow_symlinks=False,
                )
                committed = True
                if on_committed is not None:
                    on_committed()
                os.unlink(temp_name, dir_fd=dir_fd)
        except FileExistsError:
            raise PathError(
                target_conflict_message or "unexpected file exists at target",
                exit_code=ExitCode.CONFLICT_OR_DENIED,
            ) from None
    if not committed and on_committed is not None:
        on_committed()
    _fsync_directory(dir_fd)


def atomic_write_bytes(
    root: str | Path,
    relpath: str,
    data: bytes,
    *,
    mode: int = _PRIVATE_FILE_MODE,
    temp_prefix: str = ".sheba-tmp-",
    temp_name: str | None = None,
    create_parents: bool = False,
    before_replace: Callable[[], None] | None = None,
    on_staged: Callable[[os.stat_result], None] | None = None,
    on_committed: Callable[[os.stat_result], None] | None = None,
) -> os.stat_result:
    """Replace a file with synchronized content staged in the same directory."""
    if temp_name is None:
        temp_name = temp_prefix + os.urandom(8).hex()
    reject_protected_path(root, relpath, temp_name)
    _check_filename(temp_name)
    if temp_name == relpath.rsplit("/", 1)[-1]:
        raise PathError("temporary name must differ from the target name")
    with _redact_os_errors(), ExitStack() as stack:
        with scoped_private_umask() if create_parents else nullcontext():
            dir_fd, name = stack.enter_context(
                _parent_fd(root, relpath, create_parents=create_parents)
            )
            _stat_file_at(dir_fd, name)
            info = stack.enter_context(_staged_file(dir_fd, temp_name, data, mode))
        if on_staged is not None:
            on_staged(info)
        _publish_staged_at(
            dir_fd,
            temp_name,
            name,
            _identity(info),
            before_replace=before_replace,
            on_committed=(None if on_committed is None else lambda: on_committed(info)),
        )
        return info


def unlink_matching_file(
    parent_dir: str | Path | int,
    name: str,
    *,
    expected_dev: int,
    expected_ino: int,
    linked_target: str | None = None,
) -> bool:
    """Unlink a recorded inode, or remove its staged link beside a verified target."""
    _check_filename(name)
    expected = (expected_dev, expected_ino)
    directory = (
        nullcontext(parent_dir) if isinstance(parent_dir, int) else _directory_fd(parent_dir)
    )
    try:
        with _redact_os_errors(), directory as dir_fd:
            if linked_target is None:
                return _unlink_regular_at(dir_fd, name, expected)
            if not _matches_staged_links_at(dir_fd, linked_target, name, expected):
                return False
            os.unlink(name, dir_fd=dir_fd)
            _fsync_directory(dir_fd)
            return True
    except FileNotFoundError:
        return False
