"""Low-level path and socket checks shared with the isolated launcher."""

from __future__ import annotations

import errno
import os
import stat
import unicodedata
from contextlib import contextmanager, suppress
from functools import cache

from sheba._errors import ExitCode, HostUnavailableError, InvalidInputError, PathError

TYPE_CHECKING = False
if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Iterator
    from pathlib import Path
    from typing import Literal


_PRIVATE_DIR_MODE = 0o700
_PRIVATE_FILE_MODE = 0o600
_NOFOLLOW_FLAGS = os.O_NOFOLLOW | os.O_CLOEXEC
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW_FLAGS


_PROTECTED_SEGMENTS = {
    "auth.json",
    "sessions",
    "keyrings",
    "keychain",
    "keychains",
    ".gnupg",
    "gnupg",
    "credentials",
    "credentials.json",
    ".netrc",
    "login.keychain-db",
}


_NON_IO_ERRNOS = frozenset(
    {
        errno.ENOENT,
        errno.EACCES,
        errno.EISDIR,
        errno.ELOOP,
        errno.EMLINK,
        errno.ENAMETOOLONG,
        errno.ENOTDIR,
        errno.EPERM,
    }
)
_ACCESS_NON_IO_ERRNOS = _NON_IO_ERRNOS | frozenset({errno.EROFS, errno.ETXTBSY})


def is_io_oserror(exc: OSError, *, non_io_errnos: Collection[int] = _NON_IO_ERRNOS) -> bool:
    """Return True when an OSError carries a filesystem/stream I/O errno."""
    return exc.errno is not None and exc.errno not in non_io_errnos


def is_os_representable_path(path: object) -> bool:
    """Return True when path is a NUL-free str representable by the OS filesystem encoding."""
    if not isinstance(path, str) or "\0" in path:
        return False
    try:
        os.fsencode(path)
    except UnicodeEncodeError:
        return False
    return True


@cache
def _load_libc_access() -> Callable[[bytes, int], int] | None:
    try:
        from ctypes import CDLL, c_char_p, c_int

        func = CDLL(None, use_errno=True).access
    except (ImportError, AttributeError, OSError):
        return None
    func.argtypes = [c_char_p, c_int]
    func.restype = c_int
    return func


def check_executable_access(path: str | Path) -> bool:
    """Check X_OK access while raising ExitCode.IO_OR_CORRUPT_STATE on kernel I/O errors."""
    try:
        raw = os.fsencode(path)
    except (TypeError, ValueError):
        return False
    if b"\0" in raw:
        return False
    access_fn = _load_libc_access()
    if access_fn is None:
        return os.access(path, os.X_OK)
    from ctypes import get_errno, set_errno

    set_errno(0)
    if access_fn(raw, os.X_OK) == 0:
        return True
    err = get_errno()
    if err and err not in _ACCESS_NON_IO_ERRNOS:
        raise PathError(
            "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
        ) from None
    return False


def is_executable_file(path: str | Path) -> bool:
    """Return True when path is an executable regular file, propagating I/O errors as exit 6."""
    try:
        info = os.stat(path)
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        return False
    except ValueError:
        return False
    return stat.S_ISREG(info.st_mode) and check_executable_access(path)


def is_protected_segment(name: str) -> bool:
    """Identify credential or session storage by its path segment."""
    if not name.isascii():
        with suppress(UnicodeError):
            name = name.encode("utf-8", "surrogateescape").decode("utf-8")
        name = unicodedata.normalize("NFC", name)
    folded = name.casefold()
    return (
        folded in _PROTECTED_SEGMENTS
        or folded.endswith((".keyring", ".keychain", ".keychain-db", ".keychain-backup"))
        or ".keychain-" in folded
    )


def reject_protected_path(root: str | Path, *relparts: str) -> None:
    """Reject protected components before opening any part of the path."""
    abs_root = os.path.abspath(os.fspath(root))
    if any(is_protected_segment(part) for part in abs_root.split("/")) or any(
        is_protected_segment(part) for relpath in relparts for part in relpath.split("/")
    ):
        raise PathError(
            "protected credential or session storage cannot be accessed",
            exit_code=ExitCode.CONFLICT_OR_DENIED,
        )


@contextmanager
def _redact_os_errors() -> Iterator[None]:
    try:
        yield
    except FileNotFoundError:
        raise FileNotFoundError(errno.ENOENT, "file or directory does not exist") from None
    except UnicodeEncodeError:
        raise PathError("path cannot be encoded for the filesystem") from None
    except OSError as exc:
        if exc.errno in {
            errno.EACCES,
            errno.EEXIST,
            errno.EISDIR,
            errno.ELOOP,
            errno.EMLINK,
            errno.ENAMETOOLONG,
            errno.ENOTDIR,
            errno.EPERM,
        }:
            raise PathError("file or directory is unsafe or inaccessible") from None
        raise PathError(
            "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
        ) from None


def _relative_parts(relpath: str) -> tuple[str, ...]:
    parts = tuple(relpath.split("/"))
    if "\0" in relpath or any(part in ("", ".", "..") for part in parts):
        raise PathError("expected a relative path without empty or dot segments")
    return parts


def _check_filename(name: str) -> None:
    if len(_relative_parts(name)) != 1:
        raise PathError("expected a single filename")
    if is_protected_segment(name):
        raise PathError(
            "protected credential or session storage cannot be accessed",
            exit_code=ExitCode.CONFLICT_OR_DENIED,
        )


def _check_permissions(
    info: os.stat_result, *, require_owner: bool, required_mode: int | None
) -> None:
    if require_owner and info.st_uid != os.geteuid():
        raise InvalidInputError("owner does not match the effective user")
    if required_mode is not None and stat.S_IMODE(info.st_mode) != required_mode:
        raise InvalidInputError(f"permissions must be {required_mode:04o}")


def _directory_stat_at(dir_fd: int, name: str) -> os.stat_result:
    info = os.lstat(name, dir_fd=dir_fd)
    if not stat.S_ISDIR(info.st_mode):
        raise PathError("expected a directory without symlinks")
    return info


def _mkdir_at(dir_fd: int, name: str) -> None:
    try:
        os.mkdir(name, _PRIVATE_DIR_MODE, dir_fd=dir_fd)
    except FileExistsError:
        return
    try:
        info = _directory_stat_at(dir_fd, name)
        _check_permissions(info, require_owner=True, required_mode=None)
        if stat.S_IMODE(info.st_mode) != _PRIVATE_DIR_MODE:
            # Set the exact private mode on the new directory, including under a setgid parent
            # or restrictive umask (e.g. 0777 stripping owner read bits before open).
            try:
                child_fd = os.open(name, _DIRECTORY_FLAGS, dir_fd=dir_fd)
            except PermissionError:
                opath_flag = getattr(os, "O_PATH", 0)
                if opath_flag:
                    path_fd = os.open(
                        name, opath_flag | os.O_DIRECTORY | _NOFOLLOW_FLAGS, dir_fd=dir_fd
                    )
                    try:
                        path_info = os.fstat(path_fd)
                        _check_permissions(path_info, require_owner=True, required_mode=None)
                        if not os.path.samestat(info, path_info):
                            raise PathError("directory changed during creation")
                        os.chmod(f"/proc/self/fd/{path_fd}", _PRIVATE_DIR_MODE)
                    finally:
                        os.close(path_fd)
                else:
                    os.chmod(name, _PRIVATE_DIR_MODE, dir_fd=dir_fd)
                child_fd = os.open(name, _DIRECTORY_FLAGS, dir_fd=dir_fd)
            try:
                child_info = os.fstat(child_fd)
                _check_permissions(child_info, require_owner=True, required_mode=None)
                if not os.path.samestat(info, child_info):
                    raise PathError("directory changed during creation")
                if stat.S_IMODE(child_info.st_mode) != _PRIVATE_DIR_MODE:
                    os.fchmod(child_fd, _PRIVATE_DIR_MODE)
            finally:
                os.close(child_fd)
    except BaseException:
        with suppress(OSError):
            os.rmdir(name, dir_fd=dir_fd)
        raise


def open_directory_fd(
    name: str, *, dir_fd: int | None = None, allow_search_only: bool = False
) -> int:
    """Open a directory component without following a symlink at that component."""
    try:
        return os.open(name, _DIRECTORY_FLAGS, dir_fd=dir_fd)
    except PermissionError as exc:
        search_flag = getattr(os, "O_PATH", 0) or getattr(os, "O_SEARCH", 0)
        if exc.errno != errno.EACCES or not (allow_search_only and search_flag):
            raise
        return os.open(name, search_flag | os.O_DIRECTORY | _NOFOLLOW_FLAGS, dir_fd=dir_fd)


def _open_verified_directory_at(
    dir_fd: int, name: str, expected: os.stat_result, *, allow_search_only: bool = False
) -> int:
    fd = open_directory_fd(name, dir_fd=dir_fd, allow_search_only=allow_search_only)
    try:
        if not os.path.samestat(expected, os.fstat(fd)):
            raise PathError("directory changed during open")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _is_empty_setgid_bootstrap_dir(parent_fd: int, name: str, info: os.stat_result) -> bool:
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != (_PRIVATE_DIR_MODE | stat.S_ISGID)
        or not os.fstat(parent_fd).st_mode & stat.S_ISGID
    ):
        return False
    fd = os.open(name, _DIRECTORY_FLAGS, dir_fd=parent_fd)
    try:
        current = os.fstat(fd)
        if (
            not os.path.samestat(info, current)
            or current.st_uid != info.st_uid
            or current.st_mode != info.st_mode
        ):
            return False
        with os.scandir(fd) as entries:
            return next(entries, None) is None
    finally:
        os.close(fd)


def _open_child_directory(
    dir_fd: int,
    name: str,
    *,
    create: bool,
    required_mode: int | None,
    empty_bootstrap_is_missing: bool = False,
    allow_search_only: bool = False,
) -> int:
    try:
        info = _directory_stat_at(dir_fd, name)
    except FileNotFoundError:
        if not create:
            raise
        _mkdir_at(dir_fd, name)
        info = _directory_stat_at(dir_fd, name)
    repair = False
    if required_mode is not None:
        # Inspect metadata first so an unreadable private directory still reports its mode/owner.
        if (
            required_mode == _PRIVATE_DIR_MODE
            and (create or empty_bootstrap_is_missing)
            and _is_empty_setgid_bootstrap_dir(dir_fd, name, info)
        ):
            if not create:
                raise FileNotFoundError(errno.ENOENT, "state directory bootstrap is empty")
            repair = True
        else:
            _check_permissions(info, require_owner=True, required_mode=required_mode)
    fd = _open_verified_directory_at(
        dir_fd, name, info, allow_search_only=allow_search_only and required_mode is None
    )
    try:
        if repair and stat.S_IMODE(os.fstat(fd).st_mode) != _PRIVATE_DIR_MODE:
            _check_permissions(
                os.fstat(fd), require_owner=True, required_mode=_PRIVATE_DIR_MODE | stat.S_ISGID
            )
            # Verify emptiness on the same descriptor that receives the mode change.
            with os.scandir(fd) as entries:
                if next(entries, None) is not None:
                    raise InvalidInputError("setgid directory bootstrap is not empty")
            os.fchmod(fd, _PRIVATE_DIR_MODE)
        if required_mode is not None:
            _check_permissions(os.fstat(fd), require_owner=True, required_mode=required_mode)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _directory_parts(path: str) -> tuple[str, tuple[str, ...]]:
    _, anchor, relative = os.path.splitroot(path)
    return anchor, tuple(part for part in relative.split("/") if part and part != ".")


@contextmanager
def _directory_fd(
    root: str | Path,
    relative_dirs: tuple[str, ...] = (),
    *,
    required_mode: int | None = None,
    create_root: bool = False,
    create_parents: bool = False,
    empty_bootstrap_is_missing: bool = False,
    readable_leaf: bool = True,
) -> Iterator[int]:
    reject_protected_path(root, *relative_dirs)
    raw_root = os.fspath(root)
    anchor, root_parts = _directory_parts(raw_root)
    if not raw_root or "\0" in raw_root or ".." in root_parts or anchor == "//":
        raise PathError("invalid authorized directory path")
    parts = root_parts + relative_dirs
    check_anchor_mode = required_mode is not None and not root_parts
    dir_fd = open_directory_fd(
        anchor or ".",
        allow_search_only=not check_anchor_mode and (bool(parts) or not readable_leaf),
    )
    try:
        if check_anchor_mode:
            _check_permissions(os.fstat(dir_fd), require_owner=True, required_mode=required_mode)
        for index, part in enumerate(parts, start=1):
            mode = required_mode if index == len(root_parts) else None
            create = create_root if index <= len(root_parts) else create_parents
            child_fd = _open_child_directory(
                dir_fd,
                part,
                create=create,
                required_mode=mode,
                empty_bootstrap_is_missing=empty_bootstrap_is_missing,
                allow_search_only=index < len(parts) or not readable_leaf,
            )
            dir_fd, previous_fd = child_fd, dir_fd
            os.close(previous_fd)
        yield dir_fd
    finally:
        os.close(dir_fd)


@contextmanager
def _parent_fd(
    root: str | Path,
    relpath: str,
    *,
    require_root_mode: int | None = None,
    create_parents: bool = False,
    empty_bootstrap_is_missing: bool = False,
    readable_leaf: bool = True,
) -> Iterator[tuple[int, str]]:
    reject_protected_path(root, relpath)
    parts = _relative_parts(relpath)
    with _directory_fd(
        root,
        parts[:-1],
        required_mode=require_root_mode,
        create_parents=create_parents,
        empty_bootstrap_is_missing=empty_bootstrap_is_missing,
        readable_leaf=readable_leaf,
    ) as dir_fd:
        yield dir_fd, parts[-1]


@contextmanager
def scoped_private_umask() -> Iterator[None]:
    """Use owner-only creation in the single-threaded CLI and restore the caller's mask."""
    orig_umask = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(orig_umask)


def _canonical_local_path(path: str | Path) -> str:
    raw = os.fspath(path)
    if (
        not is_os_representable_path(raw)
        or not raw.startswith("/")
        or raw.startswith("//")
        or os.path.normpath(raw) != raw
        or (
            not raw.isprintable()
            if raw.isascii()
            else any(unicodedata.category(char) == "Cc" for char in raw)
        )
    ):
        raise InvalidInputError("expected a canonical absolute local path")
    if any(is_protected_segment(component) for component in raw.split("/")):
        raise InvalidInputError("path points to protected credential or session storage")
    return raw


def normalize_local_unix_socket_path(path: str | Path, *, allow_unix_url: bool = False) -> str:
    """Validate a local socket selector lexically without contacting its server."""
    raw = os.fspath(path)
    if allow_unix_url:
        raw = raw.removeprefix("unix://")
    if raw == "/" or "$" in raw or "`" in raw:
        raise InvalidInputError("expected a literal local Unix socket path")
    return _canonical_local_path(raw)


def verify_local_unix_socket(
    path: str | Path, *, policy: Literal["rex", "tmux_named", "tmux_explicit"]
) -> os.stat_result:
    """Check an existing local socket without following links or writing to disk."""
    if policy not in {"rex", "tmux_named", "tmux_explicit"}:
        raise InvalidInputError("unknown Unix socket permission policy")
    directory, name = os.path.split(
        normalize_local_unix_socket_path(path, allow_unix_url=policy == "rex")
    )
    uid = os.geteuid()
    if policy == "tmux_named" and os.path.basename(directory) != f"tmux-{uid}":
        raise InvalidInputError("named tmux socket requires the effective user's tmux directory")

    try:
        with _redact_os_errors(), _directory_fd(directory, readable_leaf=False) as fd:
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid:
                raise InvalidInputError(
                    "expected a non-symlink Unix socket owned by the effective user"
                )
            mode = stat.S_IMODE(info.st_mode)
            if policy != "tmux_named" and mode == _PRIVATE_FILE_MODE:
                return info
            if policy == "rex" or mode & 0o7007:
                raise InvalidInputError("unsafe Unix socket permissions")
            _check_permissions(os.fstat(fd), require_owner=True, required_mode=_PRIVATE_DIR_MODE)
            return info
    except FileNotFoundError:
        raise HostUnavailableError(
            "local mux server socket is unavailable", code="mux_server_unavailable"
        ) from None
