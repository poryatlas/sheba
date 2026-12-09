"""Descriptor-relative I/O for data files under authorized directories."""

from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import re
import stat
import sys
import tomllib
import unicodedata
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager, nullcontext, suppress
from dataclasses import dataclass
from functools import cache
from pathlib import Path

from sheba._stdio import discard_broken_stream as discard_broken_stream
from sheba._stdio import write_text
from sheba.types import (
    ConflictOrDeniedError,
    ExitCode,
    HostId,
    InvalidInputError,
    LockBusyError,
    PathError,
    ProjectionGeneration,
    ProjectionGenerationState,
    ProjectionNamespaceKind,
    StateIOError,
)

_PRIVATE_DIR_MODE = 0o700
_PRIVATE_FILE_MODE = 0o600
_MAX_READ_BYTES = 4 * 1024 * 1024
MAX_DATA_FILE_BYTES = _MAX_READ_BYTES
MAX_SKILL_PACKAGE_BYTES = 16 * 1024 * 1024
MAX_SKILL_FILES = 256
MAX_SKILL_ENTRIES = 512
MAX_SKILL_DEPTH = 16
_NOFOLLOW_FLAGS = os.O_NOFOLLOW | os.O_CLOEXEC
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW_FLAGS
_PROJECTION_NAMESPACE_PATTERN = r"(?:g-[0-9a-f]{16}/wt-[0-9a-f]{16}|w-[0-9a-f]{16}|public)"
_PROJECTION_HOST_PATTERN = "|".join(host.value for host in HostId)
_PROJECTION_GENERATION_PATTERN = (
    rf"{_PROJECTION_NAMESPACE_PATTERN}/(?:{_PROJECTION_HOST_PATTERN})/"
    r"prof-(?:default|[0-9a-f]{16})/gen_[0-9a-f]{16,32}"
)
_PROJECTION_GENERATION_RE = re.compile(rf"{_PROJECTION_GENERATION_PATTERN}(?:\.staging)?")
_PROJECTION_PATH_RE = re.compile(
    rf"(?:^|/)projected/(?:{_PROJECTION_GENERATION_RE.pattern}|[gw]-[0-9a-f]{{16}})(?:/|$)"
)
_PROJECTION_ITEM_SUBTREE_RE = re.compile(r"items/(it_[0-9a-f]{16})")
_RENAME_NOREPLACE = 1
_RENAME_EXCL = 4
_SECRET_TOKEN_PATTERN = (
    r"(?:sk[-_]|(?:pk|rk)[-_](?:live|test)[-_]|gh[opusr][-_]|github[-_]pat[-_]|"
    r"glpat[-_]|npm[-_]|hf[-_]|pypi[-_]|xai[-_]|whsec[-_]|xox[bpar][-_]|AIza)[A-Za-z0-9_-]+"
    r"|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*"
    r"|(?:Bearer|Basic)[ \t]+\S+"
    r"|(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9_])"
)
_SECRET_PATTERN = re.compile(
    r"://[^/\s:@?#]+:[^/\s@?#]+@" rf"|(?<![A-Za-z0-9_-])(?:{_SECRET_TOKEN_PATTERN})",
    re.IGNORECASE,
)
_RAW_HEX_SECRET = re.compile(r"[A-Fa-f0-9]{40,}")
_SECRET_SUFFIX_PATTERN = re.compile(
    rf"(?<=[-_])(?:{_SECRET_TOKEN_PATTERN}|{_RAW_HEX_SECRET.pattern}\Z)", re.IGNORECASE
)
_NATIVE_SECRET_LABEL_PREFIXES = (
    "aiza",
    "akia",
    "asia",
    "bearer",
    "eaab",
    "eyj",
    "gho_",
    "ghp_",
    "ghr_",
    "ghs_",
    "ghu_",
    "github_pat_",
    "gldt-",
    "gloas-",
    "glpat-",
    "glrt-",
    "hf_",
    "key-",
    "npm_",
    "pat-",
    "pk-",
    "pypi-",
    "rk-",
    "sec-",
    "sk-",
    "sq0",
    "tok-",
    "whsec_",
    "xai-",
    "xox",
)
_PATH_COMPONENT = re.compile(rf"[^{re.escape(os.sep + '/')}]+")
_URL_OR_PATH_TOKEN = re.compile(rf"[^{re.escape(os.sep + '/?#&=;')}]+")
_SEMVER_COMPONENT = re.compile(rf"[^{re.escape(os.sep + '/-+.')}]+")
_SAFE_ENV_VAR_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
JS_TRIM_CHARS = (
    "\t\n\x0b\x0c\r \xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006"
    "\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
)
RUST_TRIM_CHARS = (
    "\t\n\x0b\x0c\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006"
    "\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"
)
_HOST_ENV_TRIM_CHARS = {
    HostId.PI: JS_TRIM_CHARS,
    HostId.CODEX: RUST_TRIM_CHARS,
    None: RUST_TRIM_CHARS,
}
_NATIVE_ROOT_ENV_VARS = {
    HostId.PI: "PI_CODING_AGENT_DIR",
    HostId.CODEX: "CODEX_HOME",
}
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
_TOML_COMMENT = re.compile(r"#[^\r\n]*")
_TOML_COMMENT_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_TOML_DATE = r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
_TOML_HOUR_MINUTE = r"[0-9]{2}:[0-9]{2}"
_TOML_HEX_ESCAPE = re.compile(r"\\x([0-9A-Fa-f]{2})")
_TOML_FLOAT_MARKER = re.compile(r"0e\+[0-9]+")
_TOML_I64_ERROR = "native TOML integer is outside the signed 64-bit range"
_TOML_TOKEN = re.compile(
    r"""(?P<quote>"{3}|'{3}|["'])"""
    rf"|(?P<trivia>(?:[ \t]+|\r?\n|{_TOML_COMMENT.pattern})+)"
    rf"|(?P<temporal>(?:{_TOML_DATE}[Tt ])?(?P<minute>{_TOML_HOUR_MINUTE})"
    rf"(?::(?P<second>[0-9]{{2}})(?:\.[0-9]+)?)?"
    rf"(?:[Zz]|[+-]{_TOML_HOUR_MINUTE})?|{_TOML_DATE})(?=$|[ \t\r\n#,}}\]])"
    r"""|[^ \t\r\n#"'{}\[\],=]+|."""
)


@dataclass(frozen=True, slots=True)
class _NativeTomlTemporal:
    """A TOML date or time outside the range of Python's datetime types."""

    literal: str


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


def reraise_if_io_error(exc: BaseException) -> None:
    """Propagate kernel filesystem/stream I/O errors as ExitCode.IO_OR_CORRUPT_STATE."""
    if isinstance(exc, PathError) and exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
        raise exc
    if isinstance(exc, StateIOError):
        raise exc
    if isinstance(exc, OSError) and is_io_oserror(exc):
        raise PathError(
            "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
        ) from None


def is_nonblocking_stream(stream: object) -> bool:
    """Return True when stream wraps an OS file descriptor with O_NONBLOCK set."""
    try:
        fd = stream.fileno()  # type: ignore[attr-defined]
    except OSError as exc:
        if exc.errno is not None:
            raise
        return False
    except (AttributeError, ValueError):
        return False
    if not isinstance(fd, int):
        return False
    try:
        return not os.get_blocking(fd)
    except OSError as exc:
        if exc.errno is not None:
            raise
        return False
    except (AttributeError, ValueError):
        return False


def stream_is_tty(stream: object) -> bool:
    """Return True when stream wraps a terminal fd, propagating kernel I/O errors as exit 6."""
    if stream is None:
        return False
    try:
        fd = stream.fileno()  # type: ignore[attr-defined]
    except OSError as exc:
        if exc.errno is not None and exc.errno != errno.EBADF:
            raise StateIOError(
                "failed to inspect terminal descriptor", code="input_io_error"
            ) from None
        return False
    except (AttributeError, ValueError):
        return False
    if not isinstance(fd, int):
        return False
    try:
        import termios
    except ImportError:
        termios = None
    if termios is not None:
        non_tty_errnos = (errno.ENOTTY, errno.EINVAL, errno.ENODEV, errno.EOPNOTSUPP, errno.EBADF)
        try:
            termios.tcgetattr(fd)
        except termios.error as exc:
            err = exc.args[0] if exc.args else None
            if err in non_tty_errnos:
                return False
            raise StateIOError(
                "failed to inspect terminal descriptor", code="input_io_error"
            ) from None
        except OSError as exc:
            if exc.errno in non_tty_errnos:
                return False
            raise StateIOError(
                "failed to inspect terminal descriptor", code="input_io_error"
            ) from None
        return True
    try:
        return bool(stream.isatty() and os.isatty(fd))  # type: ignore[attr-defined]
    except (AttributeError, OSError, ValueError):
        return False


def write_bytes_checked(stream: object, data: bytes) -> None:
    """Write exact bytes and verify every byte reaches the underlying stream."""
    try:
        if stream is None:
            raise OSError(errno.EBADF, "output stream is unavailable")
        buf = getattr(stream, "buffer", None)
        if buf is not None:
            stream.flush()  # type: ignore[attr-defined]
            view = memoryview(data)
            while view:
                written = buf.write(view)
                if written is None or written <= 0:
                    raise OSError(errno.EAGAIN, "output stream write made no progress")
                view = view[written:]
            buf.flush()
        else:
            stream.write(os.fsdecode(data))  # type: ignore[attr-defined]
            stream.flush()  # type: ignore[attr-defined]
    except (OSError, ValueError):
        discard_broken_stream(stream)
        raise StateIOError("failed to write output stream", code="output_io_error") from None


def write_text_checked(stream: object, text: str) -> None:
    """Write text and verify every byte reaches the underlying stream."""
    try:
        write_text(stream, text)
    except (OSError, ValueError):
        raise StateIOError("failed to write output stream", code="output_io_error") from None


_TOML_FSBYTES_PREFIX = "fsbytes:"


def is_os_representable_path(path: object) -> bool:
    """Return True when path is a NUL-free str representable by the OS filesystem encoding."""
    if not isinstance(path, str) or "\0" in path:
        return False
    try:
        os.fsencode(path)
    except UnicodeEncodeError:
        return False
    return True


def is_canonical_utf8_posix_path(path: object) -> bool:
    """Return True when path is a NUL-free canonical UTF-8+surrogateescape POSIX path."""
    if not isinstance(path, str) or "\0" in path:
        return False
    try:
        raw = path.encode("utf-8", errors="surrogateescape")
    except UnicodeEncodeError:
        return False
    return raw.decode("utf-8", errors="surrogateescape") == path


def path_to_utf8_surrogateescape(path: str | Path) -> str:
    """Convert a live OS path string into locale-independent UTF-8+surrogateescape form."""
    return os.fsencode(path).decode("utf-8", errors="surrogateescape")


def path_from_utf8_surrogateescape(canonical: str) -> str:
    """Convert a locale-independent UTF-8+surrogateescape path into the process fsencoding."""
    return os.fsdecode(canonical.encode("utf-8", errors="surrogateescape"))


def encode_toml_path(path: str) -> str:
    """Encode an OS path as valid UTF-8 TOML text, using fsbytes:<hex> only for non-UTF-8 bytes."""
    if not is_os_representable_path(path):
        raise InvalidInputError("path cannot be represented by the filesystem")
    raw_bytes = os.fsencode(path)
    try:
        return raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return _TOML_FSBYTES_PREFIX + raw_bytes.hex()


def decode_toml_path(value: str, field: str, *, canonical: bool = False) -> str:
    """Decode a TOML path field, accepting canonical fsbytes:<hex> for non-UTF-8 POSIX paths."""
    if value.startswith(_TOML_FSBYTES_PREFIX):
        raw_hex = value[len(_TOML_FSBYTES_PREFIX) :]
        if not raw_hex:
            raise InvalidInputError(f"{field} has invalid fsbytes encoding")
        try:
            raw_bytes = bytes.fromhex(raw_hex)
        except ValueError:
            raise InvalidInputError(f"{field} has invalid fsbytes encoding") from None
        if raw_hex != raw_bytes.hex() or b"\0" in raw_bytes:
            raise InvalidInputError(f"{field} has invalid fsbytes encoding")
        try:
            raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            pass
        else:
            raise InvalidInputError(f"{field} must use plain UTF-8 text when representable")
        decoded = os.fsdecode(raw_bytes)
    else:
        if "\0" in value:
            raise InvalidInputError(f"{field} cannot contain NUL bytes")
        try:
            raw_bytes = value.encode("utf-8", errors="strict")
        except UnicodeEncodeError:
            raise InvalidInputError(f"{field} must be valid UTF-8") from None
        decoded = os.fsdecode(raw_bytes)
    decoded = reject_path_interpolation(decoded)
    if not is_os_representable_path(decoded):
        raise InvalidInputError(f"{field} cannot be represented by the filesystem")
    if canonical and (Path(decoded).anchor != "/" or os.path.normpath(decoded) != decoded):
        raise InvalidInputError(f"{field} must be a canonical absolute path")
    return decoded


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


def path_exists_preserving_io(path: str | Path, *, follow_symlinks: bool = True) -> bool:
    """Check whether path exists while propagating filesystem I/O errors as exit 6."""
    try:
        os.stat(path, follow_symlinks=follow_symlinks)
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        return False
    except ValueError:
        return False
    return True


def _join_realpath_preserving_io(
    base: str, rest: str, seen: dict[str, str | None]
) -> tuple[str, bool]:
    path = base
    parts = [part for part in rest.split("/") if part]
    index = 0
    while index < len(parts):
        name = parts[index]
        index += 1
        if name == ".":
            continue
        if name == "..":
            path = os.path.dirname(path) or "/"
            continue
        newpath = f"/{name}" if path == "/" else f"{path}/{name}"
        try:
            info = os.lstat(newpath)
        except OSError as exc:
            if is_io_oserror(exc):
                raise PathError(
                    "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                ) from None
            path = newpath
            continue
        if not stat.S_ISLNK(info.st_mode):
            path = newpath
            continue
        if newpath in seen:
            cached = seen[newpath]
            if cached is not None:
                path = cached
                continue
            return (
                os.path.join(newpath, *parts[index:]) if index < len(parts) else newpath,
                False,
            )
        seen[newpath] = None
        try:
            target = os.readlink(newpath)
        except OSError as exc:
            if is_io_oserror(exc):
                raise PathError(
                    "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                ) from None
            seen[newpath] = newpath
            path = newpath
            continue
        target_base = "/" if target.startswith("/") else path
        resolved, ok = _join_realpath_preserving_io(target_base, target, seen)
        if not ok:
            return (
                os.path.join(resolved, *parts[index:]) if index < len(parts) else resolved,
                False,
            )
        seen[newpath] = resolved
        path = resolved
    return path, True


def realpath_preserving_io(path: str | Path, *, strict: bool = False) -> str:
    """Resolve symlinks while surfacing kernel I/O errors as ExitCode.IO_OR_CORRUPT_STATE."""
    try:
        if strict:
            os.lstat(path)
        return os.path.realpath(path, strict=True)
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        if strict:
            raise
    raw = os.fspath(path)
    if "\0" in raw:
        raise ValueError("embedded null byte")
    seen: dict[str, str | None] = {}
    if raw.startswith("/"):
        base = "/"
    else:
        try:
            cwd = os.getcwd()
        except OSError as exc:
            if is_io_oserror(exc):
                raise PathError(
                    "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                ) from None
            raise
        base, _ = _join_realpath_preserving_io("/", cwd, seen)
    resolved, _ = _join_realpath_preserving_io(base, raw, seen)
    return os.path.normpath(resolved)


def directories_overlap(first: str | Path, second: str | Path) -> bool:
    """Check directory identity and containment in both directions."""
    a, b = Path(realpath_preserving_io(first)), Path(realpath_preserving_io(second))
    if a.is_relative_to(b) or b.is_relative_to(a):
        return True
    try:
        return os.path.samefile(first, second)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        raise PathError("cannot inspect directory identity") from None


def resolve_existing_dir(path: str | Path) -> str:
    """Resolve an existing directory while surfacing filesystem I/O errors as exit 6."""
    try:
        if not path:
            raise InvalidInputError("cwd must be an existing directory", code="invalid_cwd")
        raw_info = os.stat(path)
        if not stat.S_ISDIR(raw_info.st_mode):
            raise InvalidInputError("cwd must be an existing directory", code="invalid_cwd")
        resolved = os.path.realpath(path, strict=True)
        info = os.stat(resolved)
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        raise InvalidInputError("cwd must be an existing directory", code="invalid_cwd") from None
    except ValueError:
        raise InvalidInputError("cwd must be an existing directory", code="invalid_cwd") from None
    if not stat.S_ISDIR(info.st_mode) or not os.path.samestat(raw_info, info):
        raise InvalidInputError("cwd must be an existing directory", code="invalid_cwd")
    return resolved


def resolve_home_dir(env: Mapping[str, str]) -> str:
    """Return caller HOME when set, else the process home directory."""
    if "HOME" in env:
        return env["HOME"]
    return str(Path.home())


def resolve_state_dir(env: dict[str, str]) -> Path:
    """Find the Sheba state root without touching the filesystem."""
    state_home = env.get("XDG_STATE_HOME") or os.path.join(resolve_home_dir(env), ".local", "state")
    return Path(state_home) / "sheba"


def is_inside_any_git_worktree(path: str | Path) -> bool:
    """Conservatively recognize Git worktrees from metadata, including absent descendants."""
    lexical = Path(os.path.abspath(path))
    canonical = Path(realpath_preserving_io(path))
    with _redact_os_errors():
        for root in dict.fromkeys((lexical, *lexical.parents, canonical, *canonical.parents)):
            marker = root / ".git"
            try:
                info = os.lstat(marker)
                if not stat.S_ISDIR(info.st_mode):
                    return True  # Includes linked-worktree gitfiles without reading their bytes.
                for name in ("HEAD", "objects", "refs"):
                    with suppress(FileNotFoundError, NotADirectoryError):
                        os.lstat(marker / name)
                        return True
            except PermissionError:
                return True
            except OSError as exc:
                if is_io_oserror(exc):
                    raise
    return False


def paths_overlap_projection_root(
    candidates: Iterable[str | Path | None],
    env: dict[str, str],
    *,
    probe_descendants: bool = True,
) -> bool:
    """Recognize both the current projection root and roots belonging to other state homes."""
    projected = resolve_state_dir(env) / "projected"
    reject_protected_path(projected)
    lexical_root = Path(os.path.abspath(projected))
    canonical_root = None

    def overlaps(path: Path, root: Path) -> bool:
        return path.is_relative_to(root) or root.is_relative_to(path)

    def exists(path: Path) -> bool:
        try:
            os.lstat(path)
        except OSError as exc:
            if is_io_oserror(exc):
                raise
            return False
        return True

    def is_real_dir(path: Path) -> bool:
        try:
            info = os.lstat(path)
        except OSError as exc:
            if is_io_oserror(exc):
                raise
            return False
        return stat.S_ISDIR(info.st_mode)

    def has_state_marker(base: Path) -> bool:
        return exists(base / "v1" / "projections.json") or exists(base / "state.lock")

    with _redact_os_errors():
        for candidate in candidates:
            if candidate is None or candidate == "":
                continue
            lexical = Path(os.path.abspath(candidate))
            # A known lexical overlap needs no filesystem metadata.
            if overlaps(lexical, lexical_root) or _PROJECTION_PATH_RE.search(lexical.as_posix()):
                return True
            canonical = Path(realpath_preserving_io(candidate))
            if overlaps(canonical, lexical_root) or _PROJECTION_PATH_RE.search(
                canonical.as_posix()
            ):
                return True
            if canonical_root is None:
                canonical_root = Path(realpath_preserving_io(projected))
            for path in dict.fromkeys((lexical, canonical)):
                if overlaps(path, canonical_root):
                    return True
                if any(
                    ancestor.name == "projected" and has_state_marker(ancestor.parent)
                    for ancestor in (path, *path.parents)
                ):
                    return True
                if probe_descendants and any(
                    (base == path or is_real_dir(base))
                    and exists(base / "projected")
                    and has_state_marker(base)
                    for base in (path, path / "sheba")
                ):
                    return True
            try:
                if os.path.samefile(candidate, projected):
                    return True
            except OSError as exc:
                if is_io_oserror(exc):
                    raise
    return False


def path_contains_projection_root(
    candidates: Iterable[str | Path | None],
    env: dict[str, str],
    *,
    max_depth: int = 8,
    max_dirs: int = 2048,
    denied_roots: Collection[str | Path] = (),
) -> bool:
    """Walk candidate directories safely to detect nested Sheba projection roots."""
    candidates = tuple(candidates)
    denied_pairs = tuple(
        (Path(os.path.abspath(root)), Path(realpath_preserving_io(root))) for root in denied_roots
    )

    def require_unprotected(path: Path) -> None:
        if any(is_protected_segment(part) for part in path.parts):
            raise ConflictOrDeniedError(
                "caller discovery path references a protected directory",
                code="protected_discovery_path",
            )

    def require_not_denied(path: Path) -> None:
        if not denied_pairs:
            return
        lexical = Path(os.path.abspath(path))
        canonical = Path(realpath_preserving_io(path))
        for raw_denied, real_denied in denied_pairs:
            for candidate_path in (lexical, canonical):
                for denied_path in (raw_denied, real_denied):
                    if candidate_path.is_relative_to(denied_path) or denied_path.is_relative_to(
                        candidate_path
                    ):
                        raise ConflictOrDeniedError(
                            "native root overlaps an unauthorized private instance",
                            code="private_instance_denied",
                        )

    def exists(path: Path) -> bool:
        try:
            os.lstat(path)
        except OSError as exc:
            if is_io_oserror(exc):
                raise
            return False
        return True

    def has_state_marker(base: Path) -> bool:
        return exists(base / "v1" / "projections.json") or exists(base / "state.lock")

    visited: set[tuple[int, int]] = set()

    def walk(current: Path, info: os.stat_result, depth: int, parent_fd: int | None = None) -> bool:
        identity = _identity(info)
        if identity in visited:
            return False
        if depth > max_depth or len(visited) >= max_dirs:
            raise ConflictOrDeniedError(
                "native discovery directory exceeds the projection scan limit",
                code="projection_scan_limit",
            )
        visited.add(identity)
        with ExitStack() as stack:
            if parent_fd is None:
                fd = stack.enter_context(_directory_fd(current))
                if not os.path.samestat(info, os.fstat(fd)):
                    raise PathError("discovery directory changed during open")
            else:
                fd = _open_verified_directory_at(parent_fd, current.name, info)
                stack.callback(os.close, fd)
            with os.scandir(fd) as entries:
                for entry in entries:
                    child = current / entry.name
                    if entry.is_symlink():
                        if walk_symlink(child, fd, depth + 1):
                            return True
                        continue
                    if is_protected_segment(entry.name) or not entry.is_dir(follow_symlinks=False):
                        continue
                    if entry.name == "projected" and has_state_marker(current):
                        return True
                    if _PROJECTION_PATH_RE.search(child.as_posix()):
                        return True
                    if walk(child, entry.stat(follow_symlinks=False), depth + 1, fd):
                        return True
        return False

    def walk_symlink(child: Path, parent_fd: int, depth: int) -> bool:
        try:
            target = Path(realpath_preserving_io(child, strict=True))
            if paths_overlap_projection_root((child, target), env):
                return True
            require_unprotected(child)
            require_unprotected(target)
            require_not_denied(child)
            require_not_denied(target)
            info = os.stat(target, follow_symlinks=False)
            if not os.path.samestat(info, os.stat(child.name, dir_fd=parent_fd)):
                raise PathError("discovery symlink changed during resolution")
            return stat.S_ISDIR(info.st_mode) and walk(target, info, depth)
        except (OSError, PathError, ValueError, RecursionError):
            raise ConflictOrDeniedError(
                "caller discovery symlink target could not be verified",
                code="unverifiable_discovery_path",
            ) from None

    with _redact_os_errors():
        starts = []
        for candidate in candidates:
            if candidate is None or candidate == "":
                continue
            raw_path = Path(candidate)
            require_unprotected(raw_path)
            try:
                raw_info = os.lstat(raw_path)
            except (FileNotFoundError, NotADirectoryError):
                raw_info = None
            except OSError as exc:
                if is_io_oserror(exc):
                    raise
                raise ConflictOrDeniedError(
                    "caller discovery symlink target could not be verified",
                    code="unverifiable_discovery_path",
                ) from None
            if raw_info is not None and stat.S_ISLNK(raw_info.st_mode):
                try:
                    start = Path(realpath_preserving_io(raw_path, strict=True))
                except (OSError, PathError, ValueError, RecursionError):
                    raise ConflictOrDeniedError(
                        "caller discovery symlink target could not be verified",
                        code="unverifiable_discovery_path",
                    ) from None
            else:
                start = Path(realpath_preserving_io(raw_path))
            require_unprotected(start)
            require_not_denied(raw_path)
            require_not_denied(start)
            starts.append(start)
        if paths_overlap_projection_root(candidates, env):
            return True
        for start in starts:
            try:
                info = os.lstat(start)
            except (FileNotFoundError, NotADirectoryError):
                continue
            if stat.S_ISDIR(info.st_mode) and walk(start, info, 0):
                return True
    return False


def find_executable_in_dirs(name: str, directories: Sequence[str]) -> str | None:
    """Find a POSIX executable across explicit directory paths without re-splitting on pathsep."""
    directory, basename = os.path.split(name)
    search_dirs: Sequence[str] = [directory] if directory else directories
    for item in search_dirs:
        candidate = os.path.join(item, basename)
        if is_executable_file(candidate):
            return candidate
    return None


def find_executable_in_path(name: str, path_value: str | None) -> str | None:
    """Find a POSIX executable in PATH or at an explicit path."""
    directory, _ = os.path.split(name)
    if directory:
        return find_executable_in_dirs(name, [directory])
    if path_value is None:
        path_value = os.environ.get("PATH")
        if path_value is None:
            try:
                path_value = os.confstr("CS_PATH")
            except (AttributeError, ValueError):
                path_value = os.defpath
    if not path_value:
        return None
    return find_executable_in_dirs(name, path_value.split(os.pathsep))


def resolve_configured_binary(
    configured: str | None, default_name: str, path_value: str | None
) -> str | None:
    """Resolve an absolute configured executable, or search PATH for the default."""
    if configured is None:
        return find_executable_in_path(default_name, path_value)
    if os.path.isabs(configured) and is_executable_file(configured):
        return configured
    return None


def contains_secret_pattern(value: str) -> bool:
    """Identify credential-shaped labels without treating env var names as credentials."""
    return bool(_SECRET_PATTERN.search(value) or _RAW_HEX_SECRET.fullmatch(value))


def _contains_secret_segment(value: str) -> bool:
    return contains_secret_pattern(value) or bool(_SECRET_SUFFIX_PATTERN.search(value))


def contains_secret_component(value: str) -> bool:
    """Identify credentials in a component, including path/URL segments or after -/_ prefixes."""
    if _contains_secret_segment(value):
        return True
    if any(sep in value for sep in (os.sep, "/", "?", "#", "&", "=", ";")):
        return any(
            _contains_secret_segment(match[0]) for match in _URL_OR_PATH_TOKEN.finditer(value)
        )
    return False


def contains_native_label_credential(value: str) -> bool:
    """Screen native selector components before deriving or displaying identifiers."""
    return contains_secret_component(value) or any(
        segment.lower().startswith(_NATIVE_SECRET_LABEL_PREFIXES)
        or (
            len(segment) >= 32
            and re.search(r"[A-Z]", segment)
            and re.search(r"[a-z]", segment)
            and re.search(r"[0-9]", segment)
        )
        for segment in re.split(r"[./:@+?#&=;]", value)
    )


def redact_secret_component(value: str) -> str:
    """Replace a credential-shaped component with a fixed placeholder."""
    return "<redacted>" if contains_secret_component(value) else value


def redact_env_var_name(value: str) -> str:
    """Return a safe display label for an environment variable name."""
    if not _SAFE_ENV_VAR_NAME.fullmatch(value) or contains_secret_component(value):
        return "<redacted>"
    return value


def redact_host_version(value: str) -> str:
    """Redact credential-shaped host version strings, including SemVer prerelease/build tags."""
    if contains_secret_component(value):
        return "<redacted>"
    if any(_contains_secret_segment(match[0]) for match in _SEMVER_COMPONENT.finditer(value)):
        return "<redacted>"
    return value


def is_host_env_value_usable(host: HostId | None, value: str | None) -> bool:
    """Check whether a host treats an environment variable value as non-empty."""
    if not value:
        return False
    with suppress(UnicodeEncodeError):
        value = path_to_utf8_surrogateescape(value)
    return bool(value.strip(_HOST_ENV_TRIM_CHARS.get(host)))


def native_root_env_var(host: HostId) -> str | None:
    """Return a host's verified ambient root variable, if it has one."""
    return _NATIVE_ROOT_ENV_VARS.get(host)


def redact_secret_path(path: str) -> str:
    """Redact credential-shaped components while preserving path separators."""
    return _PATH_COMPONENT.sub(
        lambda match: "<redacted>" if contains_secret_component(match[0]) else match[0], path
    )


def has_secret_path_component(path: str | Path) -> bool:
    """Check whether a path has a credential-shaped component."""
    raw = os.fspath(path)
    return redact_secret_path(raw) != raw


def reject_secret_persisted_paths(*paths: str | Path) -> None:
    """Reject paths with credential-shaped components before a write."""
    if any(map(has_secret_path_component, paths)):
        raise InvalidInputError(
            "persisted path cannot contain a credential-shaped component",
            code="invalid_persisted_path",
        )


def redact_secret_label(value: str) -> str:
    """Replace a credential-shaped label with a fixed placeholder."""
    return "<redacted>" if contains_secret_pattern(value) else value


def is_protected_segment(name: str) -> bool:
    """Identify credential or session storage by its path segment."""
    try:
        decoded = name.encode("utf-8", "surrogateescape").decode("utf-8")
    except UnicodeError:
        decoded = name
    folded = unicodedata.normalize("NFC", decoded).casefold()
    return (
        folded in _PROTECTED_SEGMENTS
        or folded.endswith((".keyring", ".keychain", ".keychain-db", ".keychain-backup"))
        or ".keychain-" in folded
    )


def reject_protected_path(root: str | Path, *relparts: str) -> None:
    """Reject protected components before opening any part of the path."""
    abs_root = os.path.abspath(os.fspath(root))
    if any(is_protected_segment(part) for part in Path(abs_root).parts) or any(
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


def _open_child_directory(
    dir_fd: int,
    name: str,
    *,
    create: bool,
    required_mode: int | None,
    empty_bootstrap_is_missing: bool = False,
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
    fd = _open_verified_directory_at(dir_fd, name, info)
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


def _open_verified_directory_at(dir_fd: int, name: str, expected: os.stat_result) -> int:
    fd = os.open(name, _DIRECTORY_FLAGS, dir_fd=dir_fd)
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


@contextmanager
def _directory_fd(
    root: str | Path,
    relative_dirs: tuple[str, ...] = (),
    *,
    required_mode: int | None = None,
    create_root: bool = False,
    create_parents: bool = False,
    empty_bootstrap_is_missing: bool = False,
) -> Iterator[int]:
    reject_protected_path(root, *relative_dirs)
    raw_root = os.fspath(root)
    path = Path(raw_root)
    if not raw_root or "\0" in raw_root or ".." in path.parts or path.anchor == "//":
        raise PathError("invalid authorized directory path")
    root_parts = path.parts[1:] if path.anchor else path.parts
    dir_fd = os.open(path.anchor or ".", _DIRECTORY_FLAGS)
    try:
        if required_mode is not None and not root_parts:
            _check_permissions(os.fstat(dir_fd), require_owner=True, required_mode=required_mode)
        for index, part in enumerate(root_parts + relative_dirs, start=1):
            mode = required_mode if index == len(root_parts) else None
            create = create_root if index <= len(root_parts) else create_parents
            child_fd = _open_child_directory(
                dir_fd,
                part,
                create=create,
                required_mode=mode,
                empty_bootstrap_is_missing=empty_bootstrap_is_missing,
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
) -> Iterator[tuple[int, str]]:
    reject_protected_path(root, relpath)
    parts = _relative_parts(relpath)
    with _directory_fd(
        root,
        parts[:-1],
        required_mode=require_root_mode,
        create_parents=create_parents,
        empty_bootstrap_is_missing=empty_bootstrap_is_missing,
    ) as dir_fd:
        yield dir_fd, parts[-1]


def check_private_dir(path: str | Path) -> Path:
    """Verify a private directory without creating or modifying it."""
    reject_protected_path(path)
    with _redact_os_errors(), _directory_fd(path, required_mode=_PRIVATE_DIR_MODE):
        return Path(path)


@contextmanager
def scoped_private_umask() -> Iterator[None]:
    """Use owner-only creation in the single-threaded CLI and restore the caller's mask."""
    orig_umask = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(orig_umask)


def ensure_private_dir(path: str | Path, *, mode: int = _PRIVATE_DIR_MODE) -> Path:
    """Create missing directories securely and verify the final directory."""
    reject_protected_path(path)
    if mode != _PRIVATE_DIR_MODE:
        raise InvalidInputError("private directories require mode 0700")
    with (
        _redact_os_errors(),
        scoped_private_umask(),
        _directory_fd(path, required_mode=mode, create_root=True),
    ):
        return Path(path)


def _check_publish_dir_mode(mode: int, require_exact_mode: int | None) -> None:
    if require_exact_mode is not None:
        if mode != require_exact_mode:
            code = "invalid_bin_dir_special_mode" if mode & 0o7000 else "invalid_bin_dir_mode"
            raise PathError(
                f"export directory permissions must be {require_exact_mode:04o}",
                code=code,
            )
        return
    group_world_writable = bool(mode & 0o022)
    owner_missing_rwx = (mode & 0o700) != 0o700
    if group_world_writable and owner_missing_rwx:
        raise PathError(
            "publication directory must grant owner rwx and disallow group/world write",
            code="invalid_custom_bin_dir_mode",
        )
    if group_world_writable:
        raise PathError(
            "publication directory is group- or world-writable",
            code="writable_bin_dir_mode",
        )
    if owner_missing_rwx:
        raise PathError(
            "publication directory must be readable, writable, and searchable by its owner",
            code="unwritable_bin_dir_mode",
        )


@contextmanager
def open_publish_dir(
    path: str | Path,
    *,
    create: bool = False,
    require_exact_mode: int | None = None,
    check_mode: bool = True,
) -> Iterator[int]:
    """Keep a verified executable publication directory open for relative I/O."""
    reject_protected_path(path)
    target = Path(path)
    with _redact_os_errors():
        if not check_mode:
            dir_fd: int | None = None
            try:
                with _directory_fd(target, create_root=False) as opened_fd:
                    info = os.fstat(opened_fd)
                    if info.st_uid != os.geteuid():
                        raise PathError(
                            "publication directory owner does not match the effective user"
                        )
                    if (stat.S_IMODE(info.st_mode) & 0o100) == 0:
                        raise PermissionError(errno.EACCES, "directory is not searchable")
                    dir_fd = os.dup(opened_fd)
            except PermissionError:
                search_flag = getattr(os, "O_PATH", 0) or getattr(os, "O_SEARCH", 0)
                if not (search_flag and target.name and target.parent != target):
                    raise
                with _directory_fd(target.parent) as parent_fd:
                    leaf_fd = os.open(
                        target.name,
                        search_flag | os.O_DIRECTORY | _NOFOLLOW_FLAGS,
                        dir_fd=parent_fd,
                    )
                try:
                    leaf_info = os.fstat(leaf_fd)
                    if not stat.S_ISDIR(leaf_info.st_mode):
                        raise PathError("expected a directory")
                    if leaf_info.st_uid != os.geteuid():
                        raise PathError(
                            "publication directory owner does not match the effective user"
                        )
                    if (stat.S_IMODE(leaf_info.st_mode) & 0o100) == 0:
                        raise PermissionError(errno.EACCES, "directory is not searchable")
                except BaseException:
                    os.close(leaf_fd)
                    raise
                dir_fd = leaf_fd
            try:
                yield dir_fd
            finally:
                os.close(dir_fd)
            return
        try:
            with _directory_fd(target, create_root=create) as dir_fd:
                info = os.fstat(dir_fd)
                if info.st_uid != os.geteuid():
                    raise PathError("publication directory owner does not match the effective user")
                _check_publish_dir_mode(stat.S_IMODE(info.st_mode), require_exact_mode)
                yield dir_fd
        except PermissionError:
            if target.name and target.parent != target:
                try:
                    with _directory_fd(target.parent) as parent_fd:
                        leaf = os.stat(target.name, dir_fd=parent_fd, follow_symlinks=False)
                except (OSError, PathError):
                    pass
                else:
                    if stat.S_ISDIR(leaf.st_mode) and leaf.st_uid == os.geteuid():
                        _check_publish_dir_mode(stat.S_IMODE(leaf.st_mode), require_exact_mode)
            raise


def check_publish_dir(path: str | Path) -> Path:
    """Verify the ownership and permissions of an executable publication directory."""
    with open_publish_dir(path):
        return Path(path)


def ensure_publish_dir(path: str | Path) -> Path:
    """Create missing publication directories with mode 0700 and verify the final directory."""
    with open_publish_dir(path, create=True):
        return Path(path)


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


@contextmanager
def _regular_file_fd(
    dir_fd: int,
    name: str,
    flags: int,
    *,
    require_owner: bool = False,
    required_mode: int | None = None,
    expected_stat: os.stat_result | None = None,
) -> Iterator[tuple[int, os.stat_result]]:
    # Reject known unsafe files before any open, then verify the pinned inode before reading it.
    expected = expected_stat if expected_stat is not None else _stat_file_at(dir_fd, name)
    if expected is not None:
        _check_regular_file(expected)
        _check_permissions(expected, require_owner=require_owner, required_mode=required_mode)
    create = bool(flags & os.O_CREAT)
    open_flags = flags | os.O_CLOEXEC | os.O_NONBLOCK
    fd = None
    if hasattr(os, "O_PATH") and not create:
        path_fd = os.open(name, os.O_PATH | _NOFOLLOW_FLAGS, dir_fd=dir_fd)
        try:
            pinned = os.fstat(path_fd)
            _check_regular_file(pinned)
            _check_permissions(pinned, require_owner=require_owner, required_mode=required_mode)
            if expected is not None and not os.path.samestat(expected, pinned):
                raise PathError("file changed during open", exit_code=ExitCode.CONFLICT_OR_DENIED)
            expected = pinned
            try:
                fd = os.open(f"/proc/self/fd/{path_fd}", open_flags)
            except OSError as exc:
                if exc.errno not in (errno.ENOENT, errno.EACCES):
                    raise
                # Keep the pinned identity through the direct-open fallback.
        finally:
            os.close(path_fd)
    if fd is None:
        if expected is None and not create:
            raise FileNotFoundError(errno.ENOENT, "file or directory does not exist")
        fd = os.open(name, open_flags | os.O_NOFOLLOW, _PRIVATE_FILE_MODE, dir_fd=dir_fd)
    try:
        info = os.fstat(fd)
        if expected is not None and _identity(info) != _identity(expected):
            raise PathError("file changed during open", exit_code=ExitCode.CONFLICT_OR_DENIED)
        _check_regular_file(info)
        _check_permissions(info, require_owner=require_owner, required_mode=required_mode)
        yield fd, info
    finally:
        os.close(fd)


def safe_read_bytes(
    root: str | Path,
    relpath: str,
    *,
    require_owner: bool = False,
    required_mode: int | None = None,
    require_root_mode: int | None = None,
    max_bytes: int = _MAX_READ_BYTES,
) -> tuple[bytes, os.stat_result]:
    """Read a verified file within the limit, or fail if it is too large."""
    reject_protected_path(root, relpath)
    if max_bytes < 0:
        raise InvalidInputError("read size limit must be nonnegative")
    with (
        _redact_os_errors(),
        _parent_fd(
            root, relpath, require_root_mode=require_root_mode, empty_bootstrap_is_missing=True
        ) as (
            dir_fd,
            name,
        ),
    ):
        return safe_read_bytes_at(
            dir_fd,
            name,
            require_owner=require_owner,
            required_mode=required_mode,
            max_bytes=max_bytes,
        )


def safe_read_bytes_at(
    dir_fd: int,
    name: str,
    *,
    require_owner: bool = False,
    required_mode: int | None = None,
    max_bytes: int = _MAX_READ_BYTES,
) -> tuple[bytes, os.stat_result]:
    """Read a verified file relative to an already authorized directory descriptor."""
    _check_filename(name)
    if max_bytes < 0:
        raise InvalidInputError("read size limit must be nonnegative")
    with (
        _redact_os_errors(),
        _regular_file_fd(
            dir_fd, name, os.O_RDONLY, require_owner=require_owner, required_mode=required_mode
        ) as (fd, info),
    ):
        return _read_file_contents(fd, info, max_bytes), info


def _read_file_contents(fd: int, info: os.stat_result, max_bytes: int) -> bytes:
    if info.st_size > max_bytes:
        raise PathError("file exceeds the read size limit", code="file_too_large")
    data = bytearray()
    while len(data) < max_bytes:
        chunk = os.read(fd, min(64 * 1024, max_bytes - len(data)))
        if not chunk:
            break
        data.extend(chunk)
    if len(data) == max_bytes and os.fstat(fd).st_size > max_bytes:
        raise PathError("file exceeds the read size limit", code="file_too_large")
    return bytes(data)


def safe_read_skill_tree(
    root: str | Path, relpath: str
) -> tuple[tuple[str, bytes, os.stat_result], ...]:
    """Read bounded package files under a confined root in UTF-8 path order."""
    try:
        with _redact_os_errors(), _directory_fd(root, _relative_parts(relpath)) as dir_fd:
            return safe_read_skill_tree_at(dir_fd)
    except PathError as exc:
        if exc.exit_code is ExitCode.CONFLICT_OR_DENIED:
            raise PathError(exc.message, code=exc.code) from None
        raise


def safe_read_skill_tree_at(dir_fd: int) -> tuple[tuple[str, bytes, os.stat_result], ...]:
    """Read a bounded skill tree from its already verified directory descriptor."""
    files: list[tuple[str, bytes, os.stat_result]] = []
    entries_seen = 0
    bytes_read = 0

    def visit(dir_fd: int, parents: tuple[str, ...]) -> None:
        nonlocal entries_seen, bytes_read
        with os.scandir(dir_fd) as entries:
            for entry in entries:
                entries_seen += 1
                if entries_seen > MAX_SKILL_ENTRIES:
                    raise PathError("skill package exceeds its entry limit")
                raw_name = entry.name
                try:
                    utf8_name = os.fsencode(raw_name).decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise PathError("skill package contains a non-UTF-8 entry name") from exc
                if utf8_name.startswith(".") or is_protected_segment(utf8_name):
                    raise PathError("skill package contains a hidden or protected entry")
                parts = (*parents, utf8_name)
                info = os.lstat(raw_name, dir_fd=dir_fd)
                if stat.S_ISDIR(info.st_mode):
                    if len(parts) > MAX_SKILL_DEPTH:
                        raise PathError("skill package exceeds its nesting limit")
                    child_fd = _open_verified_directory_at(dir_fd, raw_name, info)
                    try:
                        visit(child_fd, parts)
                    finally:
                        os.close(child_fd)
                else:
                    _check_regular_file(info)
                    if len(files) == MAX_SKILL_FILES:
                        raise PathError("skill package exceeds its file count limit")
                    limit = min(MAX_DATA_FILE_BYTES, MAX_SKILL_PACKAGE_BYTES - bytes_read)
                    if info.st_size > limit:
                        raise PathError(
                            "skill package exceeds its byte limit", code="file_too_large"
                        )
                    with _regular_file_fd(dir_fd, raw_name, os.O_RDONLY, expected_stat=info) as (
                        fd,
                        opened,
                    ):
                        data = _read_file_contents(fd, opened, limit)
                    files.append(("/".join(parts), data, opened))
                    bytes_read += len(data)

    visit(dir_fd, ())
    return tuple(sorted(files, key=lambda entry: entry[0].encode("utf-8")))


def safe_read_text(
    root: str | Path,
    relpath: str,
    *,
    require_owner: bool = False,
    required_mode: int | None = None,
    require_root_mode: int | None = None,
    max_bytes: int = _MAX_READ_BYTES,
) -> tuple[str, os.stat_result]:
    """Read a verified UTF-8 file."""
    data, info = safe_read_bytes(
        root,
        relpath,
        require_owner=require_owner,
        required_mode=required_mode,
        require_root_mode=require_root_mode,
        max_bytes=max_bytes,
    )
    try:
        return data.decode("utf-8"), info
    except UnicodeDecodeError:
        raise PathError("file is not valid UTF-8") from None


def parse_native_toml(text: str) -> dict[str, object]:
    """Read native TOML, including syntax used by Codex 0.172.0."""
    text = text.removeprefix("\ufeff")
    try:
        try:
            document = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            document = _load_normalized_native_toml(text)
    except tomllib.TOMLDecodeError:
        raise
    except ValueError:
        # The interpreter's decimal digit limit can fail before tomllib returns an int.
        raise tomllib.TOMLDecodeError(_TOML_I64_ERROR) from None

    pending: list[object] = [document]
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
        elif type(value) is int and not -(2**63) <= value < 2**63:
            raise tomllib.TOMLDecodeError(_TOML_I64_ERROR)
    return document


def _load_normalized_native_toml(text: str) -> dict[str, object]:
    """Translate native-only syntax for tomllib."""
    parts: list[str] = []
    containers: list[str] = []
    temporals: dict[str, _NativeTomlTemporal] = {}
    reserved_floats: set[str] | None = None
    marker_index = 0
    inline_depth = 0
    previous = ""
    trailing_comma = None
    pos = 0
    while pos < len(text):
        match = _TOML_TOKEN.match(text, pos)
        assert match is not None  # The lexer has a fallback for every character.
        token = match[0]
        pos = match.end()
        if match["trivia"] is not None:
            if inline_depth:
                token = _fold_native_toml_trivia(text, pos, token, previous)
            parts.append(token)
            continue

        at_value = previous == "=" or (
            previous in ("[", ",") and containers and containers[-1] == "array"
        )
        if quote := match["quote"]:
            pos, token = _normalize_native_toml_string(text, match.start(), quote)
        elif match["temporal"] is not None and at_value:
            value = _normalize_native_toml_temporal(match)
            if isinstance(value, str):
                token = value
            else:
                # An unused float token reaches parse_float only as a value, never a key or string.
                if reserved_floats is None:
                    reserved_floats = set(_TOML_FLOAT_MARKER.findall(text))
                while (token := f"0e+{marker_index}") in reserved_floats:
                    marker_index += 1
                temporals[token] = value
                marker_index += 1
        elif token == "[":
            containers.append("array" if at_value else "header")
        elif token == "{":
            containers.append("inline")
            inline_depth += 1
        elif token == "]" and containers and containers[-1] != "inline":
            containers.pop()
        elif token == "}" and containers and containers[-1] == "inline":
            if previous == "," and trailing_comma is not None:
                parts[trailing_comma] = ""
            containers.pop()
            inline_depth -= 1
        elif token == ",":
            # Preserve invalid empty entries, including {,} and {a = 1,,}.
            trailing_comma = len(parts) if previous not in ("{", ",") else None

        parts.append(token)
        previous = match[0]

    normalized = "".join(parts)
    if not temporals:
        return tomllib.loads(normalized)

    def parse_float(literal: str) -> float | _NativeTomlTemporal:
        return temporals[literal] if literal in temporals else float(literal)

    return tomllib.loads(normalized, parse_float=parse_float)


def _normalize_native_toml_temporal(match: re.Match[str]) -> str | _NativeTomlTemporal:
    literal = normalized = match[0]
    second = match["second"]
    if match["minute"] is not None and second is None:
        end = match.end("minute") - match.start()
        normalized = f"{normalized[:end]}:00{normalized[end:]}"
    if second == "60":
        start = match.start("second") - match.start()
        normalized = f"{normalized[:start]}59{normalized[start + 2 :]}"
    if literal.startswith("0000-"):
        # Year 2000 has the same Gregorian month lengths as year 0000.
        normalized = f"2000{normalized[4:]}"
    if second == "60" or literal.startswith("0000-"):
        # Validate every other part of the literal before preserving the original.
        tomllib.loads(f"v = {normalized}")
        return _NativeTomlTemporal(literal)
    return normalized


def _fold_native_toml_trivia(text: str, pos: int, trivia: str, previous: str) -> str:
    if _TOML_COMMENT_CONTROL.search(trivia):
        return trivia
    # Line breaks cannot split dotted keys or replace the space within a datetime.
    if "\n" in trivia and (
        previous.endswith(".")
        or text.startswith(".", pos)
        or (
            re.fullmatch(_TOML_DATE, previous)
            and re.fullmatch(_TOML_HOUR_MINUTE, text[pos : pos + 5])
        )
    ):
        return trivia
    return _TOML_COMMENT.sub("", trivia).replace("\r\n", " ").replace("\n", " ")


def _normalize_native_toml_string(text: str, start: int, quote: str) -> tuple[int, str]:
    parts: list[str] = []
    chunk_start = start
    pos = start + len(quote)
    while pos < len(text):
        if text.startswith(quote, pos):
            pos += len(quote)
            if len(quote) == 3:
                # Multiline strings can end with up to two content quotes before the delimiter.
                for _ in range(2):
                    if text.startswith(quote[0], pos):
                        pos += 1
            break
        if quote[0] != '"' or text[pos] != "\\":
            pos += 1
            continue

        if match := _TOML_HEX_ESCAPE.match(text, pos):
            replacement = rf"\u00{match[1]}"
            end = match.end()
        elif text.startswith(r"\e", pos):
            replacement = r"\u001b"
            end = pos + 2
        else:
            # Skip the character after a backslash, including escaped quotes and backslashes.
            pos = min(pos + 2, len(text))
            continue
        parts.extend((text[chunk_start:pos], replacement))
        pos = chunk_start = end

    parts.append(text[chunk_start:pos])
    return pos, "".join(parts)


def safe_stat(root: str | Path, relpath: str) -> os.stat_result | None:
    """Inspect a verified leaf without opening it for reading."""
    reject_protected_path(root, relpath)
    try:
        with _redact_os_errors(), _parent_fd(root, relpath) as (dir_fd, name):
            return _stat_file_at(dir_fd, name)
    except FileNotFoundError:
        return None


def safe_stat_at(dir_fd: int, name: str) -> os.stat_result | None:
    """Inspect a verified leaf relative to an already authorized directory descriptor."""
    _check_filename(name)
    with _redact_os_errors():
        return _stat_file_at(dir_fd, name)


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


def inspect_interrupted_staged_link(
    parent_dir: str | Path,
    target_name: str,
    temp_name: str,
    *,
    expected_parent_dev: int,
    expected_parent_ino: int,
    expected_staged_dev: int,
    expected_staged_ino: int,
) -> bool:
    """Verify both recorded names of an interrupted publication without opening either file."""
    reject_protected_path(parent_dir, target_name, temp_name)
    try:
        with _redact_os_errors(), _directory_fd(parent_dir) as dir_fd:
            if _identity(os.fstat(dir_fd)) != (expected_parent_dev, expected_parent_ino):
                return False
            return _matches_staged_links_at(
                dir_fd, target_name, temp_name, (expected_staged_dev, expected_staged_ino)
            )
    except FileNotFoundError:
        return False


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


def exclusive_create_bytes(
    root: str | Path, relpath: str, data: bytes, *, mode: int = 0o644
) -> os.stat_result | None:
    """Atomically publish a new file without overwriting an existing regular file."""
    from secrets import token_hex

    reject_protected_path(root, relpath)
    _check_write_size(data)
    with _redact_os_errors(), _parent_fd(root, relpath) as (dir_fd, name):
        try:
            existing = _stat_file_at(dir_fd, name)
        except PathError as exc:
            if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                raise
            raise PathError(exc.message, exit_code=ExitCode.CONFLICT_OR_DENIED) from None
        if existing is not None:
            return None
        temp_name = f".sheba-tmp-{token_hex(8)}"
        try:
            with _staged_file(dir_fd, temp_name, data, mode, linked_target=name) as info:
                _publish_staged_at(
                    dir_fd,
                    temp_name,
                    name,
                    _identity(info),
                    allow_existing=False,
                )
                return info
        except PathError as exc:
            if exc.exit_code != ExitCode.CONFLICT_OR_DENIED:
                raise
            try:
                existing = _stat_file_at(dir_fd, name)
            except PathError as stat_exc:
                if stat_exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                    raise
                raise PathError(stat_exc.message, exit_code=ExitCode.CONFLICT_OR_DENIED) from None
            if existing is not None:
                return None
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


def atomic_write_at(
    dir_fd: int,
    name: str,
    data: bytes,
    *,
    mode: int = _PRIVATE_FILE_MODE,
    allow_existing: bool = True,
    expected_identity: tuple[int, int] | None = None,
    before_replace: Callable[[], None] | None = None,
    backup_name: str | None = None,
    on_staged: Callable[[os.stat_result], None] | None = None,
    on_backup_created: Callable[[tuple[int, int]], None] | None = None,
    on_committed: Callable[[os.stat_result], None] | None = None,
    temp_name: str | None = None,
) -> os.stat_result:
    """Publish synchronized file contents within an already authorized directory."""
    if temp_name is None:
        from secrets import token_hex

        temp_name = f".sheba-tmp-{token_hex(8)}"
    _check_filename(name)
    _check_filename(temp_name)
    if temp_name == name:
        raise PathError("temporary name must differ from the target name")
    with _redact_os_errors():
        _check_target_at(
            dir_fd, name, allow_existing=allow_existing, expected_identity=expected_identity
        )
        with _staged_file(dir_fd, temp_name, data, mode, linked_target=name) as info:
            if on_staged is not None:
                on_staged(info)
            _publish_staged_at(
                dir_fd,
                temp_name,
                name,
                _identity(info),
                allow_existing=allow_existing,
                expected_identity=expected_identity,
                before_replace=before_replace,
                backup_name=backup_name,
                on_backup_created=on_backup_created,
                on_committed=(None if on_committed is None else lambda: on_committed(info)),
            )
            return info


def restore_backup_at(
    dir_fd: int,
    backup_name: str,
    target_name: str,
    *,
    expected_identity: tuple[int, int],
    expected_backup_identity: tuple[int, int],
    before_replace: Callable[[], None] | None = None,
) -> None:
    """Restore a retained backup link over a verified replacement without reading it."""
    _check_filename(backup_name)
    _check_filename(target_name)
    with _redact_os_errors():
        _check_target_at(dir_fd, target_name, expected_identity=expected_identity)
        _check_target_at(dir_fd, backup_name, expected_identity=expected_backup_identity)
        if before_replace is not None:
            before_replace()
        _check_target_at(dir_fd, target_name, expected_identity=expected_identity)
        _check_target_at(dir_fd, backup_name, expected_identity=expected_backup_identity)
        os.replace(backup_name, target_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        _fsync_directory(dir_fd)


def restore_unlinked_backup_at(
    dir_fd: int,
    backup_name: str,
    target_name: str,
    *,
    expected_backup_identity: tuple[int, int],
) -> None:
    """Restore a retained backup link to an absent target without overwriting concurrent files."""
    _check_filename(backup_name)
    _check_filename(target_name)
    with _redact_os_errors():
        if _matches_staged_links_at(dir_fd, target_name, backup_name, expected_backup_identity):
            for attempt in range(2):
                try:
                    os.unlink(backup_name, dir_fd=dir_fd)
                    break
                except FileNotFoundError:
                    break
                except OSError:
                    if attempt == 1:
                        raise
            _fsync_directory(dir_fd)
            return
        _check_target_at(dir_fd, backup_name, expected_identity=expected_backup_identity)
        try:
            if not _rename_noreplace_at(dir_fd, backup_name, target_name):
                os.link(
                    backup_name,
                    target_name,
                    src_dir_fd=dir_fd,
                    dst_dir_fd=dir_fd,
                    follow_symlinks=False,
                )
                for attempt in range(2):
                    try:
                        os.unlink(backup_name, dir_fd=dir_fd)
                        break
                    except FileNotFoundError:
                        break
                    except OSError:
                        if attempt == 1:
                            raise
        except FileExistsError:
            raise PathError(
                "unexpected file exists at target", exit_code=ExitCode.CONFLICT_OR_DENIED
            ) from None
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
        from secrets import token_hex

        temp_name = f"{temp_prefix}{token_hex(8)}"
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


def stage_temp_file(
    parent_dir: str | Path,
    temp_name: str,
    data: bytes,
    *,
    mode: int = _PRIVATE_FILE_MODE,
    before_create: Callable[[], None] | None = None,
    on_staged: Callable[[os.stat_result], None] | None = None,
) -> tuple[os.stat_result, os.stat_result]:
    """Synchronize a named temp file and return its parent and file metadata."""
    reject_protected_path(parent_dir, temp_name)
    _check_filename(temp_name)
    with _redact_os_errors(), _directory_fd(parent_dir) as dir_fd:
        parent_info = os.fstat(dir_fd)
        with _staged_file(dir_fd, temp_name, data, mode, before_create=before_create) as info:
            if on_staged is not None:
                on_staged(info)
            _fsync_directory(dir_fd)
            return parent_info, info


def _verify_target_pre_state_at(
    dir_fd: int,
    name: str,
    *,
    pre_exists: bool,
    expected_dev: int | None,
    expected_ino: int | None,
    expected_digest: str | None,
    conflict_message: str,
) -> tuple[int, int] | None:
    conflict = PathError(conflict_message, exit_code=ExitCode.CONFLICT_OR_DENIED)
    try:
        target = _stat_file_at(dir_fd, name)
    except PathError as exc:
        if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
            raise
        raise conflict from None
    if not pre_exists and target is None:
        return None
    if (
        not pre_exists
        or target is None
        or (expected_dev is not None and target.st_dev != expected_dev)
        or (expected_ino is not None and target.st_ino != expected_ino)
    ):
        raise conflict

    identity = _identity(target)
    if expected_digest is not None:
        try:
            data, read_info = safe_read_bytes_at(dir_fd, name)
        except FileNotFoundError:
            raise conflict from None
        except PathError as exc:
            if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                raise
            raise conflict from None
        if _identity(read_info) != identity or sha256_bytes(data) != expected_digest:
            raise conflict
    return identity


def replace_staged_file(
    parent_dir: str | Path,
    temp_name: str,
    target_name: str,
    *,
    expected_parent_dev: int,
    expected_parent_ino: int,
    expected_staged_dev: int,
    expected_staged_ino: int,
    pre_exists: bool | None = None,
    expected_pre_dev: int | None = None,
    expected_pre_ino: int | None = None,
    expected_pre_digest: str | None = None,
    before_replace: Callable[[], None] | None = None,
) -> None:
    """Verify and publish a staged file, checking the lease before each publication attempt."""
    reject_protected_path(parent_dir, temp_name, target_name)
    _check_filename(temp_name)
    _check_filename(target_name)
    if temp_name == target_name:
        raise PathError("temporary name must differ from the target name")
    try:
        with _redact_os_errors(), _directory_fd(parent_dir) as dir_fd:
            if _identity(os.fstat(dir_fd)) != (expected_parent_dev, expected_parent_ino):
                raise PathError("staging directory changed", exit_code=ExitCode.CONFLICT_OR_DENIED)

            expected_target = None
            target_conflict_message = None
            if pre_exists is not None:
                target_conflict_message = (
                    "target file changed during staging"
                    if pre_exists
                    else "target file appeared during staging"
                )
                expected_target = _verify_target_pre_state_at(
                    dir_fd,
                    target_name,
                    pre_exists=pre_exists,
                    expected_dev=expected_pre_dev,
                    expected_ino=expected_pre_ino,
                    expected_digest=expected_pre_digest,
                    conflict_message=target_conflict_message,
                )
            _publish_staged_at(
                dir_fd,
                temp_name,
                target_name,
                (expected_staged_dev, expected_staged_ino),
                allow_existing=pre_exists is not False,
                expected_identity=expected_target,
                target_conflict_message=target_conflict_message,
                before_replace=before_replace,
            )
    except FileNotFoundError:
        raise PathError(
            "staging directory or file is missing", exit_code=ExitCode.CONFLICT_OR_DENIED
        ) from None


def unlink_at(
    dir_fd: int,
    name: str,
    *,
    expected_identity: tuple[int, int] | None = None,
    before_unlink: Callable[[], None] | None = None,
    backup_name: str | None = None,
    on_backup_created: Callable[[tuple[int, int]], None] | None = None,
    on_unlink_attempted: Callable[[], None] | None = None,
    on_committed: Callable[[], None] | None = None,
) -> bool:
    """Unlink and synchronize a verified file within an already authorized directory."""
    _check_filename(name)
    with _redact_os_errors():
        if not _unlink_regular_at(
            dir_fd,
            name,
            expected_identity,
            before_unlink=before_unlink,
            backup_name=backup_name,
            on_backup_created=on_backup_created,
            on_unlink_attempted=on_unlink_attempted,
        ):
            return False
        if on_committed is not None:
            on_committed()
        _fsync_directory(dir_fd)
        return True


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


@contextmanager
def try_acquire_existing_state_lock(state_dir: str | Path) -> Iterator[int | None]:
    """Acquire an existing private state lock without creating directories or lock files."""
    reject_protected_path(state_dir)
    with ExitStack() as stack:
        fd: int | None = None
        with _redact_os_errors():
            try:
                dir_fd = stack.enter_context(
                    _directory_fd(
                        state_dir, required_mode=_PRIVATE_DIR_MODE, empty_bootstrap_is_missing=True
                    )
                )
                fd, info = stack.enter_context(_regular_file_fd(dir_fd, "state.lock", os.O_RDWR))
            except FileNotFoundError:
                fd = None
            else:
                if info.st_uid != os.geteuid():
                    raise PathError("state lock owner does not match the effective user")
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError as exc:
                    if isinstance(exc, BlockingIOError) or exc.errno in (
                        errno.EAGAIN,
                        errno.EWOULDBLOCK,
                    ):
                        raise LockBusyError() from None
                    raise
        if fd is None:
            yield None
            return
        try:
            yield fd
        finally:
            with _redact_os_errors():
                fcntl.flock(fd, fcntl.LOCK_UN)


@contextmanager
def acquire_state_lock(state_dir: str | Path) -> Iterator[int]:
    """Acquire the private state lock without waiting."""
    reject_protected_path(state_dir)
    with ExitStack() as stack:
        with _redact_os_errors():
            with scoped_private_umask():
                dir_fd = stack.enter_context(
                    _directory_fd(state_dir, required_mode=_PRIVATE_DIR_MODE, create_root=True)
                )
                fd, info = stack.enter_context(
                    _regular_file_fd(dir_fd, "state.lock", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC)
                )
            if info.st_uid != os.geteuid():
                raise PathError("state lock owner does not match the effective user")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                if isinstance(exc, BlockingIOError) or exc.errno in (
                    errno.EAGAIN,
                    errno.EWOULDBLOCK,
                ):
                    raise LockBusyError() from None
                raise
        try:
            with _redact_os_errors():
                if stat.S_IMODE(info.st_mode) != _PRIVATE_FILE_MODE:
                    os.fchmod(fd, _PRIVATE_FILE_MODE)
            yield fd
        finally:
            with _redact_os_errors():
                fcntl.flock(fd, fcntl.LOCK_UN)


class ActiveHostWriterContentionError(ConflictOrDeniedError):
    def __init__(self) -> None:
        super().__init__(
            "active host wrote to a retiring projection", code="active_host_writer_contention"
        )


def _corrupt_projection_path() -> StateIOError:
    return StateIOError("unsafe or unowned projection path", code="corrupt_projection_index")


@contextmanager
def _projection_removal_errors() -> Iterator[None]:
    try:
        yield
    except FileNotFoundError:
        raise
    except (OSError, PathError, InvalidInputError, RecursionError, ValueError):
        raise _corrupt_projection_path() from None


def _check_projection_dir(info: os.stat_result, modes: Collection[int] | None) -> None:
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or (modes is not None and stat.S_IMODE(info.st_mode) not in modes)
    ):
        raise _corrupt_projection_path()


def _open_and_normalize_owned_dir_fd(parent_fd: int, name: str) -> int:
    """Open an owned retiring directory and normalize it through an identity-bound descriptor."""
    if "/" in name or name in ("", ".", ".."):
        raise _corrupt_projection_path()
    with _projection_removal_errors():
        info = os.lstat(name, dir_fd=parent_fd)
        _check_projection_dir(info, None)
        try:
            fd = _open_verified_directory_at(parent_fd, name, info)
        except PermissionError:
            path_flag = getattr(os, "O_PATH", None)
            if path_flag is None:
                raise _corrupt_projection_path() from None
            path_fd = os.open(name, path_flag | os.O_DIRECTORY | _NOFOLLOW_FLAGS, dir_fd=parent_fd)
            try:
                pinned = os.fstat(path_fd)
                _check_projection_dir(pinned, None)
                proc_path = f"/proc/self/fd/{path_fd}"
                if not os.path.samestat(info, pinned):
                    raise _corrupt_projection_path()
                try:
                    if not os.path.samestat(pinned, os.stat(proc_path)):
                        raise _corrupt_projection_path()
                    os.chmod(proc_path, _PRIVATE_DIR_MODE)
                except OSError:
                    raise _corrupt_projection_path() from None
            finally:
                os.close(path_fd)
            fd = _open_verified_directory_at(parent_fd, name, info)
        try:
            opened = os.fstat(fd)
            _check_projection_dir(opened, None)
            if stat.S_IMODE(opened.st_mode) != _PRIVATE_DIR_MODE:
                os.fchmod(fd, _PRIVATE_DIR_MODE)
        except BaseException:
            os.close(fd)
            raise
        return fd


def canonical_rel_gen_dir(generation: ProjectionGeneration) -> str:
    """Return an indexed generation's closed non-staging path relative to projected/."""
    namespace = generation.namespace_dir
    kind = generation.namespace_kind
    if kind is ProjectionNamespaceKind.GRANT and re.fullmatch(r"g-[0-9a-f]{16}", namespace):
        namespace = f"{namespace}/{generation.worktree_key}"
    elif kind is ProjectionNamespaceKind.WORKTREE and re.fullmatch(r"w-[0-9a-f]{16}", namespace):
        pass
    elif kind is not ProjectionNamespaceKind.PUBLIC or namespace != "public":
        raise _corrupt_projection_path()
    path = f"{namespace}/{generation.host}/{generation.profile_key}/{generation.generation}"
    if path.endswith(".staging") or not _PROJECTION_GENERATION_RE.fullmatch(path):
        raise _corrupt_projection_path()
    return path


_MANAGED_PROJECTION_DIR_MODES = (0o500, 0o700)
_WRITABLE_PROJECTION_FILE_MODES = (0o600, 0o700)
_READ_ONLY_PROJECTION_FILE_MODES = (0o400, 0o500)
_TRANSITIONAL_PROJECTION_FILE_MODES = (0o400, 0o500, 0o600, 0o700)


def _open_owned_projection_dir(parent_fd: int, name: str) -> int:
    info = os.lstat(name, dir_fd=parent_fd)
    _check_projection_dir(info, _MANAGED_PROJECTION_DIR_MODES)
    fd = _open_verified_directory_at(parent_fd, name, info)
    try:
        _check_projection_dir(os.fstat(fd), _MANAGED_PROJECTION_DIR_MODES)
    except BaseException:
        os.close(fd)
        raise
    return fd


@contextmanager
def _projection_parent_fd(projected_root: str | Path, parts: tuple[str, ...]) -> Iterator[int]:
    with (
        _directory_fd(projected_root, required_mode=_PRIVATE_DIR_MODE) as dir_fd,
        ExitStack() as stack,
    ):
        for part in parts:
            dir_fd = _open_owned_projection_dir(dir_fd, part)
            stack.callback(os.close, dir_fd)
        yield dir_fd


def _remove_projection_tree_at(
    parent_fd: int,
    name: str,
    *,
    file_modes: Collection[int] | None,
    writable_native: bool = False,
) -> None:
    writer_can_contend = writable_native or file_modes is None

    def remove_dir(
        parent: int, leaf: str, modes: Collection[int] | None, *, mutable_native: bool = False
    ) -> None:
        with suppress(FileNotFoundError):
            if mutable_native or modes is None:
                fd = _open_and_normalize_owned_dir_fd(parent, leaf)
            else:
                fd = _open_owned_projection_dir(parent, leaf)
            try:
                info = os.fstat(fd)
                if stat.S_IMODE(info.st_mode) != _PRIVATE_DIR_MODE:
                    os.fchmod(fd, _PRIVATE_DIR_MODE)
                with os.scandir(fd) as entries:
                    for entry in entries:
                        with suppress(FileNotFoundError):
                            child = os.lstat(entry.name, dir_fd=fd)
                            child_modes = (
                                None if mutable_native and entry.name == "native" else modes
                            )
                            if stat.S_ISDIR(child.st_mode):
                                remove_dir(fd, entry.name, child_modes)
                            elif (
                                not stat.S_ISREG(child.st_mode)
                                or child.st_nlink != 1
                                or child.st_uid != os.geteuid()
                                or (
                                    child_modes is not None
                                    and stat.S_IMODE(child.st_mode) not in child_modes
                                )
                            ):
                                raise _corrupt_projection_path()
                            else:
                                os.unlink(entry.name, dir_fd=fd)
                if not os.path.samestat(info, os.lstat(leaf, dir_fd=parent)):
                    raise _corrupt_projection_path()
                try:
                    os.rmdir(leaf, dir_fd=parent)
                except OSError as exc:
                    if writer_can_contend and exc.errno in (errno.ENOTEMPTY, errno.EEXIST):
                        raise ActiveHostWriterContentionError() from None
                    raise
            finally:
                os.close(fd)

    remove_dir(parent_fd, name, file_modes, mutable_native=writable_native)


def safe_remove_owned_projection_tree(
    projected_root: str | Path,
    rel_gen_dir: str,
    *,
    generation: ProjectionGeneration | None = None,
    retired_tombstones: Collection[str] | None = None,
) -> None:
    """Unlink a whole generation authorized by a locked index record or tombstone."""
    if (
        (generation is None) == (retired_tombstones is None)
        or not isinstance(rel_gen_dir, str)
        or not _PROJECTION_GENERATION_RE.fullmatch(rel_gen_dir)
    ):
        raise _corrupt_projection_path()
    staging = rel_gen_dir.endswith(".staging")
    writable_native = False
    if generation is not None:
        expected_path = canonical_rel_gen_dir(generation)
        if staging:
            allowed = generation.state is ProjectionGenerationState.PREPARING
            expected_path += ".staging"
        else:
            allowed = (
                generation.state is ProjectionGenerationState.PREPARING
                or generation.state is ProjectionGenerationState.RETIRING
            )
        if not allowed or rel_gen_dir != expected_path:
            raise _corrupt_projection_path()
        writable_native = (
            generation.state is ProjectionGenerationState.RETIRING
            and generation.host_writable_native is True
        )
        if generation.state is ProjectionGenerationState.PREPARING or (
            generation.state is ProjectionGenerationState.RETIRING
            and generation.host_writable_native is False
        ):
            file_modes: Collection[int] | None = _TRANSITIONAL_PROJECTION_FILE_MODES
        else:
            file_modes = _WRITABLE_PROJECTION_FILE_MODES
    else:
        if (
            staging
            or isinstance(retired_tombstones, (str, bytes))
            or rel_gen_dir not in retired_tombstones
        ):
            raise _corrupt_projection_path()
        file_modes = None
    parts = _relative_parts(rel_gen_dir)
    with (
        _projection_removal_errors(),
        suppress(FileNotFoundError),
        _projection_parent_fd(projected_root, parts[:-1]) as profile_fd,
    ):
        try:
            os.lstat(parts[-1], dir_fd=profile_fd)
            if stat.S_IMODE(os.fstat(profile_fd).st_mode) == 0o500:
                os.fchmod(profile_fd, _PRIVATE_DIR_MODE)
            _remove_projection_tree_at(
                profile_fd, parts[-1], file_modes=file_modes, writable_native=writable_native
            )
        finally:
            if stat.S_IMODE(os.fstat(profile_fd).st_mode) != 0o500:
                os.fchmod(profile_fd, 0o500)


def safe_remove_owned_projection_subtree(
    projected_root: str | Path, generation: ProjectionGeneration, rel_subtree: str
) -> None:
    """Unlink only a disposable narrowing subtree authorized by the locked generation."""
    pending = generation.pending_narrow
    if (
        generation.state is not ProjectionGenerationState.NARROWING
        or generation.host_writable_native is not False
        or pending is None
    ):
        raise _corrupt_projection_path()
    item = _PROJECTION_ITEM_SUBTREE_RE.fullmatch(rel_subtree)
    if rel_subtree not in ("native", "native.narrowing") and (
        item is None
        or item[1] not in pending.removed_item_keys
        or item[1] in pending.retained_item_keys
    ):
        raise _corrupt_projection_path()
    relpath = f"{canonical_rel_gen_dir(generation)}/{rel_subtree}"
    parts = _relative_parts(relpath)
    with (
        _projection_removal_errors(),
        suppress(FileNotFoundError),
        _projection_parent_fd(projected_root, parts[:-1]) as parent_fd,
    ):
        original_mode = stat.S_IMODE(os.fstat(parent_fd).st_mode)
        final_mode = 0o500 if item is not None else original_mode
        try:
            os.lstat(parts[-1], dir_fd=parent_fd)
            if original_mode == 0o500:
                os.fchmod(parent_fd, _PRIVATE_DIR_MODE)
            subtree_file_modes = (
                _TRANSITIONAL_PROJECTION_FILE_MODES
                if rel_subtree in ("native", "native.narrowing")
                else _READ_ONLY_PROJECTION_FILE_MODES
            )
            _remove_projection_tree_at(parent_fd, parts[-1], file_modes=subtree_file_modes)
        finally:
            if stat.S_IMODE(os.fstat(parent_fd).st_mode) != final_mode:
                os.fchmod(parent_fd, final_mode)


def sha256_bytes(data: bytes) -> str:
    """Return the SHA-256 digest of raw bytes as lowercase hexadecimal."""
    return hashlib.sha256(data).hexdigest()


def normalize_json_sha256(value: object) -> str:
    """Hash the normalized UTF-8 representation of a JSON value."""
    return sha256_bytes(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    )


def reject_path_interpolation(value: str) -> str:
    """Validate a configured path as literal text."""
    if (
        ".." in value.split("/")
        or "`" in value
        or any(
            tail.startswith(("{", "(", "_")) or tail[:1].isalpha() for tail in value.split("$")[1:]
        )
        or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value)
    ):
        raise InvalidInputError("path contains traversal, interpolation, or control characters")
    return value
