"""Private, bounded preset records. All mutating calls require the state lock."""

from __future__ import annotations

import json
import os
import stat
from collections.abc import Callable, Mapping
from pathlib import Path
from secrets import token_hex

from sheba import safeio
from sheba.types import (
    HEX32_RE,
    HEX64_RE,
    ID_RE,
    ConflictOrDeniedError,
    InvalidInputError,
    StateIOError,
)

type Check = Callable[[object], bool]
type Shape = Mapping[str, Check]


def new_id() -> str:
    return token_hex(16)


def valid_id(value: object) -> bool:
    return (
        type(value) is str
        and bool(ID_RE.fullmatch(value))
        and not safeio.contains_secret_component(value)
        and not safeio.is_protected_segment(value)
    )


def digest(value: object) -> bool:
    return type(value) is str and bool(HEX64_RE.fullmatch(value))


def nonce(value: object) -> bool:
    return type(value) is str and bool(HEX32_RE.fullmatch(value))


def canonical(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, allow_nan=False, separators=(",", ":")
    ).encode("utf-8")


def fingerprint(value: object) -> str:
    return safeio.sha256_bytes(canonical(value))


def _invalid() -> StateIOError:
    return StateIOError("invalid preset record", code="invalid_preset_record")


def _unique(pairs):
    result = dict(pairs)
    if len(pairs) != len(result):
        raise _invalid()
    return result


def decode(raw: bytes) -> dict:
    if len(raw) > safeio.MAX_DATA_FILE_BYTES:
        raise _invalid()
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        if (
            type(obj) is not dict
            or type(obj.get("schema_version")) is not int
            or obj["schema_version"] != 1
        ):
            raise _invalid()
        canonical(obj)  # Reject nonfinite floats and surrogate escapes at any depth.
    except (ValueError, OverflowError, RecursionError):
        raise _invalid() from None
    return obj


def matches(obj: object, shape: Shape) -> bool:
    return (
        type(obj) is dict
        and obj.keys() == shape.keys()
        and all(check(obj[key]) for key, check in shape.items())
    )


def check_record(obj: dict, shape: Shape) -> dict:
    if not matches(obj, {"schema_version": lambda x: type(x) is int and x == 1, **shape}):
        raise _invalid()
    return obj


def safe_path(value: object) -> bool:
    return (
        isinstance(value, str)
        and value.startswith("/")
        and not value.startswith("//")
        and os.path.normpath(value) == value
        and not any(ord(c) < 32 for c in value)
        and not safeio.has_secret_path_component(value)
        and not any(safeio.is_protected_segment(c) for c in Path(value).parts)
    )


def _nonnegative(v: object) -> bool:
    return type(v) is int and v >= 0


DIRECTORY = {"path": safe_path, "device": _nonnegative, "inode": _nonnegative}
FILE = {
    **DIRECTORY,
    "digest": digest,
    "owner": _nonnegative,
    "type": lambda v: v == "file",
    "mode": lambda v: _nonnegative(v) and v <= 0o7777,
}


def directory(path: Path | str) -> dict:
    absolute, dev, ino = safeio.pin_authorized_directory(path)
    if not safe_path(absolute):
        raise InvalidInputError("invalid preset root")
    return dict(path=absolute, device=dev, inode=ino)


def file_identity(path: Path, info: os.stat_result, sha256: str) -> dict:
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or not digest(sha256)
        or not safe_path(str(path))
    ):
        raise InvalidInputError("invalid preset file identity")
    return dict(
        path=str(path),
        device=info.st_dev,
        inode=info.st_ino,
        digest=sha256,
        owner=info.st_uid,
        type="file",
        mode=stat.S_IMODE(info.st_mode),
    )


def guard_roots(roots, excluded=()):
    seen = list(excluded)
    for path in roots:
        safeio.reject_protected_path(path)
        if (
            not safe_path(str(path))
            or safeio.is_inside_any_git_worktree(path)
            or any(safeio.directories_overlap(path, other) for other in seen)
        ):
            raise InvalidInputError("unsafe or overlapping preset root", code="preset_overlap")
        seen.append(path)


def load_record(path: Path, shape: Shape) -> dict | None:
    try:
        data, _ = safeio.safe_read_bytes(
            path.parent, path.name, require_owner=True, required_mode=0o600, require_root_mode=0o700
        )
    except FileNotFoundError:
        return None
    return check_record(decode(data), shape)


def save_record(path: Path, values: dict, *, exclusive: bool = False) -> None:
    data = canonical({**values, "schema_version": 1}) + b"\n"
    guard_roots([path.parent])
    safeio.ensure_private_dir(path.parent)
    with safeio.open_publish_dir(path.parent, require_exact_mode=0o700) as fd:
        if exclusive and safeio.safe_stat_at(fd, path.name) is not None:
            raise ConflictOrDeniedError("preset record exists", code="preset_exists")
        safeio.atomic_write_at(fd, path.name, data, allow_existing=not exclusive)
