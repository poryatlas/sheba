"""Read-only access to the persisted native-field ownership ledger."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Literal

from sheba.safeio import normalize_json_sha256, safe_read_bytes, sha256_bytes
from sheba.types import (
    HEX16_RE,
    HEX64_RE,
    FieldBaseline,
    JsonValueType,
    LedgerTarget,
    PendingIntent,
    StateIOError,
)


@dataclass(frozen=True)
class BaselineEvaluation:
    baseline_status: Literal["missing", "matched", "drifted", "pending", "invalidated"]
    drifted: bool
    has_pending: bool
    drifted_pointers: tuple[str, ...] = ()
    target_key: str | None = None


def resolve_state_dir(env: dict[str, str]) -> Path:
    """Find the Sheba state root without touching the filesystem."""
    state_home = env.get("XDG_STATE_HOME") or os.path.join(env["HOME"], ".local", "state")
    return Path(state_home) / "sheba"


def compute_target_key(worktree_root: str, git_dir: str, relative_path: str) -> str:
    """Hash the canonical identity tuple using the ledger's stored representation."""
    identity = json.dumps([worktree_root, git_dir, relative_path], separators=(",", ":"))
    return sha256_bytes(identity.encode("utf-8"))


def _corrupt_ledger() -> StateIOError:
    return StateIOError("corrupt or schema-invalid v1/ledger.json", code="corrupt_ledger")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise _corrupt_ledger()
    return obj


def _matches_hex(value: object, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _parse_fields(data: object) -> dict[str, FieldBaseline]:
    if not isinstance(data, dict):
        raise _corrupt_ledger()

    fields = {}
    for pointer, entry in data.items():
        if (
            not isinstance(entry, dict)
            or entry.keys() != {"pointer", "value_type", "normalized_sha256"}
            or entry["pointer"] != pointer
            or not pointer.startswith("/")
            or re.search(r"~(?![01])", pointer)
            or not isinstance(entry["value_type"], str)
            or not _matches_hex(entry["normalized_sha256"], HEX64_RE)
        ):
            raise _corrupt_ledger()
        try:
            value_type = JsonValueType(entry["value_type"])
        except ValueError:
            raise _corrupt_ledger() from None
        fields[pointer] = FieldBaseline(pointer, value_type, entry["normalized_sha256"])
    return fields


def _parse_pending(data: object, target_key: str) -> PendingIntent | None:
    if data is None:
        return None
    if not isinstance(data, dict) or data.keys() != {
        "txid",
        "parent_dev",
        "parent_ino",
        "pre_exists",
        "pre_dev",
        "pre_ino",
        "pre_digest",
        "expected_digest",
        "staged_dev",
        "staged_ino",
        "temp_name",
        "next_fields",
    }:
        raise _corrupt_ledger()

    txid = data["txid"]
    pre_exists = data["pre_exists"]
    pre_dev, pre_ino, pre_digest = data["pre_dev"], data["pre_ino"], data["pre_digest"]
    if (
        not _matches_hex(txid, HEX16_RE)
        or any(
            type(data[key]) is not int
            for key in ("parent_dev", "parent_ino", "staged_dev", "staged_ino")
        )
        or type(pre_exists) is not bool
        or not _matches_hex(data["expected_digest"], HEX64_RE)
        or data["temp_name"] != f".sheba-tmp-{target_key[:8]}-{txid}"
    ):
        raise _corrupt_ledger()
    if pre_exists:
        if (
            type(pre_dev) is not int
            or type(pre_ino) is not int
            or not _matches_hex(pre_digest, HEX64_RE)
        ):
            raise _corrupt_ledger()
    elif pre_dev is not None or pre_ino is not None or pre_digest is not None:
        raise _corrupt_ledger()

    return PendingIntent(
        txid=txid,
        parent_dev=data["parent_dev"],
        parent_ino=data["parent_ino"],
        pre_exists=pre_exists,
        pre_dev=pre_dev,
        pre_ino=pre_ino,
        pre_digest=pre_digest,
        expected_digest=data["expected_digest"],
        staged_dev=data["staged_dev"],
        staged_ino=data["staged_ino"],
        temp_name=data["temp_name"],
        next_fields=_parse_fields(data["next_fields"]),
    )


def _is_canonical_absolute_path(path: object) -> bool:
    # Check the stored spelling without resolving or accessing a recorded path.
    return (
        isinstance(path, str)
        and path.startswith("/")
        and not path.startswith("//")
        and "\x00" not in path
        and os.path.normpath(path) == path
    )


def _is_safe_relative_path(path: object) -> bool:
    return (
        isinstance(path, str)
        and "\x00" not in path
        and "\\" not in path
        and not PureWindowsPath(path).drive
        and all(part not in ("", ".", "..") for part in path.split("/"))
    )


def _parse_target(key: str, data: object) -> LedgerTarget:
    if not isinstance(data, dict) or data.keys() != {
        "target_key",
        "worktree_root",
        "git_dir",
        "relative_path",
        "target_dev",
        "target_ino",
        "fields",
        "pending",
    }:
        raise _corrupt_ledger()

    worktree_root, git_dir, relative_path = (
        data["worktree_root"],
        data["git_dir"],
        data["relative_path"],
    )
    target_dev, target_ino = data["target_dev"], data["target_ino"]
    if (
        not HEX64_RE.fullmatch(key)
        or data["target_key"] != key
        or not _is_canonical_absolute_path(worktree_root)
        or not _is_canonical_absolute_path(git_dir)
        or not _is_safe_relative_path(relative_path)
        or (target_dev is not None and type(target_dev) is not int)
        or (target_ino is not None and type(target_ino) is not int)
        or key != compute_target_key(worktree_root, git_dir, relative_path)
    ):
        raise _corrupt_ledger()

    return LedgerTarget(
        target_key=key,
        worktree_root=worktree_root,
        git_dir=git_dir,
        relative_path=relative_path,
        target_dev=target_dev,
        target_ino=target_ino,
        fields=_parse_fields(data["fields"]),
        pending=_parse_pending(data["pending"], key),
    )


def parse_ledger_json(raw_text: str) -> dict[str, LedgerTarget]:
    """Validate the complete v1 schema before returning any baseline."""
    try:
        data = json.loads(raw_text, object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        raise _corrupt_ledger() from None
    if (
        not isinstance(data, dict)
        or data.keys() != {"schema_version", "targets"}
        or type(data["schema_version"]) is not int
        or data["schema_version"] != 1
        or not isinstance(data["targets"], dict)
    ):
        raise _corrupt_ledger()
    return {key: _parse_target(key, target) for key, target in data["targets"].items()}


def load_ledger_readonly(state_dir: str | Path) -> dict[str, LedgerTarget] | None:
    """Read the private ledger without creating state directories or taking a lock."""
    try:
        data, _ = safe_read_bytes(
            state_dir,
            "v1/ledger.json",
            require_owner=True,
            required_mode=0o600,
            require_root_mode=0o700,
        )
    except FileNotFoundError:
        return None

    # Invalid UTF-8 is corrupt ledger content and uses the same error as invalid JSON.
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise _corrupt_ledger() from None
    return parse_ledger_json(text)


def json_value_type(value: object) -> JsonValueType:
    """Classify a parsed JSON value using the ledger's closed type vocabulary."""
    if value is None:
        return JsonValueType.NULL
    if isinstance(value, bool):
        return JsonValueType.BOOLEAN
    if isinstance(value, (int, float)):
        return JsonValueType.NUMBER
    if isinstance(value, str):
        return JsonValueType.STRING
    if isinstance(value, list):
        return JsonValueType.ARRAY
    if isinstance(value, dict):
        return JsonValueType.OBJECT
    raise TypeError("expected a JSON value")


def evaluate_baseline_readonly(
    ledger: dict[str, LedgerTarget] | None,
    *,
    worktree_root: str,
    git_dir: str,
    relative_path: str,
    observed_fields: dict[str, object],
    observed_exists: bool,
    observed_dev: int | None = None,
    observed_ino: int | None = None,
) -> BaselineEvaluation:
    """Compare recorded field types and digests, with pending recovery taking priority.

    The physical identity arguments are reserved for claim invalidation in the write workflow.
    """
    if ledger is None:
        return BaselineEvaluation(baseline_status="missing", drifted=False, has_pending=False)

    key = compute_target_key(worktree_root, git_dir, relative_path)
    target = ledger.get(key)
    if target is not None and target.pending is not None:
        return BaselineEvaluation(
            baseline_status="pending", drifted=False, has_pending=True, target_key=key
        )
    if target is None or not target.fields:
        return BaselineEvaluation(
            baseline_status="missing", drifted=False, has_pending=False, target_key=key
        )

    drifted_pointers = []
    for pointer, baseline in target.fields.items():
        if not observed_exists or pointer not in observed_fields:
            drifted_pointers.append(pointer)
            continue
        value = observed_fields[pointer]
        try:
            if (
                json_value_type(value) == baseline.value_type
                and normalize_json_sha256(value) == baseline.normalized_sha256
            ):
                continue
        except (TypeError, ValueError, RecursionError):
            # A value with no normalized JSON representation cannot match a baseline.
            pass
        drifted_pointers.append(pointer)

    drifted = bool(drifted_pointers)
    return BaselineEvaluation(
        baseline_status="drifted" if drifted else "matched",
        drifted=drifted,
        has_pending=False,
        drifted_pointers=tuple(sorted(drifted_pointers)),
        target_key=key,
    )
