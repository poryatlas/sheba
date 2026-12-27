"""Native-field ownership, atomic sync, and recovery for the v1 ledger."""

from __future__ import annotations

import errno
import json
import os
import re
import sys
from collections.abc import Callable, Collection, Iterable, Iterator, Sequence
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import asdict, dataclass, field, replace
from functools import partial
from inspect import Parameter, signature
from pathlib import Path, PureWindowsPath

from sheba.config import load_config, load_machine_probe_settings, merge_preferences
from sheba.git_identity import read_clone_id, resolve_worktree_details
from sheba.hosts import get_adapter, list_adapters
from sheba.hosts.base import (
    NATIVE_TARGET_IDS,
    HostAdapter,
    ManagedFieldSpec,
    guard_native_roots,
    shared_targets,
)
from sheba.safeio import (
    MAX_DATA_FILE_BYTES,
    _directory_fd,
    _open_child_directory,
    acquire_state_lock,
    atomic_write_bytes,
    contains_secret_component,
    has_secret_path_component,
    inspect_interrupted_staged_link,
    is_canonical_utf8_posix_path,
    is_io_oserror,
    is_nonblocking_stream,
    is_protected_segment,
    normalize_json_sha256,
    parse_native_toml,
    path_exists_preserving_io,
    path_from_utf8_surrogateescape,
    path_to_utf8_surrogateescape,
    realpath_preserving_io,
    redact_secret_component,
    replace_staged_file,
    reraise_if_io_error,
    resolve_state_dir,
    safe_read_bytes,
    safe_read_bytes_at,
    safe_read_skill_tree_at,
    safe_stat_at,
    sha256_bytes,
    stage_temp_file,
    stream_is_tty,
    unlink_matching_file,
    write_text_checked,
)
from sheba.shim_state import (
    _denied_machine_instance_roots,
    denied_private_instance_roots,
    path_uses_denied_instance_root,
)
from sheba.types import (
    HEX16_RE,
    HEX64_RE,
    ConflictOrDeniedError,
    EffectiveResolution,
    ExitCode,
    FieldBaseline,
    FieldDecisionState,
    HostAdapterCapability,
    HostId,
    HostInstance,
    InvalidInputError,
    JsonValueType,
    LedgerTarget,
    LoadedConfig,
    MachineConfig,
    McpResource,
    McpTransport,
    MissingBindingError,
    PathError,
    PendingIntent,
    ResourceKind,
    ShebaError,
    SourceLayer,
    StateIOError,
    TargetPurpose,
    Visibility,
    WorktreeIdentity,
    WriteTargetAdmission,
)

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Literal

_LEDGER_PATH = "v1/ledger.json"


@dataclass(frozen=True)
class BaselineEvaluation:
    baseline_status: Literal[
        "missing", "matched", "drifted", "pending", "invalidated", "unverified"
    ]
    drifted: bool
    has_pending: bool
    drifted_pointers: tuple[str, ...] = ()
    target_key: str | None = None


def compute_target_key(worktree_root: str, git_dir: str, relative_path: str) -> str:
    """Hash the canonical identity tuple using the ledger's locale-independent representation."""
    identity = json.dumps(
        [
            path_to_utf8_surrogateescape(worktree_root),
            path_to_utf8_surrogateescape(git_dir),
            path_to_utf8_surrogateescape(relative_path),
        ],
        separators=(",", ":"),
    )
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
    from sheba.jsonedit import parse_json_pointer

    if not isinstance(data, dict):
        raise _corrupt_ledger()

    fields = {}
    for pointer, entry in data.items():
        if (
            not isinstance(entry, dict)
            or entry.keys() != {"pointer", "value_type", "normalized_sha256"}
            or entry["pointer"] != pointer
            or not isinstance(entry["value_type"], str)
            or not _matches_hex(entry["normalized_sha256"], HEX64_RE)
        ):
            raise _corrupt_ledger()
        try:
            parse_json_pointer(pointer)
            value_type = JsonValueType(entry["value_type"])
        except (ShebaError, ValueError):
            raise _corrupt_ledger() from None
        fields[pointer] = FieldBaseline(pointer, value_type, entry["normalized_sha256"])
    return fields


def _parse_pending(data: object, target_key: str) -> PendingIntent | None:
    if data is None:
        return None
    required = {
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
    }
    if not isinstance(data, dict) or not (required <= data.keys() <= required | {"physical_path"}):
        raise _corrupt_ledger()

    txid = data["txid"]
    pre_exists = data["pre_exists"]
    pre_dev, pre_ino, pre_digest = data["pre_dev"], data["pre_ino"], data["pre_digest"]
    physical_path = data.get("physical_path")
    if (
        not _matches_hex(txid, HEX16_RE)
        or any(
            type(data[key]) is not int
            for key in ("parent_dev", "parent_ino", "staged_dev", "staged_ino")
        )
        or type(pre_exists) is not bool
        or not _matches_hex(data["expected_digest"], HEX64_RE)
        or data["temp_name"] != f".sheba-tmp-{target_key[:8]}-{txid}"
        or (
            physical_path is not None
            and (
                not _is_canonical_absolute_path(physical_path)
                or any(is_protected_segment(part) for part in physical_path.split("/"))
            )
        )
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
        temp_name=path_from_utf8_surrogateescape(data["temp_name"]),
        next_fields=_parse_fields(data["next_fields"]),
        physical_path=(
            path_from_utf8_surrogateescape(physical_path) if physical_path is not None else None
        ),
    )


def _is_canonical_absolute_path(path: object) -> bool:
    # Check the stored spelling without resolving or accessing a recorded path.
    return (
        isinstance(path, str)
        and path.startswith("/")
        and not path.startswith("//")
        and is_canonical_utf8_posix_path(path)
        and os.path.normpath(path) == path
    )


def _is_safe_relative_path(path: object) -> bool:
    return (
        isinstance(path, str)
        and is_canonical_utf8_posix_path(path)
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
        or any(
            is_protected_segment(part)
            for path in (worktree_root, git_dir, relative_path)
            for part in path.split("/")
        )
        or (target_dev is not None and type(target_dev) is not int)
        or (target_ino is not None and type(target_ino) is not int)
        or (target_dev is None) != (target_ino is None)
    ):
        raise _corrupt_ledger()

    live_root = path_from_utf8_surrogateescape(worktree_root)
    live_git_dir = path_from_utf8_surrogateescape(git_dir)
    live_relative = path_from_utf8_surrogateescape(relative_path)
    if key != compute_target_key(live_root, live_git_dir, live_relative):
        raise _corrupt_ledger()

    return LedgerTarget(
        target_key=key,
        worktree_root=live_root,
        git_dir=live_git_dir,
        relative_path=live_relative,
        target_dev=target_dev,
        target_ino=target_ino,
        fields=_parse_fields(data["fields"]),
        pending=_parse_pending(data["pending"], key),
    )


def _reject_json_constant(token: str) -> None:
    raise ValueError(f"invalid JSON constant: {token}")


def parse_ledger_json(raw_text: str) -> dict[str, LedgerTarget]:
    """Validate the complete v1 schema before returning any baseline."""
    try:
        data = json.loads(
            raw_text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_json_constant,
        )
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


def _read_ledger_bytes(state_dir: str | Path) -> bytes | None:
    try:
        data, _ = safe_read_bytes(
            state_dir,
            _LEDGER_PATH,
            require_owner=True,
            required_mode=0o600,
            require_root_mode=0o700,
        )
    except FileNotFoundError:
        return None
    except PathError as exc:
        if exc.code == "file_too_large":
            raise _corrupt_ledger() from None
        raise
    return data


def _parse_ledger_bytes(data: bytes) -> dict[str, LedgerTarget]:
    # Invalid UTF-8 is corrupt ledger content and uses the same error as invalid JSON.
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise _corrupt_ledger() from None
    return parse_ledger_json(text)


def load_ledger_readonly(state_dir: str | Path) -> dict[str, LedgerTarget] | None:
    """Read the private ledger without creating state directories or taking a lock."""
    data = _read_ledger_bytes(state_dir)
    return _parse_ledger_bytes(data) if data is not None else None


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


def _inode_invalidated(target: LedgerTarget, observed_identity: tuple[int, int] | None) -> bool:
    return (
        bool(target.fields)
        and observed_identity is not None
        and observed_identity != (target.target_dev, target.target_ino)
    )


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
    observed_unreadable: bool = False,
) -> BaselineEvaluation:
    """Compare the recorded inode and field baselines, giving pending recovery priority."""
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
    if observed_unreadable:
        return BaselineEvaluation(
            baseline_status="unverified", drifted=False, has_pending=False, target_key=key
        )
    if (
        observed_exists
        and observed_dev is not None
        and observed_ino is not None
        and _inode_invalidated(target, (observed_dev, observed_ino))
    ):
        return BaselineEvaluation(
            baseline_status="invalidated", drifted=True, has_pending=False, target_key=key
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


def _require_supported_size(data: bytes) -> None:
    if len(data) > MAX_DATA_FILE_BYTES:
        raise ConflictOrDeniedError(
            "serialized file exceeds maximum supported size", code="file_too_large"
        )


def _validate_ledger_pointers(pointers: Iterable[str]) -> None:
    from sheba.jsonedit import parse_json_pointer

    for pointer in pointers:
        try:
            tokens = parse_json_pointer(pointer)
        except ConflictOrDeniedError:
            raise _corrupt_ledger() from None
        if any(
            contains_secret_component(component) or has_secret_path_component(component)
            for component in (pointer, *tokens)
        ):
            raise InvalidInputError(
                "persisted ledger cannot contain credential-shaped fields",
                code="invalid_persisted_path",
            )


def _validate_ledger_persisted_paths(ledger: dict[str, LedgerTarget]) -> None:
    for target in ledger.values():
        paths = (target.worktree_root, target.git_dir, target.relative_path)
        field_maps = (target.fields,)
        if target.pending is not None:
            paths += (target.pending.temp_name,)
            if target.pending.physical_path is not None:
                paths += (target.pending.physical_path,)
            field_maps += (target.pending.next_fields,)
        if any(map(has_secret_path_component, paths)):
            raise InvalidInputError(
                "persisted ledger cannot contain credential-shaped path components",
                code="invalid_persisted_path",
            )
        _validate_ledger_pointers(
            pointer
            for fields in field_maps
            for key, baseline in fields.items()
            for pointer in (key, baseline.pointer)
        )


def save_ledger_locked(
    state_dir: str | Path,
    ledger: dict[str, LedgerTarget],
    *,
    before_replace: Callable[[], None] | None = None,
    on_committed: Callable[[os.stat_result], None] | None = None,
) -> str:
    """Validate and atomically save the v1 ledger while state.lock is held."""
    _validate_ledger_persisted_paths(ledger)
    serialized_targets = {}
    for key, entry in ledger.items():
        data = asdict(
            replace(
                entry,
                worktree_root=path_to_utf8_surrogateescape(entry.worktree_root),
                git_dir=path_to_utf8_surrogateescape(entry.git_dir),
                relative_path=path_to_utf8_surrogateescape(entry.relative_path),
            )
        )
        if entry.pending is not None:
            pending = data["pending"]
            pending["temp_name"] = path_to_utf8_surrogateescape(entry.pending.temp_name)
            if entry.pending.physical_path is None:
                del pending["physical_path"]
            else:
                pending["physical_path"] = path_to_utf8_surrogateescape(entry.pending.physical_path)
        serialized_targets[key] = data
    serialized = json.dumps(
        {"schema_version": 1, "targets": serialized_targets},
        sort_keys=True,
        separators=(",", ":"),
    )
    data = (serialized + "\n").encode("utf-8")
    _require_supported_size(data)
    parse_ledger_json(serialized)
    atomic_write_bytes(
        state_dir,
        _LEDGER_PATH,
        data,
        mode=0o600,
        create_parents=True,
        before_replace=before_replace,
        on_committed=on_committed,
    )
    return sha256_bytes(data)


_NEEDS_CLAIM = frozenset(
    {FieldDecisionState.NEEDS_CLAIM_MATCHED, FieldDecisionState.NEEDS_CLAIM_DIFFERS}
)
_WRITABLE = frozenset({FieldDecisionState.CREATE, FieldDecisionState.UPDATE})


def _field_baseline(pointer: str, value: object) -> FieldBaseline:
    return FieldBaseline(pointer, json_value_type(value), normalize_json_sha256(value))


def _valid_baselines(
    target: LedgerTarget, observed_identity: tuple[int, int] | None
) -> dict[str, FieldBaseline]:
    # A missing file is drift. A replacement inode invalidates ownership of its contents.
    if observed_identity is not None and observed_identity != (
        target.target_dev,
        target.target_ino,
    ):
        return {}
    return target.fields


def _field_decision(
    baseline: FieldBaseline | None, current: FieldBaseline | None, desired: FieldBaseline | None
) -> FieldDecisionState:
    if baseline is None:
        if desired is None:
            return FieldDecisionState.IGNORE if current is None else FieldDecisionState.UNMANAGED
        if current is None:
            return FieldDecisionState.CREATE
        if current == desired:
            return FieldDecisionState.NEEDS_CLAIM_MATCHED
        return FieldDecisionState.NEEDS_CLAIM_DIFFERS
    if desired is None:
        return FieldDecisionState.ORPHANED
    if current == baseline:
        return FieldDecisionState.NOOP if desired == baseline else FieldDecisionState.UPDATE
    if desired == baseline:
        return FieldDecisionState.DRIFTED
    if current == desired:
        return FieldDecisionState.CONVERGED_UNRECORDED
    return FieldDecisionState.CONFLICT


def evaluate_11_row_decisions(
    target: LedgerTarget,
    observed_fields: dict[str, object],
    desired_fields: dict[str, object],
    *,
    observed_identity: tuple[int, int] | None,
    managed_pointers: Iterable[str] = (),
) -> dict[str, FieldDecisionState]:
    """Evaluate FR-010 by JSON value type and normalized digest, including JSON null."""
    baselines = _valid_baselines(target, observed_identity)
    inode_invalidated = _inode_invalidated(target, observed_identity)
    current = {
        pointer: _field_baseline(pointer, value) for pointer, value in observed_fields.items()
    }
    desired = {
        pointer: _field_baseline(pointer, value) for pointer, value in desired_fields.items()
    }
    pointers = target.fields.keys() | current.keys() | desired.keys() | set(managed_pointers)
    decisions = {}
    for pointer in sorted(pointers):
        decision = _field_decision(
            baselines.get(pointer), current.get(pointer), desired.get(pointer)
        )
        if inode_invalidated and pointer in target.fields and decision is FieldDecisionState.CREATE:
            decision = FieldDecisionState.NEEDS_CLAIM_DIFFERS
        decisions[pointer] = decision
    return decisions


@dataclass(frozen=True)
class TargetOperationResult:
    status: Literal[
        "claimed",
        "released",
        "noop",
        "preview",
        "committed",
        "rolled_back",
        "projections_pruned",
        "error",
        "ready",
    ]
    exit_code: ExitCode = ExitCode.SUCCESS
    diff_lines: tuple[str, ...] = ()
    guidance: str | None = None
    projections_reconciled: dict[str, int] | None = None
    target_results: tuple[dict[str, object], ...] = ()
    shared_resource_results: tuple[dict[str, object], ...] = ()


@dataclass(frozen=True)
class _TargetContext:
    identity: WorktreeIdentity
    target: LedgerTarget
    target_root: str
    effective_cwd: str
    adapter: HostAdapter
    config: LoadedConfig | None
    resolution: EffectiveResolution
    admission: WriteTargetAdmission | None
    version_matches: bool
    pinned_version: str | None


def _require_worktree(cwd: str | Path) -> WorktreeIdentity:
    details = resolve_worktree_details(cwd)
    if details is None:
        raise ConflictOrDeniedError(
            "native settings operations require a Git worktree", code="not_in_git_repo"
        )
    return details[0]


def _target_for_path(identity: WorktreeIdentity, relative_path: str) -> LedgerTarget:
    if not _is_safe_relative_path(relative_path):
        raise ConflictOrDeniedError("invalid native target path", code="unsafe_native_target")
    return LedgerTarget(
        compute_target_key(identity.worktree_root, identity.git_dir, relative_path),
        identity.worktree_root,
        identity.git_dir,
        relative_path,
        None,
        None,
    )


def _guard_native_targets(
    target_root: str,
    relative_paths: Iterable[str],
    denied_roots: tuple[str, ...],
    env: dict[str, str],
    *,
    worktree_cwd: str | Path | None = None,
) -> None:
    root = Path(target_root)
    paths = tuple(map(Path, relative_paths))
    candidates = []
    if worktree_cwd is not None:
        # Check enclosing project paths before resolving any target files below them.
        for directory in dict.fromkeys(path.parts[0] for path in paths):
            candidates.extend((root / directory, Path(worktree_cwd) / directory))
    candidates.extend(root / path for path in paths)
    if denied_roots and path_uses_denied_instance_root(
        candidates, denied_roots, check_overlap=True
    ):
        raise ConflictOrDeniedError(
            "native instance root requires authorization", code="private_instance_denied"
        )
    guard_native_roots(candidates, env)


def _fallback_target_path(
    identity: WorktreeIdentity,
    primary: str,
    targets: Iterable[str],
    ledger: dict[str, LedgerTarget] | None,
) -> str:
    root = Path(identity.worktree_root)
    if path_exists_preserving_io(root / primary, follow_symlinks=False):
        return primary
    if ledger:
        entry = ledger.get(compute_target_key(identity.worktree_root, identity.git_dir, primary))
        if entry is not None and (entry.fields or entry.pending is not None):
            return primary
    # Count unsafe entries as present so the normal safe reader can reject them.
    return next(
        (
            path
            for path in targets
            if path != primary and path_exists_preserving_io(root / path, follow_symlinks=False)
        ),
        primary,
    )


def _validate_native_selection(
    cwd: str | Path,
    env: dict[str, str],
    host: HostId | str | None,
    target_id: str | None,
    profile: str | None = None,
) -> tuple[HostId, LoadedConfig | None, WorktreeIdentity | None, str | None]:
    """Resolve selectors using declarations before acquiring any lock."""
    from sheba.policy import _clone_authorization

    if target_id is not None and (
        target_id not in NATIVE_TARGET_IDS
        or (host is not None and target_id not in shared_targets(HostId(host)))
    ):
        raise InvalidInputError("unknown native target", code="invalid_target")
    worktree = resolve_worktree_details(cwd)
    identity = worktree[0] if worktree is not None else None
    config = load_config(
        cwd,
        env,
        worktree_root=identity.worktree_root if identity else None,
        validate_references=False,
    )
    if profile is not None:
        selected = config.profiles.get(profile) if config is not None else None
        if selected is None:
            raise MissingBindingError("missing profile binding")
        if host is not None and selected.host != host:
            raise InvalidInputError(
                "profile does not belong to the selected host", code="profile_host_mismatch"
            )
    clone_id, _, _ = _clone_authorization(identity, config.machine_config if config else None)
    merged = merge_preferences(
        config, host, cli_profile=profile, verified_clone_id=clone_id, validate_references=False
    )
    if target_id is not None and target_id not in shared_targets(merged.host):
        raise InvalidInputError(
            "native target does not belong to the selected host", code="invalid_target"
        )
    return merged.host, config, identity, clone_id


def _shared_selections(config: LoadedConfig | None, host: HostId):
    machine = config.machine_config if config is not None else None
    settings = machine.hosts.get(host) if machine is not None else None
    return settings.shared_resources if settings is not None else {}


def _write_targets(
    adapter: HostAdapter, config: LoadedConfig | None, capability: HostAdapterCapability | None
) -> dict[str, WriteTargetAdmission | None]:
    logical = shared_targets(adapter.host_id)
    configured = _shared_selections(config, adapter.host_id)
    if capability is None:
        return {spec.target_relpath: None for spec in logical.values()}
    targets = dict(capability.write_targets)
    for target in configured:
        path = logical[target].target_relpath
        targets.setdefault(path, WriteTargetAdmission(path, TargetPurpose.SHARED_HOST_CONFIG))
    return targets


def _check_shared_target_surfaces(
    config: LoadedConfig, host: HostId, candidate_paths: Collection[str]
) -> None:
    from sheba.policy import check_shared_resource_surfaces

    for target_id, selection in _shared_selections(config, host).items():
        if shared_targets(host)[target_id].target_relpath in candidate_paths:
            check_shared_resource_surfaces(config, selection)


def _dispatch_target_paths(
    host: HostId,
    config: LoadedConfig | None,
    target_id: str | None,
    target_relpath: str | None,
    *,
    ledger_paths: set[str] | None = None,
) -> tuple[str | None, ...]:
    if target_id is not None:
        return (shared_targets(host)[target_id].target_relpath,)
    if target_relpath is not None:
        return (target_relpath,)
    if host is HostId.CODEX:
        return ("config.toml",)
    if host is HostId.PI:
        return (None,)
    if host is HostId.DSH:
        return ()
    return tuple(
        spec.target_relpath
        for target, spec in sorted(shared_targets(host).items())
        if target in _shared_selections(config, host)
        or (ledger_paths is not None and spec.target_relpath in ledger_paths)
    )


def _select_target(
    cwd: str | Path,
    env: dict[str, str],
    host: HostId | str | None,
    identity: WorktreeIdentity,
    *,
    target_relpath: str | None = None,
    check_version: bool = False,
    ledger: dict[str, LedgerTarget] | None = None,
    profile: str | None = None,
    ledger_only: bool = False,
) -> _TargetContext:
    from sheba.policy import resolve_effective

    root = identity.worktree_root
    effective_cwd = str(cwd)
    config = load_config(cwd, env, worktree_root=root)
    resolution = resolve_effective(
        config,
        effective_cwd=effective_cwd,
        env=env,
        host=host,
        cli_profile=profile,
        raise_on_denied=False,
    )
    authorized_instance = (
        resolution.instance if resolution.authorization_verdict == "allowed" else None
    )
    denied_roots = denied_private_instance_roots(
        config.instances.values() if config is not None else (),
        authorized_instance=authorized_instance,
    )
    adapter = get_adapter(resolution.host)
    capability = None if ledger_only else adapter.capability()
    targets = _write_targets(adapter, config, capability)
    relative_path = next(iter(targets), None) if target_relpath is None else target_relpath
    if relative_path is None or relative_path not in targets:
        raise ConflictOrDeniedError("host has no matching native target", code="no_sync_target")

    if not ledger_only:
        from sheba.policy import check_surface_write_fence

        candidate_paths = {relative_path} if target_relpath is not None else targets.keys()
        for path in candidate_paths:
            check_surface_write_fence(
                (*resolution.plugins_enabled, *resolution.plugins_disabled), targets[path]
            )
        if config is not None:
            _check_shared_target_surfaces(config, adapter.host_id, candidate_paths)

    target_root = root
    if (guard_roots := getattr(adapter, "guard_native_write_roots", None)) is not None:
        guard_roots(effective_cwd, env, config, authorized_instance=authorized_instance)
    native_config_root = getattr(adapter, "native_config_root", None)
    if native_config_root is not None:
        instance = resolution.instance
        if instance is not None and instance.visibility is not Visibility.PUBLIC:
            _require_authorized(resolution)
        target_root = native_config_root(effective_cwd, env, config, authorized_instance=instance)
    _guard_native_targets(
        target_root,
        targets if target_relpath is None else (relative_path,),
        denied_roots,
        env,
        worktree_cwd=cwd if native_config_root is None else None,
    )

    pinned_version = capability.pinned_version if check_version and capability else None
    version_matches = not check_version
    if target_relpath is None and len(targets) > 1 and ledger_only:
        relative_path = _fallback_target_path(identity, relative_path, targets, ledger)
    elif (target_relpath is None and len(targets) > 1) or pinned_version is not None:
        try:
            observe_method = (
                adapter.observe_native_write_version
                if target_relpath is not None and hasattr(adapter, "observe_native_write_version")
                else adapter.observe_readonly
            )
            observe_options = _write_window_options(
                observe_method,
                authorized_instance=authorized_instance,
                scrubbed_vars=resolution.env_vars_to_scrub,
                resolution=resolution,
            )
            observed = observe_method(effective_cwd, env, config, **observe_options)
        except (PathError, OSError, ValueError, RecursionError) as exc:
            reraise_if_io_error(exc)
            raise ConflictOrDeniedError(
                "native target cannot be observed safely", code="unsafe_native_target"
            ) from None
        if "private_instance_denied" in observed.blockers:
            raise ConflictOrDeniedError(
                "native instance root requires authorization", code="private_instance_denied"
            )
        observed_path = observed.observed_target_relpath
        if target_relpath is None and observed_path is not None and observed_path in targets:
            relative_path = observed_path
        elif target_relpath is None and len(targets) > 1:
            relative_path = _fallback_target_path(identity, relative_path, targets, ledger)
        if pinned_version is not None:
            version_matches = (
                observed.host_binary_status == "available"
                and observed.host_binary_version == pinned_version
            )
    return _TargetContext(
        identity,
        _target_for_path(identity, relative_path),
        target_root,
        effective_cwd,
        adapter,
        config,
        resolution,
        targets[relative_path],
        version_matches,
        capability.pinned_version if capability else None,
    )


def _observe_target_version(context: _TargetContext, env: dict[str, str]) -> _TargetContext:
    if context.pinned_version is None:
        return replace(context, version_matches=False)
    observe = getattr(
        context.adapter, "observe_native_write_version", context.adapter.observe_readonly
    )
    resolution = context.resolution
    kwargs = _write_window_options(
        observe,
        authorized_instance=(
            resolution.instance if resolution.authorization_verdict == "allowed" else None
        ),
        scrubbed_vars=resolution.env_vars_to_scrub,
        resolution=resolution,
    )
    observed = observe(context.effective_cwd, env, context.config, **kwargs)
    if "private_instance_denied" in observed.blockers:
        raise ConflictOrDeniedError(
            "native instance root requires authorization", code="private_instance_denied"
        )
    return replace(
        context,
        version_matches=(
            observed.host_binary_status == "available"
            and observed.host_binary_version == context.pinned_version
        ),
    )


type _InterruptedStagedLink = tuple[Literal["interrupted_staged_link"], int, int]
type _NativeFingerprint = tuple[int, int, str] | _InterruptedStagedLink | None


@dataclass(frozen=True)
class _NativeRead:
    raw: bytes | None = None
    info: os.stat_result | None = None
    interrupted_link: _InterruptedStagedLink | None = None


def _is_interrupted_staged_link(path: Path, pending: PendingIntent) -> bool:
    return inspect_interrupted_staged_link(
        path.parent,
        path.name,
        pending.temp_name,
        expected_parent_dev=pending.parent_dev,
        expected_parent_ino=pending.parent_ino,
        expected_staged_dev=pending.staged_dev,
        expected_staged_ino=pending.staged_ino,
    )


def _read_native(
    target: LedgerTarget,
    *,
    root: str | None = None,
    allow_interrupted_staged_link: bool = False,
) -> _NativeRead:
    root = target.worktree_root if root is None else root
    try:
        raw, info = safe_read_bytes(root, target.relative_path)
    except FileNotFoundError:
        return _NativeRead()
    except PathError as exc:
        if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
            raise
        pending = target.pending
        if allow_interrupted_staged_link and pending is not None and not pending.pre_exists:
            try:
                if _is_interrupted_staged_link(Path(root) / target.relative_path, pending):
                    return _NativeRead(
                        interrupted_link=(
                            "interrupted_staged_link",
                            pending.staged_dev,
                            pending.staged_ino,
                        )
                    )
            except PathError as link_exc:
                if link_exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                    raise
        raise ConflictOrDeniedError(
            "native target cannot be read safely", code="unsafe_native_target"
        ) from None
    return _NativeRead(raw, info)


def _identity(info: os.stat_result | None) -> tuple[int, int] | None:
    return (info.st_dev, info.st_ino) if info is not None else None


def _managed_plan(
    context: _TargetContext,
    shared: _SharedPlan | None = None,
) -> tuple[tuple[ManagedFieldSpec, ...], dict[str, object]]:
    from sheba.jsonedit import parse_json_pointer

    path = context.target.relative_path
    specs = context.adapter.managed_fields(path)
    resolution = context.resolution
    provider, model = resolution.provider, resolution.model
    projected: dict[str, object] = {}
    if context.adapter.host_id is HostId.PI and path == ".pi/models.json":
        if provider is not None and provider.base_url:
            provider_id = provider.id.replace("~", "~0").replace("/", "~1")
            pointer = f"/providers/{provider_id}/baseUrl"
            specs += (ManagedFieldSpec(pointer, JsonValueType.STRING),)
            projected[pointer] = provider.base_url
    else:
        if provider is not None:
            projected.update({"/defaultProvider": provider.id, "/model_provider": provider.id})
        if model is not None:
            model_id = resolution.remote_model_id or model.id
            projected.update({"/defaultModel": model_id, "/model": model_id})
    if shared is not None:
        projected.update(shared.fields)
        specs += tuple(
            ManagedFieldSpec(pointer, json_value_type(value))
            for pointer, value in sorted(shared.fields.items())
        )
    for spec in specs:
        parse_json_pointer(spec.pointer)
    return specs, {
        spec.pointer: projected[spec.pointer] for spec in specs if spec.pointer in projected
    }


@dataclass(frozen=True)
class _SharedPackage:
    kind: ResourceKind
    resource_id: str
    digest: str

    @property
    def name(self) -> str:
        return f"sheba-{self.kind}-{self.resource_id}"


@dataclass(frozen=True)
class _SharedPlan:
    target_ids: tuple[str, ...] = ()
    fields: dict[str, object] = field(default_factory=dict)
    packages: tuple[_SharedPackage, ...] = ()


def _check_package_entries(fd: int, names: set[str]) -> None:
    remaining = names.copy()
    with os.scandir(fd) as entries:
        for entry in entries:
            remaining.remove(entry.name)
    if remaining:
        raise ValueError("incomplete package")


def _verify_shared_packages(context: _TargetContext, packages: tuple[_SharedPackage, ...]) -> None:
    from sheba.hosts.agy import managed_plugin_manifest
    from sheba.jsonedit import parse_json_object
    from sheba.resources.collect import skill_snapshot

    for package in packages:
        rel = f"config/plugins/{package.name}"
        payload_dir = f"{package.kind}s"
        canonical_keys = managed_plugin_manifest(package.kind, package.resource_id, package.digest)
        try:
            with _directory_fd(context.target_root, tuple(rel.split("/"))) as fd:
                try:
                    raw, _ = safe_read_bytes_at(fd, "plugin.json", max_bytes=64 * 1024)
                except FileNotFoundError:
                    raise ConflictOrDeniedError(
                        "required managed plugin manifest is missing",
                        code="missing_managed_plugin_package",
                    ) from None
                manifest = parse_json_object(raw).value
                if manifest.get("x-sheba-managed") is not True:
                    raise ConflictOrDeniedError(
                        "native plugin package has no Sheba ownership marker",
                        code="unowned_native_plugin_collision",
                    )
                if (
                    not canonical_keys.keys()
                    <= manifest.keys()
                    <= canonical_keys.keys() | {"version", "description"}
                    or any(manifest[key] != value for key, value in canonical_keys.items())
                    or any(
                        key in manifest
                        and (not isinstance(manifest[key], str) or len(manifest[key]) > limit)
                        for key, limit in (("version", 64), ("description", 256))
                    )
                ):
                    raise ValueError("invalid package manifest")
                _check_package_entries(fd, {"plugin.json", payload_dir})
                payload = _open_child_directory(fd, payload_dir, create=False, required_mode=None)
                try:
                    if package.kind is ResourceKind.RULE:
                        _check_package_entries(payload, {"AGENTS.md"})
                        raw, _ = safe_read_bytes_at(
                            payload, "AGENTS.md", max_bytes=MAX_DATA_FILE_BYTES
                        )
                        raw.decode("utf-8")
                        digest = sha256_bytes(raw)
                    else:
                        _check_package_entries(payload, {package.resource_id})
                        skill_fd = _open_child_directory(
                            payload, package.resource_id, create=False, required_mode=None
                        )
                        try:
                            digest = skill_snapshot(
                                package.resource_id,
                                safe_read_skill_tree_at(skill_fd),
                                SourceLayer.MACHINE,
                            ).tree_sha256
                        finally:
                            os.close(skill_fd)
                    if digest != package.digest:
                        raise ValueError("payload digest mismatch")
                except FileNotFoundError:
                    raise ValueError("incomplete package payload") from None
                finally:
                    os.close(payload)
        except FileNotFoundError:
            raise ConflictOrDeniedError(
                "required managed plugin package is missing", code="missing_managed_plugin_package"
            ) from None
        except (OSError, ShebaError, ValueError, KeyError, RecursionError) as exc:
            reraise_if_io_error(exc)
            if isinstance(exc, ShebaError) and exc.code in {
                "missing_managed_plugin_package",
                "unowned_native_plugin_collision",
            }:
                raise
            raise ConflictOrDeniedError(
                "native plugin package layout or payload does not match its declaration",
                code="plugin_package_payload_mismatch",
            ) from None


def _shared_plan(context: _TargetContext, *, ledger_only: bool = False) -> _SharedPlan:
    from sheba.hosts.agy import agy_mcp_fields
    from sheba.hosts.codex import codex_mcp_fields
    from sheba.policy import shared_public_resources
    from sheba.resources.projections import collect_projection_input

    config = context.config
    selected = _shared_selections(config, context.adapter.host_id)
    fields = {}
    packages = []
    target_ids = []
    for target_id, spec in sorted(shared_targets(context.adapter.host_id).items()):
        if target_id not in selected or spec.target_relpath != context.target.relative_path:
            continue
        assert config is not None
        target_ids.append(target_id)
        selection = selected[target_id]
        if ledger_only:
            # Orphan release relies on declarations alone, including when a source is gone.
            for mcp_id in selection.mcps:
                if context.adapter.host_id is HostId.CODEX:
                    item = config.mcps.get(mcp_id)
                    if item is not None:
                        if item.transport is McpTransport.STDIO:
                            keys = ["command", "args"]
                            if item.env_var is not None or item.env_ref is not None:
                                keys.append("env_vars")
                        else:
                            keys = ["url"]
                            provider = (
                                config.providers.get(item.endpoint_ref)
                                if item.endpoint_ref is not None
                                else None
                            )
                            if (
                                item.env_var is not None
                                or item.env_ref is not None
                                or (
                                    provider is not None
                                    and provider.auth_kind == "api-key"
                                    and provider.env_var is not None
                                )
                            ):
                                keys.append("bearer_token_env_var")
                        fields.update((f"/mcp_servers/{mcp_id}/{key}", None) for key in keys)
                else:
                    fields[f"/mcpServers/{mcp_id}"] = None
            for kind, ids in (("skill", selection.skills), ("rule", selection.rules)):
                fields.update((f"/plugins/sheba-{kind}-{name}/enabled", True) for name in ids)
            continue
        for item in shared_public_resources(config, context.resolution, selection):
            collected = collect_projection_input(item, config, (), item_key="it_0000000000000000")
            if isinstance(item, McpResource):
                assert collected.mcp is not None
                if context.adapter.host_id is HostId.CODEX:
                    fields.update(
                        (f"/mcp_servers/{item.id}/{key}", value)
                        for key, value in codex_mcp_fields(collected.mcp).items()
                    )
                else:
                    fields[f"/mcpServers/{item.id}"] = agy_mcp_fields(collected.mcp)
            else:
                package = _SharedPackage(item.kind, item.id, collected.item.content_digest)
                packages.append(package)
                fields[f"/plugins/{package.name}/enabled"] = True

    plan = _SharedPlan(tuple(target_ids), fields, tuple(packages))
    _verify_shared_packages(context, plan.packages)
    return plan


def _declared_mcp_env_vars(config: LoadedConfig | MachineConfig | None) -> frozenset[str]:
    if config is None or not config.mcp_env:
        return frozenset()
    return frozenset(binding.env_var for binding in config.mcp_env.values() if binding.env_var)


def _guarded_native_document(
    adapter: HostAdapter,
    relative_path: str,
    raw: bytes | None,
    *,
    declared_mcp_env_vars: frozenset[str] = frozenset(),
) -> dict[str, object] | None:
    from sheba.jsonedit import parse_json_object
    from sheba.policy import check_native_auth_credential_refs

    if raw is None:
        return None
    if relative_path.endswith(".toml"):
        try:
            native_config = parse_native_toml(raw.decode("utf-8"))
        except (ValueError, RecursionError):
            raise ConflictOrDeniedError(
                "unsafe native target syntax", code="unsafe_native_syntax"
            ) from None
    else:
        native_config = parse_json_object(raw).value

    native_auth_fields = adapter.native_auth_fields
    parameters = signature(native_auth_fields).parameters
    accepts_kwargs = any(p.kind is Parameter.VAR_KEYWORD for p in parameters.values())
    kwargs: dict[str, object] = {}
    if accepts_kwargs or "native_config" in parameters:
        kwargs["native_config"] = native_config
    if accepts_kwargs or "declared_mcp_env_vars" in parameters:
        kwargs["declared_mcp_env_vars"] = declared_mcp_env_vars
    specs = native_auth_fields(relative_path, **kwargs)
    check_native_auth_credential_refs(native_config, specs)
    return native_config


def _managed_values(
    target: LedgerTarget,
    native_config: dict[str, object] | None,
    specs: tuple[ManagedFieldSpec, ...],
    desired: dict[str, object],
) -> dict[str, object]:
    from sheba.jsonedit import json_pointer_get

    current = {}
    for pointer in target.fields.keys() | {spec.pointer for spec in specs}:
        exists, value = json_pointer_get(native_config, pointer)
        if exists:
            current[pointer] = value
    try:
        wrong_type = any(
            spec.pointer in fields and json_value_type(fields[spec.pointer]) != spec.expected_type
            for spec in specs
            for fields in (current, desired)
        )
    except TypeError:
        # TOML dates and times have no equivalent JSON value type.
        wrong_type = True
    if wrong_type:
        raise ConflictOrDeniedError(
            "managed field type mismatch", code="managed_field_type_mismatch"
        )
    return current


def _require_authorized(resolution: EffectiveResolution) -> None:
    if resolution.authorization_verdict == "denied":
        raise ConflictOrDeniedError(
            "declared native settings are not authorized",
            code="native_settings_denied",
            hint=resolution.recovery_hint,
        )


def _require_no_pending(target: LedgerTarget | None) -> None:
    if target is not None and target.pending is not None:
        raise ConflictOrDeniedError(
            "target has an unresolved write transaction",
            code="pending_write",
            hint="Run `sheba recover` first.",
        )


def _canonical_target_path(root: str, relative_path: str) -> str:
    return realpath_preserving_io(Path(root) / relative_path)


def _guard_pending_slots(
    ledger: dict[str, LedgerTarget], context: _TargetContext, target: LedgerTarget
) -> None:
    _require_no_pending(target)
    others = tuple(
        entry
        for entry in ledger.values()
        if entry.target_key != target.target_key and entry.pending is not None
    )
    if not others:
        return
    physical_path = _canonical_target_path(context.target_root, target.relative_path)
    path = Path(context.target_root) / target.relative_path
    try:
        with _directory_fd(path.parent) as fd:
            parent_id = _identity(os.fstat(fd))
    except FileNotFoundError:
        parent_id = None
    for entry in others:
        pending = entry.pending
        assert pending is not None
        same_parent = parent_id == (pending.parent_dev, pending.parent_ino)
        if same_parent and Path(entry.relative_path).name == path.name:
            _require_no_pending(entry)
        if pending.physical_path is not None:
            clashes = pending.physical_path == physical_path
        elif entry.relative_path in (".pi/settings.json", ".pi/models.json"):
            clashes = (
                os.path.normpath(os.path.join(entry.worktree_root, entry.relative_path))
                == physical_path
            )
        else:
            clashes = entry.relative_path == target.relative_path
        if clashes:
            _require_no_pending(entry)


def _candidate_write_targets(host: HostId | str | None) -> Iterator[tuple[HostAdapter, str]]:
    # Without an explicit host, config resolution can select any registered adapter.
    adapters = (get_adapter(host),) if host is not None else list_adapters().values()
    for adapter in adapters:
        for path in adapter.capability().write_targets:
            yield adapter, path


def _preflight_fallback_native_root_auth(
    cwd: str | Path,
    env: dict[str, str],
    worktree: WorktreeIdentity,
    adapter: HostAdapter,
    native_config_root: Callable[..., str],
    primary_path: str,
    paths: tuple[str, ...],
    target_relpath: str | None,
    raw_config: LoadedConfig | None,
    profile: str | None,
) -> None:
    from sheba.config import merge_preferences
    from sheba.policy import _AUTHORIZED_OPT_IN, _canonical_cwd, _resolve_clone, _VisibilityPolicy

    if raw_config is None:
        machine, _ = load_machine_probe_settings(env, adapter.host_id)
        denied_roots = _denied_machine_instance_roots(machine, authorized_instance=None)
        target_root = native_config_root(str(cwd), env, None, authorized_instance=None)
        mcp_env_vars = _declared_mcp_env_vars(machine)
    else:
        try:
            effective_cwd = _canonical_cwd(str(cwd))
            clone_id, grant, clone_denial_reason = _resolve_clone(
                effective_cwd, raw_config.machine_config
            )
            merged = merge_preferences(
                raw_config,
                adapter.host_id,
                cli_profile=profile,
                verified_clone_id=clone_id,
                validate_references=False,
            )
        except (ShebaError, OSError) as exc:
            reraise_if_io_error(exc)
            return
        if merged.profile_name is not None and (
            merged.profile is None or merged.profile.host is not adapter.host_id
        ):
            return
        authorized_instance = None
        if merged.instance_id is not None:
            instance = raw_config.instances.get((adapter.host_id, merged.instance_id))
            if instance is None:
                return
            policy = _VisibilityPolicy(grant, clone_denial_reason, False)
            inst_source = merged.provenance.get("instance")
            inst_opted_in = (
                inst_source is not None and inst_source.source_layer in _AUTHORIZED_OPT_IN
            )
            if not policy.allows(
                f"instance:{instance.id}", instance.visibility, opted_in=inst_opted_in
            ):
                return
            authorized_instance = instance
        denied_roots = denied_private_instance_roots(
            raw_config.instances.values(), authorized_instance=authorized_instance
        )
        target_root = native_config_root(
            str(cwd), env, raw_config, authorized_instance=authorized_instance
        )
        mcp_env_vars = _declared_mcp_env_vars(raw_config)

    _guard_native_targets(
        target_root,
        paths if target_relpath is None else (target_relpath,),
        denied_roots,
        env,
    )
    path = target_relpath or primary_path
    try:
        native = _read_native(_target_for_path(worktree, path), root=target_root)
        _guarded_native_document(adapter, path, native.raw, declared_mcp_env_vars=mcp_env_vars)
    except (ShebaError, OSError) as exc:
        reraise_if_io_error(exc)
        if isinstance(exc, ShebaError) and exc.code == "plaintext_native_auth":
            raise


def _fallback_missing_binding_host(
    cwd: str | Path, env: dict[str, str], worktree: WorktreeIdentity
) -> HostId | None:
    from sheba.config import merge_preferences
    from sheba.policy import _canonical_cwd, _resolve_clone

    try:
        raw_config = load_config(
            cwd, env, worktree_root=worktree.worktree_root, validate_references=False
        )
        if raw_config is None:
            return None
        clone_id, _, _ = _resolve_clone(_canonical_cwd(str(cwd)), raw_config.machine_config)
        merged = merge_preferences(
            raw_config,
            None,
            verified_clone_id=clone_id,
            validate_references=False,
        )
    except (ShebaError, OSError) as exc:
        reraise_if_io_error(exc)
        return None
    if merged.profile_name is not None and merged.profile is None:
        return None
    return merged.host


def _check_fallback_surface_fences(
    config: LoadedConfig,
    adapter: HostAdapter,
    worktree: WorktreeIdentity,
    profile: str | None,
    paths: Collection[str],
) -> None:
    from sheba.config import merge_preferences
    from sheba.policy import _clone_authorization, _VisibilityPolicy, check_surface_write_fence

    _check_shared_target_surfaces(config, adapter.host_id, paths)
    clone_id, grant, denial_reason = _clone_authorization(worktree, config.machine_config)
    merged = merge_preferences(
        config,
        adapter.host_id,
        cli_profile=profile,
        verified_clone_id=clone_id,
        validate_references=False,
    )
    policy = _VisibilityPolicy(grant, denial_reason, False)
    chosen = {*merged.plugins_enabled, *merged.plugins_disabled}
    plugins = tuple(
        plugin
        for plugin in config.plugins.values()
        if plugin.host is adapter.host_id
        and (
            plugin.id in chosen
            or (
                (plugin.enabled_by_default or adapter.host_id is HostId.AGY)
                and policy.allows(f"plugin:{plugin.id}", plugin.visibility)
            )
        )
    )
    targets = _write_targets(adapter, config, adapter.capability())
    for path in paths:
        if path in targets:
            check_surface_write_fence(plugins, targets[path])


def _preflight_native_auth(
    cwd: str | Path,
    env: dict[str, str],
    ledger: dict[str, LedgerTarget],
    worktree: WorktreeIdentity,
    host: HostId | str | None,
    *,
    target_relpath: str | None,
    check_version: bool = False,
    profile: str | None = None,
) -> tuple[_TargetContext, LedgerTarget, _NativeRead, dict[str, object] | None, _SharedPlan]:
    candidates = tuple(_candidate_write_targets(host))
    try:
        context = _select_target(
            cwd,
            env,
            host,
            worktree,
            target_relpath=target_relpath,
            ledger=ledger,
            profile=profile,
        )
    except MissingBindingError:
        # A target with an unambiguous host and authorized native root can still
        # be credential-checked when an unrelated model binding is missing.
        resolved_host = host
        if resolved_host is None:
            resolved_host = _fallback_missing_binding_host(cwd, env, worktree)
        resolved_candidates = (
            candidates if resolved_host is host else tuple(_candidate_write_targets(resolved_host))
        )
        if resolved_host is not None and resolved_candidates:
            adapter, primary_path = resolved_candidates[0]
            paths = tuple(path for _, path in resolved_candidates)
            if target_relpath is None or target_relpath in paths:
                raw_config = load_config(
                    cwd, env, worktree_root=worktree.worktree_root, validate_references=False
                )
                if raw_config is not None:
                    _check_fallback_surface_fences(
                        raw_config,
                        adapter,
                        worktree,
                        profile,
                        paths if target_relpath is None else (target_relpath,),
                    )
                native_config_root = getattr(adapter, "native_config_root", None)
                if native_config_root is None:
                    machine, _ = load_machine_probe_settings(env, adapter.host_id)
                    _guard_native_targets(
                        worktree.worktree_root,
                        paths if target_relpath is None else (target_relpath,),
                        _denied_machine_instance_roots(machine, authorized_instance=None),
                        env,
                        worktree_cwd=cwd,
                    )
                    path = target_relpath or _fallback_target_path(
                        worktree, primary_path, paths, ledger
                    )
                    try:
                        native = _read_native(_target_for_path(worktree, path))
                        _guarded_native_document(
                            adapter,
                            path,
                            native.raw,
                            declared_mcp_env_vars=_declared_mcp_env_vars(machine),
                        )
                    except (ShebaError, OSError) as exc:
                        reraise_if_io_error(exc)
                        if isinstance(exc, ShebaError) and exc.code == "plaintext_native_auth":
                            raise
                else:
                    _preflight_fallback_native_root_auth(
                        cwd,
                        env,
                        worktree,
                        adapter,
                        native_config_root,
                        primary_path,
                        paths,
                        target_relpath,
                        raw_config,
                        profile,
                    )
        raise

    shared = _shared_plan(context)
    target = ledger.get(context.target.target_key, context.target)
    _guard_pending_slots(ledger, context, target)
    native = _read_native(target, root=context.target_root)
    native_config = _guarded_native_document(
        context.adapter,
        target.relative_path,
        native.raw,
        declared_mcp_env_vars=_declared_mcp_env_vars(context.config),
    )
    if check_version:
        context = _observe_target_version(context, env)
    return context, target, native, native_config, shared


def _write_admitted(context: _TargetContext) -> bool:
    evidence = context.admission
    return (
        evidence is not None
        and evidence.admitted
        and context.version_matches
        and (
            context.adapter.host_id is not HostId.AGY
            or context.target.relative_path != "config/config.json"
            or evidence.covers_plugin_packages
        )
    )


def _require_claim_admission(context: _TargetContext) -> None:
    if not _write_admitted(context):
        raise ConflictOrDeniedError(
            "native target is not admitted for this host version", code="target_not_admitted"
        )


def _plan_claim(
    context: _TargetContext,
    target: LedgerTarget,
    native: _NativeRead,
    native_config: dict[str, object] | None,
    *,
    accept_current: bool,
    shared: _SharedPlan,
) -> LedgerTarget:
    _require_authorized(context.resolution)
    info = native.info
    if info is None:
        raise ConflictOrDeniedError("native target is missing", code="no_claimable_fields")
    specs, desired = _managed_plan(context, shared)
    current = _managed_values(target, native_config, specs, desired)
    identity = (info.st_dev, info.st_ino)
    baselines = _valid_baselines(target, identity)
    decisions = evaluate_11_row_decisions(
        target,
        current,
        desired,
        observed_identity=identity,
        managed_pointers=(spec.pointer for spec in specs),
    )
    states = set(decisions.values())
    if accept_current:
        claimable = {FieldDecisionState.CONVERGED_UNRECORDED}
        # Unchanged siblings need no baseline action.
        blocked = bool(states - claimable - {FieldDecisionState.NOOP, FieldDecisionState.IGNORE})
    else:
        claimable = _NEEDS_CLAIM
        blocked = bool(
            states
            & {
                FieldDecisionState.UNMANAGED,
                FieldDecisionState.DRIFTED,
                FieldDecisionState.CONFLICT,
                FieldDecisionState.CONVERGED_UNRECORDED,
            }
        ) or any(
            decision is FieldDecisionState.ORPHANED
            and (
                pointer not in current
                or _field_baseline(pointer, current[pointer]) != baselines[pointer]
            )
            for pointer, decision in decisions.items()
        )
    if blocked or (accept_current and not states & claimable):
        raise ConflictOrDeniedError(
            "no claim can be applied to this field group", code="claim_conflict"
        )

    claimed = {
        pointer: _field_baseline(pointer, current[pointer])
        for pointer, decision in decisions.items()
        if decision in claimable and pointer in current
    }
    if not claimed:
        raise ConflictOrDeniedError(
            "no existing declared managed fields to claim", code="no_claimable_fields"
        )
    return replace(
        target, fields=baselines | claimed, target_dev=info.st_dev, target_ino=info.st_ino
    )


def _prioritize_target_failure(failures: Sequence[ShebaError]) -> ShebaError:
    return max(
        failures,
        key=lambda exc: (
            exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE,
            exc.exit_code == ExitCode.CONFLICT_OR_DENIED,
        ),
    )


class NativeTargetError(ShebaError):
    """A multi-target native command error carrying sorted per-target results."""

    def __init__(self, cause: ShebaError, result: TargetOperationResult) -> None:
        super().__init__(cause.message, code=cause.code, exit_code=cause.exit_code, hint=cause.hint)
        self.result = result


def claim_target(
    cwd: str | Path,
    env: dict[str, str],
    *,
    host: HostId | str | None = None,
    target_relpath: str | None = None,
    target_id: str | None = None,
    accept_current: bool = False,
) -> TargetOperationResult:
    """Record or explicitly advance all selected baselines in one ledger commit."""
    state_dir = resolve_state_dir(env)

    def plan(
        ledger: dict[str, LedgerTarget],
    ) -> tuple[dict[str, LedgerTarget], tuple[dict[str, object], ...] | None]:
        resolved_host, config, worktree, _ = _validate_native_selection(cwd, env, host, target_id)
        if worktree is None:
            worktree = _require_worktree(cwd)
        paths = _dispatch_target_paths(resolved_host, config, target_id, target_relpath)
        if not paths:
            raise ConflictOrDeniedError("host has no matching native target", code="no_sync_target")
        multi = len(paths) > 1
        planned = {}
        results: list[dict[str, object]] = []
        failures: list[ShebaError] = []
        for path in paths:
            try:
                context, target, native, document, shared = _preflight_native_auth(
                    cwd,
                    env,
                    ledger,
                    worktree,
                    resolved_host,
                    target_relpath=path,
                    check_version=True,
                )
                _require_claim_admission(context)
                claimed = _plan_claim(
                    context, target, native, document, accept_current=accept_current, shared=shared
                )
                planned[target.target_key] = claimed
                if multi:
                    results.append(_target_result(resolved_host, path, "claimed", ExitCode.SUCCESS))
            except (ShebaError, OSError) as exc:
                error = (
                    exc
                    if isinstance(exc, ShebaError)
                    else StateIOError("filesystem operation failed", code="filesystem_error")
                )
                if not multi:
                    raise error from None
                results.append(
                    _target_result(resolved_host, path, "error", error.exit_code, error=error)
                )
                failures.append(error)
        if failures:
            ordered = tuple(
                sorted(
                    (
                        {**report, "status": "not_applied"}
                        if report["status"] in {"claimed", "released"}
                        else report
                        for report in results
                    ),
                    key=lambda report: report["target"] or "",
                )
            )
            primary = _prioritize_target_failure(failures)
            raise NativeTargetError(
                primary,
                TargetOperationResult("error", primary.exit_code, target_results=ordered),
            )
        result = ledger | planned
        _validate_ledger_persisted_paths(result)
        ordered = (
            tuple(sorted(results, key=lambda report: report["target"] or "")) if multi else None
        )
        return result, ordered

    if target_id is not None:
        _validate_native_selection(cwd, env, host, target_id)
    plan(load_ledger_readonly(state_dir) or {})
    with acquire_state_lock(state_dir):
        updated, target_results = plan(load_ledger_readonly(state_dir) or {})
        save_ledger_locked(state_dir, updated)
    return TargetOperationResult("claimed", target_results=target_results)


def _release_orphaned_fields(
    context: _TargetContext,
    ledger: dict[str, LedgerTarget],
) -> None:
    target = ledger.get(context.target.target_key, context.target)
    _guard_pending_slots(ledger, context, target)
    shared = _shared_plan(replace(context, target=target), ledger_only=True)
    _, desired = _managed_plan(context, shared)
    retained = {pointer: field for pointer, field in target.fields.items() if pointer in desired}
    if len(retained) == len(target.fields):
        raise ConflictOrDeniedError(
            "no orphaned managed fields to release", code="no_orphaned_fields"
        )
    if retained:
        ledger[target.target_key] = replace(target, fields=retained)
    else:
        del ledger[target.target_key]


def release_target(
    cwd: str | Path,
    env: dict[str, str],
    *,
    host: HostId | str | None = None,
    target_relpath: str | None = None,
    target_id: str | None = None,
) -> TargetOperationResult:
    """Drop orphaned ownership using the ledger and declarations alone."""
    state_dir = resolve_state_dir(env)

    def plan(
        ledger: dict[str, LedgerTarget],
    ) -> tuple[dict[str, LedgerTarget], tuple[dict[str, object], ...] | None]:
        resolved_host, config, worktree, _ = _validate_native_selection(cwd, env, host, target_id)
        if worktree is None:
            worktree = _require_worktree(cwd)
        paths = _dispatch_target_paths(
            resolved_host,
            config,
            target_id,
            target_relpath,
            ledger_paths={
                entry.relative_path
                for entry in ledger.values()
                if entry.worktree_root == worktree.worktree_root
                and entry.git_dir == worktree.git_dir
            },
        )
        if not paths:
            raise ConflictOrDeniedError("host has no matching native target", code="no_sync_target")
        multi = len(paths) > 1
        updated = dict(ledger)
        results: list[dict[str, object]] = []
        failures: list[ShebaError] = []
        for path in paths:
            try:
                context = _select_target(
                    cwd,
                    env,
                    resolved_host,
                    worktree,
                    target_relpath=path,
                    ledger=updated,
                    ledger_only=True,
                )
                _release_orphaned_fields(context, updated)
                if multi:
                    results.append(
                        _target_result(resolved_host, path, "released", ExitCode.SUCCESS)
                    )
            except (ShebaError, OSError) as exc:
                error = (
                    exc
                    if isinstance(exc, ShebaError)
                    else StateIOError("filesystem operation failed", code="filesystem_error")
                )
                if not multi:
                    raise error from None
                results.append(
                    _target_result(resolved_host, path, "error", error.exit_code, error=error)
                )
                failures.append(error)
        if failures:
            ordered = tuple(
                sorted(
                    (
                        {**report, "status": "not_applied"}
                        if report["status"] in {"claimed", "released"}
                        else report
                        for report in results
                    ),
                    key=lambda report: report["target"] or "",
                )
            )
            primary = _prioritize_target_failure(failures)
            raise NativeTargetError(
                primary,
                TargetOperationResult("error", primary.exit_code, target_results=ordered),
            )
        _validate_ledger_persisted_paths(updated)
        ordered = (
            tuple(sorted(results, key=lambda report: report["target"] or "")) if multi else None
        )
        return updated, ordered

    if target_id is not None:
        _validate_native_selection(cwd, env, host, target_id)
    plan(load_ledger_readonly(state_dir) or {})
    with acquire_state_lock(state_dir):
        updated, target_results = plan(load_ledger_readonly(state_dir) or {})
        save_ledger_locked(state_dir, updated)
    return TargetOperationResult("released", target_results=target_results)


@dataclass(frozen=True)
class _WriteSnapshot:
    ledger_digest: str | None
    pending_txid: str | None
    inputs_digest: str
    grants_digest: str
    models_digests: dict[str, str]
    native: _NativeFingerprint


def _digest(raw: bytes | None) -> str | None:
    return sha256_bytes(raw) if raw is not None else None


def _snapshot_changed() -> ConflictOrDeniedError:
    return ConflictOrDeniedError(
        "native write inputs changed while acquiring the write window",
        code="write_snapshot_changed",
    )


def _inputs_digest(config: LoadedConfig | None) -> str:
    inputs = {}
    if config is not None:
        for label, path in (
            ("global", config.global_path),
            ("machine", config.machine_path),
            ("project", config.project_path),
        ):
            if path is None:
                continue
            file = Path(path)
            private = label == "machine"
            try:
                raw, _ = safe_read_bytes(
                    file.parent,
                    file.name,
                    require_owner=private,
                    required_mode=0o600 if private else None,
                    require_root_mode=0o700 if private else None,
                )
            except FileNotFoundError:
                raise _snapshot_changed() from None
            inputs[label] = (path, sha256_bytes(raw))
    return _snapshot_json_sha256(inputs)


def _snapshot_json_sha256(value: object) -> str:
    return sha256_bytes(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    )


def _snapshot(
    context: _TargetContext,
    env: dict[str, str],
    target: LedgerTarget,
    ledger_digest: str | None,
    *,
    native_read: _NativeRead | None = None,
    allow_interrupted_staged_link: bool = False,
) -> _WriteSnapshot:
    inputs_digest = _inputs_digest(context.config)
    grant = context.resolution.grant
    clone_id = None
    if context.identity.reverse_gitdir_valid:
        with suppress(ConflictOrDeniedError):
            clone_id = read_clone_id(context.identity)
    grants_digest = _snapshot_json_sha256(
        {
            "worktree": asdict(context.identity),
            "clone_id": clone_id,
            "grant": asdict(grant) if grant is not None else None,
        }
    )
    models = context.adapter.check_multi_instance_models(
        context.effective_cwd, env, context.config, resolution=context.resolution
    )
    if not models.ok:
        raise ConflictOrDeniedError(
            "affected native model registries disagree or cannot be verified",
            code="multi_instance_models_mismatch",
        )
    if native_read is None:
        native_read = _read_native(
            target,
            root=context.target_root,
            allow_interrupted_staged_link=allow_interrupted_staged_link,
        )
    info, raw_native = native_read.info, native_read.raw
    native = (
        (info.st_dev, info.st_ino, sha256_bytes(raw_native))
        if info is not None and raw_native is not None
        else native_read.interrupted_link
    )
    return _WriteSnapshot(
        ledger_digest,
        target.pending.txid if target.pending is not None else None,
        inputs_digest,
        grants_digest,
        models.models_json_digests.copy(),
        native,
    )


def _write_window_options(method: Callable[..., object], **options: object) -> dict[str, object]:
    parameters = signature(method).parameters
    if any(parameter.kind is Parameter.VAR_KEYWORD for parameter in parameters.values()):
        return options
    return {
        name: value
        for name, value in options.items()
        if name in parameters
        and parameters[name].kind in (Parameter.POSITIONAL_OR_KEYWORD, Parameter.KEYWORD_ONLY)
    }


def _verify_write_window(
    adapter: HostAdapter,
    worktree_root: str,
    target_relpath: str,
    env: dict[str, str],
    *,
    authorized_instance: HostInstance | None = None,
    discovery_cwd: str | None = None,
    scrubbed_vars: frozenset[str] = frozenset(),
) -> None:
    verify = adapter.verify_write_window
    options = _write_window_options(
        verify,
        authorized_instance=authorized_instance,
        discovery_cwd=discovery_cwd,
        scrubbed_vars=scrubbed_vars,
    )
    if not verify(worktree_root, target_relpath, env, **options):
        raise ConflictOrDeniedError(
            "host exclusive write window unavailable", code="write_window_unavailable"
        )


@contextmanager
def _acquire_write_window(
    adapter: HostAdapter,
    worktree_root: str,
    target_relpath: str,
    env: dict[str, str],
    *,
    recovering: bool,
    authorized_instance: HostInstance | None = None,
    discovery_cwd: str | None = None,
    scrubbed_vars: frozenset[str] = frozenset(),
) -> Iterator[None]:
    acquire = getattr(adapter, "acquire_write_window", None)
    if acquire is not None:
        options = _write_window_options(
            acquire,
            create_parent=not recovering,
            reclaim_stale=True,
            authorized_instance=authorized_instance,
            discovery_cwd=discovery_cwd,
            scrubbed_vars=scrubbed_vars,
        )
        with acquire(worktree_root, target_relpath, env, **options):
            yield
    else:
        _verify_write_window(
            adapter,
            worktree_root,
            target_relpath,
            env,
            authorized_instance=authorized_instance,
            discovery_cwd=discovery_cwd,
            scrubbed_vars=scrubbed_vars,
        )
        yield


@contextmanager
def _locked_snapshot(
    cwd: str | Path,
    env: dict[str, str],
    host: HostId | str | None,
    state_dir: Path,
    context: _TargetContext,
    preflight: _WriteSnapshot,
    *,
    target_relpath: str | None = None,
    check_version: bool = False,
    profile: str | None = None,
    shared_plan: _SharedPlan | None = None,
) -> Iterator[
    tuple[
        dict[str, LedgerTarget],
        LedgerTarget,
        Callable[[], None] | None,
        _NativeRead,
        dict[str, object] | None,
    ]
]:
    adapter, root, relative_path = (
        context.adapter,
        context.target.worktree_root,
        context.target.relative_path,
    )
    resolution = context.resolution
    authorized_instance = (
        resolution.instance if resolution.authorization_verdict == "allowed" else None
    )
    with (
        _acquire_write_window(
            adapter,
            root,
            relative_path,
            env,
            recovering=preflight.pending_txid is not None,
            authorized_instance=authorized_instance,
            discovery_cwd=context.effective_cwd,
            scrubbed_vars=resolution.env_vars_to_scrub,
        ),
        acquire_state_lock(state_dir),
    ):
        try:
            raw_ledger = _read_ledger_bytes(state_dir)
            ledger_digest = _digest(raw_ledger)
            if ledger_digest != preflight.ledger_digest:
                raise _snapshot_changed()
            ledger = _parse_ledger_bytes(raw_ledger) if raw_ledger is not None else {}
            target = ledger.get(context.target.target_key, context.target)

            # Compare the parsed inputs as well as their hashes, since the config loader
            # and the raw-byte reader open the files separately.
            current = _select_target(
                cwd,
                env,
                host,
                _require_worktree(cwd),
                target_relpath=target_relpath,
                check_version=check_version and shared_plan is None,
                ledger=ledger,
                profile=profile,
            )
            if shared_plan is not None:
                if _shared_plan(current) != shared_plan:
                    raise _snapshot_changed()
                _guard_pending_slots(ledger, current, target)
            native = _read_native(
                target,
                root=current.target_root,
                allow_interrupted_staged_link=preflight.pending_txid is not None,
            )
            document = None
            if shared_plan is not None:
                document = _guarded_native_document(
                    current.adapter,
                    target.relative_path,
                    native.raw,
                    declared_mcp_env_vars=_declared_mcp_env_vars(current.config),
                )
                current = _observe_target_version(current, env)
            if current != context:
                raise _snapshot_changed()
            verified = _snapshot(
                current,
                env,
                target,
                ledger_digest,
                native_read=native,
            )
        except ShebaError as exc:
            if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE or exc.code in {
                "pending_write",
                "shared_resource_write_fenced",
                "plaintext_native_auth",
                "missing_managed_plugin_package",
                "unowned_native_plugin_collision",
                "plugin_package_payload_mismatch",
            }:
                raise
            raise _snapshot_changed() from None
        except OSError as exc:
            if is_io_oserror(exc):
                raise PathError(
                    "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                ) from None
            raise _snapshot_changed() from None
        except ValueError:
            raise _snapshot_changed() from None
        if verified != preflight:
            raise _snapshot_changed()
        if preflight.pending_txid is None:
            _require_no_pending(target)
        check_active = getattr(adapter, "require_active_write_window", None)
        if check_active is not None:
            check_active()
        elif getattr(adapter, "acquire_write_window", None) is None:
            _verify_write_window(
                adapter,
                root,
                relative_path,
                env,
                authorized_instance=authorized_instance,
                discovery_cwd=context.effective_cwd,
                scrubbed_vars=resolution.env_vars_to_scrub,
            )
        yield ledger, target, check_active, native, document


def _redacted_diff(
    decisions: dict[str, FieldDecisionState],
    current: dict[str, object],
    desired: dict[str, object],
    managed_pointers: set[str],
) -> tuple[str, ...]:
    lines = ["Redacted diff"]
    for pointer, decision in decisions.items():
        if decision in (
            FieldDecisionState.NOOP,
            FieldDecisionState.IGNORE,
            FieldDecisionState.UNMANAGED,
        ):
            continue
        field = "managed field"
        if pointer in managed_pointers:
            # Check each token too so a credential-shaped provider ID is redacted on its own.
            field = "/".join(
                map(redact_secret_component, redact_secret_component(pointer).split("/"))
            )
        before = "<redacted>" if pointer in current else "<missing>"
        after = "<redacted>" if pointer in desired else "<undeclared>"
        lines.append(f"{field} ({decision.value}): {before} -> {after}")
    if len(lines) == 1:
        lines.append("No managed changes.")
    return tuple(lines)


def _read_confirmation_line() -> str:
    if sys.stdin is None:
        raise StateIOError("failed to read confirmation input", code="input_io_error")
    stdin_buffer = getattr(sys.stdin, "buffer", None)
    try:
        if stdin_buffer is not None:
            import codecs

            is_nonblocking_stream(stdin_buffer)
            encoding = getattr(sys.stdin, "encoding", None) or "utf-8"
            decoder = codecs.getincrementaldecoder(encoding)(errors="replace")
            newline_bytes = "\n".encode(encoding)
            termios_fd: int | None = None
            saved_termios = None
            termios_mod = None
            saved_signals: list[tuple[int, object]] = []
            signal_mod = None

            def _restore_termios() -> None:
                if termios_mod is not None and termios_fd is not None and saved_termios is not None:
                    with suppress(OSError, termios_mod.error):
                        termios_mod.tcsetattr(termios_fd, termios_mod.TCSANOW, saved_termios)

            try:
                if not newline_bytes.endswith(b"\n"):
                    import termios as termios_mod

                    try:
                        fd = stdin_buffer.fileno()
                    except (AttributeError, OSError, ValueError):
                        fd = None
                    if fd is not None:
                        try:
                            attrs = termios_mod.tcgetattr(fd)
                        except termios_mod.error as exc:
                            if exc.args and exc.args[0] not in {
                                errno.ENOTTY,
                                errno.EBADF,
                                errno.EINVAL,
                                errno.ENODEV,
                                errno.EOPNOTSUPP,
                            }:
                                raise StateIOError(
                                    "failed to read confirmation input", code="input_io_error"
                                ) from None
                        else:
                            if attrs[3] & termios_mod.ICANON:
                                import signal as signal_mod
                                import threading

                                termios_fd = fd
                                saved_termios = attrs
                                if threading.current_thread() is threading.main_thread():
                                    for sig_name in ("SIGTERM", "SIGHUP", "SIGQUIT", "SIGINT"):
                                        sig = getattr(signal_mod, sig_name, None)
                                        if sig is None:
                                            continue
                                        prev = signal_mod.getsignal(sig)
                                        if prev is signal_mod.SIG_IGN or (
                                            sig_name == "SIGINT"
                                            and prev is signal_mod.default_int_handler
                                        ):
                                            continue

                                        def _on_signal(
                                            signum: int,
                                            frame: object,
                                            *,
                                            _prev: object = prev,
                                            _sig_mod: object = signal_mod,
                                        ) -> None:
                                            _restore_termios()
                                            _sig_mod.signal(signum, _prev)
                                            if callable(_prev):
                                                _prev(signum, frame)
                                            else:
                                                os.kill(os.getpid(), signum)

                                        signal_mod.signal(sig, _on_signal)
                                        saved_signals.append((sig, prev))
                                raw_attrs = list(attrs)
                                raw_attrs[3] &= ~termios_mod.ICANON
                                raw_attrs[6] = list(attrs[6])
                                raw_attrs[6][termios_mod.VMIN] = 1
                                raw_attrs[6][termios_mod.VTIME] = 0
                                try:
                                    termios_mod.tcsetattr(fd, termios_mod.TCSANOW, raw_attrs)
                                except termios_mod.error:
                                    termios_fd = None
                                    saved_termios = None
                                    raise StateIOError(
                                        "failed to read confirmation input", code="input_io_error"
                                    ) from None
                chars: list[str] = []
                read_bytes = 0
                while read_bytes < 65536:
                    chunk = stdin_buffer.read(1)
                    if chunk is None:
                        raise StateIOError(
                            "failed to read confirmation input", code="input_io_error"
                        )
                    if not chunk:
                        chars.append(decoder.decode(b"", final=True))
                        break
                    read_bytes += len(chunk)
                    piece = decoder.decode(chunk, final=False)
                    if piece:
                        chars.append(piece)
                        if "\n" in piece:
                            break
                line = "".join(chars)
                return line if line.endswith("\n") else ""
            finally:
                _restore_termios()
                if signal_mod is not None and saved_signals:
                    for sig, prev in saved_signals:
                        with suppress(OSError, ValueError):
                            signal_mod.signal(sig, prev)
        nonblocking = is_nonblocking_stream(sys.stdin)
        text_chunks: list[str] = []
        while True:
            text_chunk = sys.stdin.readline()
            if text_chunk is None:
                raise StateIOError("failed to read confirmation input", code="input_io_error")
            if not text_chunk:
                break
            text_chunks.append(text_chunk)
            if text_chunk.endswith("\n") or not nonblocking:
                break
        line = "".join(text_chunks)
        return line if line.endswith("\n") else ""
    except StateIOError:
        raise
    except (OSError, ValueError):
        raise StateIOError("failed to read confirmation input", code="input_io_error") from None


def _confirm_sync(diff_lines: tuple[str, ...]) -> None:
    if not stream_is_tty(sys.stdin):
        raise ConflictOrDeniedError(
            "native settings changes require confirmation",
            code="confirmation_required",
            hint="Run `sheba sync --yes` to apply the changes in a non-interactive session.",
        )
    prompt = "\n".join((*diff_lines, "Apply native settings changes? [y/N] "))
    write_text_checked(sys.stderr, prompt)
    if _read_confirmation_line().strip().lower() not in {"y", "yes"}:
        raise ConflictOrDeniedError(
            "native settings changes declined", code="confirmation_declined"
        )


def _require_writable_decisions(decisions: dict[str, FieldDecisionState]) -> None:
    states = set(decisions.values())
    if states & {FieldDecisionState.DRIFTED, FieldDecisionState.CONFLICT}:
        raise ConflictOrDeniedError(
            "managed native settings have drifted",
            code="managed_field_drift",
            hint="Review the native edits before retrying `sheba sync`.",
        )
    if FieldDecisionState.CONVERGED_UNRECORDED in states:
        raise ConflictOrDeniedError(
            "managed native settings match the declaration with a different baseline",
            code="converged_unrecorded",
            hint="Run `sheba claim --accept-current` to record the current value.",
        )
    if states & _NEEDS_CLAIM:
        raise ConflictOrDeniedError(
            "existing managed native settings require a claim",
            code="needs_claim",
            hint="Run `sheba claim` before syncing.",
        )


def _committed_target(target: LedgerTarget, pending: PendingIntent) -> LedgerTarget:
    return replace(
        target,
        fields=pending.next_fields,
        target_dev=pending.staged_dev,
        target_ino=pending.staged_ino,
        pending=None,
    )


def _ledger_has_pending_txid(state_dir: Path, target_key: str, txid: str) -> bool:
    try:
        raw = _read_ledger_bytes(state_dir)
        if raw is None:
            return False
        disk_ledger = _parse_ledger_bytes(raw)
    except (OSError, ShebaError):
        # Fail safe: preserve the staged file if ledger absence cannot be confirmed.
        return True
    entry = disk_ledger.get(target_key)
    return entry is not None and entry.pending is not None and entry.pending.txid == txid


def _commit_sync(
    state_dir: Path,
    ledger: dict[str, LedgerTarget],
    target: LedgerTarget,
    native: _NativeFingerprint,
    edited: bytes,
    fields: dict[str, FieldBaseline],
    check_window: Callable[[], None] | None,
    *,
    root: str,
    check_shared_packages: Callable[[], None] | None = None,
) -> str:
    from secrets import token_hex

    assert native is None or isinstance(native[0], int)
    path = Path(root) / target.relative_path
    physical_path = _canonical_target_path(root, target.relative_path)
    txid = token_hex(8)
    temp_name = f".sheba-tmp-{target.target_key[:8]}-{txid}"
    if check_window is not None:
        check_window()
    staged_info: os.stat_result | None = None
    ledger_committed = False

    def _record_staged(info: os.stat_result) -> None:
        nonlocal staged_info
        staged_info = info

    def _mark_ledger_committed(_info: os.stat_result) -> None:
        nonlocal ledger_committed
        ledger_committed = True

    try:
        try:
            parent, staged = stage_temp_file(
                path.parent,
                temp_name,
                edited,
                mode=0o600,
                before_create=check_window,
                on_staged=_record_staged,
            )
        except FileNotFoundError:
            raise ConflictOrDeniedError(
                "native target directory is unavailable", code="unsafe_native_target"
            ) from None
        pre_dev, pre_ino, pre_digest = native if native is not None else (None, None, None)
        pending = PendingIntent(
            txid=txid,
            parent_dev=parent.st_dev,
            parent_ino=parent.st_ino,
            pre_exists=native is not None,
            pre_dev=pre_dev,
            pre_ino=pre_ino,
            pre_digest=pre_digest,
            expected_digest=sha256_bytes(edited),
            staged_dev=staged.st_dev,
            staged_ino=staged.st_ino,
            temp_name=temp_name,
            next_fields=fields,
            physical_path=physical_path,
        )
        ledger[target.target_key] = replace(target, pending=pending)
        save_ledger_locked(
            state_dir,
            ledger,
            before_replace=check_window,
            on_committed=_mark_ledger_committed,
        )
    except BaseException:
        if (
            staged_info is not None
            and not ledger_committed
            and not _ledger_has_pending_txid(state_dir, target.target_key, txid)
        ):
            # Confirmed pre-publication failure: discard only our verified staged inode.
            for attempt in range(2):
                try:
                    unlink_matching_file(
                        path.parent,
                        temp_name,
                        expected_dev=staged_info.st_dev,
                        expected_ino=staged_info.st_ino,
                    )
                    break
                except (OSError, ShebaError):
                    if attempt == 0:
                        continue
        raise

    if check_window is not None:
        check_window()

    def before_replace() -> None:
        if check_window is not None:
            check_window()
        if check_shared_packages is not None:
            check_shared_packages()

    replace_staged_file(
        path.parent,
        pending.temp_name,
        path.name,
        expected_parent_dev=pending.parent_dev,
        expected_parent_ino=pending.parent_ino,
        expected_staged_dev=pending.staged_dev,
        expected_staged_ino=pending.staged_ino,
        pre_exists=pending.pre_exists,
        expected_pre_dev=pending.pre_dev,
        expected_pre_ino=pending.pre_ino,
        expected_pre_digest=pending.pre_digest,
        before_replace=before_replace,
    )
    if check_window is not None:
        check_window()
    ledger[target.target_key] = _committed_target(target, pending)
    return save_ledger_locked(state_dir, ledger, before_replace=check_window)


@dataclass(frozen=True)
class _SyncEdit:
    result: TargetOperationResult
    edited: bytes | None = None
    fields: dict[str, FieldBaseline] = field(default_factory=dict)
    confirmation: tuple[str, ...] = ()


def _plan_sync_edit(
    context: _TargetContext,
    target: LedgerTarget,
    native: _NativeRead,
    native_config: dict[str, object] | None,
    shared: _SharedPlan,
    ledger: dict[str, LedgerTarget],
) -> _SyncEdit:
    from sheba.jsonedit import apply_pointer_updates
    from sheba.policy import check_private_write_fence, references_private_item
    from sheba.tomledit import apply_toml_pointer_updates

    specs, desired = _managed_plan(context, shared)
    current = _managed_values(target, native_config, specs, desired)
    identity = _identity(native.info)
    managed_pointers = {spec.pointer for spec in specs}
    decisions = evaluate_11_row_decisions(
        target, current, desired, observed_identity=identity, managed_pointers=managed_pointers
    )
    states = set(decisions.values())
    if not shared.target_ids and (
        (native.raw is None and not desired and not target.fields)
        or (states == {FieldDecisionState.NOOP} and not _write_admitted(context))
    ):
        return _SyncEdit(TargetOperationResult("noop"))
    if not _write_admitted(context):
        if references_private_item(context.resolution):
            guidance = (
                "Shared and Git-tracked native files forbid writes of granted-projects items. "
                "Use the host's native command for a session-level selection."
            )
        else:
            guidance = "Use the host's native command or edit its settings manually."
        return _SyncEdit(
            TargetOperationResult(
                "preview",
                ExitCode.CONFLICT_OR_DENIED,
                _redacted_diff(decisions, current, desired, managed_pointers),
                guidance,
            )
        )

    _require_authorized(context.resolution)
    _require_writable_decisions(decisions)
    updates = {
        pointer: desired[pointer]
        for pointer, decision in decisions.items()
        if decision in _WRITABLE
    }
    if not updates:
        return _SyncEdit(TargetOperationResult("noop"))

    assert context.admission is not None
    check_private_write_fence(context.admission.purpose, context.resolution)
    _validate_ledger_persisted_paths(ledger | {target.target_key: target})
    _validate_ledger_pointers(updates)
    physical_path = _canonical_target_path(context.target_root, target.relative_path)
    if has_secret_path_component(physical_path):
        raise InvalidInputError(
            "native target path cannot be persisted", code="invalid_persisted_path"
        )

    apply = (
        apply_toml_pointer_updates
        if target.relative_path.endswith(".toml")
        else apply_pointer_updates
    )
    edited = apply(native.raw, updates)
    _require_supported_size(edited)
    _guarded_native_document(
        context.adapter,
        target.relative_path,
        edited,
        declared_mcp_env_vars=_declared_mcp_env_vars(context.config),
    )
    fields = _valid_baselines(target, identity) | {
        pointer: _field_baseline(pointer, value) for pointer, value in updates.items()
    }
    return _SyncEdit(
        TargetOperationResult("ready"),
        edited,
        fields,
        _redacted_diff(decisions, current, desired, managed_pointers),
    )


@dataclass(frozen=True)
class _SyncTarget:
    relpath: str | None
    context: _TargetContext
    snapshot: _WriteSnapshot
    shared: _SharedPlan
    edit: _SyncEdit


class NativeSyncError(ShebaError):
    """A Phase B error carrying the outcome of the independent Step 0 cleanup."""

    def __init__(self, cause: ShebaError, result: TargetOperationResult) -> None:
        super().__init__(cause.message, code=cause.code, exit_code=cause.exit_code, hint=cause.hint)
        self.result = result


def _sync_projection_step(
    cwd: str | Path,
    env: dict[str, str],
    state_dir: Path,
    host: HostId,
    profile: str | None,
    prune_retired_tombstones: bool,
) -> dict[str, int]:
    from sheba.config import load_machine_config, resolve_machine_config_path
    from sheba.policy import has_surface_scoped_resources, resolve_effective
    from sheba.presets.consent import reconcile_retirements, retirement_candidates
    from sheba.resources.projections import (
        ProjectionPruning,
        collect_projection_inputs,
        grant_namespace_dir,
        observe_retained_renderer,
        profile_key,
        projection_reconciliation_counts,
        projection_state_lock,
        reconcile_projections_locked,
        selection_digest,
        worktree_key,
    )
    from sheba.safeio import machine_guard
    from sheba.surfaces import standalone_surface_contexts
    from sheba.types import ProjectionNamespaceKind

    machine_path = resolve_machine_config_path(env)

    def grants():
        machine, _ = load_machine_config(env, validate_references=False)
        return machine.grants if machine is not None else {}

    def pruning() -> ProjectionPruning:
        details = resolve_worktree_details(cwd)
        scope = details[0].worktree_root if details is not None else str(cwd)
        config = load_config(cwd, env, worktree_root=scope, validate_references=False)
        try:
            resolved = resolve_effective(
                config,
                effective_cwd=str(cwd),
                env=env,
                host=host,
                cli_profile=profile,
                raise_on_denied=False,
            )
        except MissingBindingError:
            # Phase B reports binding errors. Cleanup still validates the current grant map.
            return ProjectionPruning(host, scope, profile, config)
        selected_profile = resolved.profile.name if resolved.profile is not None else None
        if config is None or resolved.authorization_verdict != "allowed":
            return ProjectionPruning(host, scope, selected_profile, config)

        def selection(resolution: EffectiveResolution) -> tuple[str, str] | None:
            if not (
                resolution.skills_enabled or resolution.mcps_enabled or resolution.rules_enabled
            ):
                return None
            records = tuple(item.item for item in collect_projection_inputs(config, resolution))
            grant = resolution.grant
            if grant is not None and any(item.required_scopes for item in records):
                namespace = grant_namespace_dir(
                    grant.clone_id,
                    grant.common_dir_realpath,
                    grant.common_dir_dev,
                    grant.common_dir_ino,
                )
                kind = ProjectionNamespaceKind.GRANT
            else:
                namespace = f"w-{worktree_key(scope)[3:]}"
                kind = ProjectionNamespaceKind.WORKTREE
            return namespace, selection_digest(host, profile_key(selected_profile), kind, records)

        if not has_surface_scoped_resources(config, resolved):
            return ProjectionPruning(host, scope, selected_profile, config, selection(resolved))

        selections = set()
        for context in standalone_surface_contexts(host):
            effective = resolve_effective(
                config,
                effective_cwd=str(cwd),
                env=env,
                host=host,
                cli_profile=profile,
                raise_on_denied=False,
                surface_context=context,
            )
            if effective.authorization_verdict != "allowed" or any(
                decision.action == "blocked" for decision in effective.surface_decisions
            ):
                continue
            if (selected := selection(effective)) is not None:
                assert context.entry_mode is not None
                selections.add((context.entry_mode, *selected))
        return ProjectionPruning(
            host, scope, selected_profile, config, surface_selections=frozenset(selections)
        )

    def projections_locked() -> dict[str, int]:
        return projection_reconciliation_counts(
            reconcile_projections_locked(
                state_dir,
                grants,
                renderer_for_generation=lambda gen: observe_retained_renderer(gen, str(cwd), env),
                prune_superseded=True,
                pruning=pruning,
                prune_retired_tombstones=prune_retired_tombstones,
            )
        )

    def reconcile_locked() -> dict[str, int]:
        if not retirement_candidates(state_dir, machine_path):
            return projections_locked()
        with machine_guard(machine_path.parent):
            reconcile_retirements(state_dir, machine_path, grants())
            return projections_locked()

    with projection_state_lock(state_dir) as lock:
        if lock is not None:
            return reconcile_locked()
        if not retirement_candidates(state_dir, machine_path):
            return projection_reconciliation_counts(None)
    with acquire_state_lock(state_dir):
        return reconcile_locked()


def _target_result(
    host: HostId,
    path: str | None,
    status: str,
    exit_code: ExitCode,
    *,
    error: ShebaError | None = None,
) -> dict[str, object]:
    target_id = next(
        (name for name, spec in shared_targets(host).items() if spec.target_relpath == path),
        path,
    )
    report = {
        "target": target_id,
        "target_relpath": path,
        "status": status,
        "exit_code": exit_code,
    }
    if error is not None:
        report["error"] = {"code": error.code, "message": error.message}
    return report


def sync_target(
    cwd: str | Path,
    env: dict[str, str],
    *,
    host: HostId | str | None = None,
    target_relpath: str | None = None,
    target_id: str | None = None,
    profile: str | None = None,
    yes: bool = False,
    prune_retired_tombstones: bool = False,
) -> TargetOperationResult:
    """Reconcile projections, preflight every selected file, then commit with its write window."""
    requested_host = host
    selection = _validate_native_selection(cwd, env, requested_host, target_id, profile)
    host, config, worktree, _ = selection
    state_dir = resolve_state_dir(env)
    counts = _sync_projection_step(cwd, env, state_dir, host, profile, prune_retired_tombstones)
    results: dict[str | None, dict[str, object]] = {}
    shared_results: dict[str, dict[str, object]] = {}

    def complete(result: TargetOperationResult) -> TargetOperationResult:
        return replace(
            result,
            projections_reconciled=counts,
            target_results=tuple(
                sorted(results.values(), key=lambda report: report["target"] or "")
            ),
            shared_resource_results=tuple(shared_results[name] for name in sorted(shared_results)),
        )

    def record(
        path: str | None, status: str, code: ExitCode, error: ShebaError | None = None
    ) -> None:
        report = _target_result(host, path, status, code, error=error)
        results[path] = report
        if report["target"] in _shared_selections(config, host):
            shared_results[report["target"]] = report

    try:
        # Phase A has released state.lock. Refresh dispatch inputs only now.
        refreshed = _validate_native_selection(cwd, env, requested_host, target_id, profile)
        if refreshed != selection:
            raise _snapshot_changed()
        host, config, worktree, _ = refreshed
        paths = _dispatch_target_paths(host, config, target_id, target_relpath)
        if worktree is None:
            if target_id is not None or _shared_selections(config, host):
                worktree = _require_worktree(cwd)
            else:
                paths = ()
        if not paths:
            return complete(
                TargetOperationResult("projections_pruned" if any(counts.values()) else "noop")
            )

        raw_ledger = _read_ledger_bytes(state_dir)
        ledger = _parse_ledger_bytes(raw_ledger) if raw_ledger is not None else {}
        expected_ledger_digest = _digest(raw_ledger)
        prepared = []
        previews = []
        failures = []
        assert worktree is not None
        for relpath in paths:
            result_path = relpath
            try:
                context, target, native, document, shared = _preflight_native_auth(
                    cwd,
                    env,
                    ledger,
                    worktree,
                    host,
                    target_relpath=relpath,
                    check_version=True,
                    profile=profile,
                )
                result_path = target.relative_path
                edit = _plan_sync_edit(context, target, native, document, shared, ledger)
                if edit.result.status == "preview":
                    previews.append(edit.result)
                    record(result_path, "preview", edit.result.exit_code)
                elif edit.edited is None:
                    if _write_admitted(context) and (document is not None or target.fields):
                        _snapshot(context, env, target, expected_ledger_digest, native_read=native)
                    record(result_path, "noop", ExitCode.SUCCESS)
                else:
                    snapshot = _snapshot(
                        context, env, target, expected_ledger_digest, native_read=native
                    )
                    prepared.append(_SyncTarget(relpath, context, snapshot, shared, edit))
                    record(result_path, "not_applied", ExitCode.SUCCESS)
            except (ShebaError, OSError) as exc:
                error = (
                    exc
                    if isinstance(exc, ShebaError)
                    else StateIOError("filesystem operation failed", code="filesystem_error")
                )
                record(result_path, "error", error.exit_code, error)
                failures.append(error)
        if failures:
            # I/O errors outrank conflicts, while preserving the first sorted error at each rank.
            raise max(
                failures,
                key=lambda exc: (
                    exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE,
                    exc.exit_code == ExitCode.CONFLICT_OR_DENIED,
                ),
            )
        if previews:
            diff_lines = tuple(line for preview in previews for line in preview.diff_lines)
            return complete(replace(previews[0], diff_lines=diff_lines))

        if prepared and not yes:
            _confirm_sync(tuple(line for plan in prepared for line in plan.edit.confirmation))

        for plan in prepared:
            context = plan.context
            path = context.target.relative_path
            try:
                with _locked_snapshot(
                    cwd,
                    env,
                    host,
                    state_dir,
                    context,
                    replace(plan.snapshot, ledger_digest=expected_ledger_digest),
                    target_relpath=plan.relpath,
                    profile=profile,
                    shared_plan=plan.shared,
                ) as (locked_ledger, target, check_window, native, document):
                    edit = _plan_sync_edit(
                        context, target, native, document, plan.shared, locked_ledger
                    )
                    if edit != plan.edit:
                        raise _snapshot_changed()
                    assert edit.edited is not None
                    expected_ledger_digest = _commit_sync(
                        state_dir,
                        locked_ledger,
                        target,
                        plan.snapshot.native,
                        edit.edited,
                        edit.fields,
                        check_window,
                        root=context.target_root,
                        check_shared_packages=partial(
                            _verify_shared_packages, context, plan.shared.packages
                        ),
                    )
                record(path, "committed", ExitCode.SUCCESS)
            except (ShebaError, OSError) as exc:
                error = (
                    exc
                    if isinstance(exc, ShebaError)
                    else StateIOError("filesystem operation failed", code="filesystem_error")
                )
                record(path, "error", error.exit_code, error)
                raise error from None
        status = (
            "committed" if prepared else ("projections_pruned" if any(counts.values()) else "noop")
        )
        return complete(TargetOperationResult(status))
    except ShebaError as exc:
        raise NativeSyncError(
            exc, complete(TargetOperationResult("error", exc.exit_code))
        ) from None


def _recovery_conflict() -> ConflictOrDeniedError:
    return ConflictOrDeniedError(
        "recovery halted due to conflicting target state", code="recovery_conflict"
    )


@contextmanager
def _verified_recovery_parent(parent: Path, pending: PendingIntent) -> Iterator[int]:
    with ExitStack() as stack:
        try:
            fd = stack.enter_context(_directory_fd(parent))
            if _identity(os.fstat(fd)) != (pending.parent_dev, pending.parent_ino):
                raise _recovery_conflict()
        except PathError as exc:
            if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                raise
            raise _recovery_conflict() from None
        except OSError as exc:
            if exc.errno not in {
                errno.ENOENT,
                errno.EACCES,
                errno.EISDIR,
                errno.ELOOP,
                errno.EMLINK,
                errno.ENAMETOOLONG,
                errno.ENOTDIR,
                errno.EPERM,
            }:
                raise PathError(
                    "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                ) from None
            raise _recovery_conflict() from None
        yield fd


def _recover_pending(
    target: LedgerTarget,
    pending: PendingIntent,
    native: _NativeFingerprint,
    check_window: Callable[[], None] | None,
    *,
    root: str,
) -> tuple[LedgerTarget, TargetOperationResult]:
    pre_state = (
        (pending.pre_dev, pending.pre_ino, pending.pre_digest) if pending.pre_exists else None
    )
    post_state = (pending.staged_dev, pending.staged_ino, pending.expected_digest)
    path = Path(root) / target.relative_path
    with _verified_recovery_parent(path.parent, pending) as fd:
        if native == pre_state:
            # A different entry at the recorded name is outside this transaction.
            staged: os.stat_result | None = None
            try:
                staged = os.stat(pending.temp_name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                staged = None
            except OSError as exc:
                if exc.errno not in {
                    errno.EACCES,
                    errno.EISDIR,
                    errno.ELOOP,
                    errno.EMLINK,
                    errno.ENAMETOOLONG,
                    errno.ENOTDIR,
                    errno.EPERM,
                }:
                    raise PathError(
                        "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                    ) from None
                raise _recovery_conflict() from None
            if staged is not None and _identity(staged) == (pending.staged_dev, pending.staged_ino):
                if check_window is not None:
                    check_window()
                unlink_matching_file(
                    fd,
                    pending.temp_name,
                    expected_dev=pending.staged_dev,
                    expected_ino=pending.staged_ino,
                )
            return replace(target, pending=None), TargetOperationResult("rolled_back")
        if native == ("interrupted_staged_link", pending.staged_dev, pending.staged_ino):
            if check_window is not None:
                check_window()
            if not _is_interrupted_staged_link(path, pending) or not unlink_matching_file(
                fd,
                pending.temp_name,
                expected_dev=pending.staged_dev,
                expected_ino=pending.staged_ino,
                linked_target=path.name,
            ):
                raise _recovery_conflict()
            # A readable open is allowed only after the verified staged name is gone.
            try:
                raw, info = safe_read_bytes(root, target.relative_path)
            except FileNotFoundError:
                raise _recovery_conflict() from None
            except PathError as exc:
                if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                    raise
                raise _recovery_conflict() from None
            native = (info.st_dev, info.st_ino, sha256_bytes(raw))
        if native == post_state:
            if not pending.pre_exists:
                try:
                    post_info = safe_stat_at(fd, path.name)
                except PathError as exc:
                    if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                        raise
                    raise _recovery_conflict() from None
                if post_info is None or _identity(post_info) != (
                    pending.staged_dev,
                    pending.staged_ino,
                ):
                    raise _recovery_conflict()
            return _committed_target(target, pending), TargetOperationResult("committed")
    raise _recovery_conflict()


def recover_target(
    cwd: str | Path,
    env: dict[str, str],
    *,
    host: HostId | str | None = None,
    target_relpath: str | None = None,
    target_id: str | None = None,
) -> TargetOperationResult:
    """Reconcile one pending transaction using only its recorded physical states."""
    if target_id is not None:
        host, _, _, _ = _validate_native_selection(cwd, env, host, target_id)
        target_relpath = shared_targets(host)[target_id].target_relpath
    state_dir = resolve_state_dir(env)
    raw_ledger = _read_ledger_bytes(state_dir)
    ledger = _parse_ledger_bytes(raw_ledger) if raw_ledger is not None else {}
    if not any(target.pending is not None for target in ledger.values()):
        return TargetOperationResult("noop")
    worktree = resolve_worktree_details(cwd)
    if worktree is None:
        return TargetOperationResult("noop")
    identity = worktree[0]
    pending = {
        entry.relative_path: entry
        for entry in ledger.values()
        if entry.pending is not None
        and entry.worktree_root == identity.worktree_root
        and entry.git_dir == identity.git_dir
    }
    if not pending:
        return TargetOperationResult("noop")

    candidates = tuple(_candidate_write_targets(host))
    if host is None and pending.keys() - {path for _, path in candidates}:
        raise ConflictOrDeniedError(
            "pending native target has no registered write window", code="write_window_unavailable"
        )
    matches = [
        (adapter, path, pending[path])
        for adapter, path in candidates
        if path in pending and (target_relpath is None or path == target_relpath)
    ]
    if not matches:
        return TargetOperationResult("noop")
    if len(matches) > 1:
        raise ConflictOrDeniedError(
            "multiple pending native targets exist in this worktree; pass --host or --target",
            code="ambiguous_pending_host" if host is None else "ambiguous_pending_target",
        )

    adapter, path, target = matches[0]
    context = _select_target(
        cwd, env, adapter.host_id, identity, target_relpath=path, check_version=True
    )
    if not _write_admitted(context):
        raise ConflictOrDeniedError(
            "native settings recovery requires an admitted host version and target",
            code="write_window_unavailable",
        )
    _validate_ledger_persisted_paths(ledger)
    # A missing or replaced parent is a recovery conflict before a host lock is attempted.
    assert target.pending is not None
    with _verified_recovery_parent(
        (Path(context.target_root) / target.relative_path).parent, target.pending
    ):
        pass
    preflight = _snapshot(
        context, env, target, _digest(raw_ledger), allow_interrupted_staged_link=True
    )

    with _locked_snapshot(
        cwd,
        env,
        adapter.host_id,
        state_dir,
        context,
        preflight,
        target_relpath=path,
        check_version=True,
    ) as (
        ledger,
        target,
        check_window,
        _native,
        _document,
    ):
        if target.pending is None:
            raise _snapshot_changed()
        ledger[target.target_key], result = _recover_pending(
            target, target.pending, preflight.native, check_window, root=context.target_root
        )
        if check_window is not None:
            check_window()
        save_ledger_locked(state_dir, ledger, before_replace=check_window)
    return result
