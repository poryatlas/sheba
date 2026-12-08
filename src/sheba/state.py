"""Native-field ownership, atomic sync, and recovery for the v1 ledger."""

from __future__ import annotations

import errno
import json
import os
import re
import sys
from collections.abc import Callable, Iterable, Iterator
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import asdict, dataclass, replace
from inspect import Parameter, signature
from pathlib import Path, PureWindowsPath

from sheba.config import load_config, load_machine_probe_settings
from sheba.git_identity import read_clone_id, resolve_worktree_details
from sheba.hosts import get_adapter, list_adapters
from sheba.hosts.base import HostAdapter, ManagedFieldSpec, guard_native_roots
from sheba.safeio import (
    MAX_DATA_FILE_BYTES,
    _directory_fd,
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
    redact_secret_component,
    replace_staged_file,
    reraise_if_io_error,
    resolve_state_dir,
    safe_read_bytes,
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
    HostId,
    HostInstance,
    InvalidInputError,
    JsonValueType,
    LedgerTarget,
    LoadedConfig,
    MachineConfig,
    MissingBindingError,
    PathError,
    PendingIntent,
    ShebaError,
    StateIOError,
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
) -> None:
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
    status: Literal["claimed", "released", "noop", "preview", "committed", "rolled_back"]
    exit_code: ExitCode = ExitCode.SUCCESS
    diff_lines: tuple[str, ...] = ()
    guidance: str | None = None


@dataclass(frozen=True)
class _TargetContext:
    identity: WorktreeIdentity
    target: LedgerTarget
    target_root: str
    effective_cwd: str
    adapter: HostAdapter
    config: LoadedConfig | None
    resolution: EffectiveResolution
    admission: WriteTargetAdmission
    version_matches: bool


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


def _select_target(
    cwd: str | Path,
    env: dict[str, str],
    host: HostId | str | None,
    identity: WorktreeIdentity,
    *,
    target_relpath: str | None = None,
    check_version: bool = False,
    ledger: dict[str, LedgerTarget] | None = None,
) -> _TargetContext:
    from sheba.policy import resolve_effective

    root = identity.worktree_root
    effective_cwd = str(cwd)
    config = load_config(cwd, env, worktree_root=root)
    resolution = resolve_effective(
        config, effective_cwd=effective_cwd, env=env, host=host, raise_on_denied=False
    )
    authorized_instance = (
        resolution.instance if resolution.authorization_verdict == "allowed" else None
    )
    denied_roots = denied_private_instance_roots(
        config.instances.values() if config is not None else (),
        authorized_instance=authorized_instance,
    )
    adapter = get_adapter(resolution.host)
    capability = adapter.capability()
    targets = capability.write_targets
    relative_path = next(iter(targets), None) if target_relpath is None else target_relpath
    if relative_path is None or relative_path not in targets:
        raise ConflictOrDeniedError("host has no matching native target", code="no_sync_target")

    target_root = root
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

    pinned_version = capability.pinned_version if check_version else None
    version_matches = not check_version
    if (target_relpath is None and len(targets) > 1) or pinned_version is not None:
        try:
            observe_options = _write_window_options(
                adapter.observe_readonly,
                authorized_instance=authorized_instance,
                scrubbed_vars=resolution.env_vars_to_scrub,
            )
            observed = adapter.observe_readonly(effective_cwd, env, config, **observe_options)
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
    for spec in specs:
        parse_json_pointer(spec.pointer)
    return specs, {
        spec.pointer: projected[spec.pointer] for spec in specs if spec.pointer in projected
    }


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


def _candidate_write_targets(host: HostId | str | None) -> Iterator[tuple[HostAdapter, str]]:
    # Without an explicit host, config resolution can select any registered adapter.
    adapters = (get_adapter(host),) if host is not None else list_adapters().values()
    for adapter in adapters:
        for path in adapter.capability().write_targets:
            yield adapter, path


def _find_pending_target(
    ledger: dict[str, LedgerTarget],
    identity: WorktreeIdentity,
    candidates: Iterable[tuple[HostAdapter, str]],
) -> LedgerTarget | None:
    if not ledger:
        return None
    for _, path in candidates:
        key = compute_target_key(identity.worktree_root, identity.git_dir, path)
        target = ledger.get(key)
        if target is not None and target.pending is not None:
            return target
    return None


def _preflight_fallback_native_root_auth(
    cwd: str | Path,
    env: dict[str, str],
    worktree: WorktreeIdentity,
    adapter: HostAdapter,
    native_config_root: Callable[..., str],
    primary_path: str,
    paths: tuple[str, ...],
    target_relpath: str | None,
) -> None:
    from sheba.config import merge_preferences
    from sheba.policy import _AUTHORIZED_OPT_IN, _canonical_cwd, _resolve_clone, _VisibilityPolicy

    try:
        raw_config = load_config(
            cwd, env, worktree_root=worktree.worktree_root, validate_references=False
        )
    except (ShebaError, OSError) as exc:
        reraise_if_io_error(exc)
        return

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


def _preflight_native_auth(
    cwd: str | Path,
    env: dict[str, str],
    ledger: dict[str, LedgerTarget],
    worktree: WorktreeIdentity,
    host: HostId | str | None,
    *,
    target_relpath: str | None,
    check_version: bool = False,
) -> tuple[_TargetContext, LedgerTarget, _NativeRead, dict[str, object] | None]:
    candidates = tuple(_candidate_write_targets(host))
    _require_no_pending(_find_pending_target(ledger, worktree, candidates))
    try:
        context = _select_target(
            cwd,
            env,
            host,
            worktree,
            target_relpath=target_relpath,
            check_version=check_version,
            ledger=ledger,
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
                    )
        raise

    target = ledger.get(context.target.target_key, context.target)
    _require_no_pending(target)
    native = _read_native(target, root=context.target_root)
    native_config = _guarded_native_document(
        context.adapter,
        target.relative_path,
        native.raw,
        declared_mcp_env_vars=_declared_mcp_env_vars(context.config),
    )
    return context, target, native, native_config


def _require_claim_admission(context: _TargetContext) -> None:
    if not context.admission.admitted or not context.version_matches:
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
) -> LedgerTarget:
    _require_authorized(context.resolution)
    info = native.info
    if info is None:
        raise ConflictOrDeniedError("native target is missing", code="no_claimable_fields")
    specs, desired = _managed_plan(context)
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


def claim_target(
    cwd: str | Path,
    env: dict[str, str],
    *,
    host: HostId | str | None = None,
    target_relpath: str | None = None,
    accept_current: bool = False,
) -> TargetOperationResult:
    """Record or explicitly advance baselines without editing native settings."""
    state_dir = resolve_state_dir(env)
    ledger = load_ledger_readonly(state_dir) or {}
    worktree = _require_worktree(cwd)
    context, target, native, native_config = _preflight_native_auth(
        cwd, env, ledger, worktree, host, target_relpath=target_relpath, check_version=True
    )
    _validate_ledger_persisted_paths(ledger | {target.target_key: target})
    _require_claim_admission(context)
    # Check the new pointers before locking, then replan from the locked inputs.
    planned = _plan_claim(context, target, native, native_config, accept_current=accept_current)
    _validate_ledger_pointers(planned.fields)

    with acquire_state_lock(state_dir):
        ledger = load_ledger_readonly(state_dir) or {}
        worktree = _require_worktree(cwd)
        context, target, native, native_config = _preflight_native_auth(
            cwd, env, ledger, worktree, host, target_relpath=target_relpath, check_version=True
        )
        _require_claim_admission(context)
        ledger[target.target_key] = _plan_claim(
            context, target, native, native_config, accept_current=accept_current
        )
        save_ledger_locked(state_dir, ledger)
    return TargetOperationResult("claimed")


def _release_orphaned_fields(
    cwd: str | Path,
    env: dict[str, str],
    host: HostId | str | None,
    ledger: dict[str, LedgerTarget],
    *,
    target_relpath: str | None,
) -> None:
    worktree = _require_worktree(cwd)
    _require_no_pending(_find_pending_target(ledger, worktree, _candidate_write_targets(host)))
    context = _select_target(cwd, env, host, worktree, target_relpath=target_relpath, ledger=ledger)
    target = ledger.get(context.target.target_key, context.target)
    _require_no_pending(target)
    _, desired = _managed_plan(context)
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
) -> TargetOperationResult:
    """Drop orphaned ownership using the ledger and declarations alone."""
    state_dir = resolve_state_dir(env)
    ledger = load_ledger_readonly(state_dir) or {}
    _release_orphaned_fields(cwd, env, host, ledger, target_relpath=target_relpath)
    _validate_ledger_persisted_paths(ledger)

    with acquire_state_lock(state_dir):
        ledger = load_ledger_readonly(state_dir) or {}
        _release_orphaned_fields(cwd, env, host, ledger, target_relpath=target_relpath)
        save_ledger_locked(state_dir, ledger)
    return TargetOperationResult("released")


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
) -> Iterator[tuple[dict[str, LedgerTarget], LedgerTarget, Callable[[], None] | None]]:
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
                check_version=check_version,
                ledger=ledger,
            )
            if current != context:
                raise _snapshot_changed()
            verified = _snapshot(
                current,
                env,
                target,
                ledger_digest,
                allow_interrupted_staged_link=preflight.pending_txid is not None,
            )
        except ShebaError as exc:
            if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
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
        yield ledger, target, check_active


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
) -> None:
    from secrets import token_hex

    assert native is None or isinstance(native[0], int)
    path = Path(root) / target.relative_path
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
        before_replace=check_window,
    )
    if check_window is not None:
        check_window()
    ledger[target.target_key] = _committed_target(target, pending)
    save_ledger_locked(state_dir, ledger, before_replace=check_window)


def sync_target(
    cwd: str | Path,
    env: dict[str, str],
    *,
    host: HostId | str | None = None,
    target_relpath: str | None = None,
    yes: bool = False,
) -> TargetOperationResult:
    """Plan native field updates and commit them when the target is admitted."""
    from sheba.jsonedit import apply_pointer_updates
    from sheba.policy import check_private_write_fence, references_private_item

    state_dir = resolve_state_dir(env)
    raw_ledger = _read_ledger_bytes(state_dir)
    ledger = _parse_ledger_bytes(raw_ledger) if raw_ledger is not None else {}
    worktree = _require_worktree(cwd)
    context, target, native, native_config = _preflight_native_auth(
        cwd, env, ledger, worktree, host, target_relpath=target_relpath, check_version=True
    )
    specs, desired = _managed_plan(context)
    current = _managed_values(target, native_config, specs, desired)
    identity = _identity(native.info)
    managed_pointers = {spec.pointer for spec in specs}
    decisions = evaluate_11_row_decisions(
        target,
        current,
        desired,
        observed_identity=identity,
        managed_pointers=managed_pointers,
    )

    if not context.admission.admitted or not context.version_matches:
        diff_lines = _redacted_diff(decisions, current, desired, managed_pointers)
        if references_private_item(context.resolution):
            guidance = (
                "Shared and Git-tracked native files forbid writes of granted-projects items. "
                "Use the host's native command for a session-level selection."
            )
        else:
            guidance = "Use the host's native command or edit its settings manually."
        return TargetOperationResult("preview", ExitCode.CONFLICT_OR_DENIED, diff_lines, guidance)

    _require_authorized(context.resolution)
    if set(decisions.values()) <= {FieldDecisionState.IGNORE, FieldDecisionState.UNMANAGED}:
        return TargetOperationResult("noop")
    _require_writable_decisions(decisions)
    updates = {
        pointer: desired[pointer]
        for pointer, decision in decisions.items()
        if decision in _WRITABLE
    }
    if updates:
        _validate_ledger_persisted_paths(ledger | {target.target_key: target})
        _validate_ledger_pointers(updates)
        check_private_write_fence(context.admission.purpose, context.resolution)
    preflight = _snapshot(context, env, target, _digest(raw_ledger), native_read=native)
    edited = None
    if updates:
        edited = apply_pointer_updates(native.raw, updates)
        _require_supported_size(edited)
        _guarded_native_document(
            context.adapter,
            target.relative_path,
            edited,
            declared_mcp_env_vars=_declared_mcp_env_vars(context.config),
        )
        if not yes:
            _confirm_sync(_redacted_diff(decisions, current, desired, managed_pointers))

    with _locked_snapshot(
        cwd,
        env,
        host,
        state_dir,
        context,
        preflight,
        target_relpath=target_relpath,
        check_version=True,
    ) as (
        ledger,
        target,
        check_window,
    ):
        if edited is None:
            return TargetOperationResult("noop")
        fields = _valid_baselines(target, identity) | {
            pointer: _field_baseline(pointer, value) for pointer, value in updates.items()
        }
        _commit_sync(
            state_dir,
            ledger,
            target,
            preflight.native,
            edited,
            fields,
            check_window,
            root=context.target_root,
        )
    return TargetOperationResult("committed")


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
) -> TargetOperationResult:
    """Reconcile one pending transaction using only its recorded physical states."""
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
            "multiple pending native targets exist in this worktree; pass --host to select one",
            code="ambiguous_pending_host",
        )

    adapter, path, target = matches[0]
    context = _select_target(
        cwd, env, adapter.host_id, identity, target_relpath=path, check_version=True
    )
    if not context.admission.admitted or not context.version_matches:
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
