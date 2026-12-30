"""Locked publication, verification, and crash recovery of resource projections."""

from __future__ import annotations

import json
import os
import re
import stat
from collections import defaultdict
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass, fields, replace
from pathlib import Path
from secrets import token_hex

from sheba import safeio
from sheba.git_identity import identity_matches_record, resolve_worktree_identity
from sheba.hosts.base import (
    HostAdapter,
    ResourceRenderInput,
    ResourceRenderOutput,
    ResourceRenderPlan,
)
from sheba.resources.collect import collect_rule, collect_skill, materialized_file_mode
from sheba.safeio import canonical_rel_gen_dir, sha256_bytes
from sheba.types import (
    HEX32_RE,
    HEX64_RE,
    HOST_ENTRY_MODES,
    ID_RE,
    REUSED_DAEMON_ENTRY_MODES,
    CloneGrant,
    ConflictOrDeniedError,
    EffectiveResolution,
    HostAdapterCapability,
    HostId,
    InvalidInputError,
    LoadedConfig,
    McpResource,
    McpTransport,
    MissingBindingError,
    PathError,
    PendingNarrowIntent,
    ProjectionGeneration,
    ProjectionIndex,
    ProjectionItemRecord,
    ProjectionNamespaceKind,
    ProjectionOutputRecord,
    ResourceDeclaration,
    ResourceKind,
    RuleResource,
    ShebaError,
    SkillFileEntry,
    SkillResource,
    SourceLayer,
    StateIOError,
    Visibility,
    WorktreeIdentity,
    is_valid_host_version,
)
from sheba.types import ProjectionGenerationState as State

__all__ = [
    "MAX_PROJECTION_INDEX_PUBLISH_BYTES",
    "MAX_PROJECTION_INDEX_WORST_CASE_BYTES",
    "MAX_RETIRED_WRITABLE_GENERATIONS",
    "ProjectionDiskState",
    "ProjectionIndexError",
    "ProjectionPruning",
    "ProjectionReconciliation",
    "RetainedProjectionRenderer",
    "authorized_projection_items",
    "build_projection_generation",
    "canonical_rel_gen_dir",
    "collect_projection_input",
    "collect_projection_inputs",
    "decode_projection_index",
    "effective_retirement_bytes",
    "grant_namespace_dir",
    "guard_projection_destination",
    "has_active_public_daemon_projection",
    "host_writable_native",
    "live_projection_complete_readonly",
    "load_projection_index_readonly",
    "mcp_content_digest",
    "profile_key",
    "projection_index_parse_reuse",
    "projection_state_lock",
    "publish_projection_locked",
    "reconcile_projections_locked",
    "retire_projection_locked",
    "save_projection_index_locked",
    "selection_digest",
    "serialize_projection_index",
    "verify_projection_index_locked",
    "worktree_key",
]

MAX_RETIRED_WRITABLE_GENERATIONS = 4096
MAX_PROJECTION_INDEX_PUBLISH_BYTES = 1_572_864
MAX_PROJECTION_INDEX_WORST_CASE_BYTES = 3_670_016

_INDEX = "v1/projections.json"
_GENERATION = re.compile(r"gen_[0-9a-f]{16,32}")
_ITEM_KEY = re.compile(r"it_[0-9a-f]{16}")
_WORKTREE = re.compile(r"wt-[0-9a-f]{16}")
_PROFILE = re.compile(r"prof-(?:default|[0-9a-f]{16})")
_SCOPED_NAMESPACE = re.compile(r"[gw]-[0-9a-f]{16}")
_SURROGATE = re.compile(r"[\ud800-\udfff]")
_HOSTS = frozenset(HostId)
_MANAGED_DIRS = (0o500, 0o700)
_READ_ONLY_FILES = (0o400, 0o500)
_WRITABLE_FILES = (0o600, 0o700)
_TRANSITIONAL_FILES = (*_READ_ONLY_FILES, *_WRITABLE_FILES)

# Key by type identity so unknown classes still use dataclasses.fields even with a custom metaclass.
_RECORD_FIELD_NAMES = {
    id(record_type): tuple(field.name for field in fields(record_type))
    for record_type in (
        ProjectionIndex,
        ProjectionGeneration,
        ProjectionItemRecord,
        ProjectionOutputRecord,
        PendingNarrowIntent,
    )
}
_RECORD_FIELD_KEYS = {
    record_id: frozenset(names) for record_id, names in _RECORD_FIELD_NAMES.items()
}


class ProjectionIndexError(StateIOError):
    """Corrupt metadata with a redacted, machine-readable internal reason."""

    def __init__(self, reason: str) -> None:
        super().__init__(
            "projection index or owned tree is corrupt", code="corrupt_projection_index"
        )
        self.reason = reason


def _require(predicate: bool, reason: str = "invalid_projection_schema") -> None:
    if not predicate:
        raise ProjectionIndexError(reason)


def _record_dict(record: object) -> dict[str, object]:
    names = _RECORD_FIELD_NAMES.get(id(type(record)))
    if names is not None:
        return {name: getattr(record, name) for name in names}
    return {field.name: getattr(record, field.name) for field in fields(record)}


def _canonical_json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def _encode_projection_json(value: object) -> bytes:
    payload = json.dumps(
        value, default=_record_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return _SURROGATE.sub(lambda match: f"\\u{ord(match[0]):04x}", payload).encode("utf-8")


def serialize_projection_index(index: ProjectionIndex) -> bytes:
    """Encode the compact v1 schema, preserving UTF-8 and escaping lone surrogates."""
    return _encode_projection_json(index) + b"\n"


def _retirement_headroom(index: ProjectionIndex) -> int:
    return 4 * sum(generation.state is State.LIVE for generation in index.generations)


def effective_retirement_bytes(index: ProjectionIndex) -> int:
    """Account for the four extra bytes needed to durably retire each live record."""
    return len(serialize_projection_index(index)) + _retirement_headroom(index)


def worktree_key(scope_dir: str | Path) -> str:
    """Hash an already canonical worktree root or standalone directory over its POSIX bytes."""
    raw = safeio.path_to_utf8_surrogateescape(scope_dir).encode("utf-8", errors="surrogateescape")
    return f"wt-{sha256_bytes(raw)[:16]}"


def profile_key(profile_name: str | None) -> str:
    return (
        "prof-default"
        if profile_name is None
        else f"prof-{sha256_bytes(profile_name.encode())[:16]}"
    )


def grant_namespace_dir(
    clone_id: str, common_dir_realpath: str | Path, common_dir_dev: int, common_dir_ino: int
) -> str:
    """Derive a directory prefix from the full clone binding in OS path representation."""
    path = safeio.path_to_utf8_surrogateescape(common_dir_realpath)
    return _grant_namespace(clone_id, path, common_dir_dev, common_dir_ino)


def _grant_namespace(clone_id: str, path: str, dev: int, ino: int) -> str:
    preimage = (
        clone_id.encode("ascii")
        + b":"
        + path.encode("utf-8", errors="surrogateescape")
        + f":{dev}:{ino}".encode("ascii")
    )
    return f"g-{sha256_bytes(preimage)[:16]}"


def selection_digest(
    host: HostId,
    profile: str,
    namespace: ProjectionNamespaceKind,
    items: Iterable[ProjectionItemRecord],
) -> str:
    """Hash the canonical logical selection independently of output and generation IDs."""
    ordered = sorted(items, key=lambda item: (item.kind, item.id))
    return sha256_bytes(
        _canonical_json(
            [
                host,
                profile,
                namespace,
                [
                    [
                        item.kind,
                        item.id,
                        item.source_layer,
                        item.visibility,
                        sorted(set(item.required_scopes)),
                        item.content_digest,
                    ]
                    for item in ordered
                ],
            ]
        )
    )


def mcp_content_digest(preimage: Mapping[str, object]) -> str:
    """Hash the closed resolved MCP input produced by collect_projection_input."""
    payload = dict(preimage)
    if payload.get("transport") == McpTransport.STREAMABLE_HTTP:
        payload["allowed_origins"] = sorted(set(payload["allowed_origins"]))
    return sha256_bytes(_canonical_json(payload))


def _matches(pattern: re.Pattern[str], value: object) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _closed_record(raw: object, record: type) -> dict[str, object]:
    _require(isinstance(raw, dict) and raw.keys() == _RECORD_FIELD_KEYS[id(record)])
    return raw


def _array(raw: object) -> list:
    _require(isinstance(raw, list))
    return raw


def _strings(raw: object) -> tuple[str, ...]:
    values = _array(raw)
    _require(all(isinstance(value, str) for value in values))
    return tuple(values)


def _valid_id(value: object) -> bool:
    return _matches(ID_RE, value) and not safeio.contains_secret_component(value)


def _decode_item(raw: object) -> ProjectionItemRecord:
    data = _closed_record(raw, ProjectionItemRecord)
    _require(_matches(_ITEM_KEY, data["item_key"]) and _valid_id(data["id"]))
    _require(_matches(HEX64_RE, data["content_digest"]))
    source = SourceLayer(data["source_layer"])
    kind = ResourceKind(data["kind"])
    visibility = Visibility(data["visibility"])
    scopes = _strings(data["required_scopes"])
    _require(scopes == tuple(sorted(set(scopes))), "invalid_required_scopes")
    self_scope = f"{kind}:{data['id']}"
    required = {self_scope} if visibility is Visibility.GRANTED_PROJECTS else set()
    match source:
        case SourceLayer.BUNDLED:
            valid = kind is ResourceKind.SKILL and visibility is Visibility.PUBLIC and not scopes
        case SourceLayer.PROJECT:
            valid = (
                kind in (ResourceKind.SKILL, ResourceKind.RULE)
                and visibility is Visibility.PROJECT_OPT_IN
                and not scopes
            )
        case SourceLayer.GLOBAL | SourceLayer.MACHINE:
            if kind is ResourceKind.MCP:
                dependencies = [scope.partition(":") for scope in scopes if scope != self_scope]
                prefixes = {prefix for prefix, _, _ in dependencies}
                valid = (
                    ((self_scope in scopes) == bool(required))
                    and len(dependencies) == len(prefixes)
                    and prefixes <= {"mcp_env", "provider"}
                    and all(separator and _valid_id(name) for _, separator, name in dependencies)
                )
            else:
                valid = set(scopes) == required
        case _:
            valid = False
    _require(valid, "invalid_item_scope_or_origin")
    return ProjectionItemRecord(
        **(
            data
            | dict(kind=kind, source_layer=source, visibility=visibility, required_scopes=scopes)
        )
    )


def _output_parts(path: object) -> tuple[str, ...]:
    _require(safeio.is_canonical_utf8_posix_path(path), "invalid_output_path")
    parts = tuple(path.split("/"))
    if any(safeio.is_protected_segment(part) for part in parts):
        raise ProjectionIndexError("protected_output_path_segment")
    _require(
        all(part and not part.startswith(".") for part in parts)
        and (
            (parts[0] == "native" and len(parts) >= 2)
            or (parts[0] == "items" and len(parts) >= 3 and _matches(_ITEM_KEY, parts[1]))
        ),
        "invalid_output_path",
    )
    return parts


def _decode_output(
    raw: object, items: Mapping[str, ProjectionItemRecord]
) -> ProjectionOutputRecord:
    data = _closed_record(raw, ProjectionOutputRecord)
    parts = _output_parts(data["relative_path"])
    contributors = _strings(data["contributors"])
    _require(
        bool(contributors)
        and len(contributors) == len(set(contributors))
        and set(contributors) <= items.keys()
        and _matches(HEX64_RE, data["sha256"]),
        "invalid_output_record",
    )
    if parts[0] == "items":
        _require(contributors == (parts[1],), "invalid_output_owner")
    return ProjectionOutputRecord(**(data | {"contributors": contributors}))


def _affected_outputs(
    outputs: Iterable[ProjectionOutputRecord], removed: set[str]
) -> tuple[str, ...]:
    return tuple(out.relative_path for out in outputs if not removed.isdisjoint(out.contributors))


def _decode_pending(
    raw: object, generation: ProjectionGeneration, items: Mapping[str, ProjectionItemRecord]
) -> PendingNarrowIntent | None:
    if raw is None:
        _require(generation.state is not State.NARROWING, "invalid_narrowing_state")
        return None

    data = _closed_record(raw, PendingNarrowIntent)
    affected = _strings(data["affected_outputs"])
    for path in affected:
        _output_parts(path)
    _require(
        generation.state is State.NARROWING
        and generation.namespace_kind is ProjectionNamespaceKind.GRANT
        and not generation.host_writable_native,
        "invalid_narrowing_state",
    )
    retained_keys = _strings(data["retained_item_keys"])
    removed_keys = _strings(data["removed_item_keys"])
    retained, removed = set(retained_keys), set(removed_keys)
    _require(
        bool(retained and removed)
        and len(retained) == len(retained_keys)
        and len(removed) == len(removed_keys)
        and retained.isdisjoint(removed)
        and retained | removed == items.keys(),
        "invalid_narrowing_partition",
    )
    retained_scopes = {scope for key in retained for scope in items[key].required_scopes}
    _require(
        all(not retained_scopes.issuperset(items[key].required_scopes) for key in removed),
        "invalid_narrowing_scope_withdrawal",
    )
    _require(
        len(affected) == len(set(affected))
        and set(affected) == set(_affected_outputs(generation.outputs, removed)),
        "affected_outputs_mismatch",
    )
    return PendingNarrowIntent(retained_keys, removed_keys, affected)


def _verify_namespace(generation: ProjectionGeneration) -> None:
    gen = generation
    is_public = gen.namespace_kind is ProjectionNamespaceKind.PUBLIC
    _require(
        gen.entry_mode in HOST_ENTRY_MODES[gen.host]
        and (REUSED_DAEMON_ENTRY_MODES.get(gen.host) == gen.entry_mode) == is_public,
        "invalid_projection_entry_mode",
    )
    _require(
        gen.worktree_key is None if is_public else _matches(_WORKTREE, gen.worktree_key),
        "invalid_worktree_key",
    )
    if gen.namespace_kind is ProjectionNamespaceKind.GRANT:
        path = gen.common_dir_realpath
        _require(
            _matches(HEX32_RE, gen.clone_id)
            and safeio.is_canonical_utf8_posix_path(path)
            and Path(path).anchor == "/"
            and os.path.normpath(path) == path
            and type(gen.common_dir_dev) is int
            and gen.common_dir_dev >= 0
            and type(gen.common_dir_ino) is int
            and gen.common_dir_ino >= 0,
            "invalid_projection_clone_binding",
        )
        expected = _grant_namespace(gen.clone_id, path, gen.common_dir_dev, gen.common_dir_ino)
    else:
        _require(
            all(
                value is None
                for value in (
                    gen.clone_id,
                    gen.common_dir_realpath,
                    gen.common_dir_dev,
                    gen.common_dir_ino,
                )
            ),
            "invalid_projection_clone_binding",
        )
        _require(
            all(
                not item.required_scopes
                and item.visibility is not Visibility.GRANTED_PROJECTS
                and (not is_public or item.visibility is Visibility.PUBLIC)
                for item in gen.items
            ),
            "invalid_projection_namespace_visibility",
        )
        expected = "public" if is_public else f"w-{gen.worktree_key[3:]}"
    _require(gen.namespace_dir == expected, "invalid_projection_namespace")


type _OutputTree = dict[str, _OutputTree | None]


def _output_tree(paths: Iterable[str]) -> _OutputTree:
    tree: _OutputTree = {}
    for path in paths:
        parents, _, leaf = path.rpartition("/")
        branch = tree
        for part in parents.split("/") if parents else ():
            child = branch.setdefault(part, {})
            _require(child is not None, "conflicting_output_paths")
            branch = child
        _require(leaf not in branch, "conflicting_output_paths")
        branch[leaf] = None
    return tree


def _decode_generation(raw: object) -> ProjectionGeneration:
    data = _closed_record(raw, ProjectionGeneration)
    _require(
        _matches(_GENERATION, data["generation"])
        and _matches(_PROFILE, data["profile_key"])
        and type(data["host_writable_native"]) is bool
        and is_valid_host_version(data["host_version"])
        and safeio.redact_host_version(data["host_version"]) == data["host_version"]
        and type(data["renderer_format_version"]) is int
        and data["renderer_format_version"] >= 1
    )
    items = tuple(map(_decode_item, _array(data["items"])))
    by_key = {item.item_key: item for item in items}
    _require(
        bool(items) and len(items) == len(by_key) == len({(item.kind, item.id) for item in items}),
        "invalid_projection_items",
    )
    outputs = tuple(_decode_output(output, by_key) for output in _array(data["outputs"]))
    _output_tree(out.relative_path for out in outputs)
    gen = ProjectionGeneration(
        **(
            data
            | dict(
                host=HostId(data["host"]),
                namespace_kind=ProjectionNamespaceKind(data["namespace_kind"]),
                state=State(data["state"]),
                pending_narrow=None,
                items=items,
                outputs=outputs,
            )
        )
    )
    _verify_namespace(gen)
    _require(
        gen.selection_digest
        == selection_digest(gen.host, gen.profile_key, gen.namespace_kind, items),
        "selection_digest_mismatch",
    )
    return replace(gen, pending_narrow=_decode_pending(data["pending_narrow"], gen, by_key))


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    _require(len(result) == len(pairs), "duplicate_json_key")
    return result


def _writable_slots(index: ProjectionIndex) -> int:
    return len(index.retired_writable_generations) + sum(
        gen.host_writable_native for gen in index.generations
    )


def _validated_index(
    generations: tuple[ProjectionGeneration, ...],
    raw_tombstones: object,
) -> ProjectionIndex:
    _require(
        len(generations) == len({gen.generation for gen in generations}),
        "duplicate_generation",
    )
    tombstones = _strings(raw_tombstones)
    _require(
        tombstones == tuple(sorted(set(tombstones)))
        and all(
            not path.endswith(".staging") and safeio._PROJECTION_GENERATION_RE.fullmatch(path)
            for path in tombstones
        )
        and set(tombstones).isdisjoint(map(canonical_rel_gen_dir, generations)),
        "invalid_retired_writable_generations",
    )
    index = ProjectionIndex(generations=generations, retired_writable_generations=tombstones)
    _require(_writable_slots(index) <= MAX_RETIRED_WRITABLE_GENERATIONS, "projection_index_slots")
    return index


def _require_retirement_budget(index: ProjectionIndex, canonical_size: int) -> None:
    _require(
        canonical_size + _retirement_headroom(index) <= safeio.MAX_DATA_FILE_BYTES,
        "projection_retirement_budget",
    )


class _ProjectionIndexParseReuse:
    def __init__(self) -> None:
        self._parsed: tuple[bytes, ProjectionIndex] | None = None

    def _discard(self) -> None:
        self._parsed = None

    def _consume(self, raw: bytes | None) -> ProjectionIndex | None:
        parsed, self._parsed = self._parsed, None
        if parsed is not None and raw == parsed[0]:
            return parsed[1]
        return decode_projection_index(raw) if raw is not None else None


@contextmanager
def projection_index_parse_reuse() -> Iterator[_ProjectionIndexParseReuse]:
    """Scope one reconcile-to-publish parse reuse inside the caller's state.lock."""
    reuse = _ProjectionIndexParseReuse()
    try:
        yield reuse
    finally:
        reuse._discard()


def decode_projection_index(
    raw: bytes, *, _remember_parse: _ProjectionIndexParseReuse | None = None
) -> ProjectionIndex:
    """Validate the full v1 schema, including headroom, before any disk-tree access."""
    _require(len(raw) <= safeio.MAX_DATA_FILE_BYTES, "projection_index_size")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
        _require(
            isinstance(data, dict)
            and data.keys()
            in (
                {"schema_version", "generations"},
                {"schema_version", "generations", "retired_writable_generations"},
            )
            and type(data["schema_version"]) is int
            and data["schema_version"] == 1
        )
        generations = tuple(map(_decode_generation, _array(data["generations"])))
        index = _validated_index(generations, data.get("retired_writable_generations", []))
        canonical = serialize_projection_index(index)
        _require_retirement_budget(index, len(canonical))
    except (ValueError, TypeError, RecursionError):
        raise ProjectionIndexError("invalid_projection_schema") from None
    if _remember_parse is not None and raw == canonical:
        _remember_parse._parsed = (raw, index)
    return index


def _read_projection_index(state_dir: str | Path) -> bytes | None:
    try:
        raw, _ = safeio.safe_read_bytes(
            state_dir,
            _INDEX,
            require_owner=True,
            required_mode=0o600,
            require_root_mode=0o700,
            max_bytes=safeio.MAX_DATA_FILE_BYTES,
        )
    except FileNotFoundError:
        return None
    except (PathError, InvalidInputError):
        raise ProjectionIndexError("unsafe_projection_index_file") from None
    return raw


def load_projection_index_readonly(state_dir: str | Path) -> ProjectionIndex | None:
    """Read and validate projection metadata without locking or inspecting projected/."""
    raw = _read_projection_index(state_dir)
    return decode_projection_index(raw) if raw is not None else None


def save_projection_index_locked(state_dir: str | Path, index: ProjectionIndex) -> None:
    """Atomically save a validated index while the caller holds state.lock."""
    raw = serialize_projection_index(index)
    decode_projection_index(raw)
    _write_projection_index_locked(state_dir, raw)


def _write_projection_index_locked(state_dir: str | Path, raw: bytes) -> None:
    with safeio.scoped_private_umask():
        safeio.atomic_write_bytes(state_dir, _INDEX, raw, create_parents=True)


def _save_publication_append_locked(
    state_dir: str | Path,
    before: ProjectionIndex,
    prefix: bytes,
    record: bytes,
    suffix: bytes,
) -> None:
    # The envelope comes from the same locked verification as the immutable old records.
    envelope_size = len(prefix) + len(suffix)
    _require(envelope_size + len(record) <= safeio.MAX_DATA_FILE_BYTES, "projection_index_size")
    try:
        data = json.loads(record.decode("utf-8"), object_pairs_hook=_unique_object)
        generation = _decode_generation(data)
        index = _validated_index(
            (*before.generations, generation), list(before.retired_writable_generations)
        )
        _require_retirement_budget(index, envelope_size + len(_encode_projection_json(generation)))
    except (ValueError, TypeError, RecursionError):
        raise ProjectionIndexError("invalid_projection_schema") from None
    _write_projection_index_locked(state_dir, b"".join((prefix, record, suffix)))


@contextmanager
def projection_state_lock(state_dir: str | Path) -> Iterator[int | None]:
    """Acquire the Step 0 lock whenever projection state or a lock file exists."""
    with safeio.try_acquire_existing_state_lock(state_dir) as lock:
        if lock is not None:
            yield lock
            return
        for path in (_INDEX, "projected"):
            try:
                os.lstat(Path(state_dir) / path)
            except FileNotFoundError:
                continue
            except OSError:
                # Classify inaccessible existing state under the authoritative lock.
                break
            else:
                break
        else:
            yield None
            return

    with safeio.acquire_state_lock(state_dir) as lock:
        yield lock


def _directory_mode(fd: int) -> int:
    return stat.S_IMODE(os.fstat(fd).st_mode)


def _set_directory_mode(fd: int, mode: int) -> None:
    if _directory_mode(fd) != mode:
        os.fchmod(fd, mode)


@contextmanager
def _projection_tree_errors() -> Iterator[None]:
    try:
        yield
    except (OSError, PathError, InvalidInputError, ValueError, RecursionError):
        raise ProjectionIndexError("unsafe_projection_tree") from None


@contextmanager
def _owned_dir(
    parent_fd: int,
    name: str,
    modes: Collection[int] = _MANAGED_DIRS,
    *,
    normalize: bool = False,
) -> Iterator[int]:
    if normalize:
        fd = safeio._open_and_normalize_owned_dir_fd(parent_fd, name)
    else:
        info = os.lstat(name, dir_fd=parent_fd)
        safeio._check_projection_dir(info, modes)
        fd = safeio._open_verified_directory_at(parent_fd, name, info)
    try:
        safeio._check_projection_dir(os.fstat(fd), (0o700,) if normalize else modes)
        yield fd
    finally:
        os.close(fd)


def _check_owned_file(info: os.stat_result, modes: Collection[int] | None) -> None:
    _require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.geteuid()
        and info.st_nlink == 1
        and (modes is None or stat.S_IMODE(info.st_mode) in modes),
        "unsafe_projection_output",
    )


def _verify_tree(
    dir_fd: int,
    tree: _OutputTree,
    *,
    dir_modes: Collection[int],
    file_modes: Collection[int] | None,
    complete: bool,
    indexed_only: bool = False,
) -> None:
    def check(name: str) -> None:
        _require(name in tree, "unexpected_projection_output")
        subtree = tree[name]
        if subtree is None:
            _check_owned_file(os.lstat(name, dir_fd=dir_fd), file_modes)
        else:
            with _owned_dir(dir_fd, name, dir_modes) as child_fd:
                _verify_tree(
                    child_fd,
                    subtree,
                    dir_modes=dir_modes,
                    file_modes=file_modes,
                    complete=complete,
                    indexed_only=indexed_only,
                )

    if indexed_only:
        for name in tree:
            check(name)
    else:
        count = 0
        with os.scandir(dir_fd) as entries:
            for entry in entries:
                check(entry.name)
                count += 1
        _require(not complete or count == len(tree), "missing_projection_output")


def _verify_narrowing_items(gen_fd: int, tree: _OutputTree, pending: PendingNarrowIntent) -> None:
    retained = set(pending.retained_item_keys)
    required = retained & tree.keys()
    try:
        with _owned_dir(gen_fd, "items") as items_fd, os.scandir(items_fd) as entries:
            for entry in entries:
                name = entry.name
                _require(name in tree, "unexpected_projection_output")
                required.discard(name)
                keep = name in retained
                with _owned_dir(items_fd, name, (0o500,) if keep else _MANAGED_DIRS) as fd:
                    _verify_tree(
                        fd,
                        tree[name],
                        dir_modes=(0o500,) if keep else _MANAGED_DIRS,
                        file_modes=_READ_ONLY_FILES,
                        complete=keep,
                    )
    except FileNotFoundError:
        _require(not required and not _exists_at(gen_fd, "items"), "missing_projection_output")
    _require(not required, "missing_projection_output")


def _verify_generation_tree(parent_fd: int, name: str, gen: ProjectionGeneration) -> None:
    live = gen.state is State.LIVE
    writable = gen.host_writable_native
    mutable_retire = writable and gen.state is State.RETIRING
    live_modes = (0o700,) if writable else (0o500,)
    gen_modes = live_modes if live else _MANAGED_DIRS
    tree = _output_tree(
        safeio.path_from_utf8_surrogateescape(out.relative_path) for out in gen.outputs
    )

    with _owned_dir(parent_fd, name, gen_modes, normalize=mutable_retire) as gen_fd:
        allowed = set(tree)
        if gen.state is State.NARROWING:
            allowed.add("items")  # It may be empty until the final rmdir.
        if mutable_retire:
            allowed.add("native")  # The host may recreate its disposable home.
        if "native" in tree and not writable and gen.state in (State.NARROWING, State.RETIRING):
            allowed.add("native.narrowing")

        present = set()
        with os.scandir(gen_fd) as entries:
            for entry in entries:
                _require(entry.name in allowed, "unexpected_projection_subtree")
                present.add(entry.name)
        if live:
            _require(present == tree.keys(), "missing_projection_subtree")

        if gen.state is State.NARROWING:
            _verify_narrowing_items(gen_fd, tree.get("items") or {}, gen.pending_narrow)
            present.discard("items")

        for subtree in present:
            if mutable_retire and subtree == "native":
                with suppress(FileNotFoundError), _owned_dir(gen_fd, subtree, normalize=True):
                    pass  # Do not enumerate a host-owned native subtree in Stage 1.
                continue
            indexed_only = live and writable and subtree == "native"
            if live:
                file_modes = (
                    None if indexed_only else (_WRITABLE_FILES if writable else _READ_ONLY_FILES)
                )
            else:
                file_modes = _WRITABLE_FILES if mutable_retire else _TRANSITIONAL_FILES
            expected = tree["native" if subtree == "native.narrowing" else subtree]
            with _owned_dir(gen_fd, subtree, gen_modes) as child_fd:
                _verify_tree(
                    child_fd,
                    expected,
                    dir_modes=gen_modes,
                    file_modes=file_modes,
                    complete=live,
                    indexed_only=indexed_only,
                )


def _verify_tombstone(parent_fd: int, name: str) -> None:
    with (
        _owned_dir(parent_fd, name, normalize=True) as gen_fd,
        os.scandir(gen_fd) as entries,
    ):
        for entry in entries:
            _require(entry.name == "native", "unexpected_projection_subtree")
            with suppress(FileNotFoundError), _owned_dir(gen_fd, "native", normalize=True):
                pass


def _exists_at(parent_fd: int, name: str) -> bool:
    try:
        os.lstat(name, dir_fd=parent_fd)
    except FileNotFoundError:
        return False
    return True


@dataclass(frozen=True)
class ProjectionDiskState:
    index: ProjectionIndex
    recreated_tombstones: frozenset[str]


def _walk_prefixes(
    dir_fd: int, prefix: tuple[str, ...], visit_generation: Callable[[int, str, str], None]
) -> None:
    grant = bool(prefix and prefix[0].startswith("g-"))
    host_depth = 2 if grant else 1
    depth = len(prefix)
    with os.scandir(dir_fd) as entries:
        for entry in entries:
            name = entry.name
            if depth == host_depth + 2:
                visit_generation(dir_fd, name, "/".join((*prefix, name)))
                continue
            if depth == 0:
                valid = name == "public" or _matches(_SCOPED_NAMESPACE, name)
            elif depth < host_depth:
                valid = _matches(_WORKTREE, name)
            elif depth == host_depth:
                valid = name in _HOSTS
            else:
                valid = _matches(_PROFILE, name)
            _require(valid, "invalid_projection_prefix")
            with _owned_dir(dir_fd, name) as child_fd:
                # Seal crash-left parents before examining boundaries a host could recreate.
                _set_directory_mode(child_fd, 0o500)
                _walk_prefixes(child_fd, (*prefix, name), visit_generation)


def verify_projection_index_locked(
    state_dir: str | Path,
    *,
    _remember_parse: _ProjectionIndexParseReuse | None = None,
    _reuse_parse: _ProjectionIndexParseReuse | None = None,
) -> ProjectionDiskState:
    """Validate both sides under state.lock, using only metadata inside projected/.

    An absent index admits an absent root, an empty root, or prefix scaffolding.
    Every generation boundary still requires an indexed record or tombstone.
    """
    raw = _read_projection_index(state_dir)
    if _reuse_parse is not None:
        decoded = _reuse_parse._consume(raw)
    else:
        decoded = (
            decode_projection_index(raw, _remember_parse=_remember_parse)
            if raw is not None
            else None
        )
    index = decoded or ProjectionIndex()
    projected_root = Path(state_dir) / "projected"
    active = {canonical_rel_gen_dir(gen): gen for gen in index.generations}
    expected = {path for path, gen in active.items() if gen.state in (State.LIVE, State.NARROWING)}
    tombstones = set(index.retired_writable_generations)
    recreated = set()

    def visit(parent_fd: int, name: str, path: str) -> None:
        if path in tombstones:
            recreated.add(path)
            with suppress(FileNotFoundError):
                _verify_tombstone(parent_fd, name)
            return

        gen = active.get(path.removesuffix(".staging"))
        _require(
            gen is not None and (not path.endswith(".staging") or gen.state is State.PREPARING),
            "unindexed_projection_generation",
        )
        try:
            _verify_generation_tree(parent_fd, name, gen)
        except FileNotFoundError:
            _require(
                gen.state is State.RETIRING
                and gen.host_writable_native
                and not _exists_at(parent_fd, name),
                "missing_projection_output",
            )
        expected.discard(path)

    with _projection_tree_errors(), ExitStack() as stack:
        try:
            root_fd = stack.enter_context(safeio._directory_fd(projected_root, required_mode=0o700))
        except FileNotFoundError:
            _require(not expected, "missing_projection_generation")
        else:
            _walk_prefixes(root_fd, (), visit)
            _require(not expected, "missing_projection_generation")
    return ProjectionDiskState(index, frozenset(recreated))


def live_projection_complete_readonly(
    state_dir: str | Path, generation: ProjectionGeneration
) -> bool:
    """Check an indexed live generation for display, without repairing prefix modes."""
    if generation.state is not State.LIVE:
        return False
    try:
        *parents, name = canonical_rel_gen_dir(generation).split("/")
        with safeio._projection_parent_fd(Path(state_dir) / "projected", tuple(parents)) as fd:
            _verify_generation_tree(fd, name, generation)
    except (OSError, ShebaError, ValueError, RecursionError):
        return False
    return True


def _expand_home(raw: str, home: str | None) -> Path:
    if home and (raw == "~" or raw.startswith("~/")):
        return Path(home) / raw[2:] if raw.startswith("~/") else Path(home)
    return Path(raw)


def _destination_overlap_roots(
    config: LoadedConfig | None, env: Mapping[str, str] | None
) -> tuple[Path, ...]:
    roots: list[Path] = []
    home = env.get("HOME") if env is not None else None
    if config is not None:
        for item in (*config.skills.values(), *config.rules.values()):
            path = getattr(item, "path", None)
            if not path:
                continue
            if path.startswith("/"):
                roots.append(Path(path))
            elif item.asset_root:
                roots.append(Path(item.asset_root) / path)
        for mcp in config.mcps.values():
            if not mcp.command:
                continue
            if mcp.command.startswith("/"):
                roots.append(Path(mcp.command))
            elif mcp.asset_root:
                roots.append(Path(mcp.asset_root) / mcp.command)
        machine = config.machine_config
        if machine is not None:
            for host_cfg in machine.hosts.values():
                for candidate in (
                    host_cfg.agent_dir,
                    host_cfg.codex_home,
                    host_cfg.root_dir,
                    host_cfg.public_root_dir,
                ):
                    if candidate:
                        roots.append(_expand_home(candidate, home))
        for instance in config.instances.values():
            if instance.root_dir:
                roots.append(_expand_home(instance.root_dir, home))
    if env is not None:
        if home:
            home_path = Path(home)
            roots.extend((home_path / ".pi", home_path / ".codex", home_path / ".gemini"))
        for var in ("PI_CODING_AGENT_DIR", "CODEX_HOME"):
            value = env.get(var)
            if value:
                roots.append(_expand_home(value, home))
    return tuple(roots)


def guard_projection_destination(
    state_dir: str | Path,
    *,
    config: LoadedConfig | None = None,
    env: Mapping[str, str] | None = None,
) -> None:
    """Reject a projection destination inside Git, declared source trees, or native roots."""
    projected = Path(state_dir) / "projected"
    if safeio.is_inside_any_git_worktree(projected):
        raise ConflictOrDeniedError(
            "projection destination lies inside a Git worktree",
            code="projection_destination_inside_git_worktree",
        )
    forbidden = _destination_overlap_roots(config, env)
    if not forbidden:
        return
    projected_parts = (
        Path(os.path.abspath(projected)).parts,
        Path(safeio.realpath_preserving_io(projected)).parts,
    )
    for root in forbidden:
        root_parts = (
            Path(os.path.abspath(root)).parts,
            Path(safeio.realpath_preserving_io(root)).parts,
        )
        if any(
            safeio.path_parts_overlap(proj, candidate)
            for proj in projected_parts
            for candidate in root_parts
        ):
            raise ConflictOrDeniedError(
                "projection destination overlaps a declared source tree or native host root",
                code="projection_destination_overlap",
            )


def host_writable_native(
    capability: HostAdapterCapability,
    host_version: str,
    entry_mode: str,
    *,
    effective_uid_fn: Callable[[], int] = os.geteuid,
) -> bool:
    """Treat unverified discovery trees and execution as root as host-writable."""
    return (
        effective_uid_fn() == 0
        or capability.discovery_tree_read_only.get((host_version, entry_mode)) is not True
    )


def build_projection_generation(
    *,
    host: HostId,
    host_version: str,
    entry_mode: str,
    renderer_format_version: int,
    profile_name: str | None,
    scope_dir: str | Path,
    items: Sequence[ProjectionItemRecord],
    host_writable_native: bool,
    identity: WorktreeIdentity | None = None,
    generation_id: str | None = None,
) -> ProjectionGeneration:
    """Bind the selection and final generation path before calling the pure renderer."""
    if entry_mode not in HOST_ENTRY_MODES[host]:
        raise ConflictOrDeniedError(
            "projection entry mode is unverified", code="resource_projection_unverified"
        )
    kind = ProjectionNamespaceKind.WORKTREE
    scope_key = worktree_key(scope_dir)
    namespace = f"w-{scope_key[3:]}"
    clone_id = common_dir = dev = ino = None
    if REUSED_DAEMON_ENTRY_MODES.get(host) == entry_mode:
        kind, namespace, scope_key = ProjectionNamespaceKind.PUBLIC, "public", None
    elif any(
        item.visibility is Visibility.GRANTED_PROJECTS or item.required_scopes for item in items
    ):
        if identity is None or not identity.reverse_gitdir_valid or identity.clone_id is None:
            raise ConflictOrDeniedError(
                "projection requires a verified clone grant", code="grant_required:resource"
            )
        kind = ProjectionNamespaceKind.GRANT
        scope_key = worktree_key(identity.worktree_root)
        clone_id = identity.clone_id
        common_dir = safeio.path_to_utf8_surrogateescape(identity.common_dir_realpath)
        dev, ino = identity.common_dir_dev, identity.common_dir_ino
        namespace = _grant_namespace(clone_id, common_dir, dev, ino)

    profile = profile_key(profile_name)
    generation = ProjectionGeneration(
        generation=generation_id if generation_id is not None else f"gen_{token_hex(16)}",
        namespace_kind=kind,
        namespace_dir=namespace,
        clone_id=clone_id,
        common_dir_realpath=common_dir,
        common_dir_dev=dev,
        common_dir_ino=ino,
        worktree_key=scope_key,
        host=host,
        host_version=host_version,
        entry_mode=entry_mode,
        renderer_format_version=renderer_format_version,
        profile_key=profile,
        selection_digest=selection_digest(host, profile, kind, items),
        host_writable_native=host_writable_native,
        state=State.PREPARING,
        pending_narrow=None,
        items=tuple(items),
        outputs=(),
    )
    _verify_namespace(generation)
    return generation


def mcp_credential_requirement(item: McpResource, config: LoadedConfig) -> tuple[bool, str | None]:
    """Return whether the MCP requires a credential and its configured environment name."""
    binding_id = item.id if item.env_var is not None else item.env_ref
    binding = config.mcp_env.get(binding_id) if binding_id is not None else None
    if binding_id is not None and binding is None:
        raise ConflictOrDeniedError(
            "MCP credential binding is unavailable", code="resource_projection_unverified"
        )
    credential = binding.env_var if binding is not None else None
    provider = config.providers.get(item.endpoint_ref)
    if item.transport is not McpTransport.STDIO and provider and provider.auth_kind == "api-key":
        return True, provider.env_var
    return binding is not None, credential


def _mcp_render_input(item: McpResource, config: LoadedConfig) -> dict[str, object]:
    _, credential = mcp_credential_requirement(item, config)
    if item.transport is McpTransport.STDIO:
        if item.command is None or (not os.path.isabs(item.command) and item.asset_root is None):
            raise PathError("stdio MCP command has no authorized root")
        command_path = Path(item.asset_root or "/") / item.command
        safeio.reject_protected_path(command_path)
        command = safeio.realpath_preserving_io(command_path)
        safeio.reject_protected_path(command)
        if not os.path.isabs(item.command) and not Path(command).is_relative_to(
            safeio.realpath_preserving_io(item.asset_root)
        ):
            raise PathError("stdio MCP command escapes its asset root")
        if not safeio.is_executable_file(command):
            raise MissingBindingError("stdio MCP command is not executable")
        return {
            "args": list(item.args),
            "command": safeio.path_to_utf8_surrogateescape(command),
            "credential_env_var": credential,
            "transport": item.transport.value,
        }
    provider = config.providers.get(item.endpoint_ref)
    if provider is None or provider.base_url is None:
        raise ConflictOrDeniedError(
            "MCP endpoint binding is unavailable", code="resource_projection_unverified"
        )
    return {
        "allowed_origins": sorted(set(provider.allowed_origins)),
        "auth_kind": provider.auth_kind,
        "base_url": provider.base_url,
        "credential_env_var": credential,
        "protocol": provider.protocol,
        "transport": item.transport.value,
    }


def collect_projection_input(
    item: ResourceDeclaration,
    config: LoadedConfig,
    required_scopes: Iterable[str],
    *,
    item_key: str | None = None,
    defer_missing_provider_env: bool = False,
) -> ResourceRenderInput:
    """Collect one Phase 2-authorized declaration for a renderer."""
    key = item_key if item_key is not None else f"it_{token_hex(8)}"
    prefix = f"items/{key}"
    outputs = ()
    mcp = None
    if isinstance(item, SkillResource):
        skill = collect_skill(item)
        digest = skill.tree_sha256
        outputs = tuple(
            ResourceRenderOutput(
                f"{prefix}/{entry.relpath}", entry.content, (key,), entry.exec_bits
            )
            for entry in skill.entries
        )
    elif isinstance(item, RuleResource):
        data = collect_rule(item)
        digest = sha256_bytes(data)
        outputs = (ResourceRenderOutput(f"{prefix}/RULE.md", data, (key,)),)
    elif isinstance(item, McpResource):
        mcp = _mcp_render_input(item, config)
        if (
            not defer_missing_provider_env
            and mcp.get("auth_kind") == "api-key"
            and mcp["credential_env_var"] is None
        ):
            raise MissingBindingError(
                "MCP endpoint requires a provider environment variable", code="missing_env_var"
            )
        digest = mcp_content_digest(mcp)
    else:
        raise InvalidInputError("invalid resource projection declaration")
    record = ProjectionItemRecord(
        key,
        item.kind,
        item.id,
        item.source_layer,
        item.visibility,
        tuple(sorted(set(required_scopes))),
        digest,
    )
    return ResourceRenderInput(record, outputs, mcp)


def collect_projection_inputs(
    config: LoadedConfig,
    resolution: EffectiveResolution,
    *,
    item_keys: Mapping[tuple[ResourceKind, str], str] | None = None,
    defer_missing_provider_env: bool = False,
) -> tuple[ResourceRenderInput, ...]:
    """Collect the active resource set of an allowed launch resolution."""
    if resolution.authorization_verdict != "allowed":
        raise ConflictOrDeniedError(
            "resource projection was denied", code="resource_projection_denied"
        )
    return tuple(
        collect_projection_input(
            item,
            config,
            resolution.required_private_scopes[item.kind, item.id],
            item_key=item_keys.get((item.kind, item.id)) if item_keys is not None else None,
            defer_missing_provider_env=defer_missing_provider_env,
        )
        for item in (
            *resolution.skills_enabled,
            *resolution.mcps_enabled,
            *resolution.rules_enabled,
        )
    )


def _render_output_records(
    outputs: Iterable[ResourceRenderOutput],
    subtree: str,
) -> tuple[ProjectionOutputRecord, ...]:
    records = []
    for out in outputs:
        _require(
            isinstance(out, ResourceRenderOutput)
            and isinstance(out.content, bytes)
            and type(out.exec_bits) is int
            and out.exec_bits in (0, 0o100)
            and isinstance(out.contributors, tuple)
            and len(out.content) <= safeio.MAX_DATA_FILE_BYTES,
            "invalid_projection_render_output",
        )
        _require(_output_parts(out.relative_path)[0] == subtree, "invalid_projection_render_output")
        records.append(
            ProjectionOutputRecord(out.relative_path, out.contributors, sha256_bytes(out.content))
        )
    return tuple(records)


def _admit_publication(
    index: ProjectionIndex, generation: ProjectionGeneration, *, live_size: int | None = None
) -> None:
    if live_size is None:
        live_size = len(serialize_projection_index(index))
    if live_size > MAX_PROJECTION_INDEX_PUBLISH_BYTES or (
        generation.host_writable_native
        and _writable_slots(index) > MAX_RETIRED_WRITABLE_GENERATIONS
    ):
        raise _publication_capacity_error()
    # Budget the longest possible key partition and every path for each read-only generation.
    worst_case = replace(
        index,
        generations=tuple(
            gen
            if gen.host_writable_native
            else replace(
                gen,
                state=State.NARROWING,
                pending_narrow=PendingNarrowIntent(
                    (),
                    tuple(item.item_key for item in gen.items),
                    tuple(out.relative_path for out in gen.outputs),
                ),
            )
            for gen in index.generations
        ),
    )
    if effective_retirement_bytes(worst_case) > MAX_PROJECTION_INDEX_WORST_CASE_BYTES:
        raise _publication_capacity_error()


def _publication_capacity_error() -> ConflictOrDeniedError:
    return ConflictOrDeniedError(
        "projection index capacity reached", code="projection_index_capacity_reached"
    )


@contextmanager
def _create_projection_profile(projected_root: Path, parents: tuple[str, ...]) -> Iterator[int]:
    with (
        safeio._directory_fd(projected_root, required_mode=0o700, create_root=True) as root_fd,
        ExitStack() as stack,
    ):
        fd = root_fd
        for name in parents:
            if not _exists_at(fd, name):
                try:
                    _set_directory_mode(fd, 0o700)
                    os.mkdir(name, 0o700, dir_fd=fd)
                    safeio._fsync_directory(fd)
                finally:
                    if fd != root_fd:
                        _set_directory_mode(fd, 0o500)
            fd = stack.enter_context(_owned_dir(fd, name))
            stack.callback(_set_directory_mode, fd, 0o500)
        _set_directory_mode(fd, 0o700)
        yield fd


def _materialize_tree(
    root_fd: int,
    outputs: Iterable[ResourceRenderOutput],
    *,
    writable: bool,
    strip_prefix: str = "",
) -> None:
    by_path = {
        safeio.path_from_utf8_surrogateescape(out.relative_path.removeprefix(strip_prefix)): out
        for out in outputs
    }

    def write_dir(fd: int, tree: _OutputTree, prefix: str) -> None:
        for name, child in tree.items():
            path = f"{prefix}{name}"
            if child is None:
                out = by_path[path]
                entry = SkillFileEntry(path, out.content, out.exec_bits, "", False)
                mode = materialized_file_mode(entry, host_writable_native=writable)
                with safeio._staged_file(fd, name, out.content, mode):
                    pass
            else:
                os.mkdir(name, 0o700, dir_fd=fd)
                with _owned_dir(fd, name, (0o700,)) as child_fd:
                    write_dir(child_fd, child, f"{path}/")
        if not writable:
            _set_directory_mode(fd, 0o500)
        safeio._fsync_directory(fd)

    write_dir(root_fd, _output_tree(by_path), "")


def _sweep_profiles(
    root: Path,
    index: ProjectionIndex,
    planned: Mapping[str, ProjectionGeneration],
    observed_tombstones: set[str],
    *,
    touched_profiles: Iterable[str] = (),
) -> None:
    tombstones_by_profile: dict[str, set[str]] = defaultdict(set)
    planned_by_profile: dict[str, set[str]] = defaultdict(set)
    for path in index.retired_writable_generations:
        profile, _, name = path.rpartition("/")
        tombstones_by_profile[profile].add(name)
    for path in planned:
        profile, _, name = path.rpartition("/")
        planned_by_profile[profile].add(name)
    profiles = (
        set(touched_profiles)
        | planned_by_profile.keys()
        | {path.rpartition("/")[0] for path in observed_tombstones}
    )

    def remove_batch(fd: int, profile: str, names: Collection[str], tombstones: set[str]) -> None:
        for name in sorted(names):
            path = f"{profile}/{name}"
            try:
                gen = planned.get(path)
                if name in tombstones:
                    observed_tombstones.add(path)
                    with suppress(FileNotFoundError):
                        _verify_tombstone(fd, name)
                        safeio.safe_remove_owned_projection_tree(
                            root, path, retired_tombstones=index.retired_writable_generations
                        )
                else:
                    safeio.safe_remove_owned_projection_tree(root, path, generation=gen)
            except safeio.ActiveHostWriterContentionError:
                # Continue Pass 0 (or this retry) for the other siblings.
                pass
        _set_directory_mode(fd, 0o500)

    with _projection_tree_errors():
        for profile in sorted(profiles):
            with (
                suppress(FileNotFoundError),
                safeio._projection_parent_fd(root, tuple(profile.split("/"))) as fd,
            ):
                tombstones = tombstones_by_profile[profile]
                targets = tombstones | planned_by_profile[profile]
                initial = planned_by_profile[profile] | {
                    name for name in tombstones if f"{profile}/{name}" in observed_tombstones
                }
                removed_any = bool(initial)
                remove_batch(fd, profile, initial, tombstones)
                for retries in range(4):
                    with os.scandir(fd) as entries:
                        present = {entry.name for entry in entries if entry.name in targets}
                    if not present:
                        if removed_any:
                            safeio._fsync_directory(fd, strict=True)
                        break
                    if retries == 3:
                        raise safeio.ActiveHostWriterContentionError()
                    removed_any = True
                    remove_batch(fd, profile, present, tombstones)


def publish_projection_locked(
    state_dir: str | Path,
    generation: ProjectionGeneration,
    plan: ResourceRenderPlan,
    *,
    effective_uid_fn: Callable[[], int] = os.geteuid,
    config: LoadedConfig | None = None,
    env: Mapping[str, str] | None = None,
    index_parse_reuse: _ProjectionIndexParseReuse | None = None,
) -> ProjectionGeneration:
    """Publish an authorized render plan under state.lock after caller reconciliation."""
    guard_projection_destination(state_dir, config=config, env=env)
    disk = verify_projection_index_locked(state_dir, _reuse_parse=index_parse_reuse)
    index = disk.index
    _require(
        all(gen.state is State.LIVE for gen in index.generations),
        "projection_reconciliation_required",
    )
    if generation.host_writable_native and effective_uid_fn() == 0:
        raise ConflictOrDeniedError(
            "root execution is unsupported for writable projections",
            code="root_execution_unsupported_for_writable_projection",
        )
    outputs = (
        *_render_output_records(plan.item_outputs, "items"),
        *_render_output_records(plan.native_outputs, "native"),
    )
    gen = replace(generation, outputs=outputs, state=State.LIVE, pending_narrow=None)
    prospective = replace(index, generations=(*index.generations, gen))
    # Split at the closing generations bracket. Quoted JSON strings cannot contain this
    # structural delimiter. Both writes copy the exact canonical old records and metadata.
    prefix, delimiter, tail = serialize_projection_index(index).rpartition(
        b'],"retired_writable_generations":'
    )
    _require(bool(delimiter))
    if index.generations:
        prefix += b","
    suffix = delimiter + tail
    live_record = _encode_projection_json(gen)
    _admit_publication(prospective, gen, live_size=len(prefix) + len(live_record) + len(suffix))
    projected = Path(state_dir) / "projected"
    observed = set(disk.recreated_tombstones)
    if observed:
        _sweep_profiles(projected, index, {}, observed)

    relpath = canonical_rel_gen_dir(gen)
    *parents, name = relpath.split("/")
    staging = f"{name}.staging"
    preparing = replace(gen, state=State.PREPARING)
    _save_publication_append_locked(
        state_dir, index, prefix, _encode_projection_json(preparing), suffix
    )
    with (
        _projection_tree_errors(),
        safeio.scoped_private_umask(),
        _create_projection_profile(projected, tuple(parents)) as prof_fd,
    ):
        os.mkdir(staging, 0o700, dir_fd=prof_fd)
        with _owned_dir(prof_fd, staging, (0o700,)) as staging_fd:
            _materialize_tree(
                staging_fd,
                (*plan.item_outputs, *plan.native_outputs),
                writable=gen.host_writable_native,
            )
        _require(not _exists_at(prof_fd, name), "unexpected_projection_generation")
        os.rename(staging, name, src_dir_fd=prof_fd, dst_dir_fd=prof_fd)
        safeio._fsync_directory(prof_fd)

    _sweep_profiles(projected, prospective, {}, observed, touched_profiles=("/".join(parents),))
    _save_publication_append_locked(state_dir, index, prefix, live_record, suffix)
    return gen


def _dispose_generations(
    state_dir: str | Path,
    index: ProjectionIndex,
    generations: Sequence[ProjectionGeneration],
    observed_tombstones: set[str],
) -> ProjectionIndex:
    planned = {}
    tombstones = set(index.retired_writable_generations)
    disposed = {gen.generation for gen in generations}
    for gen in generations:
        path = canonical_rel_gen_dir(gen)
        planned[path] = gen
        if gen.state is State.PREPARING:
            planned[f"{path}.staging"] = gen
        elif gen.host_writable_native:
            tombstones.add(path)
    _sweep_profiles(Path(state_dir) / "projected", index, planned, observed_tombstones)
    if not generations:
        return index
    result = replace(
        index,
        generations=tuple(gen for gen in index.generations if gen.generation not in disposed),
        retired_writable_generations=tuple(sorted(tombstones)),
    )
    save_projection_index_locked(state_dir, result)
    return result


def _replace_generations(
    index: ProjectionIndex, replacements: Mapping[str, ProjectionGeneration]
) -> ProjectionIndex:
    return replace(
        index,
        generations=tuple(replacements.get(gen.generation, gen) for gen in index.generations),
    )


def _retire_generations_locked(
    state_dir: str | Path,
    index: ProjectionIndex,
    targets: Collection[str],
    observed: set[str],
) -> ProjectionIndex:
    retiring = tuple(
        replace(gen, state=State.RETIRING, pending_narrow=None)
        for gen in index.generations
        if gen.state is State.RETIRING or gen.generation in targets
    )
    if retiring:
        next_index = _replace_generations(index, {gen.generation: gen for gen in retiring})
        if next_index != index:
            save_projection_index_locked(state_dir, next_index)
        index = next_index
    return _dispose_generations(state_dir, index, retiring, observed)


def retire_projection_locked(state_dir: str | Path, generation_id: str) -> ProjectionIndex:
    """Clean up a failed host handoff, preserving a replayable retiring intent on errors."""
    disk = verify_projection_index_locked(state_dir)
    observed = set(disk.recreated_tombstones)
    preparing = tuple(gen for gen in disk.index.generations if gen.state is State.PREPARING)
    index = _dispose_generations(state_dir, disk.index, preparing, observed)
    return _retire_generations_locked(state_dir, index, {generation_id}, observed)


@dataclass(frozen=True)
class RetainedProjectionRenderer:
    """Lock-time host observation and original worktree context for a retained-item replay."""

    adapter: HostAdapter
    observed_version: str
    config: LoadedConfig | None = None
    effective_cwd: str | None = None


def observe_retained_renderer(
    generation: ProjectionGeneration, cwd: str, env: dict[str, str]
) -> RetainedProjectionRenderer | None:
    """Resolve renderer identity without inspecting native discovery or executing the host."""
    from sheba.config import load_config
    from sheba.hosts import get_adapter
    from sheba.shim_state import (
        _denied_machine_instance_roots,
        read_host_package_version,
        resolve_trusted_host_binary,
    )

    adapter = get_adapter(generation.host)
    if not adapter.capability().discovery_tree_read_only.get(
        (generation.host_version, generation.entry_mode)
    ):
        return None
    identity = resolve_worktree_identity(cwd)
    config = load_config(cwd, env, worktree_root=identity.worktree_root if identity else None)
    machine = config.machine_config if config is not None else None
    binary = resolve_trusted_host_binary(generation.host, adapter.binary_name, cwd, env, machine)
    observed = read_host_package_version(
        generation.host,
        binary,
        denied_roots=_denied_machine_instance_roots(machine, authorized_instance=None),
    )
    if observed is None:
        return None
    return RetainedProjectionRenderer(adapter, observed, config, cwd)


@dataclass(frozen=True)
class ProjectionPruning:
    """Selection for sync's scoped pruning, computed from inputs read under state.lock."""

    host: HostId
    scope_dir: str
    profile_name: str | None
    config: LoadedConfig | None
    worktree_selection: tuple[str, str] | None = None  # (namespace_dir, selection_digest)
    surface_selections: frozenset[tuple[str, str, str]] | None = None


@dataclass(frozen=True)
class ProjectionReconciliation:
    """Reconciled index and counts. removed_items counts items removed by in-place rewrites."""

    index: ProjectionIndex
    removed_generations: int = 0
    rewritten_generations: int = 0
    removed_items: int = 0
    pruned_tombstones: int = 0


def projection_reconciliation_counts(
    result: ProjectionReconciliation | None,
) -> dict[str, int]:
    return {
        field: getattr(result, field, 0)
        for field in (
            "removed_generations",
            "rewritten_generations",
            "removed_items",
            "pruned_tombstones",
        )
    }


def _bound_grant(
    generation: ProjectionGeneration, grants: Mapping[str, CloneGrant]
) -> CloneGrant | None:
    if generation.clone_id is None:
        return None
    grant = grants.get(generation.clone_id)
    if grant is None or grant.clone_id != generation.clone_id:
        return None

    # Reconstruct the binding recorded at verified publication. The truncated g- prefix
    # is only a lookup path and never authorizes a generation.
    recorded = WorktreeIdentity(
        worktree_root="",
        is_linked_worktree=False,
        common_dir_realpath=safeio.path_from_utf8_surrogateescape(generation.common_dir_realpath),
        common_dir_dev=generation.common_dir_dev,
        common_dir_ino=generation.common_dir_ino,
        reverse_gitdir_valid=True,
    )
    if identity_matches_record(
        recorded, grant.common_dir_realpath, grant.common_dir_dev, grant.common_dir_ino
    ):
        return grant
    return None


def authorized_projection_items(
    generation: ProjectionGeneration, grants: Mapping[str, CloneGrant]
) -> tuple[ProjectionItemRecord, ...]:
    """Check the full recorded clone binding and exact current per-item scopes."""
    from sheba.policy import grant_covers_scope

    if generation.namespace_kind is not ProjectionNamespaceKind.GRANT:
        return generation.items
    grant = _bound_grant(generation, grants)
    if grant is None:
        return ()
    return tuple(
        item
        for item in generation.items
        if all(grant_covers_scope(grant, scope) for scope in item.required_scopes)
    )


def _retained_native_resolution(
    context: RetainedProjectionRenderer,
    generation: ProjectionGeneration,
) -> EffectiveResolution:
    from sheba.policy import resolve_effective

    config, cwd = context.config, context.effective_cwd
    _require(config is not None and cwd is not None, "missing_retained_projection_context")
    identity = resolve_worktree_identity(cwd)
    _require(
        identity is not None
        and identity_matches_record(
            identity,
            safeio.path_from_utf8_surrogateescape(generation.common_dir_realpath),
            generation.common_dir_dev,
            generation.common_dir_ino,
        )
        and worktree_key(identity.worktree_root) == generation.worktree_key,
        "retained_projection_identity_mismatch",
    )
    profile = next(
        (
            name
            for name, prof in config.profiles.items()
            if prof.host is generation.host and profile_key(name) == generation.profile_key
        ),
        None,
    )
    # A read of the current Phase 2 resolution can report a withdrawn item as denied.
    # The enabled resource tuples still contain only individually authorized bindings.
    resolution = resolve_effective(
        config,
        effective_cwd=cwd,
        env={},
        host=generation.host,
        cli_profile=profile,
        raise_on_denied=False,
    )
    _require(
        resolution.grant is not None
        and _bound_grant(generation, {resolution.grant.clone_id: resolution.grant}) is not None
        and profile_key(resolution.profile.name if resolution.profile is not None else None)
        == generation.profile_key,
        "retained_projection_identity_mismatch",
    )
    return resolution


def _verify_retained_inputs(
    projected: Path,
    generation: ProjectionGeneration,
    retained: tuple[ProjectionItemRecord, ...],
    context: RetainedProjectionRenderer,
) -> tuple[ResourceRenderInput, ...]:
    gen_path = canonical_rel_gen_dir(generation)
    payloads: dict[str, list[ProjectionOutputRecord]] = defaultdict(list)
    for out in generation.outputs:
        if out.relative_path.startswith("items/"):
            payloads[out.contributors[0]].append(out)

    active_bindings: dict[tuple[ResourceKind, str], ResourceDeclaration] | None = None
    inputs = []
    for item in retained:
        expected = payloads[item.item_key]
        item_path = f"items/{item.item_key}"
        if expected and item.kind is ResourceKind.SKILL:
            snapshot = collect_skill(
                SkillResource(
                    id=item.id,
                    source_layer=item.source_layer,
                    asset_root=str(projected),
                    visibility=item.visibility,
                    path=f"{gen_path}/{item_path}",
                )
            )
            _require(snapshot.tree_sha256 == item.content_digest, "retained_item_digest_mismatch")
            files = tuple(
                ResourceRenderOutput(
                    f"{item_path}/{entry.relpath}", entry.content, (item.item_key,), entry.exec_bits
                )
                for entry in snapshot.entries
            )
            verified = ResourceRenderInput(item, files)
        else:
            files = []
            for out in expected:
                path = safeio.path_from_utf8_surrogateescape(f"{gen_path}/{out.relative_path}")
                data, info = safeio.safe_read_bytes(projected, path, require_owner=True)
                _check_owned_file(info, _READ_ONLY_FILES)
                files.append(
                    ResourceRenderOutput(
                        out.relative_path, data, out.contributors, info.st_mode & 0o100
                    )
                )
            if files and item.kind is ResourceKind.RULE:
                for file in files:
                    file.content.decode("utf-8")
                    _require(
                        sha256_bytes(file.content) == item.content_digest,
                        "retained_item_digest_mismatch",
                    )
                verified = ResourceRenderInput(item, tuple(files))
            else:
                if active_bindings is None:
                    resolution = _retained_native_resolution(context, generation)
                    active_bindings = {
                        (binding.kind, binding.id): binding
                        for binding in (
                            *resolution.skills_enabled,
                            *resolution.rules_enabled,
                            *resolution.mcps_enabled,
                        )
                    }
                key = (item.kind, item.id)
                _require(key in active_bindings, "retained_resource_not_authorized")
                verified = collect_projection_input(
                    active_bindings[key],
                    context.config,
                    resolution.required_private_scopes[key],
                    item_key=item.item_key,
                )
                _require(verified.item == item, "retained_item_digest_mismatch")
                if expected:
                    verified = replace(verified, files=tuple(files))

        if expected:
            _require(
                {out.relative_path: out.sha256 for out in expected}
                == {out.relative_path: sha256_bytes(out.content) for out in verified.files},
                "retained_output_digest_mismatch",
            )
        inputs.append(verified)
    return tuple(inputs)


def _plan_narrowing(
    projected: Path,
    index: ProjectionIndex,
    gen: ProjectionGeneration,
    retained: tuple[ProjectionItemRecord, ...],
    context: RetainedProjectionRenderer,
) -> tuple[
    ProjectionGeneration, ProjectionIndex, ProjectionIndex, tuple[ResourceRenderOutput, ...]
]:
    cap = context.adapter.capability()
    _require(
        isinstance(cap, HostAdapterCapability)
        and cap.host is gen.host
        and context.adapter.host_id is gen.host
        and context.observed_version == gen.host_version
        and cap.discovery_tree_read_only.get((gen.host_version, gen.entry_mode)) is True
        and cap.renderer_format_version == gen.renderer_format_version,
        "retained_renderer_mismatch",
    )
    retained_inputs = _verify_retained_inputs(projected, gen, retained, context)
    plan = context.adapter.render_retained_projection(
        gen, str(projected / canonical_rel_gen_dir(gen)), retained_inputs
    )
    _require(isinstance(plan, ResourceRenderPlan), "invalid_retained_renderer_layout")
    native = _render_output_records(plan.native_outputs, "native")
    native_paths = {out.relative_path for out in native}
    retained_keys = tuple(item.item_key for item in retained)
    key_set = set(retained_keys)
    _require(
        len(native_paths) == len(native)
        and native_paths
        <= {out.relative_path for out in gen.outputs if out.relative_path.startswith("native/")}
        and all(
            out.contributors
            and len(out.contributors) == len(set(out.contributors))
            and key_set.issuperset(out.contributors)
            for out in native
        ),
        "invalid_retained_renderer_layout",
    )
    removed_keys = tuple(item.item_key for item in gen.items if item.item_key not in key_set)
    pending = gen.pending_narrow
    if pending is None or set(pending.retained_item_keys) != key_set:
        pending = PendingNarrowIntent(
            retained_keys, removed_keys, _affected_outputs(gen.outputs, set(removed_keys))
        )
    narrowing = replace(gen, state=State.NARROWING, pending_narrow=pending)
    final = replace(
        gen,
        state=State.LIVE,
        pending_narrow=None,
        items=retained,
        outputs=(
            *(
                out
                for out in gen.outputs
                if out.relative_path.startswith("items/") and out.contributors[0] in key_set
            ),
            *native,
        ),
        selection_digest=selection_digest(gen.host, gen.profile_key, gen.namespace_kind, retained),
    )
    intent_index = _replace_generations(index, {gen.generation: narrowing})
    final_index = _replace_generations(index, {gen.generation: final})
    _require(
        effective_retirement_bytes(intent_index) <= safeio.MAX_DATA_FILE_BYTES
        and effective_retirement_bytes(final_index) <= safeio.MAX_DATA_FILE_BYTES,
        "projection_retirement_budget",
    )
    return narrowing, intent_index, final_index, plan.native_outputs


def _apply_narrowing(
    projected: Path, gen: ProjectionGeneration, outputs: tuple[ResourceRenderOutput, ...]
) -> None:
    pending = gen.pending_narrow
    removed = set(pending.removed_item_keys)
    keep_items = any(
        out.relative_path.startswith("items/") and out.contributors[0] not in removed
        for out in gen.outputs
    )
    with (
        _projection_tree_errors(),
        safeio.scoped_private_umask(),
        safeio._projection_parent_fd(projected, tuple(canonical_rel_gen_dir(gen).split("/"))) as fd,
    ):
        _set_directory_mode(fd, 0o700)
        try:
            safeio.safe_remove_owned_projection_subtree(projected, gen, "native.narrowing")
            if outputs:
                os.mkdir("native.narrowing", 0o700, dir_fd=fd)
                with _owned_dir(fd, "native.narrowing", (0o700,)) as staging_fd:
                    _materialize_tree(staging_fd, outputs, writable=False, strip_prefix="native/")
            safeio.safe_remove_owned_projection_subtree(projected, gen, "native")
            if outputs:
                os.rename("native.narrowing", "native", src_dir_fd=fd, dst_dir_fd=fd)

            for key in pending.removed_item_keys:
                safeio.safe_remove_owned_projection_subtree(projected, gen, f"items/{key}")
            if keep_items:
                with _owned_dir(fd, "items") as items_fd:
                    _set_directory_mode(items_fd, 0o500)
                    safeio._fsync_directory(items_fd)
            elif _exists_at(fd, "items"):
                os.rmdir("items", dir_fd=fd)
            _require(not _exists_at(fd, "native.narrowing"), "unexpected_projection_subtree")
        finally:
            _set_directory_mode(fd, 0o500)
            safeio._fsync_directory(fd)


def _try_narrowing(
    state_dir: str | Path,
    index: ProjectionIndex,
    gen: ProjectionGeneration,
    retained: tuple[ProjectionItemRecord, ...],
    renderer_for_generation: Callable[[ProjectionGeneration], RetainedProjectionRenderer | None],
) -> tuple[ProjectionIndex, bool]:
    projected = Path(state_dir) / "projected"
    try:
        guard_projection_destination(state_dir)
        context = renderer_for_generation(gen)
        _require(
            isinstance(context, RetainedProjectionRenderer),
            "unverified_retained_projection_renderer",
        )
        narrowing, intent_index, final_index, outputs = _plan_narrowing(
            projected, index, gen, retained, context
        )
        guard_projection_destination(state_dir)
    except (ShebaError, OSError, TypeError, ValueError, RecursionError):
        return index, False

    if intent_index != index:
        save_projection_index_locked(state_dir, intent_index)
    try:
        guard_projection_destination(state_dir)
    except (ShebaError, OSError):
        return intent_index, False
    _apply_narrowing(projected, narrowing, outputs)
    save_projection_index_locked(state_dir, final_index)
    return final_index, True


def _public_daemon_resolution(
    config: LoadedConfig | None, host: HostId, profile_name: str | None, effective_cwd: str
) -> EffectiveResolution | None:
    from sheba.policy import resolve_effective
    from sheba.surfaces import daemon_surface_context

    if config is None or host not in REUSED_DAEMON_ENTRY_MODES:
        return None
    global_machine = replace(
        config,
        project_config=None,
        skills={
            name: item
            for name, item in config.skills.items()
            if item.source_layer is not SourceLayer.PROJECT
        },
        rules={
            name: item
            for name, item in config.rules.items()
            if item.source_layer is not SourceLayer.PROJECT
        },
    )
    try:
        resolution = resolve_effective(
            global_machine,
            effective_cwd=effective_cwd,
            env={},
            host=host,
            subcommand=REUSED_DAEMON_ENTRY_MODES[host],
            cli_profile=profile_name,
            surface_context=daemon_surface_context(host),
        )
    except (ConflictOrDeniedError, MissingBindingError):
        return None
    if any(decision.action == "blocked" for decision in resolution.surface_decisions) or not (
        resolution.skills_enabled or resolution.mcps_enabled or resolution.rules_enabled
    ):
        return None
    return resolution


def has_active_public_daemon_projection(
    config: LoadedConfig | None, host: HostId, profile_name: str | None, effective_cwd: str
) -> bool:
    """Check the same non-empty public-only daemon closure for any profile, including default."""
    return _public_daemon_resolution(config, host, profile_name, effective_cwd) is not None


def _superseded(index: ProjectionIndex, pruning: ProjectionPruning, retiring: set[str]) -> set[str]:
    host, config = pruning.host, pruning.config
    scope = worktree_key(pruning.scope_dir)
    selected_profile = profile_key(pruning.profile_name)
    profiles = {
        profile_key(name): name
        for name, profile in (config.profiles.items() if config is not None else ())
        if profile.host is host
    }
    profiles["prof-default"] = None
    active_public_digest = None
    public_eligible = set()
    if any(
        gen.host is host and gen.namespace_kind is ProjectionNamespaceKind.PUBLIC
        for gen in index.generations
    ):
        for key, name in profiles.items():
            resolution = _public_daemon_resolution(config, host, name, pruning.scope_dir)
            if resolution is not None:
                public_eligible.add(key)
                if key == selected_profile:
                    items = tuple(
                        collected.item
                        for collected in collect_projection_inputs(config, resolution)
                    )
                    active_public_digest = selection_digest(
                        host, key, ProjectionNamespaceKind.PUBLIC, items
                    )

    kept_public = kept_worktree = False
    kept_surfaces = set()
    targets = set()
    for gen in reversed(index.generations):
        if gen.state is not State.LIVE or gen.host is not host or gen.generation in retiring:
            continue
        if gen.namespace_kind is ProjectionNamespaceKind.PUBLIC:
            if gen.profile_key not in public_eligible:
                targets.add(gen.generation)
            elif gen.profile_key == selected_profile:
                if not kept_public and gen.selection_digest == active_public_digest:
                    kept_public = True
                else:
                    targets.add(gen.generation)
        elif gen.worktree_key == scope:
            if gen.profile_key not in profiles:
                targets.add(gen.generation)
            elif gen.profile_key == selected_profile:
                if pruning.surface_selections is not None:
                    key = (gen.entry_mode, gen.namespace_dir, gen.selection_digest)
                    if key in pruning.surface_selections and key not in kept_surfaces:
                        kept_surfaces.add(key)
                    else:
                        targets.add(gen.generation)
                elif (
                    not kept_worktree
                    and (gen.namespace_dir, gen.selection_digest) == pruning.worktree_selection
                ):
                    kept_worktree = True
                else:
                    targets.add(gen.generation)
    return targets


def _compact_tombstones(
    state_dir: str | Path,
    index: ProjectionIndex,
    original: tuple[str, ...],
    observed: set[str],
) -> ProjectionIndex:
    projected = Path(state_dir) / "projected"
    profiles: dict[str, list[str]] = defaultdict(list)
    for path in original:
        if path not in observed:
            profile, _, name = path.rpartition("/")
            profiles[profile].append(name)
    absent = set()
    newly_observed = set()
    with _projection_tree_errors():
        for profile, names in profiles.items():
            with ExitStack() as stack:
                try:
                    fd = stack.enter_context(
                        safeio._projection_parent_fd(projected, tuple(profile.split("/")))
                    )
                except FileNotFoundError:
                    absent.update(f"{profile}/{name}" for name in names)
                    continue
                _require(_directory_mode(fd) == 0o500, "unsealed_projection_profile")
                for name in names:
                    path = f"{profile}/{name}"
                    if _exists_at(fd, name):
                        newly_observed.add(path)
                    else:
                        absent.add(path)
    if newly_observed:
        _sweep_profiles(projected, index, {}, newly_observed)
        absent.difference_update(newly_observed)
    if not absent:
        return index
    compacted = replace(
        index,
        retired_writable_generations=tuple(
            path for path in index.retired_writable_generations if path not in absent
        ),
    )
    save_projection_index_locked(state_dir, compacted)
    return compacted


def reconcile_projections_locked(
    state_dir: str | Path,
    load_grants: Callable[[], Mapping[str, CloneGrant]],
    *,
    renderer_for_generation: Callable[[ProjectionGeneration], RetainedProjectionRenderer | None]
    | None = None,
    effective_uid_fn: Callable[[], int] = os.geteuid,
    prune_superseded: bool = False,
    pruning: ProjectionPruning | Callable[[], ProjectionPruning] | None = None,
    prune_retired_tombstones: bool = False,
    index_parse_reuse: _ProjectionIndexParseReuse | None = None,
) -> ProjectionReconciliation:
    """Verify and reconcile under the caller's single state.lock.

    load_grants runs after every PREPARING entry has been disposed. Grant callers can
    commit their change and return the updated grant map from that callback.
    """
    if prune_superseded and pruning is None:
        raise ValueError("superseded pruning requires a scoped selection")
    if index_parse_reuse is not None:
        index_parse_reuse._discard()
    disk = verify_projection_index_locked(state_dir, _remember_parse=index_parse_reuse)
    observed = set(disk.recreated_tombstones)
    preparing = tuple(gen for gen in disk.index.generations if gen.state is State.PREPARING)
    index = _dispose_generations(state_dir, disk.index, preparing, observed)
    grants = load_grants()

    retiring = set()
    rewritten = removed_items = 0
    for gen in index.generations:
        if gen.state is State.RETIRING or gen.namespace_kind is not ProjectionNamespaceKind.GRANT:
            continue
        retained = authorized_projection_items(gen, grants)
        if gen.pending_narrow is not None:
            durable_retained = set(gen.pending_narrow.retained_item_keys)
            retained = tuple(item for item in retained if item.item_key in durable_retained)
        elif retained == gen.items:
            continue

        if (
            retained
            and not gen.host_writable_native
            and effective_uid_fn() != 0
            and renderer_for_generation is not None
        ):
            index, completed = _try_narrowing(
                state_dir, index, gen, retained, renderer_for_generation
            )
            if completed:
                rewritten += 1
                removed_items += len(gen.items) - len(retained)
                continue
        retiring.add(gen.generation)

    index = _retire_generations_locked(state_dir, index, retiring, observed)
    if prune_superseded and index.generations:
        selected = pruning() if callable(pruning) else pruning
        superseded = _superseded(index, selected, set())
        if superseded:
            index = _retire_generations_locked(state_dir, index, superseded, observed)

    pruned = 0
    if prune_retired_tombstones:
        previous = len(index.retired_writable_generations)
        index = _compact_tombstones(
            state_dir, index, disk.index.retired_writable_generations, observed
        )
        pruned = previous - len(index.retired_writable_generations)

    if index_parse_reuse is not None and index is not disk.index:
        index_parse_reuse._discard()
    return ProjectionReconciliation(
        index,
        removed_generations=len(disk.index.generations) - len(index.generations),
        rewritten_generations=rewritten,
        removed_items=removed_items,
        pruned_tombstones=pruned,
    )
