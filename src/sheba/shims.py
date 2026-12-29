"""Export managed POSIX launchers and hand off to authorized native hosts."""

from __future__ import annotations

import errno
import json
import os
import stat
from collections.abc import Callable, Collection, Iterator, Sequence
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import asdict, dataclass, replace
from functools import partial
from pathlib import Path
from typing import NoReturn, TypedDict

from sheba.safeio import (
    MAX_DATA_FILE_BYTES,
    PinnedDirectory,
    acquire_state_lock,
    atomic_write_at,
    atomic_write_bytes,
    defer_termination_signals,
    ensure_private_dir,
    has_secret_path_component,
    is_host_env_value_usable,
    is_io_oserror,
    open_pinned_directory,
    open_publish_dir,
    path_from_utf8_surrogateescape,
    path_to_utf8_surrogateescape,
    realpath_preserving_io,
    redact_secret_component,
    reject_protected_path,
    reject_secret_persisted_paths,
    resolve_existing_dir,
    resolve_home_dir,
    resolve_state_dir,
    restore_backup_at,
    restore_unlinked_backup_at,
    safe_read_bytes,
    safe_stat_at,
    sha256_bytes,
    unlink_at,
    unlink_matching_file,
)
from sheba.types import (
    ID_RE,
    RESERVED_DEFAULT_SHIM_NAMES,
    CapabilityState,
    ConflictOrDeniedError,
    EffectiveResolution,
    ExitCode,
    HostId,
    HostInstance,
    HostUnavailableError,
    InvalidInputError,
    LoadedConfig,
    MachineConfig,
    McpResource,
    MissingBindingError,
    PathError,
    ProjectionGeneration,
    ResourceKind,
    ShebaError,
    ShimManifest,
    ShimRecord,
    StateIOError,
    Surface,
    Visibility,
    WorktreeIdentity,
)

_PROBES = frozenset({"--version", "-V", "--help", "-h"})
_DEPTH_VAR = "SHEBA_SHIM_DEPTH"

TYPE_CHECKING = False
if TYPE_CHECKING:
    from sheba.hosts.base import HostAdapter, LaunchProjection, ParsedHostArgs, ResourceRenderPlan
    from sheba.shim_state import inspect_shim_status_readonly as inspect_shim_status_readonly
    from sheba.shim_state import parse_shim_manifest as parse_shim_manifest


def __getattr__(name: str):
    if name in {"inspect_shim_status_readonly", "parse_shim_manifest"}:
        from sheba import shim_state

        return getattr(shim_state, name)
    raise AttributeError(name)


class ExportEntry(TypedDict):
    name: str
    host: str
    profile: str | None
    path: str
    action: str


@dataclass(frozen=True)
class ExportResult:
    bin_dir: str
    dry_run: bool
    entries: list[ExportEntry]
    schema_version: int = 1


@dataclass(frozen=True, kw_only=True)
class _PrunedExportResult(ExportResult):
    pruned: list[str]


def serialize_shim_manifest(manifest: ShimManifest) -> bytes:
    payload = {
        "schema_version": manifest.schema_version,
        "directories": {
            path_to_utf8_surrogateescape(directory): {
                name: asdict(
                    replace(record, sheba_bin=path_to_utf8_surrogateescape(record.sheba_bin))
                )
                for name, record in records.items()
            }
            for directory, records in manifest.directories.items()
        },
    }
    return (json.dumps(payload, sort_keys=True, indent=2) + "\n").encode("utf-8")


def _validate_manifest_persisted_paths(manifest: ShimManifest) -> None:
    from sheba.shim_state import is_credential_shaped_shim_name

    for directory, records in manifest.directories.items():
        if has_secret_path_component(directory) or any(
            has_secret_path_component(path)
            for name, record in records.items()
            for path in (name, record.name, record.sheba_bin)
        ):
            raise InvalidInputError(
                "persisted shim manifest cannot contain credential-shaped path components",
                code="invalid_persisted_path",
            )
        if any(
            record.profile is not None
            and is_credential_shaped_shim_name(record.profile, record.host)
            for record in records.values()
        ):
            raise InvalidInputError(
                "persisted shim manifest cannot contain credential-shaped profile names",
                code="invalid_persisted_path",
            )


def _export_manifest_payload(
    manifest: ShimManifest,
    dir_key: str,
    records: dict[str, ShimRecord],
    *,
    prune: bool,
    retire_empty: bool = False,
) -> bytes:
    updated = records if prune else manifest.directories.get(dir_key, {}) | records
    directories = manifest.directories | {dir_key: updated}
    if retire_empty and not updated:
        del directories[dir_key]
    merged = replace(manifest, directories=directories)
    _validate_manifest_persisted_paths(merged)
    payload = serialize_shim_manifest(merged)
    if len(payload) > MAX_DATA_FILE_BYTES:
        raise ConflictOrDeniedError(
            "serialized file exceeds maximum supported size", code="file_too_large"
        )
    return payload


def _load_worktree_config(cwd: str | Path, env: dict[str, str]) -> LoadedConfig | None:
    from sheba.config import load_config
    from sheba.git_identity import resolve_worktree_details

    worktree = resolve_worktree_details(cwd)
    return load_config(cwd, env, worktree_root=worktree[0].worktree_root if worktree else None)


def _shim_conflict_error(dir_fd: int | None, name: str) -> ConflictOrDeniedError:
    from sheba.shim_state import _classify_shim_entry_conflict

    kind = _classify_shim_entry_conflict(dir_fd, name) if dir_fd is not None else None
    if kind == "shim_entry_dir":
        return ConflictOrDeniedError(
            "obstructing directory occupies the launcher path; "
            "move it aside (preserving its contents) before running export-bin",
            code="shim_conflict",
        )
    if kind == "shim_entry_unsafe":
        return ConflictOrDeniedError(
            "existing launcher path is a symlink, non-regular file, hardlinked, or wrong owner; "
            "move or remove it before running export-bin",
            code="shim_conflict",
        )
    return ConflictOrDeniedError(
        "existing shim file is unmanaged or modified; pass --force to overwrite",
        code="shim_conflict",
    )


def _check_existing_shim(
    dir_fd: int | None, name: str, record: ShimRecord | None, *, force: bool
) -> tuple[bytes | None, os.stat_result | None]:
    from sheba.shim_state import _owns_shim, _read_existing_shim

    try:
        contents, info = _read_existing_shim(dir_fd, name, record)
    except PathError as exc:
        if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
            raise
        if force and dir_fd is not None and record is not None:
            try:
                info = safe_stat_at(dir_fd, name)
            except PathError as stat_exc:
                if stat_exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                    raise
                raise _shim_conflict_error(dir_fd, name) from None
            if info is not None and info.st_uid != os.geteuid():
                raise _shim_conflict_error(dir_fd, name) from None
            return None, info
        raise _shim_conflict_error(dir_fd, name) from None
    except InvalidInputError:
        if force and dir_fd is not None and record is not None:
            try:
                info = safe_stat_at(dir_fd, name)
            except PathError as stat_exc:
                if stat_exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                    raise
                raise _shim_conflict_error(dir_fd, name) from None
            if info is not None and info.st_uid != os.geteuid():
                raise _shim_conflict_error(dir_fd, name) from None
            return None, info
        raise _shim_conflict_error(dir_fd, name) from None

    if info is not None and info.st_uid != os.geteuid():
        raise _shim_conflict_error(dir_fd, name)
    if info is not None and not force and not _owns_shim(record, contents):
        raise ConflictOrDeniedError(
            "existing shim file is unmanaged or modified; pass --force to overwrite",
            code="shim_conflict",
        )
    return contents, info


def _check_state_overlap(
    directory: Path, names: Collection[str], protected: Collection[Path]
) -> None:
    def locations(path: Path) -> set[Path]:
        return {Path(os.path.abspath(path)), Path(realpath_preserving_io(path))}

    reserved = {path for target in protected for path in locations(target)}
    if any(
        candidate.is_relative_to(target)
        for candidate in locations(directory)
        for target in reserved
    ) or any(
        candidate.is_relative_to(target) or target.is_relative_to(candidate)
        for name in names
        for candidate in locations(directory / name)
        for target in reserved
    ):
        raise InvalidInputError(
            "shim export overlaps Sheba state or machine config", code="invalid_bin_dir"
        )


def export_shims(
    cwd: str | Path,
    env: dict[str, str],
    *,
    bin_dir: str | None = None,
    dry_run: bool = False,
    prune: bool = False,
    force: bool = False,
    include_unverified: bool = False,
) -> ExportResult:
    """Plan or publish shims, limiting manifest changes to the selected directory."""
    return _export_configured_shims(
        _load_worktree_config(cwd, env),
        env,
        bin_dir=bin_dir,
        dry_run=dry_run,
        prune=prune,
        force=force,
        include_unverified=include_unverified,
    )


def _export_configured_shims(
    config: LoadedConfig | None,
    env: dict[str, str],
    *,
    bin_dir: str | None = None,
    dry_run: bool = False,
    prune: bool = False,
    force: bool = False,
    include_unverified: bool = False,
    state_locked: bool = False,
    fingerprint: dict[str, object] | None = None,
    expected: dict[str, object] | None = None,
    residuals: set[Path] | None = None,
) -> ExportResult:
    """Use the ordinary exporter with a prevalidated config and optional enclosing lock."""
    from sheba.config import resolve_config_dir, resolve_machine_config_path
    from sheba.shim_state import (
        _MANIFEST_PATH,
        _file_identity,
        _read_existing_shim,
        _reject_protected_shim_name,
        export_hosts,
        is_credential_shaped_shim_name,
        load_shim_manifest_readonly,
        render_shim_script,
        resolve_bin_dir,
        resolve_sheba_bin,
    )

    hosts = export_hosts(include_unverified=include_unverified)
    desired: dict[str, tuple[HostId, str | None]] = {
        f"sheba-{host.value}": (host, None) for host in hosts
    }
    if config is not None:
        for profile in sorted(config.profiles.values(), key=lambda item: item.name):
            name = profile.shim_name
            if is_credential_shaped_shim_name(name, profile.host) or is_credential_shaped_shim_name(
                profile.name, profile.host
            ):
                raise InvalidInputError(
                    "shim name cannot resemble a credential", code="invalid_shim_name"
                )
            _reject_protected_shim_name(name)
            if not ID_RE.fullmatch(name):
                raise InvalidInputError("invalid profile shim name", code="invalid_shim_name")
            if name in RESERVED_DEFAULT_SHIM_NAMES or name in desired:
                raise InvalidInputError("profile shim name collision", code="shim_name_collision")
            desired[name] = profile.host, profile.name

    configured_bin_dir = bin_dir
    if configured_bin_dir is None and config is not None and config.machine_config is not None:
        configured_bin_dir = config.machine_config.export_bin_dir
    if configured_bin_dir is None:
        configured_bin_dir = env.get("XDG_DATA_HOME") or resolve_home_dir(env)
    state_dir = resolve_state_dir(env)
    from sheba.shim_state import preset_bin_dir

    preset_bin = preset_bin_dir(env)
    protected = (
        preset_bin,
        state_dir / "state.lock",
        state_dir / "v1",
        state_dir / "projected",
        state_dir / "pi-daily",
        state_dir / "presets",
        resolve_config_dir(env) / "host.toml",
        resolve_machine_config_path(env),
    )
    reject_secret_persisted_paths(state_dir.absolute())

    directory, required_mode = resolve_bin_dir(env, config, bin_dir)
    sheba_bin = resolve_sheba_bin(env)
    dir_key = str(directory)
    _check_state_overlap(directory, desired, protected)
    validated_names = desired.keys()
    desired = {name: selection for name, selection in desired.items() if selection[0] in hosts}
    scripts = {
        name: render_shim_script(sheba_bin, *selection, shim_dir=dir_key)
        for name, selection in desired.items()
    }
    records = {
        name: ShimRecord(name, host, profile, sha256_bytes(scripts[name]), sheba_bin)
        for name, (host, profile) in desired.items()
    }

    def export_manifest():
        manifest = load_shim_manifest_readonly(state_dir) or ShimManifest()
        if validated_names & manifest.directories.get(str(preset_bin), {}).keys():
            raise InvalidInputError("a preset already owns this name", code="shim_name_collision")
        # A previous installation may live under a different XDG_DATA_HOME.
        # Retiring its v1 row from an ordinary export would strand a live entry.
        touched = set(validated_names)
        if prune:
            touched.update(manifest.directories.get(dir_key, {}))
        for preset_name in touched & {"pi-lite", "dsh-lite"}:
            from sheba.presets.store import load_entry

            if load_entry(state_dir, preset_name).get("launcher"):
                raise InvalidInputError(
                    "installed preset name is reserved", code="shim_name_collision"
                )
        return manifest

    # Validate persisted state before creating the state lock.
    manifest = export_manifest()
    if prune:
        retired = manifest.directories.get(dir_key, {}).keys() - records.keys()
        _check_state_overlap(directory, retired, protected)
    payload = _export_manifest_payload(manifest, dir_key, records, prune=prune)
    reject_secret_persisted_paths(configured_bin_dir)
    reject_protected_path(sheba_bin)
    entries: list[ExportEntry] = []
    preflight_identities: dict[str, tuple[int, int] | None] = {}
    preflight_snapshots: dict[str, tuple[bytes, int]] = {}
    preflight_modes: dict[str, int] = {}
    pruned: dict[str, tuple[int, int]] = {}
    with ExitStack() as stack:
        dir_fd = None
        # Pin an existing directory before taking the lock so an unsafe path leaves no writes.
        with suppress(FileNotFoundError):
            dir_fd = stack.enter_context(
                open_publish_dir(directory, require_exact_mode=required_mode)
            )
        if not dry_run:
            if not state_locked:
                stack.enter_context(acquire_state_lock(state_dir))
            manifest = export_manifest()
            payload = _export_manifest_payload(manifest, dir_key, records, prune=prune)
        existing = manifest.directories.get(dir_key, {})
        retired = sorted(existing.keys() - records.keys()) if prune else []
        _check_state_overlap(directory, records.keys() | set(retired), protected)
        if dir_fd is None and not dry_run:
            dir_fd = stack.enter_context(
                open_publish_dir(directory, create=True, require_exact_mode=required_mode)
            )

        for name, record in records.items():
            contents, info = _check_existing_shim(dir_fd, name, existing.get(name), force=force)
            preflight_identities[name] = _file_identity(info) if info is not None else None
            if info is not None:
                preflight_modes[name] = info.st_mode
            if info is not None and contents is not None:
                preflight_snapshots[name] = (contents, stat.S_IMODE(info.st_mode))
            if info is None:
                action = "create"
            elif contents == scripts[name] and stat.S_IMODE(info.st_mode) == 0o700:
                action = "unchanged"
            else:
                action = "update"
            entries.append(
                {
                    "name": name,
                    "host": record.host.value,
                    "profile": record.profile,
                    "path": str(directory / name),
                    "action": action,
                }
            )

        for name in retired:
            contents, info = _check_existing_shim(dir_fd, name, existing[name], force=force)
            if info is not None:
                pruned[name] = _file_identity(info)
                if contents is not None:
                    preflight_snapshots[name] = (contents, stat.S_IMODE(info.st_mode))

        if fingerprint is not None or expected is not None:
            source = os.stat(sheba_bin)
            observed = {
                "directory": dir_key,
                "manifest": sha256_bytes(serialize_shim_manifest(manifest)),
                "planned_manifest": sha256_bytes(payload),
                "source": (sheba_bin, _file_identity(source), source.st_mode, source.st_ctime_ns),
                "entries": [
                    (
                        entry["path"],
                        entry["host"],
                        entry["profile"],
                        entry["action"],
                        preflight_identities[entry["name"]],
                        preflight_modes.get(entry["name"]),
                    )
                    for entry in entries
                ],
            }
            if fingerprint is not None:
                fingerprint.update(observed)
            if expected is not None and observed != expected:
                raise ConflictOrDeniedError(
                    "launcher setup plan changed", code="setup_plan_changed"
                )

        if not dry_run:
            assert dir_fd is not None
            ensure_private_dir(state_dir / "v1")

            def _revalidate_existing(
                target_name: str, record: ShimRecord | None, expected: tuple[int, int]
            ) -> None:
                current_bytes, current_info = _check_existing_shim(
                    dir_fd, target_name, record, force=False
                )
                if (
                    current_info is None
                    or _file_identity(current_info) != expected
                    or (
                        residuals is not None
                        and preflight_snapshots.get(target_name)
                        != (current_bytes, stat.S_IMODE(current_info.st_mode))
                    )
                ):
                    raise ConflictOrDeniedError(
                        "existing shim changed during export", code="shim_conflict"
                    )

            def _verify_published(
                target_name: str,
                record: ShimRecord,
                expected: tuple[int, int],
                expected_bytes: bytes,
                expected_mode: int = 0o700,
            ) -> None:
                current_bytes, current_info = _read_existing_shim(dir_fd, target_name, record)
                if (
                    current_info is None
                    or _file_identity(current_info) != expected
                    or stat.S_IMODE(current_info.st_mode) != expected_mode
                    or current_bytes != expected_bytes
                ):
                    raise ConflictOrDeniedError(
                        "published shim changed before rollback", code="shim_conflict"
                    )

            from secrets import token_hex

            published: list[
                tuple[str, tuple[int, int], bytes, tuple[bytes, int] | None, str | None, str]
            ] = []
            unlinked: list[tuple[str, bytes | None, int | None, str | None]] = []
            created_backups: list[tuple[str, tuple[int, int]]] = []
            backup_identities: dict[str, tuple[int, int]] = {}
            retained_backups: set[str] = set()
            in_flight: tuple[str, bytes, tuple[bytes, int] | None, str | None, str] | None = None
            in_flight_staged_identity: tuple[int, int] | None = None
            in_flight_prune: (
                tuple[str, tuple[int, int], tuple[bytes, int] | None, str | None] | None
            ) = None
            in_flight_prune_attempted = False
            manifest_staged_identity: tuple[int, int] | None = None
            manifest_replace_attempted = False
            manifest_committed = False

            def _record_staged(staged_info: os.stat_result) -> None:
                nonlocal in_flight_staged_identity
                in_flight_staged_identity = _file_identity(staged_info)

            def _record_backup(backup_name: str, original_identity: tuple[int, int]) -> None:
                created_backups.append((backup_name, original_identity))
                backup_identities[backup_name] = original_identity

            def _cleanup_backup(backup_name: str, original_identity: tuple[int, int]) -> bool:
                for attempt in range(2):
                    try:
                        unlink_at(dir_fd, backup_name, expected_identity=original_identity)
                        return True
                    except FileNotFoundError:
                        return True
                    except (OSError, ShebaError):
                        if attempt == 0:
                            continue
                        return False
                return False

            def _record_published(
                target_name: str,
                written_bytes: bytes,
                previous: tuple[bytes, int] | None,
                backup_name: str | None,
                temp_name: str,
                written_info: os.stat_result,
            ) -> None:
                nonlocal in_flight, in_flight_staged_identity
                published.append(
                    (
                        target_name,
                        _file_identity(written_info),
                        written_bytes,
                        previous,
                        backup_name,
                        temp_name,
                    )
                )
                in_flight = None
                in_flight_staged_identity = None

            def _mark_prune_attempted() -> None:
                nonlocal in_flight_prune_attempted
                in_flight_prune_attempted = True

            def _record_unlinked(
                target_name: str, snapshot: tuple[bytes, int] | None, backup_name: str | None
            ) -> None:
                nonlocal in_flight_prune, in_flight_prune_attempted
                unlinked.append(
                    (
                        target_name,
                        None if snapshot is None else snapshot[0],
                        None if snapshot is None else snapshot[1],
                        backup_name,
                    )
                )
                in_flight_prune = None
                in_flight_prune_attempted = False

            def _record_manifest_staged(staged_info: os.stat_result) -> None:
                nonlocal manifest_staged_identity
                manifest_staged_identity = _file_identity(staged_info)

            def _record_manifest_residuals() -> None:
                if residuals is not None:
                    # Keep this list available if a failure reaches the enclosing setup transaction.
                    residuals.add(state_dir / _MANIFEST_PATH)
                    residuals.update(directory / item[0] for item in published)
                    residuals.update(directory / item[0] for item in unlinked)

            def _mark_manifest_committed(_info: os.stat_result) -> None:
                nonlocal manifest_committed
                manifest_committed = True
                _record_manifest_residuals()

            def _manifest_commit_state() -> str:
                if manifest_committed:
                    return "committed"
                if manifest_staged_identity is None or not manifest_replace_attempted:
                    return "uncommitted"
                try:
                    disk_bytes, disk_info = safe_read_bytes(
                        state_dir,
                        _MANIFEST_PATH,
                        require_owner=True,
                        required_mode=0o600,
                        require_root_mode=0o700,
                    )
                except FileNotFoundError:
                    return "uncommitted"
                except (OSError, ShebaError):
                    return "unknown"
                if _file_identity(disk_info) == manifest_staged_identity and disk_bytes == payload:
                    return "committed"
                return "uncommitted"

            with ExitStack() as commit_stack:

                def _mark_manifest_replace_attempted() -> None:
                    nonlocal manifest_replace_attempted
                    manifest_replace_attempted = True
                    # Hold termination signals across manifest rename and backup cleanup.
                    commit_stack.enter_context(defer_termination_signals())

                try:
                    for entry in entries:
                        if entry["action"] != "unchanged":
                            name = entry["name"]
                            identity = preflight_identities[name]
                            previous = preflight_snapshots.get(name)
                            temp_name = f".sheba-tmp-{token_hex(8)}"
                            backup_name = (
                                f".sheba-bak-{token_hex(8)}"
                                if force or (identity is not None and previous is None)
                                else None
                            )
                            before_replace = (
                                None
                                if force or identity is None
                                else partial(
                                    _revalidate_existing, name, existing.get(name), identity
                                )
                            )
                            in_flight = (name, scripts[name], previous, backup_name, temp_name)
                            in_flight_staged_identity = None
                            atomic_write_at(
                                dir_fd,
                                name,
                                scripts[name],
                                mode=0o700,
                                allow_existing=force or identity is not None,
                                expected_identity=None if force else identity,
                                before_replace=before_replace,
                                backup_name=backup_name,
                                on_staged=_record_staged,
                                on_backup_created=(
                                    None
                                    if backup_name is None
                                    else partial(_record_backup, backup_name)
                                ),
                                on_committed=partial(
                                    _record_published,
                                    name,
                                    scripts[name],
                                    previous,
                                    backup_name,
                                    temp_name,
                                ),
                                temp_name=temp_name,
                            )
                            in_flight = None
                            in_flight_staged_identity = None
                    for name, identity in pruned.items():
                        before_unlink = (
                            None
                            if force
                            else partial(_revalidate_existing, name, existing[name], identity)
                        )
                        snapshot = preflight_snapshots.get(name)
                        prune_backup = f".sheba-bak-{token_hex(8)}" if force else None
                        in_flight_prune = (name, identity, snapshot, prune_backup)
                        in_flight_prune_attempted = False
                        if not unlink_at(
                            dir_fd,
                            name,
                            expected_identity=identity,
                            before_unlink=before_unlink,
                            backup_name=prune_backup,
                            on_backup_created=(
                                None
                                if prune_backup is None
                                else partial(_record_backup, prune_backup)
                            ),
                            on_unlink_attempted=_mark_prune_attempted,
                            on_committed=(
                                None
                                if snapshot is None and prune_backup is None
                                else partial(_record_unlinked, name, snapshot, prune_backup)
                            ),
                        ):
                            in_flight_prune = None
                            in_flight_prune_attempted = False
                            raise ConflictOrDeniedError(
                                "retired shim changed during export", code="shim_conflict"
                            )
                        in_flight_prune = None
                        in_flight_prune_attempted = False
                    atomic_write_bytes(
                        state_dir,
                        _MANIFEST_PATH,
                        payload,
                        mode=0o600,
                        create_parents=True,
                        before_replace=_mark_manifest_replace_attempted,
                        on_staged=_record_manifest_staged,
                        on_committed=_mark_manifest_committed,
                    )
                    with defer_termination_signals():
                        cleanup_failed = False
                        cleanup_interrupted: KeyboardInterrupt | None = None
                        for backup_name, original_identity in reversed(created_backups):
                            if backup_name in retained_backups:
                                continue
                            try:
                                if not _cleanup_backup(backup_name, original_identity):
                                    cleanup_failed = True
                            except KeyboardInterrupt as exc:
                                cleanup_interrupted = exc
                                if not _cleanup_backup(backup_name, original_identity):
                                    cleanup_failed = True
                        created_backups.clear()
                        if cleanup_interrupted is not None:
                            raise cleanup_interrupted
                        if cleanup_failed:
                            raise StateIOError(
                                "failed to clean up forced-export backup after shim export",
                                code="shim_backup_cleanup_failed",
                            )
                except BaseException:
                    commit_state = _manifest_commit_state()
                    if commit_state != "uncommitted":
                        _record_manifest_residuals()
                    if commit_state == "unknown":
                        # Retain backups when manifest commit state is unknown.
                        retained_backups.update(name for name, _ in created_backups)
                    elif commit_state == "uncommitted":
                        if in_flight is not None and in_flight_staged_identity is not None:
                            target_name, written_bytes, previous, backup_name, temp_name = in_flight
                            if not any(
                                item[0] == target_name and item[1] == in_flight_staged_identity
                                for item in published
                            ):
                                current_info: os.stat_result | None = None
                                stat_failed = False
                                for attempt in range(2):
                                    try:
                                        current_info = safe_stat_at(dir_fd, target_name)
                                        stat_failed = False
                                        break
                                    except (OSError, ShebaError):
                                        stat_failed = True
                                        if attempt == 0:
                                            continue
                                if stat_failed:
                                    if backup_name is not None:
                                        retained_backups.add(backup_name)
                                elif (
                                    current_info is not None
                                    and _file_identity(current_info) == in_flight_staged_identity
                                ):
                                    published.append(
                                        (
                                            target_name,
                                            in_flight_staged_identity,
                                            written_bytes,
                                            previous,
                                            backup_name,
                                            temp_name,
                                        )
                                    )
                        if in_flight_prune is not None and in_flight_prune_attempted:
                            (
                                prune_name,
                                _prune_identity,
                                prune_snapshot,
                                prune_backup,
                            ) = in_flight_prune
                            if (prune_snapshot is not None or prune_backup is not None) and not any(
                                item[0] == prune_name for item in unlinked
                            ):
                                unlinked.append(
                                    (
                                        prune_name,
                                        None if prune_snapshot is None else prune_snapshot[0],
                                        None if prune_snapshot is None else prune_snapshot[1],
                                        prune_backup,
                                    )
                                )
                        for name, old_contents, old_mode, prune_backup in reversed(unlinked):
                            prune_backup_identity = (
                                None
                                if prune_backup is None
                                else backup_identities.get(prune_backup)
                            )
                            if prune_backup is not None and prune_backup_identity is not None:
                                for attempt in range(2):
                                    try:
                                        restore_unlinked_backup_at(
                                            dir_fd,
                                            prune_backup,
                                            name,
                                            expected_backup_identity=prune_backup_identity,
                                        )
                                        break
                                    except PathError as exc:
                                        if exc.exit_code == ExitCode.CONFLICT_OR_DENIED:
                                            break
                                        if attempt == 1:
                                            retained_backups.add(prune_backup)
                                    except (OSError, ShebaError):
                                        if attempt == 1:
                                            retained_backups.add(prune_backup)
                            elif old_contents is not None and old_mode is not None:
                                for attempt in range(2):
                                    try:
                                        atomic_write_at(
                                            dir_fd,
                                            name,
                                            old_contents,
                                            mode=old_mode,
                                            allow_existing=False,
                                        )
                                        break
                                    except PathError as exc:
                                        if (
                                            exc.exit_code == ExitCode.CONFLICT_OR_DENIED
                                            or attempt == 1
                                        ):
                                            break
                                    except (OSError, ShebaError):
                                        if attempt == 1:
                                            break
                        for (
                            name,
                            new_identity,
                            written_bytes,
                            previous,
                            backup_name,
                            temp_name,
                        ) in reversed(published):
                            with suppress(OSError, ShebaError):
                                unlink_matching_file(
                                    dir_fd,
                                    temp_name,
                                    expected_dev=new_identity[0],
                                    expected_ino=new_identity[1],
                                    linked_target=name,
                                )
                            verify = partial(
                                _verify_published, name, records[name], new_identity, written_bytes
                            )
                            backup_identity = (
                                None if backup_name is None else backup_identities.get(backup_name)
                            )
                            if backup_name is not None and backup_identity is not None:
                                for attempt in range(2):
                                    try:
                                        restore_backup_at(
                                            dir_fd,
                                            backup_name,
                                            name,
                                            expected_identity=new_identity,
                                            expected_backup_identity=backup_identity,
                                            before_replace=verify,
                                        )
                                        break
                                    except ConflictOrDeniedError:
                                        break
                                    except PathError as exc:
                                        if exc.exit_code == ExitCode.CONFLICT_OR_DENIED:
                                            break
                                        if attempt == 1:
                                            # Retain backup if restore fails.
                                            retained_backups.add(backup_name)
                                    except (OSError, ShebaError):
                                        if attempt == 1:
                                            # Retain backup if restore fails.
                                            retained_backups.add(backup_name)
                            else:
                                for attempt in range(2):
                                    try:
                                        if previous is None or backup_name is not None:
                                            unlink_at(
                                                dir_fd,
                                                name,
                                                expected_identity=new_identity,
                                                before_unlink=verify,
                                            )
                                        else:
                                            old_contents, old_mode = previous
                                            atomic_write_at(
                                                dir_fd,
                                                name,
                                                old_contents,
                                                mode=old_mode,
                                                allow_existing=True,
                                                expected_identity=new_identity,
                                                before_replace=verify,
                                            )
                                        break
                                    except ConflictOrDeniedError:
                                        break
                                    except PathError as exc:
                                        if (
                                            exc.exit_code == ExitCode.CONFLICT_OR_DENIED
                                            or attempt == 1
                                        ):
                                            break
                                    except (OSError, ShebaError):
                                        if attempt == 1:
                                            break
                    if commit_state == "uncommitted" and residuals is not None:
                        attempted = {item[0] for item in published}
                        if in_flight is not None:
                            attempted.add(in_flight[0])
                        for name in attempted:
                            try:
                                contents, info = _read_existing_shim(
                                    dir_fd, name, existing.get(name)
                                )
                                current = (
                                    None if info is None else (contents, stat.S_IMODE(info.st_mode))
                                )
                                if current == preflight_snapshots.get(name):
                                    continue
                            except (OSError, ShebaError, KeyboardInterrupt):
                                pass
                            residuals.add(directory / name)
                    with defer_termination_signals():
                        for backup_name, original_identity in reversed(created_backups):
                            backup_remains = backup_name in retained_backups or not _cleanup_backup(
                                backup_name, original_identity
                            )
                            if backup_remains and residuals is not None:
                                residuals.add(directory / backup_name)
                    raise

    if prune:
        return _PrunedExportResult(
            bin_dir=dir_key, dry_run=dry_run, entries=entries, pruned=list(pruned)
        )
    return ExportResult(bin_dir=dir_key, dry_run=dry_run, entries=entries)


def _resolve_native_binary(
    host: HostId,
    binary_name: str,
    cwd: str,
    env: dict[str, str],
    machine: MachineConfig | None,
    *,
    shim_dir: str | None = None,
    authorized_instance: HostInstance | None = None,
    preset: bool = False,
) -> str:
    from sheba.shim_state import resolve_trusted_host_binary

    if preset and host is HostId.PI and machine:
        settings = machine.hosts.get(host)
        if settings and settings.preset_binary:
            selected = replace(settings, binary=settings.preset_binary)
            machine = replace(machine, hosts=machine.hosts | {host: selected})
    return resolve_trusted_host_binary(
        host,
        binary_name,
        cwd,
        env,
        machine,
        shim_dir=shim_dir,
        authorized_instance=authorized_instance,
    )


def _probe_env(env: dict[str, str]) -> dict[str, str]:
    return {key: env[key] for key in ("PATH", "HOME", "TERM", "TMPDIR") if key in env} | {
        "LC_ALL": "C"
    }


def _resolve_probe_path(raw_path: str, cwd: str, alias_root: str) -> str | None:
    resolved_entries: list[str] = []
    alias_index = 0
    for part in raw_path.split(os.pathsep):
        resolved = cwd if not part else (part if os.path.isabs(part) else os.path.join(cwd, part))
        if os.pathsep in resolved:
            if os.pathsep in alias_root:
                return None
            alias = os.path.join(alias_root, f"path-{alias_index}")
            alias_index += 1
            os.symlink(resolved, alias)
            resolved_entries.append(alias)
        else:
            resolved_entries.append(resolved)
    return os.pathsep.join(resolved_entries)


@contextmanager
def _open_probe_tempdir(
    env_tmpdir: str | None, cwd: str, *, needs_colon_free: bool
) -> Iterator[str]:
    import tempfile

    candidates: list[str | None] = []
    if env_tmpdir:
        if os.path.isabs(env_tmpdir):
            resolved_candidates = [env_tmpdir]
        else:
            resolved_candidates = []
            if cwd:
                resolved_candidates.append(os.path.join(cwd, env_tmpdir))
            initial_candidate = os.path.abspath(env_tmpdir)
            if initial_candidate not in resolved_candidates:
                resolved_candidates.append(initial_candidate)
        system_fallbacks = [
            directory
            for directory in ("/tmp", "/var/tmp", "/usr/tmp")
            if directory not in resolved_candidates
        ]
        if needs_colon_free:
            candidates.extend(d for d in resolved_candidates if os.pathsep not in d)
            candidates.extend(d for d in system_fallbacks if os.pathsep not in d)
            candidates.extend(d for d in resolved_candidates if os.pathsep in d)
            candidates.extend(d for d in system_fallbacks if os.pathsep in d)
        else:
            candidates.extend(resolved_candidates)
            candidates.extend(system_fallbacks)
    else:
        candidates.append(None)

    last_error: OSError | None = None
    for candidate in candidates:
        try:
            tempdir = tempfile.TemporaryDirectory(prefix="sheba-codex-probe-", dir=candidate)
        except OSError as exc:
            if is_io_oserror(exc, non_io_errnos=_EXEC_NON_IO_ERRNOS):
                raise
            last_error = exc
            continue
        with tempdir as root:
            yield root
            return
    if last_error is not None:
        raise last_error
    raise OSError(errno.ENOENT, "temporary directory unavailable")


def _probe_resource_free_codex_pin(
    binary: str, accepted_versions: tuple[str, ...], env: dict[str, str], *, cwd: str
) -> bool:
    import subprocess

    from sheba.shim_state import shebang_needs_caller_cwd_and_path

    expected = {
        f"{prefix}{version}".encode("ascii")
        for version in accepted_versions
        for prefix in ("", "codex-cli ")
    }
    env_tmpdir = env.get("TMPDIR") or None
    needs_colon_free = "PATH" in env and any(
        os.pathsep
        in (cwd if not part else (part if os.path.isabs(part) else os.path.join(cwd, part)))
        for part in env["PATH"].split(os.pathsep)
    )

    def _matches_pin(proc: subprocess.CompletedProcess[bytes]) -> bool:
        return proc.returncode == 0 and proc.stdout.strip() in expected

    try:
        with _open_probe_tempdir(env_tmpdir, cwd, needs_colon_free=needs_colon_free) as root:
            run_cwd = root
            probe_env = {
                "HOME": root,
                "CODEX_HOME": root,
                "XDG_CONFIG_HOME": root,
                "XDG_STATE_HOME": root,
                "TMPDIR": root,
                "LC_ALL": "C",
            }
            retry_env = dict(probe_env)
            if "PATH" in env:
                retry_env["PATH"] = env["PATH"]
            if cwd and shebang_needs_caller_cwd_and_path(binary, retry_env, cwd=cwd):
                probe_env = retry_env
                run_cwd = cwd
            elif "PATH" in env:
                resolved_path = _resolve_probe_path(env["PATH"], cwd, root)
                if resolved_path is not None:
                    probe_env["PATH"] = resolved_path
                else:
                    probe_env["PATH"] = env["PATH"]
                    run_cwd = cwd

            def _run_probe(
                probe_cwd: str, run_env: dict[str, str]
            ) -> subprocess.CompletedProcess[bytes]:
                try:
                    return subprocess.run(
                        [binary, "--version"],
                        cwd=probe_cwd,
                        env=run_env,
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        check=False,
                        timeout=5,
                    )
                except OSError as exc:
                    if is_io_oserror(exc, non_io_errnos=_EXEC_NON_IO_ERRNOS):
                        raise PathError(
                            "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                        ) from None
                    raise

            try:
                result = _run_probe(run_cwd, probe_env)
            except OSError as exc:
                if (
                    run_cwd != cwd
                    and cwd
                    and exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EACCES, errno.ELOOP)
                ):
                    try:
                        result = _run_probe(cwd, retry_env)
                    except OSError:
                        raise HostUnavailableError(
                            "native host binary could not be executed", code="invalid_host_binary"
                        ) from None
                else:
                    raise HostUnavailableError(
                        "native host binary could not be executed", code="invalid_host_binary"
                    ) from None
            else:
                if not _matches_pin(result) and run_cwd != cwd and cwd:
                    try:
                        result = _run_probe(cwd, retry_env)
                    except OSError:
                        raise HostUnavailableError(
                            "native host binary could not be executed", code="invalid_host_binary"
                        ) from None
    except OSError as exc:
        if is_io_oserror(exc, non_io_errnos=_EXEC_NON_IO_ERRNOS):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        return False
    except subprocess.TimeoutExpired:
        return False
    return _matches_pin(result)


def _require_codex_pin(
    binary: str,
    accepted_versions: tuple[str, ...],
    env: dict[str, str],
    *,
    cwd: str,
    backend: str,
    denied_roots: Sequence[str],
) -> None:
    from sheba.shim_state import read_codex_package_version

    if accepted_versions:
        version = read_codex_package_version(binary, denied_roots=denied_roots)
        if version in accepted_versions or (
            version is None
            and _probe_resource_free_codex_pin(binary, accepted_versions, env, cwd=cwd)
        ):
            return
    raise ConflictOrDeniedError(
        f"Codex binary version does not have verified {backend} isolation",
        code="unsupported_codex_backend",
    )


def _probe_codex_version(binary: str) -> str | None:
    """Inspect a metadata-free Codex binary in an isolated environment."""
    import re
    import subprocess

    # A path beneath character device /dev/null fails mkdir/open with ENOTDIR even as UID 0.
    probe_home = f"{os.devnull}/sheba-probe"
    probe_env = dict.fromkeys(
        (
            "HOME",
            "CODEX_HOME",
            "XDG_CONFIG_HOME",
            "XDG_STATE_HOME",
            "XDG_DATA_HOME",
            "XDG_CACHE_HOME",
            "TMPDIR",
        ),
        probe_home,
    )
    probe_env.update(LC_ALL="C", TERM="dumb", PATH="/usr/bin:/bin")
    try:
        if not stat.S_ISCHR(os.stat(os.devnull).st_mode):
            return None
        result = subprocess.run(
            [binary, "--version"],
            cwd="/",
            env=probe_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=5,
        )
    except subprocess.TimeoutExpired:
        return None
    except OSError as exc:
        if is_io_oserror(exc, non_io_errnos=_EXEC_NON_IO_ERRNOS):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        return None
    match = re.fullmatch(rb"codex-cli ([0-9]+\.[0-9]+\.[0-9]+)", result.stdout.strip())
    return match[1].decode("ascii") if result.returncode == 0 and match is not None else None


_EXEC_NON_IO_ERRNOS = frozenset(
    {
        errno.ENOENT,
        errno.EACCES,
        errno.ENOEXEC,
        errno.EISDIR,
        errno.ELOOP,
        errno.ENAMETOOLONG,
        errno.ENOTDIR,
        errno.EPERM,
        errno.ETXTBSY,
        *({errno.ELIBBAD} if hasattr(errno, "ELIBBAD") else set()),
    }
)


def _exec_host(
    argv: list[str],
    env: dict[str, str],
    cwd: str | PinnedDirectory,
    *,
    binary_fd: int | None = None,
) -> NoReturn:
    if cwd:
        try:
            if isinstance(cwd, PinnedDirectory):
                os.fchdir(cwd.fd)
            else:
                os.chdir(path_from_utf8_surrogateescape(cwd))
        except (OSError, UnicodeEncodeError) as exc:
            if isinstance(exc, OSError) and is_io_oserror(exc):
                raise PathError(
                    "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                ) from None
            raise InvalidInputError("launch cwd is unavailable", code="invalid_cwd") from None
    try:
        exec_argv = [path_from_utf8_surrogateescape(arg) for arg in argv]
        exec_env = {
            path_from_utf8_surrogateescape(key): path_from_utf8_surrogateescape(value)
            for key, value in env.items()
        }
    except UnicodeEncodeError:
        raise InvalidInputError(
            "launch arguments or environment contain unencodable characters",
            code="invalid_launch_encoding",
        ) from None
    try:
        os.execve(binary_fd if binary_fd is not None else exec_argv[0], exec_argv, exec_env)
    except OSError as exc:
        if is_io_oserror(exc, non_io_errnos=_EXEC_NON_IO_ERRNOS):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        raise HostUnavailableError(
            "native host binary could not be executed", code="invalid_host_binary"
        ) from None
    raise HostUnavailableError(
        "native host binary could not be executed", code="invalid_host_binary"
    )


@dataclass(frozen=True)
class _LaunchPlan:
    parsed: ParsedHostArgs
    resolution: EffectiveResolution
    identity: WorktreeIdentity | None
    config: LoadedConfig | None
    input_digests: dict[str, str]
    machine: MachineConfig | None
    native: LaunchProjection
    argv: tuple[str, ...]
    final_env: dict[str, str]
    scrubbed: frozenset[str]
    grant_dependent: bool
    required_mcp_env: frozenset[str | None]  # None marks an unbound provider credential.
    generation: ProjectionGeneration | None
    resources: ResourceRenderPlan | None
    injected_env_vars: frozenset[str] = frozenset()
    pi_standalone: bool = False


def _launch_inputs_changed() -> ConflictOrDeniedError:
    return ConflictOrDeniedError(
        "launch inputs changed before handoff", code="launch_inputs_changed"
    )


def _launch_tty(fd: int) -> bool:
    try:
        return os.isatty(fd)
    except OSError:
        return False


def _plan_launch(
    adapter: HostAdapter,
    profile: str | None,
    host_args: list[str],
    env: dict[str, str],
    initial_cwd: str,
    *,
    shim_dir: str | None,
    effective_uid_fn: Callable[[], int],
    previous_generation: ProjectionGeneration | None = None,
    previous_resolution: EffectiveResolution | None = None,
    cli_instance_id: str | None = None,
    preset_instance: str | None = None,
    public_selectors: bool = False,
    inferred_host: bool = False,
) -> _LaunchPlan:
    """Plan an isolated launch without making any projection or state changes."""
    from sheba.config import load_config, load_machine_host_settings
    from sheba.git_identity import read_clone_id, resolve_worktree_details
    from sheba.policy import effective_visibility, resolve_effective
    from sheba.surfaces import classify_surface

    machine = real_binary = None
    if not public_selectors:
        machine, _ = load_machine_host_settings(env)
        try:
            real_binary = _resolve_native_binary(
                adapter.host_id,
                adapter.binary_name,
                initial_cwd,
                env,
                machine,
                shim_dir=shim_dir,
                preset=preset_instance is not None,
            )
        except ConflictOrDeniedError as exc:
            if exc.code != "private_instance_denied":
                raise
            # Retry once project policy identifies the authorized instance.
            real_binary = None

    parsed = adapter.parse_args(host_args, initial_cwd)
    if parsed.has_oss_or_local_provider:
        raise InvalidInputError(
            "--oss and --local-provider are disallowed by Sheba policy",
            code="unmanaged_provider_override",
        )
    if parsed.subcommand_kind == "fail_closed_unverified" and adapter.host_id is not HostId.DSH:
        host_name = "Codex" if adapter.host_id is HostId.CODEX else adapter.host_id.value
        raise ConflictOrDeniedError(
            f"{host_name} backend mode lacks verified isolation and is blocked by Sheba",
            code=f"unsupported_{adapter.host_id.value}_backend",
        )

    surface_context = (
        classify_surface(
            adapter.host_id, parsed, stdin_tty=_launch_tty(0), stdout_tty=_launch_tty(1)
        )
        if preset_instance is None and adapter.host_id is not HostId.DSH
        else None
    )
    if previous_resolution is not None and surface_context != previous_resolution.surface_context:
        raise _launch_inputs_changed()
    details = resolve_worktree_details(parsed.effective_cwd)
    identity = details[0] if details is not None else None
    if identity is not None and identity.reverse_gitdir_valid:
        with suppress(ConflictOrDeniedError):
            identity = replace(identity, clone_id=read_clone_id(identity))
    input_digests: dict[str, str] = {}
    config = load_config(
        parsed.effective_cwd,
        env,
        worktree_root=identity.worktree_root if identity is not None else None,
        input_digests=input_digests,
        defer_profile_defaults=public_selectors
        or (preset_instance is None and (profile is not None or parsed.cli_profile is not None)),
    )
    if preset_instance is not None:
        from sheba.presets.planning import with_profile

        config = with_profile(config, adapter.host_id, profile, preset_instance)
    public_only = (
        parsed.subcommand_kind == "spawned_reused_daemon"
        or parsed.has_unverifiable_session_workspace
    )
    resolution = resolve_effective(
        config,
        effective_cwd=parsed.effective_cwd,
        env=env,
        host=None if inferred_host else adapter.host_id,
        subcommand=parsed.subcommand,
        cli_profile=parsed.cli_profile if parsed.cli_profile is not None else profile,
        cli_model=parsed.cli_model,
        cli_provider=parsed.cli_provider,
        cli_instance_id=cli_instance_id,
        surface_context=surface_context,
        expected_host=adapter.host_id if inferred_host else None,
        allow_short_profile=public_selectors and parsed.cli_profile is None,
        reused_daemon_public_only=public_only,
        enforce_required_env_vars=False,
        raise_on_denied=True,
        pi_parsed_groups=parsed.parsed_groups if adapter.host_id is HostId.PI else (),
        pi_assistant=parsed.pi_assistant if adapter.host_id is HostId.PI else None,
    )
    if previous_resolution is not None and resolution != previous_resolution:
        raise _launch_inputs_changed()
    for decision in resolution.surface_decisions:
        if decision.action == "blocked":
            message = (
                "Pi Guardrails is unverified for ordinary terminal launches"
                if decision.reason == "pi_guardrails_unverified"
                else "component compatibility cannot be verified for this launch surface"
            )
            raise ConflictOrDeniedError(message, code=decision.reason)
    machine = config.machine_config if config is not None else machine
    if real_binary is None:
        real_binary = _resolve_native_binary(
            adapter.host_id,
            adapter.binary_name,
            initial_cwd,
            env,
            machine,
            shim_dir=shim_dir,
            authorized_instance=resolution.instance,
            preset=preset_instance is not None,
        )
    from sheba.shim_state import is_pi_standalone_candidate

    pi_standalone = adapter.host_id is HostId.PI and is_pi_standalone_candidate(real_binary)
    active = (*resolution.skills_enabled, *resolution.mcps_enabled, *resolution.rules_enabled)
    if preset_instance is not None and (active or resolution.plugins_enabled or public_only):
        raise ConflictOrDeniedError("incompatible preset resources", code="preset_resources")
    excluded_codex_resources = adapter.host_id is HostId.CODEX and any(
        decision.action == "excluded" and decision.scope.partition(":")[0] in ResourceKind
        for decision in resolution.surface_decisions
    )
    if adapter.host_id is HostId.PI and preset_instance is None:
        from sheba.pi_daily import effective_resource_loading
        from sheba.types import PiResourceLoading

        pi_isolated = effective_resource_loading(resolution) is PiResourceLoading.ISOLATED
        has_pi_cfg = resolution.profile is not None and resolution.profile.pi is not None
        if parsed.pi_assistant and (active or pi_isolated or has_pi_cfg):
            validate_pi = getattr(adapter, "validate_resource_args", None)
            if validate_pi is not None:
                validate_pi(parsed, resolution, loaded_config=config, env=env)
    elif (active or excluded_codex_resources) and (
        validate_resource_args := getattr(adapter, "validate_resource_args", None)
    ):
        validate_resource_args(parsed)

    # Native selection and endpoint validation must see the filtered handoff environment.
    filtered = resolution.filtered_only_env
    launch_env = {key: value for key, value in env.items() if key not in filtered}
    if adapter.host_id is HostId.CODEX and active:
        native = adapter.build_launch_projection(
            parsed, resolution, launch_env, config, real_binary, isolated_home=True
        )
    elif adapter.host_id is HostId.PI and preset_instance is not None:
        native = adapter.build_launch_projection(
            parsed, resolution, launch_env, config, real_binary, is_preset=True
        )
    else:
        native = adapter.build_launch_projection(
            parsed, resolution, launch_env, config, real_binary
        )

    argv = native.argv
    final_env = launch_env | native.env_updates
    generation = resources = None
    required_mcp_env: set[str | None] = set()
    from sheba.pi_daily import PiDailyPlan
    from sheba.types import PiResourceLoading

    pi_daily_plan = (
        native.pi_daily
        if adapter.host_id is HostId.PI
        and preset_instance is None
        and isinstance(native.pi_daily, PiDailyPlan)
        else None
    )
    pi_daily_enhanced = bool(
        preset_instance is None
        and parsed.pi_assistant
        and pi_daily_plan is not None
        and (
            pi_daily_plan.tool_delta
            or pi_daily_plan.intent.resource_loading is PiResourceLoading.ISOLATED
            or pi_daily_plan.append_prefix
            or pi_daily_plan.static_assets
            or pi_daily_plan.extension_refs
            or pi_daily_plan.guardrails
            or pi_daily_plan.replay_codemode_builtin
        )
    )
    project_resources = active if (adapter.host_id is not HostId.PI or parsed.pi_assistant) else ()
    if project_resources or pi_daily_enhanced:
        from sheba.resources.projections import (
            build_projection_generation,
            canonical_rel_gen_dir,
            collect_projection_inputs,
            host_writable_native,
        )
        from sheba.shim_state import (
            _denied_machine_instance_roots,
            denied_private_instance_roots,
            inspect_codex_package_version,
            read_host_package_version,
        )

        cap = adapter.capability()
        entry_mode = (
            (surface_context.entry_mode if surface_context is not None else None)
            or ("rpc" if parsed.mode_rpc else parsed.subcommand)
            or "standalone"
        )
        inspect_version = getattr(adapter, "inspect_binary_version", None)
        denied_roots = _denied_machine_instance_roots(
            machine, authorized_instance=resolution.instance
        )
        if adapter.host_id is HostId.CODEX:
            status, observed_version = inspect_codex_package_version(
                real_binary, denied_roots=denied_roots
            )
            if status == "invalid":
                raise ConflictOrDeniedError(
                    "Codex package metadata could not be verified",
                    code="resource_projection_unverified",
                )
            if status == "absent":
                if effective_uid_fn() == 0:
                    raise ConflictOrDeniedError(
                        "root execution is unsupported for writable projections",
                        code="root_execution_unsupported_for_writable_projection",
                    )
                observed_version = _probe_codex_version(real_binary)
        elif inspect_version is not None:
            observed_version = inspect_version(real_binary, parsed.effective_cwd, launch_env)
        else:
            observed_version = None
            guardrails = pi_daily_plan.guardrails_state if pi_daily_plan is not None else None
            if (
                pi_standalone
                and config is not None
                and resolution.authorization_verdict == "allowed"
                and surface_context is not None
                and surface_context.surface is Surface.TERMINAL_TUI
                and entry_mode == "standalone"
                and argv[:1] == (real_binary,)
                and pi_daily_plan is not None
                and guardrails is not None
                and guardrails.requested
                and guardrails.planned
                and guardrails.materialization == "verified"
                and guardrails.qualification == CapabilityState.PASSED
                and guardrails.entry_paths
                and guardrails.entry_paths == pi_daily_plan.guardrails
                and denied_roots
                == denied_private_instance_roots(
                    config.instances.values(), authorized_instance=resolution.instance
                )
            ):
                from sheba.pi_guardrails import load_guardrails_manifest
                from sheba.presets.inventory import pi_standalone_target

                # Pi's projection verified real_binary with the same machine instances
                # and authorization. Reuse it only for this round and release target.
                target = load_guardrails_manifest().target
                if target == pi_standalone_target():
                    observed_version = target.host_version
            if observed_version is None:
                observed_version = read_host_package_version(
                    adapter.host_id,
                    real_binary,
                    denied_roots=denied_roots,
                )
        if pi_daily_enhanced and not project_resources:
            state = cap.resource_state(observed_version, entry_mode, ResourceKind.SKILL)
            if state is CapabilityState.UNMET:
                raise HostUnavailableError(
                    f"{adapter.host_id} does not support Pi Daily enhancements in {entry_mode}",
                    code="resource_capability_unmet",
                )
            if state is not CapabilityState.PASSED:
                raise ConflictOrDeniedError(
                    f"{adapter.host_id} Pi Daily enhancements are {state} in {entry_mode}",
                    code="resource_projection_unverified",
                )
        for item in project_resources:
            if isinstance(item, McpResource):
                state = cap.mcp_transport_state(observed_version, entry_mode, item.transport)
                detail = f"MCP transport {item.transport}"
            else:
                state = cap.resource_state(observed_version, entry_mode, item.kind)
                detail = item.kind.value
            if state is CapabilityState.UNMET:
                raise HostUnavailableError(
                    f"{adapter.host_id} does not support {detail} "
                    f"{redact_secret_component(item.id)} in {entry_mode}",
                    code="resource_capability_unmet",
                )
            if state is not CapabilityState.PASSED:
                raise ConflictOrDeniedError(
                    f"{adapter.host_id} {detail} {redact_secret_component(item.id)} "
                    f"projection is {state} in {entry_mode}",
                    code="resource_projection_unverified",
                )
        if project_resources:
            assert config is not None
            if adapter.host_id is HostId.AGY and entry_mode == "standalone":
                raise ConflictOrDeniedError(
                    "AGY standalone customization isolation is unverified",
                    code="agy_standalone_isolation_unverified",
                )
            assert observed_version is not None
            item_keys = (
                {(item.kind, item.id): item.item_key for item in previous_generation.items}
                if previous_generation is not None
                else None
            )
            collected = collect_projection_inputs(
                config, resolution, item_keys=item_keys, defer_missing_provider_env=True
            )
            generation = build_projection_generation(
                host=adapter.host_id,
                host_version=observed_version,
                entry_mode=entry_mode,
                renderer_format_version=cap.renderer_format_version,
                profile_name=resolution.profile.name if resolution.profile is not None else None,
                scope_dir=identity.worktree_root
                if identity is not None
                else resolution.effective_cwd,
                items=tuple(entry.item for entry in collected),
                host_writable_native=host_writable_native(
                    cap, observed_version, entry_mode, effective_uid_fn=effective_uid_fn
                ),
                identity=identity,
                generation_id=previous_generation.generation
                if previous_generation is not None
                else None,
            )
            generation_root = (
                resolve_state_dir(env).absolute() / "projected" / canonical_rel_gen_dir(generation)
            )
            resources = adapter.plan_resource_projection(
                parsed, resolution, str(generation_root), collected
            )
            if adapter.host_id is HostId.PI:
                from sheba.hosts.pi import _arg_groups
                from sheba.pi_daily import splice_pi_resource_args

                argv = splice_pi_resource_args(
                    native.argv, _arg_groups, pi_daily_plan, resources.args
                )
            else:
                insert_at = 2 if adapter.host_id is HostId.AGY and parsed.subcommand == "acp" else 1
                argv = (*native.argv[:insert_at], *resources.args, *native.argv[insert_at:])
            final_env.update(resources.env_updates)
            for entry in collected:
                if entry.mcp is None:
                    continue
                name = entry.mcp["credential_env_var"]
                if isinstance(name, str):
                    required_mcp_env.add(name)
                elif entry.mcp.get("auth_kind") == "api-key":
                    required_mcp_env.add(None)

    scrubbed = resolution.env_vars_to_scrub | native.extra_scrub_vars | filtered
    for key in scrubbed:
        final_env.pop(key, None)
    final_env[_DEPTH_VAR] = "1"
    grant_dependent = False
    if resolution.grant is not None:
        grant_dependent = (
            effective_visibility(resolution, config) is Visibility.GRANTED_PROJECTS
            or resolution.surface_authorization_uses_grant
            or native.uses_clone_grant
            or any(
                provider.visibility is Visibility.GRANTED_PROJECTS
                for provider in (*native.effective_providers, native.effective_provider)
                if provider is not None
            )
            or not final_env.keys().isdisjoint(resolution.grant_dependent_env_vars)
        )
    from sheba.pi_daily import PI_FOOTER_NERD_FONT_ENV
    from sheba.pi_guardrails import GUARDRAILS_FORCED_LOADER_ENV_KEYS

    pi_injected_env_keys = GUARDRAILS_FORCED_LOADER_ENV_KEYS | {PI_FOOTER_NERD_FONT_ENV}
    injected_env_vars = frozenset(
        key
        for key in (
            *native.env_updates,
            *(resources.env_updates if resources is not None else ()),
        )
        if key not in env or (adapter.host_id is HostId.PI and key in pi_injected_env_keys)
    )
    return _LaunchPlan(
        parsed,
        resolution,
        identity,
        config,
        input_digests,
        machine,
        native,
        argv,
        final_env,
        scrubbed,
        grant_dependent,
        frozenset(required_mcp_env),
        generation,
        resources,
        injected_env_vars,
        pi_standalone=pi_standalone,
    )


def _verify_launch_environment(plan: _LaunchPlan) -> None:
    if not plan.final_env.keys().isdisjoint(plan.scrubbed):
        raise ConflictOrDeniedError(
            "launch environment still contains scrubbed bindings", code="env_scrub_violation"
        )
    host = plan.resolution.host
    providers = dict.fromkeys(
        (
            None
            if host is HostId.PI and plan.parsed.subcommand is not None
            else plan.resolution.provider,
            plan.native.effective_provider,
            *plan.native.effective_providers,
        )
    )
    for provider in providers:
        if (
            provider is not None
            and provider.auth_kind == "api-key"
            and (
                not provider.env_var
                or provider.env_var in plan.injected_env_vars
                or not is_host_env_value_usable(host, plan.final_env.get(provider.env_var))
            )
        ):
            raise MissingBindingError(
                "required provider environment variable is missing after sanitization",
                code="missing_env_var",
            )
    if any(
        name is None or name in plan.injected_env_vars or not plan.final_env.get(name)
        for name in plan.required_mcp_env
    ):
        raise MissingBindingError(
            "required MCP environment variable is missing after sanitization",
            code="missing_env_var",
        )
    if host is HostId.PI:
        from sheba.pi_daily import PI_FOOTER_NERD_FONT_ENV, PiDailyPlan
        from sheba.pi_guardrails import guardrails_loader_env_matches

        pi_daily = plan.native.pi_daily
        if PI_FOOTER_NERD_FONT_ENV in plan.native.env_updates and (
            not isinstance(pi_daily, PiDailyPlan)
            or not pi_daily.footer_planned
            or PI_FOOTER_NERD_FONT_ENV in plan.scrubbed
            or plan.final_env.get(PI_FOOTER_NERD_FONT_ENV)
            != ("1" if pi_daily.footer_nerd_font else "0")
        ):
            raise ConflictOrDeniedError(
                "Pi footer environment binding mismatch", code="env_scrub_violation"
            )
        if (
            isinstance(pi_daily, PiDailyPlan)
            and pi_daily.guardrails
            and not guardrails_loader_env_matches(plan.final_env)
        ):
            raise ConflictOrDeniedError(
                "Pi Guardrails loader environment binding mismatch", code="env_scrub_violation"
            )


def _handoff_launch(adapter: HostAdapter, plan: _LaunchPlan, env: dict[str, str]) -> NoReturn:
    _verify_launch_environment(plan)
    if adapter.host_id is HostId.PI:
        from sheba.hosts.pi import verify_pi_daily_pre_handoff
        from sheba.pi_daily import PiDailyPlan
        from sheba.shim_state import _denied_machine_instance_roots, open_pi_launch_binary

        if isinstance(plan.native.pi_daily, PiDailyPlan) and not verify_pi_daily_pre_handoff(
            plan.native.pi_daily, state_dir=resolve_state_dir(env).absolute()
        ):
            raise _launch_inputs_changed()
        denied = _denied_machine_instance_roots(
            plan.machine, authorized_instance=plan.resolution.instance
        )
        with open_pi_launch_binary(
            plan.argv[0], denied_roots=denied, standalone=plan.pi_standalone
        ) as fd:
            if fd is not None:
                return _exec_host(
                    list(plan.argv), plan.final_env, plan.native.effective_cwd, binary_fd=fd
                )
    if (open_verified := getattr(adapter, "open_verified_launch_binary", None)) is not None:
        with open_verified(plan.argv[0], plan.native.effective_cwd, plan.final_env) as fd:
            return _exec_host(
                list(plan.argv), plan.final_env, plan.native.effective_cwd, binary_fd=fd
            )
    if adapter.host_id is HostId.CODEX and plan.generation is None:
        from sheba.shim_state import _denied_machine_instance_roots

        backend = (
            "foreground app-server" if plan.parsed.subcommand == "app-server" else "standalone"
        )
        _require_codex_pin(
            plan.argv[0],
            adapter.capability().accepted_launch_versions,
            env,
            cwd=plan.native.effective_cwd,
            backend=backend,
            denied_roots=_denied_machine_instance_roots(
                plan.machine, authorized_instance=plan.resolution.instance
            ),
        )
        if (verify_provider := getattr(adapter, "verify_pinned_launch_provider", None)) is not None:
            filtered = plan.resolution.filtered_only_env
            launch_env = {key: value for key, value in env.items() if key not in filtered}
            verify_provider(plan.parsed, plan.resolution, launch_env, plan.config, plan.argv[0])
    _exec_host(list(plan.argv), plan.final_env, plan.native.effective_cwd)


def _infer_launch_host(cwd: str, env: dict[str, str], profile: str | None) -> HostId:
    from sheba.config import load_config
    from sheba.git_identity import resolve_worktree_details
    from sheba.policy import select_configured_host

    details = resolve_worktree_details(cwd)
    identity = details[0] if details is not None else None
    config = load_config(
        cwd,
        env,
        worktree_root=identity.worktree_root if identity is not None else None,
        defer_profile_defaults=True,
    )
    return select_configured_host(config, identity, profile)


def launch_host(
    host: HostId | str | None,
    profile: str | None,
    host_args: list[str],
    env: dict[str, str],
    cwd: str | Path,
    *,
    shim_dir: str | None = None,
    cli_instance_id: str | None = None,
    effective_uid_fn: Callable[[], int] | None = None,
    public_selectors: bool = False,
) -> NoReturn:
    """Resolve the final launch context and replace Sheba with the native process."""
    try:
        depth = int(env.get(_DEPTH_VAR, "0")) + 1
    except ValueError:
        depth = 0
    if depth != 1:
        from sheba.shim_state import _shim_loop

        raise _shim_loop()

    initial_cwd = resolve_existing_dir(cwd)
    standalone_probe = len(host_args) == 1 and host_args[0] in _PROBES
    inferred_host = host is None
    probe_machine = None
    if host is None:
        if standalone_probe:
            from sheba.config import load_default_probe_settings

            host, probe_machine = load_default_probe_settings(env)
        else:
            host = _infer_launch_host(initial_cwd, env, profile)
    if public_selectors and host is HostId.DSH:
        raise InvalidInputError("specify pi, codex or agy explicitly", code="unsupported_run_host")
    if standalone_probe:
        from sheba.config import load_machine_probe_settings
        from sheba.hosts import get_probe_adapter

        host_id, probe_adapter = get_probe_adapter(host)
        binary_name = probe_adapter.binary_name if probe_adapter is not None else host_id.value
        machine = probe_machine if inferred_host else load_machine_probe_settings(env, host_id)[0]
        real_binary = _resolve_native_binary(
            host_id, binary_name, initial_cwd, env, machine, shim_dir=shim_dir
        )
        if (
            check_wrapper := getattr(probe_adapter, "reject_incompatible_wrapper", None)
        ) is not None:
            check_wrapper(real_binary)
        if host_id is HostId.PI:
            from sheba.shim_state import (
                _denied_machine_instance_roots,
                is_pi_standalone_candidate,
                open_pi_standalone,
            )

            if is_pi_standalone_candidate(real_binary):
                with open_pi_standalone(
                    real_binary,
                    denied_roots=_denied_machine_instance_roots(machine, authorized_instance=None),
                ) as fd:
                    return _exec_host(
                        [real_binary, *host_args], _probe_env(env), initial_cwd, binary_fd=fd
                    )
        return _exec_host([real_binary, *host_args], _probe_env(env), initial_cwd)

    from sheba.hosts import get_adapter

    adapter = get_adapter(host)
    uid = effective_uid_fn if effective_uid_fn is not None else os.geteuid
    plan_launch = partial(
        _plan_launch,
        adapter,
        profile,
        list(host_args),
        env,
        initial_cwd,
        shim_dir=shim_dir,
        cli_instance_id=cli_instance_id,
        public_selectors=public_selectors,
        inferred_host=inferred_host,
        effective_uid_fn=uid,
    )
    plan = plan_launch()
    from sheba.pi_daily import PiDailyPlan

    generation = plan.generation
    needs_lock = isinstance(plan.native.pi_daily, PiDailyPlan) and plan.native.pi_daily.needs_lock
    if generation is None and not plan.grant_dependent and not needs_lock:
        return _handoff_launch(adapter, plan, env)

    state_dir = resolve_state_dir(env).absolute()
    state_lock = acquire_state_lock
    has_pi_daily_assets = isinstance(plan.native.pi_daily, PiDailyPlan) and bool(
        plan.native.pi_daily.static_assets
    )
    if has_pi_daily_assets:
        from sheba.pi_daily_store import guard_store_destination, publish_public_assets_locked
        from sheba.shim_state import _denied_machine_instance_roots

        guard_store_destination(
            state_dir,
            config=plan.config,
            env=env,
            denied_roots=_denied_machine_instance_roots(
                plan.machine, authorized_instance=plan.resolution.instance
            ),
            shim_dir=shim_dir,
        )
    if generation is not None:
        from sheba.config import load_machine_config_for_mutation
        from sheba.resources.projections import (
            guard_projection_destination,
            observe_retained_renderer,
            projection_index_parse_reuse,
            projection_state_lock,
            publish_projection_locked,
            reconcile_projections_locked,
            retire_projection_locked,
        )

        guard_projection_destination(state_dir, config=plan.config, env=env)
        if None in plan.required_mcp_env:
            # Reconcile existing projection state even when credentials prevent publication.
            state_lock = projection_state_lock

    with state_lock(state_dir) as lock, ExitStack() as projection_scope:
        if lock is None:
            _verify_launch_environment(plan)
            raise StateIOError("projection state lock is required")
        if inferred_host and _infer_launch_host(initial_cwd, env, profile) is not host:
            raise _launch_inputs_changed()
        if generation is not None:
            index_parse_reuse = projection_scope.enter_context(projection_index_parse_reuse())

            def load_grants():
                machine, _ = load_machine_config_for_mutation(env)
                return machine.grants if machine is not None else {}

            reconcile_projections_locked(
                state_dir,
                load_grants,
                renderer_for_generation=lambda gen: observe_retained_renderer(
                    gen, plan.parsed.effective_cwd, env
                ),
                effective_uid_fn=uid,
                index_parse_reuse=index_parse_reuse,
            )

        verified = plan_launch(previous_generation=generation, previous_resolution=plan.resolution)
        if verified != plan:
            raise _launch_inputs_changed()
        verified_pi_daily = (
            verified.native.pi_daily if isinstance(verified.native.pi_daily, PiDailyPlan) else None
        )
        if verified_pi_daily is not None and verified_pi_daily.static_assets:
            _verify_launch_environment(verified)
            if uid() == 0:
                raise ConflictOrDeniedError(
                    "root execution is unsupported for writable projections",
                    code="root_execution_unsupported_for_writable_projection",
                )
            publish_public_assets_locked(
                state_dir,
                [asset.relpath for asset in verified_pi_daily.static_assets],
                config=verified.config,
                env=env,
                denied_roots=_denied_machine_instance_roots(
                    verified.machine, authorized_instance=verified.resolution.instance
                ),
                shim_dir=shim_dir,
                effective_uid_fn=uid,
            )
        if generation is None:
            return _handoff_launch(adapter, verified, env)

        _verify_launch_environment(verified)
        if uid() == 0:
            raise ConflictOrDeniedError(
                "root execution is unsupported for writable projections",
                code="root_execution_unsupported_for_writable_projection",
            )
        guard_projection_destination(state_dir, config=verified.config, env=env)
        assert verified.resources is not None
        published = publish_projection_locked(
            state_dir,
            generation,
            verified.resources,
            effective_uid_fn=uid,
            config=verified.config,
            env=env,
            index_parse_reuse=index_parse_reuse,
        )
        try:
            return _handoff_launch(adapter, verified, env)
        except (ShebaError, OSError, ValueError):
            retire_projection_locked(state_dir, published.generation)
            raise


def launch_preset(
    name: str, installation_id: str, host_args: list[str], env: dict[str, str], cwd: str
) -> NoReturn:
    """Require both the active installation and its v1 ownership proof through exec."""
    from sheba.config import load_machine_probe_settings, resolve_machine_config_path
    from sheba.presets import planning, store
    from sheba.presets.publication import Target, conflict
    from sheba.safeio import machine_guard
    from sheba.shim_state import _shim_loop

    if env.get(_DEPTH_VAR, "0") != "0":
        raise _shim_loop()
    if name != "pi-lite" or not store.nonce(installation_id):
        raise InvalidInputError("invalid preset launcher")
    initial = resolve_existing_dir(cwd)

    def active():
        target = Target.read(env, name)
        target.require_current(env, installation_id)
        return target, store.binding(target.state, name, target.entry["binding"])

    def ordinary(*, pin=None):
        target, binding = active()
        setup = planning.prepare(
            target,
            env,
            initial,
            binding["revision"],
            binding["instance_id"],
            args=host_args,
            activating=True,
            pin=pin,
        )
        if binding != setup.value:
            raise conflict()
        from sheba.presets import enrollment

        return enrollment.for_launch(setup, env)

    with ExitStack() as locks:
        # For native distributions, execute the same inode inspected by the final
        # verifier. Never reopen an executable by path after releasing its descriptor.
        pinned_binary = None

        def retain_binary(fd: int, recheck: Callable[[int], None]) -> None:
            nonlocal pinned_binary
            if os.execve not in os.supports_fd:
                raise planning.unqualified()
            binary_fd = os.dup(fd)
            locks.callback(os.close, binary_fd)
            pinned_binary = (binary_fd, recheck)

        def handoff(argv, final, directory):
            if pinned_binary is None:
                return _exec_host(argv, final, directory)
            binary_fd, recheck = pinned_binary
            recheck(binary_fd)
            return _exec_host(argv, final, directory, binary_fd=binary_fd)

        locks.enter_context(acquire_state_lock(resolve_state_dir(env)))
        if len(host_args) == 1 and host_args[0] in _PROBES:
            target, binding = active()
            machine, _ = load_machine_probe_settings(env, HostId.PI, preset=True)
            binary = _resolve_native_binary(
                HostId.PI, "pi", initial, env, machine, shim_dir=str(target.path.parent)
            )
            _, choices = planning.release(name, binding["revision"], "manual")
            if planning.artifact(binary, choices, pin=retain_binary)[2] != binding["binary"]:
                raise conflict()
            return handoff([binary, *host_args], _probe_env(env), initial)

        if not (os.isatty(0) and os.isatty(1)):
            raise ConflictOrDeniedError(
                "use an interactive terminal", code="preset_terminal_required"
            )
        first, first_proof = ordinary()
        if first.dependent:
            locks.enter_context(machine_guard(resolve_machine_config_path(env).parent))
        current, current_proof = ordinary(pin=retain_binary)
        if (
            first_proof != current_proof
            or first.context != current.context
            or first.target != current.target
            or first.instance_policy != current.instance_policy
            or first.launch != current.launch
        ):
            raise conflict()
        plan = current.launch
        args = [plan.argv[0]]
        for path in current.extensions:
            args.extend(("-e", str(path)))
        args.extend(plan.argv[1:])
        with open_pinned_directory(plan.native.effective_cwd) as (pinned, _):
            if store.directory(pinned) != current.cwd:
                raise conflict()
            return handoff(args, plan.final_env, pinned)
