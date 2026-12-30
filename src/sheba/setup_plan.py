"""Plan additions to trusted Sheba layers and apply them under the setup locks."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tomllib
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING

from sheba import config, safeio
from sheba._safe_write import atomic_write_bytes
from sheba.hosts.import_config import (
    PreparedImportHost,
    _expand_home,
    _import_error_proposal,
    finalize_import_host,
)
from sheba.provenance import redact_identifier, redact_launcher_label, redact_path
from sheba.tomledit import add_missing_toml_fields, decode_host_toml_bytes
from sheba.types import (
    ConflictOrDeniedError,
    ExitCode,
    HostId,
    InvalidInputError,
    ShebaError,
    StateIOError,
)

if TYPE_CHECKING:
    from sheba.bootstrap import BootstrapOptions

type Additions = dict[tuple[str, ...], object]
type SetupResult = dict[str, object]
SUPPORTED_HOSTS = (HostId.PI, HostId.CODEX, HostId.AGY)


def _stamp(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


@dataclass(frozen=True)
class Snapshot:
    path: Path
    raw: bytes | None = field(repr=False)
    info: os.stat_result | None

    @property
    def stamp(self) -> tuple[int, ...] | None:
        return _stamp(self.info) if self.info is not None else None


def _snapshot(path: Path, *, private: bool = False) -> Snapshot:
    try:
        raw, info = safeio.safe_read_bytes(
            path.parent,
            path.name,
            require_owner=True,
            required_mode=0o600 if private else None,
            require_root_mode=0o700 if private else None,
        )
    except FileNotFoundError:
        return Snapshot(path, None, None)
    if info.st_nlink != 1 or stat.S_IMODE(info.st_mode) & 0o022:
        raise InvalidInputError("unsafe setup file ownership or mode", code="unsafe_setup_target")
    return Snapshot(path, raw, info)


def _root_variants(raw: str, env: dict[str, str]) -> tuple[Path, ...]:
    literal = Path(raw)
    expanded = Path(_expand_home(raw, env))
    return (literal,) if expanded == literal else (literal, expanded)


def _project_native_roots(cwds: Iterable[str | Path]) -> list[Path]:
    roots: list[Path] = []
    seen_dirs: set[Path] = set()
    for base_cwd in cwds:
        base = Path(os.path.abspath(base_cwd))
        if base not in seen_dirs:
            seen_dirs.add(base)
            for rel in (".pi", ".codex", ".gemini"):
                roots.append(base / rel)
        for ancestor in base.parents:
            if ancestor in seen_dirs:
                continue
            seen_dirs.add(ancestor)
            has_git = False
            try:
                os.lstat(ancestor / ".git")
                has_git = True
            except OSError as exc:
                safeio.reraise_if_io_error(exc)
            for rel in (".pi", ".codex", ".gemini"):
                candidate = ancestor / rel
                if has_git:
                    roots.append(candidate)
                    continue
                try:
                    os.lstat(candidate)
                except OSError as exc:
                    safeio.reraise_if_io_error(exc)
                    continue
                roots.append(candidate)
    return roots


def _native_and_configured_roots(
    env: dict[str, str],
    home: Path,
    extra_roots: Iterable[Path] = (),
    *,
    cwd: str | None = None,
) -> list[Path]:
    process_cwd = os.getcwd()
    cwds = (
        (process_cwd,)
        if cwd is None or os.path.abspath(cwd) == os.path.abspath(process_cwd)
        else (cwd, process_cwd)
    )
    roots: list[Path] = [
        home / ".pi",
        home / ".codex",
        home / ".gemini",
        *_project_native_roots(cwds),
        *extra_roots,
    ]
    for host in HostId:
        var = safeio.native_root_env_var(host)
        if var is not None and env.get(var):
            roots.extend(_root_variants(env[var], env))
    return roots


def _overlaps_any_root(path: Path, roots: Iterable[Path], cwd: str | None) -> bool:
    return any(
        safeio.directories_overlap(path, root)
        or (
            cwd is not None
            and not root.is_absolute()
            and safeio.directories_overlap(path, Path(cwd) / root)
        )
        for root in roots
    )


def _target(
    path: Path, env: dict[str, str], home: Path, extra_roots=(), *, cwd: str | None = None
) -> None:
    safeio.reject_secret_persisted_paths(path)
    try:
        safeio.reject_protected_path(path)
    except safeio.PathError as exc:
        safeio.reraise_if_io_error(exc)
        raise InvalidInputError("unsafe setup destination", code="unsafe_setup_target") from None
    roots = _native_and_configured_roots(env, home, extra_roots, cwd=cwd)
    if (
        path.name.casefold() == "sheba.toml"
        or {part.casefold() for part in path.parts}
        & {".pi", ".codex", ".gemini", "antigravity-cli"}
        or safeio.paths_overlap_projection_root((path,), env)
        or safeio.directories_overlap(path, safeio.resolve_state_dir(env))
        or _overlaps_any_root(path, roots, cwd)
        or config._has_link(path)
    ):
        raise InvalidInputError("unsafe setup destination", code="unsafe_setup_target")
    if path.parent.exists():
        with safeio.open_publish_dir(path.parent):
            pass


def _validate_state_dir(
    state_dir: Path, env: dict[str, str], home: Path, extra_roots=(), *, cwd: str | None = None
) -> None:
    safeio.reject_secret_persisted_paths(state_dir)
    try:
        safeio.reject_protected_path(state_dir)
    except safeio.PathError as exc:
        safeio.reraise_if_io_error(exc)
        raise InvalidInputError("unsafe setup destination", code="unsafe_setup_target") from None
    roots = _native_and_configured_roots(env, home, extra_roots, cwd=cwd)
    if (
        config._has_link(state_dir)
        or {part.casefold() for part in state_dir.parts}
        & {".pi", ".codex", ".gemini", "antigravity-cli"}
        or _overlaps_any_root(state_dir, roots, cwd)
    ):
        raise ConflictOrDeniedError(
            "state directory overlaps an active root", code="setup_root_conflict"
        )


def _extra_roots(machine, env: dict[str, str]) -> list[Path]:
    return [
        variant
        for settings in (machine.hosts.values() if machine else ())
        for value in (
            settings.agent_dir,
            settings.codex_home,
            settings.root_dir,
            settings.public_codex_home,
            settings.public_root_dir,
            *(instance.root_dir for instance in settings.instances.values()),
        )
        if value
        for variant in _root_variants(value, env)
    ]


def _validate_loaded_state_dir(env: dict[str, str], loaded, *, cwd: str | None = None) -> None:
    try:
        home = Path(safeio.resolve_home_dir(env))
    except RuntimeError:
        raise InvalidInputError(
            "home directory unavailable", code="unresolvable_home_directory"
        ) from None
    machine = loaded.machine_config if loaded is not None else None
    _validate_state_dir(
        safeio.resolve_state_dir(env), env, home, _extra_roots(machine, env), cwd=cwd
    )


def _load_layers(env: dict[str, str], *, cwd: str | None = None, validate_state_dir: bool = True):
    from sheba.types import SourceLayer

    try:
        home = Path(safeio.resolve_home_dir(env))
    except RuntimeError:
        raise InvalidInputError(
            "home directory unavailable", code="unresolvable_home_directory"
        ) from None

    machine_path = config.resolve_machine_config_path(env)
    _target(machine_path, env, home, cwd=cwd)
    machine_snapshot = _snapshot(machine_path, private=True)
    machine_data = (
        config._parse_toml(decode_host_toml_bytes(machine_snapshot.raw), SourceLayer.MACHINE)
        if machine_snapshot.raw is not None
        else None
    )
    if machine_data is None and "SHEBA_HOST_CONFIG" in env:
        raise InvalidInputError("explicit configuration path is missing")
    machine = (
        config._parse_machine(machine_data, validate_references=False)
        if machine_data is not None
        else None
    )
    global_path, required = config._global_config_source(
        env, machine.global_dir if machine else None, machine_path
    )
    extra_roots = _extra_roots(machine, env)
    if safeio.directories_overlap(global_path, machine_path):
        raise InvalidInputError("setup destinations overlap", code="unsafe_setup_target")
    _target(machine_path, env, home, extra_roots, cwd=cwd)
    _target(global_path, env, home, extra_roots, cwd=cwd)
    if validate_state_dir:
        _validate_state_dir(safeio.resolve_state_dir(env), env, home, extra_roots, cwd=cwd)
    global_snapshot = _snapshot(global_path)
    if required and global_snapshot.raw is None:
        raise InvalidInputError("explicit configuration path is missing")
    loaded = config.validate_setup_layers(
        global_snapshot.raw, machine_snapshot.raw, global_path, machine_path
    )
    return loaded, global_snapshot, machine_snapshot


@dataclass(frozen=True)
class Write:
    target: str
    original: Snapshot
    content: bytes = field(repr=False)


@dataclass
class SetupPlan:
    operation: str
    host: HostId
    snapshots: tuple[Snapshot, Snapshot] | tuple[()]
    changes: list[dict[str, str]] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)
    details: dict[str, object] = field(default_factory=dict)
    fingerprint: dict[str, object] = field(default_factory=dict, repr=False)
    writes: list[Write] = field(default_factory=list, repr=False)
    directories: list[Path] = field(default_factory=list, repr=False)
    prepare_locked: Callable[[], object] | None = field(default=None, repr=False)
    publish: Callable[[set[Path]], object] | None = field(default=None, repr=False)
    next_action: str | None = None
    exit_code: ExitCode = ExitCode.SUCCESS
    _preparations: list[Callable[[], Path | None]] = field(
        default_factory=list, init=False, repr=False
    )

    def record_preparation(self, rollback: Callable[[], Path | None]) -> None:
        """Register a compensation callback that returns any residual path."""
        self._preparations.append(rollback)

    @property
    def digest(self) -> str:
        inputs = {
            "schema_version": 1,
            "operation": self.operation,
            "host": self.host,
            "snapshots": [(str(item.path), item.stamp) for item in self.snapshots],
            "inputs": self.fingerprint,
        }
        return hashlib.sha256(
            json.dumps(inputs, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()

    def report(self, status: str) -> SetupResult:
        return {
            "schema_version": 1,
            "operation": self.operation,
            "host": self.host,
            "status": status,
            "can_apply": not self.blockers,
            "plan_digest": self.digest,
            "changes": self.changes,
            "skipped": self.skipped,
            "blockers": self.blockers,
            "next_action": self.next_action,
            **self.details,
        }

    def configure(self, global_fields: Additions, machine_fields: Additions):
        contents = []
        for target, original, fields in zip(
            ("global", "machine"), self.snapshots, (global_fields, machine_fields), strict=True
        ):
            raw = original.raw
            if fields:
                content = add_missing_toml_fields(raw, fields)
                self.fingerprint[target] = sorted(fields.items())
                if content != raw:
                    self.writes.append(Write(target, original, content))
                    for path, value in sorted(fields.items()):
                        if add_missing_toml_fields(raw, {path: value}) != raw:
                            self.changes.append(
                                {
                                    "target": target,
                                    "action": "add",
                                    "key": ".".join(
                                        redact_identifier(redact_launcher_label(part))
                                        for part in path
                                    ),
                                }
                            )
                raw = content
            contents.append(raw)
        return config.validate_setup_layers(*contents, *(item.path for item in self.snapshots))


def plan_import(env: dict[str, str], *, host: HostId) -> SetupPlan:
    from dataclasses import asdict

    from sheba.hosts import get_adapter
    from sheba.types import ImportReport

    loaded = None
    try:
        loaded, global_snapshot, machine_snapshot = _load_layers(env, validate_state_dir=False)
    except InvalidInputError as exc:
        if exc.code != "unresolvable_home_directory":
            raise
        plan = SetupPlan("import", host, ())
        prepared = _import_error_proposal(host, f"hosts.{host}", exc)
    else:
        plan = SetupPlan("import", host, (global_snapshot, machine_snapshot))
        prepared = get_adapter(host).prepare_import_observations(
            env, loaded.machine_config if loaded else None, loaded.global_config if loaded else None
        )
    builder = prepared.builder if isinstance(prepared, PreparedImportHost) else None
    proposal = finalize_import_host(prepared) if builder is not None else prepared
    plan.details.update(
        asdict(ImportReport(complete=proposal.exit_code == 0, hosts=(proposal,), dry_run=False))
    )
    if proposal.exit_code:
        plan.blockers.extend(item["code"] for item in proposal.diagnostics)
        plan.exit_code = proposal.exit_code
        return plan
    _validate_loaded_state_dir(env, loaded)
    if builder is None:
        plan.skipped.append({"reason": "native_configuration_absent"})
        return plan
    root = str(builder.root)
    plan.fingerprint["native_root"] = (
        "<redacted>" if builder.contains_inline_credential(root) else redact_path(root)
    )
    plan.skipped.extend({"reason": item["reason"]} for item in proposal.redactions)
    plan.skipped.extend(
        {"reason": item["code"]}
        for item in proposal.diagnostics
        if item["code"] != "unclassified_endpoint_defaulted_machine"
    )
    global_fields: Additions = {}
    machine_fields: Additions = {}
    for candidate in builder.write_candidates:
        fields = global_fields if candidate.layer == "global" else machine_fields
        path = (candidate.section, candidate.name)
        existing = getattr(loaded, candidate.section, {}).get(candidate.name) if loaded else None
        if existing is not None:
            layer = loaded.global_config if candidate.layer == "global" else loaded.machine_config
            if (
                layer is None
                or getattr(layer, candidate.section).get(candidate.name) is not existing
            ):
                builder.write_conflict = True
            else:
                snapshot = global_snapshot if candidate.layer == "global" else machine_snapshot
                raw_fields = (
                    tomllib.loads(decode_host_toml_bytes(snapshot.raw))
                    .get(candidate.section, {})
                    .get(candidate.name)
                )
                if raw_fields != candidate.fields:
                    builder.write_conflict = True
        for name, value in candidate.fields.items():
            key = (*path, name)
            if key in fields and fields[key] != value:
                builder.write_conflict = True
            fields[key] = value
    if loaded:
        for provider_id in builder.reused_public_providers:
            trusted = builder.trusted_public_providers[provider_id]
            effective = replace(loaded.providers[provider_id], source_layer=trusted.source_layer)
            if effective != trusted:
                builder.write_conflict = True
    if builder.write_conflict:
        plan.blockers.append("import_binding_conflict")
        plan.exit_code = ExitCode.CONFLICT_OR_DENIED
    else:
        if not global_fields and not machine_fields and not plan.skipped:
            plan.skipped.append({"reason": "no_verified_bindings"})
        plan.configure(global_fields, machine_fields)
    return plan


def plan_bootstrap(cwd: str, env: dict[str, str], *, options: BootstrapOptions) -> SetupPlan:
    from sheba.bootstrap import build_bootstrap_plan

    return build_bootstrap_plan(cwd, env, options)


def _changed() -> ConflictOrDeniedError:
    return ConflictOrDeniedError("setup plan changed; preview it again", code="setup_plan_changed")


def _check_original(original: Snapshot) -> None:
    current = _snapshot(original.path)
    if current.raw != original.raw or current.stamp != original.stamp:
        raise _changed()


def _restore(write: Write, written: os.stat_result) -> None:
    path = write.original.path

    def verify(raw: bytes | None, info: os.stat_result | None) -> None:
        if raw != write.content or info is None or _stamp(info)[:-1] != _stamp(written)[:-1]:
            raise _changed()

    def verify_path() -> None:
        current = _snapshot(path)
        verify(current.raw, current.info)

    if write.original.raw is None:
        with safeio.open_publish_dir(path.parent) as fd:

            def verify_at() -> None:
                verify(*safeio.safe_read_bytes_at(fd, path.name, require_owner=True))

            if not safeio.unlink_at(
                fd,
                path.name,
                expected_identity=(written.st_dev, written.st_ino),
                before_unlink=verify_at,
            ):
                raise _changed()
    else:
        atomic_write_bytes(
            path.parent,
            path.name,
            write.original.raw,
            mode=stat.S_IMODE(write.original.info.st_mode),
            before_replace=verify_path,
        )


def apply_setup_plan(
    preview: SetupPlan, *, rebuild: Callable[[], SetupPlan], env: dict[str, str]
) -> SetupResult:
    if not preview.changes:
        return preview.report("unchanged")
    machine_parent = preview.snapshots[1].path.parent
    written: list[tuple[Write, os.stat_result]] = []
    created: list[tuple[Path, os.stat_result]] = []
    with safeio.acquire_state_lock(safeio.resolve_state_dir(env)):
        with safeio.open_publish_dir(machine_parent, create=True, require_exact_mode=0o700):
            pass
        with safeio.machine_guard(machine_parent):
            try:
                fresh = rebuild()
            except ShebaError as exc:
                if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                    raise
                raise _changed() from None
            if fresh.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                raise StateIOError("setup source could not be read", code=fresh.blockers[0])
            if fresh.blockers or preview.digest != fresh.digest:
                raise _changed()
            shim_residuals: set[Path] = set()
            attempted: Write | None = None
            staged: os.stat_result | None = None

            def record_staged(info: os.stat_result) -> None:
                nonlocal staged
                staged = info

            def verify_before_replace(original: Snapshot) -> None:
                nonlocal attempted
                try:
                    _check_original(original)
                except (Exception, KeyboardInterrupt):
                    attempted = None  # The writer has not reached publication.
                    raise

            try:
                for original in fresh.snapshots:
                    _check_original(original)
                if fresh.prepare_locked is not None:
                    fresh.prepare_locked()
                for directory in fresh.directories:
                    with safeio.open_publish_dir(directory.parent, create=True) as fd:
                        try:
                            with safeio.scoped_private_umask():
                                os.mkdir(directory.name, 0o700, dir_fd=fd)
                        except FileExistsError:
                            raise _changed() from None
                        created.append(
                            (directory, os.stat(directory.name, dir_fd=fd, follow_symlinks=False))
                        )
                for write in fresh.writes:
                    original = write.original
                    path = original.path
                    with safeio.open_publish_dir(path.parent, create=True):
                        pass
                    attempted = write
                    staged = None
                    if original.raw is None:
                        info = safeio.exclusive_create_bytes(
                            path.parent,
                            path.name,
                            write.content,
                            mode=0o600,
                            on_staged=record_staged,
                        )
                        if info is None:
                            attempted = None
                            raise _changed()
                    else:
                        info = atomic_write_bytes(
                            path.parent,
                            path.name,
                            write.content,
                            mode=stat.S_IMODE(original.info.st_mode),
                            before_replace=lambda original=original: verify_before_replace(
                                original
                            ),
                            on_staged=record_staged,
                        )
                    written.append((write, info))
                    attempted = None
                updated = {write.original.path for write, _ in written}
                for original in fresh.snapshots:
                    if original.path not in updated:
                        _check_original(original)
                if fresh.publish is not None:
                    fresh.publish(shim_residuals)
            except (Exception, KeyboardInterrupt) as error:
                residual = [redact_path(str(path)) for path in sorted(shim_residuals)]
                # A rename can land even when the writer raises before returning.
                if (
                    attempted is not None
                    and staged is not None
                    and (not written or written[-1][0] is not attempted)
                ):
                    original = attempted.original
                    try:
                        current = _snapshot(original.path)
                        if current.raw != original.raw or current.stamp != original.stamp:
                            _restore(attempted, staged)
                    except (Exception, KeyboardInterrupt):
                        residual.append(redact_path(str(original.path)))
                for write, info in reversed(written):
                    try:
                        _restore(write, info)
                    except (Exception, KeyboardInterrupt):
                        residual.append(redact_path(str(write.original.path)))
                for directory, info in reversed(created):
                    try:
                        with safeio.open_publish_dir(directory.parent) as fd:
                            current = os.stat(directory.name, dir_fd=fd, follow_symlinks=False)
                            if not os.path.samestat(info, current):
                                raise _changed()
                            os.rmdir(directory.name, dir_fd=fd)
                    except (Exception, KeyboardInterrupt):
                        residual.append(redact_path(str(directory)))
                for rollback in reversed(fresh._preparations):
                    remainder = rollback()
                    if remainder is not None:
                        residual.append(redact_path(str(remainder)))
                if residual:
                    raise StateIOError(
                        "setup could not restore " + ", ".join(residual) + "; preview setup again",
                        code="setup_compensation_incomplete",
                    ) from None
                raise error
    return fresh.report("applied")
