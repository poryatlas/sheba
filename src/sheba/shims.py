"""Export managed POSIX launchers and hand off to authorized native hosts."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Collection
from contextlib import ExitStack, suppress
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import NoReturn, TypedDict

from sheba.config import load_config, load_machine_config
from sheba.git_identity import resolve_worktree_details
from sheba.hosts import get_adapter
from sheba.policy import resolve_effective
from sheba.safeio import (
    acquire_state_lock,
    atomic_write_at,
    atomic_write_bytes,
    ensure_private_dir,
    is_protected_segment,
    open_publish_dir,
    reject_path_interpolation,
    reject_protected_path,
    safe_read_bytes,
    safe_read_bytes_at,
    safe_stat_at,
    sha256_bytes,
    unlink_at,
)
from sheba.state import resolve_state_dir
from sheba.types import (
    HEX64_RE,
    ID_RE,
    RESERVED_DEFAULT_SHIM_NAMES,
    SHIM_MARKER,
    ConflictOrDeniedError,
    HostId,
    HostUnavailableError,
    InvalidInputError,
    LoadedConfig,
    MachineConfig,
    MissingBindingError,
    PathError,
    ProfileConfig,
    ShimManifest,
    ShimRecord,
    StateIOError,
)

_MANIFEST_PATH = "v1/shims.json"
_MARKER_LINE = SHIM_MARKER.encode("utf-8")
_PROBES = frozenset({"--version", "-V", "--help", "-h"})
_DEPTH_VAR = "SHEBA_SHIM_DEPTH"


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
    pruned: list[str]
    schema_version: int = 1


def _corrupt_manifest() -> StateIOError:
    return StateIOError("corrupt or schema-invalid v1/shims.json", code="corrupt_shim_manifest")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def _is_canonical_absolute_path(path: object) -> bool:
    return (
        isinstance(path, str)
        and path.startswith("/")
        and not path.startswith("//")
        and "\0" not in path
        and os.path.normpath(path) == path
    )


def _reject_protected_shim_name(name: str) -> None:
    if is_protected_segment(name):
        raise InvalidInputError("shim name targets protected storage", code="invalid_shim_name")


def _parse_record(name: str, data: object) -> ShimRecord:
    _reject_protected_shim_name(name)
    if not isinstance(data, dict) or data.keys() != {
        "name",
        "host",
        "profile",
        "sha256",
        "sheba_bin",
    }:
        raise _corrupt_manifest()
    profile, digest = data["profile"], data["sha256"]
    if (
        not ID_RE.fullmatch(name)
        or data["name"] != name
        or data["host"] not in ("pi", "codex")
        or (profile is not None and (not isinstance(profile, str) or not ID_RE.fullmatch(profile)))
        or not isinstance(digest, str)
        or not HEX64_RE.fullmatch(digest)
        or not _is_canonical_absolute_path(data["sheba_bin"])
    ):
        raise _corrupt_manifest()
    return ShimRecord(name, HostId(data["host"]), profile, digest, data["sheba_bin"])


def parse_shim_manifest(raw_bytes: bytes) -> ShimManifest:
    """Validate every recorded export directory against the closed v1 schema."""
    try:
        data = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        raise _corrupt_manifest() from None
    if (
        not isinstance(data, dict)
        or data.keys() != {"schema_version", "directories"}
        or type(data["schema_version"]) is not int
        or data["schema_version"] != 1
        or not isinstance(data["directories"], dict)
    ):
        raise _corrupt_manifest()

    directories = {}
    for directory, entries in data["directories"].items():
        if not _is_canonical_absolute_path(directory) or not isinstance(entries, dict):
            raise _corrupt_manifest()
        directories[directory] = {
            name: _parse_record(name, record) for name, record in entries.items()
        }
    return ShimManifest(directories=directories)


def serialize_shim_manifest(manifest: ShimManifest) -> bytes:
    return (json.dumps(asdict(manifest), sort_keys=True, indent=2) + "\n").encode("utf-8")


def load_shim_manifest_readonly(state_dir: str | Path) -> ShimManifest | None:
    """Read the private manifest without creating directories or a lock."""
    try:
        raw, _ = safe_read_bytes(
            state_dir,
            _MANIFEST_PATH,
            require_owner=True,
            required_mode=0o600,
            require_root_mode=0o700,
        )
    except FileNotFoundError:
        return None
    return parse_shim_manifest(raw)


def _resolve_bin_dir(env: dict[str, str], configured: str | None) -> Path:
    if configured is None:
        data_home = env.get("XDG_DATA_HOME") or os.path.join(env["HOME"], ".local", "share")
        configured = os.path.join(data_home, "sheba", "bin")
    if not configured:
        raise InvalidInputError("export directory must be non-empty", code="invalid_bin_dir")
    raw = reject_path_interpolation(configured)
    directory = Path(os.path.normpath(os.path.abspath(raw)))
    reject_protected_path(directory)
    return directory


def resolve_bin_dir(
    env: dict[str, str], loaded_config: LoadedConfig | None, cli_bin_dir: str | None = None
) -> Path:
    """Resolve the requested export directory without following symlinks."""
    if cli_bin_dir is not None:
        return _resolve_bin_dir(env, cli_bin_dir)
    machine = loaded_config.machine_config if loaded_config is not None else None
    return _resolve_bin_dir(env, machine.export_bin_dir if machine is not None else None)


def resolve_sheba_bin(env: dict[str, str]) -> str:
    """Find the executable console entry point used by generated launchers."""
    invoked = Path(sys.argv[0])
    if invoked.name == "sheba" and invoked.is_file() and os.access(invoked, os.X_OK):
        return "/" + os.path.abspath(invoked).lstrip("/")
    installed = shutil.which("sheba", path=env.get("PATH", ""))
    if installed is not None and Path(installed).is_file():
        return "/" + os.path.abspath(installed).lstrip("/")
    adjacent = Path(sys.executable).with_name("sheba")
    if adjacent.is_file() and os.access(adjacent, os.X_OK):
        return "/" + os.path.abspath(adjacent).lstrip("/")
    raise HostUnavailableError(
        "Sheba console executable could not be found", code="missing_sheba_binary"
    )


def render_shim_script(
    sheba_bin: str, host: HostId, profile: str | None, *, shim_dir: str | None = None
) -> bytes:
    profile_arg = f" --profile {shlex.quote(profile)}" if profile is not None else ""
    directory_arg = f" --shim-dir {shlex.quote(shim_dir)}" if shim_dir is not None else ""
    return os.fsencode(
        f"#!/bin/sh\n{SHIM_MARKER}\n"
        f"exec {shlex.quote(sheba_bin)} _launch --host {host.value}"
        f'{profile_arg}{directory_arg} -- "$@"\n'
    )


def _has_shim_marker(data: bytes) -> bool:
    return _MARKER_LINE in data.splitlines()


def _owns_shim(record: ShimRecord | None, data: bytes | None) -> bool:
    return (
        record is not None
        and data is not None
        and _has_shim_marker(data)
        and sha256_bytes(data) == record.sha256
    )


def _read_existing_shim(
    dir_fd: int | None, name: str, record: ShimRecord | None
) -> tuple[bytes | None, os.stat_result | None]:
    if dir_fd is None:
        return None, None
    # An unrecorded file cannot be owned, so its contents need not be opened.
    if record is None:
        return None, safe_stat_at(dir_fd, name)
    try:
        return safe_read_bytes_at(dir_fd, name, require_owner=True)
    except FileNotFoundError:
        return None, None


def inspect_shim_status_readonly(
    env: dict[str, str],
    loaded_config: LoadedConfig | None,
    *,
    host: HostId,
    profile: ProfileConfig | None,
) -> dict[str, str]:
    """Report an exported shim's ownership and freshness without mutating state."""
    name = profile.shim_name if profile is not None else f"sheba-{host.value}"
    _reject_protected_shim_name(name)
    directory = resolve_bin_dir(env, loaded_config)
    manifest = load_shim_manifest_readonly(resolve_state_dir(env))
    record = manifest.directories.get(str(directory), {}).get(name) if manifest else None
    status = "conflict"
    try:
        with open_publish_dir(directory) as dir_fd:
            contents, info = _read_existing_shim(dir_fd, name, record)
    except FileNotFoundError:
        status = "missing"
    except (PathError, InvalidInputError):
        pass
    else:
        if info is None:
            status = "missing"
        elif record is not None and _owns_shim(record, contents):
            status = "stale"
            with suppress(HostUnavailableError):
                sheba_bin = resolve_sheba_bin(env)
                profile_name = profile.name if profile is not None else None
                if (
                    record.host is host
                    and record.profile == profile_name
                    and record.sheba_bin == sheba_bin
                    and stat.S_IMODE(info.st_mode) == 0o700
                    and contents
                    == render_shim_script(sheba_bin, host, profile_name, shim_dir=str(directory))
                ):
                    status = "current"
    return {"name": name, "path": str(directory / name), "status": status}


def _load_worktree_config(cwd: str | Path, env: dict[str, str]) -> LoadedConfig | None:
    worktree = resolve_worktree_details(cwd)
    return load_config(cwd, env, worktree_root=worktree[0].worktree_root if worktree else None)


def _check_existing_shim(
    dir_fd: int | None, name: str, record: ShimRecord | None, *, force: bool
) -> tuple[bytes | None, os.stat_result | None]:
    try:
        contents, info = _read_existing_shim(dir_fd, name, record)
    except (PathError, InvalidInputError):
        raise ConflictOrDeniedError(
            "existing shim file is unmanaged, wrong owner, or unsafe; pass --force to overwrite",
            code="shim_conflict",
        ) from None

    if info is not None and not force and not _owns_shim(record, contents):
        raise ConflictOrDeniedError(
            "existing shim file is unmanaged or modified; pass --force to overwrite",
            code="shim_conflict",
        )
    return contents, info


def _check_state_overlap(directory: Path, names: Collection[str], state_dir: Path) -> None:
    state = Path(os.path.abspath(state_dir))
    state_files = (state / "state.lock", state / _MANIFEST_PATH, state / "v1/ledger.json")
    if any(directory.is_relative_to(path) for path in state_files) or any(
        directory == path.parent and path.name in names for path in (*state_files, state / "v1")
    ):
        raise InvalidInputError("shim export overlaps Sheba state", code="invalid_bin_dir")


def export_shims(
    cwd: str | Path,
    env: dict[str, str],
    *,
    bin_dir: str | None = None,
    dry_run: bool = False,
    prune: bool = False,
    force: bool = False,
) -> ExportResult:
    """Plan or publish shims, limiting manifest changes to the selected directory."""
    config = _load_worktree_config(cwd, env)
    desired: dict[str, tuple[HostId, str | None]] = {
        f"sheba-{host.value}": (host, None) for host in HostId
    }
    if config is not None:
        for profile in sorted(config.profiles.values(), key=lambda item: item.name):
            name = profile.shim_name
            _reject_protected_shim_name(name)
            if not ID_RE.fullmatch(name):
                raise InvalidInputError("invalid profile shim name", code="invalid_shim_name")
            if name in RESERVED_DEFAULT_SHIM_NAMES or name in desired:
                raise InvalidInputError("profile shim name collision", code="shim_name_collision")
            desired[name] = profile.host, profile.name

    directory = resolve_bin_dir(env, config, bin_dir)
    dir_key = str(directory)
    sheba_bin = resolve_sheba_bin(env)
    scripts = {
        name: render_shim_script(sheba_bin, *selection, shim_dir=dir_key)
        for name, selection in desired.items()
    }
    records = {
        name: ShimRecord(name, host, profile, sha256_bytes(scripts[name]), sheba_bin)
        for name, (host, profile) in desired.items()
    }

    state_dir = resolve_state_dir(env)
    _check_state_overlap(directory, records, state_dir)
    # Reject protected names from older exports before creating the state lock.
    manifest = load_shim_manifest_readonly(state_dir) or ShimManifest()
    entries: list[ExportEntry] = []
    preflight_identities: dict[str, tuple[int, int] | None] = {}
    pruned: dict[str, tuple[int, int]] = {}
    with ExitStack() as stack:
        dir_fd = None
        # Pin an existing directory before taking the lock so an unsafe path leaves no writes.
        with suppress(FileNotFoundError):
            dir_fd = stack.enter_context(open_publish_dir(directory, create=False))
        if not dry_run:
            stack.enter_context(acquire_state_lock(state_dir))
            manifest = load_shim_manifest_readonly(state_dir) or ShimManifest()
        existing = manifest.directories.get(dir_key, {})
        retired = sorted(existing.keys() - records.keys()) if prune else []
        _check_state_overlap(directory, retired, state_dir)
        if dir_fd is None and not dry_run:
            dir_fd = stack.enter_context(open_publish_dir(directory, create=True))

        for name, record in records.items():
            contents, info = _check_existing_shim(dir_fd, name, existing.get(name), force=force)
            preflight_identities[name] = _file_identity(info) if info is not None else None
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
            _, info = _check_existing_shim(dir_fd, name, existing[name], force=force)
            if info is not None:
                pruned[name] = _file_identity(info)

        if not dry_run:
            assert dir_fd is not None
            manifest.directories[dir_key] = records if prune else existing | records
            payload = serialize_shim_manifest(manifest)

            ensure_private_dir(state_dir / "v1")
            for entry in entries:
                if entry["action"] != "unchanged":
                    name = entry["name"]
                    identity = preflight_identities[name]
                    atomic_write_at(
                        dir_fd,
                        name,
                        scripts[name],
                        mode=0o700,
                        allow_existing=force or identity is not None,
                        expected_identity=None if force else identity,
                    )
            for name, identity in pruned.items():
                if not unlink_at(dir_fd, name, expected_identity=identity):
                    raise ConflictOrDeniedError(
                        "retired shim changed during export", code="shim_conflict"
                    )
            atomic_write_bytes(state_dir, _MANIFEST_PATH, payload, mode=0o600, create_parents=True)

    return ExportResult(bin_dir=dir_key, dry_run=dry_run, entries=entries, pruned=list(pruned))


def _shim_loop() -> InvalidInputError:
    return InvalidInputError("shim recursion loop detected", code="shim_loop")


def _shim_directories(
    env: dict[str, str], machine: MachineConfig | None, manifest: ShimManifest, shim_dir: str | None
) -> set[Path]:
    active = _resolve_bin_dir(env, machine.export_bin_dir if machine is not None else None)
    directories = {active, *(Path(path) for path in manifest.directories)}
    if shim_dir is not None:
        directories.add(_resolve_bin_dir(env, shim_dir))
    return directories


def _file_identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _matches_shim_inode(binary_info: os.stat_result, manifest: ShimManifest) -> bool:
    identity = _file_identity(binary_info)
    for directory, records in manifest.directories.items():
        for name in records:
            try:
                info = os.stat(os.path.join(directory, name))
            except (FileNotFoundError, NotADirectoryError, UnicodeEncodeError):
                continue
            except OSError:
                raise StateIOError("could not inspect recorded shim identity") from None
            if _file_identity(info) == identity:
                return True
    return False


def _read_binary_header(binary: Path, info: os.stat_result) -> bytes:
    ambiguous = "ambiguous multi-link executable candidate on PATH"
    if info.st_nlink != 1:
        raise InvalidInputError(ambiguous, code="shim_loop")
    fd = os.open(binary, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or _file_identity(opened) != _file_identity(info):
            raise HostUnavailableError(
                "native host binary changed during resolution", code="invalid_host_binary"
            )
        if opened.st_nlink != 1:
            raise InvalidInputError(ambiguous, code="shim_loop")
        return os.read(fd, 4096)
    finally:
        os.close(fd)


def _resolve_native_binary(
    host: HostId,
    binary_name: str,
    cwd: str,
    env: dict[str, str],
    machine: MachineConfig | None,
    *,
    shim_dir: str | None = None,
) -> str:
    manifest = load_shim_manifest_readonly(resolve_state_dir(env)) or ShimManifest()
    directories = _shim_directories(env, machine, manifest, shim_dir)
    host_config = machine.hosts.get(host) if machine is not None else None
    configured = host_config.binary if host_config is not None else None
    if configured is not None:
        candidate = os.path.join(cwd, configured)
        missing = "configured native host binary is missing"
    else:
        path = env.get("PATH", "")
        search = (
            os.pathsep.join(os.path.join(cwd, part) for part in path.split(os.pathsep))
            if path
            else ""
        )
        candidate = shutil.which(binary_name, path=search)
        missing = "native host binary not found on PATH"
    if candidate is None:
        raise HostUnavailableError(missing, code="missing_host_binary")

    reject_protected_path(candidate)
    entry = Path(os.path.abspath(candidate))
    try:
        info = os.lstat(candidate)
        # A PATH directory can also be a symlink, so check the resolved path in either case.
        binary = Path(os.path.realpath(candidate, strict=True))
        reject_protected_path(binary)
        if binary != entry or stat.S_ISLNK(info.st_mode):
            info = binary.lstat()
        if not stat.S_ISREG(info.st_mode) or not os.access(binary, os.X_OK):
            raise HostUnavailableError(missing, code="missing_host_binary")
    except (OSError, ValueError):
        raise HostUnavailableError(missing, code="missing_host_binary") from None

    if any(
        entry.is_relative_to(directory) or binary.is_relative_to(directory)
        for directory in directories
    ):
        raise _shim_loop()
    if _matches_shim_inode(info, manifest):
        raise _shim_loop()
    try:
        if _MARKER_LINE in _read_binary_header(binary, info):
            raise _shim_loop()
    except OSError:
        raise HostUnavailableError(
            "native host binary could not be inspected", code="invalid_host_binary"
        ) from None
    return str(binary)


def _probe_env(env: dict[str, str]) -> dict[str, str]:
    return {key: env[key] for key in ("PATH", "HOME", "TERM", "TMPDIR") if key in env} | {
        "LC_ALL": "C"
    }


def _codex_package_version(binary: str) -> str | None:
    executable = Path(binary)
    for directory in executable.parents[:2]:
        try:
            data, _ = safe_read_bytes(directory, "package.json")
            package = json.loads(data, object_pairs_hook=_unique_object)
        except FileNotFoundError:
            continue
        except (PathError, ValueError, RecursionError):
            return None
        if not isinstance(package, dict) or package.get("name") not in ("@openai/codex", "codex"):
            return None
        entry = package.get("bin")
        if isinstance(entry, dict):
            entry = entry.get("codex")
        relpath = executable.relative_to(directory).as_posix()
        adjacent_sidecar = directory == executable.parent and "bin" not in package
        if not adjacent_sidecar and entry not in (relpath, f"./{relpath}"):
            return None
        version = package.get("version")
        return version if isinstance(version, str) else None
    return None


def _require_codex_pin(binary: str, pinned_version: str | None, env: dict[str, str]) -> None:
    if pinned_version is not None:
        version = _codex_package_version(binary)
        if version == pinned_version:
            return
        if version is None:
            expected = pinned_version.encode("ascii")
            try:
                with tempfile.TemporaryDirectory(
                    prefix="sheba-codex-probe-", dir=env.get("TMPDIR") or None
                ) as root:
                    result = subprocess.run(
                        [binary, "--version"],
                        cwd=root,
                        env={
                            "PATH": env.get("PATH", ""),
                            "HOME": root,
                            "CODEX_HOME": root,
                            "XDG_CONFIG_HOME": root,
                            "XDG_STATE_HOME": root,
                            "TMPDIR": root,
                            "LC_ALL": "C",
                        },
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        check=False,
                        timeout=5,
                    )
                if result.returncode == 0 and result.stdout.strip() in (
                    expected,
                    b"codex-cli " + expected,
                ):
                    return
            except (OSError, subprocess.TimeoutExpired):
                pass
    raise ConflictOrDeniedError(
        "Codex binary version does not have verified standalone isolation",
        code="unsupported_codex_backend",
    )


def _exec_host(argv: list[str], env: dict[str, str], cwd: str) -> NoReturn:
    if cwd:
        try:
            os.chdir(cwd)
        except OSError:
            raise InvalidInputError("launch cwd is unavailable", code="invalid_cwd") from None
    try:
        os.execve(argv[0], argv, env)
    except OSError:
        raise HostUnavailableError(
            "native host binary could not be executed", code="invalid_host_binary"
        ) from None


def launch_host(
    host: HostId | str,
    profile: str | None,
    host_args: list[str],
    env: dict[str, str],
    cwd: str | Path,
    *,
    shim_dir: str | None = None,
) -> NoReturn:
    """Resolve the final launch context and replace Sheba with the native process."""
    try:
        depth = int(env.get(_DEPTH_VAR, "0")) + 1
    except ValueError:
        raise _shim_loop() from None
    if depth != 1:
        raise _shim_loop()

    try:
        initial_cwd = os.path.realpath(cwd, strict=True)
        if not cwd or not os.path.isdir(initial_cwd):
            raise InvalidInputError("cwd must be an existing directory", code="invalid_cwd")
    except (OSError, ValueError):
        raise InvalidInputError("cwd must be an existing directory", code="invalid_cwd") from None
    adapter = get_adapter(host)
    machine, _ = load_machine_config(env)
    real_binary = _resolve_native_binary(
        adapter.host_id, adapter.binary_name, initial_cwd, env, machine, shim_dir=shim_dir
    )

    if len(host_args) == 1 and host_args[0] in _PROBES:
        _exec_host([real_binary, *host_args], _probe_env(env), initial_cwd)

    parsed = adapter.parse_args(host_args, initial_cwd)
    if parsed.has_oss_or_local_provider:
        raise InvalidInputError(
            "--oss and --local-provider are disallowed by Sheba policy",
            code="unmanaged_provider_override",
        )
    if adapter.host_id is HostId.CODEX and parsed.subcommand_kind == "fail_closed_unverified":
        raise ConflictOrDeniedError(
            "Codex backend mode lacks verified isolation and is blocked by Sheba",
            code="unsupported_codex_backend",
        )

    config = _load_worktree_config(parsed.effective_cwd, env)
    resolution = resolve_effective(
        config,
        effective_cwd=parsed.effective_cwd,
        env=env,
        host=adapter.host_id,
        subcommand=parsed.subcommand,
        cli_profile=parsed.cli_profile if parsed.cli_profile is not None else profile,
        cli_model=parsed.cli_model,
        cli_provider=parsed.cli_provider,
        reused_daemon_public_only=adapter.host_id is HostId.CODEX
        and parsed.subcommand_kind == "spawned_reused_daemon",
        enforce_required_env_vars=False,
        raise_on_denied=True,
    )
    projection = adapter.build_launch_projection(parsed, resolution, env, config, real_binary)

    scrubbed = resolution.env_vars_to_scrub | projection.extra_scrub_vars
    final_env = env | projection.env_updates
    for key in scrubbed:
        final_env.pop(key, None)
    final_env[_DEPTH_VAR] = str(depth)
    if not final_env.keys().isdisjoint(scrubbed):
        raise ConflictOrDeniedError(
            "launch environment still contains scrubbed bindings", code="env_scrub_violation"
        )
    provider = resolution.provider
    if (
        provider is not None
        and provider.auth_kind == "api-key"
        and (not provider.env_var or not final_env.get(provider.env_var))
    ):
        raise MissingBindingError(
            "required provider environment variable is missing after sanitization",
            code="missing_env_var",
        )
    if adapter.host_id is HostId.CODEX and parsed.subcommand_kind == "requires_no_daemon":
        _require_codex_pin(real_binary, adapter.capability().pinned_version, env)
    _exec_host(list(projection.argv), final_env, projection.effective_cwd)
