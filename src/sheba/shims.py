"""Export managed POSIX launchers and hand off to authorized native hosts."""

from __future__ import annotations

import json
import os
import stat
from collections.abc import Collection
from contextlib import ExitStack, suppress
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import NoReturn, TypedDict

from sheba.config import load_config, load_machine_config
from sheba.git_identity import resolve_worktree_details
from sheba.hosts import get_adapter
from sheba.policy import resolve_effective
from sheba.safeio import (
    MAX_DATA_FILE_BYTES,
    acquire_state_lock,
    atomic_write_at,
    atomic_write_bytes,
    ensure_private_dir,
    open_publish_dir,
    reject_protected_path,
    resolve_configured_binary,
    resolve_state_dir,
    sha256_bytes,
    unlink_at,
)
from sheba.shim_state import (
    _MANIFEST_PATH,
    _has_shim_marker,
    _owns_shim,
    _read_existing_shim,
    _reject_protected_shim_name,
    _resolve_bin_dir,
    load_shim_manifest_readonly,
    read_codex_package_version,
    render_shim_script,
    resolve_bin_dir,
    resolve_sheba_bin,
)
from sheba.shim_state import inspect_shim_status_readonly as inspect_shim_status_readonly
from sheba.shim_state import parse_shim_manifest as parse_shim_manifest
from sheba.types import (
    ID_RE,
    RESERVED_DEFAULT_SHIM_NAMES,
    ConflictOrDeniedError,
    HostId,
    HostUnavailableError,
    InvalidInputError,
    LoadedConfig,
    MachineConfig,
    MissingBindingError,
    PathError,
    ShimManifest,
    ShimRecord,
    StateIOError,
)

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
    schema_version: int = 1


@dataclass(frozen=True, kw_only=True)
class _PrunedExportResult(ExportResult):
    pruned: list[str]


def serialize_shim_manifest(manifest: ShimManifest) -> bytes:
    return (json.dumps(asdict(manifest), sort_keys=True, indent=2) + "\n").encode("utf-8")


def _export_manifest_payload(
    manifest: ShimManifest, dir_key: str, records: dict[str, ShimRecord], *, prune: bool
) -> bytes:
    updated = records if prune else manifest.directories.get(dir_key, {}) | records
    payload = serialize_shim_manifest(
        replace(manifest, directories=manifest.directories | {dir_key: updated})
    )
    if len(payload) > MAX_DATA_FILE_BYTES:
        raise ConflictOrDeniedError(
            "serialized file exceeds maximum supported size", code="file_too_large"
        )
    return payload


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

    directory, required_mode = resolve_bin_dir(env, config, bin_dir)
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
    # Validate persisted state before creating the state lock.
    manifest = load_shim_manifest_readonly(state_dir) or ShimManifest()
    entries: list[ExportEntry] = []
    preflight_identities: dict[str, tuple[int, int] | None] = {}
    pruned: dict[str, tuple[int, int]] = {}
    with ExitStack() as stack:
        dir_fd = None
        # Pin an existing directory before taking the lock so an unsafe path leaves no writes.
        with suppress(FileNotFoundError):
            dir_fd = stack.enter_context(
                open_publish_dir(directory, require_exact_mode=required_mode)
            )
        payload = _export_manifest_payload(manifest, dir_key, records, prune=prune)
        if not dry_run:
            stack.enter_context(acquire_state_lock(state_dir))
            locked_manifest = load_shim_manifest_readonly(state_dir) or ShimManifest()
            if locked_manifest != manifest:
                manifest = locked_manifest
                payload = _export_manifest_payload(manifest, dir_key, records, prune=prune)
        existing = manifest.directories.get(dir_key, {})
        retired = sorted(existing.keys() - records.keys()) if prune else []
        _check_state_overlap(directory, retired, state_dir)
        if dir_fd is None and not dry_run:
            dir_fd = stack.enter_context(
                open_publish_dir(directory, create=True, require_exact_mode=required_mode)
            )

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

    if prune:
        return _PrunedExportResult(
            bin_dir=dir_key, dry_run=dry_run, entries=entries, pruned=list(pruned)
        )
    return ExportResult(bin_dir=dir_key, dry_run=dry_run, entries=entries)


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


def _reject_credential_alias(
    info: os.stat_result, cwd: str, env: dict[str, str], machine: MachineConfig | None
) -> None:
    # Check named credential inodes without enumerating protected directories.
    home = Path(cwd, env.get("HOME") or Path.home())
    native_roots = {home / ".pi/agent", home / ".codex"}
    for variable in ("PI_CODING_AGENT_DIR", "CODEX_HOME"):
        if root := env.get(variable):
            native_roots.add(Path(cwd, root))
    if machine is not None:
        for host in machine.hosts.values():
            for root in (host.agent_dir, host.codex_home, host.public_codex_home):
                if root is not None:
                    native_roots.add(Path(cwd, root))
            native_roots.update(Path(instance.root_dir) for instance in host.instances.values())
    data_home = Path(cwd, env.get("XDG_DATA_HOME") or home / ".local/share")
    keyrings = {home / ".local/share/keyrings", data_home / "keyrings"}
    candidates = {
        home / ".netrc",
        home / "Library/Keychains/login.keychain-db",
        *(root / name for root in native_roots for name in ("auth.json", "credentials.json")),
        *(root / name for root in keyrings for name in ("default.keyring", "login.keyring")),
    }
    identity = _file_identity(info)
    for path in candidates:
        try:
            other = path.stat()
        except (FileNotFoundError, NotADirectoryError):
            continue
        if _file_identity(other) == identity:
            raise ConflictOrDeniedError(
                "native host binary aliases protected credential storage",
                code="protected_host_binary",
            )


def _read_binary_header(binary: Path, info: os.stat_result) -> bytes:
    fd = os.open(binary, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        opened = os.fstat(fd)
        if (
            not stat.S_ISREG(opened.st_mode)
            or _file_identity(opened) != _file_identity(info)
            or opened.st_nlink != info.st_nlink
        ):
            raise HostUnavailableError(
                "native host binary changed during resolution", code="invalid_host_binary"
            )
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
        if not os.path.isabs(configured) or configured.startswith("//"):
            raise InvalidInputError(
                "host binary must be an absolute path", code="invalid_host_binary"
            )
        reject_protected_path(configured)
        search = ""
        missing = "configured native host binary is missing"
    else:
        path = env.get("PATH", "")
        search = (
            os.pathsep.join(os.path.join(cwd, part) for part in path.split(os.pathsep))
            if path
            else ""
        )
        missing = "native host binary not found on PATH"
    candidate = resolve_configured_binary(configured, binary_name, search)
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
        if info.st_nlink > 1:
            _reject_credential_alias(info, cwd, env, machine)
        if _has_shim_marker(_read_binary_header(binary, info)):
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


def _probe_codex_version(binary: str, pinned_version: str, env: dict[str, str]) -> bool:
    import subprocess
    import tempfile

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
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0 and result.stdout.strip() in (expected, b"codex-cli " + expected)


def _require_codex_pin(
    binary: str, pinned_version: str | None, env: dict[str, str], *, backend: str
) -> None:
    if pinned_version is not None:
        version = read_codex_package_version(binary)
        if version == pinned_version or (
            version is None and _probe_codex_version(binary, pinned_version, env)
        ):
            return
    raise ConflictOrDeniedError(
        f"Codex binary version does not have verified {backend} isolation",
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
    if adapter.host_id is HostId.CODEX:
        backend = "foreground app-server" if parsed.subcommand == "app-server" else "standalone"
        _require_codex_pin(real_binary, adapter.capability().pinned_version, env, backend=backend)
    _exec_host(list(projection.argv), final_env, projection.effective_cwd)
