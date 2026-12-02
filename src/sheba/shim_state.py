"""Read-only inspection of exported launcher scripts and their manifest."""

from __future__ import annotations

import json
import os
import stat
import sys
from contextlib import suppress
from pathlib import Path

from sheba.safeio import (
    find_executable_in_path,
    is_protected_segment,
    open_publish_dir,
    reject_path_interpolation,
    reject_protected_path,
    resolve_state_dir,
    safe_read_bytes,
    safe_read_bytes_at,
    safe_stat_at,
    sha256_bytes,
)
from sheba.types import (
    HEX64_RE,
    ID_RE,
    SHIM_MARKER,
    HostId,
    HostUnavailableError,
    InvalidInputError,
    LoadedConfig,
    PathError,
    ProfileConfig,
    ShimManifest,
    ShimRecord,
    StateIOError,
)

_MANIFEST_PATH = "v1/shims.json"
_MARKER_LINE = SHIM_MARKER.encode("utf-8")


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
        is_protected_segment(name)
        or not ID_RE.fullmatch(name)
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
    except PathError as exc:
        if exc.code == "file_too_large":
            raise _corrupt_manifest() from None
        raise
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
) -> tuple[Path, int | None]:
    """Resolve the export directory and its exact mode requirement."""
    machine = loaded_config.machine_config if loaded_config is not None else None
    configured = cli_bin_dir
    if configured is None and machine is not None:
        configured = machine.export_bin_dir
    return _resolve_bin_dir(env, configured), 0o700 if configured is None else None


def read_codex_package_version(binary_path: str) -> str | None:
    """Read the version for a resolved npm Codex launcher without executing it."""
    executable = Path(binary_path)
    for directory in executable.parents[:2]:
        try:
            data, _ = safe_read_bytes(directory, "package.json")
            package = json.loads(data, object_pairs_hook=_unique_object)
        except FileNotFoundError:
            continue
        except (PathError, ValueError, RecursionError):
            return None
        if not isinstance(package, dict) or package.get("name") != "@openai/codex":
            return None
        bin_value = package.get("bin")
        if isinstance(bin_value, dict):
            bin_value = bin_value.get("codex")
        entry = executable.relative_to(directory).as_posix()
        if bin_value not in (entry, f"./{entry}"):
            return None
        version = package.get("version")
        return version if isinstance(version, str) else None
    return None


def resolve_sheba_bin(env: dict[str, str]) -> str:
    """Find the executable console entry point used by generated launchers."""
    invoked = Path(sys.argv[0])
    if invoked.name == "sheba" and invoked.is_file() and os.access(invoked, os.X_OK):
        return "/" + os.path.abspath(invoked).lstrip("/")
    installed = find_executable_in_path("sheba", env.get("PATH", ""))
    if installed is not None:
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
    import shlex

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
    directory, required_mode = resolve_bin_dir(env, loaded_config)
    manifest = load_shim_manifest_readonly(resolve_state_dir(env))
    record = manifest.directories.get(str(directory), {}).get(name) if manifest else None
    status = "conflict"
    try:
        with open_publish_dir(directory, require_exact_mode=required_mode) as dir_fd:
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
