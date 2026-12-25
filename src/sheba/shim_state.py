"""Read-only inspection of exported launchers, their manifest, and native binaries."""

from __future__ import annotations

import errno
import json
import os
import re
import stat
import struct
import sys
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from sheba import safeio
from sheba.safeio import (
    check_executable_access,
    contains_secret_component,
    find_executable_in_dirs,
    find_executable_in_path,
    is_canonical_utf8_posix_path,
    is_executable_file,
    is_io_oserror,
    is_protected_segment,
    native_root_env_var,
    open_publish_dir,
    path_from_utf8_surrogateescape,
    realpath_preserving_io,
    reject_path_interpolation,
    reject_protected_path,
    reraise_if_io_error,
    resolve_configured_binary,
    resolve_home_dir,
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
    ConflictOrDeniedError,
    ExitCode,
    HostId,
    HostInstance,
    HostUnavailableError,
    InvalidInputError,
    LoadedConfig,
    MachineConfig,
    PathError,
    ProfileConfig,
    ShimManifest,
    ShimRecord,
    StateIOError,
    Visibility,
)

_MANIFEST_PATH = "v1/shims.json"
_MARKER_LINE = SHIM_MARKER.encode("utf-8")
DEFAULT_SHIM_HOSTS = (HostId.PI, HostId.CODEX, HostId.AGY)
_PI_PACKAGES = ("@earendil-works/pi-coding-agent", "@mariozechner/pi-coding-agent")
_PI_VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")


def export_hosts(*, include_unverified: bool = False) -> tuple[HostId, ...]:
    return tuple(HostId) if include_unverified else DEFAULT_SHIM_HOSTS


def _corrupt_manifest() -> StateIOError:
    return StateIOError("corrupt or schema-invalid v1/shims.json", code="corrupt_shim_manifest")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def _validate_recorded_path(path: object) -> str:
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or path.startswith("//")
        or not is_canonical_utf8_posix_path(path)
        or os.path.normpath(path) != path
    ):
        raise _corrupt_manifest()
    try:
        reject_protected_path(path)
    except PathError:
        raise _corrupt_manifest() from None
    return path_from_utf8_surrogateescape(path)


def _reject_protected_shim_name(name: str) -> None:
    if is_protected_segment(name):
        raise InvalidInputError("shim name targets protected storage", code="invalid_shim_name")


def is_credential_shaped_shim_name(name: str, host: HostId | None = None) -> bool:
    """Check a shim label and its suffixes after any host prefix."""
    # Check all delimited suffixes even when the caller supplies a host.
    return contains_secret_component(name)


def redact_shim_name(name: str) -> str:
    """Replace a credential-shaped shim label with a fixed placeholder."""
    return "<redacted>" if is_credential_shaped_shim_name(name) else name


def _parse_record(name: str, data: object) -> ShimRecord:
    if not isinstance(data, dict) or data.keys() != {
        "name",
        "host",
        "profile",
        "sha256",
        "sheba_bin",
    }:
        raise _corrupt_manifest()
    host, profile, digest = data["host"], data["profile"], data["sha256"]
    if (
        is_protected_segment(name)
        or not ID_RE.fullmatch(name)
        or data["name"] != name
        or not isinstance(host, str)
        or host not in HostId
        or (profile is not None and (not isinstance(profile, str) or not ID_RE.fullmatch(profile)))
        or not isinstance(digest, str)
        or not HEX64_RE.fullmatch(digest)
    ):
        raise _corrupt_manifest()
    sheba_bin = _validate_recorded_path(data["sheba_bin"])
    return ShimRecord(name, HostId(host), profile, digest, sheba_bin)


def _reject_json_constant(token: str) -> None:
    raise ValueError(f"invalid JSON constant: {token}")


def parse_shim_manifest(raw_bytes: bytes) -> ShimManifest:
    """Validate every recorded export directory against the closed v1 schema."""
    try:
        data = json.loads(
            raw_bytes.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_json_constant,
        )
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
        directory = _validate_recorded_path(directory)
        if directory in directories or not isinstance(entries, dict):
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
        data_home = env.get("XDG_DATA_HOME") or os.path.join(
            resolve_home_dir(env), ".local", "share"
        )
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
    default_dir = _resolve_bin_dir(env, None)
    resolved = _resolve_bin_dir(env, configured)
    return resolved, 0o700 if resolved == default_dir else None


def denied_private_instance_roots(
    instances: Iterable[HostInstance],
    *,
    authorized_instance: HostInstance | None = None,
    host: HostId | None = None,
) -> tuple[str, ...]:
    """Return non-public roots outside the authorized instance selection."""
    return tuple(
        instance.root_dir
        for instance in instances
        if (host is None or instance.host is host)
        and instance.visibility is not Visibility.PUBLIC
        and not (
            authorized_instance is not None
            and authorized_instance.visibility is not Visibility.PUBLIC
            and instance.host is authorized_instance.host
            and instance.id == authorized_instance.id
        )
    )


def _denied_machine_instance_roots(
    machine: MachineConfig | None, *, authorized_instance: HostInstance | None
) -> tuple[str, ...]:
    if machine is None:
        return ()
    instances = (
        instance for settings in machine.hosts.values() for instance in settings.instances.values()
    )
    return denied_private_instance_roots(instances, authorized_instance=authorized_instance)


def path_uses_denied_instance_root(
    paths: Iterable[str | Path],
    denied_roots: Sequence[str],
    *,
    check_overlap: bool = False,
) -> bool:
    """Check both lexical and symlink-resolved paths against denied roots."""
    if not denied_roots:
        return False
    try:
        denied_paths = tuple(
            denied
            for root in denied_roots
            for denied in (Path(os.path.abspath(root)), Path(realpath_preserving_io(root)))
        )
        return any(
            candidate.is_relative_to(denied) or (check_overlap and denied.is_relative_to(candidate))
            for path in paths
            for candidate in (Path(os.path.abspath(path)), Path(realpath_preserving_io(path)))
            for denied in denied_paths
        )
    except (OSError, ValueError) as exc:
        reraise_if_io_error(exc)
        return True


def _reject_denied_host_paths(
    paths: Iterable[str | Path], denied_roots: Sequence[str], *, kind: Literal["binary", "package"]
) -> None:
    if path_uses_denied_instance_root(paths, denied_roots):
        raise ConflictOrDeniedError(
            f"native host {kind} lies inside an unauthorized private instance",
            code="private_instance_denied",
        )


def is_pi_standalone_candidate(binary: str) -> bool:
    path = Path(binary)
    return path.name == "pi" and _is_pi_elf(path)


def _is_pi_elf(binary: Path) -> bool:
    try:
        info = binary.stat()
        # A multiply linked executable is identified without a readable open.
        return info.st_nlink == 1 and _read_binary_header(binary, info).startswith(b"\x7fELF")
    except (FileNotFoundError, IsADirectoryError):
        return False


@contextmanager
def open_pi_standalone(binary: str, *, denied_roots: Sequence[str] = ()) -> Iterator[int]:
    """Pin the release Pi executable and verify every bundled member."""
    from sheba.presets.inventory import (
        PI_STANDALONE_DIGEST,
        pi_standalone_target,
        standalone_identity,
    )

    path = Path(binary)
    _reject_denied_host_paths((path,), denied_roots, kind="binary")
    if path.name == "pi" and not path_uses_denied_instance_root(
        (path.parent,), denied_roots, check_overlap=True
    ):
        try:
            with open_digest_pinned_artifact(binary, PI_STANDALONE_DIGEST) as artifact:
                if artifact is not None:
                    fd, hashed = artifact
                    if standalone_identity(pi_standalone_target(), path, fd, hashed) is not None:
                        yield fd
                        return
        except HostUnavailableError as exc:
            if exc.code != "preset_host_mismatch":
                raise
    raise HostUnavailableError(
        "Pi standalone distribution is unverified", code="invalid_host_binary"
    )


@contextmanager
def open_pi_launch_binary(
    binary: str, *, denied_roots: Sequence[str] = (), standalone: bool = False
) -> Iterator[int | None]:
    from sheba.presets.inventory import PI_STANDALONE_VERSION

    _reject_denied_host_paths((binary,), denied_roots, kind="binary")
    if standalone or is_pi_standalone_candidate(binary):
        with open_pi_standalone(binary, denied_roots=denied_roots) as fd:
            yield fd
        return
    version = read_pi_package_version(binary, denied_roots=denied_roots)
    if version != PI_STANDALONE_VERSION:
        raise HostUnavailableError("Pi version is unsupported", code="host_version_unverified")
    yield None


def read_pi_package_version(binary_path: str, *, denied_roots: Sequence[str] = ()) -> str | None:
    """Identify a resolved Pi standalone distribution or npm launcher without executing it."""
    _reject_denied_host_paths((binary_path,), denied_roots, kind="package")
    executable = Path(binary_path)
    if is_pi_standalone_candidate(binary_path):
        from sheba.presets.inventory import PI_STANDALONE_VERSION

        try:
            with open_pi_standalone(binary_path, denied_roots=denied_roots):
                return PI_STANDALONE_VERSION
        except HostUnavailableError:
            return None
    for directory in executable.parents[:3]:
        _reject_denied_host_paths(
            (directory, directory / "package.json"), denied_roots, kind="package"
        )
        try:
            data, _ = safe_read_bytes(directory, "package.json")
            package = json.loads(
                data.decode("utf-8-sig"),
                object_pairs_hook=_unique_object,
                parse_constant=_reject_json_constant,
            )
        except FileNotFoundError:
            continue
        except (PathError, ValueError, RecursionError) as exc:
            reraise_if_io_error(exc)
            return None
        if not isinstance(package, dict):
            return None
        if package.get("name") not in _PI_PACKAGES:
            # Ancillary ESM/CJS scope markers (e.g. {"type": "module"}) have no package identity.
            if "name" not in package and "version" not in package and "bin" not in package:
                continue
            return None
        bin_map = package.get("bin")
        entry = executable.relative_to(directory).as_posix()
        version = package.get("version")
        if (
            isinstance(bin_map, dict)
            and bin_map.get("pi") in (entry, f"./{entry}")
            and isinstance(version, str)
            and _PI_VERSION_RE.fullmatch(version)
        ):
            return version
        return None
    return None


def inspect_codex_package_version(
    binary_path: str,
    *,
    denied_roots: Sequence[str] = (),
    strict: bool = True,
) -> tuple[Literal["present", "absent", "invalid"], str | None]:
    """Classify npm or standalone Codex version metadata without running the binary."""
    _reject_denied_host_paths((binary_path,), denied_roots, kind="package")
    executable = Path(binary_path)
    saw_npm_metadata = False
    npm_stopped = False
    versions: set[str] = set()
    for directory in executable.parents[:2]:
        entry = executable.relative_to(directory).as_posix()
        entrypoints = (entry, f"./{entry}")
        if not npm_stopped:
            _reject_denied_host_paths(
                (directory, directory / "package.json"), denied_roots, kind="package"
            )
            try:
                data, _ = safe_read_bytes(directory, "package.json")
                package = json.loads(
                    data.decode("utf-8-sig"),
                    object_pairs_hook=_unique_object,
                    parse_constant=_reject_json_constant,
                )
            except FileNotFoundError:
                pass
            except (PathError, ValueError, RecursionError) as exc:
                reraise_if_io_error(exc)
                saw_npm_metadata = True
                npm_stopped = True
            else:
                saw_npm_metadata = True
                if not isinstance(package, dict):
                    npm_stopped = True
                elif package.get("name") == "@openai/codex":
                    version = package.get("version")
                    bin_value = package.get("bin")
                    if isinstance(bin_value, dict):
                        bin_value = bin_value.get("codex")
                    if isinstance(version, str) and bin_value in entrypoints:
                        if not strict:
                            return "present", version
                        versions.add(version)
                    else:
                        npm_stopped = True
                elif "name" in package or "version" in package or "bin" in package:
                    npm_stopped = True
            if npm_stopped and strict:
                return "invalid", None
        _reject_denied_host_paths(
            (directory, directory / "codex-package.json"), denied_roots, kind="package"
        )
        try:
            data, _ = safe_read_bytes(directory, "codex-package.json")
            package = json.loads(
                data.decode("utf-8"),
                object_pairs_hook=_unique_object,
                parse_constant=_reject_json_constant,
            )
        except FileNotFoundError:
            continue
        except (PathError, ValueError, RecursionError) as exc:
            reraise_if_io_error(exc)
            return "invalid", None
        if (
            not isinstance(package, dict)
            or not isinstance(version := package.get("version"), str)
            or type(package.get("layoutVersion")) is not int
            or package["layoutVersion"] != 1
            or package.get("variant") != "codex"
            or package.get("entrypoint") not in entrypoints
        ):
            return "invalid", None
        if not strict:
            return "present", version
        versions.add(version)
    if len(versions) == 1:
        return "present", versions.pop()
    return ("invalid" if saw_npm_metadata or versions else "absent"), None


def read_codex_package_version(binary_path: str, *, denied_roots: Sequence[str] = ()) -> str | None:
    """Read version metadata, allowing a standalone manifest after invalid npm metadata."""
    _, version = inspect_codex_package_version(binary_path, denied_roots=denied_roots, strict=False)
    return version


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
            except OSError as exc:
                if is_io_oserror(exc):
                    raise StateIOError("could not inspect recorded shim identity") from None
                raise ConflictOrDeniedError(
                    "could not verify host binary against unreadable recorded shim directory",
                    code="unverifiable_shim_identity",
                ) from None
            if _file_identity(info) == identity:
                return True
    return False


def _reject_credential_alias(
    info: os.stat_result, cwd: str, env: dict[str, str], machine: MachineConfig | None
) -> None:
    # Check named credential inodes without enumerating protected directories.
    home = Path(cwd, env.get("HOME") or Path.home())
    native_roots = {home / ".pi/agent", home / ".codex", home / ".gemini"}
    for host_id in HostId:
        variable = native_root_env_var(host_id)
        if variable is not None and (root := env.get(variable)):
            native_roots.add(Path(cwd, root))
    if machine is not None:
        for host in machine.hosts.values():
            for root in (
                host.agent_dir,
                host.codex_home,
                host.public_codex_home,
                host.root_dir,
                host.public_root_dir,
            ):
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


def read_host_package_version(
    host: HostId, binary_path: str, *, denied_roots: Sequence[str] = ()
) -> str | None:
    """Read known host package metadata without falling back to another host's reader."""
    reader = {HostId.PI: read_pi_package_version, HostId.CODEX: read_codex_package_version}.get(
        host
    )
    return reader(binary_path, denied_roots=denied_roots) if reader is not None else None


@contextmanager
def open_digest_pinned_binary(binary: str, expected_sha256: str | None) -> Iterator[int | None]:
    """Pin the file descriptor used for inspection of a known native binary."""
    with open_digest_pinned_artifact(binary, expected_sha256) as artifact:
        yield artifact[0] if artifact else None


@contextmanager
def open_digest_pinned_artifact(
    binary: str, expected_sha256: str | None
) -> Iterator[tuple[int, os.stat_result] | None]:
    """Return the descriptor with the exact file state checked while hashing it."""
    from hashlib import file_digest

    if expected_sha256 is None:
        yield None
        return
    # Binary resolution already returned a canonical path. Pin that name without
    # following a replacement symlink into a different native root.
    path = Path(binary)
    reject_protected_path(path)
    with (
        safeio._directory_fd(path.parent) as parent_fd,
        safeio._regular_file_fd(parent_fd, path.name, os.O_RDONLY) as (fd, original),
    ):
        with os.fdopen(os.dup(fd), "rb") as stream:
            digest = file_digest(stream, "sha256").hexdigest()
        observed = os.fstat(fd)
        stable = (original.st_size, original.st_mtime_ns, original.st_ctime_ns) == (
            observed.st_size,
            observed.st_mtime_ns,
            observed.st_ctime_ns,
        )
        yield (fd, observed) if stable and digest == expected_sha256 else None


def resolve_trusted_host_binary(
    host: HostId,
    binary_name: str,
    cwd: str,
    env: dict[str, str],
    machine: MachineConfig | None,
    *,
    shim_dir: str | None = None,
    authorized_instance: HostInstance | None = None,
) -> str:
    """Resolve a native executable using read-only identity and recursion checks."""
    denied_roots = _denied_machine_instance_roots(machine, authorized_instance=authorized_instance)
    host_config = machine.hosts.get(host) if machine is not None else None
    configured = host_config.binary if host_config is not None else None
    if configured is not None:
        if not os.path.isabs(configured) or configured.startswith("//"):
            raise InvalidInputError(
                "host binary must be an absolute path", code="invalid_host_binary"
            )
        reject_protected_path(configured)
        candidate = resolve_configured_binary(configured, binary_name, "")
        missing = "configured native host binary is missing"
    else:
        raw_path = env.get("PATH")
        if raw_path is None:
            search_dirs = os.defpath.split(os.pathsep)
        else:
            search_dirs = [os.path.join(cwd, part) for part in raw_path.split(os.pathsep)]
        candidate = find_executable_in_dirs(binary_name, search_dirs)
        missing = "native host binary not found on PATH"
    if candidate is None:
        raise HostUnavailableError(missing, code="missing_host_binary")

    reject_protected_path(candidate)
    manifest = load_shim_manifest_readonly(resolve_state_dir(env)) or ShimManifest()
    directories = _shim_directories(env, machine, manifest, shim_dir)
    entry = Path(os.path.abspath(candidate))
    if any(entry.is_relative_to(directory) for directory in directories):
        raise _shim_loop()
    try:
        info = os.lstat(candidate)
        # A PATH directory can also be a symlink, so check the resolved path in either case.
        binary = Path(os.path.realpath(candidate, strict=True))
        reject_protected_path(binary)
        if binary != entry or stat.S_ISLNK(info.st_mode):
            info = binary.lstat()
        if not stat.S_ISREG(info.st_mode) or not check_executable_access(binary):
            raise HostUnavailableError(missing, code="missing_host_binary")
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        raise HostUnavailableError(missing, code="missing_host_binary") from None
    except ValueError:
        raise HostUnavailableError(missing, code="missing_host_binary") from None

    if any(binary.is_relative_to(directory) for directory in directories):
        raise _shim_loop()
    if _matches_shim_inode(info, manifest):
        raise _shim_loop()
    _reject_denied_host_paths((candidate, entry, binary), denied_roots, kind="binary")
    try:
        if info.st_nlink == 1:
            if _has_shim_marker(_read_binary_header(binary, info)):
                raise _shim_loop()
        else:
            _reject_credential_alias(info, cwd, env, machine)
            root_owned = info.st_uid == 0 and os.geteuid() != 0
            if stat.S_IMODE(info.st_mode) & 0o022 or (
                not root_owned
                and read_host_package_version(host, str(binary), denied_roots=denied_roots) is None
            ):
                raise ConflictOrDeniedError(
                    "multiply-linked host binary cannot be verified safely",
                    code="ambiguous_host_binary",
                )
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        raise HostUnavailableError(
            "native host binary could not be inspected", code="invalid_host_binary"
        ) from None
    return str(binary)


_ENV_S_ESCAPES = {
    "_": " ",
    "t": "\t",
    "n": "\n",
    "r": "\r",
    "f": "\f",
    "v": "\v",
    "#": "#",
    "$": "$",
    "'": "'",
    '"': '"',
    "\\": "\\",
}
_ENV_S_VALID_ESCAPES = frozenset(_ENV_S_ESCAPES) | {"c"}
_ENV_S_VAR_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ENV_OPTION_SPECS: dict[str, str] = {
    "ignore-environment": "no_arg",
    "debug": "no_arg",
    "list-signal-handling": "no_arg",
    "chdir": "req_arg",
    "unset": "req_arg",
    "split-string": "req_arg",
    "argv0": "req_arg",
    "default-signal": "opt_arg",
    "ignore-signal": "opt_arg",
    "block-signal": "opt_arg",
    "null": "non_exec",
    "help": "non_exec",
    "version": "non_exec",
}
_ENV_CAP_CACHE: dict[
    tuple[int, int, int, int], tuple[bool, frozenset[str], frozenset[str], frozenset[str]]
] = {}
_ENV_MAX_SCAN_BYTES = 32 * 1024 * 1024


def _is_trusted_env_binary_stat(info: os.stat_result) -> bool:
    if not stat.S_ISREG(info.st_mode) or info.st_size > _ENV_MAX_SCAN_BYTES:
        return False
    if info.st_nlink == 1:
        return True
    # System multicall binaries (e.g. Ubuntu rust-coreutils) may hardlink root-owned utilities.
    return info.st_uid == 0 and (info.st_mode & 0o022) == 0


def _inspect_env_capabilities(
    env_path: str,
) -> tuple[bool, frozenset[str], frozenset[str], frozenset[str]]:
    """Statically inspect supported options of an `env` binary without executing it."""
    default_uncertain = (False, frozenset(), frozenset({"i"}), frozenset({"u"}))
    try:
        reject_protected_path(env_path)
        target = realpath_preserving_io(env_path, strict=True)
        reject_protected_path(target)
        info = os.lstat(target)
    except (OSError, PathError, ConflictOrDeniedError) as exc:
        if isinstance(exc, OSError) and is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        if isinstance(exc, PathError) and exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
            raise
        return default_uncertain
    if sys.platform == "darwin" and target == "/usr/bin/env":
        return (False, frozenset(), frozenset({"i", "v"}), frozenset({"u", "S", "P"}))
    if not _is_trusted_env_binary_stat(info):
        return default_uncertain
    cache_key = (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size)
    if (cached := _ENV_CAP_CACHE.get(cache_key)) is not None:
        return cached
    try:
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        return default_uncertain
    try:
        opened = os.fstat(fd)
        if not _is_trusted_env_binary_stat(opened) or (opened.st_dev, opened.st_ino) != (
            info.st_dev,
            info.st_ino,
        ):
            return default_uncertain
        chunks: list[bytes] = []
        remaining = opened.st_size + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        return default_uncertain
    finally:
        os.close(fd)
    if b"(uutils coreutils)" in data:
        # Check uutils before GNU because uutils help text can mention "GNU coreutils",
        # while Rust option strings in .rodata are not NUL-delimited like C getopt tables.
        longs = frozenset(name for name in _ENV_OPTION_SPECS if name.encode("ascii") in data) | {
            "help",
            "version",
        }
        short_no_arg = frozenset({"i"} | ({"v"} if "debug" in longs else set()))
        short_req = frozenset(
            {"u"}
            | ({"C"} if "chdir" in longs else set())
            | ({"S"} if "split-string" in longs else set())
            | ({"a"} if "argv0" in longs else set())
        )
        result = (True, longs, short_no_arg, short_req)
    elif b"GNU coreutils" in data:
        longs = frozenset(
            name for name in _ENV_OPTION_SPECS if (b"\x00" + name.encode("ascii") + b"\x00") in data
        )
        short_no_arg = frozenset({"i"} | ({"v"} if "debug" in longs else set()))
        short_req = frozenset(
            {"u"}
            | ({"C"} if "chdir" in longs else set())
            | ({"S"} if "split-string" in longs else set())
            | ({"a"} if "argv0" in longs else set())
        )
        result = (True, longs, short_no_arg, short_req)
    else:
        result = default_uncertain
    _ENV_CAP_CACHE[cache_key] = result
    return result


def _resolve_env_long_option(prefix: str, supported_longs: frozenset[str]) -> str | None:
    if not prefix:
        return None
    if prefix in supported_longs:
        return prefix
    matches = [name for name in supported_longs if name.startswith(prefix)]
    return matches[0] if len(matches) == 1 else None


def _expand_env_s_var(
    payload: str, index: int, env: Mapping[str, str]
) -> tuple[str | None, int] | None:
    if index + 1 >= len(payload) or payload[index + 1] != "{":
        return None
    end = payload.find("}", index + 2)
    if end == -1:
        return None
    name = payload[index + 2 : end]
    if _ENV_S_VAR_RE.fullmatch(name) is None:
        return None
    return (env.get(name), end + 1)


def _split_env_s(payload: str, env: Mapping[str, str]) -> list[str] | None:
    """Split a GNU coreutils `env -S` argument string."""
    tokens: list[str] = []
    current: list[str] = []
    in_token = False
    quote: str | None = None
    index = 0
    length = len(payload)
    # GNU coreutils env.c skips leading C isspace() before token splitting.
    while index < length and payload[index] in (" ", "\t", "\n", "\v", "\f", "\r"):
        index += 1
    while index < length:
        char = payload[index]
        if quote == "'":
            if char == "'":
                quote = None
                index += 1
            elif char == "\\":
                if index + 1 >= length:
                    return None
                nxt = payload[index + 1]
                if nxt not in _ENV_S_VALID_ESCAPES:
                    return None
                current.append(nxt if nxt in ("'", "\\") else "\\" + nxt)
                index += 2
            else:
                current.append(char)
                index += 1
            continue
        if quote == '"':
            if char == '"':
                quote = None
                index += 1
            elif char == "\\":
                if index + 1 >= length:
                    return None
                nxt = payload[index + 1]
                if nxt not in _ENV_S_ESCAPES:
                    return None
                current.append(_ENV_S_ESCAPES[nxt])
                index += 2
            elif char == "$":
                expanded = _expand_env_s_var(payload, index, env)
                if expanded is None:
                    return None
                value, index = expanded
                if value is not None:
                    current.append(value)
            else:
                current.append(char)
                index += 1
            continue
        if char in (" ", "\t"):
            if in_token:
                tokens.append("".join(current))
                current = []
                in_token = False
            index += 1
            continue
        if char == "#" and not in_token:
            break
        if char in ("'", '"'):
            quote = char
            in_token = True
            index += 1
            continue
        if char == "\\":
            if index + 1 >= length:
                return None
            nxt = payload[index + 1]
            if nxt not in _ENV_S_VALID_ESCAPES:
                return None
            index += 2
            if nxt == "c":
                break
            if nxt == "_":
                if in_token:
                    tokens.append("".join(current))
                    current = []
                    in_token = False
                continue
            current.append(_ENV_S_ESCAPES[nxt])
            in_token = True
            continue
        if char == "$":
            expanded = _expand_env_s_var(payload, index, env)
            if expanded is None:
                return None
            value, index = expanded
            if value is not None:
                current.append(value)
                in_token = True
            continue
        current.append(char)
        in_token = True
        index += 1
    if quote is not None:
        return None
    if in_token:
        tokens.append("".join(current))
    return tokens


_MACH_O_MAGICS = (
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
)


_ELF_MAX_PHDR_BYTES = 65536
_ELF_MAX_INTERP_BYTES = 4096
_ENV_MULTICALL_NAMES = frozenset(
    {"busybox", "coreutils", "rust-coreutils", "toybox", "uutils-coreutils"}
)
_EXECVP_CONTINUE_ERRNOS = frozenset({errno.ENOENT, errno.EACCES, errno.ENOTDIR})
_LINUX_ELF_ABIS: dict[str, frozenset[tuple[int, int, int]]] = {
    "x86_64": frozenset({(2, 1, 62), (1, 1, 3)}),
    "amd64": frozenset({(2, 1, 62), (1, 1, 3)}),
    "i386": frozenset({(1, 1, 3)}),
    "i686": frozenset({(1, 1, 3)}),
    "aarch64": frozenset({(2, 1, 183), (1, 1, 40)}),
    "arm64": frozenset({(2, 1, 183), (1, 1, 40)}),
    "armv7l": frozenset({(1, 1, 40)}),
    "armv6l": frozenset({(1, 1, 40)}),
    "arm": frozenset({(1, 1, 40)}),
    "riscv64": frozenset({(2, 1, 243)}),
    "ppc64le": frozenset({(2, 1, 21)}),
    "s390x": frozenset({(2, 2, 22)}),
    "loongarch64": frozenset({(2, 1, 258)}),
}


def _elf_header_identity(header: bytes) -> tuple[int, int, int] | None:
    """Return (ei_class, ei_data, e_machine) if header is a runnable ELF for this host."""
    if (
        not header.startswith(b"\x7fELF")
        or len(header) < 52
        or header[4] not in (1, 2)
        or header[5] not in (1, 2)
        or len(header) < (64 if header[4] == 2 else 52)
    ):
        return None
    ei_class = header[4]
    ei_data = header[5]
    endian = "<" if ei_data == 1 else ">"
    e_type, e_machine = struct.unpack_from(f"{endian}HH", header, 16)
    if e_type not in (2, 3):
        return None
    identity = (ei_class, ei_data, e_machine)
    if sys.platform == "linux":
        supported = _LINUX_ELF_ABIS.get(os.uname().machine.lower())
        if supported is not None and identity not in supported:
            return None
    return identity


def _elf_phdr_table(header: bytes, file_size: int) -> tuple[str, bool, int, int, int] | None:
    """Validate and return (endian, is_64, e_phoff, expected_phentsize, ph_table_size)."""
    endian = "<" if header[5] == 1 else ">"
    is_64 = header[4] == 2
    if is_64:
        e_phoff = struct.unpack_from(f"{endian}Q", header, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", header, 54)
        expected_phentsize = 56
    else:
        e_phoff = struct.unpack_from(f"{endian}I", header, 28)[0]
        e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", header, 42)
        expected_phentsize = 32
    ph_table_size = e_phnum * e_phentsize
    if (
        e_phnum < 1
        or e_phentsize != expected_phentsize
        or ph_table_size <= 0
        or ph_table_size > _ELF_MAX_PHDR_BYTES
        or e_phoff + ph_table_size > file_size
    ):
        return None
    return (endian, is_64, e_phoff, expected_phentsize, ph_table_size)


def _has_native_executable_magic(header: bytes) -> bool:
    if sys.platform == "linux":
        return _elf_header_identity(header) is not None
    if sys.platform == "darwin":
        return len(header) >= 28 and header.startswith(_MACH_O_MAGICS)
    return _elf_header_identity(header) is not None or (
        len(header) >= 28 and header.startswith(_MACH_O_MAGICS)
    )


def _pread_exact(fd: int, size: int, offset: int) -> bytes | None:
    chunks: list[bytes] = []
    remaining = size
    cursor = offset
    while remaining > 0:
        try:
            chunk = os.pread(fd, remaining, cursor)
        except OSError as exc:
            if is_io_oserror(exc):
                raise PathError(
                    "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                ) from None
            return None
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
        cursor += len(chunk)
    return b"".join(chunks)


def _elf_validate_phdrs(
    fd: int, header: bytes, file_size: int
) -> tuple[str, bool, int, bytes] | None:
    """Read bounded ELF program headers and require at least one valid PT_LOAD segment."""
    phdr_info = _elf_phdr_table(header, file_size)
    if phdr_info is None:
        return None
    endian, is_64, e_phoff, expected_phentsize, ph_table_size = phdr_info
    phdrs = _pread_exact(fd, ph_table_size, e_phoff)
    if phdrs is None:
        return None
    has_load = False
    for offset in range(0, ph_table_size, expected_phentsize):
        p_type = struct.unpack_from(f"{endian}I", phdrs, offset)[0]
        if p_type != 1:  # PT_LOAD
            continue
        if is_64:
            p_offset = struct.unpack_from(f"{endian}Q", phdrs, offset + 8)[0]
            p_filesz = struct.unpack_from(f"{endian}Q", phdrs, offset + 32)[0]
            p_memsz = struct.unpack_from(f"{endian}Q", phdrs, offset + 40)[0]
        else:
            p_offset = struct.unpack_from(f"{endian}I", phdrs, offset + 4)[0]
            p_filesz = struct.unpack_from(f"{endian}I", phdrs, offset + 16)[0]
            p_memsz = struct.unpack_from(f"{endian}I", phdrs, offset + 20)[0]
        if p_filesz > p_memsz or p_offset + p_filesz > file_size:
            return None
        if p_memsz > 0:
            has_load = True
    if not has_load:
        return None
    return (endian, is_64, expected_phentsize, phdrs)


def _inspect_elf_interp(
    fd: int,
    header: bytes,
    file_size: int,
    *,
    executable: str,
    cwd: str,
) -> tuple[str, bool] | None:
    """Verify Linux ELF program headers and any PT_INTERP loader via bounded inspection."""
    if sys.platform != "linux":
        return None
    host_abi = _elf_header_identity(header)
    if host_abi is None:
        return (executable, False)
    validated = _elf_validate_phdrs(fd, header, file_size)
    if validated is None:
        return (executable, False)
    endian, is_64, expected_phentsize, phdrs = validated
    for offset in range(0, len(phdrs), expected_phentsize):
        p_type = struct.unpack_from(f"{endian}I", phdrs, offset)[0]
        if p_type != 3:  # PT_INTERP
            continue
        if is_64:
            p_offset = struct.unpack_from(f"{endian}Q", phdrs, offset + 8)[0]
            p_filesz = struct.unpack_from(f"{endian}Q", phdrs, offset + 32)[0]
        else:
            p_offset = struct.unpack_from(f"{endian}I", phdrs, offset + 4)[0]
            p_filesz = struct.unpack_from(f"{endian}I", phdrs, offset + 16)[0]
        if p_filesz < 2 or p_filesz > _ELF_MAX_INTERP_BYTES or p_offset + p_filesz > file_size:
            return (executable, False)
        raw_interp = _pread_exact(fd, p_filesz, p_offset)
        if raw_interp is None or raw_interp[-1] != 0:
            return (executable, False)
        interp = os.fsdecode(raw_interp[:-1].split(b"\x00", 1)[0])
        if not interp:
            return (executable, False)
        interp_path = interp if os.path.isabs(interp) else os.path.join(cwd, interp)
        try:
            reject_protected_path(interp_path)
            os.stat(interp_path)
        except (PathError, ConflictOrDeniedError) as exc:
            if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                raise
            return (interp, False)
        except OSError as exc:
            if is_io_oserror(exc):
                raise PathError(
                    "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                ) from None
            return (interp, exc.errno in _EXECVP_CONTINUE_ERRNOS)
        if not is_executable_file(interp_path):
            return (interp, True)
        try:
            interp_target = realpath_preserving_io(interp_path, strict=True)
            reject_protected_path(interp_target)
            interp_info = os.lstat(interp_target)
        except (PathError, ConflictOrDeniedError) as exc:
            if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                raise
            return (interp, False)
        except OSError as exc:
            if is_io_oserror(exc):
                raise PathError(
                    "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                ) from None
            return (interp, exc.errno in _EXECVP_CONTINUE_ERRNOS)
        # Preserve T071: never open multiply-linked loaders; allow 0111 execute-only loaders.
        if stat.S_ISREG(interp_info.st_mode) and interp_info.st_nlink == 1:
            try:
                ifd = os.open(interp_target, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            except OSError as exc:
                if is_io_oserror(exc):
                    raise PathError(
                        "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                    ) from None
                if exc.errno == errno.EACCES:
                    continue
                return (interp, False)
            try:
                ifile_info = os.fstat(ifd)
                if stat.S_ISREG(ifile_info.st_mode) and ifile_info.st_nlink == 1:
                    iheader = os.read(ifd, 64)
                    if (
                        _elf_header_identity(iheader) != host_abi
                        or _elf_validate_phdrs(ifd, iheader, ifile_info.st_size) is None
                    ):
                        return (interp, False)
            except OSError as exc:
                if is_io_oserror(exc):
                    raise PathError(
                        "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                    ) from None
                return (interp, False)
            finally:
                os.close(ifd)
    return None


def _parse_shebang(header: bytes) -> tuple[str, str | None] | None:
    """Parse (interpreter, arg) matching Linux fs/binfmt_script.c (BINPRM_BUF_SIZE=256)."""
    if sys.platform != "linux":
        raw_after = header[2:]
        nul_idx = raw_after.find(b"\x00")
        nl_idx = raw_after.find(b"\n")
        has_nl_before_nul = nl_idx != -1 and (nul_idx == -1 or nl_idx < nul_idx)
        if has_nl_before_nul:
            line_bytes = raw_after[:nl_idx].rstrip(b" \t")
        elif nul_idx != -1:
            line_bytes = raw_after[:nul_idx]
        else:
            line_bytes = raw_after
        stripped_lead = line_bytes.lstrip(b" \t")
        if not stripped_lead:
            return None
        sep_match = re.search(rb"[ \t]", stripped_lead)
        if sep_match is None:
            return (os.fsdecode(stripped_lead), None)
        return (
            os.fsdecode(stripped_lead[: sep_match.start()]),
            os.fsdecode(stripped_lead[sep_match.end() :].lstrip(b" \t")),
        )

    # Exact Linux fs/binfmt_script.c (BINPRM_BUF_SIZE=256) zero-filled buffer emulation.
    raw = header[:256]
    buf = bytearray(256)
    buf[: len(raw)] = raw
    last_byte = buf[255]
    buf[255] = 0
    first_nul = buf.index(0, 2)
    nl_pos = buf.find(b"\n", 2, first_nul)
    if nl_pos != -1:
        cp = nl_pos
        truncated_at_buf_end = False
    else:
        cp = 255
        pre_trim = bytes(buf[2:first_nul]).lstrip(b" \t")
        interp_terminated = b" " in pre_trim or b"\t" in pre_trim
        truncated_at_buf_end = (
            first_nul == 255
            and not interp_terminated
            and last_byte not in (0, ord("\n"), ord(" "), ord("\t"))
        )
    buf[cp] = 0
    while cp > 2 and buf[cp - 1] in (ord(" "), ord("\t")):
        cp -= 1
        buf[cp] = 0
    end = buf.index(0, 2)
    stripped_lead = bytes(buf[2:end]).lstrip(b" \t")
    if not stripped_lead:
        return None
    sep_match = re.search(rb"[ \t]", stripped_lead)
    if sep_match is None:
        if truncated_at_buf_end:
            return None
        return (os.fsdecode(stripped_lead), None)
    interp = os.fsdecode(stripped_lead[: sep_match.start()])
    arg_bytes = stripped_lead[sep_match.end() :].lstrip(b" \t")
    return (interp, os.fsdecode(arg_bytes))


@dataclass(frozen=True)
class _EnvInvocation:
    child_env: dict[str, str]
    chdir_target: str | None
    alt_search_path: str | None
    command: str | None
    assigned_path: bool


def _path_has_relative_entry(raw_path: str) -> bool:
    return any(not part or not os.path.isabs(part) for part in raw_path.split(os.pathsep))


def _parse_env_invocation(
    interpreter_path: str,
    remainder: str,
    env: Mapping[str, str],
) -> _EnvInvocation | tuple[str, bool]:
    """Parse `env` options, variable assignments, and command without executing it."""
    is_gnu, supported_longs, short_no_arg_flags, short_req_flags = _inspect_env_capabilities(
        interpreter_path
    )
    # The kernel passes the entire remainder as argv[1]; -S/--split-string expands it in-place.
    env_tokens = [remainder]
    chdir_target: str | None = None
    alt_search_path: str | None = None
    ignore_environment = False
    pending_unsets: list[str] = []
    splits = 0
    index = 0
    # Phase 1: GNU env options stop at "--" or the first non-option (including bare "-" or "K=V").
    while index < len(env_tokens):
        token = env_tokens[index]
        if token == "--":
            index += 1
            break
        if token == "-" or not token.startswith("-"):
            break
        if token.startswith("--"):
            if not is_gnu:
                return (token, False)
            raw_opt, has_eq, arg = token.partition("=")
            canonical = _resolve_env_long_option(raw_opt[2:], supported_longs)
            if canonical is None:
                return (token, False)
            spec = _ENV_OPTION_SPECS[canonical]
            if spec == "non_exec":
                return (token, False)
            if spec == "no_arg":
                if has_eq:
                    return (token, False)
                if canonical == "ignore-environment":
                    ignore_environment = True
                index += 1
                continue
            if spec == "req_arg":
                if has_eq:
                    val = arg
                    advance = 1
                elif index + 1 < len(env_tokens):
                    val = env_tokens[index + 1]
                    advance = 2
                else:
                    return (token, False)
                if canonical == "chdir":
                    chdir_target = val
                elif canonical == "unset":
                    pending_unsets.append(val)
                elif canonical == "split-string":
                    splits += 1
                    if splits > 8:
                        return (token, False)
                    expanded_tokens = _split_env_s(val, env)
                    if expanded_tokens is None:
                        return (token, False)
                    env_tokens[index : index + advance] = expanded_tokens
                    continue
                index += advance
                continue
            index += 1
            continue
        pos = 1
        spliced = False
        while pos < len(token):
            flag = token[pos]
            if flag in short_no_arg_flags:
                if flag == "i":
                    ignore_environment = True
                pos += 1
            elif flag in short_req_flags:
                rest = token[pos + 1 :]
                if rest:
                    val = rest
                    advance = 1
                elif index + 1 < len(env_tokens):
                    val = env_tokens[index + 1]
                    advance = 2
                else:
                    return (token, False)
                if flag == "C":
                    chdir_target = val
                elif flag == "P":
                    alt_search_path = val
                elif flag == "u":
                    pending_unsets.append(val)
                elif flag == "S":
                    splits += 1
                    if splits > 8:
                        return (token, False)
                    expanded_tokens = _split_env_s(val, env)
                    if expanded_tokens is None:
                        return (token, False)
                    env_tokens[index : index + advance] = expanded_tokens
                    spliced = True
                    break
                index += advance
                spliced = True
                break
            else:
                return (token, False)
        if not spliced:
            index += 1
    # Phase 2: Optional single leading bare "-" implies -i after getopt_long stops.
    if index < len(env_tokens) and env_tokens[index] == "-":
        ignore_environment = True
        index += 1
    if ignore_environment:
        child_env: dict[str, str] = {}
    else:
        child_env = dict(env)
        for unset_name in pending_unsets:
            if not unset_name or "=" in unset_name:
                return (unset_name or "-u", False)
            child_env.pop(unset_name, None)
    # Phase 3: NAME=VALUE environment assignments (before COMMAND).
    assigned_path = False
    while index < len(env_tokens) and "=" in env_tokens[index]:
        key, value = env_tokens[index].split("=", 1)
        if key:
            child_env[key] = value
            if key == "PATH":
                assigned_path = True
        index += 1
    command = env_tokens[index] if index < len(env_tokens) else None
    return _EnvInvocation(
        child_env=child_env,
        chdir_target=chdir_target,
        alt_search_path=alt_search_path,
        command=command,
        assigned_path=assigned_path,
    )


def _inspect_shebang_status(
    executable: str,
    env: Mapping[str, str],
    *,
    cwd: str,
    _shebang_depth: int = 0,
    _total_depth: int = 0,
    _seen: frozenset[tuple[int, int]] = frozenset(),
    _from_env_execvp: bool = False,
) -> tuple[str, bool] | None:
    """Inspect script interpreter readiness without executing: (reason, execvp_continues)."""
    if _total_depth >= 16:
        return (executable, False)
    try:
        reject_protected_path(executable)
        target = realpath_preserving_io(executable, strict=True)
        reject_protected_path(target)
        target_info = os.lstat(target)
    except (PathError, ConflictOrDeniedError) as exc:
        if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
            raise
        return (executable, False)
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        return (executable, True)
    # Never open multiply-linked executables (T071 metadata-only admission boundary).
    if not stat.S_ISREG(target_info.st_mode) or target_info.st_nlink != 1:
        return None
    try:
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        return (executable, False)
    elf_outcome: tuple[str, bool] | None = None
    elf_checked = False
    try:
        file_info = os.fstat(fd)
        if not stat.S_ISREG(file_info.st_mode) or file_info.st_nlink != 1:
            return None
        identity = _file_identity(file_info)
        if identity in _seen:
            return (executable, False)
        header = os.read(fd, 256)
        if header and not header.startswith(b"#!") and _has_native_executable_magic(header):
            elf_outcome = _inspect_elf_interp(
                fd, header, file_info.st_size, executable=executable, cwd=cwd
            )
            elf_checked = True
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        return (executable, False)
    finally:
        os.close(fd)
    if not header:
        if _from_env_execvp and is_executable_file("/bin/sh"):
            return None
        return (executable, False)
    if not header.startswith(b"#!"):
        if elf_checked:
            return elf_outcome
        if _from_env_execvp and b"\x00" not in header and is_executable_file("/bin/sh"):
            return None
        return (executable, False)
    if _shebang_depth >= 5:
        return (executable, False)
    next_seen = _seen | {identity}
    # Linux binfmt_script enforces BINPRM_BUF_SIZE=256 and keeps CR / EOF-or-NUL trailing spaces.
    parsed = _parse_shebang(header)
    if parsed is None:
        return (executable, False)
    interpreter, remainder = parsed
    interpreter_path = interpreter if os.path.isabs(interpreter) else os.path.join(cwd, interpreter)
    try:
        os.stat(interpreter_path)
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        return (interpreter, exc.errno != errno.ELOOP)
    if not is_executable_file(interpreter_path):
        return (interpreter, True)
    nested_interp = _inspect_shebang_status(
        interpreter_path,
        env,
        cwd=cwd,
        _shebang_depth=_shebang_depth + 1,
        _total_depth=_total_depth + 1,
        _seen=next_seen,
    )
    if nested_interp is not None:
        return nested_interp
    try:
        resolved_interp = realpath_preserving_io(interpreter_path, strict=True)
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        return (interpreter, True)
    resolved_interp_name = os.path.basename(resolved_interp)
    if resolved_interp_name != "env" and not (
        os.path.basename(interpreter) == "env" and resolved_interp_name in _ENV_MULTICALL_NAMES
    ):
        return None
    if not remainder:
        return (executable, False)
    parsed_env = _parse_env_invocation(interpreter_path, remainder, env)
    if isinstance(parsed_env, tuple):
        return parsed_env
    child_env = parsed_env.child_env
    chdir_target = parsed_env.chdir_target
    alt_search_path = parsed_env.alt_search_path
    effective_cwd = cwd
    if chdir_target is not None:
        if not chdir_target:
            return ("-C", False)
        effective_cwd = (
            chdir_target if os.path.isabs(chdir_target) else os.path.join(cwd, chdir_target)
        )
        try:
            dir_info = os.stat(effective_cwd)
        except OSError as exc:
            if is_io_oserror(exc):
                raise PathError(
                    "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                ) from None
            return (effective_cwd, False)
        if not stat.S_ISDIR(dir_info.st_mode) or not check_executable_access(effective_cwd):
            return (effective_cwd, False)
    if parsed_env.command is None:
        return (executable, False)
    command = parsed_env.command
    if not command:
        return (remainder, False)
    if "/" in command:
        cmd_path = command if os.path.isabs(command) else os.path.join(effective_cwd, command)
        if not is_executable_file(cmd_path):
            return (command, False)
        nested_cmd = _inspect_shebang_status(
            cmd_path,
            child_env,
            cwd=effective_cwd,
            _shebang_depth=0,
            _total_depth=_total_depth + 1,
            _seen=next_seen,
            _from_env_execvp=True,
        )
        return (nested_cmd[0], False) if nested_cmd is not None else None
    raw_path = alt_search_path if alt_search_path is not None else child_env.get("PATH")
    if raw_path is None:
        search_dirs = os.defpath.split(os.pathsep)
    else:
        search_dirs = [os.path.join(effective_cwd, part) for part in raw_path.split(os.pathsep)]
    first_failure: str | None = None
    for search_dir in search_dirs:
        candidate = os.path.join(search_dir, command)
        try:
            os.stat(candidate)
        except OSError as exc:
            if is_io_oserror(exc):
                raise PathError(
                    "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                ) from None
            if exc.errno == errno.ELOOP:
                return (candidate, False)
            continue
        if not is_executable_file(candidate):
            continue
        outcome = _inspect_shebang_status(
            candidate,
            child_env,
            cwd=effective_cwd,
            _shebang_depth=0,
            _total_depth=_total_depth + 1,
            _seen=next_seen,
            _from_env_execvp=True,
        )
        if outcome is None:
            return None
        reason, execvp_continues = outcome
        if not execvp_continues:
            return (reason, False)
        if first_failure is None:
            first_failure = reason
    return (first_failure if first_failure is not None else command, False)


def _shebang_needs_caller_cwd_or_path(
    executable: str,
    env: Mapping[str, str],
    *,
    cwd: str,
    _shebang_depth: int = 0,
    _total_depth: int = 0,
    _seen: frozenset[tuple[int, int]] = frozenset(),
) -> bool:
    """Return True when a single-link `#!` chain depends on caller cwd or raw PATH lookup."""
    if _total_depth >= 16 or _shebang_depth >= 5:
        return False
    try:
        reject_protected_path(executable)
        target = realpath_preserving_io(executable, strict=True)
        reject_protected_path(target)
        target_info = os.lstat(target)
    except (PathError, ConflictOrDeniedError) as exc:
        if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
            raise
        return False
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        return False
    # Preserve T071: never open multiply-linked executables.
    if not stat.S_ISREG(target_info.st_mode) or target_info.st_nlink != 1:
        return False
    try:
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        return False
    try:
        file_info = os.fstat(fd)
        if not stat.S_ISREG(file_info.st_mode) or file_info.st_nlink != 1:
            return False
        identity = _file_identity(file_info)
        if identity in _seen:
            return False
        header = os.read(fd, 256)
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        return False
    finally:
        os.close(fd)
    if not header.startswith(b"#!"):
        return False
    parsed = _parse_shebang(header)
    if parsed is None:
        return False
    interpreter, remainder = parsed
    if not os.path.isabs(interpreter):
        return True
    try:
        os.stat(interpreter)
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        return False
    if not is_executable_file(interpreter):
        return False
    next_seen = _seen | {identity}
    if _shebang_needs_caller_cwd_or_path(
        interpreter,
        env,
        cwd=cwd,
        _shebang_depth=_shebang_depth + 1,
        _total_depth=_total_depth + 1,
        _seen=next_seen,
    ):
        return True
    try:
        resolved_interp = realpath_preserving_io(interpreter, strict=True)
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        return False
    resolved_interp_name = os.path.basename(resolved_interp)
    if resolved_interp_name != "env" and not (
        os.path.basename(interpreter) == "env" and resolved_interp_name in _ENV_MULTICALL_NAMES
    ):
        return False
    if not remainder:
        return False
    parsed_env = _parse_env_invocation(interpreter, remainder, env)
    if isinstance(parsed_env, tuple):
        return False
    if parsed_env.chdir_target is not None:
        return True
    if parsed_env.alt_search_path is not None and _path_has_relative_entry(
        parsed_env.alt_search_path
    ):
        return True
    if (
        parsed_env.assigned_path
        and "PATH" in parsed_env.child_env
        and _path_has_relative_entry(parsed_env.child_env["PATH"])
    ):
        return True
    command = parsed_env.command
    if not command:
        return False
    if "/" in command:
        if not os.path.isabs(command):
            return True
        return _shebang_needs_caller_cwd_or_path(
            command,
            parsed_env.child_env,
            cwd=cwd,
            _shebang_depth=0,
            _total_depth=_total_depth + 1,
            _seen=next_seen,
        )
    raw_path = (
        parsed_env.alt_search_path
        if parsed_env.alt_search_path is not None
        else parsed_env.child_env.get("PATH")
    )
    if raw_path is None:
        search_dirs = os.defpath.split(os.pathsep)
    else:
        search_dirs = [os.path.join(cwd, part) for part in raw_path.split(os.pathsep)]
    for search_dir in search_dirs:
        candidate = os.path.join(search_dir, command)
        try:
            os.stat(candidate)
        except OSError as exc:
            if is_io_oserror(exc):
                raise PathError(
                    "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                ) from None
            if exc.errno == errno.ELOOP:
                return False
            continue
        if not is_executable_file(candidate):
            continue
        if _shebang_needs_caller_cwd_or_path(
            candidate,
            parsed_env.child_env,
            cwd=cwd,
            _shebang_depth=0,
            _total_depth=_total_depth + 1,
            _seen=next_seen,
        ):
            return True
        outcome = _inspect_shebang_status(
            candidate,
            parsed_env.child_env,
            cwd=cwd,
            _shebang_depth=0,
            _total_depth=_total_depth + 1,
            _seen=next_seen,
            _from_env_execvp=True,
        )
        if outcome is None or not outcome[1]:
            return False
    return False


def shebang_needs_caller_cwd_and_path(
    executable: str,
    env: Mapping[str, str],
    *,
    cwd: str,
) -> bool:
    """Return True when launching `executable` depends on caller cwd or raw PATH lookup."""
    return _shebang_needs_caller_cwd_or_path(executable, env, cwd=cwd)


def missing_shebang_interpreter(
    executable: str,
    env: Mapping[str, str],
    *,
    cwd: str,
) -> str | None:
    """Return a missing script interpreter name without executing the target binary."""
    outcome = _inspect_shebang_status(executable, env, cwd=cwd)
    return outcome[0] if outcome is not None else None


def _canonical_executable(path: Path | str) -> str | None:
    try:
        return "/" + realpath_preserving_io(path, strict=True).lstrip("/")
    except OSError as exc:
        reraise_if_io_error(exc)
        return None


def _prefix_sheba_package(prefix: str) -> str | None:
    py = f"python{sys.version_info.major}.{sys.version_info.minor}"
    for lib in ("lib", "lib64"):
        for py_dir in (py, "python3", ""):
            for pkgdir in ("site-packages", "dist-packages"):
                site = (
                    os.path.join(prefix, lib, py_dir, pkgdir)
                    if py_dir
                    else os.path.join(prefix, lib, pkgdir)
                )
                pkg = os.path.join(site, "sheba")
                if os.path.isdir(pkg):
                    try:
                        return realpath_preserving_io(pkg, strict=True)
                    except OSError as exc:
                        reraise_if_io_error(exc)
                        return None
    return None


def resolve_console_executable(path: Path | str) -> str | None:
    """Resolve a console script path while preserving a symlinked prefix bin directory."""
    cur = os.path.normpath(os.path.abspath(os.fspath(path)))
    for _ in range(40):
        try:
            if not os.path.islink(cur):
                break
            link = os.readlink(cur)
        except OSError as exc:
            reraise_if_io_error(exc)
            return None
        cur = os.path.normpath(
            link if os.path.isabs(link) else os.path.join(os.path.dirname(cur), link)
        )
    canonical = _canonical_executable(cur)
    if canonical is None:
        return None
    bin_dir = os.path.dirname(cur)
    prefix = os.path.dirname(bin_dir)
    logical_pkg = _prefix_sheba_package(prefix) if prefix else None
    if logical_pkg is not None:
        canonical_prefix = os.path.dirname(os.path.dirname(canonical))
        if _prefix_sheba_package(canonical_prefix) != logical_pkg:
            try:
                canon_prefix = realpath_preserving_io(prefix, strict=True)
            except OSError as exc:
                reraise_if_io_error(exc)
                return canonical
            preserved = os.path.join(canon_prefix, os.path.basename(bin_dir), os.path.basename(cur))
            return "/" + preserved.lstrip("/")
    return canonical


def find_installed_sheba_bin(env: dict[str, str] | None = None) -> str | None:
    """Locate the installed sheba console executable for the active Python package."""
    package_path = Path(__file__).resolve()
    for index, parent in enumerate(package_path.parents):
        if parent.name in ("site-packages", "dist-packages"):
            for prefix in package_path.parents[index + 1 : index + 4]:
                candidate = prefix / "bin" / "sheba"
                if is_executable_file(candidate):
                    return os.path.normpath(str(candidate))
            break
    try:
        from importlib import metadata

        dist = metadata.distribution("sheba")
    except Exception:
        dist = None
    if dist is not None:
        for file in dist.files or ():
            if file.name == "sheba":
                located = os.path.normpath(str(dist.locate_file(file)))
                if is_executable_file(located):
                    return located
    adjacent = Path(sys.executable).with_name("sheba")
    if is_executable_file(adjacent):
        return os.path.normpath(str(adjacent))
    userbase = env.get("PYTHONUSERBASE") if env is not None else None
    if userbase:
        candidate = Path(os.path.abspath(userbase)) / "bin" / "sheba"
        if is_executable_file(candidate):
            return os.path.normpath(str(candidate))
    try:
        import site

        user_bin = Path(site.getuserbase()) / "bin" / "sheba"
        if is_executable_file(user_bin):
            return os.path.normpath(str(user_bin))
    except Exception:
        pass
    return None


def resolve_sheba_bin(env: dict[str, str]) -> str:
    """Find the executable console entry point used by generated launchers."""
    invoked = Path(sys.argv[0])
    if invoked.name == "sheba" and is_executable_file(invoked):
        resolved = resolve_console_executable(invoked)
        if resolved is not None:
            return resolved
    package_bin = find_installed_sheba_bin(env)
    if package_bin is not None:
        resolved = resolve_console_executable(package_bin)
        if resolved is not None:
            return resolved
    installed = find_executable_in_path("sheba", env.get("PATH", ""))
    if installed is not None:
        resolved = resolve_console_executable(installed)
        if resolved is not None:
            return resolved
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


def _classify_shim_entry_conflict(dir_fd: int, name: str) -> str | None:
    """Classify an existing shim entry that failed safe inspection."""
    try:
        info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except OSError as exc:
        reraise_if_io_error(exc)
        return "shim_entry_unsafe"
    if stat.S_ISDIR(info.st_mode):
        return "shim_entry_dir"
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
        return "shim_entry_unsafe"
    return None


def inspect_shim_status_with_issue_readonly(
    env: dict[str, str],
    loaded_config: LoadedConfig | None,
    *,
    host: HostId,
    profile: ProfileConfig | None,
) -> tuple[dict[str, str], str | None]:
    """Report an exported shim's status plus any export-directory or entry conflict reason."""
    name = profile.shim_name if profile is not None else f"sheba-{host.value}"
    directory, required_mode = resolve_bin_dir(env, loaded_config)
    if is_credential_shaped_shim_name(name, host) or (
        profile is not None and is_credential_shaped_shim_name(profile.name, host)
    ):
        return (
            {"name": "<redacted>", "path": str(directory / "<redacted>"), "status": "conflict"},
            None,
        )
    _reject_protected_shim_name(name)
    manifest = load_shim_manifest_readonly(resolve_state_dir(env))
    record = manifest.directories.get(str(directory), {}).get(name) if manifest else None
    status = "conflict"
    issue: str | None = None
    try:
        with open_publish_dir(directory, require_exact_mode=required_mode) as dir_fd:
            try:
                contents, info = _read_existing_shim(dir_fd, name, record)
            except PathError as exc:
                if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                    raise
                return (
                    {"name": name, "path": str(directory / name), "status": "conflict"},
                    _classify_shim_entry_conflict(dir_fd, name),
                )
            except InvalidInputError:
                return (
                    {"name": name, "path": str(directory / name), "status": "conflict"},
                    _classify_shim_entry_conflict(dir_fd, name),
                )
    except FileNotFoundError:
        status = "missing"
    except PathError as exc:
        if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
            raise
        if exc.code == "invalid_bin_dir_mode":
            issue = "bin_dir_mode"
        elif exc.code == "invalid_bin_dir_special_mode":
            issue = "bin_dir_special_mode"
        elif exc.code == "writable_bin_dir_mode":
            issue = "bin_dir_writable"
        elif exc.code == "unwritable_bin_dir_mode":
            issue = "bin_dir_unwritable"
        elif exc.code == "invalid_custom_bin_dir_mode":
            issue = "bin_dir_custom_mode"
        else:
            issue = "bin_dir_unsafe"
    except InvalidInputError:
        issue = "bin_dir_unsafe"
    else:
        if info is None:
            status = "missing"
        elif info.st_uid != os.geteuid():
            issue = "shim_entry_unsafe"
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
    return {"name": name, "path": str(directory / name), "status": status}, issue


def inspect_sibling_shim_conflicts_with_state_readonly(
    env: dict[str, str],
    loaded_config: LoadedConfig | None,
    *,
    exclude_name: str | None = None,
    allow_repairable_mode: bool = False,
    include_unverified: bool = False,
    include_starters: bool = False,
) -> tuple[list[tuple[str, str | None]], bool]:
    """Report conflicting launchers plus whether the export directory could not be inspected."""
    directory, required_mode = resolve_bin_dir(env, loaded_config)
    hosts = export_hosts(include_unverified=include_unverified)
    targets: dict[str, tuple[HostId, ProfileConfig | None]] = {
        f"sheba-{host.value}": (host, None) for host in hosts
    }
    if loaded_config is not None:
        for profile in sorted(loaded_config.profiles.values(), key=lambda item: item.name):
            if profile.host in hosts:
                targets.setdefault(profile.shim_name, (profile.host, profile))
    if include_starters:
        from sheba.starters import load_standard_starter

        for profile in load_standard_starter().global_config.profiles.values():
            targets.setdefault(profile.shim_name, (profile.host, profile))
    manifest = load_shim_manifest_readonly(resolve_state_dir(env))
    dir_records = manifest.directories.get(str(directory), {}) if manifest else {}
    conflicts: list[tuple[str, str | None]] = []
    try:
        with open_publish_dir(
            directory,
            require_exact_mode=required_mode,
            check_mode=not allow_repairable_mode,
        ) as dir_fd:
            for name, (host, profile) in targets.items():
                if exclude_name is not None and name == exclude_name:
                    continue
                if is_credential_shaped_shim_name(name, host) or (
                    profile is not None and is_credential_shaped_shim_name(profile.name, host)
                ):
                    continue
                try:
                    _reject_protected_shim_name(name)
                except InvalidInputError:
                    continue
                record = dir_records.get(name)
                try:
                    contents, info = _read_existing_shim(dir_fd, name, record)
                except PathError as exc:
                    if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                        raise
                    conflicts.append((name, _classify_shim_entry_conflict(dir_fd, name)))
                except InvalidInputError:
                    conflicts.append((name, _classify_shim_entry_conflict(dir_fd, name)))
                else:
                    if info is None:
                        continue
                    if info.st_uid != os.geteuid():
                        conflicts.append((name, "shim_entry_unsafe"))
                    elif not (record is not None and _owns_shim(record, contents)):
                        conflicts.append((name, None))
    except FileNotFoundError:
        return [], False
    except (PermissionError, PathError, InvalidInputError) as exc:
        if isinstance(exc, PathError) and exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
            raise
        return [], True
    return conflicts, False


def inspect_sibling_shim_conflicts_readonly(
    env: dict[str, str],
    loaded_config: LoadedConfig | None,
    *,
    exclude_name: str | None = None,
    allow_repairable_mode: bool = False,
) -> list[tuple[str, str | None]]:
    """Report conflicting sibling launchers that would block a directory-wide export-bin."""
    conflicts, _ = inspect_sibling_shim_conflicts_with_state_readonly(
        env,
        loaded_config,
        exclude_name=exclude_name,
        allow_repairable_mode=allow_repairable_mode,
    )
    return conflicts


@dataclass(frozen=True)
class RecordedShimIssue:
    """Actionable issue preventing identity inspection of a recorded shim directory or entry."""

    kind: Literal[
        "dir_mode",
        "dir_loop",
        "dir_unsearchable",
        "ancestor_mode",
        "entry_loop",
        "entry_unreadable",
    ]
    directory: str
    target_path: str
    repair_mode: str = ""


def find_unsearchable_ancestor(directory: str) -> tuple[str, str] | None:
    """Locate the nearest stat-able ancestor directory lacking owner search permission."""
    for ancestor in Path(directory).parents:
        try:
            anc_info = os.lstat(ancestor)
        except OSError as exc:
            if is_io_oserror(exc):
                raise PathError(
                    "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                ) from None
            continue
        if not stat.S_ISDIR(anc_info.st_mode):
            continue
        if (stat.S_IMODE(anc_info.st_mode) & 0o100) == 0:
            repair_mode = "u+x" if anc_info.st_uid == os.geteuid() else ""
            return str(ancestor), repair_mode
    return None


def find_looping_path(directory: str) -> str | None:
    """Locate the first symlink component along directory whose resolution hits ELOOP."""
    target = Path(directory)
    for candidate in (*reversed(target.parents), target):
        try:
            info = os.lstat(candidate)
        except OSError as exc:
            if is_io_oserror(exc):
                raise PathError(
                    "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                ) from None
            if exc.errno == errno.ELOOP:
                return str(candidate)
            return None
        if not stat.S_ISLNK(info.st_mode):
            continue
        try:
            os.stat(candidate)
        except OSError as exc:
            if is_io_oserror(exc):
                raise PathError(
                    "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                ) from None
            if exc.errno == errno.ELOOP:
                return str(candidate)
            return None
    return None


def inspect_unsearchable_recorded_shim_dirs_readonly(
    env: dict[str, str],
    loaded_config: LoadedConfig | None,
) -> list[RecordedShimIssue]:
    """Report recorded manifest export directories or entries blocking shim identity inspection."""
    manifest = load_shim_manifest_readonly(resolve_state_dir(env))
    if manifest is None or not manifest.directories:
        return []
    default_dir, _ = resolve_bin_dir(env, None)
    default_dir_str = str(default_dir)
    issues: list[RecordedShimIssue] = []
    for directory, records in sorted(manifest.directories.items()):
        if not records:
            continue
        try:
            info = os.lstat(directory)
        except (FileNotFoundError, NotADirectoryError, UnicodeEncodeError):
            continue
        except OSError as exc:
            if is_io_oserror(exc):
                raise PathError(
                    "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                ) from None
            if exc.errno == errno.ELOOP:
                loop_target = find_looping_path(directory) or directory
                issues.append(RecordedShimIssue("dir_loop", directory, loop_target))
                continue
            ancestor = find_unsearchable_ancestor(directory)
            if ancestor is not None:
                anc_path, repair_mode = ancestor
                issues.append(
                    RecordedShimIssue(
                        "ancestor_mode" if repair_mode else "dir_unsearchable",
                        directory,
                        anc_path,
                        repair_mode,
                    )
                )
            else:
                issues.append(RecordedShimIssue("dir_unsearchable", directory, directory))
            continue
        if stat.S_ISLNK(info.st_mode):
            try:
                info = os.stat(directory)
            except (FileNotFoundError, NotADirectoryError, UnicodeEncodeError):
                continue
            except OSError as exc:
                if is_io_oserror(exc):
                    raise PathError(
                        "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                    ) from None
                if exc.errno == errno.ELOOP:
                    loop_target = find_looping_path(directory) or directory
                    issues.append(RecordedShimIssue("dir_loop", directory, loop_target))
                else:
                    ancestor = find_unsearchable_ancestor(directory)
                    if ancestor is not None:
                        anc_path, repair_mode = ancestor
                        issues.append(
                            RecordedShimIssue(
                                "ancestor_mode" if repair_mode else "dir_unsearchable",
                                directory,
                                anc_path,
                                repair_mode,
                            )
                        )
                    else:
                        issues.append(RecordedShimIssue("dir_unsearchable", directory, directory))
                continue
        if not stat.S_ISDIR(info.st_mode):
            continue
        mode = stat.S_IMODE(info.st_mode)
        if (mode & 0o100) == 0:
            if info.st_uid != os.geteuid():
                repair_mode = ""
            elif directory == default_dir_str:
                repair_mode = "00700" if (mode & 0o7000) else "0700"
            else:
                repair_mode = "u+rwx,go-w" if (mode & 0o022) else "u+rwx"
            issues.append(
                RecordedShimIssue(
                    "dir_mode" if repair_mode else "dir_unsearchable",
                    directory,
                    directory,
                    repair_mode,
                )
            )
            continue
        for name in sorted(records):
            entry_path = os.path.join(directory, name)
            try:
                os.stat(entry_path)
            except (FileNotFoundError, NotADirectoryError, UnicodeEncodeError):
                continue
            except OSError as exc:
                if is_io_oserror(exc):
                    raise PathError(
                        "filesystem operation failed",
                        exit_code=ExitCode.IO_OR_CORRUPT_STATE,
                    ) from None
                kind: Literal["entry_loop", "entry_unreadable"] = (
                    "entry_loop" if exc.errno == errno.ELOOP else "entry_unreadable"
                )
                issues.append(RecordedShimIssue(kind, directory, entry_path))
    return issues


def inspect_shim_status_readonly(
    env: dict[str, str],
    loaded_config: LoadedConfig | None,
    *,
    host: HostId,
    profile: ProfileConfig | None,
) -> dict[str, str]:
    """Report an exported shim's ownership and freshness without mutating state."""
    shim, _ = inspect_shim_status_with_issue_readonly(
        env, loaded_config, host=host, profile=profile
    )
    return shim


def preset_bin_dir(env: dict[str, str]) -> Path:
    return _resolve_bin_dir(env, None).with_name("preset-bin")


def render_preset_launcher(sheba_bin: str, name: str, installation_id: str) -> bytes:
    from shlex import quote

    return (
        f"#!/bin/sh\n{SHIM_MARKER}\n"
        f"exec {quote(sheba_bin)} _preset-launch --name {quote(name)} "
        f'--installation-id {quote(installation_id)} -- "$@"\n'
    ).encode()
