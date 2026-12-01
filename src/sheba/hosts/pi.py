"""Pi launch projection, native settings observation, and write admission."""

from __future__ import annotations

import fcntl
import json
import os
import re
import stat
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import ExitStack, contextmanager, suppress
from contextvars import ContextVar
from fnmatch import fnmatchcase
from pathlib import Path
from urllib.parse import urlsplit

from sheba.config import load_machine_config, normalize_origin
from sheba.hosts.base import (
    HostAdapter,
    LaunchProjection,
    ManagedFieldSpec,
    MultiInstanceModelsCheck,
    NativeAuthFieldSpec,
    NativeObservation,
    ParsedHostArgs,
    validate_host_adapter_capability,
)
from sheba.safeio import (
    _directory_fd,
    find_executable_in_path,
    is_protected_segment,
    safe_read_bytes,
    safe_read_text,
    sha256_bytes,
)
from sheba.types import (
    CapabilityState,
    ConflictOrDeniedError,
    EffectiveResolution,
    HostAdapterCapability,
    HostId,
    HostInstance,
    InvalidInputError,
    JsonValueType,
    LoadedConfig,
    PathError,
    PiModelNativeCompat,
    ShebaError,
    SourceLayer,
    TargetPurpose,
    Visibility,
    WriteTargetAdmission,
)

_PINNED_VERSION = "0.85.1"
_PROJECT_DIR = ".pi"
_PROJECT_SETTINGS = f"{_PROJECT_DIR}/settings.json"
_SETTINGS_LOCK = "settings.json.lock"
_LOCK_STALE_NS = 10_000_000_000  # Pi 0.85.1 uses proper-lockfile's ten-second default.
_ACTIVE_WINDOW_CHECK: ContextVar[Callable[[], None] | None] = ContextVar(
    "pi_settings_write_window", default=None
)
_MANAGED_FIELDS = (
    ManagedFieldSpec("/defaultProvider", JsonValueType.STRING),
    ManagedFieldSpec("/defaultModel", JsonValueType.STRING),
)
_PI_PACKAGES = ("@earendil-works/pi-coding-agent", "@mariozechner/pi-coding-agent")
_VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")
_STANDALONE_KIND = "standalone_verified"
_LAUNCH_VALUE_OPTIONS = {
    "--cwd": "--cwd",
    "-C": "--cwd",
    "--model": "--model",
    "-m": "--model",
    "--provider": "--provider",
    "--profile": "--profile",
    "--mode": "--mode",
    "--extension": "--extension",
    "-e": "--extension",
    "--thinking": "--thinking",
}
# Pi consumes the next token for these options even when it looks like a flag.
_NATIVE_VALUE_OPTIONS = frozenset(
    {
        "--api-key",
        "--system-prompt",
        "--append-system-prompt",
        "--name",
        "-n",
        "--session",
        "--session-id",
        "--session-dir",
        "--fork",
        "--models",
        "--tools",
        "-t",
        "--exclude-tools",
        "-xt",
        "--export",
        "--skill",
        "--prompt-template",
        "--theme",
    }
)
_NO_EXTENSIONS = ("--no-extensions", "-ne")
_PROJECT_TRUST_FLAGS = {"--approve": True, "-a": True, "--no-approve": False, "-na": False}
_EXTENSION_SUFFIXES = (".ts", ".js")
_EXTENSION_INDEXES = ("index.ts", "index.js")
_SECRET_LABEL_PREFIXES = (
    "aiza",
    "akia",
    "asia",
    "bearer",
    "eaab",
    "eyj",
    "gho_",
    "ghp_",
    "ghr_",
    "ghs_",
    "ghu_",
    "github_pat_",
    "gldt-",
    "gloas-",
    "glpat-",
    "glrt-",
    "hf_",
    "key-",
    "npm_",
    "pat-",
    "pk-",
    "pypi-",
    "rk-",
    "sec-",
    "sk-",
    "sq0",
    "tok-",
    "whsec_",
    "xai-",
    "xox",
)


def _reject_constant(_value: str) -> None:
    raise ValueError("non-finite JSON constant")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def _parse_json_object(text: str) -> dict[str, object]:
    data = json.loads(
        text.removeprefix("\ufeff"),
        parse_constant=_reject_constant,
        object_pairs_hook=_unique_object,
    )
    if not isinstance(data, dict):
        raise ValueError("expected a JSON object")
    return data


def _read_json_object(root: str | Path, path: str) -> tuple[dict[str, object], os.stat_result]:
    text, info = safe_read_text(root, path)
    return _parse_json_object(text), info


def _read_settings(
    cwd: str, agent_dir: str
) -> tuple[dict[str, object], str | None, os.stat_result | None]:
    try:
        settings, info = _read_json_object(cwd, _PROJECT_SETTINGS)
    except FileNotFoundError:
        try:
            settings, _ = _read_json_object(agent_dir, "settings.json")
        except FileNotFoundError:
            return {}, None, None
        return settings, "pi-agent/settings.json", None
    return settings, _PROJECT_SETTINGS, info


def _selected_model_id(resolution: EffectiveResolution) -> str | None:
    return resolution.remote_model_id or (
        resolution.model.id if resolution.model is not None else None
    )


def _registry_providers(registry: dict[str, object]) -> dict[str, dict[str, object]]:
    providers = registry.get("providers", {})
    if not isinstance(providers, dict) or any(
        not isinstance(route, dict) for route in providers.values()
    ):
        raise ValueError("expected a Pi providers object")
    return providers


def _route_models(route: dict[str, object]) -> list[dict[str, object]]:
    models = route.get("models", [])
    if not isinstance(models, list) or any(
        not isinstance(model, dict)
        or not isinstance(model.get("id"), str)
        or not model["id"]
        or ("name" in model and not isinstance(model["name"], str))
        for model in models
    ):
        raise ValueError("expected a Pi models array with model IDs")
    return models


def _model_pattern_matches(reference: str, pattern: str) -> bool:
    return (
        reference == pattern
        or (any(char in pattern for char in "*?[") and fnmatchcase(reference, pattern))
        or (any(char in reference for char in "*?[") and fnmatchcase(pattern, reference))
    )


def _matching_models(
    provider_id: str, models: list[dict[str, object]], selected_model: str | None
) -> list[dict[str, object]]:
    if selected_model is None:
        return models

    provider_id = provider_id.lower()
    ids = [str(model["id"]).lower() for model in models]
    references = [f"{provider_id}/{model_id}" for model_id in ids]
    names = [str(model.get("name", "")).lower() for model in models]
    matching = set()
    # Pi tries a full ID before recursively removing thinking-level suffixes. Check both
    # candidates when a colon-suffixed model ID and a thinking-level selection can coexist.
    pattern = selected_model.lower().strip()
    while pattern:
        prefix, _, bare_id = pattern.partition("/")
        patterns = [pattern]
        if prefix.strip() == provider_id and bare_id.strip():
            patterns.append(bare_id.strip())
        for candidate in patterns:
            exact = candidate in ids or candidate in references
            matching.update(
                index
                for index, (model_id, reference, name) in enumerate(
                    zip(ids, references, names, strict=True)
                )
                if _model_pattern_matches(model_id, candidate)
                or _model_pattern_matches(reference, candidate)
                or (not exact and (candidate in model_id or candidate in name))
            )
        pattern = pattern.rpartition(":")[0].rstrip()
    return [model for index, model in enumerate(models) if index in matching]


def _endpoint_origin(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("expected a Pi endpoint URL")
    return normalize_origin(value)


def _check_pi_endpoint_lock(cwd: str, agent_dir: str, resolution: EffectiveResolution) -> None:
    provider = resolution.provider
    if provider is None or not provider.allowed_origins:
        return
    selected_model = _selected_model_id(resolution)

    # Pi 0.85.1 uses the agent registry even when the project declares a provider.
    try:
        for root, path in ((cwd, ".pi/models.json"), (agent_dir, "models.json")):
            try:
                config, _ = _read_json_object(root, path)
            except FileNotFoundError:
                continue
            providers = _registry_providers(config)
            if provider.id not in providers:
                continue
            route = providers[provider.id]
            models = _route_models(route)
            base_origin = _endpoint_origin(route["baseUrl"]) if "baseUrl" in route else None
            matching = _matching_models(provider.id, models, selected_model)
            origins = {
                _endpoint_origin(model["baseUrl"]) if "baseUrl" in model else base_origin
                for model in matching
            }
            if selected_model is None or not matching:
                origins.add(base_origin)
            if not origins.issubset(provider.allowed_origins):
                break
            if path == "models.json":
                return
    except (PathError, ValueError, RecursionError, InvalidInputError):
        pass
    raise InvalidInputError(
        "native Pi provider endpoint could not be verified against allowed_origins",
        code="endpoint_lock_violation",
    )


def _normalize_endpoint(value: object) -> str:
    return _endpoint_origin(value) + urlsplit(str(value)).path.rstrip("/")


def _registry_endpoints(
    registry: dict[str, object], selected_model: str | None
) -> dict[str, frozenset[str] | tuple[str, frozenset[tuple[str, str]]]]:
    endpoints = {}
    for provider_id, route in _registry_providers(registry).items():
        models = _route_models(route)
        base_url = (
            _normalize_endpoint(route["baseUrl"]) if "baseUrl" in route else "<native-default>"
        )
        if selected_model is None:
            endpoints[provider_id] = (
                base_url,
                frozenset(
                    (str(model["id"]), _normalize_endpoint(model["baseUrl"]))
                    for model in models
                    if "baseUrl" in model
                ),
            )
        else:
            matching = _matching_models(provider_id, models, selected_model)
            endpoints[provider_id] = frozenset(
                _normalize_endpoint(model["baseUrl"]) if "baseUrl" in model else base_url
                for model in matching
            ) or frozenset({base_url})
    return endpoints


def _write_window_unavailable() -> ConflictOrDeniedError:
    return ConflictOrDeniedError(
        "host exclusive write window unavailable", code="write_window_unavailable"
    )


def _is_stale_owned_lock(info: os.stat_result) -> bool:
    return (
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.geteuid()
        and time.time_ns() - info.st_mtime_ns >= _LOCK_STALE_NS
    )


def _same_lock(expected: os.stat_result, current: os.stat_result) -> bool:
    return os.path.samestat(expected, current) and expected.st_mtime_ns == current.st_mtime_ns


@contextmanager
def _active_window_check(check: Callable[[], None]) -> Iterator[None]:
    token = _ACTIVE_WINDOW_CHECK.set(check)
    try:
        yield
    finally:
        _ACTIVE_WINDOW_CHECK.reset(token)


def _sanitize_native_label(value: object) -> str | None:
    if value is None:
        return None
    if (
        not isinstance(value, str)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}", value)
        or "://" in value
        or re.match(r"[A-Za-z]:", value)
    ):
        return "<redacted>"
    for segment in re.split(r"[./:]", value):
        if segment.lower().startswith(_SECRET_LABEL_PREFIXES) or (
            len(segment) >= 32
            and re.search(r"[A-Z]", segment)
            and re.search(r"[a-z]", segment)
            and re.search(r"[0-9]", segment)
        ):
            return "<redacted>"
    return value


def _observe_binary(binary: str, path: str) -> tuple[str, str | None]:
    executable = find_executable_in_path(binary, path)
    if executable is None:
        return "missing", None
    resolved = Path(os.path.realpath(executable))
    if resolved.suffix != ".js" or not resolved.is_file():
        return "unverified", None

    # npm links Pi to a JavaScript entry point such as dist/bundle/cli.js.
    for directory in resolved.parents[:3]:
        try:
            package, _ = _read_json_object(directory, "package.json")
        except FileNotFoundError:
            continue
        except (PathError, ValueError, RecursionError):
            break
        version = package.get("version")
        bin_map = package.get("bin")
        entry = resolved.relative_to(directory).as_posix()
        if (
            package.get("name") in _PI_PACKAGES
            and isinstance(bin_map, dict)
            and bin_map.get("pi") in (entry, f"./{entry}")
            and isinstance(version, str)
            and _VERSION_RE.fullmatch(version)
        ):
            return "available", version
        break
    return "unverified", None


def _observe_trust(cwd: str, agent_dir: str) -> tuple[str, str | None]:
    try:
        trust, _ = _read_json_object(agent_dir, "trust.json")
        project = Path(os.path.realpath(cwd))
    except (FileNotFoundError, PathError, ValueError, RecursionError):
        return "unverified", None
    if any(value is not None and not isinstance(value, bool) for value in trust.values()):
        return "unverified", None

    source = "pi-agent/trust.json"
    for directory in (project, *project.parents):
        decision = trust.get(str(directory))
        if isinstance(decision, bool):
            return ("trusted" if decision else "untrusted"), source
    return "unknown", source


def _arg_groups(args: Sequence[str]) -> Iterator[tuple[str, str | None, Sequence[str]]]:
    index = 0
    while index < len(args):
        start = index
        arg = args[index]
        index += 1
        if arg == "--":
            yield arg, None, args[start:]
            return

        flag, equals, value = arg.partition("=")
        option = _LAUNCH_VALUE_OPTIONS.get(flag)
        if option is not None or (not equals and flag in _NATIVE_VALUE_OPTIONS):
            if not equals and index < len(args):
                if args[index] == "--":
                    raise InvalidInputError("Pi option requires a value before --")
                value = args[index]
                index += 1
            if option is not None and not value:
                raise InvalidInputError(f"{option} requires a value")
        yield option or arg, value if option is not None else None, args[start:index]


def _extension_entries(directory: str, *, index_only: bool = False) -> list[str]:
    """Enumerate Pi's local file and directory-index extensions without opening files."""
    files = []
    subdirectories = []
    try:
        with _directory_fd(directory) as directory_fd, os.scandir(directory_fd) as entries:
            for entry in entries:
                name = entry.name.lower()
                if name.startswith(".") or name == "node_modules" or is_protected_segment(name):
                    continue
                try:
                    info = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                    if entry.name.endswith(_EXTENSION_SUFFIXES):
                        files.append(entry.name)
                elif stat.S_ISDIR(info.st_mode) and not index_only:
                    subdirectories.append(entry.name)
    except (FileNotFoundError, NotADirectoryError):
        return []
    except (OSError, PathError, ValueError):
        raise ConflictOrDeniedError("Pi extension directory cannot be scanned safely") from None

    for entrypoint in _EXTENSION_INDEXES:
        if entrypoint in files:
            return [os.path.join(directory, entrypoint)]
    if index_only:
        return []
    paths = [os.path.join(directory, name) for name in sorted(files)]
    for name in sorted(subdirectories):
        paths.extend(_extension_entries(os.path.join(directory, name), index_only=True))
    return paths


def _package_entry_parts(entry: object) -> tuple[str, ...]:
    if not isinstance(entry, str) or not entry.strip() or "\\" in entry or "\0" in entry:
        raise ValueError("invalid Pi package entry")
    path = Path(entry)
    if (
        path.is_absolute()
        or not path.parts
        or any(part == ".." or is_protected_segment(part) for part in path.parts)
    ):
        raise ValueError("unsafe Pi package entry path")
    return path.parts


def _package_file(directory: Path, parts: tuple[str, ...]) -> os.stat_result | None:
    try:
        with _directory_fd(directory, parts[:-1]) as parent_fd:
            info = os.stat(parts[-1], dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Pi package entry is not a regular file")
    return info


def _expand_package_patterns(pattern: str) -> Iterator[str]:
    if re.search(r"[!?*+@]\(|\[\[[:.=]|\[\^", pattern):
        raise ValueError("unsupported Pi package glob")
    brace = re.search(r"\{([^{}]*)\}", pattern)
    if brace is None:
        if "{" in pattern or "}" in pattern:
            raise ValueError("invalid Pi package glob")
        yield pattern
    else:
        choices = brace[1].split(",")
        if len(choices) < 2:
            raise ValueError("unsupported Pi package brace expansion")
        for choice in choices:
            yield from _expand_package_patterns(
                pattern[: brace.start()] + choice + pattern[brace.end() :]
            )


def _glob_package_files(
    directory: Path, pattern: tuple[str, ...], parent: tuple[str, ...] = ()
) -> Iterator[tuple[Path, os.stat_result]]:
    segment, *remaining = pattern
    globstar = segment == "**"
    tail = tuple(remaining)
    if globstar and tail:
        yield from _glob_package_files(directory, tail, parent)

    # Walk matching path segments relative to a directory fd, with no symlink traversal.
    with _directory_fd(directory, parent) as directory_fd, os.scandir(directory_fd) as entries:
        for entry in entries:
            if entry.name.startswith(".") or not fnmatchcase(entry.name, segment):
                continue
            info = entry.stat(follow_symlinks=False)
            is_dir = stat.S_ISDIR(info.st_mode)
            if stat.S_ISLNK(info.st_mode) or (
                is_protected_segment(entry.name) and (is_dir or not tail)
            ):
                raise ValueError("unsafe Pi package glob match")
            parts = (*parent, entry.name)
            if is_dir and (globstar or tail):
                yield from _glob_package_files(directory, pattern if globstar else tail, parts)
            elif not tail:
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError("Pi package glob match is not a regular file")
                yield directory.joinpath(*parts), info


def _package_manifest_entries(directory: Path) -> list[tuple[Path, os.stat_result]] | None:
    try:
        try:
            package, _ = _read_json_object(directory, "package.json")
        except FileNotFoundError:
            return None

        entries = [package[key] for key in ("main", "module") if key in package]
        pi = package.get("pi", {})
        if not isinstance(pi, dict) or not isinstance(extensions := pi.get("extensions", []), list):
            raise ValueError("invalid Pi package extension array")
        entries.extend(extensions)

        pending = []
        if "exports" in package:
            exports = package["exports"]
            pending.append(exports.get(".", exports) if isinstance(exports, dict) else exports)
        while pending:
            entry = pending.pop()
            if isinstance(entry, dict):
                pending.extend(entry.values())
            elif isinstance(entry, list):
                pending.extend(entry)
            else:
                entries.append(entry)

        paths = {}
        # Pi can also interpret manifest entries literally in the directory extension loader.
        for entry in (*entries, *_EXTENSION_INDEXES):
            parts = _package_entry_parts(entry)
            if (info := _package_file(directory, parts)) is not None:
                paths[directory.joinpath(*parts)] = info
        for extension in extensions:
            if not any(char in extension for char in "*?[{!"):
                continue
            exclusion = extension.startswith("!")
            for pattern in _expand_package_patterns(extension.removeprefix("!")):
                parts = _package_entry_parts(pattern)
                # An exclusion only filters the source entries, all of which are checked.
                if not exclusion:
                    paths.update(_glob_package_files(directory, parts))

        if not paths:
            raise ValueError("Pi package has no verifiable extension entry files")
        return list(paths.items())
    except (OSError, PathError, ValueError, RecursionError):
        raise ConflictOrDeniedError(
            "Pi extension package entry points cannot be verified"
        ) from None


def _local_path(path: str, cwd: str, home: str) -> str:
    if path == "~":
        path = home
    elif path.startswith("~/"):
        path = os.path.join(home, path[2:])
    return os.path.join(cwd, path)


def _project_extensions(
    parsed: ParsedHostArgs,
    resolution: EffectiveResolution,
    loaded_config: LoadedConfig | None,
    agent_dir: str,
    home: str,
) -> tuple[list[str], tuple[str, ...]]:
    enabled = [plugin for plugin in resolution.plugins_enabled if plugin.host is HostId.PI]
    blocked_refs = {
        plugin.native_ref for plugin in resolution.plugins_disabled if plugin.host is HostId.PI
    }
    if loaded_config is not None:
        authorized_ids = {plugin.id for plugin in enabled}
        blocked_refs.update(
            plugin.native_ref
            for plugin in loaded_config.plugins.values()
            if plugin.host is HostId.PI and plugin.id not in authorized_ids
        )
    if not enabled and not blocked_refs and not parsed.caller_extensions:
        return [], parsed.passthrough_args

    restrict_discovery = bool(blocked_refs) or any(
        (source := resolution.provenance.get(f"plugin:{plugin.id}")) is not None
        and source.source_layer
        in (SourceLayer.PROJECT, SourceLayer.MACHINE_CLONE, SourceLayer.PROFILE)
        for plugin in enabled
    )
    enabled_refs = [plugin.native_ref for plugin in enabled]
    cwd = parsed.effective_cwd
    groups = tuple(_arg_groups(parsed.passthrough_args))
    keep_discovered = restrict_discovery and not any(
        flag in _NO_EXTENSIONS for flag, _, _ in groups
    )
    available: list[str] = []
    discovered: list[str] = []
    agent_extensions = os.path.join(agent_dir, "extensions")
    project_extensions = os.path.join(cwd, ".pi", "extensions")
    if keep_discovered or any(ref.startswith("ext:") for ref in (*enabled_refs, *blocked_refs)):
        discovered = _extension_entries(agent_extensions)
        project_entries = _extension_entries(project_extensions)
        # A caller can explicitly load a project extension even without native project trust.
        available = discovered + project_entries
        if project_entries:
            trust_override = next(
                (
                    _PROJECT_TRUST_FLAGS[flag]
                    for flag, _, _ in reversed(groups)
                    if flag in _PROJECT_TRUST_FLAGS
                ),
                None,
            )
            # Pi treats explicit -e paths as caller-approved.
            if trust_override is True or (
                trust_override is None and _observe_trust(cwd, agent_dir)[0] == "trusted"
            ):
                discovered.extend(project_entries)

    def resolve_refs(ref: str, entries: list[str]) -> list[str]:
        if not ref.startswith("ext:"):
            return [ref]
        name = ref.removeprefix("ext:")
        matches = [
            entry
            for entry in entries
            if (path := Path(entry)).stem == name
            or (path.name in _EXTENSION_INDEXES and path.parent.name == name)
        ]
        return matches or [name]

    def canonical_path(ref: str) -> Path:
        return Path(os.path.realpath(_local_path(ref, cwd, home)))

    indexed = {
        (path := canonical_path(entry)).parent: path
        for entry in available
        if Path(entry).name in _EXTENSION_INDEXES
    }

    def path_key(ref: str) -> Path:
        path = canonical_path(ref)
        return indexed.get(path, path)

    blocked_paths = {
        path_key(entry) for ref in blocked_refs for entry in resolve_refs(ref, available)
    }
    # Probe identifier candidates that discovery skips, including hardlinks to managed entries.
    for ref in blocked_refs:
        if not ref.startswith("ext:"):
            continue
        name = ref.removeprefix("ext:")
        if not name or name == ".." or Path(name).name != name:
            continue
        blocked_paths.update(
            path_key(os.path.join(directory, name + suffix))
            for directory in (agent_extensions, project_extensions)
            for suffix in ("", *_EXTENSION_SUFFIXES, ".mjs")
        )
    index_names = (*_EXTENSION_INDEXES, "index.mjs")
    blocked_paths |= {path.parent for path in blocked_paths if path.name in index_names}

    def extension_stat(path: Path) -> os.stat_result | None:
        try:
            return path.stat()
        except (FileNotFoundError, NotADirectoryError):
            return None
        except (OSError, ValueError):
            raise ConflictOrDeniedError("Pi extension identity cannot be verified") from None

    def extension_members(path: Path) -> Iterator[tuple[Path, os.stat_result | None]]:
        info = extension_stat(path)
        yield path, info
        if info is not None and stat.S_ISDIR(info.st_mode):
            entries = _package_manifest_entries(path)
            if entries is not None:
                yield from entries
            for name in index_names if entries is None else ("index.mjs",):
                index = canonical_path(str(path / name))
                if (index_info := extension_stat(index)) is not None:
                    yield index, index_info

    blocked_identities = {
        (info.st_dev, info.st_ino)
        for path in blocked_paths
        for _, info in extension_members(path)
        if info is not None
    }

    def _is_blocked_extension(ref: str) -> bool:
        path = canonical_path(ref)
        key = indexed.get(path, path)
        return (
            key in blocked_paths
            or not blocked_paths.isdisjoint(key.parents)
            or any(
                member in blocked_paths
                or not blocked_paths.isdisjoint(member.parents)
                or (info is not None and (info.st_dev, info.st_ino) in blocked_identities)
                for member, info in extension_members(path)
            )
        )

    if any(_is_blocked_extension(ref) for ref in parsed.caller_extensions):
        raise ConflictOrDeniedError(
            "caller extension matches an unauthorized or disabled Sheba plugin",
            code="unauthorized_plugin_override",
        )

    seen = {path_key(ref) for ref in parsed.caller_extensions}
    refs = enabled_refs + (discovered if keep_discovered else [])
    argv = ["--no-extensions"] if restrict_discovery else []
    passthrough = parsed.passthrough_args
    if restrict_discovery:
        passthrough = tuple(
            arg for flag, _, raw in groups if flag not in _NO_EXTENSIONS for arg in raw
        )

    for ref in refs:
        matches = resolve_refs(ref, discovered)
        if len(matches) > 1:
            raise ConflictOrDeniedError("Pi extension identifier matches multiple entries")
        ref = matches[0]
        key = path_key(ref)
        if key in seen or _is_blocked_extension(ref):
            continue
        argv.extend(("-e", ref))
        seen.add(key)
    return argv, passthrough


class PiAdapter(HostAdapter):
    host_id = HostId.PI
    binary_name = "pi"

    def capability(self) -> HostAdapterCapability:
        return validate_host_adapter_capability(
            HostAdapterCapability(
                host=self.host_id,
                pinned_version=_PINNED_VERSION,
                subcommand_matrix={"": _STANDALONE_KIND},
                launch_projection_state=CapabilityState.PASSED,
                plugin_toggle_state=CapabilityState.PASSED,
                config_observe_state=CapabilityState.PASSED,
                write_targets={
                    _PROJECT_SETTINGS: WriteTargetAdmission(
                        target_relpath=_PROJECT_SETTINGS,
                        purpose=TargetPurpose.SHARED_HOST_CONFIG,
                        version_write_window_state=CapabilityState.PASSED,
                        real_state_changing_write_state=CapabilityState.PASSED,
                        admitted=True,
                    )
                },
            )
        )

    def managed_fields(self, target_relpath: str) -> tuple[ManagedFieldSpec, ...]:
        return _MANAGED_FIELDS if target_relpath == _PROJECT_SETTINGS else ()

    def native_auth_fields(self, target_relpath: str) -> tuple[NativeAuthFieldSpec, ...]:
        if target_relpath == _PROJECT_SETTINGS:
            return (NativeAuthFieldSpec(target_relpath, "/apiKey"),)
        return ()

    def observe_readonly(
        self,
        cwd: str,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        *,
        authorized_instance: HostInstance | None = None,
    ) -> NativeObservation:
        machine = loaded_config.machine_config if loaded_config is not None else None
        host = machine.hosts.get(self.host_id) if machine is not None else None
        instances = loaded_config.instances.values() if loaded_config is not None else ()
        home = env.get("HOME") or os.path.expanduser("~")
        if authorized_instance is not None:
            agent_dir = authorized_instance.root_dir
        elif host is not None and host.agent_dir is not None:
            agent_dir = host.agent_dir
        else:
            agent_dir = env.get("PI_CODING_AGENT_DIR") or os.path.join(home, ".pi", "agent")
        agent_dir = _local_path(agent_dir, cwd, home)
        binary = host.binary if host is not None and host.binary else self.binary_name
        if authorized_instance is None:
            private_roots = [
                instance.root_dir
                for instance in instances
                if instance.host is self.host_id and instance.visibility is not Visibility.PUBLIC
            ]
            if private_roots:
                try:
                    canonical = os.path.realpath(agent_dir)
                    unverified = any(canonical == os.path.realpath(root) for root in private_roots)
                except (OSError, ValueError):
                    unverified = True
                if unverified:
                    binary_status, version = _observe_binary(binary, env.get("PATH", ""))
                    return NativeObservation(
                        host_binary_status=binary_status, host_binary_version=version
                    )
        instance_dirs = [agent_dir]
        instance_dirs.extend(
            instance.root_dir
            for instance in instances
            if instance.host is self.host_id and instance.visibility is Visibility.PUBLIC
        )
        affected_instances = []
        for path in instance_dirs:
            if path:
                try:
                    affected_instances.append(os.path.abspath(path))
                except (OSError, ValueError):
                    continue

        settings: dict[str, object] = {}
        source = None
        target_info = None
        status = self.capability().config_observe_state
        blockers: tuple[str, ...] = ()
        # Use the original directory paths to preserve safeio's no-symlink checks.
        try:
            settings, source, target_info = _read_settings(cwd, agent_dir)
        except PathError:
            status = CapabilityState.FAILED
            blockers = ("Pi settings cannot be read safely",)
        except (ValueError, RecursionError):
            status = CapabilityState.FAILED
            blockers = ("Invalid Pi settings JSON",)

        # Keep native values for the internal baseline comparison.
        fields = {
            field.pointer: settings[field.pointer[1:]]
            for field in _MANAGED_FIELDS
            if field.pointer[1:] in settings
        }
        binary_status, version = _observe_binary(binary, env.get("PATH", ""))
        trust_verdict, trust_source = _observe_trust(cwd, agent_dir)
        return NativeObservation(
            provider=_sanitize_native_label(fields.get("/defaultProvider")),
            model=_sanitize_native_label(fields.get("/defaultModel")),
            source=source,
            config_observe_status=status,
            affected_instances=tuple(dict.fromkeys(affected_instances)),
            host_binary_status=binary_status,
            host_binary_version=version,
            native_trust_verdict=trust_verdict,
            native_trust_source=trust_source,
            observed_managed_fields=fields,
            observed_target_relpath=_PROJECT_SETTINGS if target_info is not None else None,
            observed_target_dev=target_info.st_dev if target_info is not None else None,
            observed_target_ino=target_info.st_ino if target_info is not None else None,
            blockers=blockers,
        )

    def parse_args(self, host_args: list[str], default_cwd: str) -> ParsedHostArgs:
        selections: dict[str, str] = {}
        passthrough = []
        extensions = []
        mode_rpc = False
        for option, value, raw in _arg_groups(host_args):
            if value is not None and option in {"--cwd", "--model", "--provider", "--profile"}:
                selections[option] = value
                continue
            if option == "--mode":
                mode_rpc = value == "rpc"
            if option == "--extension" and value is not None:
                extensions.append(value)
            passthrough.extend(raw)

        cwd = default_cwd
        if "--cwd" in selections:
            try:
                cwd = os.path.realpath(os.path.join(cwd, selections["--cwd"]), strict=True)
            except (OSError, ValueError):
                raise InvalidInputError(
                    "cwd must be an existing directory", code="invalid_cwd"
                ) from None
            if not os.path.isdir(cwd):
                raise InvalidInputError("cwd must be an existing directory", code="invalid_cwd")

        return ParsedHostArgs(
            subcommand=None,
            subcommand_kind=_STANDALONE_KIND,
            is_standalone_probe=len(host_args) == 1
            and host_args[0] in ("--version", "-V", "--help", "-h"),
            effective_cwd=cwd,
            cli_profile=selections.get("--profile"),
            cli_model=selections.get("--model"),
            cli_provider=selections.get("--provider"),
            passthrough_args=tuple(passthrough),
            caller_extensions=tuple(extensions),
            mode_rpc=mode_rpc,
        )

    def build_launch_projection(
        self,
        parsed_args: ParsedHostArgs,
        resolution: EffectiveResolution,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        real_binary: str,
    ) -> LaunchProjection:
        machine = loaded_config.machine_config if loaded_config is not None else None
        host = machine.hosts.get(self.host_id) if machine is not None else None
        env_updates: dict[str, str] = {}
        if host is None or host.offline:
            env_updates["PI_OFFLINE"] = "1"
        agent_dir = env.get("PI_CODING_AGENT_DIR")
        if resolution.instance is not None:
            agent_dir = resolution.instance.root_dir
        elif host is not None and host.agent_dir is not None:
            agent_dir = host.agent_dir
        if agent_dir is not None:
            env_updates["PI_CODING_AGENT_DIR"] = agent_dir

        cwd = parsed_args.effective_cwd
        home = env.get("HOME") or os.path.expanduser("~")
        effective_agent_dir = _local_path(
            agent_dir or os.path.join(home, ".pi", "agent"), cwd, home
        )
        _check_pi_endpoint_lock(cwd, effective_agent_dir, resolution)
        route = resolution.provider

        argv = [real_binary]
        model = resolution.model
        provider = route.id if route is not None else None
        model_id = _selected_model_id(resolution)
        if loaded_config is None and model_id is None and provider is None:
            provider, model_id = parsed_args.cli_provider, parsed_args.cli_model
        if provider is not None:
            argv.extend(("--provider", provider))
        if model_id is not None:
            argv.extend(("--model", model_id))

        extension_args, passthrough = _project_extensions(
            parsed_args, resolution, loaded_config, effective_agent_dir, home
        )
        argv.extend(extension_args)
        compat = model.native.get(self.host_id) if model is not None else None
        if isinstance(compat, PiModelNativeCompat):
            for option, value, raw in _arg_groups(passthrough):
                if option == "--thinking" and value is not None:
                    level = compat.thinking_level_map.get(value, value)
                    if level in compat.disabled_thinking_levels:
                        continue
                    if level != value:
                        argv.extend(("--thinking", level))
                        continue
                argv.extend(raw)
        else:
            argv.extend(passthrough)
        return LaunchProjection(argv=tuple(argv), env_updates=env_updates, effective_cwd=cwd)

    def check_multi_instance_models(
        self, cwd: str, env: dict[str, str], loaded_config: LoadedConfig | None
    ) -> MultiInstanceModelsCheck:
        machine = loaded_config.machine_config if loaded_config is not None else None
        host = machine.hosts.get(self.host_id) if machine is not None else None
        configured_agent_dir = host.agent_dir if host is not None else None
        home = env.get("HOME") or os.path.expanduser("~")
        agent_dir = (
            env.get("PI_CODING_AGENT_DIR")
            or configured_agent_dir
            or os.path.join(home, ".pi", "agent")
        )
        roots = [agent_dir, _PROJECT_DIR]
        if configured_agent_dir is not None:
            roots.append(configured_agent_dir)
        selected_model = None
        if loaded_config is not None:
            from sheba.policy import resolve_effective

            resolution = resolve_effective(
                loaded_config, effective_cwd=cwd, env=env, host=self.host_id, raise_on_denied=False
            )
            selected_model = _selected_model_id(resolution)
            roots.extend(
                instance.root_dir
                for instance in loaded_config.instances.values()
                if instance.host is self.host_id
            )

        digests = {}
        registry_digests = {}
        providers = {}
        unreadable = False
        for root in dict.fromkeys(_local_path(path, cwd, home) for path in roots):
            try:
                raw, info = safe_read_bytes(root, "models.json")
                digest = sha256_bytes(raw)
                digests[os.path.abspath(os.path.join(root, "models.json"))] = digest
                identity = (info.st_dev, info.st_ino)
                if identity in registry_digests:
                    unreadable |= registry_digests[identity] != digest
                    continue
                registry_digests[identity] = digest
                registry = _parse_json_object(raw.decode("utf-8"))
                for provider_id, endpoint in _registry_endpoints(registry, selected_model).items():
                    providers.setdefault(provider_id, set()).add(endpoint)
            except FileNotFoundError:
                continue
            except (PathError, InvalidInputError, ValueError, RecursionError):
                unreadable = True

        if unreadable:
            reason = "affected Pi models.json cannot be read safely"
        elif any(len(endpoints) > 1 for endpoints in providers.values()):
            reason = (
                "multi-instance models.json defines conflicting endpoints for the same provider"
            )
        else:
            reason = None
        return MultiInstanceModelsCheck(
            ok=reason is None, reason=reason, models_json_digests=digests
        )

    def verify_write_window(
        self,
        cwd: str,
        target_relpath: str,
        env: dict[str, str],
        *,
        reclaim_stale: bool = False,
    ) -> bool:
        if target_relpath != _PROJECT_SETTINGS:
            return False
        try:
            machine, _ = load_machine_config(env)
            host = machine.hosts.get(self.host_id) if machine is not None else None
            binary = host.binary if host is not None and host.binary else self.binary_name
            if _observe_binary(binary, env.get("PATH", "")) == ("available", _PINNED_VERSION):
                try:
                    with _directory_fd(cwd, (_PROJECT_DIR,)) as parent_fd:
                        lock = os.stat(_SETTINGS_LOCK, dir_fd=parent_fd, follow_symlinks=False)
                        return reclaim_stale and _is_stale_owned_lock(lock)
                except FileNotFoundError:
                    return True
        except (OSError, ValueError, ShebaError):
            pass
        return False

    @contextmanager
    def acquire_write_window(
        self,
        cwd: str,
        target_relpath: str,
        env: dict[str, str],
        *,
        create_parent: bool = True,
        reclaim_stale: bool = False,
    ) -> Iterator[None]:
        def check_available() -> None:
            verified = (
                self.verify_write_window(cwd, target_relpath, env, reclaim_stale=True)
                if reclaim_stale and type(self) is PiAdapter
                else self.verify_write_window(cwd, target_relpath, env)
            )
            if not verified:
                raise _write_window_unavailable()

        if type(self) is not PiAdapter:
            check_available()
            with _active_window_check(check_available):
                yield
            return

        with ExitStack() as stack:
            if create_parent:
                check_available()
            try:
                parent_fd = stack.enter_context(
                    _directory_fd(cwd, (_PROJECT_DIR,), create_parents=create_parent)
                )
            except (OSError, PathError, ValueError) as exc:
                if not create_parent and isinstance(exc, FileNotFoundError):
                    raise ConflictOrDeniedError(
                        "target parent directory is missing", code="write_window_unavailable"
                    ) from None
                raise _write_window_unavailable() from None

            if not create_parent:
                check_available()

            def stat_lock() -> os.stat_result:
                return os.stat(_SETTINGS_LOCK, dir_fd=parent_fd, follow_symlinks=False)

            try:
                parent = os.fstat(parent_fd)
                try:
                    os.mkdir(_SETTINGS_LOCK, 0o700, dir_fd=parent_fd)
                except FileExistsError:
                    if not reclaim_stale:
                        raise ConflictOrDeniedError(
                            "Pi native settings.json.lock is already held",
                            code="write_window_unavailable",
                        ) from None
                    created = None
                else:
                    created = stat_lock()

                lock_fd = os.open(
                    _SETTINGS_LOCK, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd
                )
                stack.callback(os.close, lock_fd)
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                lock = os.fstat(lock_fd)
                if not stat.S_ISDIR(lock.st_mode) or lock.st_uid != os.geteuid():
                    raise _write_window_unavailable()
                if created is None:
                    if not _is_stale_owned_lock(lock) or os.listdir(lock_fd):
                        raise _write_window_unavailable()
                    # Refresh only this inode while holding the flock, even if the name changes.
                    now_ns = time.time_ns()
                    os.utime(lock_fd, ns=(now_ns, now_ns))
                    adopted = os.fstat(lock_fd)
                    if (
                        adopted.st_mtime_ns == lock.st_mtime_ns
                        or time.time_ns() - adopted.st_mtime_ns >= 2_000_000_000
                    ):
                        raise _write_window_unavailable()
                    lock = adopted
                elif not _same_lock(created, lock):
                    raise _write_window_unavailable()
                if not _same_lock(lock, stat_lock()):
                    raise _write_window_unavailable()
            except OSError:
                raise _write_window_unavailable() from None

            def check_active() -> None:
                nonlocal lock
                try:
                    with _directory_fd(cwd, (_PROJECT_DIR,)) as live_fd:
                        if not os.path.samestat(parent, os.fstat(live_fd)):
                            raise _write_window_unavailable()
                    if (
                        not _same_lock(lock, stat_lock())
                        or time.time_ns() - lock.st_mtime_ns >= _LOCK_STALE_NS
                    ):
                        raise _write_window_unavailable()
                    os.utime(lock_fd, None)
                    lock = os.fstat(lock_fd)
                    if not _same_lock(lock, stat_lock()):
                        raise _write_window_unavailable()
                except (OSError, PathError):
                    raise _write_window_unavailable() from None

            try:
                with _active_window_check(check_active):
                    yield
            finally:
                with suppress(FileNotFoundError):
                    if _same_lock(lock, stat_lock()):
                        os.rmdir(_SETTINGS_LOCK, dir_fd=parent_fd)

    def require_active_write_window(self) -> None:
        check = _ACTIVE_WINDOW_CHECK.get()
        if check is None:
            raise _write_window_unavailable()
        check()


ADAPTER = PiAdapter()
