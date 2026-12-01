"""Pi launch projection, native settings observation, and write admission."""

from __future__ import annotations

import fcntl
import json
import os
import re
import stat
import time
from collections.abc import Callable, Iterable, Iterator, Sequence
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
    reject_protected_path,
    safe_read_bytes,
    safe_read_text,
    sha256_bytes,
)
from sheba.types import (
    VALID_PI_THINKING_LEVELS,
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
# defaultModelPerProvider in the pinned model resolver.
_DEFAULT_MODEL_PER_PROVIDER = {
    "amazon-bedrock": "us.anthropic.claude-opus-4-6-v1",
    "ant-ling": "Ring-2.6-1T",
    "anthropic": "claude-opus-4-8",
    "openai": "gpt-5.5",
    "azure-openai-responses": "gpt-5.4",
    "openai-codex": "gpt-5.5",
    "radius": "auto",
    "nvidia": "nvidia/nemotron-3-super-120b-a12b",
    "deepseek": "deepseek-v4-pro",
    "google": "gemini-3.1-pro-preview",
    "google-vertex": "gemini-3.1-pro-preview",
    "github-copilot": "gpt-5.4",
    "openrouter": "moonshotai/kimi-k2.6",
    "vercel-ai-gateway": "zai/glm-5.1",
    "xai": "grok-4.6",
    "groq": "openai/gpt-oss-120b",
    "cerebras": "gpt-oss-120b",
    "zai": "glm-5.3",
    "zai-coding-cn": "glm-5.3",
    "mistral": "devstral-medium-latest",
    "minimax": "MiniMax-M2.7",
    "minimax-cn": "MiniMax-M2.7",
    "moonshotai": "kimi-k2.6",
    "moonshotai-cn": "kimi-k2.6",
    "huggingface": "moonshotai/Kimi-K2.6",
    "fireworks": "accounts/fireworks/models/kimi-k2p6",
    "together": "moonshotai/Kimi-K2.6",
    "baseten": "zai-org/GLM-5.2",
    "opencode": "kimi-k2.6",
    "opencode-go": "kimi-k2.6",
    "kimi-coding": "kimi-for-coding",
    "cloudflare-workers-ai": "@cf/moonshotai/kimi-k2.6",
    "cloudflare-ai-gateway": "workers-ai/@cf/moonshotai/kimi-k2.6",
    "qwen-token-plan": "qwen3.7-max",
    "qwen-token-plan-cn": "qwen3.7-max",
    "qwen-token-plan-individual": "qwen3.8-max",
    "xiaomi": "mimo-v2.5-pro",
    "xiaomi-token-plan-cn": "mimo-v2.5-pro",
    "xiaomi-token-plan-ams": "mimo-v2.5-pro",
    "xiaomi-token-plan-sgp": "mimo-v2.5-pro",
}
_DATED_MODEL_ID = re.compile(r"-[0-9]{8}\Z")
_PROJECT_DIR = ".pi"
_PROJECT_SETTINGS = f"{_PROJECT_DIR}/settings.json"
_SETTINGS_LOCK = "settings.json.lock"
_LOCK_STALE_NS = 10_000_000_000  # Pi 0.85.1 uses proper-lockfile's ten-second default.
_LEASE_BUDGET_NS = _LOCK_STALE_NS // 2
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
_PACKAGE_INDEXES = (*_EXTENSION_INDEXES, "index.mjs")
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
        not isinstance(model, dict) or not isinstance(model.get("id"), str) or not model["id"]
        for model in models
    ):
        raise ValueError("expected a Pi models array with model IDs")
    return models


def _model_name_overrides(route: dict[str, object]) -> dict[str, str]:
    overrides = route.get("modelOverrides")
    names = {}
    if isinstance(overrides, dict):
        for model_id, override in overrides.items():
            if isinstance(override, dict) and "name" in override:
                name = override["name"]
                if not isinstance(name, str):
                    raise ValueError("expected a Pi model override name")
                names[str(model_id)] = name
    return names


def _has_builtin_catalog(provider_id: str, route: dict[str, object]) -> bool:
    return provider_id in _DEFAULT_MODEL_PER_PROVIDER or route.get("oauth") == "radius"


def _compose_route_models(
    provider_id: str, route: dict[str, object], raw_models: list[dict[str, object]]
) -> list[dict[str, object]]:
    composed: list[dict[str, object]] = []
    names = _model_name_overrides(route)
    builtin_catalog = _has_builtin_catalog(provider_id, route)
    for definition in raw_models:
        model_id = definition["id"]
        existing_index = next(
            (i for i, model in enumerate(composed) if model["id"] == model_id), -1
        )
        candidate_api = definition.get("api")
        if not isinstance(candidate_api, str):
            candidate_api = route.get("api")

        defaults = composed[existing_index] if existing_index >= 0 else None
        if defaults is None and isinstance(candidate_api, str):
            defaults = next((model for model in composed if model["api"] == candidate_api), None)
        if defaults is None:
            defaults = next(
                (model for model in composed if model["api"] == "openai-completions"),
                composed[0] if composed else {},
            )

        name = definition.get("name", model_id)
        if not isinstance(name, str):
            raise ValueError("expected a Pi model name")
        # Built-in providers seed models from Pi's bundled catalog before models.json entries,
        # so an initial entry omitting both model and route baseUrl inherits Pi's bundled URL,
        # whereas a repeated ID inherits the earlier models.json entry's URL.
        inherited_url = (
            composed[existing_index]["baseUrl"]
            if existing_index >= 0
            else (None if builtin_catalog else defaults.get("baseUrl"))
        )
        entry = {
            "id": model_id,
            "name": names.get(str(model_id), name),
            "api": definition.get("api", route.get("api", defaults.get("api"))),
            "baseUrl": definition.get("baseUrl", route.get("baseUrl", inherited_url)),
        }
        if existing_index >= 0:
            composed[existing_index] = entry
        else:
            composed.append(entry)
    return composed


def _model_name(model: dict[str, object]) -> str:
    name = model.get("name")
    return name.lower() if isinstance(name, str) else ""


def _model_patterns(provider_id: str, pattern: str) -> Iterator[str]:
    qualifier = f"{provider_id.lower()}/"
    if pattern.lower().startswith(qualifier):
        pattern = pattern[len(qualifier) :]
    while True:
        yield pattern
        prefix, colon, suffix = pattern.rpartition(":")
        if not colon or suffix not in VALID_PI_THINKING_LEVELS:
            return
        pattern = prefix


def _partial_models(models: list[dict[str, object]], pattern: str) -> list[dict[str, object]]:
    lower_pattern = pattern.lower()
    return [
        model
        for model in models
        if lower_pattern in str(model["id"]).lower() or lower_pattern in _model_name(model)
    ]


def _exact_model(
    provider_id: str,
    models: list[dict[str, object]],
    selected_model: str | None,
    *,
    override_names: Iterable[str] = (),
) -> dict[str, object] | None:
    if selected_model is None:
        return None

    provider_id = provider_id.lower()
    qualifier = f"{provider_id}/"
    ids = [str(model["id"]).lower() for model in models]
    lower_overrides = tuple(name.lower() for name in override_names)
    for pattern in _model_patterns(provider_id, selected_model):
        candidate = pattern.strip().lower()
        provider, _, bare_id = candidate.partition("/")
        candidates = []
        if candidate.startswith(qualifier):
            candidates.append(candidate.removeprefix(qualifier))
        if provider.strip() == provider_id and bare_id.strip():
            candidates.append(bare_id.strip())
        candidates.append(candidate)
        for candidate_id in candidates:
            exact = [
                model
                for model, model_id in zip(models, ids, strict=True)
                if model_id == candidate_id
            ]
            if exact:
                return exact[0] if len(exact) == 1 else None

        # Pi tries partial ID and name matches (including modelOverrides on unlisted bundled models)
        # on the full pattern before stripping a thinking suffix.
        lower_pattern = pattern.lower()
        if _partial_models(models, pattern) or any(
            lower_pattern in name for name in lower_overrides
        ):
            break
    return None


def _endpoint_origin(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("expected a Pi endpoint URL")
    return normalize_origin(value)


def _model_endpoint_urls(
    provider_id: str,
    route: dict[str, object],
    models: list[dict[str, object]],
    selected_model: str | None,
) -> list[object]:
    base_url = route.get("baseUrl")
    composed = _compose_route_models(provider_id, route, models)
    listed_ids = {str(model["id"]) for model in composed}
    override_names = (
        tuple(
            name
            for model_id, name in _model_name_overrides(route).items()
            if model_id not in listed_ids
        )
        if _has_builtin_catalog(provider_id, route)
        else ()
    )
    if selected_model is None:
        urls = [model["baseUrl"] for model in composed]
        return [*urls, base_url] if "baseUrl" in route else urls
    if not composed:
        return [base_url]

    exact = _exact_model(provider_id, composed, selected_model, override_names=override_names)
    if exact is not None:
        return [exact["baseUrl"]]

    default_id = _DEFAULT_MODEL_PER_PROVIDER.get(provider_id)
    radius = route.get("oauth") == "radius"
    for pattern in _model_patterns(provider_id, selected_model):
        if matches := _partial_models(composed, pattern):
            aliases = [model for model in matches if not _DATED_MODEL_ID.search(str(model["id"]))]
            urls = [model["baseUrl"] for model in aliases or matches]
            if radius or default_id is not None:
                # Unlisted built-in models can also match the pattern.
                urls.append(base_url)
            return urls

    fallback = next((model for model in composed if model["id"] == default_id), composed[0])
    urls = [fallback["baseUrl"]]
    if radius or default_id is not None:
        # Unlisted built-in catalog models match before fallback and inherit route.baseUrl.
        urls.append(base_url)
    return urls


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
            urls = _model_endpoint_urls(provider.id, route, models, selected_model)
            if not urls or any(
                _endpoint_origin(url) not in provider.allowed_origins for url in urls
            ):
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


type _RegistrySignature = tuple[str, tuple[tuple[str, str, str], ...], tuple[tuple[str, str], ...]]


def _registry_endpoints(registry: dict[str, object]) -> dict[str, _RegistrySignature]:
    endpoints = {}
    for provider_id, route in _registry_providers(registry).items():
        raw_models = _route_models(route)
        if any("baseUrl" in model and model["baseUrl"] is None for model in raw_models):
            raise ValueError("expected a Pi endpoint URL")
        models = _compose_route_models(provider_id, route, raw_models)
        base_url = (
            _normalize_endpoint(route["baseUrl"]) if "baseUrl" in route else "<native-default>"
        )
        model_entries = []
        for model in models:
            model_url = model["baseUrl"]
            url = base_url if model_url is None else _normalize_endpoint(model_url)
            model_entries.append((str(model["id"]), str(model["name"]), url))
        override_names = tuple(sorted(_model_name_overrides(route).items()))
        endpoints[provider_id] = (base_url, tuple(model_entries), override_names)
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


type _PackageEntry = tuple[Path, os.stat_result]


def _package_entry_parts(directory: Path, entry: object) -> tuple[str, ...]:
    if not isinstance(entry, str) or not entry.strip() or "\\" in entry or "\0" in entry:
        raise ValueError("invalid Pi package entry")
    path = Path(entry)
    if any(part == ".." or is_protected_segment(part) for part in path.parts):
        raise ValueError("unsafe Pi package entry path")
    if path.is_absolute():
        path = path.relative_to(directory)
    if not path.parts:
        raise ValueError("unsafe Pi package entry path")
    return path.parts


def _verify_package_entry(path: Path, info: os.stat_result) -> None:
    reject_protected_path(path)
    if (
        not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode))
        or info.st_mode & 0o022
        or os.path.realpath(path, strict=True) != os.fspath(path)
    ):
        raise ValueError("unsafe Pi package entry")
    current = path.lstat()
    if not os.path.samestat(info, current) or current.st_mode != info.st_mode:
        raise ValueError("Pi package entry changed during verification")


def _package_entry(directory: Path, parts: tuple[str, ...]) -> _PackageEntry | None:
    try:
        with _directory_fd(directory, parts[:-1]) as parent_fd:
            info = os.stat(parts[-1], dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    path = directory.joinpath(*parts)
    _verify_package_entry(path, info)
    for parent in path.parents[: len(parts) - 1]:
        mode = parent.lstat().st_mode
        if not stat.S_ISDIR(mode) or mode & 0o022:
            raise ValueError("unsafe Pi package entry directory")
    return path, info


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


def _glob_package_entries(
    directory: Path, pattern: tuple[str, ...], parent: tuple[str, ...] = ()
) -> Iterator[_PackageEntry]:
    segment, *remaining = pattern
    globstar = segment == "**"
    tail = tuple(remaining)
    if globstar and tail:
        yield from _glob_package_entries(directory, tail, parent)

    # Walk matching path segments relative to a directory fd, with no symlink traversal.
    with _directory_fd(directory, parent) as directory_fd, os.scandir(directory_fd) as entries:
        for entry in entries:
            if entry.name.startswith(".") or not fnmatchcase(entry.name, segment):
                continue
            info = entry.stat(follow_symlinks=False)
            is_dir = stat.S_ISDIR(info.st_mode)
            parts = (*parent, entry.name)
            path = directory.joinpath(*parts)
            if is_dir or not tail or stat.S_ISLNK(info.st_mode):
                _verify_package_entry(path, info)
            if is_dir and (globstar or tail):
                yield from _glob_package_entries(directory, pattern if globstar else tail, parts)
            if not tail:
                yield path, info


def _read_package_manifest(
    directory: Path,
) -> tuple[dict[str, object] | None, list[str] | None]:
    manifest = _package_entry(directory, ("package.json",))
    if manifest is None:
        return None, None
    path, info = manifest
    package, opened = _read_json_object(directory, "package.json")
    if not os.path.samestat(info, opened):
        raise ValueError("Pi package manifest changed during verification")
    _verify_package_entry(path, opened)
    pi = package.get("pi", {})
    if not isinstance(pi, dict):
        raise ValueError("invalid Pi package manifest")
    if "extensions" not in pi:
        return package, None
    extensions = pi["extensions"]
    if not isinstance(extensions, list) or any(not isinstance(entry, str) for entry in extensions):
        raise ValueError("invalid Pi package extension array")
    return package, extensions


def _manifest_extension_files(
    directory: Path, extensions: list[str]
) -> tuple[list[_PackageEntry], bool]:
    candidates = []
    has_literal = False
    for extension in extensions:
        override = extension.startswith(("!", "+", "-"))
        entry = extension[1:] if override else extension
        parts = _package_entry_parts(directory, entry)
        # Auto-discovery also interprets positive manifest entries as literal paths.
        if not override and (match := _package_entry(directory, parts)) is not None:
            candidates.append(match)
            has_literal = True
        if any(char in entry for char in "*?[{"):
            for pattern in _expand_package_patterns(entry):
                parts = _package_entry_parts(directory, pattern)
                if not override:
                    candidates.extend(_glob_package_entries(directory, parts))

    files = []
    for path, info in candidates:
        if stat.S_ISDIR(info.st_mode):
            files.extend(_collect_auto_extension_entries(path))
        else:
            files.append((path, info))
    return files, has_literal


def _package_entry_files(directory: Path, entries: Sequence[object]) -> Iterator[_PackageEntry]:
    for entry in entries:
        parts = _package_entry_parts(directory, entry)
        if (match := _package_entry(directory, parts)) is not None:
            if not stat.S_ISREG(match[1].st_mode):
                raise ValueError("Pi package entry point must be a regular file")
            yield match


def _package_declared_entries(
    directory: Path, package: dict[str, object] | None
) -> list[_PackageEntry]:
    entries: list[object] = list(_PACKAGE_INDEXES)
    if package is not None:
        entries.extend(package[key] for key in ("main", "module") if key in package)
        exports = package.get("exports")
        pending = [exports.get(".", exports) if isinstance(exports, dict) else exports]
        while pending:
            entry = pending.pop()
            if isinstance(entry, dict):
                pending.extend(entry.values())
            elif isinstance(entry, list):
                pending.extend(entry)
            elif entry is not None:
                entries.append(entry)
    return list(_package_entry_files(directory, entries))


def _has_extension_index(directory: Path, files: list[_PackageEntry]) -> bool:
    return any(path.parent == directory and path.name in _EXTENSION_INDEXES for path, _ in files)


def _scan_extension_children(directory: Path) -> Iterator[_PackageEntry]:
    with _directory_fd(directory) as directory_fd, os.scandir(directory_fd) as entries:
        for entry in entries:
            if entry.name.startswith(".") or entry.name == "node_modules":
                continue
            path = directory / entry.name
            info = entry.stat(follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
                _verify_package_entry(path, info)
                yield from _collect_auto_extension_entries(path, index_only=True)
            elif entry.name.endswith(_EXTENSION_SUFFIXES):
                _verify_package_entry(path, info)
                yield path, info


def _collect_auto_extension_entries(
    directory: Path, *, index_only: bool = False
) -> list[_PackageEntry]:
    package, extensions = _read_package_manifest(directory)
    files = []
    if extensions is not None:
        files, has_literal = _manifest_extension_files(directory, extensions)
        if has_literal and files:
            return files
    files.extend(_package_declared_entries(directory, package))
    if not index_only and not _has_extension_index(directory, files):
        files.extend(_scan_extension_children(directory))
    return files


def _package_manifest_entries(directory: Path, info: os.stat_result) -> list[_PackageEntry]:
    try:
        _verify_package_entry(directory, info)
        package, extensions = _read_package_manifest(directory)
        if extensions is not None:
            files, _ = _manifest_extension_files(directory, extensions)
        else:
            files = _package_declared_entries(directory, package)
            if (convention := _package_entry(directory, ("extensions",))) is not None:
                path, convention_info = convention
                if not stat.S_ISDIR(convention_info.st_mode):
                    raise ValueError("Pi package extensions path must be a directory")
                files.extend(_collect_auto_extension_entries(path))
            if not _has_extension_index(directory, files):
                files.extend(_scan_extension_children(directory))

        if not files:
            raise ValueError("Pi package has no verifiable extension entry files")
        _verify_package_entry(directory, info)
        for path, entry_info in files:
            _verify_package_entry(path, entry_info)
        return list(dict(files).items())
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


def _uses_private_instance_root(instances: Iterable[HostInstance], *roots: str) -> bool:
    private_roots = [
        instance.root_dir
        for instance in instances
        if instance.host is HostId.PI and instance.visibility is not Visibility.PUBLIC
    ]
    if not private_roots:
        return False
    try:
        canonical = {os.path.realpath(root) for root in roots}
        return any(os.path.realpath(root) in canonical for root in private_roots)
    except (OSError, ValueError):
        return True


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
    blocked_paths |= {path.parent for path in blocked_paths if path.name in _PACKAGE_INDEXES}

    def extension_stat(path: Path) -> os.stat_result | None:
        try:
            return path.stat()
        except (FileNotFoundError, NotADirectoryError):
            return None
        except (OSError, ValueError):
            raise ConflictOrDeniedError("Pi extension identity cannot be verified") from None

    def extension_members(
        path: Path, *, reference_path: Path | None = None
    ) -> Iterator[tuple[Path, os.stat_result | None]]:
        info = extension_stat(path)
        yield path, info
        if info is not None and stat.S_ISDIR(info.st_mode):
            if reference_path is not None and reference_path != path:
                raise ConflictOrDeniedError("Pi extension package path must not traverse symlinks")
            yield from _package_manifest_entries(path, info)

    blocked_identities = {
        (info.st_dev, info.st_ino)
        for path in blocked_paths
        for _, info in extension_members(path)
        if info is not None
    }

    def _is_blocked_extension(ref: str) -> bool:
        path = canonical_path(ref)
        key = indexed.get(path, path)
        if key in blocked_paths or not blocked_paths.isdisjoint(key.parents):
            return True
        reference_path = Path(os.path.abspath(_local_path(ref, cwd, home)))
        members = list(extension_members(path, reference_path=reference_path))
        if any(
            member in blocked_paths
            or not blocked_paths.isdisjoint(member.parents)
            or (info is not None and (info.st_dev, info.st_ino) in blocked_identities)
            for member, info in members
        ):
            return True
        if any(
            member != path and info is not None and info.st_nlink != 1 for member, info in members
        ):
            raise ConflictOrDeniedError("Pi extension package entry point has multiple hard links")
        return False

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
        if authorized_instance is None and _uses_private_instance_root(instances, agent_dir):
            binary_status, version = _observe_binary(binary, env.get("PATH", ""))
            return NativeObservation(host_binary_status=binary_status, host_binary_version=version)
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
        default_agent_dir = os.path.join(home, ".pi", "agent")
        effective_agent_dir = _local_path(agent_dir or default_agent_dir, cwd, home)
        if resolution.instance is None and loaded_config is not None:
            ambient = _local_path(env.get("PI_CODING_AGENT_DIR") or default_agent_dir, cwd, home)
            if _uses_private_instance_root(
                loaded_config.instances.values(), ambient, effective_agent_dir
            ):
                raise ConflictOrDeniedError(
                    "ambient native root belongs to an unauthorized private instance",
                    code="private_instance_denied",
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
        if loaded_config is not None:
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
                for provider_id, endpoint in _registry_endpoints(registry).items():
                    providers.setdefault(provider_id, []).append(endpoint)
            except FileNotFoundError:
                continue
            except (PathError, InvalidInputError, ValueError, RecursionError):
                unreadable = True

        if unreadable:
            reason = "affected Pi models.json cannot be read safely"
        else:
            reason = None
            for endpoints in providers.values():
                if len(endpoints) < 2:
                    continue
                if len(set(endpoints)) > 1:
                    reason = (
                        "multi-instance models.json defines conflicting endpoints "
                        "for the same provider"
                    )
                    break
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

            lock_lost = False

            def lease_is_current() -> bool:
                return (
                    not lock_lost
                    and time.monotonic_ns() - lease_start_ns < _LEASE_BUDGET_NS
                    and time.time_ns() - lock.st_mtime_ns < _LEASE_BUDGET_NS
                )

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
                    lease_start_ns = time.monotonic_ns()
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
                    lease_start_ns = time.monotonic_ns()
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
                    lock_lost = True
                    raise _write_window_unavailable()
                if created is None:
                    # A native stale reclaimer may already have inspected the old mtime.
                    time.sleep(0.05)
                    if not _same_lock(lock, stat_lock()):
                        lock_lost = True
                        raise _write_window_unavailable()
                if not lease_is_current():
                    lock_lost = True
                    raise _write_window_unavailable()
            except OSError:
                lock_lost = True
                raise _write_window_unavailable() from None

            def check_active() -> None:
                nonlocal lock_lost
                try:
                    if not lease_is_current():
                        raise _write_window_unavailable()
                    with _directory_fd(cwd, (_PROJECT_DIR,)) as live_fd:
                        if not os.path.samestat(parent, os.fstat(live_fd)):
                            raise _write_window_unavailable()
                    if not _same_lock(lock, stat_lock()) or not lease_is_current():
                        raise _write_window_unavailable()
                except (ConflictOrDeniedError, OSError, PathError):
                    lock_lost = True
                    raise _write_window_unavailable() from None

            try:
                with _active_window_check(check_active):
                    yield
            finally:
                with suppress(FileNotFoundError):
                    if lease_is_current() and _same_lock(lock, stat_lock()) and lease_is_current():
                        os.rmdir(_SETTINGS_LOCK, dir_fd=parent_fd)

    def require_active_write_window(self) -> None:
        check = _ACTIVE_WINDOW_CHECK.get()
        if check is None:
            raise _write_window_unavailable()
        check()


ADAPTER = PiAdapter()
