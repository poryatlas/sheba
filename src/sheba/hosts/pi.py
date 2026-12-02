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
from dataclasses import dataclass, replace
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Literal
from urllib.parse import unquote, urlsplit

from sheba.config import load_machine_config, normalize_origin
from sheba.git_identity import resolve_worktree_details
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
from sheba.policy import authorize_native_defaults
from sheba.safeio import (
    _directory_fd,
    is_protected_segment,
    redact_secret_label,
    reject_protected_path,
    safe_read_bytes,
    safe_read_text,
    sha256_bytes,
)
from sheba.shim_state import read_pi_package_version, resolve_trusted_host_binary
from sheba.types import (
    VALID_PI_THINKING_LEVELS,
    CapabilityState,
    ConflictOrDeniedError,
    EffectiveResolution,
    HostAdapterCapability,
    HostId,
    HostInstance,
    HostUnavailableError,
    InvalidInputError,
    JsonValueType,
    LoadedConfig,
    MachineConfig,
    MissingBindingError,
    ModelBinding,
    PathError,
    PiModelNativeCompat,
    PluginDeclaration,
    ProviderRoute,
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
# Node 24's default collation puts ASCII punctuation before digits and letters.
_COLLATION_PUNCTUATION = str.maketrans(
    {char: chr(index) for index, char in enumerate(" _-,;:!?.'\"()[]{}@*/\\&#%`^+<=>|~$")}
)
_PROJECT_DIR = ".pi"
_PROJECT_SETTINGS = f"{_PROJECT_DIR}/settings.json"
_PROJECT_MODELS = f"{_PROJECT_DIR}/models.json"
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
_CONDITIONAL_VALUE_OPTIONS = ("--list-models", "--tui-mode", "--use-theme")
_NONINTERACTIVE_MODES = ("rpc", "json")
_NO_EXTENSIONS = ("--no-extensions", "-ne")
_PROJECT_TRUST_FLAGS = {"--approve": True, "-a": True, "--no-approve": False, "-na": False}
_SESSION_WORKSPACE_FLAGS = {
    "--session",
    "--session-id",
    "--fork",
    "--resume",
    "-r",
    "--continue",
    "-c",
}
_AUTH_HEADERS = {"api-key", "authorization", "proxy-authorization", "x-api-key"}
_EXTENSION_SUFFIXES = (".ts", ".js")
_EXTENSION_INDEXES = ("index.ts", "index.js")
_PACKAGE_INDEXES = (*_EXTENSION_INDEXES, "index.mjs")
_LOCAL_EXTENSION_SUFFIXES = (*_EXTENSION_SUFFIXES, ".mjs", ".cjs", ".mts", ".cts")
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


def _worktree_root(cwd: str) -> str:
    worktree = resolve_worktree_details(cwd)
    return worktree[0].worktree_root if worktree is not None else cwd


def _selected_model_id(resolution: EffectiveResolution) -> str | None:
    return resolution.remote_model_id or (
        resolution.model.id if resolution.model is not None else None
    )


def _registry_providers(registry: dict[str, object]) -> dict[str, dict[str, object]]:
    providers = registry.get("providers")
    if not isinstance(providers, dict) or any(
        not isinstance(route, dict) for route in providers.values()
    ):
        raise ValueError("expected a Pi providers object")
    return providers


def _read_model_registry(root: str, path: str) -> dict[str, dict[str, object]]:
    try:
        return _registry_providers(_read_json_object(root, path)[0])
    except FileNotFoundError:
        return {}


def _route_models(route: dict[str, object]) -> list[dict[str, object]]:
    models = route.get("models", [])
    if not isinstance(models, list) or any(
        not isinstance(model, dict) or not isinstance(model.get("id"), str) or not model["id"]
        for model in models
    ):
        raise ValueError("expected a Pi models array with model IDs")
    return models


def _model_name_overrides(route: dict[str, object]) -> dict[str, str]:
    overrides = route.get("modelOverrides", {})
    if not isinstance(overrides, dict) or any(
        not isinstance(override, dict) for override in overrides.values()
    ):
        raise ValueError("expected a Pi modelOverrides object")
    names = {}
    for model_id, override in overrides.items():
        if "name" in override:
            name = override["name"]
            if not isinstance(name, str) or not name:
                raise ValueError("expected a Pi model override name")
            names[model_id] = name
    return names


@dataclass(frozen=True)
class _CatalogModel:
    provider: str
    id: str
    name: str
    base_url: str | None = None
    api: str | None = None


def _bundled_models(provider_id: str) -> list[_CatalogModel]:
    from sheba.hosts._pi_catalog import bundled_model_details

    return [
        _CatalogModel(provider_id, model_id, name, url or None, api)
        for model_id, name, url, api in bundled_model_details(provider_id)
    ]


def _registry_text(entry: dict[str, object], key: str) -> str | None:
    if key not in entry:
        return None
    value = entry[key]
    if not isinstance(value, str) or not value:
        raise ValueError("expected a non-empty Pi registry string")
    return value


def _compose_route_models(
    provider_id: str,
    route: dict[str, object],
    base_models: Sequence[_CatalogModel] | None = None,
) -> list[_CatalogModel]:
    base_url = _registry_text(route, "baseUrl")
    api = _registry_text(route, "api")
    names = _model_name_overrides(route)
    if base_models is None:
        base_models = _bundled_models(provider_id)
    models = {
        model.id: replace(model, base_url=base_url)
        if base_url is not None and route.get("oauth") != "radius"
        else model
        for model in base_models
    }
    for definition in _route_models(route):
        model_id = str(definition["id"])
        candidate_api = _registry_text(definition, "api") or api
        defaults = models.get(model_id)
        if defaults is None and candidate_api is not None:
            defaults = next(
                (model for model in models.values() if model.api == candidate_api), None
            )
        if defaults is None:
            defaults = next(
                (model for model in models.values() if model.api == "openai-completions"),
                next(iter(models.values()), None),
            )
        models[model_id] = _CatalogModel(
            provider_id,
            model_id,
            _registry_text(definition, "name") or model_id,
            _registry_text(definition, "baseUrl") or base_url or (defaults and defaults.base_url),
            candidate_api or (defaults and defaults.api),
        )
    return [
        replace(model, name=names[model.id]) if model.id in names else model
        for model in models.values()
    ]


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


def _locale_compare_key(text: str) -> tuple[str, tuple[int, ...]]:
    primary = text.casefold().translate(_COLLATION_PUNCTUATION)
    return primary, tuple(1 if char.isupper() else 0 for char in text)


def _fuzzy_models(models: Sequence[_CatalogModel], pattern: str) -> list[_CatalogModel]:
    pattern = pattern.lower()
    matches = [
        model for model in models if pattern in model.id.lower() or pattern in model.name.lower()
    ]
    aliases = [model for model in matches if not _DATED_MODEL_ID.search(model.id)]
    return aliases or matches


def _exact_models(models: Sequence[_CatalogModel], pattern: str) -> list[_CatalogModel]:
    reference = pattern.strip().lower()
    if not reference:
        return []
    exact = [model for model in models if f"{model.provider}/{model.id}".lower() == reference]
    if exact:
        return exact
    provider, slash, model_id = reference.partition("/")
    if slash and provider.strip() and model_id.strip():
        exact = [
            model
            for model in models
            if model.provider.lower() == provider.strip() and model.id.lower() == model_id.strip()
        ]
        if exact:
            return exact
    return [model for model in models if model.id.lower() == reference]


def _exact_model(models: Sequence[_CatalogModel], pattern: str) -> _CatalogModel | None:
    exact = _exact_models(models, pattern)
    return exact[0] if len(exact) == 1 else None


def _endpoint_origin(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("expected a Pi endpoint URL")
    return normalize_origin(value)


def _saved_model_endpoint_urls(
    provider_id: str, route: dict[str, object], models: Sequence[_CatalogModel], model_id: str
) -> list[object]:
    # Pi looks up saved defaults by exact model ID, including case.
    if exact := next((model for model in models if model.id == model_id), None):
        return [exact.base_url]
    base_url = route.get("baseUrl")
    if not models:
        return [base_url]
    default_id = _DEFAULT_MODEL_PER_PROVIDER.get(provider_id)
    fallback = next((model for model in models if model.id == default_id), models[0])
    urls = [fallback.base_url]
    if base_url is not None and (
        provider_id in _DEFAULT_MODEL_PER_PROVIDER or route.get("oauth") == "radius"
    ):
        urls.append(base_url)
    return urls


def _model_endpoint_urls(
    provider_id: str,
    route: dict[str, object],
    models: list[_CatalogModel],
    selected_model: str | None,
    *,
    compare_registries: bool = False,
) -> list[object]:
    """Resolve endpoint candidates for Pi's model selection."""
    base_url = route.get("baseUrl")
    if selected_model is None:
        urls = [model.base_url for model in models]
        return [*urls, base_url] if "baseUrl" in route or not urls else urls

    candidates = models
    if compare_registries and provider_id not in _DEFAULT_MODEL_PER_PROVIDER:
        # Preserve comparison of overrides for custom models registered by extensions.
        listed_ids = {model.id for model in models}
        candidates = [
            *models,
            *(
                _CatalogModel(provider_id, model_id, name, _registry_text(route, "baseUrl"))
                for model_id, name in _model_name_overrides(route).items()
                if model_id not in listed_ids
            ),
        ]

    for pattern in _model_patterns(provider_id, selected_model):
        if exact := _exact_model(candidates, pattern):
            return [exact.base_url]
        if matches := _fuzzy_models(candidates, pattern):
            if compare_registries:
                winner = max(matches, key=lambda model: _locale_compare_key(model.id))
                return [winner.base_url]
            return [model.base_url for model in matches]

    urls = _saved_model_endpoint_urls(provider_id, route, models, selected_model)
    return urls[:1] if compare_registries else urls


def _check_pi_endpoint_lock(
    cwd: str,
    agent_dir: str,
    resolution: EffectiveResolution,
    *,
    inherited_model: bool = False,
    scoped_models: tuple[str | None, ...] = (),
) -> None:
    provider = resolution.provider
    if provider is None or not provider.allowed_origins:
        return
    from sheba.hosts._pi_catalog import bundled_provider_ids

    selected_model = _selected_model_id(resolution)

    # A project route cannot mask an unverified agent or bundled endpoint.
    try:
        agent_route = _read_model_registry(agent_dir, "models.json").get(provider.id)
        if agent_route is not None or provider.id in bundled_provider_ids():
            agent_route = agent_route or {}
            agent_models = _compose_route_models(provider.id, agent_route)
            candidates = [(agent_route, agent_models)]
            project_route = _read_model_registry(cwd, _PROJECT_MODELS).get(provider.id)
            if project_route is not None:
                candidates.append(
                    (
                        agent_route | project_route,
                        _compose_route_models(provider.id, project_route, agent_models),
                    )
                )
            for route, models in candidates:
                if scoped_models and None not in scoped_models:
                    urls = [
                        url
                        for model_id in scoped_models
                        if model_id is not None
                        for url in _saved_model_endpoint_urls(provider.id, route, models, model_id)
                    ]
                elif inherited_model and selected_model is not None:
                    urls = _saved_model_endpoint_urls(provider.id, route, models, selected_model)
                    if resolution.model is None:
                        urls.extend(_model_endpoint_urls(provider.id, route, models, None))
                else:
                    urls = _model_endpoint_urls(provider.id, route, models, selected_model)
                if not urls or any(
                    _endpoint_origin(url) not in provider.allowed_origins for url in urls
                ):
                    break
            else:
                return
    except (PathError, ValueError, RecursionError, InvalidInputError):
        pass
    raise InvalidInputError(
        "native Pi provider endpoint could not be verified against allowed_origins",
        code="endpoint_lock_violation",
    )


def _normalize_endpoint_url(value: object) -> str:
    if value is None:
        return "<native-default>"
    if value == "https://{location}-aiplatform.googleapis.com":
        # The pinned Vertex catalog has a region-dependent hostname.
        return str(value)
    return _endpoint_origin(value) + urlsplit(str(value)).path.rstrip("/")


type _RegistryOutcome = frozenset[str] | tuple[frozenset[str], tuple[str, ...]]


def _registry_outcome(
    provider_id: str, route: dict[str, object], selected_model: str | None
) -> _RegistryOutcome:
    models = _compose_route_models(provider_id, route)
    urls = _model_endpoint_urls(provider_id, route, models, selected_model, compare_registries=True)
    endpoints = frozenset(map(_normalize_endpoint_url, urls))
    if selected_model is None:
        return endpoints
    saved_urls = _saved_model_endpoint_urls(provider_id, route, models, selected_model)
    return endpoints, tuple(dict.fromkeys(map(_normalize_endpoint_url, saved_urls)))


def _registry_endpoints(
    registry: dict[str, object], selected_provider: str | None, selected_model: str | None
) -> dict[str, _RegistryOutcome]:
    return {
        provider_id: _registry_outcome(
            provider_id, route, selected_model if provider_id == selected_provider else None
        )
        for provider_id, route in _registry_providers(registry).items()
    }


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
    return redact_secret_label(value)


def _observe_binary(
    cwd: str, env: dict[str, str], machine: MachineConfig | None
) -> tuple[str, str | None, tuple[str, ...]]:
    try:
        executable = resolve_trusted_host_binary(HostId.PI, "pi", cwd, env, machine)
    except HostUnavailableError:
        return "missing", None, ()
    except (InvalidInputError, ConflictOrDeniedError) as exc:
        return "unverified", None, (exc.code,)
    version = read_pi_package_version(executable)
    return ("available" if version is not None else "unverified"), version, ()


def _observe_trust(
    cwd: str, agent_dir: str, *, use_configured_default: bool = False
) -> tuple[str, str | None]:
    source: str | None = "pi-agent/trust.json"
    try:
        project = Path(os.path.realpath(cwd))
        trust, _ = _read_json_object(agent_dir, "trust.json")
    except FileNotFoundError:
        if not use_configured_default:
            return "unverified", None
        trust, source = {}, None
    except (PathError, ValueError, RecursionError):
        return "unverified", None
    if any(value is not None and not isinstance(value, bool) for value in trust.values()):
        return "unverified", None

    for directory in (project, *project.parents):
        decision = trust.get(str(directory))
        if isinstance(decision, bool):
            return ("trusted" if decision else "untrusted"), source
    if use_configured_default:
        with suppress(FileNotFoundError, PathError, ValueError, RecursionError):
            settings, _ = _read_json_object(agent_dir, "settings.json")
            default = settings.get("defaultProjectTrust")
            if default in ("always", "never"):
                return ("trusted" if default == "always" else "untrusted"), "pi-agent/settings.json"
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

        flag, equals, inline = arg.partition("=")
        if (
            flag not in _LAUNCH_VALUE_OPTIONS
            and flag not in _NATIVE_VALUE_OPTIONS
            and flag not in _CONDITIONAL_VALUE_OPTIONS
        ):
            yield arg, None, args[start:index]
            continue
        option = _LAUNCH_VALUE_OPTIONS.get(flag, flag)
        value = inline if equals else None
        if not equals and index < len(args):
            next_arg = args[index]
            if flag in _CONDITIONAL_VALUE_OPTIONS:
                prefixes = ("-", "@") if flag == "--list-models" else ("-",)
                if not next_arg.startswith(prefixes):
                    value = next_arg
            elif next_arg == "--":
                raise InvalidInputError("Pi option requires a value before --")
            else:
                value = next_arg
            if value is not None:
                index += 1
        if flag in _LAUNCH_VALUE_OPTIONS and not value:
            raise InvalidInputError(f"{option} requires a value")
        yield option, value, args[start:index]


def _project_trust_override(
    groups: Sequence[tuple[str, str | None, Sequence[str]]],
) -> Literal["trusted", "untrusted"] | None:
    for flag, _, _ in reversed(groups):
        if flag in _PROJECT_TRUST_FLAGS:
            return "trusted" if _PROJECT_TRUST_FLAGS[flag] else "untrusted"
    return None


def _has_pre_trust_extensions(agent_dir: str) -> bool:
    try:
        settings, _ = _read_json_object(agent_dir, "settings.json")
    except FileNotFoundError:
        settings = {}
    except (PathError, ValueError, RecursionError):
        return True
    if any(settings.get(key, []) != [] for key in ("extensions", "packages")):
        return True
    try:
        return bool(_extension_entries(Path(agent_dir) / "extensions", require_verified=True))
    except (ConflictOrDeniedError, RecursionError):
        return True


def _effective_project_trust(
    cwd: str,
    agent_dir: str,
    passthrough_args: tuple[str, ...],
    *,
    has_injected_extensions: bool = False,
) -> Literal["trusted", "untrusted", "unresolved"]:
    groups = tuple(_arg_groups(passthrough_args))
    if override := _project_trust_override(groups):
        return override
    flags = {flag for flag, _, _ in groups}
    if (
        has_injected_extensions
        or any(flag == "--extension" and value is not None for flag, value, _ in groups)
        or (flags.isdisjoint(_NO_EXTENSIONS) and _has_pre_trust_extensions(agent_dir))
    ):
        # A pre-trust extension can override the recorded choice even in non-interactive modes.
        return "unresolved"
    verdict, _ = _observe_trust(cwd, agent_dir, use_configured_default=True)
    if verdict in ("trusted", "untrusted"):
        return verdict
    if verdict == "unverified":
        return "unresolved"
    last_mode = next((value for flag, value, _ in reversed(groups) if flag == "--mode"), None)
    if (
        not flags.isdisjoint(("--print", "-p", "--help", "-h", "--list-models"))
        or last_mode in _NONINTERACTIVE_MODES
    ):
        return "untrusted"
    return "unresolved"


def _native_settings_candidates(cwd: str, agent_dir: str, trust: str) -> list[dict[str, object]]:
    def read(root: str, path: str) -> dict[str, object]:
        try:
            return _read_json_object(root, path)[0]
        except FileNotFoundError:
            return {}
        except (PathError, ValueError, RecursionError):
            raise ConflictOrDeniedError(
                "native Pi defaults could not be verified", code="native_default_denied"
            ) from None

    agent = read(agent_dir, "settings.json")
    if trust == "untrusted":
        return [agent]
    project = read(cwd, _PROJECT_SETTINGS)
    merged = agent | project
    if trust == "trusted":
        return [merged]
    return [agent, merged] if project else [agent]


def _native_default_selectors(settings: dict[str, object]) -> tuple[str | None, str | None]:
    provider, model = settings.get("defaultProvider"), settings.get("defaultModel")
    return (
        provider if isinstance(provider, str) and provider else None,
        model if isinstance(model, str) and model else None,
    )


def _matching_native_models(
    config: LoadedConfig, provider: str | None, model_id: str | None
) -> Iterator[ModelBinding]:
    if model_id is not None:
        yield from (
            model
            for model in config.models.values()
            if (not model.hosts or HostId.PI in model.hosts)
            and (provider is None or model.provider == provider)
            and model_id in (model.id, model.remote_id)
        )


def _split_cli_models(value: str) -> tuple[str, ...]:
    return tuple(pattern for entry in value.split(",") if (pattern := entry.strip()))


def _scoped_patterns(
    settings: dict[str, object], passthrough_args: tuple[str, ...]
) -> tuple[str, ...]:
    for flag, value, _ in reversed(tuple(_arg_groups(passthrough_args))):
        if flag == "--models" and value is not None:
            # Pi treats an entirely blank pattern as a fuzzy match against all models.
            return _split_cli_models(value) or ("",)
    models = settings.get("enabledModels", [])
    if not isinstance(models, list) or any(not isinstance(model, str) for model in models):
        raise ConflictOrDeniedError(
            "native Pi enabledModels must be an array of strings", code="native_default_denied"
        )
    return tuple(dict.fromkeys(models))


type _ModelCatalog = dict[str, list[_CatalogModel]]
type _NativeDefault = tuple[str | None, str | None]
type _ScopedSelection = tuple[str, str | None, str | None]


def _native_model_catalogs(
    cwd: str, agent_dir: str, relevant_providers: set[str | None] | None
) -> tuple[_ModelCatalog, ...]:
    from sheba.hosts._pi_catalog import bundled_provider_ids

    try:
        agent = _read_model_registry(agent_dir, "models.json")
        project = _read_model_registry(cwd, _PROJECT_MODELS)
        agent_catalog = {
            provider_id: _compose_route_models(provider_id, agent.get(provider_id, {}))
            for provider_id in dict.fromkeys((*sorted(bundled_provider_ids()), *agent))
            if relevant_providers is None or provider_id in relevant_providers
        }
        project_models = {
            provider_id: _compose_route_models(
                provider_id, route, agent_catalog.get(provider_id, ())
            )
            for provider_id, route in project.items()
            if relevant_providers is None or provider_id in relevant_providers
        }
    except (PathError, ValueError, RecursionError):
        raise ConflictOrDeniedError(
            "native Pi models.json could not be verified", code="native_default_denied"
        ) from None

    # Pi loads the agent registry. A project override cannot mask what the agent can select.
    return (agent_catalog, agent_catalog | project_models) if project_models else (agent_catalog,)


def _scoped_pattern_models(
    pattern: str, models: Sequence[_CatalogModel], *, glob: bool
) -> list[_CatalogModel]:
    if glob:
        prefix, colon, suffix = pattern.rpartition(":")
        if colon and suffix in VALID_PI_THINKING_LEVELS:
            pattern = prefix
        if exact := _exact_models(models, pattern):
            return exact
        pattern = pattern.lower()
        return [
            model
            for model in models
            if fnmatchcase(f"{model.provider}/{model.id}".lower(), pattern)
            or fnmatchcase(model.id.lower(), pattern)
        ]

    while True:
        if exact := _exact_models(models, pattern):
            return exact
        if matches := _fuzzy_models(models, pattern):
            return [max(matches, key=lambda model: _locale_compare_key(model.id))]
        pattern, colon, _ = pattern.rpartition(":")
        if not colon:
            return []


def _scoped_model_selectors(
    config: LoadedConfig, catalog: _ModelCatalog, patterns: tuple[str, ...]
) -> tuple[tuple[_ScopedSelection, ...], bool]:
    """Return policy selectors and whether the native catalog can supply a scoped model."""
    if not patterns:
        return (), False
    from sheba.hosts._pi_catalog import bundled_provider_ids

    available = [
        model
        for provider_id, models in catalog.items()
        if provider_id in config.providers
        for model in models
    ]
    native_ids = {(model.provider, model.id) for model in available}
    bindings = {}
    for binding in config.models.values():
        if binding.provider in bundled_provider_ids() or (
            binding.hosts and HostId.PI not in binding.hosts
        ):
            continue
        endpoint_model = binding.remote_id or binding.id
        for model_id in (binding.id, endpoint_model):
            key = (binding.provider, model_id)
            if key not in native_ids:
                bindings.setdefault(key, endpoint_model)
    declared_models = [
        _CatalogModel(provider_id, model_id, model_id) for provider_id, model_id in bindings
    ]

    route_ids = {provider_id.lower(): provider_id for provider_id in config.providers}
    selections: dict[_ScopedSelection, None] = {}
    has_native_match = False
    for pattern in patterns:
        glob = any(char in pattern for char in "*?[")
        matches = _scoped_pattern_models(pattern, available, glob=glob)
        has_native_match |= bool(matches)
        # Sheba bindings can describe custom models absent from the static registry. Keep
        # their aliases available for policy checks without displacing Pi's native winner.
        if glob or not matches:
            matches.extend(_scoped_pattern_models(pattern, declared_models, glob=glob))
        for model in matches:
            if model.provider in config.providers:
                endpoint_model = bindings.get((model.provider, model.id), model.id)
                selections[model.provider, model.id, endpoint_model] = None
        prefix, slash, _ = pattern.partition("/")
        if (
            slash
            and (provider_id := route_ids.get(prefix.strip().lower())) is not None
            and not any(model.provider == provider_id for model in matches)
        ):
            selections[provider_id, None, None] = None
    return tuple(selections), has_native_match


def _usable_saved_default(
    catalog: _ModelCatalog, provider_id: str | None, model_id: str | None
) -> bool:
    if provider_id is None or model_id is None:
        return False
    return any(model.id == model_id for model in catalog.get(provider_id, ()))


def _native_model_selections(
    cwd: str,
    agent_dir: str,
    config: LoadedConfig,
    candidates: Sequence[dict[str, object]],
    defaults: tuple[_NativeDefault, ...],
    *,
    passthrough_args: tuple[str, ...] = (),
    can_restore_session: bool = False,
) -> tuple[_ScopedSelection, ...]:
    scopes = [_scoped_patterns(settings, passthrough_args) for settings in candidates]
    has_scopes = any(scopes)
    if not has_scopes and (not defaults or not config.providers):
        return ()

    relevant_providers = {
        *config.providers,
        *(provider_id for provider_id, _ in defaults if provider_id),
    }
    catalogs = _native_model_catalogs(cwd, agent_dir, relevant_providers)
    selections: dict[_ScopedSelection, None] = {}
    for index, patterns in enumerate(scopes):
        for catalog in catalogs:
            scoped, has_native_match = _scoped_model_selectors(config, catalog, patterns)
            selections.update(dict.fromkeys(scoped))
            if not defaults or (has_native_match and not can_restore_session):
                continue
            if _usable_saved_default(catalog, *defaults[index]):
                continue
            # Authentication is unavailable to Sheba. Any declared catalog route can win Step 4.
            for provider_id in config.providers:
                if provider_id not in catalog:
                    continue
                models = catalog[provider_id]
                fallback_id = _DEFAULT_MODEL_PER_PROVIDER.get(provider_id)
                model_id = None
                if models:
                    fallback = next(
                        (model for model in models if model.id == fallback_id), models[0]
                    )
                    model_id = fallback.id
                selections[provider_id, model_id, model_id] = None
    return tuple(selections)


def _pointer_part(value: str) -> str:
    return value.replace("~", "~0").replace("/", "~1")


def _auth_pointers(config: dict[str, object], prefix: str) -> Iterator[str]:
    if "apiKey" in config:
        yield f"{prefix}/apiKey"
    headers = config.get("headers")
    if isinstance(headers, dict):
        yield from (
            f"{prefix}/headers/{_pointer_part(key)}"
            for key in headers
            if key.lower() in _AUTH_HEADERS
        )


def _require_public_session_bindings(
    *items: ProviderRoute | ModelBinding | HostInstance | PluginDeclaration | None,
) -> None:
    if any(item is not None and item.visibility is not Visibility.PUBLIC for item in items):
        raise _session_workspace_denied()


def _session_workspace_denied() -> ConflictOrDeniedError:
    return ConflictOrDeniedError(
        "Pi session switching requires strictly public bindings",
        code="reused_daemon_requires_public",
    )


def _authorize_native_selection(
    config: LoadedConfig,
    resolution: EffectiveResolution,
    provider_id: str | None,
    model_id: str | None,
    *,
    public_only: bool,
) -> dict[ProviderRoute, ModelBinding | None]:
    models = tuple(_matching_native_models(config, provider_id, model_id))
    route = config.providers.get(provider_id) if provider_id is not None else None
    routes = (route, *(config.providers[model.provider] for model in models))
    if any(item is not None and item.hosts and HostId.PI not in item.hosts for item in routes):
        raise MissingBindingError(
            "provider does not support target host", code="host_provider_mismatch"
        )
    if public_only:
        _require_public_session_bindings(*routes, *models)
    provider, model = authorize_native_defaults(
        config, resolution, native_provider=provider_id, native_model=model_id
    )
    providers = {provider: model} if provider is not None else {}
    if provider_id is None:
        for binding in models:
            providers.setdefault(config.providers[binding.provider], binding)
    return providers


def _extension_entries(
    directory: Path,
    *,
    index_only: bool = False,
    read_manifest: bool = True,
    require_verified: bool = False,
) -> dict[Path, Path]:
    """Map auto-discovered extension paths to their file or package roots."""
    files = []
    subdirectories = []
    has_manifest = False
    try:
        with _directory_fd(directory) as directory_fd, os.scandir(directory_fd) as entries:
            for entry in entries:
                name = entry.name.lower()
                if entry.name == "package.json":
                    has_manifest = True
                if name.startswith(".") or name == "node_modules" or is_protected_segment(name):
                    continue
                try:
                    info = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    if require_verified:
                        raise ConflictOrDeniedError(
                            "Pi extension directory changed during scan"
                        ) from None
                    continue
                if require_verified and (
                    stat.S_ISLNK(info.st_mode)
                    or (entry.name.endswith(_EXTENSION_SUFFIXES) and info.st_nlink != 1)
                ):
                    raise ConflictOrDeniedError("Pi extension directory cannot be verified")
                if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                    if entry.name.endswith(_EXTENSION_SUFFIXES):
                        files.append(entry.name)
                elif stat.S_ISDIR(info.st_mode) and not index_only:
                    subdirectories.append(entry.name)
    except FileNotFoundError:
        return {}
    except NotADirectoryError:
        if require_verified:
            raise ConflictOrDeniedError("Pi extension directory cannot be verified") from None
        return {}
    except (OSError, PathError, ValueError):
        raise ConflictOrDeniedError("Pi extension directory cannot be scanned safely") from None

    if has_manifest and read_manifest:
        try:
            _, extensions = _read_package_manifest(directory)
            declared = {}
            for ref in extensions or ():
                entry = _package_entry(directory, _package_entry_parts(directory, ref))
                if entry is not None:
                    declared[entry[0]] = directory
            if declared:
                return declared
        except (OSError, PathError, ValueError, RecursionError):
            if require_verified:
                raise ConflictOrDeniedError("Pi extension manifest cannot be verified") from None
            return {}

    for entrypoint in _EXTENSION_INDEXES:
        if entrypoint in files:
            return {directory / entrypoint: directory}
    if index_only:
        return {}
    paths = {directory / name: directory / name for name in sorted(files)}
    for name in sorted(subdirectories):
        paths.update(
            _extension_entries(
                directory / name,
                index_only=True,
                read_manifest=read_manifest,
                require_verified=require_verified,
            )
        )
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


def _package_manifest_entries(
    directory: Path, info: os.stat_result, *, allow_empty: bool = False
) -> list[_PackageEntry]:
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

        if not files and not allow_empty:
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


def _agent_dir_override(
    env: dict[str, str], machine: MachineConfig | None, instance: HostInstance | None
) -> str | None:
    if instance is not None:
        return instance.root_dir
    host = machine.hosts.get(HostId.PI) if machine is not None else None
    if host is not None and host.agent_dir is not None:
        return host.agent_dir
    return env.get("PI_CODING_AGENT_DIR")


def _local_extension_path(
    ref: str, directory: str, home: str, *, relative_root: str | None = None
) -> Path | None:
    ref = ref.strip()
    if ref.startswith("file://"):
        try:
            url = urlsplit(ref)
            if url.netloc not in ("", "localhost") or re.search(r"%2f", url.path, re.I):
                return None
            ref = unquote(url.path, errors="strict")
        except ValueError:
            return None
        if not ref.startswith("/"):
            return None
    elif re.match(r"[^/]+:", ref):
        return None  # Native npm and git package sources are outside the local catalog.
    if not ref or "\0" in ref or "\\" in ref:
        return None

    path = Path(_local_path(ref, directory, home)).absolute()
    if ".." in path.parts and relative_root is not None:
        if ref.startswith(("/", "~/")):
            return None
        path = Path(os.path.abspath(path))
        if not path.is_relative_to(Path(relative_root).absolute()):
            return None
    return path


def _verified_extension_entry(path: Path) -> _PackageEntry | None:
    if not path.name:
        return None
    entry = _package_entry(path.parent, (path.name,))
    if (
        entry is not None
        and stat.S_ISREG(entry[1].st_mode)
        and (entry[1].st_nlink != 1 or path.suffix not in _LOCAL_EXTENSION_SUFFIXES)
    ):
        raise ValueError("unsafe Pi extension file")
    return entry


def _is_verified_extension(path: Path) -> bool:
    try:
        entry = _verified_extension_entry(path)
        if entry is None:
            return False
        if stat.S_ISDIR(entry[1].st_mode):
            members = _package_manifest_entries(*entry)
            return all(info.st_nlink == 1 for _, info in members)
        return True
    except (OSError, PathError, ValueError, RecursionError, ConflictOrDeniedError):
        return False


def _extension_pattern_matches(path: Path, root: Path, pattern: str, *, exact: bool) -> bool:
    relative = os.path.relpath(path, root)
    if exact:
        return pattern.removeprefix("./") in (relative, str(path))
    if "\\" in pattern or pattern.startswith(("!", "#")):
        raise ValueError("unsupported Pi extension pattern")

    def matches(parts: tuple[str, ...], glob: tuple[str, ...]) -> bool:
        if not glob:
            return not parts
        if glob[0] == "**":
            return matches(parts, glob[1:]) or (
                bool(parts) and not parts[0].startswith(".") and matches(parts[1:], glob)
            )
        return (
            bool(parts)
            and (not parts[0].startswith(".") or glob[0].startswith("."))
            and fnmatchcase(parts[0], glob[0])
            and matches(parts[1:], glob[1:])
        )

    return any(
        matches(Path(candidate).parts, Path(expanded).parts)
        for expanded in _expand_package_patterns(pattern)
        for candidate in (relative, path.name, str(path))
    )


def _extension_pattern_states(
    paths: Iterable[Path], root: Path, patterns: Sequence[str], *, delta: bool = False
) -> Iterator[tuple[Path, bool]]:
    includes = [pattern for pattern in patterns if not pattern.startswith(("!", "+", "-"))]
    # Pi applies includes, exclusions, then exact overrides. An autoload delta uses list order.
    ordered = (
        patterns
        if delta
        else sorted(patterns, key=lambda p: {"!": 1, "+": 2, "-": 3}.get(p[:1], 0))
    )
    for path in paths:
        enabled = None if delta else not includes
        for pattern in ordered:
            prefix = pattern[:1]
            override = prefix in ("!", "+", "-")
            if _extension_pattern_matches(
                path, root, pattern[1:] if override else pattern, exact=prefix in ("+", "-")
            ):
                enabled = prefix not in ("!", "-")
        if enabled is not None:
            yield path, enabled


def _configured_extension_files(path: Path, package: dict[str, object] | None = None) -> list[Path]:
    entry = _verified_extension_entry(path)
    if entry is None or stat.S_ISREG(entry[1].st_mode):
        return [] if entry is None else [path]
    if package is None:
        return list(_extension_entries(path))

    manifest, patterns = _read_package_manifest(path)
    if patterns is not None and (patterns or "extensions" not in package):
        files, _ = _manifest_extension_files(path, patterns)
        overrides = [pattern for pattern in patterns if pattern.startswith(("!", "+", "-"))]
        return [
            file
            for file, enabled in _extension_pattern_states(
                (file for file, _ in files), path, overrides
            )
            if enabled
        ]
    if "pi" in (manifest or {}) and "extensions" not in package:
        return []
    resource_dirs = ("extensions", "skills", "prompts", "themes")
    if package or any(_package_entry(path, (name,)) is not None for name in resource_dirs):
        return list(_extension_entries(path / "extensions"))
    # A plain local package with no resource manifest or directories is itself an extension.
    _package_manifest_entries(path, entry[1])
    return [path]


def _settings_extension_sources(
    scopes: Sequence[tuple[str, str, dict[Path, Path]]], home: str
) -> dict[Path, tuple[Path, bool]]:
    sources: dict[Path, tuple[Path, bool]] = {}
    packages: set[Path] = set()
    settings = []
    # Native Pi registers project packages before global packages, then explicit and auto paths.
    for directory, relative_root, discovered in scopes:
        try:
            data, _ = _read_json_object(directory, "settings.json")
        except FileNotFoundError:
            data = {}
        except (PathError, ValueError, RecursionError):
            continue
        patterns = data.get("extensions", [])
        if not isinstance(patterns, list) or any(not isinstance(p, str) for p in patterns):
            continue
        settings.append((directory, relative_root, discovered, patterns))
        entries = data.get("packages", [])
        if not isinstance(entries, list):
            continue
        for entry in entries:
            options = entry if isinstance(entry, dict) else {}
            ref = options.get("source") if isinstance(entry, dict) else entry
            if not isinstance(ref, str) or (
                (path := _local_extension_path(ref, directory, home, relative_root=relative_root))
                is None
                or path in packages
            ):
                continue
            delta = options.get("autoload") is False
            if not delta:
                packages.add(path)
            filters = options.get("extensions")
            if filters is not None and (
                not isinstance(filters, list) or any(not isinstance(p, str) for p in filters)
            ):
                continue
            with suppress(OSError, PathError, ValueError, RecursionError, ConflictOrDeniedError):
                files = _configured_extension_files(path, options)
                if files == [path] and path.is_file():
                    # Native Pi treats a file package as a single explicit extension.
                    states = [(path, True)]
                elif delta or filters:
                    states = list(
                        _extension_pattern_states(files, path, filters or (), delta=delta)
                    )
                else:
                    states = [(file, filters is None) for file in files]
                for file, enabled in states:
                    sources.setdefault(file, (path, enabled))

    automatic: dict[Path, tuple[Path, bool]] = {}
    for directory, relative_root, discovered, entries in settings:
        configured: dict[Path, Path] = {}
        patterns = []
        for ref in entries:
            if ref.startswith(("!", "+", "-")) or any(char in ref for char in "*?"):
                patterns.append(ref)
                continue
            path = _local_extension_path(ref, directory, home, relative_root=relative_root)
            if path is not None:
                with suppress(
                    OSError, PathError, ValueError, RecursionError, ConflictOrDeniedError
                ):
                    for file in _configured_extension_files(path):
                        configured.setdefault(file, path)
        overrides = [pattern for pattern in patterns if pattern.startswith(("!", "+", "-"))]
        with suppress(ValueError, RecursionError):
            for file, enabled in list(
                _extension_pattern_states(configured, Path(directory), patterns)
            ):
                sources.setdefault(file, (configured[file], enabled))
            for file, enabled in list(
                _extension_pattern_states(discovered, Path(directory), overrides)
            ):
                automatic.setdefault(file, (discovered[file], enabled))
    for file, record in automatic.items():
        sources.setdefault(file, record)
    return sources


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
    agent_extensions = Path(agent_dir) / "extensions"
    project_settings_dir = os.path.join(cwd, _PROJECT_DIR)
    project_extensions = Path(project_settings_dir) / "extensions"
    authorized_roots = [agent_extensions]
    sources: dict[Path, tuple[Path, bool]] = {}
    available: dict[Path, tuple[Path, bool]] = {}
    auto_entries: dict[Path, Path] = {}
    if keep_discovered or any(ref.startswith("ext:") for ref in (*enabled_refs, *blocked_refs)):
        # Passing a project path as -e bypasses Pi's trust check. Only replay approved paths.
        approval = _project_trust_override(groups)
        if approval is None:
            approval, _ = _observe_trust(cwd, agent_dir, use_configured_default=True)
        project_trusted = approval == "trusted"
        agent_entries = _extension_entries(agent_extensions)
        project_entries = _extension_entries(project_extensions, read_manifest=project_trusted)
        scopes = [(agent_dir, agent_dir, agent_entries)]
        if project_trusted:
            authorized_roots.append(project_extensions)
            scopes.insert(0, (project_settings_dir, cwd, project_entries))
        sources = _settings_extension_sources(scopes, home)
        auto_entries = agent_entries | project_entries
        available = sources.copy()
        # Explicit caller paths can include untrusted project entries. Keep them in the deny check.
        for path, origin in auto_entries.items():
            available.setdefault(path, (origin, False))

    def named_extensions(
        name: str, entries: dict[Path, tuple[Path, bool]]
    ) -> dict[Path, list[Path]]:
        matches: dict[Path, list[Path]] = {}
        for path, (origin, _) in entries.items():
            if origin.name == name:
                matches.setdefault(origin, []).append(path)
            elif path.stem == name:
                matches.setdefault(path, []).append(path)
        return matches

    def reference_path(ref: str) -> Path:
        return _local_extension_path(ref, cwd, home) or Path(_local_path(ref, cwd, home)).absolute()

    def canonical_path(ref: str) -> Path:
        return Path(os.path.realpath(reference_path(ref)))

    indexed = {
        (path := canonical_path(str(entry))).parent: path
        for entry in auto_entries
        if entry.name in _EXTENSION_INDEXES
    }

    def path_key(ref: str) -> Path:
        path = canonical_path(ref)
        return indexed.get(path, path)

    blocked_paths = {canonical_path(ref) for ref in blocked_refs if not ref.startswith("ext:")}
    # Probe identifier candidates that discovery skips, including hardlinks to managed entries.
    for ref in blocked_refs:
        if not ref.startswith("ext:"):
            continue
        name = ref.removeprefix("ext:")
        if not name or name in (".", "..") or Path(name).name != name:
            continue
        for origin, entries in named_extensions(name, available).items():
            blocked_paths.add(origin)
            blocked_paths.update(entries)
        blocked_paths.update(
            canonical_path(os.path.join(directory, name + suffix))
            for directory in (agent_extensions, project_extensions)
            for suffix in ("", *_LOCAL_EXTENSION_SUFFIXES)
        )

    def extension_stat(path: Path) -> os.stat_result | None:
        try:
            return path.stat()
        except (FileNotFoundError, NotADirectoryError):
            return None
        except (OSError, ValueError):
            raise ConflictOrDeniedError("Pi extension identity cannot be verified") from None

    def extension_members(
        path: Path, *, reference_path: Path | None = None, allow_empty: bool = False
    ) -> Iterator[tuple[Path, os.stat_result | None]]:
        info = extension_stat(path)
        yield path, info
        if info is not None and stat.S_ISDIR(info.st_mode):
            if reference_path is not None and reference_path != path:
                raise ConflictOrDeniedError("Pi extension package path must not traverse symlinks")
            yield from _package_manifest_entries(path, info, allow_empty=allow_empty)

    blocked_identities = {
        (info.st_dev, info.st_ino)
        for path in blocked_paths
        for _, info in extension_members(path, allow_empty=True)
        if info is not None
    }

    def _is_blocked_extension(ref: str) -> bool:
        path = canonical_path(ref)
        key = indexed.get(path, path)
        if (
            path in blocked_paths
            or key in blocked_paths
            or not blocked_paths.isdisjoint(key.parents)
        ):
            return True
        members = list(
            extension_members(path, reference_path=Path(os.path.abspath(reference_path(ref))))
        )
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
    enabled_paths = []
    for ref in enabled_refs:
        if ref.startswith("ext:"):
            name = ref.removeprefix("ext:")
            matches = {
                origin: entries
                for origin, entries in named_extensions(name, sources).items()
                if all(map(_is_verified_extension, entries))
            }
            if not matches and name and name not in (".", "..") and Path(name).name == name:
                # Explicit names may also refer to local entries Pi does not auto-discover.
                for root in authorized_roots:
                    for suffix in ("", *_LOCAL_EXTENSION_SUFFIXES):
                        path = root / (name + suffix)
                        if _is_verified_extension(path):
                            matches[path] = [path]
            if len(matches) > 1:
                raise MissingBindingError(
                    "Pi extension identifier matches multiple entries",
                    code="ambiguous_plugin_binding",
                )
            paths = next(iter(matches.values()), [])
        else:
            path = _local_extension_path(ref, cwd, home)
            paths = [path] if path is not None else []
        if not paths:
            raise MissingBindingError(
                "Pi plugin extension could not be resolved", code="missing_plugin_binding"
            )
        enabled_paths.extend(paths)

    argv = ["--no-extensions"] if restrict_discovery else []
    passthrough = parsed.passthrough_args
    if restrict_discovery:
        passthrough = tuple(
            arg for flag, _, raw in groups if flag not in _NO_EXTENSIONS for arg in raw
        )

    paths = dict.fromkeys(enabled_paths, True)
    if keep_discovered:
        for path, (_, enabled) in sources.items():
            if enabled:
                paths.setdefault(path, False)
    for path, required in paths.items():
        if not _is_verified_extension(path):
            if required:
                raise MissingBindingError(
                    "Pi plugin extension could not be resolved", code="missing_plugin_binding"
                )
            continue
        ref = str(path)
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
                    ),
                    _PROJECT_MODELS: WriteTargetAdmission(
                        target_relpath=_PROJECT_MODELS,
                        purpose=TargetPurpose.SHARED_HOST_CONFIG,
                    ),
                },
            )
        )

    def managed_fields(self, target_relpath: str) -> tuple[ManagedFieldSpec, ...]:
        return _MANAGED_FIELDS if target_relpath == _PROJECT_SETTINGS else ()

    def native_auth_fields(
        self, target_relpath: str, *, native_config: dict[str, object] | None = None
    ) -> tuple[NativeAuthFieldSpec, ...]:
        if target_relpath == _PROJECT_SETTINGS:
            return (NativeAuthFieldSpec(target_relpath, "/apiKey"),)
        if target_relpath != _PROJECT_MODELS or native_config is None:
            return ()

        pointers = ["/apiKey"] if "apiKey" in native_config else []
        providers = native_config.get("providers")
        if isinstance(providers, dict):
            for name, provider in providers.items():
                if not isinstance(provider, dict):
                    continue
                prefix = f"/providers/{_pointer_part(name)}"
                pointers.extend(_auth_pointers(provider, prefix))
                models = provider.get("models")
                if isinstance(models, list):
                    for index, model in enumerate(models):
                        if isinstance(model, dict):
                            pointers.extend(_auth_pointers(model, f"{prefix}/models/{index}"))
                overrides = provider.get("modelOverrides")
                if isinstance(overrides, dict):
                    for model_id, override in overrides.items():
                        if isinstance(override, dict):
                            model_prefix = f"{prefix}/modelOverrides/{_pointer_part(model_id)}"
                            pointers.extend(_auth_pointers(override, model_prefix))
        return tuple(NativeAuthFieldSpec(target_relpath, pointer) for pointer in pointers)

    def observe_readonly(
        self,
        cwd: str,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        *,
        authorized_instance: HostInstance | None = None,
    ) -> NativeObservation:
        machine = loaded_config.machine_config if loaded_config is not None else None
        instances = loaded_config.instances.values() if loaded_config is not None else ()
        home = env.get("HOME") or os.path.expanduser("~")
        agent_dir = _local_path(
            _agent_dir_override(env, machine, authorized_instance)
            or os.path.join(home, ".pi", "agent"),
            cwd,
            home,
        )
        binary_status, version, binary_blockers = _observe_binary(cwd, env, machine)
        if authorized_instance is None and _uses_private_instance_root(instances, agent_dir):
            return NativeObservation(
                host_binary_status=binary_status,
                host_binary_version=version,
                blockers=binary_blockers,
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
        fields: dict[str, object] = {}
        blockers: list[str] = []
        for root, path in ((agent_dir, "settings.json"), (_worktree_root(cwd), _PROJECT_SETTINGS)):
            try:
                data, info = _read_json_object(root, path)
            except FileNotFoundError:
                continue
            except PathError:
                blockers.append("Pi settings cannot be read safely")
                continue
            except (ValueError, RecursionError):
                blockers.append("Invalid Pi settings JSON")
                continue

            settings.update(data)
            source = "pi-agent/settings.json"
            if path == _PROJECT_SETTINGS:
                source = path
                target_info = info
                # The ledger describes only the project file, regardless of inherited defaults.
                fields = {
                    field.pointer: data[field.pointer[1:]]
                    for field in _MANAGED_FIELDS
                    if field.pointer[1:] in data
                }
        trust_verdict, trust_source = _observe_trust(cwd, agent_dir)
        return NativeObservation(
            provider=_sanitize_native_label(settings.get("defaultProvider")),
            model=_sanitize_native_label(settings.get("defaultModel")),
            source=source,
            config_observe_status=(
                CapabilityState.FAILED if blockers else self.capability().config_observe_state
            ),
            affected_instances=tuple(dict.fromkeys(affected_instances)),
            host_binary_status=binary_status,
            host_binary_version=version,
            native_trust_verdict=trust_verdict,
            native_trust_source=trust_source,
            # Pi 0.85.1 has global/project settings and project trust, with no managed policy.
            host_managed_policy_status="none" if version == _PINNED_VERSION else "unverified",
            observed_managed_fields=fields,
            observed_target_relpath=_PROJECT_SETTINGS if target_info is not None else None,
            observed_target_dev=target_info.st_dev if target_info is not None else None,
            observed_target_ino=target_info.st_ino if target_info is not None else None,
            blockers=tuple(dict.fromkeys((*blockers, *binary_blockers))),
        )

    def effective_native_providers_readonly(
        self,
        cwd: str,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        resolution: EffectiveResolution,
    ) -> tuple[ProviderRoute, ...]:
        if loaded_config is None:
            return ()
        instance = resolution.instance if resolution.authorization_verdict == "allowed" else None
        home = env.get("HOME") or os.path.expanduser("~")
        agent_dir = _local_path(
            _agent_dir_override(env, loaded_config.machine_config, instance)
            or os.path.join(home, ".pi", "agent"),
            cwd,
            home,
        )
        if instance is None and _uses_private_instance_root(
            loaded_config.instances.values(), agent_dir
        ):
            return ()
        try:
            trust = _effective_project_trust(
                cwd,
                agent_dir,
                (),
                has_injected_extensions=any(
                    plugin.host is HostId.PI for plugin in resolution.plugins_enabled
                ),
            )
            candidates = _native_settings_candidates(cwd, agent_dir, trust)
        except ConflictOrDeniedError:
            return ()

        defaults = (
            tuple(map(_native_default_selectors, candidates)) if resolution.model is None else ()
        )
        providers: dict[str, None] = {}
        for provider_id, model_id in defaults:
            if provider_id in loaded_config.providers:
                providers[provider_id] = None
            for model in _matching_native_models(loaded_config, provider_id, model_id):
                providers[model.provider] = None
        with suppress(ConflictOrDeniedError):
            selections = _native_model_selections(
                cwd, agent_dir, loaded_config, candidates, defaults
            )
            providers.update((provider_id, None) for provider_id, _, _ in selections)
        return tuple(loaded_config.providers[provider_id] for provider_id in providers)

    def parse_args(self, host_args: list[str], default_cwd: str) -> ParsedHostArgs:
        selections: dict[str, str] = {}
        passthrough = []
        extensions = []
        mode_rpc = False
        session_workspace_unverified = False
        for option, value, raw in _arg_groups(host_args):
            if value is not None and option in {"--cwd", "--model", "--provider", "--profile"}:
                selections[option] = value
                continue
            if option == "--mode" and value in _NONINTERACTIVE_MODES:
                mode_rpc = value == "rpc"
            if option == "--extension" and value is not None:
                extensions.append(value)
            if option in _SESSION_WORKSPACE_FLAGS:
                session_workspace_unverified = True
            if option == "--models" and value is not None:
                # Keep Pi's actual patterns aligned with the non-empty selectors we check.
                raw = (option, ",".join(_split_cli_models(value)))
            elif value is not None and len(raw) == 1:
                raw = (raw[0].partition("=")[0], value)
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
            has_unverifiable_session_workspace=session_workspace_unverified,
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
        env_updates = {"PI_OFFLINE": "1"}
        agent_dir = _agent_dir_override(env, machine, resolution.instance)
        if agent_dir is not None:
            env_updates["PI_CODING_AGENT_DIR"] = agent_dir

        cwd = parsed_args.effective_cwd
        home = env.get("HOME") or os.path.expanduser("~")
        default_agent_dir = os.path.join(home, ".pi", "agent")
        effective_agent_dir = _local_path(agent_dir or default_agent_dir, cwd, home)
        public_only = loaded_config is not None and parsed_args.has_unverifiable_session_workspace
        if public_only:
            _require_public_session_bindings(
                resolution.provider,
                resolution.model,
                resolution.instance,
                *resolution.plugins_enabled,
            )
        if resolution.instance is None and loaded_config is not None:
            ambient = _local_path(env.get("PI_CODING_AGENT_DIR") or default_agent_dir, cwd, home)
            if _uses_private_instance_root(
                loaded_config.instances.values(), ambient, effective_agent_dir
            ):
                if public_only:
                    raise _session_workspace_denied()
                raise ConflictOrDeniedError(
                    "ambient native root belongs to an unauthorized private instance",
                    code="private_instance_denied",
                )
        route = resolution.provider
        model = resolution.model
        model_id = _selected_model_id(resolution)
        extension_args, passthrough = _project_extensions(
            parsed_args, resolution, loaded_config, effective_agent_dir, home
        )
        inherited_providers: dict[ProviderRoute, None] = {}
        scoped_providers: dict[ProviderRoute, set[str | None]] = {}
        if loaded_config is not None:
            effective_args = (*extension_args, *passthrough)
            trust = _effective_project_trust(cwd, effective_agent_dir, effective_args)
            candidates = _native_settings_candidates(cwd, effective_agent_dir, trust)
            defaults = tuple(map(_native_default_selectors, candidates)) if model is None else ()
            selections = _native_model_selections(
                cwd,
                effective_agent_dir,
                loaded_config,
                candidates,
                defaults,
                passthrough_args=effective_args,
                can_restore_session=parsed_args.has_unverifiable_session_workspace,
            )
            native_resolution = replace(resolution, provider=None, model=None, remote_model_id=None)
            # Pi 0.85.1 ignores --provider when --model is omitted and falls back to saved defaults.
            for native_provider, native_model in defaults:
                matches = _authorize_native_selection(
                    loaded_config,
                    native_resolution,
                    native_provider,
                    native_model,
                    public_only=public_only,
                )
                for provider, binding in matches.items():
                    _check_pi_endpoint_lock(
                        cwd,
                        effective_agent_dir,
                        replace(
                            native_resolution,
                            provider=provider,
                            model=binding,
                            remote_model_id=native_model,
                        ),
                        inherited_model=True,
                    )
                    inherited_providers[provider] = None

            for provider_id, selector, endpoint_model in selections:
                matches = _authorize_native_selection(
                    loaded_config,
                    native_resolution,
                    provider_id,
                    selector,
                    public_only=public_only,
                )
                for provider in matches:
                    scoped_providers.setdefault(provider, set()).add(endpoint_model)
            for provider, model_ids in scoped_providers.items():
                _check_pi_endpoint_lock(
                    cwd,
                    effective_agent_dir,
                    replace(native_resolution, provider=provider),
                    scoped_models=tuple(model_ids),
                )
        if model_id is not None or route not in inherited_providers:
            _check_pi_endpoint_lock(
                cwd, effective_agent_dir, resolution, inherited_model=model_id is None
            )

        argv = [real_binary]
        provider = route.id if route is not None else None
        if loaded_config is None and model_id is None and provider is None:
            provider, model_id = parsed_args.cli_provider, parsed_args.cli_model
        if provider is not None:
            argv.extend(("--provider", provider))
        if model_id is not None:
            argv.extend(("--model", model_id))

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
        return LaunchProjection(
            argv=tuple(argv),
            env_updates=env_updates,
            effective_cwd=cwd,
            effective_provider=next(iter(inherited_providers), None)
            or route
            or next(iter(scoped_providers), None),
            effective_providers=tuple(dict.fromkeys((*inherited_providers, *scoped_providers))),
        )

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
        roots = [agent_dir]
        if configured_agent_dir is not None:
            roots.append(configured_agent_dir)
        selected_provider = selected_model = None
        if loaded_config is not None:
            from sheba.policy import resolve_effective

            resolution = resolve_effective(
                loaded_config, effective_cwd=cwd, env=env, host=self.host_id, raise_on_denied=False
            )
            selected_provider = resolution.provider.id if resolution.provider is not None else None
            selected_model = _selected_model_id(resolution)
            roots.extend(
                instance.root_dir
                for instance in loaded_config.instances.values()
                if instance.host is self.host_id
            )

        digests = {}
        registry_digests = {}
        providers: dict[str, list[_RegistryOutcome]] = {}
        unreadable = False
        affected_instances = 0
        seen_roots: set[str] = set()
        instance_roots = [(_local_path(path, cwd, home), True) for path in roots]
        instance_roots.append((_local_path(_PROJECT_DIR, cwd, home), False))
        for root, include_missing in instance_roots:
            try:
                resolved = os.path.realpath(root)
                if resolved in seen_roots:
                    continue
                seen_roots.add(resolved)
                raw, info = safe_read_bytes(root, "models.json")
                affected_instances += 1
                digest = sha256_bytes(raw)
                digests[os.path.abspath(os.path.join(root, "models.json"))] = digest
                identity = (info.st_dev, info.st_ino)
                unreadable |= registry_digests.setdefault(identity, digest) != digest
                registry = _parse_json_object(raw.decode("utf-8"))
                for provider_id, endpoint in _registry_endpoints(
                    registry, selected_provider, selected_model
                ).items():
                    providers.setdefault(provider_id, []).append(endpoint)
            except FileNotFoundError:
                affected_instances += include_missing
            except (OSError, PathError, InvalidInputError, ValueError, RecursionError):
                unreadable = True

        if unreadable:
            reason = "affected Pi models.json cannot be read safely"
        else:
            from sheba.hosts._pi_catalog import bundled_provider_ids

            reason = None
            for provider_id, endpoints in providers.items():
                outcomes = set(endpoints)
                if len(endpoints) < affected_instances and (
                    provider_id == selected_provider or provider_id in bundled_provider_ids()
                ):
                    outcomes.add(
                        _registry_outcome(
                            provider_id,
                            {},
                            selected_model if provider_id == selected_provider else None,
                        )
                    )
                if len(outcomes) > 1:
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
            executable = resolve_trusted_host_binary(HostId.PI, "pi", cwd, env, machine)
            if read_pi_package_version(executable) != _PINNED_VERSION:
                return False
            try:
                with _directory_fd(cwd, (_PROJECT_DIR,)) as parent_fd:
                    lock = os.stat(_SETTINGS_LOCK, dir_fd=parent_fd, follow_symlinks=False)
                    return reclaim_stale and _is_stale_owned_lock(lock)
            except FileNotFoundError:
                return True
        except (OSError, ValueError, ShebaError):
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
