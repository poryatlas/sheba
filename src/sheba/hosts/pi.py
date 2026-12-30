"""Pi launch projection, native settings observation, and write admission."""

from __future__ import annotations

import errno
import fcntl
import json
import math
import os
import re
import stat
import sys
import time
import unicodedata
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager, suppress
from contextvars import ContextVar
from dataclasses import dataclass, replace
from fnmatch import fnmatchcase
from functools import cache, lru_cache, partial
from pathlib import Path
from typing import Literal
from urllib.parse import quote, unquote, urlsplit

from sheba.config import load_machine_config, normalize_origin, resolve_config_dir
from sheba.git_identity import resolve_worktree_details
from sheba.hosts._pi_catalog import (
    PI_BUILTIN_MODEL_DATA_GENERATED_AT,
    PI_DEFAULT_RADIUS_GATEWAY,
    PI_NPM_BUILTIN_MODEL_DATA_GENERATED_AT,
    PI_PINNED_CATALOG_VERSION,
    PI_PROVIDER_ENV_AUTH_GROUPS,
    bundled_model_details,
    bundled_provider_ids,
    is_bundled_model_id,
)
from sheba.hosts.base import (
    AUTH_HEADERS,
    HostAdapter,
    LaunchProjection,
    ManagedFieldSpec,
    MultiInstanceModelsCheck,
    NativeAuthFieldSpec,
    NativeObservation,
    NativeReadiness,
    ParsedHostArgs,
    ResourceRenderInput,
    ResourceRenderPlan,
    guard_native_roots,
    guard_native_roots_before_private_denial,
    validate_host_adapter_capability,
)
from sheba.jsonedit import json_pointer_get, parse_json_object
from sheba.pi_daily import (
    DISCOVERY_PATH_OPTIONS,
    NO_CONTEXT_FILES_OPTIONS,
    NO_EXTENSIONS_OPTIONS,
    NO_PROMPT_TEMPLATES_OPTIONS,
    NO_SKILLS_OPTIONS,
    PI_DAILY_CODEMODE_BUILTIN,
    PI_DAILY_ENGINEERING_RULES_RELPATH,
    PI_DAILY_FOOTER_RELPATH,
    PI_FOOTER_NERD_FONT_ENV,
    PiDailyExtensionRef,
    PiDailyGuardrailsState,
    PiDailyPlan,
    PiDailyStaticAsset,
    compose_pi_argv,
    effective_resource_loading,
    explicit_non_daily_skills,
    is_codemode_activated,
    is_daily_profile_only_skill,
    is_tool_search_activated,
    merge_tool_deltas,
    needs_launch_lock,
    resolve_pi_intent,
)
from sheba.pi_daily_store import (
    guard_store_destination,
    iter_verified_distribution_assets,
    planned_asset_path,
    verify_sealed_asset_readonly,
)
from sheba.pi_guardrails import (
    GUARDRAILS_FORCED_LOADER_ENV,
    GUARDRAILS_FORCED_LOADER_ENV_KEYS,
    PI_GUARDRAILS_TREE_SHA256,
    DailyGuardrailsEvidenceRecord,
    GuardrailsError,
    build_guardrails_state,
    check_guardrails_policy_overrides,
    check_guardrails_shadow_node_modules,
    guardrails_entry_paths,
    guardrails_evidence_state,
    guardrails_scrub_env_keys,
    guardrails_sealed_root,
    verify_guardrails_host_target,
    verify_guardrails_policy_observations,
    verify_sealed_guardrails_tree,
)
from sheba.policy import (
    _clone_authorization,
    _denied_resource_assets,
    _path_is_or_under,
    _resource_asset_paths,
    _same_inode,
    _surface_masked_assets,
    _VisibilityPolicy,
    authorize_native_defaults,
    native_defaults_require_grant,
)
from sheba.safeio import (
    _PROJECTION_PATH_RE,
    JS_TRIM_CHARS,
    _directory_fd,
    contains_native_label_credential,
    defer_termination_signals,
    directories_overlap,
    is_host_env_value_usable,
    is_inside_any_git_worktree,
    is_protected_segment,
    path_contains_projection_root,
    path_exists_preserving_io,
    path_from_utf8_surrogateescape,
    path_to_utf8_surrogateescape,
    realpath_preserving_io,
    redact_secret_path,
    reject_protected_path,
    reraise_if_io_error,
    resolve_existing_dir,
    resolve_state_dir,
    safe_read_bytes,
    safe_read_text,
    sha256_bytes,
    stream_is_tty,
)
from sheba.shim_state import (
    denied_private_instance_roots,
    is_pi_standalone_candidate,
    missing_shebang_interpreter,
    path_uses_denied_instance_root,
    read_pi_package_version,
    resolve_trusted_host_binary,
)
from sheba.surfaces import (
    GUARDRAILS_ALL_ENTRYPOINTS,
    GUARDRAILS_ENTRYPOINTS,
    GUARDRAILS_PACKAGE,
    PI_DAILY_FOOTER,
    PI_FOOTER,
    PI_GUARDRAILS,
    guardrails_reference,
)
from sheba.types import (
    HOST_ENTRY_MODES,
    VALID_PI_THINKING_LEVELS,
    CapabilityState,
    ConflictOrDeniedError,
    EffectiveResolution,
    ExitCode,
    GlobalConfig,
    HostAdapterCapability,
    HostId,
    HostInstance,
    HostUnavailableError,
    ImportHostProposal,
    InvalidInputError,
    JsonValueType,
    LoadedConfig,
    MachineConfig,
    McpTransport,
    MissingBindingError,
    ModelBinding,
    PathError,
    PiModelNativeCompat,
    PiResourceLoading,
    PluginDeclaration,
    ProjectionGeneration,
    ProviderRoute,
    ResourceKind,
    ShebaError,
    SourceLayer,
    Surface,
    SurfaceDecision,
    TargetPurpose,
    Visibility,
    WriteTargetAdmission,
)

_PINNED_VERSION = PI_PINNED_CATALOG_VERSION
_PRESET_PERMISSION_DIR = "extensions/pi-permission-system"
_PRESET_RULES = f"{_PRESET_PERMISSION_DIR}/config.json"
_PRESET_RESOURCE_LISTS = frozenset({"packages", "extensions", "skills", "prompts", "themes"})
_PRESET_RESOURCE_DIRS = ("agents", "packages", "skills", "prompts", "themes", "mcp.json", "hooks")
_RESOURCE_PATH_OPTIONS = frozenset({"--skill", "--prompt-template", "--theme", "--extension"})
_PROMPT_INPUT_OPTIONS = frozenset({"--system-prompt", "--append-system-prompt"})
_RESOURCE_DISCOVERY_OPTIONS = {
    "--skill",
    "--prompt-template",
    "--no-skills",
    "-ns",
    "--no-prompt-templates",
    "-np",
    "--no-context-files",
    "-nc",
} | _PROMPT_INPUT_OPTIONS
_SESSION_DIR_ENV = "PI_CODING_AGENT_SESSION_DIR"
_LLAMA_CPP_PROVIDER = "llama.cpp"
_CREDENTIAL_FILTERED_PROVIDERS = frozenset({"github-copilot"})
# defaultModelPerProvider in the pinned model resolver.
_DEFAULT_MODEL_PER_PROVIDER = {
    "amazon-bedrock": "us.anthropic.claude-opus-5-5",
    "ant-ling": "Ling-3.1-flash",
    "anthropic": "claude-opus-5-5",
    "openai": "gpt-6.2-sol",
    "azure": "gpt-6.2-sol",
    "openai-codex": "gpt-6.2-sol",
    "radius": "deepseek-v4.1-flash",
    "nvidia": "nvidia/nemotron-3.5-super-vl-120b-a12b",
    "deepseek": "deepseek-v4-pro",
    "google": "gemini-4-argon",
    "google-vertex": "gemini-4-argon",
    "google-ai-ultra": "gemini-4-hydrogen",
    "github-copilot": "gpt-6.1-sol",
    "openrouter": "moonshotai/kimi-k2.7-code",
    "vercel-ai-gateway": "zai/glm-5.3",
    "xai": "grok-4.7",
    "groq": "openai/gpt-oss-120b",
    "cerebras": "gpt-oss-120b",
    "zai": "glm-5.3",
    "zai-coding-cn": "glm-5.3",
    "mistral": "mistral-medium-latest",
    "minimax": "MiniMax-M3",
    "minimax-cn": "MiniMax-M3",
    "moonshotai": "kimi-k2.7-code",
    "moonshotai-cn": "kimi-k2.7-code",
    "huggingface": "moonshotai/Kimi-K2.7-Code",
    "fireworks": "accounts/fireworks/models/kimi-k3",
    "together": "moonshotai/Kimi-K3",
    "baseten": "zai-org/GLM-5.3",
    "opencode": "kimi-k3.1-pro",
    "opencode-go": "kimi-k3.1-pro",
    "kimi-coding": "kimi-for-coding",
    "meta": "muse-spark-1.3",
    "cloudflare-workers-ai": "@cf/zai-org/glm-5.3",
    "cloudflare-ai-gateway": "workers-ai/@cf/zai-org/glm-5.3",
    "qwen-token-plan": "qwen3.8-max",
    "qwen-token-plan-cn": "qwen3.8-max",
    "qwen-token-plan-individual": "qwen3.8-max",
    "qwen-token-plan-individual-cn": "qwen3.8-max",
    "xiaomi": "mimo-v2.6-pro",
    "xiaomi-token-plan-cn": "mimo-v2.6-pro",
    "xiaomi-token-plan-ams": "mimo-v2.6-pro",
    "xiaomi-token-plan-sgp": "mimo-v2.6-pro",
}
_DATED_MODEL_ID = re.compile(r"-[0-9]{8}\Z")
# Node 24's default collation puts ASCII punctuation before digits and letters.
_COLLATION_PUNCTUATION = str.maketrans(
    {char: chr(index) for index, char in enumerate(" _-,;:!?.'\"()[]{}@*/\\&#%`^+<=>|~$")}
)
# Node 24 en-US collation for U+0300..U+036F. Diacritics in each group share
# a secondary weight. U+034F (rank zero) is ignorable.
_COLLATION_MARK_RANKS = {
    chr(int(codepoint, 16)): rank
    for rank, group in enumerate(
        (
            "034f",
            "0332",
            "0313 0343",
            "0314",
            "0301 0341",
            "0300 0340",
            "0306",
            "0302",
            "030c",
            "030a",
            "0342",
            "0308",
            "0344",
            "030b",
            "0303",
            "0307",
            "0338",
            "0327",
            "0328",
            "0304",
            (
                "030d 030e 0312 0315 031a 033d 033e 033f 0346 034a 034b 034c 0350 0351 "
                "0352 0357 035b 035d 035e"
            ),
            (
                "0316 0317 0318 0319 031c 031d 031e 031f 0320 0329 032a 032b 032c 032f "
                "0333 033a 033b 033c 0347 0348 0349 034d 034e 0353 0354 0355 0356 0359 "
                "035a 035c 035f 0362"
            ),
            "0336 0337",
            "0335",
            "0305",
            "0309",
            "030f",
            "0310",
            "0311",
            "031b",
            "0321",
            "0322",
            "0323",
            "0324",
            "0325",
            "0326",
            "032d",
            "032e",
            "0330",
            "0331",
            "0334",
            "0339",
            "0345",
            "0358",
            "0360",
            "0361",
            "0363",
            "0368",
            "0369",
            "0364",
            "036a",
            "0365",
            "036b",
            "0366",
            "036c",
            "036d",
            "0367",
            "036e",
            "036f",
        )
    )
    for codepoint in group.split()
}
# Combining Latin letters have a primary letter weight and a tertiary weight
# between lowercase and uppercase. They can affect order inside an ID.
_COLLATION_LETTER_MARKS = dict(zip(map(chr, range(0x363, 0x370)), "aeioucdhmrtvx", strict=True))
_PROJECT_DIR = ".pi"
_PROJECT_SETTINGS = f"{_PROJECT_DIR}/settings.json"
_PROJECT_MODELS = f"{_PROJECT_DIR}/models.json"
_TRUST_REQUIRING_PROJECT_RESOURCES = (
    "settings.json",
    "mcp.json",
    "extensions",
    "skills",
    "prompts",
    "themes",
    "SYSTEM.md",
    "APPEND_SYSTEM.md",
)
_MODELS_STORE = "models-store.json"
_PI_JSON_COMMENT_RE = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n]*')
_PI_JSON_TRAILING_COMMA_RE = re.compile(r'"(?:\\.|[^"\\])*"|,(\s*[}\]])')
_AZURE_RESPONSES_API = "azure-openai-responses"
_AZURE_HOST_SUFFIXES = (".openai.azure.com", ".cognitiveservices.azure.com", ".ai.azure.com")
_AZURE_DEFAULT_PATHS = frozenset({"", "/", "/openai", "/openai/v1/responses"})
_VERIFIED_ENGLISH_LOCALE = re.compile(
    r"(?:C|POSIX)(?:\.(?:UTF-?8|ASCII))?"
    r"|en(?:[-_](?:[a-z]{2}|[0-9]{3}))?(?:\.(?:UTF-?8|ASCII|ISO-?8859-?1))?",
    re.ASCII | re.IGNORECASE,
)
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z_0-9]*")
_CONFIG_VALUE_TOKEN = re.compile(r"\$\$|\$!|\$\{([^}]*)\}|\$([A-Za-z_][A-Za-z_0-9]*)")
_SETTINGS_LOCK = "settings.json.lock"
_LOCK_STALE_NS = 10_000_000_000  # Pi 1.10.0 uses proper-lockfile's ten-second default.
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
_SESSION_VALUE_OPTIONS = ("--session", "--session-id", "--session-dir", "--fork")
_SESSION_ID = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")
# Pi consumes the next token for these options even when it looks like a flag.
_NATIVE_VALUE_OPTIONS = frozenset(
    {
        *_SESSION_VALUE_OPTIONS,
        "--api-key",
        "--system-prompt",
        "--append-system-prompt",
        "--name",
        "-n",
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
# Pi 1.10.0 matches whole short options, including the multi-letter switches.
_NATIVE_SHORT_SWITCHES = frozenset(
    {"-h", "-v", "-c", "-r", "-nt", "-nbt", "-p", "-ne", "-ns", "-np", "-nc", "-a", "-na"}
)
# Pi 1.10.0 dispatches these before parsing assistant options.
_PACKAGE_COMMANDS = frozenset({"install", "remove", "uninstall", "update", "list", "config"})
_AUTH_CHECK_SWITCHES = frozenset({"--json", "--credentials", "--no-refresh"})
_AUTH_SELECTORS = frozenset({"--provider", "--model"})
# Auth also accepts assistant options recognized by the native parseArgs.
_AUTH_NATIVE_SWITCHES = _NATIVE_SHORT_SWITCHES | {
    "--version",
    "--continue",
    "--resume",
    "--no-session",
    "--no-tools",
    "--no-builtin-tools",
    "--print",
    "--no-extensions",
    "--no-skills",
    "--no-prompt-templates",
    "--no-themes",
    "--no-context-files",
    "--verbose",
    "--approve",
    "--no-approve",
    "--offline",
    "--list-models",
}
_AUTH_NATIVE_VALUE_OPTIONS = (_NATIVE_VALUE_OPTIONS - {"--api-key"}) | {
    "--mode",
    "--extension",
    "-e",
    "--thinking",
    "--tui-mode",
    "--use-theme",
}
_AUTH_MIN_EXPIRY = re.compile(r"[0-9]+(?:ms|s|m|h)", re.IGNORECASE)
_NONINTERACTIVE_MODES = ("rpc", "json")
_VALID_MODES = ("text", *_NONINTERACTIVE_MODES)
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
_EXTENSION_SUFFIXES = (".ts", ".js")
_EXTENSION_INDEXES = ("index.ts", "index.js")
_PACKAGE_INDEXES = (*_EXTENSION_INDEXES, "index.mjs")
_LOCAL_EXTENSION_SUFFIXES = (*_EXTENSION_SUFFIXES, ".mjs", ".cjs", ".mts", ".cts")


def _reject_constant(_value: str) -> None:
    raise ValueError("non-finite JSON constant")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def _strip_pi_json_comments(text: str) -> str:
    text = _PI_JSON_COMMENT_RE.sub(lambda match: match[0] if match[0].startswith('"') else "", text)
    return _PI_JSON_TRAILING_COMMA_RE.sub(lambda match: match[1] or match[0], text)


def _parse_json_object(
    text: str, *, pi_comments: bool = False, allow_duplicates: bool = False
) -> dict[str, object]:
    text = text.removeprefix("\ufeff")
    data = json.loads(
        _strip_pi_json_comments(text) if pi_comments else text,
        parse_constant=_reject_constant,
        object_pairs_hook=None if allow_duplicates else _unique_object,
    )
    if not isinstance(data, dict):
        raise ValueError("expected a JSON object")
    return data


def _read_json_object(
    root: str | Path, path: str, *, allow_empty: bool = False, allow_duplicates: bool = False
) -> tuple[dict[str, object], os.stat_result]:
    text, info = safe_read_text(root, path)
    if allow_empty and text == "":
        return {}, info
    return _parse_json_object(text, allow_duplicates=allow_duplicates), info


def _preset_instance_error(reason: str) -> ConflictOrDeniedError:
    return ConflictOrDeniedError(f"dedicated Pi instance {reason}", code="preset_pi_instance")


def _guardrails_override(path: Path, *, project: bool) -> ConflictOrDeniedError:
    location = redact_secret_path(path_to_utf8_surrogateescape(path))
    return ConflictOrDeniedError(
        f"Guardrails overrides or unsafe configuration at {location!r}.",
        code="preset_guardrails_override",
        hint=(
            "Use a project whose directory and ancestors have readable .pi directories "
            "where present and no Guardrails overrides or extra configuration."
            if project
            else "Use a dedicated Pi instance with no extensions directory, or ensure it is "
            "owned by the current user, set its mode to 0700, and remove unexpected overrides."
        ),
    )


def _verify_guardrails_project(directory: Path) -> None:
    location = directory / _PROJECT_DIR
    try:
        with _directory_fd(directory, (_PROJECT_DIR,)) as fd:
            for name in ("extensions", *_PRESET_RESOURCE_DIRS, "settings.json", "models.json"):
                location = directory / _PROJECT_DIR / name
                try:
                    os.stat(name, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                # Any extensions entry is a conflict, including an empty directory or a symlink.
                raise _guardrails_override(location, project=True)
    except FileNotFoundError:
        pass
    except (OSError, PathError) as exc:
        reraise_if_io_error(exc)
        raise _guardrails_override(location, project=True) from None


def _preset_instance_json(root: Path, relative: str, *, digest: str | None = None) -> dict:
    try:
        raw, info = safe_read_bytes(root, relative, require_owner=True)
        if info.st_mode & 0o7133 or (digest is not None and sha256_bytes(raw) != digest):
            raise _preset_instance_error("has changed or has unsafe settings or rules")
        return _parse_json_object(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise _preset_instance_error("has malformed settings or rules") from None


def _check_preset_permission_rules(rules: dict) -> None:
    permissions = rules.get("permission")
    if (
        rules.keys()
        - {"permission", "authorizerChain", "permissionReviewLog", "debugLog", "yoloMode"}
        or rules.get("authorizerChain") != []
        or rules.get("permissionReviewLog") is not False
        or rules.get("debugLog") is not False
        or rules.get("yoloMode", False) is not False
        or not isinstance(permissions, dict)
        or permissions.get("*") != "ask"
    ):
        raise _preset_instance_error("requires the pinned manual rule set")
    for tool, rule in permissions.items():
        # The release digest pins the exact approved exceptions and sensitive denials.
        if (
            isinstance(rule, dict)
            and tool in {"read", "grep", "find", "ls", "path"}
            and rule
            and all(
                isinstance(action, str)
                and action in ("ask", "deny", "allow")
                and (action != "allow" or tool == "path" or pattern != "*")
                for pattern, action in rule.items()
            )
        ):
            continue
        if rule not in ("ask", "deny"):
            raise _preset_instance_error("contains an unapproved permission exception")


def verify_preset_instance(
    root: Path,
    cwd: str,
    rule_digest: str,
    *,
    provider: str,
    host_version: str | None = None,
) -> None:
    """Check the separate Pi terminal instance without loading its auth or session data."""
    project = Path(resolve_existing_dir(cwd))
    if (
        not root.is_absolute()
        or directories_overlap(root, project)
        or is_inside_any_git_worktree(root)
    ):
        raise _preset_instance_error("must be outside the worktree")
    guardrails = provider == "@aliou/pi-guardrails"
    if not guardrails and provider != "@gotgenes/pi-permission-system":
        raise _preset_instance_error("has an unsupported permissions provider")
    directories = [((), None)]
    if guardrails:
        directories.append((("extensions",), set()))
    else:
        directories.extend(
            [
                (("extensions",), {"pi-permission-system"}),
                (("extensions", "pi-permission-system"), {"config.json"}),
            ]
        )
    try:
        for relative, expected in directories:
            guardrails_extensions = guardrails and relative == ("extensions",)
            try:
                with _directory_fd(root, relative) as fd:
                    info = os.fstat(fd)
                    if info.st_uid != os.geteuid() or info.st_mode & 0o7022:
                        if guardrails_extensions:
                            raise _guardrails_override(root / "extensions", project=False)
                        raise _preset_instance_error("has unsafe directory permissions")
                    if expected is not None and set(os.listdir(fd)) != expected:
                        if guardrails_extensions:
                            raise _guardrails_override(root / "extensions", project=False)
                        raise _preset_instance_error("contains another extension or rule source")
            except FileNotFoundError:
                if not guardrails_extensions:
                    raise
            except (OSError, PathError) as exc:
                reraise_if_io_error(exc)
                if guardrails_extensions:
                    raise _guardrails_override(root / "extensions", project=False) from None
                raise
        settings = _preset_instance_json(root, "settings.json")
        if not guardrails:
            rules = _preset_instance_json(root, _PRESET_RULES, digest=rule_digest)
            _check_preset_permission_rules(rules)
    except FileNotFoundError:
        raise _preset_instance_error("is missing its settings or permission rules") from None
    # Native Pi records this marker on first use. It cannot select a version.
    if host_version and settings.get("lastChangelogVersion") == host_version:
        del settings["lastChangelogVersion"]
    if (
        settings.keys() - (_PRESET_RESOURCE_LISTS | {"defaultProjectTrust", "sessionDir"})
        or any(settings.get(key, []) != [] for key in _PRESET_RESOURCE_LISTS)
        or settings.get("defaultProjectTrust", "ask") not in ("ask", "never")
        or settings.get("sessionDir", str(root / "sessions")) != str(root / "sessions")
        or any(
            path_exists_preserving_io(root / name, follow_symlinks=False)
            for name in _PRESET_RESOURCE_DIRS
        )
    ):
        raise _preset_instance_error("has incompatible discovery, trust, or session settings")
    with suppress(FileNotFoundError):
        info = (root / "sessions").lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o7022:
            raise _preset_instance_error("has an unsafe session directory")
    try:
        trust = _preset_instance_json(root, "trust.json")
    except FileNotFoundError:
        trust = {}
    if any(value is not None and type(value) is not bool for value in trust.values()):
        raise _preset_instance_error("has unverified saved trust")
    for directory in (project, *project.parents):
        if guardrails:
            _verify_guardrails_project(directory)
        if (
            trust.get(str(directory)) is True
            or trust.get(path_to_utf8_surrogateescape(directory)) is True
        ):
            raise _preset_instance_error("has saved project or parent approval")
        if not guardrails and any(
            path_exists_preserving_io(directory / _PROJECT_DIR / name, follow_symlinks=False)
            for name in (*_PRESET_RESOURCE_DIRS, "extensions", "settings.json", "models.json")
        ):
            raise _preset_instance_error("would use an additional project configuration source")


def _worktree_root(cwd: str) -> str:
    worktree = resolve_worktree_details(cwd)
    return worktree[0].worktree_root if worktree is not None else cwd


def _selected_model_id(resolution: EffectiveResolution) -> str | None:
    return resolution.remote_model_id or (
        resolution.model.id if resolution.model is not None else None
    )


type _ModelRegistry = dict[str, dict[str, object]]
type _SchemaCheck = Callable[[object], bool]


def _schema_object(
    fields: dict[str, _SchemaCheck], *, required: tuple[str, ...] = ()
) -> _SchemaCheck:
    def check(value: object) -> bool:
        return (
            isinstance(value, dict)
            and all(key in value for key in required)
            and all(validator(value[key]) for key, validator in fields.items() if key in value)
        )

    return check


def _schema_record(validator: _SchemaCheck) -> _SchemaCheck:
    def check(value: object) -> bool:
        return isinstance(value, dict) and all(
            isinstance(key, str) and validator(item) for key, item in value.items()
        )

    return check


def _schema_array(validator: _SchemaCheck) -> _SchemaCheck:
    return lambda value: isinstance(value, list) and all(map(validator, value))


def _schema_literals(*choices: str) -> _SchemaCheck:
    return lambda value: isinstance(value, str) and value in choices


def _schema_union(*validators: _SchemaCheck) -> _SchemaCheck:
    return lambda value: any(validator(value) for validator in validators)


def _schema_number(value: object) -> bool:
    try:
        return type(value) in (int, float) and math.isfinite(value)
    except OverflowError:
        return False


def _schema_bool(value: object) -> bool:
    return type(value) is bool


def _schema_string(value: object) -> bool:
    return isinstance(value, str)


def _schema_nonempty_string(value: object) -> bool:
    return isinstance(value, str) and bool(value)


def _schema_nullable_string(value: object) -> bool:
    return value is None or isinstance(value, str)


# The pinned Pi TypeBox schemas allow extra properties in objects. Each compat
# variant checks its own fields, and the union accepts any successful variant.
_STRING_ARRAY = _schema_array(_schema_string)
_STRING_RECORD = _schema_record(_schema_string)
_PERCENTILE_CUTOFFS = _schema_object(dict.fromkeys(("p50", "p75", "p90", "p99"), _schema_number))
_NUMBER_OR_STRING = _schema_union(_schema_number, _schema_string)
_OPENROUTER_ROUTING = _schema_object(
    {
        "allow_fallbacks": _schema_bool,
        "require_parameters": _schema_bool,
        "data_collection": _schema_literals("deny", "allow"),
        "zdr": _schema_bool,
        "enforce_distillable_text": _schema_bool,
        **dict.fromkeys(("order", "only", "ignore", "quantizations"), _STRING_ARRAY),
        "sort": _schema_union(
            _schema_string,
            _schema_object({"by": _schema_string, "partition": _schema_nullable_string}),
        ),
        "max_price": _schema_object(
            dict.fromkeys(("prompt", "completion", "image", "audio", "request"), _NUMBER_OR_STRING)
        ),
        "preferred_min_throughput": _schema_union(_schema_number, _PERCENTILE_CUTOFFS),
        "preferred_max_latency": _schema_union(_schema_number, _PERCENTILE_CUTOFFS),
    }
)
_CHAT_TEMPLATE_ARGUMENTS = _schema_record(
    _schema_union(
        _schema_nullable_string,
        _schema_number,
        _schema_bool,
        _schema_object(
            {
                "$var": _schema_literals("thinking.enabled", "thinking.effort"),
                "omitWhenOff": _schema_bool,
            },
            required=("$var",),
        ),
    )
)
_OPENAI_COMPAT_FIELDS = {
    "supportsDeveloperRole": _schema_bool,
    "supportsOpenAIGrammarTools": _schema_bool,
    "supportsStrictMode": _schema_bool,
    "supportsLongCacheRetention": _schema_bool,
    "sessionAffinityFormat": _schema_literals("openai", "openai-nosession", "openrouter"),
}
_PROVIDER_COMPAT = _schema_union(
    _schema_object(
        {
            **_OPENAI_COMPAT_FIELDS,
            "supportsStore": _schema_bool,
            "supportsReasoningEffort": _schema_bool,
            "supportsUsageInStreaming": _schema_bool,
            "supportsFinishReason": _schema_bool,
            "maxTokensField": _schema_literals("max_completion_tokens", "max_tokens"),
            "requiresToolResultName": _schema_bool,
            "requiresAssistantAfterToolResult": _schema_bool,
            "requiresThinkingAsText": _schema_bool,
            "requiresReasoningContentOnAssistantMessages": _schema_bool,
            "thinkingFormat": _schema_literals(
                "openai",
                "openrouter",
                "together",
                "baseten",
                "deepseek",
                "zai",
                "qwen",
                "chat-template",
                "qwen-chat-template",
                "string-thinking",
                "ant-ling",
            ),
            "chatTemplateKwargs": _CHAT_TEMPLATE_ARGUMENTS,
            "chatTemplateArgs": _CHAT_TEMPLATE_ARGUMENTS,
            "cacheControlFormat": _schema_literals("anthropic"),
            "openRouterRouting": _OPENROUTER_ROUTING,
            "vercelGatewayRouting": _schema_object({"only": _STRING_ARRAY, "order": _STRING_ARRAY}),
            "sendSessionAffinityHeaders": _schema_bool,
            "deferredToolsMode": _schema_literals("kimi"),
            "vllmPriority": _schema_number,
        }
    ),
    _schema_object(
        {
            **_OPENAI_COMPAT_FIELDS,
            "supportsAdditionalTools": _schema_bool,
            "supportsToolSearch": _schema_bool,
            "supportsMaxOutputTokens": _schema_bool,
        }
    ),
    _schema_object(
        dict.fromkeys(
            (
                "supportsEagerToolInputStreaming",
                "supportsLongCacheRetention",
                "sendSessionAffinityHeaders",
                "supportsCacheControlOnTools",
                "supportsTemperature",
                "forceAdaptiveThinking",
                "allowEmptySignature",
                "supportsStrictTools",
                "supportsMidConvoEffort",
                "supportsToolReferences",
            ),
            _schema_bool,
        )
    ),
)
_MODEL_COST_RATES = dict.fromkeys(("input", "output", "cacheRead", "cacheWrite"), _schema_number)
_MODEL_COST_TIER_FIELDS = {"inputTokensAbove": _schema_number, **_MODEL_COST_RATES}
_MODEL_COST_FIELDS = {
    **_MODEL_COST_RATES,
    "tiers": _schema_array(
        _schema_object(_MODEL_COST_TIER_FIELDS, required=tuple(_MODEL_COST_TIER_FIELDS))
    ),
}
_MODEL_FIELDS = {
    "name": _schema_nonempty_string,
    "reasoning": _schema_bool,
    "thinkingLevelMap": _schema_object(
        dict.fromkeys(VALID_PI_THINKING_LEVELS, _schema_nullable_string)
    ),
    "input": _schema_array(_schema_literals("text", "image")),
    "contextWindow": _schema_number,
    "maxTokens": _schema_number,
    "samplingParams": _schema_record(lambda _value: True),
    "headers": _STRING_RECORD,
    "compat": _PROVIDER_COMPAT,
}
_MODEL_DEFINITION = _schema_object(
    {
        **_MODEL_FIELDS,
        **dict.fromkeys(("id", "api", "baseUrl"), _schema_nonempty_string),
        "cost": _schema_object(_MODEL_COST_FIELDS, required=tuple(_MODEL_COST_RATES)),
    },
    required=("id",),
)
_MODEL_OVERRIDE = _schema_object({**_MODEL_FIELDS, "cost": _schema_object(_MODEL_COST_FIELDS)})
_MODELS_CONFIG = _schema_object(
    {
        "providers": _schema_record(
            _schema_object(
                {
                    **dict.fromkeys(("name", "baseUrl", "apiKey", "api"), _schema_nonempty_string),
                    "oauth": _schema_literals("radius"),
                    "headers": _STRING_RECORD,
                    "compat": _PROVIDER_COMPAT,
                    "authHeader": _schema_bool,
                    "models": _schema_array(_MODEL_DEFINITION),
                    "modelOverrides": _schema_record(_MODEL_OVERRIDE),
                }
            )
        )
    },
    required=("providers",),
)


def _validate_models_json_schema(parsed: dict[str, object]) -> _ModelRegistry:
    if not _MODELS_CONFIG(parsed):
        raise ValueError("expected a valid Pi models.json document")
    return parsed["providers"]


def _parse_model_registry_document(text: str) -> dict[str, object]:
    return _parse_json_object(text, pi_comments=True, allow_duplicates=True)


def _read_model_registry(root: str, path: str) -> _ModelRegistry:
    try:
        text, _ = safe_read_text(root, path)
    except FileNotFoundError:
        return {}
    return _validate_models_json_schema(_parse_model_registry_document(text))


def _uses_radius_catalog(provider_id: str, route: Mapping[str, object] | None) -> bool:
    return provider_id == "radius" or (route is not None and route.get("oauth") == "radius")


def _radius_catalog_providers(registry: _ModelRegistry) -> frozenset[str]:
    return frozenset(
        provider_id
        for provider_id, route in registry.items()
        if _uses_radius_catalog(provider_id, route)
    ) | {"radius"}


def _post_scrub_env(env: Mapping[str, str], resolution: EffectiveResolution) -> dict[str, str]:
    return {name: value for name, value in env.items() if name not in resolution.env_vars_to_scrub}


def _effective_pi_startup_env(
    env: dict[str, str],
    resolution: EffectiveResolution,
    agent_dir: str | None,
    *,
    scrub_footer_nerd_font: bool = True,
) -> tuple[dict[str, str], dict[str, str]]:
    shim_updates = {"PI_OFFLINE": "1", "SHEBA_SHIM_DEPTH": "1"}
    if agent_dir is not None:
        shim_updates["PI_CODING_AGENT_DIR"] = agent_dir
    base_env = (
        {key: value for key, value in env.items() if key != PI_FOOTER_NERD_FONT_ENV}
        if scrub_footer_nerd_font
        else env
    )
    handoff_env = _post_scrub_env(base_env | shim_updates, resolution)
    # Pi overwrites these names at startup, including after the shim's scrub.
    native_updates = {"AI_AGENT": "pi", "PI_CODING_AGENT": "true"}
    if "PI_OFFLINE" in handoff_env:
        native_updates["PI_SKIP_VERSION_CHECK"] = "1"
    # Forward the same constants for the shim's provider binding checks.
    return shim_updates | native_updates, handoff_env | native_updates


def _pi_config_value_env_names(value: str) -> Iterator[str]:
    if value.startswith("!"):
        return
    for token in _CONFIG_VALUE_TOKEN.finditer(value):
        braced, bare = token.groups()
        if bare is not None:
            yield bare
        elif braced and _ENV_NAME.fullmatch(braced):
            yield braced


def _guaranteed_pi_auth_providers(
    catalog: _NativeModelCatalog, env: Mapping[str, str], *, has_active_extensions: bool
) -> frozenset[str]:
    # Stored credentials and extensions can displace registry or ambient auth.
    if catalog.auth_store_may_override or has_active_extensions:
        return frozenset()

    def has_env(name: str) -> bool:
        return is_host_env_value_usable(HostId.PI, env.get(name))

    def has_auth(provider_id: str) -> bool:
        route = catalog.routes.get(provider_id, {})
        if "apiKey" in route:
            # Without stored credentials, a registry key replaces built-in auth.
            key = route["apiKey"]
            if not isinstance(key, str) or not key:
                return False
            # Pi accepts nonempty literals and command references. Its startup
            # auth context requires nonblank environment values for templates.
            return all(map(has_env, _pi_config_value_env_names(key)))
        auth_id = "radius" if _uses_radius_catalog(provider_id, route) else provider_id
        return any(
            all(map(has_env, group)) for group in PI_PROVIDER_ENV_AUTH_GROUPS.get(auth_id, ())
        )

    return frozenset(
        provider_id
        for provider_id in PI_PROVIDER_ENV_AUTH_GROUPS.keys() | catalog.routes.keys()
        if has_auth(provider_id)
    )


def _possible_external_pi_auth(env: Mapping[str, str], cwd: str, home: str) -> frozenset[str]:
    def has_env(name: str) -> bool:
        return is_host_env_value_usable(HostId.PI, env.get(name))

    # Bedrock startup availability is fully covered by the env groups. Vertex
    # also checks for an ADC path with a project and location configured.
    if not (
        has_env("GOOGLE_CLOUD_LOCATION")
        and (has_env("GOOGLE_CLOUD_PROJECT") or has_env("GCLOUD_PROJECT"))
    ):
        return frozenset()
    path = (
        env["GOOGLE_APPLICATION_CREDENTIALS"]
        if has_env("GOOGLE_APPLICATION_CREDENTIALS")
        else "~/.config/gcloud/application_default_credentials.json"
    )
    if path.startswith("~"):
        path = home + path[1:]
    try:
        os.stat(os.path.join(cwd, path))
    except (FileNotFoundError, NotADirectoryError):
        return frozenset()
    except OSError as exc:
        reraise_if_io_error(exc)
        # An inconclusive metadata lookup leaves ADC reachable.
        pass
    return frozenset({"google-vertex"})


def _unavailable_pi_auth_providers(
    catalog: _NativeModelCatalog,
    env: Mapping[str, str],
    configured_auth: frozenset[str],
    possible_external_auth: frozenset[str],
    *,
    builtin_auth_verified: bool,
    has_active_extensions: bool,
) -> frozenset[str]:
    if catalog.auth_store_may_override or has_active_extensions:
        return frozenset()
    unresolved_keys = frozenset(
        provider_id
        for provider_id, route in catalog.routes.items()
        if isinstance(key := route.get("apiKey"), str)
        and any(
            not is_host_env_value_usable(HostId.PI, env.get(name))
            for name in _pi_config_value_env_names(key)
        )
    )
    if not builtin_auth_verified:
        return unresolved_keys
    # Absent and too-small auth stores leave only registry or ambient auth.
    # A Radius alias replaces the original provider's ambient auth sources.
    checked_providers = PI_PROVIDER_ENV_AUTH_GROUPS.keys() | catalog.routes.keys()
    unavailable = set()
    for provider_id in checked_providers - configured_auth:
        oauth = catalog.routes.get(provider_id, {}).get("oauth")
        if oauth == "radius" or (oauth is None and provider_id not in possible_external_auth):
            unavailable.add(provider_id)
    return unresolved_keys | unavailable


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
    rank: float = 0


type _ModelCatalog = dict[str, list[_CatalogModel]]
type _AuthStoreState = Literal["absent", "too_small", "opaque"]


@dataclass(frozen=True)
class _NativeModelCatalog:
    routes: _ModelRegistry
    models: _ModelCatalog
    unknown_model_providers: frozenset[str]
    auth_store_state: _AuthStoreState

    @property
    def auth_store_may_override(self) -> bool:
        return self.auth_store_state == "opaque"


def _bundled_models(provider_id: str) -> list[_CatalogModel]:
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


def _pi_route_env_names(
    route: dict[str, object], model_id: str | None, *, include_headers: bool
) -> Iterator[str]:
    if isinstance(api_key := route.get("apiKey"), str):
        yield from _pi_config_value_env_names(api_key)
    if not include_headers:
        return
    if isinstance(headers := route.get("headers"), dict):
        for value in headers.values():
            yield from _pi_config_value_env_names(value)
    if model_id is not None:
        definition = next((model for model in _route_models(route) if model["id"] == model_id), {})
        overrides = route.get("modelOverrides", {})
        override = overrides.get(model_id, {}) if isinstance(overrides, dict) else {}
        # Pi applies the model definition's header values over those in modelOverrides.
        headers = override.get("headers", {}) | definition.get("headers", {})
        for value in headers.values():
            yield from _pi_config_value_env_names(value)


def _read_models_store(
    root: str,
    registry: _ModelRegistry,
    *,
    generated_at: int = PI_BUILTIN_MODEL_DATA_GENERATED_AT,
) -> tuple[_ModelCatalog, frozenset[str], str | None]:
    try:
        raw, _ = safe_read_bytes(root, _MODELS_STORE)
    except FileNotFoundError:
        return {}, frozenset(), None

    # Pi's FileModelsStore treats a zero-byte file as an empty store and uses JSON.parse.
    stored = _parse_json_object(raw.decode("utf-8"), allow_duplicates=True) if raw else {}
    overlay = {}
    for provider_id, entry in stored.items():
        if not isinstance(entry, dict):
            raise ValueError("expected a Pi models-store entry")
        radius = _uses_radius_catalog(provider_id, registry.get(provider_id))
        personalized = provider_id == "openrouter" and not radius
        if not (radius or personalized):
            modified = entry.get("lastModified")
            if modified is None:
                continue
            if not _schema_number(modified):
                raise ValueError("unsupported models-store.json lastModified representation")
            if modified <= generated_at:
                continue
        if personalized and entry.get("models") is None:
            continue
        if "models" not in entry:
            raise ValueError("expected a Pi models-store models array")
        known_models = []
        for model in _route_models(entry):
            model_type = model.get("type")
            if model_type not in (None, "chat", "image", "classifier"):
                continue
            model_provider = _registry_text(model, "provider")
            if model_provider != provider_id:
                if model_provider is None and model_type in (None, "chat"):
                    raise ValueError("expected a Pi models-store model provider")
                continue
            known_models.append(model)
        # OpenRouter replaces its catalog before selecting chat models. Radius
        # also replaces its catalog when the cache entry is explicitly empty.
        dynamic = []
        for model in known_models:
            if model.get("type") not in (None, "chat"):
                continue
            name = _registry_text(model, "name") or model["id"]
            base_url = _registry_text(model, "baseUrl")
            api = _registry_text(model, "api")
            rank = model.get("rank")
            if rank is not None and not _schema_number(rank):
                raise ValueError("expected a numeric Pi models-store rank")
            dynamic.append(
                _CatalogModel(provider_id, model["id"], name, base_url, api, float(rank or 0))
            )
        if (
            radius
            or (personalized and known_models)
            or (dynamic and provider_id in bundled_provider_ids())
        ):
            overlay[provider_id] = dynamic
    return overlay, frozenset(stored), sha256_bytes(raw)


def _compose_offline_models(
    provider_id: str, route: dict[str, object] | None, overlay: _ModelCatalog
) -> list[_CatalogModel]:
    radius = _uses_radius_catalog(provider_id, route)
    baseline = _bundled_models(provider_id)
    if radius:
        gateway = PI_DEFAULT_RADIUS_GATEWAY
        if (
            route is not None
            and route.get("oauth") == "radius"
            and (base_url := _registry_text(route, "baseUrl"))
        ):
            gateway = re.sub(r"/v1/?$", "", base_url)
            if not re.match(r"^https?://", gateway, re.IGNORECASE):
                gateway = f"https://{gateway}"
            gateway = gateway.rstrip("/")
        baseline = (
            [replace(model, provider=provider_id) for model in _bundled_models("radius")]
            if gateway == PI_DEFAULT_RADIUS_GATEWAY
            else []
        )
    # Pi validates provider composition before the store can supply model defaults.
    initial = _compose_route_models(provider_id, route, baseline)
    if (dynamic := overlay.get(provider_id)) is None:
        return initial
    if not radius and provider_id != "openrouter":
        dynamic = list({model.id: model for model in (*baseline, *dynamic)}.values())
    return _compose_route_models(provider_id, route, dynamic)


def _compose_route_models(
    provider_id: str,
    route: dict[str, object] | None,
    base_models: Sequence[_CatalogModel],
) -> list[_CatalogModel]:
    if route is None:
        return list(base_models)

    base_url = _registry_text(route, "baseUrl")
    api = _registry_text(route, "api")
    definitions = _route_models(route)
    if route.get("oauth") == "radius" and base_url is None:
        raise ValueError("Pi Radius OAuth requires a base URL")
    if (
        base_url is None
        and not definitions
        and not route.get("modelOverrides")
        and route.keys().isdisjoint(("headers", "compat", "apiKey", "authHeader"))
    ):
        raise ValueError("Pi provider settings do not specify a model or an override")

    names = _model_name_overrides(route)
    models = [
        replace(model, base_url=base_url)
        if base_url is not None and route.get("oauth") != "radius"
        else model
        for model in base_models
    ]
    for definition in definitions:
        model_id = str(definition["id"])
        candidate_api = _registry_text(definition, "api") or api
        index = next((i for i, model in enumerate(models) if model.id == model_id), None)
        defaults = models[index] if index is not None else None
        if defaults is None and candidate_api is not None:
            defaults = next((model for model in models if model.api == candidate_api), None)
        if defaults is None:
            defaults = next(
                (model for model in models if model.api == "openai-completions"),
                models[0] if models else None,
            )
        model_api = candidate_api or (defaults and defaults.api)
        model_url = (
            _registry_text(definition, "baseUrl") or base_url or (defaults and defaults.base_url)
        )
        if not model_api or not model_url:
            raise ValueError("Pi custom model requires an API and a base URL")
        if any(definition.get(field, 1) <= 0 for field in ("contextWindow", "maxTokens")):
            raise ValueError("Pi custom model requires positive token limits")
        model = _CatalogModel(
            provider_id,
            model_id,
            _registry_text(definition, "name") or model_id,
            model_url,
            model_api,
        )
        if index is None:
            models.append(model)
        else:
            models[index] = model
    return [
        replace(model, name=names[model.id]) if model.id in names else model for model in models
    ]


def _provider_model_text(provider_id: str, pattern: str) -> str:
    provider = _node_lower(_js_trim(provider_id))
    slash = pattern.find("/", len(provider))
    if provider and slash != -1 and _node_lower(_js_trim(pattern[:slash])) == provider:
        return _js_trim(pattern[slash + 1 :]) or pattern
    return pattern


def _model_patterns(pattern: str) -> Iterator[str]:
    pattern = _js_trim(pattern)
    while True:
        yield pattern
        prefix, colon, suffix = pattern.rpartition(":")
        if not colon or suffix not in VALID_PI_THINKING_LEVELS:
            return
        pattern = prefix


def _is_verified_english_locale(env: Mapping[str, str]) -> bool:
    # Node 24's ICU uses LC_ALL, LC_MESSAGES, then LANG on Linux, including
    # set-but-empty variables. LC_COLLATE does not affect Intl.Collator.
    locale = env.get("LC_ALL", env.get("LC_MESSAGES", env.get("LANG", "")))
    return not locale or _VERIFIED_ENGLISH_LOCALE.fullmatch(locale) is not None


def _locale_compare_key(text: str) -> tuple[str, tuple[tuple[int, ...], ...], tuple[int, ...]]:
    bases = []
    diacritics: list[list[int]] = [[]]
    variants = []
    for char in unicodedata.normalize("NFD", text):
        if letter := _COLLATION_LETTER_MARKS.get(char):
            bases.append(letter)
            diacritics.append([])
            variants.append(1)
        elif unicodedata.category(char) == "Mn":
            rank = _COLLATION_MARK_RANKS.get(char, ord(char))
            if rank:
                diacritics[-1].append(rank)
        else:
            bases.append(char)
            diacritics.append([])
            variants.append(2 if char.isupper() else 0)
    primary = "".join(bases).casefold().translate(_COLLATION_PUNCTUATION)
    return primary, tuple(map(tuple, diacritics)), tuple(variants)


def _has_ambiguous_collation(text: str) -> bool:
    has_mark = False
    for char in unicodedata.normalize("NFD", text):
        if unicodedata.category(char) == "Mn":
            if has_mark or char not in _COLLATION_MARK_RANKS:
                return True
            has_mark = True
        else:
            if not " " <= char <= "~":
                return True
            has_mark = False
    return False


def _fuzzy_models(models: Sequence[_CatalogModel], pattern: str) -> list[_CatalogModel]:
    pattern = _node_lower(pattern)
    return [
        model
        for model in models
        if pattern in _node_lower(model.id) or pattern in _node_lower(model.name)
    ]


def _fuzzy_priority(model: _CatalogModel) -> tuple[float, bool]:
    return model.rank, _DATED_MODEL_ID.search(model.id) is not None


def _fuzzy_floor_matches(
    models: Sequence[_CatalogModel],
    guaranteed_models: Sequence[_CatalogModel],
    *,
    verified_english: bool,
) -> list[_CatalogModel]:
    priority = min(map(_fuzzy_priority, guaranteed_models), default=None)
    if priority is None:
        return list(models)
    contenders = [model for model in models if _fuzzy_priority(model) <= priority]
    if not verified_english:
        return contenders
    floor = max(
        (
            _locale_compare_key(model.id)
            for model in guaranteed_models
            if _fuzzy_priority(model) == priority and not _has_ambiguous_collation(model.id)
        ),
        default=None,
    )
    if floor is None:
        return contenders
    # Only IDs with verified collation can establish a floor.
    return [
        model
        for model in contenders
        if _fuzzy_priority(model) < priority
        or _has_ambiguous_collation(model.id)
        or _locale_compare_key(model.id) >= floor
    ]


def _js_trim(value: str) -> str:
    return value.strip(JS_TRIM_CHARS)


def _exact_models(models: Sequence[_CatalogModel], pattern: str) -> list[_CatalogModel]:
    trimmed = _js_trim(pattern)
    reference = _node_lower(trimmed)
    if not reference:
        return []
    exact = [model for model in models if _node_lower(f"{model.provider}/{model.id}") == reference]
    if exact:
        return exact
    provider, slash, model_id = trimmed.partition("/")
    if (
        slash
        and (provider := _node_lower(_js_trim(provider)))
        and (model_id := _node_lower(_js_trim(model_id)))
    ):
        exact = [
            model
            for model in models
            if _node_lower(model.provider) == provider and _node_lower(model.id) == model_id
        ]
        if exact:
            return exact
    return [model for model in models if _node_lower(model.id) == reference]


def _exact_model(models: Sequence[_CatalogModel], pattern: str) -> _CatalogModel | None:
    exact = _exact_models(models, pattern)
    return exact[0] if len(exact) == 1 else None


def _first_literal_model_matches(
    models: Sequence[_CatalogModel], *patterns: str
) -> list[_CatalogModel]:
    for pattern in patterns:
        reference = _node_lower(pattern)
        if matches := [model for model in models if _node_lower(model.id) == reference]:
            return matches
    return []


def _cli_model_contenders(
    provider_id: str,
    selected_model: str,
    models: Sequence[_CatalogModel],
    *,
    verified_english: bool,
) -> list[_CatalogModel]:
    for pattern in _model_patterns(selected_model):
        if not pattern:
            continue
        model_text = _provider_model_text(provider_id, pattern)
        # Pi checks the stripped ID, then the original ID, before ranking fuzzy matches.
        if exact := _first_literal_model_matches(models, model_text, pattern):
            return exact[:1]
        for fuzzy_pattern in dict.fromkeys((model_text, pattern)):
            if matches := _fuzzy_models(models, fuzzy_pattern):
                return _fuzzy_floor_matches(matches, matches, verified_english=verified_english)
    return []


def _matching_pi_provider_ids(provider_id: str, candidates: Iterable[str]) -> Iterator[str]:
    normalized = _node_lower(provider_id)
    return (candidate for candidate in candidates if _node_lower(candidate) == normalized)


def _explicit_cli_winner_models(
    provider_id: str,
    selected_model: str,
    catalog: _NativeModelCatalog,
    *,
    verified_english: bool,
) -> tuple[list[_CatalogModel], bool]:
    return (
        [
            winner
            for candidate in _matching_pi_provider_ids(provider_id, catalog.models)
            for winner in _cli_model_contenders(
                candidate,
                selected_model,
                catalog.models[candidate],
                verified_english=verified_english,
            )
        ],
        any(_matching_pi_provider_ids(provider_id, catalog.unknown_model_providers)),
    )


def _endpoint_origin(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("expected a Pi endpoint URL")
    return normalize_origin(value)


def _azure_endpoint_override(env: Mapping[str, str]) -> str | None:
    if base_url := _js_trim(env.get("AZURE_OPENAI_BASE_URL", "")):
        return base_url
    if resource := env.get("AZURE_OPENAI_RESOURCE_NAME"):
        return f"https://{resource}.openai.azure.com/openai/v1"
    return None


def _canonicalize_whatwg_path(path: str) -> str:
    segments = []
    for segment in path.removeprefix("/").split("/"):
        lowered = segment.lower()
        if lowered in (".", "%2e"):
            continue
        if lowered in ("..", ".%2e", "%2e.", "%2e%2e"):
            if segments:
                segments.pop()
            continue
        segments.append(segment)
    # WHATWG path serialization leaves existing percent escapes intact.
    return "/" + "/".join(quote(segment, safe="!$%&'()*+,:;=@[]|") for segment in segments)


def _normalize_azure_base_url(value: str) -> str:
    trimmed = _js_trim(value).rstrip("/")
    prefix, hash_marker, fragment = trimmed.partition("#")
    authority_path, query_marker, query = prefix.partition("?")
    # WHATWG treats backslashes as separators in HTTP(S) authority and path.
    parsed = urlsplit(authority_path.replace("\\", "/"))
    origin = normalize_origin(f"{parsed.scheme}://{parsed.netloc}")
    hostname = urlsplit(origin).hostname or ""
    path = _canonicalize_whatwg_path(parsed.path).rstrip("/")
    if hostname.endswith(_AZURE_HOST_SUFFIXES) and path in _AZURE_DEFAULT_PATHS:
        return f"{origin}/openai/v1{hash_marker}{fragment}"
    return f"{origin}{path}{query_marker}{query}{hash_marker}{fragment}"


def _effective_model_endpoint(
    provider_id: str,
    model: _CatalogModel | None,
    route: Mapping[str, object],
    env: Mapping[str, str],
) -> object:
    api, url = (
        (model.api, model.base_url)
        if model is not None
        else (route.get("api"), route.get("baseUrl"))
    )
    if api == _AZURE_RESPONSES_API or (provider_id == "azure" and api == "openai-completions"):
        url = _azure_endpoint_override(env) or url
        if isinstance(url, str):
            return _normalize_azure_base_url(url)
    return url


def _saved_model_endpoint_urls(
    provider_id: str,
    route: dict[str, object],
    models: Sequence[_CatalogModel],
    model_id: str,
    env: Mapping[str, str],
) -> list[object]:
    # Pi looks up saved defaults by exact model ID, including case.
    if exact := [
        _effective_model_endpoint(provider_id, model, route, env)
        for model in models
        if model.id == model_id
    ]:
        return exact
    if not models:
        return [_effective_model_endpoint(provider_id, None, route, env)]
    default_id = _DEFAULT_MODEL_PER_PROVIDER.get(provider_id)
    fallback = next((model for model in models if model.id == default_id), models[0])
    urls = [_effective_model_endpoint(provider_id, fallback, route, env)]
    if (
        (base_url := route.get("baseUrl")) is not None
        and (provider_id in _DEFAULT_MODEL_PER_PROVIDER or route.get("oauth") == "radius")
        and provider_id != "azure"
        and all(model.api != _AZURE_RESPONSES_API for model in models)
    ):
        urls.append(base_url)
    return urls


def _model_endpoint_urls(
    provider_id: str,
    route: dict[str, object],
    models: list[_CatalogModel],
    selected_model: str | None,
    env: Mapping[str, str],
    *,
    compare_registries: bool = False,
) -> list[object]:
    """Resolve endpoint candidates for Pi's model selection."""
    if selected_model is None:
        if not models:
            return [_effective_model_endpoint(provider_id, None, route, env)]
        urls = [_effective_model_endpoint(provider_id, model, route, env) for model in models]
        if (
            "baseUrl" in route
            and provider_id != "azure"
            and all(model.api != _AZURE_RESPONSES_API for model in models)
        ):
            urls.append(route["baseUrl"])
        return urls

    candidates = models
    if compare_registries and provider_id not in _DEFAULT_MODEL_PER_PROVIDER:
        # Preserve comparison of overrides for custom models registered by extensions.
        listed_ids = {model.id for model in models}
        candidates = [
            *models,
            *(
                _CatalogModel(
                    provider_id,
                    model_id,
                    name,
                    _registry_text(route, "baseUrl"),
                    _registry_text(route, "api"),
                )
                for model_id, name in _model_name_overrides(route).items()
                if model_id not in listed_ids
            ),
        ]

    verified_english = compare_registries and _is_verified_english_locale(env)
    matches = _cli_model_contenders(
        provider_id, selected_model, candidates, verified_english=verified_english
    )
    if matches:
        if verified_english:
            winner = next(
                (model for model in matches if not _has_ambiguous_collation(model.id)), None
            )
            # Pi's sort preserves catalog order for equal collation keys.
            matches = [
                model for model in matches if model is winner or _has_ambiguous_collation(model.id)
            ]
        return [_effective_model_endpoint(provider_id, model, route, env) for model in matches]

    urls = _saved_model_endpoint_urls(provider_id, route, models, selected_model, env)
    return urls[:1] if compare_registries else urls


def _pi_endpoint_lock_violation() -> InvalidInputError:
    return InvalidInputError(
        "native Pi provider endpoint could not be verified against allowed_origins",
        code="endpoint_lock_violation",
    )


def _check_pi_endpoint_lock(
    resolution: EffectiveResolution,
    catalogs: tuple[_NativeModelCatalog, ...],
    env: Mapping[str, str],
    *,
    inherited_model: bool = False,
    scoped_models: tuple[str | None, ...] = (),
    has_active_extensions: bool = False,
    extension_endpoint_unverifiable: bool = False,
) -> None:
    provider = resolution.provider
    if provider is None or not provider.allowed_origins:
        return
    # Pi applies extension registrations after models.json, including for built-in models.
    if extension_endpoint_unverifiable or has_active_extensions:
        raise _pi_endpoint_lock_violation()
    selected_model = _selected_model_id(resolution)

    # A project route cannot mask an unverified agent or bundled endpoint.
    try:
        for catalog in catalogs:
            matches = tuple(_matching_pi_provider_ids(provider.id, catalog.models))
            if not matches or any(
                _matching_pi_provider_ids(provider.id, catalog.unknown_model_providers)
            ):
                break
            for provider_id in matches:
                models = catalog.models[provider_id]
                route = catalog.routes.get(provider_id, {})
                if scoped_models and None not in scoped_models:
                    urls = [
                        url
                        for model_id in scoped_models
                        if model_id is not None
                        for url in _saved_model_endpoint_urls(
                            provider_id, route, models, model_id, env
                        )
                    ]
                elif inherited_model and selected_model is not None:
                    urls = _saved_model_endpoint_urls(
                        provider_id, route, models, selected_model, env
                    )
                    if resolution.model is None:
                        urls.extend(_model_endpoint_urls(provider_id, route, models, None, env))
                else:
                    urls = _model_endpoint_urls(provider_id, route, models, selected_model, env)
                if not urls or any(
                    _endpoint_origin(url) not in provider.allowed_origins for url in urls
                ):
                    raise _pi_endpoint_lock_violation()
        else:
            return
    except (InvalidInputError, ValueError):
        pass
    raise _pi_endpoint_lock_violation()


def _normalize_endpoint_url(value: object) -> str:
    if value is None:
        return "<native-default>"
    if value == "https://{location}-aiplatform.googleapis.com":
        # The pinned Vertex catalog has a region-dependent hostname.
        return str(value)
    return _endpoint_origin(value) + urlsplit(str(value)).path.rstrip("/")


type _RegistryOutcome = frozenset[str] | tuple[frozenset[str], tuple[str, ...]]


def _registry_outcome(
    provider_id: str,
    registry: _ModelRegistry,
    overlay: _ModelCatalog,
    selected_model: str | None,
    env: Mapping[str, str],
) -> _RegistryOutcome:
    route = registry.get(provider_id)
    models = _compose_offline_models(provider_id, route, overlay)
    urls = _model_endpoint_urls(
        provider_id, route or {}, models, selected_model, env, compare_registries=True
    )
    endpoints = frozenset(map(_normalize_endpoint_url, urls))
    if selected_model is None:
        return endpoints
    saved_urls = _saved_model_endpoint_urls(provider_id, route or {}, models, selected_model, env)
    return endpoints, tuple(dict.fromkeys(map(_normalize_endpoint_url, saved_urls)))


def _registry_endpoints(
    registry: _ModelRegistry,
    overlay: _ModelCatalog,
    selected_provider: str | None,
    selected_model: str | None,
    env: Mapping[str, str],
) -> dict[str, _RegistryOutcome]:
    return {
        provider_id: _registry_outcome(
            provider_id,
            registry,
            overlay,
            selected_model if provider_id == selected_provider else None,
            env,
        )
        for provider_id in dict.fromkeys((*registry, *overlay))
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
        or contains_native_label_credential(value)
    ):
        return "<redacted>"
    return value


def _machine_denied_instance_roots(
    machine: MachineConfig | None, *, authorized_instance: HostInstance | None = None
) -> tuple[str, ...]:
    if machine is None:
        return ()
    return denied_private_instance_roots(
        (instance for host in machine.hosts.values() for instance in host.instances.values()),
        authorized_instance=authorized_instance,
    )


def _pi_handoff_probe_env(
    env: dict[str, str],
    machine: MachineConfig | None,
    *,
    authorized_instance: HostInstance | None = None,
    scrubbed_vars: frozenset[str] = frozenset(),
) -> dict[str, str]:
    updates = {
        "PI_OFFLINE": "1",
        "AI_AGENT": "pi",
        "PI_CODING_AGENT": "true",
        "SHEBA_SHIM_DEPTH": "1",
    }
    agent_dir = _agent_dir_override(env, machine, authorized_instance)
    if agent_dir is not None:
        updates["PI_CODING_AGENT_DIR"] = agent_dir
    if "PI_OFFLINE" not in scrubbed_vars:
        updates["PI_SKIP_VERSION_CHECK"] = "1"
    probe_env = {key: value for key, value in (env | updates).items() if key not in scrubbed_vars}
    probe_env["SHEBA_SHIM_DEPTH"] = "1"
    return probe_env


def _model_data_generated_at(binary: str) -> int:
    return (
        PI_BUILTIN_MODEL_DATA_GENERATED_AT
        if is_pi_standalone_candidate(binary)
        else PI_NPM_BUILTIN_MODEL_DATA_GENERATED_AT
    )


def _observe_binary(
    cwd: str,
    env: dict[str, str],
    machine: MachineConfig | None,
    *,
    authorized_instance: HostInstance | None = None,
    scrubbed_vars: frozenset[str] = frozenset(),
) -> tuple[str, str | None, tuple[str, ...], int]:
    generated_at = PI_BUILTIN_MODEL_DATA_GENERATED_AT
    if env.get("PI_PACKAGE_DIR") and "PI_PACKAGE_DIR" not in scrubbed_vars:
        return "unverified", None, ("invalid_pi_package_dir",), generated_at
    try:
        executable = resolve_trusted_host_binary(
            HostId.PI, "pi", cwd, env, machine, authorized_instance=authorized_instance
        )
        version = read_pi_package_version(
            executable,
            denied_roots=_machine_denied_instance_roots(
                machine, authorized_instance=authorized_instance
            ),
        )
        if version == _PINNED_VERSION:
            generated_at = _model_data_generated_at(executable)
    except HostUnavailableError:
        return "missing", None, (), generated_at
    except (InvalidInputError, ConflictOrDeniedError) as exc:
        return "unverified", None, (exc.code,), generated_at
    probe_env = _pi_handoff_probe_env(
        env, machine, authorized_instance=authorized_instance, scrubbed_vars=scrubbed_vars
    )
    if missing_shebang_interpreter(executable, probe_env, cwd=cwd) is not None:
        return "unverified", version, ("missing_host_interpreter",), generated_at
    return ("available" if version == _PINNED_VERSION else "unverified"), version, (), generated_at


def _matches_pi_package_pin(binary: str, denied_roots: tuple[str, ...]) -> bool:
    try:
        return read_pi_package_version(binary, denied_roots=denied_roots) == _PINNED_VERSION
    except (ShebaError, OSError) as exc:
        reraise_if_io_error(exc)
        return False


def _has_trust_requiring_project_resources(cwd: str, home: str) -> bool:
    current_dir = Path(realpath_preserving_io(os.path.abspath(cwd)))
    config_dir = current_dir / _PROJECT_DIR
    if any(
        path_exists_preserving_io(config_dir / entry)
        for entry in _TRUST_REQUIRING_PROJECT_RESOURCES
    ):
        return True
    user_agents_skills = Path(realpath_preserving_io(os.path.abspath(home))) / ".agents" / "skills"
    for directory in (current_dir, *current_dir.parents):
        agents_skills = directory / ".agents" / "skills"
        if agents_skills != user_agents_skills and path_exists_preserving_io(agents_skills):
            return True
    return False


def _observe_trust(
    cwd: str,
    agent_dir: str,
    *,
    home: str | None = None,
    for_diagnostics: bool = False,
    blocked_ext_names: Collection[str] = (),
    blocked_paths: Collection[Path] = (),
) -> tuple[str, str | None]:
    if not _has_trust_requiring_project_resources(cwd, home or os.path.expanduser("~")):
        return "trusted", None

    source: str | None = "pi-agent/trust.json"
    try:
        project = Path(realpath_preserving_io(cwd))
        trust, _ = _read_json_object(agent_dir, "trust.json", allow_duplicates=True)
    except FileNotFoundError:
        trust, source = {}, None
    except PathError as exc:
        if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
            raise
        return "unverified", None
    except (ValueError, RecursionError):
        return "unverified", None
    if any(value is not None and not isinstance(value, bool) for value in trust.values()):
        return "unverified", None

    for directory in (project, *project.parents):
        decision = trust.get(path_to_utf8_surrogateescape(directory))
        if not isinstance(decision, bool):
            decision = trust.get(str(directory))
        if isinstance(decision, bool):
            if for_diagnostics and _has_pre_trust_extensions(
                agent_dir,
                blocked_ext_names=blocked_ext_names,
                blocked_paths=blocked_paths,
            ):
                return "unverified", None
            return ("trusted" if decision else "untrusted"), source
    try:
        settings, _ = _read_json_object(
            agent_dir, "settings.json", allow_empty=True, allow_duplicates=True
        )
    except FileNotFoundError:
        pass
    except PathError as exc:
        if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
            raise
        if for_diagnostics:
            return "unverified", None
    except (ValueError, RecursionError):
        if for_diagnostics:
            return "unverified", None
    else:
        default = settings.get("defaultProjectTrust")
        if default in ("always", "never") and (
            not for_diagnostics
            or not _has_pre_trust_extensions(
                agent_dir,
                blocked_ext_names=blocked_ext_names,
                blocked_paths=blocked_paths,
            )
        ):
            return ("trusted" if default == "always" else "untrusted"), "pi-agent/settings.json"
    if for_diagnostics and source is None:
        return "unverified", None
    return "unknown", source


type _ArgGroup = tuple[str, str | None, tuple[str, ...]]


def _arg_groups(args: Sequence[str], *, allow_empty: bool = False) -> Iterator[_ArgGroup]:
    index = 0
    while index < len(args):
        start = index
        arg = args[index]
        index += 1
        if arg == "--":
            yield arg, None, tuple(args[start:])
            return

        flag, equals, inline = arg.partition("=")
        if (
            flag not in _LAUNCH_VALUE_OPTIONS
            and flag not in _NATIVE_VALUE_OPTIONS
            and flag not in _CONDITIONAL_VALUE_OPTIONS
        ):
            yield arg, None, (arg,)
            continue
        option = _LAUNCH_VALUE_OPTIONS.get(flag, flag)
        value = inline if equals else None
        prefixes = ("-", "@") if flag == "--list-models" else ("-",)
        if equals and flag == "--export" and (inline.startswith("-") or "\0" in inline):
            raise InvalidInputError("invalid Pi export value", code="invalid_arguments")
        if equals and flag == "--list-models" and inline.startswith(prefixes):
            # Pi would interpret this token as an option after splitting the equals form.
            yield arg, None, (arg,)
            continue
        if not equals and index < len(args):
            next_arg = args[index]
            if flag in _CONDITIONAL_VALUE_OPTIONS:
                if not next_arg.startswith(prefixes):
                    value = next_arg
            elif next_arg == "--" and option in ("--cwd", "--profile"):
                raise InvalidInputError(
                    "Pi option requires a value before --", code="invalid_arguments"
                )
            else:
                value = next_arg
            if value is not None:
                index += 1
        if flag in _LAUNCH_VALUE_OPTIONS and (value is None or (not value and not allow_empty)):
            raise InvalidInputError(f"{option} requires a value", code="invalid_arguments")
        if flag in _NATIVE_VALUE_OPTIONS and value is None:
            raise InvalidInputError(f"{option} requires a value", code="invalid_arguments")
        if option == "--use-theme" and (
            value is None or (not value and not allow_empty) or value.startswith("-")
        ):
            raise InvalidInputError("--use-theme requires a theme name", code="invalid_arguments")
        if option == "--tui-mode" and value not in ("regular", "fullscreen"):
            raise InvalidInputError(
                "--tui-mode requires regular or fullscreen", code="invalid_arguments"
            )
        yield option, value, tuple(args[start:index])


def _validate_package_command_args(subcommand: str, rest: Sequence[str]) -> None:
    """Validate pinned Pi 1.10.0 package and config subcommand arguments."""
    if subcommand == "config":
        if "-h" in rest or "--help" in rest:
            return
        for arg in rest:
            if arg in ("-l", "--local", "-a", "--approve", "-na", "--no-approve"):
                continue
            raise InvalidInputError("invalid Pi config command arguments", code="invalid_arguments")
        return

    command = "remove" if subcommand == "uninstall" else subcommand
    help_requested = False
    invalid = False
    self_flag = False
    extensions_flag = False
    models_flag = False
    all_flag = False
    extension_source: str | None = None
    source: str | None = None
    index = 0
    while index < len(rest):
        arg = rest[index]
        index += 1
        if arg in ("-h", "--help"):
            help_requested = True
            continue
        if arg in ("-l", "--local"):
            if command not in ("install", "remove"):
                invalid = True
            continue
        if arg == "--self":
            if command == "update":
                self_flag = True
            else:
                invalid = True
            continue
        if arg == "--extensions":
            if command == "update":
                extensions_flag = True
            else:
                invalid = True
            continue
        if arg == "--models":
            if command == "update":
                models_flag = True
            else:
                invalid = True
            continue
        if arg == "--all":
            if command == "update":
                all_flag = True
            else:
                invalid = True
            continue
        if arg in ("-a", "--approve", "-na", "--no-approve"):
            continue
        if arg == "--force":
            if command != "update":
                invalid = True
            continue
        if arg == "--extension":
            if command != "update":
                invalid = True
                continue
            value = rest[index] if index < len(rest) else ""
            if not value or value.startswith("-"):
                invalid = True
            elif extension_source is not None:
                invalid = True
                index += 1
            else:
                extension_source = value
                index += 1
            continue
        if arg.startswith("-"):
            invalid = True
            continue
        if source is None:
            source = arg
        else:
            invalid = True

    if help_requested:
        return
    if invalid:
        raise InvalidInputError("invalid Pi package command arguments", code="invalid_arguments")
    if command == "update" and (
        (all_flag and (self_flag or extensions_flag or models_flag or extension_source or source))
        or (
            models_flag and (self_flag or extensions_flag or all_flag or extension_source or source)
        )
        or (extension_source and (self_flag or extensions_flag or all_flag or source))
        or (source and source not in ("self", "pi") and (extensions_flag or self_flag or all_flag))
    ):
        raise InvalidInputError("conflicting Pi update command options", code="invalid_arguments")
    if command in ("install", "remove") and not source:
        raise InvalidInputError(
            "Pi package command requires a package source", code="invalid_arguments"
        )


def _parse_auth_command_args(rest: Sequence[str]) -> tuple[_ArgGroup, ...]:
    # Pi handles help before parsing the command, even after a literal --.
    if not rest or rest[0] == "help" or not {"-h", "--help"}.isdisjoint(rest):
        return ()
    command = rest[0]
    if command not in ("check", "print-api-key", "print-bearer-token"):
        raise InvalidInputError("unknown Pi auth command", code="invalid_arguments")

    native_args = []
    args = iter(rest[1:])
    for arg in args:
        if arg in _AUTH_CHECK_SWITCHES:
            if command != "check":
                raise InvalidInputError(
                    "Pi auth check option used with another command", code="invalid_arguments"
                )
        elif arg == "--min-expiry":
            if command != "print-bearer-token" or not _AUTH_MIN_EXPIRY.fullmatch(next(args, "")):
                raise InvalidInputError("invalid Pi auth --min-expiry", code="invalid_arguments")
        else:
            native_args.append(arg)

    selectors: dict[str, _ArgGroup] = {}
    for option, value, raw in _arg_groups(native_args, allow_empty=True):
        if raw[0] in _AUTH_SELECTORS and value is not None:
            selectors[option] = (option, _js_trim(value), raw)
        elif raw == ("--",) or raw[0] in _AUTH_NATIVE_SWITCHES:
            continue
        elif (
            raw[0] not in _AUTH_NATIVE_VALUE_OPTIONS
            or value is None
            or (option == "--thinking" and value not in VALID_PI_THINKING_LEVELS)
        ):
            raise InvalidInputError("invalid Pi auth command arguments", code="invalid_arguments")
    if not any(value for _, value, _ in selectors.values()):
        raise InvalidInputError("Pi auth requires --provider or --model", code="invalid_arguments")
    return tuple(selectors.values())


def _is_truthy_pi_env_flag(value: str | None) -> bool:
    if not value:
        return False
    return value == "1" or value.lower() in ("true", "yes")


def _validate_startup_benchmark(groups: Sequence[_ArgGroup], env: Mapping[str, str]) -> None:
    if not _is_truthy_pi_env_flag(env.get("PI_STARTUP_BENCHMARK")):
        return
    options = {flag: value for flag, value, _ in groups if flag != "--export" or value is not None}
    if (
        "--version" in options
        or "-v" in options
        or options.get("--export")
        or "--help" in options
        or "-h" in options
        or "--list-models" in options
    ):
        return
    mode = None
    for flag, value, _ in groups:
        if flag == "--mode" and value in _VALID_MODES:
            mode = value
    if (
        mode in _NONINTERACTIVE_MODES
        or "--print" in options
        or "-p" in options
        or not _stdio_is_tty()
    ):
        raise InvalidInputError(
            "PI_STARTUP_BENCHMARK only supports interactive mode", code="invalid_arguments"
        )


def _validate_assistant_args(groups: Sequence[_ArgGroup], *, mode_rpc: bool) -> None:
    options = {
        "--name" if flag == "-n" else flag: value
        for flag, value, _ in groups
        # A bare trailing --export leaves an earlier native export value in place.
        if flag != "--export" or value is not None
    }
    # Pi exits for version and export before validating RPC operands or sessions.
    if "--version" in options or "-v" in options or options.get("--export"):
        return

    if mode_rpc and any(
        option.startswith("@") or (option == "--" and any(arg.startswith("@") for arg in raw[1:]))
        for option, _, raw in groups
    ):
        raise InvalidInputError(
            "Pi RPC mode does not accept file operands", code="invalid_arguments"
        )

    for flag in _SESSION_VALUE_OPTIONS:
        if flag in options and options[flag] is None:
            raise InvalidInputError(f"{flag} requires a value", code="invalid_arguments")

    restore_flags = tuple(
        flag
        for flag, present in (
            ("--session", bool(options.get("--session"))),
            ("--continue", "--continue" in options or "-c" in options),
            ("--resume", "--resume" in options or "-r" in options),
        )
        if present
    )
    fork_conflicts = (
        (*restore_flags, "--no-session") if "--no-session" in options else restore_flags
    )
    if options.get("--fork") and fork_conflicts:
        raise InvalidInputError(
            f"--fork cannot be combined with {', '.join(fork_conflicts)}", code="invalid_arguments"
        )
    if (session_id := options.get("--session-id")) is not None:
        if restore_flags:
            raise InvalidInputError(
                f"--session-id cannot be combined with {', '.join(restore_flags)}",
                code="invalid_arguments",
            )
        if _SESSION_ID.fullmatch(session_id) is None:
            raise InvalidInputError(
                "--session-id requires an alphanumeric start and end and only ASCII letters, "
                "digits, dots, underscores, or hyphens",
                code="invalid_arguments",
            )
    if (name := options.get("--name")) is not None and not _js_trim(name):
        raise InvalidInputError("--name requires a non-empty value", code="invalid_arguments")


def _project_trust_override(
    groups: Sequence[_ArgGroup],
) -> Literal["trusted", "untrusted"] | None:
    for flag, _, _ in reversed(groups):
        if flag in _PROJECT_TRUST_FLAGS:
            return "trusted" if _PROJECT_TRUST_FLAGS[flag] else "untrusted"
    return None


def _has_pre_trust_extensions(
    agent_dir: str,
    *,
    blocked_ext_names: Collection[str] = (),
    blocked_paths: Collection[Path] = (),
) -> bool:
    try:
        settings, _ = _read_json_object(
            agent_dir, "settings.json", allow_empty=True, allow_duplicates=True
        )
    except FileNotFoundError:
        settings = {}
    except (PathError, ValueError, RecursionError, OSError) as exc:
        reraise_if_io_error(exc)
        return True
    if any(settings.get(key, []) != [] for key in ("extensions", "packages")):
        return True
    try:
        return bool(
            _extension_entries(
                Path(agent_dir) / "extensions",
                require_verified=True,
                blocked_ext_names=blocked_ext_names,
                blocked_paths=blocked_paths,
            )
        )
    except (ConflictOrDeniedError, RecursionError, OSError) as exc:
        reraise_if_io_error(exc)
        return True


def _stdio_is_tty() -> bool:
    return stream_is_tty(sys.stdin) and stream_is_tty(sys.stdout)


def _effective_project_trust(
    cwd: str,
    agent_dir: str,
    groups: tuple[_ArgGroup, ...],
    *,
    home: str,
    has_injected_extensions: bool = False,
    for_readiness: bool = False,
    blocked_ext_names: Collection[str] = (),
    blocked_paths: Collection[Path] = (),
) -> Literal["trusted", "untrusted", "unresolved"]:
    if override := _project_trust_override(groups):
        return override
    if not _has_trust_requiring_project_resources(cwd, home):
        return "trusted"
    flags = {flag for flag, _, _ in groups}
    if (
        has_injected_extensions
        or any(flag == "--extension" and value is not None for flag, value, _ in groups)
        or (
            flags.isdisjoint(_NO_EXTENSIONS)
            and _has_pre_trust_extensions(
                agent_dir,
                blocked_ext_names=blocked_ext_names,
                blocked_paths=blocked_paths,
            )
        )
    ):
        # A pre-trust extension can override the recorded choice even in non-interactive modes.
        return "unresolved"
    verdict, _ = _observe_trust(
        cwd,
        agent_dir,
        home=home,
        blocked_ext_names=blocked_ext_names,
        blocked_paths=blocked_paths,
    )
    if verdict in ("trusted", "untrusted"):
        return verdict
    if verdict == "unverified":
        return "unresolved"
    last_mode = next(
        (
            value
            for flag, value, _ in reversed(groups)
            if flag == "--mode" and value in _VALID_MODES
        ),
        None,
    )
    has_ui = (
        last_mode not in _NONINTERACTIVE_MODES
        and flags.isdisjoint(("--print", "-p", "--help", "-h", "--list-models"))
        and (for_readiness or _stdio_is_tty())
    )
    return "unresolved" if has_ui else "untrusted"


def _native_settings_layers(
    cwd: str, agent_dir: str, trust: str
) -> tuple[
    dict[str, object],
    list[dict[str, object]],
    tuple[tuple[dict[str, object], ...], ...],
]:
    def read(root: str, path: str) -> dict[str, object]:
        try:
            return _read_json_object(root, path, allow_empty=True, allow_duplicates=True)[0]
        except FileNotFoundError:
            return {}
        except (PathError, ValueError, RecursionError, OSError) as exc:
            reraise_if_io_error(exc)
            raise ConflictOrDeniedError(
                "native Pi defaults could not be verified", code="native_default_denied"
            ) from None

    agent = read(agent_dir, "settings.json")
    if trust == "untrusted":
        return agent, [agent], ((agent,),)
    project = read(cwd, _PROJECT_SETTINGS)
    merged = agent | project
    if trust == "trusted":
        layers = ((agent, project),) if project else ((agent,),)
        return agent, [merged], layers
    if project:
        return agent, [agent, merged], ((agent,), (agent, project))
    return agent, [agent], ((agent,),)


def _native_settings_candidates(
    cwd: str, agent_dir: str, trust: str
) -> tuple[dict[str, object], list[dict[str, object]]]:
    agent, candidates, _ = _native_settings_layers(cwd, agent_dir, trust)
    return agent, candidates


def _has_active_extensions(
    cwd: str,
    agent_dir: str,
    groups: tuple[_ArgGroup, ...],
    trust: str,
    candidates: Sequence[dict[str, object]],
    *,
    unknown_workspace: bool = False,
    blocked_ext_names: Collection[str] = (),
    blocked_paths: Collection[Path] = (),
) -> bool:
    flags = {flag for flag, _, _ in groups}
    if "--extension" in flags:
        return True
    if not flags.isdisjoint(_NO_EXTENSIONS):
        return False
    if unknown_workspace and _project_trust_override(groups) != "untrusted":
        return True

    for settings in candidates:
        extensions = settings.get("extensions", [])
        if (
            settings.get("packages", []) != []
            or not isinstance(extensions, list)
            or any(
                not isinstance(ref, str)
                or len(_js_trim(ref)) <= 1
                or not _js_trim(ref).startswith(("!", "-"))
                for ref in extensions
            )
        ):
            return True

    directories = [Path(agent_dir) / "extensions"]
    if trust != "untrusted":
        directories.append(Path(cwd) / _PROJECT_DIR / "extensions")
    try:
        return any(
            _extension_entries(
                directory,
                require_verified=True,
                blocked_ext_names=blocked_ext_names,
                blocked_paths=blocked_paths,
            )
            for directory in directories
        )
    except (ShebaError, OSError, ValueError, RecursionError) as exc:
        reraise_if_io_error(exc)
        return True


def _native_default_selectors(settings: dict[str, object]) -> tuple[str | None, str | None]:
    provider, model = settings.get("defaultProvider"), settings.get("defaultModel")
    return (
        provider if isinstance(provider, str) and provider else None,
        model if isinstance(model, str) and model else None,
    )


def _pi_model_bindings(
    config: LoadedConfig, provider_id: str | None = None
) -> Iterator[ModelBinding]:
    return (
        binding
        for binding in config.models.values()
        if (not binding.hosts or HostId.PI in binding.hosts)
        and (provider_id is None or binding.provider == _node_lower(provider_id))
    )


def _matching_native_models(
    config: LoadedConfig, provider: str | None, model_id: str | None
) -> Iterator[ModelBinding]:
    if model_id is not None:
        yield from (
            binding
            for binding in _pi_model_bindings(config, provider)
            if model_id in (binding.id, binding.remote_id)
        )


def _split_cli_models(value: str) -> tuple[str, ...]:
    return tuple(_js_trim(entry) for entry in value.split(","))


def _scoped_patterns(settings: dict[str, object], groups: tuple[_ArgGroup, ...]) -> tuple[str, ...]:
    for flag, value, _ in reversed(groups):
        if flag == "--models" and value is not None:
            # Pi passes empty entries through to fuzzy matching.
            return _split_cli_models(value)
    models = settings.get("enabledModels", [])
    if not isinstance(models, list) or any(not isinstance(model, str) for model in models):
        raise ConflictOrDeniedError(
            "native Pi enabledModels must be an array of strings", code="native_default_denied"
        )
    return tuple(dict.fromkeys(models))


type _NativeDefault = tuple[str | None, str | None]
type _ScopedSelection = tuple[str, str | None, str | None]


def _auth_store_state(agent_dir: str) -> _AuthStoreState:
    try:
        with _directory_fd(agent_dir) as dir_fd:
            try:
                info = os.stat("auth.json", dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                # Pi can migrate legacy OAuth credentials on startup.
                os.stat("oauth.json", dir_fd=dir_fd, follow_symlinks=False)
                return "opaque"
    except FileNotFoundError:
        return "absent"
    except (PathError, OSError) as exc:
        reraise_if_io_error(exc)
        return "opaque"
    # Stored credentials can displace configured keys. A regular file smaller
    # than the shortest credential object cannot contain one.
    if stat.S_ISREG(info.st_mode) and info.st_size < len('{"type":"oauth"}'):
        return "too_small"
    return "opaque"


def _include_legacy_pi_api_keys(
    catalogs: tuple[_NativeModelCatalog, ...], agent_settings: Mapping[str, object]
) -> tuple[_NativeModelCatalog, ...]:
    # Pi can also migrate keys from agent settings before model selection.
    api_keys = agent_settings.get("apiKeys")
    if isinstance(api_keys, dict) and any(isinstance(key, str) for key in api_keys.values()):
        return tuple(replace(catalog, auth_store_state="opaque") for catalog in catalogs)
    return catalogs


def _native_model_catalogs(
    cwd: str | None,
    agent_dir: str,
    *,
    include_store: bool = True,
    generated_at: int = PI_BUILTIN_MODEL_DATA_GENERATED_AT,
) -> tuple[_NativeModelCatalog, ...]:
    try:
        agent = _read_model_registry(agent_dir, "models.json")
        project = _read_model_registry(cwd, _PROJECT_MODELS) if cwd is not None else {}
        try:
            overlay, stored_providers, _ = (
                _read_models_store(agent_dir, agent, generated_at=generated_at)
                if include_store
                else ({}, frozenset(), None)
            )
        except (PathError, ValueError, RecursionError, OSError) as exc:
            reraise_if_io_error(exc)
            raise ConflictOrDeniedError(
                "native Pi models-store.json could not be verified", code="native_default_denied"
            ) from None
        # JavaScript enumerates array-index keys in numeric order before other keys.
        non_index = 2**32 - 1
        registry_order = sorted(
            agent,
            key=lambda provider_id: (
                min(int(provider_id), non_index)
                if re.fullmatch(r"0|[1-9][0-9]{0,9}", provider_id)
                else non_index
            ),
        )
        # Pi registers configured Radius aliases with its built-in providers.
        radius_providers = _radius_catalog_providers(agent)
        # Assistant startup can restore the bundled llama.cpp extension's cached models.
        unknown_stored_providers = (
            stored_providers & {_LLAMA_CPP_PROVIDER} if cwd is not None else frozenset()
        )
        provider_order = dict.fromkeys(
            (
                *sorted(bundled_provider_ids() | {"radius"}),
                *(provider_id for provider_id in registry_order if provider_id in radius_providers),
                *registry_order,
                *unknown_stored_providers,
            )
        )
        agent_catalog = {
            provider_id: _compose_offline_models(provider_id, agent.get(provider_id), overlay)
            for provider_id in provider_order
        }
        project_models = {
            provider_id: _compose_route_models(
                provider_id, route, agent_catalog.get(provider_id, ())
            )
            for provider_id, route in project.items()
        }
    except (PathError, ValueError, RecursionError, OSError) as exc:
        reraise_if_io_error(exc)
        raise ConflictOrDeniedError(
            "native Pi models.json could not be verified", code="native_default_denied"
        ) from None

    # Pi loads the agent registry. A project override cannot mask what the agent can select.
    auth_store_state = _auth_store_state(agent_dir)
    catalogs = (
        _NativeModelCatalog(
            agent,
            agent_catalog,
            (radius_providers - stored_providers) | unknown_stored_providers,
            auth_store_state,
        ),
    )
    if project_models:
        merged = agent | {
            provider_id: agent.get(provider_id, {}) | route
            for provider_id, route in project.items()
        }
        catalogs += (
            _NativeModelCatalog(
                merged,
                agent_catalog | project_models,
                (_radius_catalog_providers(merged) - stored_providers) | unknown_stored_providers,
                auth_store_state,
            ),
        )
    return catalogs


_MODEL_GLOB_EXPANSION_LIMIT = 2048
_MODEL_BRACE_RANGE = re.compile(r"(-?[0-9]+)\.\.(-?[0-9]+)(?:\.\.(-?[0-9]+))?")
_MODEL_BRACE_ALPHA_RANGE = re.compile(r"([a-zA-Z])\.\.([a-zA-Z])(?:\.\.(-?[0-9]+))?")


def _unsupported_model_glob() -> ConflictOrDeniedError:
    return ConflictOrDeniedError(
        "unsupported Pi scoped-model glob pattern", code="unsupported_scope_pattern"
    )


def _model_glob_expansion_limit() -> ConflictOrDeniedError:
    return ConflictOrDeniedError(
        "scoped Pi model pattern exceeds safe expansion limit", code="unsupported_scope_pattern"
    )


def _model_brace_sequence(match: re.Match[str], *, alpha: bool) -> Iterator[str]:
    first, last, stride = match.groups()
    start, stop = (ord(first), ord(last)) if alpha else (int(first), int(last))
    step = max(1, abs(int(stride or "1")))
    count = abs(stop - start) // step + 1
    if count > _MODEL_GLOB_EXPANSION_LIMIT:
        raise _model_glob_expansion_limit()
    if max(abs(start), abs(stop), step) >= 2**53:
        raise _unsupported_model_glob()  # JavaScript Number would lose integer precision.
    if start > stop:
        step = -step
    padded = any(re.match(r"-?0[0-9]", part) for part in (first, last, stride or ""))
    width = max(len(first), len(last)) if padded else 0
    for index in range(count):
        value = start + index * step
        yield chr(value).replace("\\", "") if alpha else str(value).zfill(width)


def _expand_model_braces(pattern: str, *, top: bool = True) -> Iterator[str]:
    depth = 0
    commas = []
    has_comma = False
    for token in re.finditer(r"\\.|[{},]", pattern, re.DOTALL):
        char, index = token[0], token.start()
        if char == "{":
            if depth == 0:
                opening = index
            depth += 1
        elif char == "," and depth:
            has_comma = True
            if depth == 1:
                commas.append(index)
        elif char == "}" and depth:
            depth -= 1
            if depth == 0:
                break
    else:
        if depth:
            raise _unsupported_model_glob()
        yield pattern
        return

    prefix, body, tail = pattern[:opening], pattern[opening + 1 : index], pattern[index + 1 :]
    if prefix.endswith("$") or (opening == 0 and not body and top):
        # The pinned brace expander preserves dollar-prefixed braces and leading {}.
        for suffix in _expand_model_braces(tail, top=False):
            yield pattern[: index + 1] + suffix
        return
    sequence = _MODEL_BRACE_RANGE.fullmatch(body)
    alpha_sequence = _MODEL_BRACE_ALPHA_RANGE.fullmatch(body)
    if sequence or alpha_sequence:
        choices = _model_brace_sequence(sequence or alpha_sequence, alpha=sequence is None)
    elif commas:
        limits = [opening, *commas, index]
        choices = (
            expanded
            for start, end in zip(limits, limits[1:], strict=False)
            for expanded in _expand_model_braces(pattern[start + 1 : end], top=False)
        )
    elif has_comma:
        choices = ("{" + item + "}" for item in _expand_model_braces(body, top=False))
    elif re.search(r",(?!,).*\}", tail):
        choices = iter((pattern[opening : index + 1],))
    else:
        yield pattern
        return
    expanded_count = 0
    for choice in choices:
        for suffix in _expand_model_braces(tail, top=False):
            expanded_count += 1
            if expanded_count > _MODEL_GLOB_EXPANSION_LIMIT:
                raise _model_glob_expansion_limit()
            expanded = prefix + choice + suffix
            if expanded or not top or sequence or alpha_sequence:
                yield expanded


# Unicode 17 lowercase mappings that differ from Python 3.12's Unicode 15 tables.
_NODE_LOWER_OVERRIDES = {
    0x1C89: 0x1C8A,
    0xA7CB: 0x0264,
    0xA7CC: 0xA7CD,
    0xA7CE: 0xA7CF,
    0xA7D2: 0xA7D3,
    0xA7D4: 0xA7D5,
    0xA7DA: 0xA7DB,
    0xA7DC: 0x019B,
    **{code: code + 0x20 for code in range(0x10D50, 0x10D66)},
    **{code: code + 0x1B for code in range(0x16EA0, 0x16EB9)},
}
# Changes to cased and case-ignorable characters affect the lowercase form of Σ.
# Substitute characters with the equivalent Python 3.12 sigma context.
_NODE_SIGMA_CONTEXT = {
    **dict.fromkeys(_NODE_LOWER_OVERRIDES.values(), "a"),
    0x0295: " ",
    0x1171E: " ",
    **{
        code: "\u0300"
        for first, last in (
            (0x0897, 0x0897),
            (0x1ACF, 0x1ADD),
            (0x1AE0, 0x1AEB),
            (0xA7F1, 0xA7F1),
            (0x10D4E, 0x10D4E),
            (0x10D69, 0x10D6D),
            (0x10D6F, 0x10D6F),
            (0x10EC5, 0x10EC5),
            (0x10EFA, 0x10EFC),
            (0x113BB, 0x113C0),
            (0x113CE, 0x113CE),
            (0x113D0, 0x113D0),
            (0x113D2, 0x113D2),
            (0x113E1, 0x113E2),
            (0x11B60, 0x11B60),
            (0x11B62, 0x11B64),
            (0x11B66, 0x11B66),
            (0x11DD9, 0x11DD9),
            (0x11F5A, 0x11F5A),
            (0x1611E, 0x16129),
            (0x1612D, 0x1612F),
            (0x16D40, 0x16D42),
            (0x16D6B, 0x16D6C),
            (0x16FF2, 0x16FF3),
            (0x1E5EE, 0x1E5EF),
            (0x1E6E3, 0x1E6E3),
            (0x1E6E6, 0x1E6E6),
            (0x1E6EE, 0x1E6EF),
            (0x1E6F5, 0x1E6F5),
            (0x1E6FF, 0x1E6FF),
        )
        for code in range(first, last + 1)
    },
}
_MODEL_GLOB_UPPER_OVERRIDES = {
    lower: chr(upper) for upper, lower in _NODE_LOWER_OVERRIDES.items() if upper < 0x10000
}


def _node_lower(text: str) -> str:
    if text.isascii():
        return text.lower()
    text = text.translate(_NODE_LOWER_OVERRIDES)
    lowered = text.lower()
    if "Σ" not in text or (context := text.translate(_NODE_SIGMA_CONTEXT)) == text:
        return lowered
    return "".join(
        sigma if char in "σς" else char
        for sigma, char in zip(context.lower(), lowered, strict=True)
    )


def _model_glob_case(text: str) -> str:
    if text.isascii():
        return text.upper()
    chars = []
    for char in text:
        # JavaScript's case-insensitive regex preserves single-character matches
        # and does not fold a non-ASCII character to an ASCII one.
        upper = _MODEL_GLOB_UPPER_OVERRIDES.get(ord(char), char.upper())
        chars.append(upper if len(upper) == 1 and (char.isascii() or not upper.isascii()) else char)
    return "".join(chars)


def _model_glob_units(text: str) -> str:
    # Without the /u flag, JS glob wildcards match UTF-16 code units.
    if text.isascii():
        return text
    return "".join(
        char
        if ord(char) < 0x10000
        else chr(0xD800 + ((ord(char) - 0x10000) >> 10)) + chr(0xDC00 + (ord(char) & 0x3FF))
        for char in text
    )


@dataclass(frozen=True)
class _ModelGlobClass:
    members: frozenset[str]
    negated: bool


@dataclass(frozen=True)
class _ModelGlobSuffix:
    suffix: str
    length: int | None = None


@dataclass(frozen=True)
class _ModelExtglob:
    operator: str
    alternatives: tuple[_ModelGlobSequence, ...] = ()
    source: str = ""
    requires_char: bool = False


type _ModelGlobSequence = tuple[str | _ModelGlobClass | _ModelExtglob, ...]
type _ModelGlobSegment = str | _ModelGlobSequence | _ModelGlobSuffix
_MODEL_GLOB_STAR = _ModelExtglob("*")
_MODEL_GLOB_NONEMPTY_STAR = _ModelExtglob("*", requires_char=True)
_MODEL_GLOB_ANY = _ModelGlobClass(frozenset(), True)
_MODEL_GLOB_SUFFIX = re.compile(r"(\*+|\?+)([^+@!?*\[(]+)")
_MODEL_GLOB_CLASS = re.compile(r"\[([!^]?+)((?:\]|\\.|[^\]\\])(?:\\.|[^\]\\])*)\]", re.DOTALL)
# The pinned parser flattens single-extglob alternatives before applying dot and
# empty-match rules. Some parent operators also inherit the child's empty match.
_MODEL_EXTGLOB_ADOPT = {"!": "@", "?": "?@", "@": "@", "*": "*+?@", "+": "+@"}
_MODEL_EXTGLOB_ADOPT_EMPTY = {"!": "?", "@": "?", "+": "?*"}
_MODEL_EXTGLOB_REPLACE = {"!": {"!": "@"}, "?": {"*": "*", "+": "*"}}


def _model_glob_class(match: re.Match[str]) -> _ModelGlobClass | str:
    negated, body = match.groups()
    if re.search(r"\[[:.=]", body):
        raise _unsupported_model_glob()
    tokens = re.findall(r"\\.|.", body, re.DOTALL)
    members = set()
    index = 0
    while index < len(tokens):
        start = tokens[index][-1]
        if index + 2 < len(tokens) and tokens[index + 1] == "-":
            stop = tokens[index + 2][-1]
            if ord(stop) - ord(start) >= _MODEL_GLOB_EXPANSION_LIMIT:
                raise _unsupported_model_glob()
            members.update(map(chr, range(ord(start), ord(stop) + 1)))
            index += 3
        else:
            members.add(start)
            index += 1
    folded = frozenset(_model_glob_case("".join(members)))
    if not negated and len(members) == 1:
        return next(iter(folded))
    return _ModelGlobClass(folded, bool(negated) and bool(members))


def _negative_model_glob_branch(
    chunks: tuple[_ModelGlobSequence, ...], at_start: bool
) -> _ModelGlobSequence:
    # A bare star copied into a start-to-end assertion consumes at least one unit.
    if at_start and not any(
        isinstance(atom, _ModelExtglob) and atom.source for chunk in chunks for atom in chunk
    ):
        chunks = tuple(
            (_MODEL_GLOB_NONEMPTY_STAR,) if chunk == (_MODEL_GLOB_STAR,) else chunk
            for chunk in chunks
        )
    return tuple(atom for chunk in chunks for atom in chunk)


def _model_extglob(
    operator: str, alternatives: list[_ModelGlobSequence], source: str
) -> _ModelExtglob:
    flattened = []
    for choice in alternatives:
        if len(choice) == 1 and isinstance(child := choice[0], _ModelExtglob) and child.source:
            if child.operator in _MODEL_EXTGLOB_ADOPT[operator]:
                flattened.extend(child.alternatives)
                continue
            if child.operator in _MODEL_EXTGLOB_ADOPT_EMPTY.get(operator, ""):
                flattened.extend((*child.alternatives, ()))
                continue
            if len(alternatives) == 1:
                if operator == "@":
                    return child
                if replacement := _MODEL_EXTGLOB_REPLACE.get(operator, {}).get(child.operator):
                    return _ModelExtglob(replacement, child.alternatives, source)
        flattened.append(choice)
    last = alternatives[-1]
    # In minimatch an empty final alternative (including a nested extglob with no
    # following literal text) renders !() as a non-empty wildcard.
    requires_char = operator == "!" and (
        not last or isinstance(last[-1], _ModelExtglob) and bool(last[-1].source)
    )
    return _ModelExtglob(operator, tuple(flattened), source, requires_char)


@lru_cache(maxsize=2048)
def _model_glob_segment(segment: str) -> _ModelGlobSegment:
    if match := _MODEL_GLOB_SUFFIX.fullmatch(segment):
        wildcard, suffix = match.groups()
        # Minimatch overrides the regex's test method for wildcard-only prefixes
        # followed by a literal suffix. This uses toLowerCase(), which folds K to k.
        length = len(_model_glob_units(segment)) if wildcard.startswith("?") else None
        return _ModelGlobSuffix(_node_lower(suffix), length)
    segment = _model_glob_units(segment)

    def parse(
        index: int, parent: str | None = None, depth: int = 0
    ) -> tuple[_ModelGlobSequence, int]:
        parts = []
        while index < len(segment):
            char = segment[index]
            if parent is not None and char in "|)":
                break
            if char == "\\" and index + 1 < len(segment):
                index += 1
                parts.append(_model_glob_case(segment[index]))
            elif char == "[" and (match := _MODEL_GLOB_CLASS.match(segment, index)):
                parts.append(_model_glob_class(match))
                index = match.end() - 1
            elif char in "?*+@!" and segment[index + 1 : index + 2] == "(":
                adopted = parent is not None and (
                    char in _MODEL_EXTGLOB_ADOPT[parent]
                    or char in _MODEL_EXTGLOB_ADOPT_EMPTY.get(parent, "")
                )
                if depth > 2 and not adopted:
                    raise _unsupported_model_glob()
                start = index
                index += 2
                alternatives = []
                while True:
                    choice, index = parse(index, char, depth + (not adopted))
                    alternatives.append(choice)
                    if index == len(segment):
                        raise _unsupported_model_glob()
                    if segment[index] == ")":
                        break
                    index += 1
                parts.append(_model_extglob(char, alternatives, segment[start : index + 1]))
            elif char == "*":
                if not parts or parts[-1] is not _MODEL_GLOB_STAR:
                    parts.append(_MODEL_GLOB_STAR)
            elif char == "?":
                parts.append(_MODEL_GLOB_ANY)
            else:
                parts.append(_model_glob_case(char))
            index += 1
        return tuple(parts), index

    atoms, _ = parse(0)
    return "".join(atoms) if all(isinstance(atom, str) for atom in atoms) else atoms


def _match_model_glob_segment(text: str, glob: _ModelGlobSegment) -> bool:
    if isinstance(glob, _ModelGlobSuffix):
        if text.startswith(".") or (
            glob.length is not None and len(_model_glob_units(text)) != glob.length
        ):
            return False
        return _node_lower(text).endswith(glob.suffix)
    text = _model_glob_case(_model_glob_units(text))
    if isinstance(glob, str):
        return text == glob
    if len(text) > 1024:
        raise _unsupported_model_glob()
    end = len(text)
    budget = 100_000

    @cache
    def offsets(
        pattern: _ModelGlobSequence,
        start: int,
        at_start: bool,
        at_end: bool,
        following: tuple[_ModelGlobSequence, ...],
        allow_dot: bool = False,
        head: bool = True,
    ) -> frozenset[int]:
        nonlocal budget
        if not pattern:
            return frozenset((start,))
        atom, *rest = pattern
        tail = tuple(rest)
        whole = head and at_start and at_end and not tail
        char = text[start : start + 1]
        dot_blocked = at_start and not allow_dot and char == "."
        next_at_start = False
        if isinstance(atom, str):
            if char != atom:
                return frozenset()
            if head and at_start and start == 0 and text in (".", "..") and atom == ".":
                after_dots = next((part for part in tail if part != "."), None)
                if isinstance(after_dots, _ModelGlobClass) or after_dots in (
                    _MODEL_GLOB_STAR,
                    _MODEL_GLOB_NONEMPTY_STAR,
                ):
                    return frozenset()
            hits = (start + 1,)
        elif isinstance(atom, _ModelGlobClass):
            if not char or (head and dot_blocked) or (char in atom.members) == atom.negated:
                return frozenset()
            hits = (start + 1,)
        elif not atom.source:
            if head and dot_blocked:
                return frozenset()
            hits = range(start + bool(whole or atom.requires_char), end + 1)
        elif atom.operator == "!":
            if dot_blocked or (
                not atom.requires_char
                and any(
                    end
                    in offsets(
                        _negative_model_glob_branch((choice, tail, *following), at_start),
                        start,
                        at_start,
                        True,
                        (),
                        allow_dot,
                    )
                    for choice in atom.alternatives
                )
            ):
                return frozenset()
            hits = range(start + atom.requires_char, end + 1)
            next_at_start = at_start
        else:
            choices = tuple(choice for choice in atom.alternatives if choice or not whole)
            if not choices:
                literal = _model_glob_case(atom.source)
                if not text.startswith(literal, start):
                    return frozenset()
                hits = (start + len(literal),)
            else:
                hits = {
                    hit
                    for choice in choices
                    for hit in offsets(
                        choice, start, at_start, at_end and not tail, (tail, *following), allow_dot
                    )
                }
                if atom.operator in ("*", "+"):
                    # Repeated alternatives may match a dot after the first iteration.
                    pending = list(hits)
                    while pending:
                        pos = pending.pop()
                        for choice in choices:
                            new = (
                                offsets(
                                    choice,
                                    pos,
                                    at_start,
                                    at_end and not tail,
                                    (tail, *following),
                                    True,
                                )
                                - hits
                            )
                            hits.update(new)
                            pending.extend(new)
                if atom.operator in ("*", "?"):
                    hits.add(start)
        budget -= 1 + len(hits)
        if budget < 0:
            raise _unsupported_model_glob()
        if not tail:
            return frozenset(hits)
        return frozenset(
            hit
            for pos in hits
            for hit in offsets(tail, pos, next_at_start, at_end, following, allow_dot, False)
        )

    return end in offsets(glob, 0, True, True, ())


@lru_cache(maxsize=16)
def _model_glob_patterns(
    pattern: str,
) -> tuple[bool, tuple[tuple[_ModelGlobSegment | None, ...], ...]]:
    if len(pattern) > 512:
        raise _unsupported_model_glob()
    unnegated = pattern.lstrip("!")
    negated = (len(pattern) - len(unnegated)) % 2 == 1
    variants = {}
    size = 0
    try:
        for count, expanded in enumerate(_expand_model_braces(unnegated), 1):
            size += len(expanded)
            if count > _MODEL_GLOB_EXPANSION_LIMIT or size > 262_144:
                raise _model_glob_expansion_limit()
            if expanded in variants:
                continue
            segments = []
            for segment in re.split(r"/+", expanded):
                compiled = None if segment == "**" else _model_glob_segment(segment)
                if segment == "**" and segments and segments[-1][0] == "**":
                    continue
                if segment == ".." and segments and segments[-1][0] not in ("", ".", "..", "**"):
                    segments.pop()
                else:
                    segments.append((segment, compiled))
            variants[expanded] = tuple(compiled for _, compiled in segments) or ("",)
        if unnegated != pattern and unnegated.startswith("("):
            # A leading ! is pattern negation even before a parenthesis. Still
            # reject malformed extglob syntax at this position.
            _model_glob_segment("!" + unnegated.split("/", 1)[0])
    except (RecursionError, ValueError):
        raise _unsupported_model_glob() from None
    return negated, tuple(variants.values())


def _minimatch(text: str, pattern: str) -> bool:
    if pattern.startswith("#"):
        return False
    if not pattern:
        return not text
    parts = tuple(re.split(r"/+", text))
    negated, variants = _model_glob_patterns(pattern)

    def match_parts(path: tuple[str, ...], glob: tuple[_ModelGlobSegment | None, ...]) -> bool:
        return (
            len(path) >= len(glob)
            and path[len(glob) :] in ((), ("",))
            and all(
                _match_model_glob_segment(part, segment)
                for part, segment in zip(path, glob, strict=False)
            )
        )

    def matches(glob: tuple[_ModelGlobSegment | None, ...]) -> bool:
        if None not in glob:
            return match_parts(parts, glob)

        first = glob.index(None)
        last = len(glob) - 1 - glob[::-1].index(None)
        if not match_parts(parts[:first], glob[:first]):
            return False
        # Minimatch anchors the tail after the last globstar. It tries removing a
        # trailing slash only if the literal tail has no match at the end.
        tail = glob[last + 1 :]
        tail_start = len(parts) - len(tail)
        if tail_start < first:
            return False
        if tail and not match_parts(parts[tail_start:], tail):
            tail_start -= 1
            if tail_start < first or parts[-1] != "" or not match_parts(parts[tail_start:], tail):
                return False
        if first == last:
            return (first < len(parts)) and all(
                not part.startswith(".") for part in parts[first:tail_start]
            )

        @cache
        def match_at(index: int, pos: int) -> bool:
            if pos == last:
                # The pinned matcher checks through the anchored tail after it
                # has matched the sections between globstars.
                return index < len(parts) and all(
                    not part.startswith(".") for part in parts[index:]
                )
            segment = glob[pos]
            if segment is None:
                return match_at(index, pos + 1) or (
                    index < tail_start
                    and not parts[index].startswith(".")
                    and match_at(index + 1, pos)
                )
            return (
                index < tail_start
                and _match_model_glob_segment(parts[index], segment)
                and match_at(index + 1, pos + 1)
            )

        return match_at(first, first)

    try:
        return any(map(matches, variants)) != negated
    except RecursionError:
        raise _unsupported_model_glob() from None


def _models_by_provider(models: Iterable[_CatalogModel]) -> _ModelCatalog:
    grouped: _ModelCatalog = {}
    for model in models:
        grouped.setdefault(model.provider, []).append(model)
    return grouped


def _scoped_fuzzy_models(
    models: Sequence[_CatalogModel],
    pattern: str,
    guaranteed_providers: frozenset[str],
    *,
    verified_english: bool,
) -> tuple[list[_CatalogModel], bool]:
    matches = _fuzzy_models(models, pattern)
    guaranteed = [model for model in matches if model.provider in guaranteed_providers]
    if guaranteed:
        winners = _fuzzy_floor_matches(matches, guaranteed, verified_english=verified_english)
        # Pi checks for cross-provider ID ambiguity against the entire pool
        # after ranking, so a model with the winning ID can tie at another rank.
        winning_ids = {model.id for model in winners}
        return [model for model in matches if model.id in winning_ids], True

    # The only authenticated provider may be any of these, but its models are
    # authenticated together. Only its best contenders can win the fuzzy match.
    winners = []
    for provider_id, provider_models in _models_by_provider(matches).items():
        if provider_id in _CREDENTIAL_FILTERED_PROVIDERS:
            winners.extend(provider_models)
            continue
        winners.extend(
            _fuzzy_floor_matches(
                provider_models, provider_models, verified_english=verified_english
            )
        )
    winning_ids = {model.id for model in winners}
    return [model for model in matches if model.id in winning_ids], False


def _scoped_pattern_models(
    pattern: str,
    full_models: Sequence[_CatalogModel],
    guaranteed_providers: frozenset[str],
    *,
    glob: bool,
    verified_english: bool,
) -> list[_CatalogModel]:
    return _scoped_pattern_matches(
        pattern, full_models, guaranteed_providers, glob=glob, verified_english=verified_english
    )[0]


def _reachable_exact_models(
    models: Sequence[_CatalogModel], pattern: str, guaranteed_providers: frozenset[str]
) -> tuple[list[_CatalogModel], bool]:
    exact = []
    while matches := _exact_models(models, pattern):
        exact_by_provider = _models_by_provider(matches)
        # Pi keeps all exact candidates when several providers are available.
        # A single provider resolves to its first match, unless an OAuth filter
        # can remove that match independently of the other models.
        if (
            len(exact_by_provider) == 1
            and matches[0].provider not in _CREDENTIAL_FILTERED_PROVIDERS
        ):
            exact.append(matches[0])
        else:
            exact.extend(matches)
        if guaranteed_providers.intersection(exact_by_provider):
            return exact, True
        if "/" not in pattern:
            break
        # If all providers at this tier lack auth, Pi can interpret the whole
        # reference as a bare ID containing slashes.
        matched = set(matches)
        removed_providers = exact_by_provider.keys() - _CREDENTIAL_FILTERED_PROVIDERS
        models = [
            model
            for model in models
            if model.provider not in removed_providers and model not in matched
        ]
    return exact, False


def _scoped_reference_models(
    models: Sequence[_CatalogModel],
    pattern: str,
    guaranteed_providers: frozenset[str],
    *,
    verified_english: bool,
) -> tuple[list[_CatalogModel], bool]:
    # Pi prefers a named provider's literal or fuzzy match over a raw ID on
    # another provider. The longest available provider prefix takes precedence.
    pattern = _js_trim(pattern)
    reference = _node_lower(pattern)
    reachable: dict[_CatalogModel, None] = {}
    by_provider = _models_by_provider(models)
    prefixes = [
        (provider, _js_trim(pattern[index + 1 :]))
        for index, char in enumerate(pattern)
        if char == "/" and _js_trim(pattern[index + 1 :])
        for provider in by_provider
        if _node_lower(_js_trim(provider)) == _node_lower(_js_trim(pattern[:index]))
    ]
    unresolved_prefix = False
    for provider, model_text in sorted(prefixes, key=lambda pair: len(pair[0]), reverse=True):
        provider_models = by_provider[provider]
        named = _first_literal_model_matches(provider_models, model_text, pattern)
        filtered = provider in _CREDENTIAL_FILTERED_PROVIDERS
        if filtered or not named:
            fuzzy = _fuzzy_models(provider_models, model_text)
            if filtered:
                named.extend(fuzzy)
            else:
                named = _fuzzy_floor_matches(fuzzy, fuzzy, verified_english=verified_english)
        else:
            named = named[:1]
        reachable.update(dict.fromkeys(named))
        if provider in guaranteed_providers:
            if named and not unresolved_prefix:
                return list(reachable), True
            break
        # An optional longer prefix can be present without a named match.
        # In that case Pi can still reach the raw or catalog-wide fuzzy match.
        if not named or (filtered and set(provider_models).difference(named)):
            unresolved_prefix = True

    raw = [model for model in models if _node_lower(model.id) == reference]
    raw_by_provider = _models_by_provider(raw)
    if len(raw_by_provider) == 1 and raw[0].provider not in _CREDENTIAL_FILTERED_PROVIDERS:
        raw = raw[:1]
    reachable.update(dict.fromkeys(raw))
    return list(reachable), bool(guaranteed_providers.intersection(raw_by_provider))


def _scoped_pattern_matches(
    pattern: str,
    full_models: Sequence[_CatalogModel],
    guaranteed_providers: frozenset[str],
    *,
    glob: bool,
    verified_english: bool,
) -> tuple[list[_CatalogModel], bool]:
    if glob:
        pattern = _scoped_glob_body(pattern)
        exact, always_exact = _reachable_exact_models(full_models, pattern, guaranteed_providers)
        if always_exact:
            return exact, True
        matches = [
            model
            for model in full_models
            if _minimatch(f"{model.provider}/{model.id}", pattern) or _minimatch(model.id, pattern)
        ]
        return list(dict.fromkeys((*exact, *matches))), any(
            model.provider in guaranteed_providers for model in matches
        )

    reachable: dict[_CatalogModel, None] = {}
    while True:
        references, always_resolves = _scoped_reference_models(
            full_models, pattern, guaranteed_providers, verified_english=verified_english
        )
        reachable.update(dict.fromkeys(references))
        if always_resolves:
            return list(reachable), True
        fuzzy, guaranteed_fuzzy = _scoped_fuzzy_models(
            full_models, pattern, guaranteed_providers, verified_english=verified_english
        )
        reachable.update(dict.fromkeys(fuzzy))
        if guaranteed_fuzzy:
            return list(reachable), True
        pattern, colon, _ = pattern.rpartition(":")
        if not colon:
            return list(reachable), False


def _scoped_glob_body(pattern: str) -> str:
    prefix, colon, suffix = pattern.rpartition(":")
    return prefix if colon and suffix in VALID_PI_THINKING_LEVELS else pattern


def _unknown_model_selectors(
    config: LoadedConfig, provider_id: str, *, glob_pattern: str | None = None
) -> Iterator[_ScopedSelection]:
    yield provider_id, None, None
    for binding in _pi_model_bindings(config, provider_id):
        if glob_pattern is None or any(
            _minimatch(model_ref, glob_pattern)
            for model_id in (binding.id, binding.remote_id or binding.id)
            for model_ref in (model_id, f"{provider_id}/{model_id}")
        ):
            yield provider_id, binding.id, None


def _extension_reachable_selectors(
    config: LoadedConfig, *, glob_pattern: str | None = None
) -> Iterator[_ScopedSelection]:
    for binding in _pi_model_bindings(config):
        if glob_pattern is None or any(
            _minimatch(model_ref, glob_pattern)
            for model_id in (binding.id, binding.remote_id or binding.id)
            for model_ref in (model_id, f"{binding.provider}/{model_id}")
        ):
            yield binding.provider, binding.id, None
    # Extensions can register arbitrary providers and model IDs before host checks.
    for provider_id in config.providers:
        yield provider_id, None, None


def _scoped_model_selectors(
    config: LoadedConfig,
    layer: _NativeModelCatalog,
    patterns: tuple[str, ...],
    guaranteed_providers: frozenset[str],
    *,
    unavailable_providers: frozenset[str],
    verified_english: bool,
    check_unlisted_models: bool,
    has_active_extensions: bool = False,
) -> tuple[tuple[_ScopedSelection, ...], bool]:
    """Return policy selectors and whether a native scoped match is guaranteed."""
    if not patterns:
        return (), False

    available = [
        model
        for provider_id, models in layer.models.items()
        if provider_id not in unavailable_providers
        for model in models
    ]
    native_ids = {(_node_lower(model.provider), model.id) for model in available}
    radius_providers = _radius_catalog_providers(layer.routes)
    known_radius_providers = radius_providers - layer.unknown_model_providers
    bindings = {}
    for binding in _pi_model_bindings(config):
        if (
            binding.provider in unavailable_providers
            or binding.provider in bundled_provider_ids()
            or binding.provider in known_radius_providers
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

    route_ids = {_node_lower(provider_id): provider_id for provider_id in config.providers}
    unknown_model_providers = [
        provider_id
        for provider_id in layer.unknown_model_providers
        if _node_lower(provider_id) in route_ids and provider_id not in unavailable_providers
    ]
    unknown_provider_ids = {
        _node_lower(provider_id) for provider_id in layer.unknown_model_providers
    }
    unknown_provider_prefixes = tuple(f"{provider_id}/" for provider_id in unknown_provider_ids)
    selections: dict[_ScopedSelection, None] = {}
    guaranteed_match = False
    for pattern in patterns:
        glob = any(char in pattern for char in "*?[")
        matches, confirmed_match = _scoped_pattern_matches(
            pattern, available, guaranteed_providers, glob=glob, verified_english=verified_english
        )
        guaranteed_match |= confirmed_match
        # Sheba bindings can describe custom models absent from the static registry. Keep
        # their aliases available for policy checks without displacing Pi's native winner.
        if check_unlisted_models and (glob or not matches):
            matches.extend(
                _scoped_pattern_models(
                    pattern,
                    declared_models,
                    frozenset(),
                    glob=glob,
                    verified_english=verified_english,
                )
            )
        for model in matches:
            if _node_lower(model.provider) in route_ids:
                endpoint_model = bindings.get((_node_lower(model.provider), model.id), model.id)
                selections[model.provider, model.id, endpoint_model] = None
        prefix, slash, _ = pattern.partition("/")
        prefix = _node_lower(_js_trim(prefix))
        if (
            check_unlisted_models
            and slash
            and (provider_id := route_ids.get(prefix)) is not None
            and provider_id not in unavailable_providers
            and provider_id not in radius_providers
            and not any(_node_lower(model.provider) == prefix for model in matches)
        ):
            selections[provider_id, None, None] = None
        body = _scoped_glob_body(pattern) if glob else pattern
        if has_active_extensions:
            selections.update(
                dict.fromkeys(
                    _extension_reachable_selectors(config, glob_pattern=body if glob else None)
                )
            )
        if not unknown_model_providers:
            continue
        # An unverified catalog can match via a slash-containing ID or a
        # display name unless a guaranteed qualified exact match takes precedence.
        trimmed_body = _js_trim(body)
        reference = _node_lower(trimmed_body)
        tier2_provider, tier2_slash, tier2_model = trimmed_body.partition("/")
        tier2_provider = _node_lower(_js_trim(tier2_provider))
        tier2_model = _node_lower(_js_trim(tier2_model))
        if (
            (exact := _exact_model(available, body)) is not None
            and exact.provider in guaranteed_providers
            and not reference.startswith(unknown_provider_prefixes)
            and (
                reference == _node_lower(f"{exact.provider}/{exact.id}")
                or (
                    tier2_slash
                    and tier2_provider == _node_lower(exact.provider)
                    and tier2_model == _node_lower(exact.id)
                    and tier2_provider not in unknown_provider_ids
                )
            )
        ):
            continue
        for provider_id in unknown_model_providers:
            selections.update(
                dict.fromkeys(
                    _unknown_model_selectors(
                        config, provider_id, glob_pattern=body if glob else None
                    )
                )
            )
    return tuple(selections), guaranteed_match and not has_active_extensions


def _guaranteed_pi_model_auth(
    catalog: _NativeModelCatalog,
    guaranteed_auth: frozenset[str],
    *,
    builtin_auth_verified: bool,
) -> frozenset[str]:
    # Without a store entry, the Radius models in the agent catalog come from
    # models.json. Pinned Pi retains those definitions during offline refresh.
    if builtin_auth_verified:
        return guaranteed_auth
    return guaranteed_auth - catalog.unknown_model_providers


def _usable_saved_default(
    catalog: _ModelCatalog,
    guaranteed_providers: frozenset[str],
    provider_id: str | None,
    model_id: str | None,
) -> bool:
    if provider_id is None or provider_id not in guaranteed_providers or model_id is None:
        return False
    return any(model.id == model_id for model in catalog.get(provider_id, ()))


def _native_readiness_selections(
    candidates: Sequence[dict[str, object]],
    catalog: _NativeModelCatalog,
    env: Mapping[str, str],
    groups: tuple[_ArgGroup, ...],
    *,
    possible_external_auth: frozenset[str],
    builtin_auth_verified: bool,
    has_active_extensions: bool,
    inherit_defaults: bool = True,
) -> Iterator[tuple[str, str | None, bool]]:
    guaranteed_auth = _guaranteed_pi_auth_providers(
        catalog, env, has_active_extensions=has_active_extensions
    )
    unavailable_providers = _unavailable_pi_auth_providers(
        catalog,
        env,
        guaranteed_auth,
        possible_external_auth,
        builtin_auth_verified=builtin_auth_verified,
        has_active_extensions=has_active_extensions,
    )
    guaranteed_model_auth = _guaranteed_pi_model_auth(
        catalog, guaranteed_auth, builtin_auth_verified=builtin_auth_verified
    )
    available_auth = guaranteed_model_auth - _CREDENTIAL_FILTERED_PROVIDERS
    models = [
        model
        for provider_id, entries in catalog.models.items()
        if provider_id not in unavailable_providers
        for model in entries
    ]
    verified_english = _is_verified_english_locale(env)
    fallback_reachable = False
    for settings in candidates:
        guaranteed_scope = False
        for pattern in _scoped_patterns(settings, groups):
            matches, guaranteed = _scoped_pattern_matches(
                pattern,
                models,
                available_auth,
                glob=any(char in pattern for char in "*?["),
                verified_english=verified_english,
            )
            guaranteed_scope |= guaranteed
            yield from ((model.provider, model.id, True) for model in matches)
        if not inherit_defaults or (guaranteed_scope and not has_active_extensions):
            continue
        provider_id, model_id = _native_default_selectors(settings)
        if (
            provider_id is not None
            and provider_id not in unavailable_providers
            and model_id is not None
            and (
                has_active_extensions
                or provider_id in catalog.unknown_model_providers
                or any(model.id == model_id for model in catalog.models.get(provider_id, ()))
            )
        ):
            yield provider_id, model_id, True
        fallback_reachable |= not _usable_saved_default(
            catalog.models,
            guaranteed_model_auth,
            provider_id,
            model_id,
        )

    if not fallback_reachable:
        return
    can_cut_off_fallback = not (has_active_extensions or catalog.auth_store_may_override)
    # An opaque store or active extension can provide auth for any provider.
    fallback_auth = (
        frozenset(catalog.models)
        if not can_cut_off_fallback
        else (guaranteed_auth | possible_external_auth) - unavailable_providers
    )
    # Pi tries predefined defaults before the first available model in catalog order.
    providers_with_defaults = set()
    for provider_id, model_id in _DEFAULT_MODEL_PER_PROVIDER.items():
        if not _usable_saved_default(catalog.models, fallback_auth, provider_id, model_id):
            continue
        if provider_id not in _CREDENTIAL_FILTERED_PROVIDERS:
            providers_with_defaults.add(provider_id)
        yield provider_id, model_id, False
        if can_cut_off_fallback and provider_id in available_auth:
            return
    for provider_id, entries in catalog.models.items():
        if provider_id not in fallback_auth or provider_id in providers_with_defaults:
            continue
        if catalog.auth_store_may_override and provider_id in catalog.unknown_model_providers:
            # Radius OAuth or the bundled llama.cpp extension can supply more models.
            yield provider_id, None, False
        fallback = entries if provider_id in _CREDENTIAL_FILTERED_PROVIDERS else entries[:1]
        yield from ((model.provider, model.id, False) for model in fallback)
        if can_cut_off_fallback and entries and provider_id in available_auth:
            return


def _pi_daily_injected_env(plan: PiDailyPlan | None) -> dict[str, str]:
    updates: dict[str, str] = {}
    if plan is not None:
        if plan.footer_planned:
            updates[PI_FOOTER_NERD_FONT_ENV] = "1" if plan.footer_nerd_font else "0"
        if plan.guardrails_state is not None and plan.guardrails_state.planned:
            updates.update(GUARDRAILS_FORCED_LOADER_ENV)
    return updates


def _native_injected_env_conflicts(
    catalog: _NativeModelCatalog,
    plan: _PiAssistantPlan,
    startup_env: Mapping[str, str],
    injected_env: Mapping[str, str],
    *,
    provider: ProviderRoute | None,
    model_id: str | None,
    possible_external_auth: frozenset[str],
    can_restore_session_model: bool,
) -> frozenset[str]:
    """Find forced Daily variables referenced by credentials the launch can use."""
    if not injected_env:
        return frozenset()
    keys = frozenset(injected_env)

    def references_injected_env(route: dict[str, object]) -> bool:
        if not keys.isdisjoint(_pi_route_env_names(route, None, include_headers=True)):
            return True
        # Check model definitions and overrides for candidates. The final check
        # below applies Pi's precedence rules to the models the launch can use.
        overrides = route.get("modelOverrides")
        model_overrides = overrides.values() if isinstance(overrides, dict) else ()
        return any(
            name in keys
            for model in (*_route_models(route), *model_overrides)
            if isinstance(headers := model.get("headers"), dict)
            for value in headers.values()
            for name in _pi_config_value_env_names(value)
        )

    referenced_routes = {
        provider_id: route
        for provider_id, route in catalog.routes.items()
        if references_injected_env(route)
    }
    if not referenced_routes:
        return frozenset()

    guardrails_planned = not keys.isdisjoint(GUARDRAILS_FORCED_LOADER_ENV_KEYS)
    loader_scrub = guardrails_scrub_env_keys(startup_env) if guardrails_planned else ()
    handoff_env = {name: value for name, value in startup_env.items() if name not in loader_scrub}
    handoff_env.update(injected_env)
    # The Daily footer does not register models. Qualified Guardrails also
    # prevents native extensions that could change model selection.
    selected = {
        (provider_id, selected_model)
        for provider_id, selected_model, _ in _native_readiness_selections(
            plan.candidates,
            catalog,
            handoff_env,
            plan.groups,
            possible_external_auth=possible_external_auth,
            builtin_auth_verified=not catalog.auth_store_may_override,
            has_active_extensions=plan.has_native_extensions and not guardrails_planned,
            inherit_defaults=model_id is None,
        )
    }
    if can_restore_session_model and model_id is None:
        # A resumed session can select any exact model in the agent catalog.
        # Check the registry without opening the session to identify its model.
        for provider_id, route in referenced_routes.items():
            selected.update(
                (provider_id, model.id) for model in catalog.models.get(provider_id, ())
            )
            if provider_id in catalog.unknown_model_providers:
                selected.add((provider_id, None))
                if isinstance(overrides := route.get("modelOverrides"), dict):
                    selected.update((provider_id, model_id) for model_id in overrides)
    if provider is not None:
        verified_english = _is_verified_english_locale(handoff_env)
        for provider_id in _matching_pi_provider_ids(provider.id, referenced_routes):
            models = catalog.models.get(provider_id, ())
            winners = (
                _cli_model_contenders(
                    provider_id, model_id, models, verified_english=verified_english
                )
                if model_id is not None
                else []
            )
            if not winners and models:
                # Pi can construct a custom model ID with the default model as its base.
                default_id = _DEFAULT_MODEL_PER_PROVIDER.get(provider_id)
                winners = [next((model for model in models if model.id == default_id), models[0])]
            selected.update((provider_id, model.id) for model in winners)
            selected.add((provider_id, None))

    return keys.intersection(
        name
        for provider_id, selected_model in selected
        if (route := referenced_routes.get(provider_id)) is not None
        for name in _pi_route_env_names(route, selected_model, include_headers=True)
    )


def _missing_pi_key_models(
    candidates: Sequence[dict[str, object]],
    catalog: _NativeModelCatalog,
    env: Mapping[str, str],
    groups: tuple[_ArgGroup, ...],
) -> tuple[tuple[_CatalogModel, bool], ...]:
    models = [model for entries in catalog.models.values() for model in entries]
    fallback = [
        entries[0]
        for provider_id, entries in catalog.models.items()
        if entries and provider_id in catalog.routes
    ]
    verified_english = _is_verified_english_locale(env)
    possible: dict[_CatalogModel, bool] = {}
    for settings in candidates:
        scoped = [
            model
            for pattern in _scoped_patterns(settings, groups)
            for model in _scoped_pattern_models(
                pattern,
                models,
                frozenset(),
                glob=any(char in pattern for char in "*?["),
                verified_english=verified_english,
            )
        ]
        required = bool(scoped)
        if not scoped:
            if len(fallback) != 1 or fallback[0].provider in PI_PROVIDER_ENV_AUTH_GROUPS:
                return ()
            scoped = fallback
        for model in scoped:
            possible[model] = possible.get(model, False) or required
    providers = {model.provider for model in possible}
    if len(providers) != 1:
        return ()
    provider_id = next(iter(providers))
    key = catalog.routes.get(provider_id, {}).get("apiKey")
    if not isinstance(key, str):
        return ()
    if any(
        not is_host_env_value_usable(HostId.PI, env.get(name))
        for name in _pi_config_value_env_names(key)
    ):
        return tuple(possible.items())
    return ()


def _restorable_session_selectors(
    config: LoadedConfig,
    catalogs: tuple[_NativeModelCatalog, ...],
    *,
    has_active_extensions: bool = False,
) -> Iterator[_ScopedSelection]:
    # Pi can restore any exact entry, including those registered by extensions.
    # Derive the possible bindings without reading session files.
    native_ids = {
        (_node_lower(provider_id), model.id)
        for catalog in catalogs
        for provider_id, models in catalog.models.items()
        if _node_lower(provider_id) in config.providers
        for model in models
    }
    unknown_model_providers = {
        _node_lower(provider_id)
        for catalog in catalogs
        for provider_id in catalog.unknown_model_providers
    }
    for binding in _pi_model_bindings(config):
        endpoint_model = binding.remote_id or binding.id
        unknown_endpoint = has_active_extensions or binding.provider in unknown_model_providers
        if (
            unknown_endpoint
            or (binding.provider, binding.id) in native_ids
            or (binding.provider, endpoint_model) in native_ids
        ):
            _require_public_session_bindings(binding)
            yield binding.provider, binding.id, None if unknown_endpoint else endpoint_model
    providers = {provider_id for provider_id, _ in native_ids} | unknown_model_providers
    for provider_id, route in config.providers.items():
        if has_active_extensions or provider_id in providers:
            _require_public_session_bindings(route)
            yield provider_id, None, None


def _native_model_selections(
    config: LoadedConfig | None,
    candidates: Sequence[dict[str, object]],
    catalogs: tuple[_NativeModelCatalog, ...],
    env: Mapping[str, str],
    *,
    groups: tuple[_ArgGroup, ...],
    inherit_defaults: bool,
    possible_external_auth: frozenset[str],
    static_registry_verified: bool,
    builtin_auth_verified: bool,
    can_restore_session: bool = False,
    has_active_extensions: bool = False,
) -> tuple[tuple[_NativeDefault, ...], tuple[_ScopedSelection, ...]]:
    # Stored OAuth can filter Copilot models even with a models.json API key or
    # an ambient token. Those keys only guarantee auth, not catalog membership.
    guaranteed_provider_auth = _guaranteed_pi_auth_providers(
        catalogs[0], env, has_active_extensions=has_active_extensions
    )
    # Explicit scopes still require policy checks on the caller's requested models.
    has_cli_scope = any(option == "--models" and value is not None for option, value, _ in groups)
    verified_english = _is_verified_english_locale(env)
    defaults: dict[_NativeDefault, None] = {}
    selections: dict[_ScopedSelection, None] = {}
    if config is not None and inherit_defaults:
        if can_restore_session:
            selections.update(
                dict.fromkeys(
                    _restorable_session_selectors(
                        config, catalogs, has_active_extensions=has_active_extensions
                    )
                )
            )
        elif has_active_extensions:
            # An extension can make fallback reachable even with a usable static saved default.
            selections.update(dict.fromkeys(_extension_reachable_selectors(config)))
    for settings in candidates:
        patterns = _scoped_patterns(settings, groups)
        for pattern in patterns:
            if any(char in pattern for char in "*?[") and not pattern.startswith("#"):
                _model_glob_patterns(_scoped_glob_body(pattern))
        if config is None:
            continue
        for layer in catalogs:
            catalog = layer.models
            unknown_model_providers = layer.unknown_model_providers
            guaranteed_model_auth = _guaranteed_pi_model_auth(
                layer,
                guaranteed_provider_auth,
                builtin_auth_verified=builtin_auth_verified and layer is catalogs[0],
            )
            guaranteed_available = guaranteed_model_auth - _CREDENTIAL_FILTERED_PROVIDERS
            unavailable_providers = _unavailable_pi_auth_providers(
                layer,
                env,
                guaranteed_provider_auth
                if layer is catalogs[0]
                else _guaranteed_pi_auth_providers(
                    layer, env, has_active_extensions=has_active_extensions
                ),
                possible_external_auth,
                builtin_auth_verified=builtin_auth_verified,
                has_active_extensions=has_active_extensions,
            )
            scoped, guaranteed_match = _scoped_model_selectors(
                config,
                layer,
                patterns,
                guaranteed_available,
                unavailable_providers=frozenset() if has_cli_scope else unavailable_providers,
                verified_english=verified_english,
                check_unlisted_models=has_cli_scope or not static_registry_verified,
                has_active_extensions=has_active_extensions,
            )
            selections.update(dict.fromkeys(scoped))
            if not inherit_defaults or (guaranteed_match and not can_restore_session):
                continue
            saved = _native_default_selectors(settings)
            saved_provider, saved_model = saved
            known_radius_providers = (
                _radius_catalog_providers(layer.routes) - unknown_model_providers
            )
            # Pinned Pi requires a complete pair and an exact catalog match regardless of auth.
            # Unverified catalogs may supply models outside the static registry.
            saved_default_unselectable = (static_registry_verified and None in saved) or (
                static_registry_verified
                and saved_provider not in unknown_model_providers
                and not any(model.id == saved_model for model in catalog.get(saved_provider, ()))
            )
            if (
                not saved_default_unselectable
                and saved_provider not in unavailable_providers
                and (saved_provider not in known_radius_providers or catalog.get(saved_provider))
            ):
                defaults[saved] = None
            guaranteed_saved = guaranteed_model_auth - unavailable_providers
            if _usable_saved_default(catalog, guaranteed_saved, *saved):
                if (
                    saved_provider in unknown_model_providers
                    and _node_lower(saved_provider) in config.providers
                ):
                    selections.update(
                        dict.fromkeys(_unknown_model_selectors(config, saved_provider))
                    )
                continue
            can_cut_off_fallback = not (has_active_extensions or layer.auth_store_may_override)
            # Pi tries its known default models in order before any other model.
            providers_with_defaults = set()
            for provider_id, model_id in _DEFAULT_MODEL_PER_PROVIDER.items():
                if provider_id in unavailable_providers:
                    continue
                has_default = any(model.id == model_id for model in catalog.get(provider_id, ()))
                if provider_id in unknown_model_providers:
                    if _node_lower(provider_id) in config.providers:
                        selections.update(
                            dict.fromkeys(_unknown_model_selectors(config, provider_id))
                        )
                elif has_default:
                    if provider_id not in _CREDENTIAL_FILTERED_PROVIDERS:
                        providers_with_defaults.add(provider_id)
                    if _node_lower(provider_id) in config.providers:
                        selections[provider_id, model_id, model_id] = None
                if has_default and can_cut_off_fallback and provider_id in guaranteed_available:
                    break
            else:
                # Pi's catalog order comes from the agent registry.
                ordered_catalog = layer is catalogs[0] and can_cut_off_fallback
                for provider_id, models in catalog.items():
                    if (
                        provider_id in providers_with_defaults
                        or provider_id in unavailable_providers
                    ):
                        continue
                    if _node_lower(provider_id) in config.providers:
                        if provider_id in unknown_model_providers:
                            selections.update(
                                dict.fromkeys(_unknown_model_selectors(config, provider_id))
                            )
                        else:
                            fallback = (
                                models
                                if provider_id in _CREDENTIAL_FILTERED_PROVIDERS
                                else models[:1]
                            )
                            for model in fallback:
                                selections[provider_id, model.id, model.id] = None
                    if ordered_catalog and models and provider_id in guaranteed_available:
                        break
    return tuple(defaults), tuple(selections)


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
            if key.lower() in AUTH_HEADERS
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


def _native_selection_bindings(
    config: LoadedConfig, provider_id: str | None, model_id: str | None
) -> dict[ProviderRoute, ModelBinding | None]:
    routes = {}
    for binding in _matching_native_models(config, provider_id, model_id):
        routes.setdefault(config.providers[binding.provider], binding)
    if (
        provider_id is not None
        and (route := config.providers.get(_node_lower(provider_id))) is not None
    ):
        routes.setdefault(route, None)
    return routes


def _check_pi_provider_host(route: ProviderRoute) -> None:
    if route.hosts and HostId.PI not in route.hosts:
        raise MissingBindingError(
            "provider does not support target host", code="host_provider_mismatch"
        )


def _check_pi_native_provider(
    route: ProviderRoute | None, model_id: str | None, agent_catalog: _NativeModelCatalog
) -> None:
    if route is None or model_id is None:
        return
    # Pi resolves CLI providers case-insensitively from the agent catalog's model rows.
    # The bundled llama.cpp extension can supply a provider outside models.json.
    provider_id = route.id.lower()
    if provider_id != _LLAMA_CPP_PROVIDER and not any(
        candidate.lower() == provider_id
        and (models or candidate in agent_catalog.unknown_model_providers)
        for candidate, models in agent_catalog.models.items()
    ):
        raise MissingBindingError(
            "selected provider is absent from the native Pi registry",
            code="missing_native_provider",
        )


def _authorize_native_selection(
    config: LoadedConfig,
    resolution: EffectiveResolution,
    provider_id: str | None,
    model_id: str | None,
    *,
    public_only: bool,
    preserve_selected_authorization: bool,
    grant_usage: list[bool] | None = None,
) -> dict[ProviderRoute, ModelBinding | None]:
    routes = _native_selection_bindings(config, provider_id, model_id)
    for route in routes:
        _check_pi_provider_host(route)
    if public_only:
        _require_public_session_bindings(
            *routes, *_matching_native_models(config, provider_id, model_id)
        )
    authorize_native_defaults(
        config,
        resolution,
        native_provider=provider_id,
        native_model=model_id,
        preserve_selected_authorization=preserve_selected_authorization,
    )
    if grant_usage is not None and native_defaults_require_grant(
        config,
        resolution,
        native_provider=provider_id,
        native_model=model_id,
        preserve_selected_authorization=preserve_selected_authorization,
    ):
        grant_usage.append(True)
    return routes


def _authorize_explicit_cli_model(
    config: LoadedConfig | None,
    resolution: EffectiveResolution,
    model_id: str | None,
    catalogs: tuple[_NativeModelCatalog, ...],
    env: Mapping[str, str],
    *,
    public_only: bool = False,
    has_explicit_thinking: bool = False,
    has_active_extensions: bool = False,
    blockers: dict[str, None] | None = None,
    grant_usage: list[bool] | None = None,
) -> None:
    route = resolution.provider
    if config is None or route is None or not model_id:
        return

    verified_english = _is_verified_english_locale(env)
    winner_ids: dict[str, None] = {}
    for catalog in catalogs:
        winners, unknown_catalog = _explicit_cli_winner_models(
            route.id, model_id, catalog, verified_english=verified_english
        )
        if unknown_catalog:
            winner_ids.update(
                dict.fromkeys(binding.id for binding in _pi_model_bindings(config, route.id))
            )
        elif winners:
            winner_ids.update(dict.fromkeys(winner.id for winner in winners))
        elif any(
            catalog.models[key] for key in _matching_pi_provider_ids(route.id, catalog.models)
        ):
            # Pi can build a custom model ID using another model as its base.
            fallback = _provider_model_text(route.id, _js_trim(model_id))
            prefix, colon, suffix = fallback.rpartition(":")
            if not has_explicit_thinking and colon and suffix in VALID_PI_THINKING_LEVELS:
                fallback = prefix
            winner_ids[fallback] = None
    if has_active_extensions:
        winner_ids.update(
            dict.fromkeys(binding.id for binding in _pi_model_bindings(config, route.id))
        )

    for winner_id in winner_ids:
        try:
            if public_only:
                _require_public_session_bindings(
                    route,
                    *(
                        binding
                        for binding in _matching_native_models(config, route.id, winner_id)
                        if binding is not resolution.model
                    ),
                )
            authorize_native_defaults(
                config,
                resolution,
                native_provider=route.id,
                native_model=winner_id,
                authorize_explicit_aliases=True,
            )
            if grant_usage is not None and native_defaults_require_grant(
                config,
                resolution,
                native_provider=route.id,
                native_model=winner_id,
                authorize_explicit_aliases=True,
            ):
                grant_usage.append(True)
        except (ConflictOrDeniedError, MissingBindingError) as exc:
            if blockers is None:
                raise
            blockers[exc.code] = None


def _native_route_bindings(
    config: LoadedConfig | None,
    resolution: EffectiveResolution,
    defaults: tuple[_NativeDefault, ...],
    selections: tuple[_ScopedSelection, ...],
    *,
    public_only: bool = False,
    blockers: dict[str, None] | None = None,
    grant_usage: list[bool] | None = None,
) -> Iterator[tuple[EffectiveResolution, tuple[str | None, ...] | None]]:
    """Yield inherited routes (None) and each scoped or fallback route's model IDs."""
    if config is None:
        return

    preserve_selected_authorization = (
        not public_only and resolution.authorization_verdict == "allowed"
    )
    native_resolution = replace(resolution, provider=None, model=None, remote_model_id=None)

    def bindings(
        provider_id: str | None, model_id: str | None
    ) -> dict[ProviderRoute, ModelBinding | None]:
        try:
            return _authorize_native_selection(
                config,
                resolution if preserve_selected_authorization else native_resolution,
                provider_id,
                model_id,
                public_only=public_only,
                preserve_selected_authorization=preserve_selected_authorization,
                grant_usage=grant_usage,
            )
        except (ConflictOrDeniedError, MissingBindingError) as exc:
            if blockers is None:
                raise
            blockers[exc.code] = None
            return {}

    for provider_id, model_id in defaults:
        for provider, binding in bindings(provider_id, model_id).items():
            yield (
                replace(
                    native_resolution, provider=provider, model=binding, remote_model_id=model_id
                ),
                None,
            )

    scoped: dict[ProviderRoute, dict[str | None, None]] = {}
    for provider_id, selector, endpoint_model in selections:
        for provider in bindings(provider_id, selector):
            scoped.setdefault(provider, {})[endpoint_model] = None
    for provider, model_ids in scoped.items():
        yield replace(native_resolution, provider=provider), tuple(model_ids)


def _authorize_auth_request(
    parsed: ParsedHostArgs,
    resolution: EffectiveResolution,
    config: LoadedConfig | None,
    agent_dir: str,
    env: Mapping[str, str],
    *,
    grant_usage: list[bool] | None = None,
    generated_at: int,
) -> None:
    options = {flag: value or None for flag, value, _ in parsed.parsed_groups}
    if not options:
        return
    # Auth uses the agent registry directly. The check command uses an in-memory store.
    is_check = parsed.passthrough_args[1] == "check"
    catalogs = _native_model_catalogs(
        None, agent_dir, include_store=not is_check, generated_at=generated_at
    )
    if config is None:
        return
    catalog = catalogs[0]
    # Without a refresh or stored credentials, Radius cannot restore legacy model rows.
    if is_check or not catalog.auth_store_may_override:
        catalog = replace(catalog, unknown_model_providers=frozenset())
        catalogs = (catalog,)

    provider = options.get("--provider")
    model = options.get("--model")
    requested: list[_NativeDefault] = [(provider, model)]
    selections: dict[_ScopedSelection, None] = {}
    if model is None and provider is not None:
        selections[provider, None, None] = None
    elif model is not None:
        qualifier, slash, qualified_model = model.partition("/")
        qualifier = _node_lower(qualifier) if slash else ""
        if provider is None and qualifier in config.providers:
            requested.append((qualifier, _js_trim(qualified_model)))
        if (binding := config.models.get(model)) is not None:
            requested.append((binding.provider, model))

        verified_english = _is_verified_english_locale(env)
        scoped_provider = _node_lower(provider) if provider is not None else None
        # A bare exact ID in the check command takes precedence over fuzzy
        # matches. Print commands resolve separately for each credential provider.
        exact = {}
        if is_check and scoped_provider is None and not slash:
            exact = {
                provider_id: matches
                for provider_id, models in catalog.models.items()
                if (matches := _exact_models(models, model))
            }
        exact_guaranteed = bool(
            (exact.keys() & bundled_provider_ids())
            - catalog.routes.keys()
            - _CREDENTIAL_FILTERED_PROVIDERS
            - catalog.unknown_model_providers
        )
        for provider_id in catalog.models:
            native_provider = _node_lower(provider_id)
            if scoped_provider is not None and native_provider != scoped_provider:
                continue
            models = catalog.models[provider_id]
            winners, unknown = _explicit_cli_winner_models(
                provider_id, model, catalog, verified_english=verified_english
            )
            if unknown:
                selections[provider_id, None, None] = None
                for candidate in _pi_model_bindings(config, provider_id):
                    selections[provider_id, candidate.id, None] = None
            if exact_guaranteed:
                winners = exact.get(provider_id, [])
            for winner in winners:
                selections[provider_id, winner.id, winner.id] = None
            if scoped_provider is None and is_check and slash:
                # A qualified lookup can fall back to the full string as a model ID.
                for literal in _exact_models(models, model):
                    selections[provider_id, literal.id, literal.id] = None
            if (
                models
                and not winners
                and (scoped_provider is not None or (is_check and qualifier == native_provider))
            ):
                fallback = _scoped_glob_body(_provider_model_text(provider_id, _js_trim(model)))
                selections[provider_id, fallback, fallback] = None

    for provider_id, model_id in requested:
        _authorize_native_selection(
            config,
            resolution,
            provider_id,
            model_id,
            public_only=False,
            preserve_selected_authorization=resolution.authorization_verdict == "allowed",
            grant_usage=grant_usage,
        )
    for effective, model_ids in _native_route_bindings(
        config, resolution, (), tuple(selections), grant_usage=grant_usage
    ):
        _check_pi_endpoint_lock(
            effective,
            catalogs,
            env,
            scoped_models=model_ids or (),
        )


def _normalize_ext_name(name: str) -> str:
    with suppress(UnicodeEncodeError):
        return path_to_utf8_surrogateescape(name)
    return name


def _blocked_ext_names(blocked_plugin_refs: Collection[str]) -> frozenset[str]:
    names: set[str] = set()
    for ref in blocked_plugin_refs:
        if not ref.startswith("ext:"):
            continue
        name = ref.removeprefix("ext:")
        with suppress(UnicodeEncodeError):
            name = path_from_utf8_surrogateescape(name)
        if not name or name in (".", "..") or Path(name).name != name:
            continue
        names.add(_normalize_ext_name(name))
    return frozenset(names)


def _matches_blocked_ext_name(
    path: Path,
    blocked_ext_names: Collection[str],
    *,
    is_dir: bool = False,
    relative_to: Path | None = None,
) -> bool:
    if not blocked_ext_names:
        return False
    if _normalize_ext_name(path.name) in blocked_ext_names:
        return True
    if (
        not is_dir
        and path.suffix in _LOCAL_EXTENSION_SUFFIXES
        and _normalize_ext_name(path.stem) in blocked_ext_names
    ):
        return True
    if relative_to is not None:
        with suppress(ValueError):
            for part in path.relative_to(relative_to).parts[:-1]:
                if _normalize_ext_name(part) in blocked_ext_names:
                    return True
    return False


def _blocked_pi_plugin_refs(
    resolution: EffectiveResolution,
    loaded_config: LoadedConfig | None,
) -> set[str]:
    enabled_ids = {plugin.id for plugin in resolution.plugins_enabled if plugin.host is HostId.PI}
    blocked = {
        plugin.native_ref for plugin in resolution.plugins_disabled if plugin.host is HostId.PI
    }
    if loaded_config is not None:
        blocked.update(
            plugin.native_ref
            for plugin in loaded_config.plugins.values()
            if plugin.host is HostId.PI and plugin.id not in enabled_ids
        )
    return blocked


def _walk_blocked_dir_metadata(
    root: Path,
    *,
    denied_roots: tuple[str, ...] = (),
    protected_identities: Collection[tuple[int, int]] = (),
    env: dict[str, str] | None = None,
    match_names: Collection[str] = (),
    collect_all_files: bool = False,
    relative_root: Path | None = None,
    max_depth: int | None = None,
    max_entries: int | None = None,
) -> tuple[set[Path], set[tuple[int, int]]]:
    """Bounded metadata-only directory walk for blocked plugins (never opens file content)."""
    limit_depth = _DISCOVERY_SCAN_MAX_DEPTH if max_depth is None else max_depth
    limit_entries = _DISCOVERY_SCAN_MAX_ENTRIES if max_entries is None else max_entries
    matched_paths: set[Path] = set()
    matched_identities: set[tuple[int, int]] = set()
    visited_dirs: set[tuple[int, int]] = set()
    entries_seen = 0
    base_rel = relative_root if relative_root is not None else root

    def _is_unsafe(candidate: Path, *, check_filename: bool = True) -> bool:
        return (
            (
                bool(denied_roots)
                and path_uses_denied_instance_root((candidate,), denied_roots, check_overlap=True)
            )
            or _path_overlaps_managed_store(candidate, env)
            or _is_protected_runtime_path(
                candidate,
                check_filename=check_filename,
                protected_identities=protected_identities,
            )
        )

    def walk(current: Path, depth: int, collect_all: bool) -> None:
        nonlocal entries_seen
        if depth > limit_depth:
            raise ConflictOrDeniedError(
                "Pi blocked plugin directory exceeds metadata scan limit",
                code="surface_suppression_unverified",
            )
        if _is_unsafe(current, check_filename=False):
            return
        try:
            fd = os.open(current, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except (FileNotFoundError, NotADirectoryError):
            return
        except OSError as exc:
            reraise_if_io_error(exc)
            raise ConflictOrDeniedError(
                "Pi blocked plugin directory cannot be verified",
                code="surface_suppression_unverified",
            ) from None
        try:
            dir_info = os.fstat(fd)
            dir_id = (dir_info.st_dev, dir_info.st_ino)
            if dir_id in visited_dirs:
                return
            visited_dirs.add(dir_id)
            with os.scandir(fd) as it:
                for entry in it:
                    entries_seen += 1
                    if entries_seen > limit_entries:
                        raise ConflictOrDeniedError(
                            "Pi blocked plugin directory exceeds metadata scan limit",
                            code="surface_suppression_unverified",
                        )
                    if (
                        entry.name.startswith(".")
                        or entry.name == "node_modules"
                        or is_protected_segment(entry.name)
                    ):
                        continue
                    child_path = current / entry.name
                    if _is_unsafe(child_path, check_filename=True):
                        continue
                    try:
                        linfo = os.lstat(entry.name, dir_fd=fd)
                    except FileNotFoundError:
                        continue
                    except OSError as exc:
                        reraise_if_io_error(exc)
                        raise ConflictOrDeniedError(
                            "Pi blocked plugin entry cannot be verified",
                            code="surface_suppression_unverified",
                        ) from None
                    if stat.S_ISLNK(linfo.st_mode):
                        target = Path(realpath_preserving_io(child_path))
                        if _is_unsafe(target, check_filename=True):
                            continue
                        try:
                            tinfo = os.stat(child_path)
                        except (FileNotFoundError, NotADirectoryError):
                            continue
                        except OSError as exc:
                            reraise_if_io_error(exc)
                            raise ConflictOrDeniedError(
                                "Pi blocked plugin symlink cannot be verified",
                                code="surface_suppression_unverified",
                            ) from None
                        target_is_dir = stat.S_ISDIR(tinfo.st_mode)
                        is_match = collect_all or (
                            bool(match_names)
                            and (
                                _matches_blocked_ext_name(
                                    child_path,
                                    match_names,
                                    is_dir=target_is_dir,
                                    relative_to=base_rel,
                                )
                                or _matches_blocked_ext_name(
                                    target,
                                    match_names,
                                    is_dir=target_is_dir,
                                )
                            )
                        )
                        if is_match:
                            matched_paths.add(child_path)
                            matched_paths.add(target)
                            if target_is_dir:
                                matched_identities.add((tinfo.st_dev, tinfo.st_ino))
                                walk(target, depth + 1, True)
                            elif stat.S_ISREG(tinfo.st_mode) and entry.name != "package.json":
                                matched_identities.add((tinfo.st_dev, tinfo.st_ino))
                        continue
                    is_dir = stat.S_ISDIR(linfo.st_mode)
                    is_match = collect_all or (
                        bool(match_names)
                        and _matches_blocked_ext_name(
                            child_path,
                            match_names,
                            is_dir=is_dir,
                            relative_to=base_rel,
                        )
                    )
                    if is_match:
                        matched_paths.add(child_path)
                        if is_dir:
                            matched_identities.add((linfo.st_dev, linfo.st_ino))
                            walk(child_path, depth + 1, True)
                        elif stat.S_ISREG(linfo.st_mode) and entry.name != "package.json":
                            matched_identities.add((linfo.st_dev, linfo.st_ino))
                    elif is_dir:
                        walk(child_path, depth + 1, False)
        finally:
            os.close(fd)

    walk(root, 0, collect_all_files)
    return matched_paths, matched_identities


def _scan_settings_blocked_ext_paths(
    discovery_dirs: Sequence[Path],
    *,
    cwd: str,
    home: str,
    blocked_ext_names: Collection[str],
    denied_roots: tuple[str, ...] = (),
    protected_identities: Collection[tuple[int, int]] = (),
    env: dict[str, str] | None = None,
    raise_on_escape: bool = False,
) -> tuple[set[Path], set[tuple[int, int]]]:
    """Scan settings.json and extensions/ dirs using metadata only for blocked plugins."""
    found_paths: set[Path] = set()
    found_identities: set[tuple[int, int]] = set()
    if not blocked_ext_names:
        return found_paths, found_identities

    def _is_unsafe(candidate: Path, *, check_filename: bool = True) -> bool:
        return (
            (
                bool(denied_roots)
                and path_uses_denied_instance_root((candidate,), denied_roots, check_overlap=True)
            )
            or _path_overlaps_managed_store(candidate, env)
            or _is_protected_runtime_path(
                candidate,
                check_filename=check_filename,
                protected_identities=protected_identities,
            )
        )

    def _inspect_candidate(candidate: Path, rel_root: Path) -> None:
        lexical = Path(os.path.abspath(candidate))
        canonical = Path(realpath_preserving_io(candidate))
        if _is_unsafe(lexical, check_filename=True) or _is_unsafe(canonical, check_filename=True):
            return
        try:
            info = os.lstat(canonical)
        except (FileNotFoundError, NotADirectoryError):
            info = None
        except (PathError, OSError, ValueError) as exc:
            reraise_if_io_error(exc)
            raise ConflictOrDeniedError(
                "Pi extension discovery cannot be verified",
                code="surface_suppression_unverified",
            ) from None
        is_dir = info is not None and stat.S_ISDIR(info.st_mode)
        matched = (
            _matches_blocked_ext_name(lexical, blocked_ext_names, is_dir=is_dir)
            or _matches_blocked_ext_name(canonical, blocked_ext_names, is_dir=is_dir)
            or _matches_blocked_ext_name(
                lexical, blocked_ext_names, is_dir=is_dir, relative_to=rel_root
            )
        )
        if matched:
            found_paths.add(lexical)
            found_paths.add(canonical)
            if info is not None:
                if is_dir:
                    _, sub_ids = _walk_blocked_dir_metadata(
                        canonical,
                        denied_roots=denied_roots,
                        protected_identities=protected_identities,
                        env=env,
                        collect_all_files=True,
                    )
                    found_identities.add((info.st_dev, info.st_ino))
                    found_identities.update(sub_ids)
                elif stat.S_ISREG(info.st_mode):
                    found_identities.add((info.st_dev, info.st_ino))
        elif info is not None and is_dir:
            sub_paths, sub_ids = _walk_blocked_dir_metadata(
                canonical,
                denied_roots=denied_roots,
                protected_identities=protected_identities,
                env=env,
                match_names=blocked_ext_names,
                collect_all_files=False,
                relative_root=canonical,
            )
            found_paths.update(sub_paths)
            found_identities.update(sub_ids)

    for directory in discovery_dirs:
        if _is_unsafe(directory, check_filename=False):
            continue
        try:
            data, _ = _read_json_object(
                directory, "settings.json", allow_empty=True, allow_duplicates=True
            )
        except (PathError, OSError, ValueError, RecursionError) as exc:
            reraise_if_io_error(exc)
            data = {}
        relative_root = cwd if directory == Path(cwd) / _PROJECT_DIR else str(directory)
        abs_rel_root = Path(os.path.abspath(relative_root))
        for key in ("extensions", "packages"):
            entries = data.get(key)
            if not isinstance(entries, list):
                continue
            for entry in entries:
                ref = entry.get("source") if isinstance(entry, dict) else entry
                if not isinstance(ref, str):
                    continue
                trimmed = _js_trim(ref)
                if not trimmed:
                    continue
                if key == "extensions":
                    if trimmed.startswith(("!", "-")):
                        continue
                    effective_ref = trimmed[1:] if trimmed.startswith("+") else trimmed
                else:
                    if trimmed.startswith(("!", "+", "-")):
                        continue
                    effective_ref = trimmed
                is_abs_or_url = effective_ref == "~" or effective_ref.startswith(
                    ("/", "~/", "file://")
                )
                if any(ch in effective_ref for ch in "*?[{"):
                    try:
                        static_base, _ = _static_dir_prefix(effective_ref, str(directory), home)
                    except ConflictOrDeniedError:
                        if raise_on_escape:
                            raise
                        continue
                    if (
                        not is_abs_or_url
                        and ".." in Path(effective_ref).parts
                        and not static_base.is_relative_to(abs_rel_root)
                    ):
                        if raise_on_escape:
                            raise ConflictOrDeniedError(
                                "Pi settings relative extension path escapes its root",
                                code="surface_suppression_unverified",
                            )
                        continue
                    _inspect_candidate(static_base, abs_rel_root)
                    continue
                path = _local_extension_path(
                    effective_ref, str(directory), home, relative_root=None
                )
                if path is None:
                    continue
                if not is_abs_or_url and ".." in Path(effective_ref).parts:
                    abs_path = Path(os.path.abspath(path))
                    if not abs_path.is_relative_to(abs_rel_root):
                        if raise_on_escape:
                            raise ConflictOrDeniedError(
                                "Pi settings relative extension path escapes its root",
                                code="surface_suppression_unverified",
                            )
                        continue
                _inspect_candidate(path, abs_rel_root)
        extensions = directory / "extensions"
        if not _is_unsafe(extensions, check_filename=False):
            real_ext = Path(realpath_preserving_io(extensions))
            sub_paths, sub_ids = _walk_blocked_dir_metadata(
                real_ext,
                denied_roots=denied_roots,
                protected_identities=protected_identities,
                env=env,
                match_names=blocked_ext_names,
                collect_all_files=False,
                relative_root=real_ext,
            )
            found_paths.update(sub_paths)
            found_identities.update(sub_ids)
    return found_paths, found_identities


def _collect_blocked_plugin_metadata(
    blocked_refs: Collection[str],
    *,
    cwd: str,
    agent_dir: str | None = None,
    home: str | None = None,
    env: dict[str, str] | None = None,
    denied_roots: tuple[str, ...] = (),
    protected_identities: Collection[tuple[int, int]] = (),
    scan_settings: bool = False,
    scan_project: bool = True,
) -> tuple[frozenset[str], set[Path], set[tuple[int, int]]]:
    """Collect blocked plugin names, paths, and file identities via metadata only."""
    if not blocked_refs:
        return frozenset(), set(), set()
    blocked_ext_names = _blocked_ext_names(blocked_refs)
    blocked_paths: set[Path] = set()
    blocked_identities: set[tuple[int, int]] = set()

    def _is_unsafe(candidate: Path, *, check_filename: bool = True) -> bool:
        return (
            (
                bool(denied_roots)
                and path_uses_denied_instance_root((candidate,), denied_roots, check_overlap=True)
            )
            or _path_overlaps_managed_store(candidate, env)
            or _is_protected_runtime_path(
                candidate,
                check_filename=check_filename,
                protected_identities=protected_identities,
            )
        )

    def _add_path(raw: Path) -> None:
        lexical = Path(os.path.abspath(raw))
        canonical = Path(realpath_preserving_io(raw))
        blocked_paths.add(lexical)
        blocked_paths.add(canonical)
        if _is_unsafe(lexical, check_filename=True) or _is_unsafe(canonical, check_filename=True):
            return
        try:
            info = os.lstat(canonical)
        except (FileNotFoundError, NotADirectoryError):
            return
        except (PathError, OSError, ValueError) as exc:
            reraise_if_io_error(exc)
            return
        blocked_identities.add((info.st_dev, info.st_ino))
        if stat.S_ISDIR(info.st_mode):
            _, sub_ids = _walk_blocked_dir_metadata(
                canonical,
                denied_roots=denied_roots,
                protected_identities=protected_identities,
                env=env,
                collect_all_files=True,
            )
            blocked_identities.update(sub_ids)

    for ref in blocked_refs:
        if ref.startswith("ext:"):
            continue
        if (ref == "~" or ref.startswith("~/")) and home is None:
            continue
        raw_path = (
            _local_extension_path(ref, cwd, home or "")
            or Path(_local_path(ref, cwd, home or "")).absolute()
        )
        _add_path(raw_path)

    ext_probe_dirs: list[Path] = []
    if agent_dir is not None:
        ext_probe_dirs.append(Path(agent_dir) / "extensions")
    if scan_project:
        ext_probe_dirs.append(Path(cwd) / _PROJECT_DIR / "extensions")
    for name in blocked_ext_names:
        local_name = name
        with suppress(UnicodeEncodeError):
            local_name = path_from_utf8_surrogateescape(name)
        for ext_dir in ext_probe_dirs:
            for suffix in ("", *_LOCAL_EXTENSION_SUFFIXES):
                _add_path(ext_dir / (local_name + suffix))

    if scan_settings:
        discovery_dirs: list[Path] = []
        if agent_dir is not None:
            discovery_dirs.append(Path(agent_dir))
        if scan_project:
            discovery_dirs.append(Path(cwd) / _PROJECT_DIR)
        settings_paths, settings_ids = _scan_settings_blocked_ext_paths(
            discovery_dirs,
            cwd=cwd,
            home=home or "",
            blocked_ext_names=blocked_ext_names,
            denied_roots=denied_roots,
            protected_identities=protected_identities,
            env=env,
            raise_on_escape=True,
        )
        blocked_paths.update(settings_paths)
        blocked_identities.update(settings_ids)

    return blocked_ext_names, blocked_paths, blocked_identities


def _is_blocked_plugin_path(
    path: Path,
    *,
    blocked_ext_names: Collection[str],
    blocked_paths: Collection[Path] = (),
    blocked_identities: Collection[tuple[int, int]] = (),
    relative_roots: Sequence[Path] = (),
) -> bool:
    """Return True if ``path`` matches a blocked plugin by path, identity, or ext name."""
    if not blocked_ext_names and not blocked_paths and not blocked_identities:
        return False
    lexical = Path(os.path.abspath(path))
    canonical = Path(realpath_preserving_io(path))
    if blocked_paths:
        for candidate in (lexical, canonical):
            if candidate in blocked_paths or not all(
                parent not in blocked_paths for parent in candidate.parents
            ):
                return True
    info: os.stat_result | None = None
    target_info: os.stat_result | None = None
    try:
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode):
            with suppress(FileNotFoundError, NotADirectoryError):
                target_info = os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        pass
    except OSError as exc:
        reraise_if_io_error(exc)
    if blocked_identities:
        for st in (info, target_info):
            if st is not None and (st.st_dev, st.st_ino) in blocked_identities:
                return True
    if blocked_ext_names:
        is_dir = any(st is not None and stat.S_ISDIR(st.st_mode) for st in (target_info, info))
        for candidate in (lexical, canonical):
            if _matches_blocked_ext_name(candidate, blocked_ext_names, is_dir=is_dir):
                return True
            for root in relative_roots:
                if _matches_blocked_ext_name(
                    candidate, blocked_ext_names, is_dir=is_dir, relative_to=root
                ):
                    return True
    return False


def _blocked_ext_paths_from_refs(
    blocked_refs: Collection[str], cwd: str, home: str
) -> frozenset[Path]:
    paths: set[Path] = set()
    for ref in blocked_refs:
        if ref.startswith("ext:"):
            continue
        raw = _local_extension_path(ref, cwd, home) or Path(_local_path(ref, cwd, home)).absolute()
        paths.add(Path(os.path.abspath(raw)))
        paths.add(Path(realpath_preserving_io(raw)))
    return frozenset(paths)


def _blocked_pi_plugin_filters(
    resolution: EffectiveResolution | None,
    loaded_config: LoadedConfig | None,
    *,
    cwd: str,
    home: str,
    agent_dir: str,
    scan_project: bool = True,
    denied_roots: tuple[str, ...] = (),
    protected_identities: Collection[tuple[int, int]] | None = None,
    env: dict[str, str] | None = None,
    raise_on_escape: bool = False,
) -> tuple[set[str], frozenset[str], set[Path]]:
    """Compute blocked plugin refs, ext names, and metadata-scanned paths."""
    if resolution is not None:
        blocked_refs = _blocked_pi_plugin_refs(resolution, loaded_config)
    elif loaded_config is not None:
        blocked_refs = {
            plugin.native_ref
            for plugin in loaded_config.plugins.values()
            if plugin.host is HostId.PI
            and (plugin.visibility is not Visibility.PUBLIC or not plugin.enabled_by_default)
        }
    else:
        blocked_refs = set()
    if not blocked_refs:
        return blocked_refs, frozenset(), set()
    blocked_ext_names = _blocked_ext_names(blocked_refs)
    blocked_paths = set(_blocked_ext_paths_from_refs(blocked_refs, cwd, home))
    if blocked_ext_names:
        eff_protected = (
            _collect_protected_identities(agent_dir, home, cwd, env, denied_roots)
            if protected_identities is None
            else protected_identities
        )
        discovery_dirs: list[Path] = [Path(agent_dir)]
        if scan_project:
            discovery_dirs.append(Path(cwd) / _PROJECT_DIR)
        settings_paths, _ = _scan_settings_blocked_ext_paths(
            discovery_dirs,
            cwd=cwd,
            home=home,
            blocked_ext_names=blocked_ext_names,
            denied_roots=denied_roots,
            protected_identities=eff_protected,
            env=env,
            raise_on_escape=raise_on_escape,
        )
        blocked_paths.update(settings_paths)
    return blocked_refs, blocked_ext_names, blocked_paths


def _is_blocked_ext_entry(
    path: Path,
    blocked_ext_names: Collection[str],
    blocked_paths: Collection[Path] = (),
    *,
    is_dir: bool = False,
    relative_to: Path | None = None,
) -> bool:
    if blocked_ext_names and _matches_blocked_ext_name(
        path, blocked_ext_names, is_dir=is_dir, relative_to=relative_to
    ):
        return True
    if blocked_paths:
        lexical = Path(os.path.abspath(path))
        canonical = Path(realpath_preserving_io(path))
        for candidate in (lexical, canonical):
            if candidate in blocked_paths or not all(
                parent not in blocked_paths for parent in candidate.parents
            ):
                return True
    return False


def _extension_entries(
    directory: Path,
    *,
    index_only: bool = False,
    read_manifest: bool = True,
    require_verified: bool = False,
    blocked_ext_names: Collection[str] = (),
    blocked_paths: Collection[Path] = (),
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
    except (OSError, PathError, ValueError) as exc:
        reraise_if_io_error(exc)
        raise ConflictOrDeniedError("Pi extension directory cannot be scanned safely") from None

    dir_is_blocked = _is_blocked_ext_entry(directory, blocked_ext_names, blocked_paths, is_dir=True)
    if has_manifest and read_manifest:
        if dir_is_blocked:
            return {directory: directory} if require_verified else {}
        try:
            _, extensions = _read_package_manifest(
                directory,
                blocked_ext_names=blocked_ext_names,
                blocked_paths=blocked_paths,
            )
            declared = {}
            for ref in extensions or ():
                entry = _package_entry(directory, _package_entry_parts(directory, ref))
                if entry is not None:
                    declared[entry[0]] = directory
            if declared:
                return declared
        except (OSError, PathError, ValueError, RecursionError) as exc:
            reraise_if_io_error(exc)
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
        subdir = directory / name
        if _is_blocked_ext_entry(subdir, blocked_ext_names, blocked_paths, is_dir=True):
            if require_verified:
                paths[subdir] = subdir
            continue
        paths.update(
            _extension_entries(
                subdir,
                index_only=True,
                read_manifest=read_manifest,
                require_verified=require_verified,
                blocked_ext_names=blocked_ext_names,
                blocked_paths=blocked_paths,
            )
        )
    return paths


type _PackageEntry = tuple[Path, os.stat_result]


def _package_entry_parts(directory: Path, entry: object) -> tuple[str, ...]:
    if not isinstance(entry, str) or not entry.strip() or "\\" in entry or "\0" in entry:
        raise ValueError("invalid Pi package entry")
    with suppress(UnicodeEncodeError):
        entry = path_from_utf8_surrogateescape(entry)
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
    *,
    blocked_ext_names: Collection[str] = (),
    blocked_paths: Collection[Path] = (),
) -> tuple[dict[str, object] | None, list[str] | None]:
    if _is_blocked_ext_entry(directory, blocked_ext_names, blocked_paths, is_dir=True):
        return None, None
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
    directory: Path,
    extensions: list[str],
    *,
    blocked_ext_names: Collection[str] = (),
    blocked_paths: Collection[Path] = (),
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
            if _is_blocked_ext_entry(
                path,
                blocked_ext_names,
                blocked_paths,
                is_dir=True,
                relative_to=directory,
            ):
                continue
            files.extend(
                _collect_auto_extension_entries(
                    path,
                    blocked_ext_names=blocked_ext_names,
                    blocked_paths=blocked_paths,
                )
            )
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


def _scan_extension_children(
    directory: Path,
    *,
    blocked_ext_names: Collection[str] = (),
    blocked_paths: Collection[Path] = (),
) -> Iterator[_PackageEntry]:
    with _directory_fd(directory) as directory_fd, os.scandir(directory_fd) as entries:
        for entry in entries:
            if entry.name.startswith(".") or entry.name == "node_modules":
                continue
            path = directory / entry.name
            info = entry.stat(follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
                _verify_package_entry(path, info)
                if _is_blocked_ext_entry(
                    path,
                    blocked_ext_names,
                    blocked_paths,
                    is_dir=stat.S_ISDIR(info.st_mode),
                ):
                    continue
                yield from _collect_auto_extension_entries(
                    path,
                    index_only=True,
                    blocked_ext_names=blocked_ext_names,
                    blocked_paths=blocked_paths,
                )
            elif entry.name.endswith(_EXTENSION_SUFFIXES):
                _verify_package_entry(path, info)
                yield path, info


def _collect_auto_extension_entries(
    directory: Path,
    *,
    index_only: bool = False,
    blocked_ext_names: Collection[str] = (),
    blocked_paths: Collection[Path] = (),
) -> list[_PackageEntry]:
    if _is_blocked_ext_entry(directory, blocked_ext_names, blocked_paths, is_dir=True):
        return []
    package, extensions = _read_package_manifest(
        directory,
        blocked_ext_names=blocked_ext_names,
        blocked_paths=blocked_paths,
    )
    files = []
    if extensions is not None:
        files, has_literal = _manifest_extension_files(
            directory,
            extensions,
            blocked_ext_names=blocked_ext_names,
            blocked_paths=blocked_paths,
        )
        if has_literal and files:
            return files
    files.extend(_package_declared_entries(directory, package))
    if not index_only and not _has_extension_index(directory, files):
        files.extend(
            _scan_extension_children(
                directory,
                blocked_ext_names=blocked_ext_names,
                blocked_paths=blocked_paths,
            )
        )
    return files


def _package_manifest_entries(
    directory: Path,
    info: os.stat_result,
    *,
    allow_empty: bool = False,
    blocked_ext_names: Collection[str] = (),
    blocked_paths: Collection[Path] = (),
) -> list[_PackageEntry]:
    try:
        _verify_package_entry(directory, info)
        if _is_blocked_ext_entry(directory, blocked_ext_names, blocked_paths, is_dir=True):
            package, extensions = None, None
        else:
            package, extensions = _read_package_manifest(
                directory,
                blocked_ext_names=blocked_ext_names,
                blocked_paths=blocked_paths,
            )
        if extensions is not None:
            files, _ = _manifest_extension_files(
                directory,
                extensions,
                blocked_ext_names=blocked_ext_names,
                blocked_paths=blocked_paths,
            )
        else:
            files = _package_declared_entries(directory, package)
            if (convention := _package_entry(directory, ("extensions",))) is not None:
                path, convention_info = convention
                if not stat.S_ISDIR(convention_info.st_mode):
                    raise ValueError("Pi package extensions path must be a directory")
                files.extend(
                    _collect_auto_extension_entries(
                        path,
                        blocked_ext_names=blocked_ext_names,
                        blocked_paths=blocked_paths,
                    )
                )
            if not _has_extension_index(directory, files):
                files.extend(
                    _scan_extension_children(
                        directory,
                        blocked_ext_names=blocked_ext_names,
                        blocked_paths=blocked_paths,
                    )
                )

        if not files and not allow_empty:
            raise ValueError("Pi package has no verifiable extension entry files")
        _verify_package_entry(directory, info)
        for path, entry_info in files:
            _verify_package_entry(path, entry_info)
        return list(dict(files).items())
    except (OSError, PathError, ValueError, RecursionError) as exc:
        reraise_if_io_error(exc)
        raise ConflictOrDeniedError(
            "Pi extension package entry points cannot be verified"
        ) from None


def _local_path(path: str, cwd: str, home: str) -> str:
    with suppress(UnicodeEncodeError):
        path = path_from_utf8_surrogateescape(path)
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
    ref = _js_trim(ref)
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
        # Pi resolves settings paths lexically before loading extensions.
        path = Path(os.path.abspath(path))
        if not ref.startswith(("/", "~/")) and not path.is_relative_to(
            Path(relative_root).absolute()
        ):
            return None
    return path


def _caller_path(value: str, cwd: str, home: str) -> Path:
    if "\0" in value:
        raise ConflictOrDeniedError("Pi path cannot contain NUL bytes", code="invalid_native_path")
    if value.lower().startswith("file://"):
        if not value.startswith("file://"):
            raise ConflictOrDeniedError(
                "Pi file URL cannot be verified", code="invalid_native_path"
            )
        path = _local_extension_path(value, cwd, home)
        if path is None:
            raise ConflictOrDeniedError(
                "Pi file URL cannot be verified", code="invalid_native_path"
            )
        return path
    return Path(_local_path(value, cwd, home))


def _check_pi_session_dirs(session_paths: tuple[Path, ...], agent_dir: str) -> None:
    if any(
        not Path(os.path.abspath(path)).is_relative_to(os.path.abspath(agent_dir))
        or not Path(realpath_preserving_io(path)).is_relative_to(realpath_preserving_io(agent_dir))
        for path in session_paths
    ):
        raise ConflictOrDeniedError(
            "Pi session directory must stay inside the authorized agent directory",
            code="session_directory_outside_agent_root",
        )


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


def _is_verified_extension(
    path: Path,
    *,
    blocked_ext_names: Collection[str] = (),
    blocked_paths: Collection[Path] = (),
) -> bool:
    try:
        entry = _verified_extension_entry(path)
        if entry is None:
            return False
        is_dir = stat.S_ISDIR(entry[1].st_mode)
        if _is_blocked_ext_entry(path, blocked_ext_names, blocked_paths, is_dir=is_dir):
            return False
        if is_dir:
            members = _package_manifest_entries(
                *entry,
                blocked_ext_names=blocked_ext_names,
                blocked_paths=blocked_paths,
            )
            return all(info.st_nlink == 1 for _, info in members)
        return True
    except (OSError, PathError, ValueError, RecursionError, ConflictOrDeniedError) as exc:
        reraise_if_io_error(exc)
        return False


def _extension_pattern_matches(path: Path, root: Path, pattern: str, *, exact: bool) -> bool:
    relative = path_to_utf8_surrogateescape(os.path.relpath(path, root))
    canonical_path = path_to_utf8_surrogateescape(path)
    canonical_name = path_to_utf8_surrogateescape(path.name)
    if exact:
        return pattern.removeprefix("./") in (relative, canonical_path)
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
        for candidate in (relative, canonical_name, canonical_path)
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


def _configured_extension_files(
    path: Path,
    package: dict[str, object] | None = None,
    *,
    blocked_ext_names: Collection[str] = (),
    blocked_paths: Collection[Path] = (),
) -> list[Path]:
    entry = _verified_extension_entry(path)
    if entry is None:
        return []
    is_dir = stat.S_ISDIR(entry[1].st_mode)
    if _is_blocked_ext_entry(path, blocked_ext_names, blocked_paths, is_dir=is_dir):
        return []
    if stat.S_ISREG(entry[1].st_mode):
        return [path]
    if package is None:
        return list(
            _extension_entries(
                path,
                blocked_ext_names=blocked_ext_names,
                blocked_paths=blocked_paths,
            )
        )

    manifest, patterns = _read_package_manifest(
        path,
        blocked_ext_names=blocked_ext_names,
        blocked_paths=blocked_paths,
    )
    if patterns is not None and (patterns or "extensions" not in package):
        files, _ = _manifest_extension_files(
            path,
            patterns,
            blocked_ext_names=blocked_ext_names,
            blocked_paths=blocked_paths,
        )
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
        return list(
            _extension_entries(
                path / "extensions",
                blocked_ext_names=blocked_ext_names,
                blocked_paths=blocked_paths,
            )
        )
    # A plain local package with no resource manifest or directories is itself an extension.
    _package_manifest_entries(
        path,
        entry[1],
        blocked_ext_names=blocked_ext_names,
        blocked_paths=blocked_paths,
    )
    return [path]


def _settings_extension_sources(
    scopes: Sequence[tuple[str, str, dict[Path, Path]]],
    home: str,
    *,
    blocked_ext_names: Collection[str] = (),
    blocked_paths: Collection[Path] = (),
) -> dict[Path, tuple[Path, bool]]:
    sources: dict[Path, tuple[Path, bool]] = {}
    packages: set[Path] = set()
    settings = []
    # Native Pi registers project packages before global packages, then explicit and auto paths.
    for directory, relative_root, discovered in scopes:
        try:
            data, _ = _read_json_object(
                directory, "settings.json", allow_empty=True, allow_duplicates=True
            )
        except FileNotFoundError:
            data = {}
        except (PathError, ValueError, RecursionError) as exc:
            reraise_if_io_error(exc)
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
            try:
                files = _configured_extension_files(
                    path,
                    options,
                    blocked_ext_names=blocked_ext_names,
                    blocked_paths=blocked_paths,
                )
                if files == [path] and stat.S_ISREG(os.stat(path).st_mode):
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
            except (OSError, PathError, ValueError, RecursionError, ConflictOrDeniedError) as exc:
                reraise_if_io_error(exc)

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
                try:
                    for file in _configured_extension_files(
                        path,
                        blocked_ext_names=blocked_ext_names,
                        blocked_paths=blocked_paths,
                    ):
                        configured.setdefault(file, path)
                except (
                    OSError,
                    PathError,
                    ValueError,
                    RecursionError,
                    ConflictOrDeniedError,
                ) as exc:
                    reraise_if_io_error(exc)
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


_DISCOVERY_SCAN_MAX_DEPTH = 8
_DISCOVERY_SCAN_MAX_ENTRIES = 4096
_SKILL_DISCOVERY_IGNORE_FILES = (".gitignore", ".ignore", ".fdignore")
_PROTECTED_RUNTIME_FILENAMES = frozenset(
    {"host.toml", "trust.json", "models-store.json", "auth.json", "oauth.json"}
)
_CONTEXT_FILENAMES = (
    "AGENTS.override.md",
    "AGENTS.md",
    "AGENTS.MD",
    "CLAUDE.md",
    "CLAUDE.MD",
)

type _AppendMeta = tuple[
    Literal["present", "absent", "unverified"],
    bool,
    bool,
    int | None,
    int | None,
    int | None,
    int | None,
    int | None,
    int | None,
    int | None,
]


def _safe_lstat_metadata(path: Path, *, root: Path | None = None) -> _AppendMeta:
    """Inspect path metadata only via dirfd + O_NOFOLLOW (never opens file content).

    Returns ``(state, is_regular, is_symlink, nlink, parent_dev, parent_ino, dev, ino,
    size, mtime_ns)`` where ``state`` distinguishes ``"absent"`` from ``"unverified"``.
    """
    unverified_empty: _AppendMeta = (
        "unverified",
        False,
        False,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    absent_empty: _AppendMeta = (
        "absent",
        False,
        False,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    parent_fd: int | None = None
    leaf_name = path.name
    if not leaf_name or leaf_name in (".", ".."):
        return unverified_empty
    try:
        if root is not None and path.is_relative_to(root):
            rel = path.relative_to(root)
            if not rel.parts:
                return unverified_empty
            cur_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                for segment in rel.parts[:-1]:
                    next_fd = os.open(
                        segment,
                        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                        dir_fd=cur_fd,
                    )
                    os.close(cur_fd)
                    cur_fd = next_fd
                parent_fd = cur_fd
                cur_fd = -1
            finally:
                if cur_fd != -1:
                    os.close(cur_fd)
            leaf_name = rel.parts[-1]
        else:
            parent_fd = os.open(
                path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            )
    except FileNotFoundError:
        return absent_empty
    except OSError as exc:
        reraise_if_io_error(exc)
        return unverified_empty

    try:
        parent_info = os.fstat(parent_fd)
        if not stat.S_ISDIR(parent_info.st_mode):
            return unverified_empty
        parent_dev, parent_ino = parent_info.st_dev, parent_info.st_ino
        try:
            info = os.lstat(leaf_name, dir_fd=parent_fd)
        except FileNotFoundError:
            return (
                "absent",
                False,
                False,
                None,
                parent_dev,
                parent_ino,
                None,
                None,
                None,
                None,
            )
        except OSError as exc:
            reraise_if_io_error(exc)
            return (
                "unverified",
                False,
                False,
                None,
                parent_dev,
                parent_ino,
                None,
                None,
                None,
                None,
            )
    except OSError as exc:
        reraise_if_io_error(exc)
        return unverified_empty
    finally:
        os.close(parent_fd)

    is_symlink = stat.S_ISLNK(info.st_mode)
    is_regular = stat.S_ISREG(info.st_mode)
    return (
        "present",
        is_regular,
        is_symlink,
        info.st_nlink,
        parent_dev,
        parent_ino,
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mtime_ns,
    )


def verify_pi_daily_pre_handoff(
    pi_plan: PiDailyPlan,
    *,
    state_dir: str | Path | None = None,
) -> bool:
    """Re-verify recorded native append observations and sealed assets right before exec."""
    for key, value in pi_plan.observations:
        if key not in ("project_append", "agent_append"):
            continue
        if not isinstance(value, tuple) or len(value) != 3:
            return False
        path_str, root_str, recorded_meta = value
        if not isinstance(path_str, str) or not isinstance(root_str, str):
            return False
        fresh_meta = _safe_lstat_metadata(Path(path_str), root=Path(root_str))
        if fresh_meta != recorded_meta:
            return False
    if pi_plan.static_assets:
        resolved_state = Path(os.path.abspath(state_dir)) if state_dir is not None else None
        for asset in pi_plan.static_assets:
            if asset.path is None:
                return False
            asset_state = resolved_state or Path(asset.path).parents[3]
            try:
                expected_path = planned_asset_path(asset_state, asset.relpath)
                if Path(asset.path) != expected_path:
                    return False
                if not verify_sealed_asset_readonly(asset_state, asset.relpath):
                    return False
            except (ConflictOrDeniedError, OSError, PathError, ValueError) as exc:
                reraise_if_io_error(exc)
                return False
    if pi_plan.guardrails:
        resolved_state = Path(os.path.abspath(state_dir)) if state_dir is not None else None
        if resolved_state is None:
            return False
        try:
            expected_entries = guardrails_entry_paths(resolved_state)
            if tuple(pi_plan.guardrails) != expected_entries:
                return False
            if verify_sealed_guardrails_tree(resolved_state) != "verified":
                return False
            check_guardrails_shadow_node_modules(resolved_state)
        except (GuardrailsError, ConflictOrDeniedError, OSError, PathError, ValueError) as exc:
            reraise_if_io_error(exc)
            return False
        policy_obs = next(
            (value for key, value in pi_plan.observations if key == "guardrails_policy_obs"),
            None,
        )
        if not isinstance(policy_obs, tuple):
            return False
        if not verify_guardrails_policy_observations(policy_obs):
            return False
    return True


def _collect_protected_identities(
    agent_dir: str,
    home: str,
    cwd: str,
    env: dict[str, str] | None,
    denied_roots: tuple[str, ...],
) -> frozenset[tuple[int, int]]:
    """Collect ``(st_dev, st_ino)`` of known protected files via metadata-only ``os.lstat``."""
    dirs: list[Path] = [Path(agent_dir), Path(home) / ".pi" / "agent", Path(cwd)]
    if env is not None:
        with suppress(ShebaError, ValueError):
            dirs.append(resolve_config_dir(env))
        if ambient := env.get("PI_CODING_AGENT_DIR"):
            dirs.append(Path(_local_path(ambient, cwd, home)))

    seen_dirs: set[Path] = set()
    identities: set[tuple[int, int]] = set()
    for directory in dirs:
        abs_dir = Path(os.path.abspath(directory))
        if abs_dir in seen_dirs:
            continue
        seen_dirs.add(abs_dir)
        if denied_roots and path_uses_denied_instance_root(
            (abs_dir,), denied_roots, check_overlap=True
        ):
            continue
        for name in _PROTECTED_RUNTIME_FILENAMES:
            candidate = abs_dir / name
            try:
                info = os.lstat(candidate)
            except (FileNotFoundError, NotADirectoryError, PermissionError):
                continue
            except OSError as exc:
                reraise_if_io_error(exc)
                continue
            if stat.S_ISREG(info.st_mode):
                identities.add((info.st_dev, info.st_ino))
    return frozenset(identities)


def _is_protected_runtime_path(
    path: Path,
    *,
    check_filename: bool = False,
    protected_identities: Collection[tuple[int, int]] = (),
) -> bool:
    lexical = Path(os.path.abspath(path))
    canonical = Path(realpath_preserving_io(path))
    for candidate in (lexical, canonical):
        if any(is_protected_segment(part) for part in candidate.parts):
            return True
        if check_filename and candidate.name.casefold() in _PROTECTED_RUNTIME_FILENAMES:
            return True
    if protected_identities:
        try:
            info = os.lstat(path)
        except (FileNotFoundError, NotADirectoryError):
            return False
        except OSError as exc:
            reraise_if_io_error(exc)
            return True
        if (info.st_dev, info.st_ino) in protected_identities:
            return True
        if stat.S_ISLNK(info.st_mode):
            try:
                target_info = os.stat(path)
            except (FileNotFoundError, NotADirectoryError):
                return False
            except OSError as exc:
                reraise_if_io_error(exc)
                return True
            if (target_info.st_dev, target_info.st_ino) in protected_identities:
                return True
    return False


def _restricted_resource_assets(
    resolution: EffectiveResolution,
    loaded_config: LoadedConfig | None,
) -> tuple[
    list[tuple[ResourceKind, tuple[Path, Path]]],
    list[tuple[ResourceKind, tuple[Path, Path]]],
]:
    """Return ``(all_restricted, excluded_only)`` asset lists without opening file content."""
    exclusions = {
        (decision.scope, decision.reason == "caller_disabled")
        for decision in resolution.surface_decisions
        if decision.action == "excluded"
    }
    excluded_assets: list[tuple[ResourceKind, tuple[Path, Path]]] = []
    for item in (*resolution.skills_disabled, *resolution.rules_disabled):
        scope = f"{item.kind}:{item.id}"
        # A caller preference alone does not make a public asset restricted.
        if (scope, False) not in exclusions and (
            item.visibility is Visibility.PUBLIC or (scope, True) not in exclusions
        ):
            continue
        assets = _resource_asset_paths(item)
        if assets is not None:
            excluded_assets.append((item.kind, assets))

    all_restricted: list[tuple[ResourceKind, tuple[Path, Path]]] = list(excluded_assets)
    if loaded_config is not None:
        surface = (
            resolution.surface_context.surface if resolution.surface_context is not None else None
        )
        all_restricted.extend(_surface_masked_assets(loaded_config, surface))
        details = resolve_worktree_details(resolution.effective_cwd)
        identity = details[0] if details is not None else None
        worktree_root = (
            identity.worktree_root
            if identity is not None and identity.reverse_gitdir_valid
            else None
        )
        policy = _VisibilityPolicy(resolution.grant, None, resolution.public_only)
        for kind, paths, _ in _denied_resource_assets(
            loaded_config, policy, resolution.provenance, worktree_root
        ):
            all_restricted.append((kind, paths))
    return all_restricted, excluded_assets


def _collect_restricted_index(
    restricted_assets: Sequence[tuple[ResourceKind, tuple[Path, Path]]],
) -> tuple[tuple[Path, ...], set[tuple[int, int]], bool]:
    """Collect deduplicated restricted paths and (dev, ino) identities without opening dirs."""
    paths: dict[Path, None] = {}
    identities: set[tuple[int, int]] = set()
    has_restricted_dir = False

    for _, asset_pair in restricted_assets:
        for asset in asset_pair:
            paths[asset] = None
            try:
                info = os.lstat(asset)
            except FileNotFoundError:
                continue
            except OSError as exc:
                reraise_if_io_error(exc)
                raise ConflictOrDeniedError(
                    "restricted resource metadata could not be inspected",
                    code="surface_suppression_unverified",
                ) from None
            identities.add((info.st_dev, info.st_ino))
            if stat.S_ISDIR(info.st_mode):
                has_restricted_dir = True
    return tuple(paths), identities, has_restricted_dir


def _check_path_matches_restricted(
    path: Path,
    restricted_paths: Sequence[Path],
    restricted_identities: set[tuple[int, int]],
    *,
    allow_missing_literal: bool = False,
    has_restricted_dir: bool = False,
) -> bool:
    """Return True if ``path`` overlaps any restricted asset by path or (dev, ino)."""
    info: os.stat_result | None = None
    target_info: os.stat_result | None = None
    try:
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode):
            try:
                target_info = os.stat(path)
            except FileNotFoundError:
                target_info = None
            except OSError as exc:
                reraise_if_io_error(exc)
                return True
    except FileNotFoundError:
        if allow_missing_literal:
            return False
    except OSError as exc:
        reraise_if_io_error(exc)
        return True

    lexical = Path(os.path.abspath(path))
    canonical = Path(realpath_preserving_io(path))
    for candidate in (lexical, canonical):
        for asset in restricted_paths:
            if _path_is_or_under(candidate, asset) or _path_is_or_under(asset, candidate):
                return True
    for st in (info, target_info):
        if st is None:
            continue
        if (st.st_dev, st.st_ino) in restricted_identities:
            return True
        if has_restricted_dir and stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
            return True
    return False


def _verified_terminal_skill_entry(path: Path, dir_fd: int, depth: int) -> bool:
    """Check a potential automatic skill boundary without opening its files."""
    try:
        entry = os.lstat("SKILL.md", dir_fd=dir_fd)
    except OSError as exc:
        reraise_if_io_error(exc)
        return False
    if not stat.S_ISREG(entry.st_mode) or entry.st_nlink != 1:
        return False
    if Path(realpath_preserving_io(path)) != path:
        return False
    for directory in (path, *path.parents[:depth]):
        for name in _SKILL_DISCOVERY_IGNORE_FILES:
            try:
                os.lstat(directory / name)
            except FileNotFoundError:
                continue
            except OSError as exc:
                reraise_if_io_error(exc)
            return False
    return True


def _traverse_discovery_root(
    root: Path,
    restricted_paths: Sequence[Path],
    restricted_identities: set[tuple[int, int]],
    *,
    has_restricted_dir: bool = False,
    check_restricted: bool = True,
    safety_check: Callable[[Path], None] | None = None,
    prune_protected_entries: bool = False,
    is_pinned_version: Callable[[], bool] | None = None,
) -> None:
    """Bounded metadata-only traversal catching unsafe/restricted child symlinks and hardlinks."""
    visited_dirs: dict[tuple[int, int], bool] = {}
    seen_entries: set[tuple[int, int, str]] = set()

    def walk(current: Path, depth: int, *, automatic_skill: bool = False) -> None:
        if depth > _DISCOVERY_SCAN_MAX_DEPTH:
            raise ConflictOrDeniedError(
                "Pi native discovery directory exceeds metadata scan limit",
                code="surface_suppression_unverified",
            )
        try:
            fd = os.open(current, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        except (FileNotFoundError, NotADirectoryError):
            return
        except OSError as exc:
            reraise_if_io_error(exc)
            raise ConflictOrDeniedError(
                "Pi native discovery directory cannot be verified against restricted resources",
                code="surface_suppression_unverified",
            ) from None
        try:
            dir_info = os.fstat(fd)
            dir_id = (dir_info.st_dev, dir_info.st_ino)
            if dir_id in visited_dirs and (automatic_skill or visited_dirs[dir_id]):
                return
            # Automatic discovery may prune descendants. Only a full visit can cover an alias.
            visited_dirs[dir_id] = not automatic_skill
            if check_restricted and dir_id in restricted_identities:
                raise ConflictOrDeniedError(
                    "Pi native discovery can reload a restricted resource",
                    code="surface_suppression_unverified",
                )
            terminal_skill = (
                automatic_skill
                and is_pinned_version is not None
                and _verified_terminal_skill_entry(current, fd, depth)
                and is_pinned_version()
            )
            with os.scandir(fd) as it:
                for entry in it:
                    seen_entries.add((*dir_id, entry.name))
                    if len(seen_entries) > _DISCOVERY_SCAN_MAX_ENTRIES:
                        raise ConflictOrDeniedError(
                            "Pi native discovery directory exceeds metadata scan limit",
                            code="surface_suppression_unverified",
                        )
                    if (
                        prune_protected_entries
                        and is_protected_segment(entry.name)
                        and not entry.is_symlink()
                    ):
                        # Match the caller projection scan's treatment of protected children.
                        continue
                    child_path = current / entry.name
                    if safety_check is not None:
                        safety_check(child_path)
                    if check_restricted and _check_path_matches_restricted(
                        child_path,
                        restricted_paths,
                        restricted_identities,
                        has_restricted_dir=has_restricted_dir,
                    ):
                        raise ConflictOrDeniedError(
                            "Pi native discovery can reload a restricted resource",
                            code="surface_suppression_unverified",
                        )
                    try:
                        linfo = os.lstat(entry.name, dir_fd=fd)
                    except FileNotFoundError:
                        continue
                    except OSError as exc:
                        reraise_if_io_error(exc)
                        raise ConflictOrDeniedError(
                            "Pi native discovery entry cannot be verified",
                            code="surface_suppression_unverified",
                        ) from None
                    if stat.S_ISDIR(linfo.st_mode):
                        # Pi stops descending after an unignored SKILL.md in automatic discovery.
                        if not terminal_skill:
                            walk(child_path, depth + 1, automatic_skill=automatic_skill)
                    elif stat.S_ISLNK(linfo.st_mode):
                        try:
                            tinfo = os.stat(child_path)
                        except FileNotFoundError:
                            continue
                        except OSError as exc:
                            reraise_if_io_error(exc)
                            raise ConflictOrDeniedError(
                                "Pi native discovery symlink cannot be verified",
                                code="surface_suppression_unverified",
                            ) from None
                        if stat.S_ISDIR(tinfo.st_mode):
                            walk(Path(realpath_preserving_io(child_path)), depth + 1)
        finally:
            os.close(fd)

    walk(root, 0, automatic_skill=is_pinned_version is not None)


def _glob_parts_can_overlap(pattern_parts: tuple[str, ...], target_parts: tuple[str, ...]) -> bool:
    """Return True if a glob pattern can match ``target``, an ancestor, or a descendant."""
    memo: dict[tuple[int, int], bool] = {}

    def match(i: int, j: int) -> bool:
        if i == len(pattern_parts) or j == len(target_parts):
            return True
        key = (i, j)
        cached = memo.get(key)
        if cached is not None:
            return cached
        pat = pattern_parts[i]
        if pat == "**":
            res = match(i + 1, j) or match(i, j + 1)
        else:
            res = fnmatchcase(target_parts[j], pat) and match(i + 1, j + 1)
        memo[key] = res
        return res

    return match(0, 0)


def _static_dir_prefix(
    raw_pattern: str, config_dir: str, home: str
) -> tuple[Path, tuple[str, ...]]:
    """Split a raw glob pattern into ``(static_parent_dir, wildcard_suffix)``.

    Inspects raw path segments before calling ``os.path.abspath`` so ``<wildcard>/..``
    escapes cannot be collapsed away.
    """
    joined = _local_path(raw_pattern, config_dir, home)
    is_abs = joined.startswith("/")
    raw_parts = joined.split("/")
    static_parts: list[str] = []
    suffix_parts: list[str] = []
    seen_wildcard = False
    for part in raw_parts:
        if not part or part == ".":
            continue
        if not seen_wildcard:
            if any(ch in part for ch in "*?[{"):
                seen_wildcard = True
                suffix_parts.append(part)
            else:
                static_parts.append(part)
        else:
            if part == "..":
                raise ConflictOrDeniedError(
                    "Pi settings glob traverses parent directory after wildcard",
                    code="surface_suppression_unverified",
                )
            suffix_parts.append(part)
    if static_parts:
        prefix = ("/" if is_abs else "") + "/".join(static_parts)
        base = Path(os.path.abspath(prefix))
    elif is_abs:
        base = Path("/")
    else:
        base = Path(os.path.abspath(config_dir))
    return base, tuple(suffix_parts)


def _check_pi_daily_store_overlap(
    paths: Sequence[Path],
    env: dict[str, str] | None,
) -> None:
    if env is None or not paths:
        return
    try:
        store_root = resolve_state_dir(env).absolute() / "pi-daily"
    except (ShebaError, OSError, ValueError):
        return
    store_pair = (Path(os.path.abspath(store_root)), Path(realpath_preserving_io(store_root)))
    targets = tuple(
        (target, target.parts, (target, *target.parents)) for target in dict.fromkeys(store_pair)
    )
    for path in paths:
        lexical = Path(os.path.abspath(path))
        canonical = Path(realpath_preserving_io(path))
        for candidate in dict.fromkeys((lexical, canonical)):
            parts = candidate.parts
            ancestry = (candidate, *candidate.parents)
            for target, target_parts, target_ancestry in targets:
                # Keep each directional identity probe before the reverse path comparison.
                if (
                    parts[: len(target_parts)] == target_parts
                    or any(_same_inode(parent, target) for parent in ancestry)
                    or target_parts[: len(parts)] == parts
                    or any(_same_inode(parent, candidate) for parent in target_ancestry)
                ):
                    raise ConflictOrDeniedError(
                        "native root overlaps a Sheba Pi Daily store",
                        code="projected_root_reuse_denied",
                    )


def _check_discovery_root_safety(
    paths: Sequence[Path],
    env: dict[str, str] | None,
    denied_roots: tuple[str, ...],
    *,
    public_only: bool = False,
    check_filename: bool = False,
    protected_identities: Collection[tuple[int, int]] = (),
) -> None:
    if not paths:
        return
    if env is not None:
        guard_native_roots_before_private_denial(paths, env, denied_roots)
        _check_pi_daily_store_overlap(paths, env)
    if denied_roots and path_uses_denied_instance_root(paths, denied_roots, check_overlap=True):
        if public_only:
            raise _session_workspace_denied()
        raise ConflictOrDeniedError(
            "native root overlaps an unauthorized private instance",
            code="private_instance_denied",
        )
    for path in paths:
        if _is_protected_runtime_path(
            path,
            check_filename=check_filename,
            protected_identities=protected_identities,
        ):
            raise ConflictOrDeniedError(
                "protected credential or runtime path cannot be accessed",
                code="protected_discovery_path",
            )


_PI_REMOTE_PACKAGE_PREFIXES = (
    "npm:",
    "git:",
    "git+https://",
    "git+ssh://",
    "git+http://",
    "https://",
    "http://",
    "ssh://",
    "github:",
    "gitlab:",
    "bitbucket:",
)


def _classify_settings_ref(
    ref: str,
    config_dir: str,
    home: str,
    *,
    allow_remote: bool = False,
    allow_builtin: bool = False,
) -> tuple[str, str | None]:
    """Classify a Pi resource reference as local, file_url, builtin, non_local, or invalid."""
    if not ref or "\0" in ref or "\\" in ref:
        return "invalid", None
    lower = ref.lower()
    if allow_builtin and lower.startswith("builtin:"):
        if ref.startswith("builtin:") and re.fullmatch(r"builtin:[a-z0-9][a-z0-9._-]*", ref):
            return "builtin", None
        return "invalid", None
    if lower.startswith("file://"):
        if not ref.startswith("file://"):
            return "invalid", None
        url = urlsplit(ref)
        if url.netloc not in ("", "localhost") or re.search(r"%2f", url.path, re.I):
            return "invalid", None
        try:
            decoded = unquote(url.path, errors="strict")
        except ValueError:
            return "invalid", None
        if not decoded.startswith("/") or "\0" in decoded or "\\" in decoded:
            return "invalid", None
        return "file_url", decoded
    if allow_remote and lower.startswith(_PI_REMOTE_PACKAGE_PREFIXES):
        return "non_local", None
    return "local", ref


def _check_surface_resource_paths(
    parsed: ParsedHostArgs,
    resolution: EffectiveResolution,
    agent_dir: str,
    home: str,
    settings: Sequence[Mapping[str, object] | tuple[str, str, Mapping[str, object]]] = (),
    *,
    loaded_config: LoadedConfig | None = None,
    env: dict[str, str] | None = None,
    denied_roots: tuple[str, ...] = (),
    check_settings_only: bool = False,
    public_only: bool = False,
    extra_extension_groups: Sequence[_ArgGroup] = (),
    blocked_refs: Collection[str] | None = None,
    is_pinned_version: Callable[[], bool] | None = None,
    isolate_discovery: bool = False,
) -> None:
    cwd = parsed.effective_cwd
    groups = parsed.parsed_groups
    real_groups: list[tuple[str, str | None, tuple[str, ...]]] = []
    for group in groups:
        if group[0] == "--":
            break
        real_groups.append(group)

    effective_public_only = public_only or resolution.public_only
    all_restricted, _ = _restricted_resource_assets(resolution, loaded_config)
    restricted_paths: tuple[Path, ...] = ()
    restricted_identities: set[tuple[int, int]] = set()
    has_restricted_dir = False
    if all_restricted:
        restricted_paths, restricted_identities, has_restricted_dir = _collect_restricted_index(
            all_restricted
        )
    protected_identities = _collect_protected_identities(agent_dir, home, cwd, env, denied_roots)
    effective_blocked_refs = (
        _blocked_pi_plugin_refs(resolution, loaded_config) if blocked_refs is None else blocked_refs
    )
    blocked_ext_names, blocked_paths, blocked_identities = _collect_blocked_plugin_metadata(
        effective_blocked_refs,
        cwd=cwd,
        agent_dir=agent_dir,
        home=home,
        env=env,
        denied_roots=denied_roots,
        protected_identities=protected_identities,
        scan_settings=bool(effective_blocked_refs),
        scan_project=True,
    )
    blocked_relative_roots = (
        Path(os.path.abspath(agent_dir)) / "extensions",
        Path(os.path.abspath(cwd)) / _PROJECT_DIR / "extensions",
    )

    def safety_check(candidate: Path) -> None:
        _check_discovery_root_safety(
            (candidate,),
            env,
            denied_roots,
            public_only=effective_public_only,
            check_filename=True,
            protected_identities=protected_identities,
        )

    skill_disabled = isolate_discovery or any(
        option in NO_SKILLS_OPTIONS for option, _, _ in real_groups
    )
    prompts_disabled = isolate_discovery or any(
        option in NO_PROMPT_TEMPLATES_OPTIONS for option, _, _ in real_groups
    )
    context_disabled = isolate_discovery or any(
        option in NO_CONTEXT_FILES_OPTIONS for option, _, _ in real_groups
    )
    ext_disabled = any(option in NO_EXTENSIONS_OPTIONS for option, _, _ in real_groups)
    themes_disabled = any(option == "--no-themes" for option, _, _ in real_groups)
    cwd_path = Path(cwd)

    seen_packages: dict[Path, bool] = {}

    def handle_blocked_package(pkg_path: Path, entry: object) -> bool:
        if not _is_blocked_plugin_path(
            pkg_path,
            blocked_ext_names=blocked_ext_names,
            blocked_paths=blocked_paths,
            blocked_identities=blocked_identities,
            relative_roots=blocked_relative_roots,
        ):
            return False
        if all_restricted:
            pkg_skills_disabled = skill_disabled or (
                isinstance(entry, dict) and entry.get("skills") == []
            )
            pkg_prompts_disabled = prompts_disabled or (
                isinstance(entry, dict) and entry.get("prompts") == []
            )
            pkg_themes_disabled = themes_disabled or (
                isinstance(entry, dict) and entry.get("themes") == []
            )
            if not (pkg_skills_disabled and pkg_prompts_disabled and pkg_themes_disabled):
                raise ConflictOrDeniedError(
                    "Pi blocked plugin package cannot be verified against restricted resources",
                    code="surface_suppression_unverified",
                )
        return True

    def check_entry_list(
        entries: object,
        config_dir: str,
        abs_relative_root: Path,
        *,
        entry_key: str,
        forbid_escape: bool = False,
        package_seen: dict[Path, bool] | None = None,
    ) -> None:
        if entries is None:
            return
        if not isinstance(entries, list):
            if all_restricted:
                raise ConflictOrDeniedError(
                    "Pi settings discovery list cannot be verified against restricted resources",
                    code="surface_suppression_unverified",
                )
            return
        real_relative_root = (
            Path(realpath_preserving_io(abs_relative_root)) if forbid_escape else None
        )
        for entry in entries:
            ref = entry.get("source") if isinstance(entry, dict) else entry
            if not isinstance(ref, str):
                if all_restricted:
                    raise ConflictOrDeniedError(
                        "Pi settings discovery entry cannot be verified",
                        code="surface_suppression_unverified",
                    )
                continue
            stripped = _js_trim(ref)
            if not stripped:
                continue
            if entry_key != "packages":
                if stripped.startswith(("!", "-")):
                    continue
                if stripped.startswith("+"):
                    stripped = stripped[1:]
            ref_kind, local_ref = _classify_settings_ref(
                stripped,
                config_dir,
                home,
                allow_remote=forbid_escape or entry_key in ("packages", "extensions"),
                allow_builtin=forbid_escape or entry_key == "extensions",
            )
            if ref_kind == "invalid":
                raise ConflictOrDeniedError(
                    "Pi settings resource reference cannot be verified",
                    code="surface_suppression_unverified",
                )
            if forbid_escape and ref_kind in ("non_local", "builtin", "file_url"):
                raise ConflictOrDeniedError(
                    "Pi package manifest non-local or file URL entry cannot be verified",
                    code="surface_suppression_unverified",
                )
            if ref_kind == "builtin":
                continue
            if ref_kind == "non_local":
                if all_restricted:
                    raise ConflictOrDeniedError(
                        "Pi non-local settings entry cannot be verified against "
                        "restricted resources",
                        code="surface_suppression_unverified",
                    )
                continue
            assert local_ref is not None
            is_abs = local_ref == "~" or local_ref.startswith(("/", "~/"))
            is_relative = not is_abs
            if any(char in local_ref for char in "*?[{"):
                static_base, _ = _static_dir_prefix(local_ref, config_dir, home)
                _check_discovery_root_safety(
                    (static_base,),
                    env,
                    denied_roots,
                    public_only=effective_public_only,
                    check_filename=True,
                    protected_identities=protected_identities,
                )
                if forbid_escape and is_abs:
                    raise ConflictOrDeniedError(
                        "Pi package manifest absolute glob cannot be verified against "
                        "restricted resources",
                        code="surface_suppression_unverified",
                    )
                try:
                    expanded_list = list(_expand_package_patterns(local_ref))
                except (ValueError, RecursionError):
                    raise ConflictOrDeniedError(
                        "Pi settings glob cannot be verified against restricted resources",
                        code="surface_suppression_unverified",
                    ) from None
                for expanded in expanded_list:
                    if "{" in expanded or "}" in expanded:
                        raise ConflictOrDeniedError(
                            "Pi settings glob cannot be verified against restricted resources",
                            code="surface_suppression_unverified",
                        )
                    exp_is_abs = expanded == "~" or expanded.startswith(("/", "~/"))
                    if forbid_escape and exp_is_abs:
                        raise ConflictOrDeniedError(
                            "Pi package manifest absolute glob cannot be verified",
                            code="surface_suppression_unverified",
                        )
                    exp_base, exp_suffix = _static_dir_prefix(expanded, config_dir, home)
                    safety_check(exp_base)
                    real_exp_base = Path(realpath_preserving_io(exp_base))
                    if (
                        (not exp_is_abs)
                        and (
                            forbid_escape or (bool(all_restricted) and ".." in Path(expanded).parts)
                        )
                        and not exp_base.is_relative_to(abs_relative_root)
                    ) or (
                        forbid_escape
                        and real_relative_root is not None
                        and not real_exp_base.is_relative_to(real_relative_root)
                    ):
                        raise ConflictOrDeniedError(
                            "Pi settings relative glob escapes its root while "
                            "restricted resources exist"
                            if all_restricted
                            else "Pi package manifest relative glob escapes its root",
                            code="surface_suppression_unverified",
                        )
                    if all_restricted:
                        if _check_path_matches_restricted(
                            exp_base,
                            restricted_paths,
                            restricted_identities,
                            has_restricted_dir=has_restricted_dir,
                        ):
                            raise ConflictOrDeniedError(
                                "Pi settings glob can reload a restricted resource",
                                code="surface_suppression_unverified",
                            )
                        abs_parts = (*exp_base.parts, *exp_suffix)
                        real_pattern_parts = (*real_exp_base.parts, *exp_suffix)
                        for asset in restricted_paths:
                            if _glob_parts_can_overlap(abs_parts, asset.parts) or (
                                _glob_parts_can_overlap(real_pattern_parts, asset.parts)
                            ):
                                raise ConflictOrDeniedError(
                                    "Pi settings glob can reload a restricted resource",
                                    code="surface_suppression_unverified",
                                )
                    _traverse_discovery_root(
                        exp_base,
                        restricted_paths,
                        restricted_identities,
                        has_restricted_dir=has_restricted_dir,
                        check_restricted=bool(all_restricted),
                        safety_check=safety_check,
                    )
                    if (
                        entry_key == "packages"
                        and not exp_suffix
                        and exp_base.is_dir()
                        and not handle_blocked_package(exp_base, entry)
                    ):
                        check_package_manifest(
                            exp_base,
                            package_seen if package_seen is not None else seen_packages,
                        )
                continue

            resolved = Path(os.path.abspath(_local_path(local_ref, config_dir, home)))
            _check_discovery_root_safety(
                (resolved,),
                env,
                denied_roots,
                public_only=effective_public_only,
                check_filename=True,
                protected_identities=protected_identities,
            )
            if all_restricted and _check_path_matches_restricted(
                resolved,
                restricted_paths,
                restricted_identities,
                has_restricted_dir=has_restricted_dir,
            ):
                raise ConflictOrDeniedError(
                    "Pi settings discovery can reload a restricted resource",
                    code="surface_suppression_unverified",
                )
            if all_restricted or forbid_escape:
                real_resolved = Path(realpath_preserving_io(resolved))
                if (
                    (forbid_escape and is_abs)
                    or (
                        is_relative
                        and (
                            forbid_escape
                            or (bool(all_restricted) and ".." in Path(local_ref).parts)
                        )
                        and not resolved.is_relative_to(abs_relative_root)
                    )
                    or (
                        forbid_escape
                        and real_relative_root is not None
                        and not real_resolved.is_relative_to(real_relative_root)
                    )
                ):
                    raise ConflictOrDeniedError(
                        "Pi settings relative path escapes its root while "
                        "restricted resources exist"
                        if all_restricted
                        else "Pi package manifest path escapes its root",
                        code="surface_suppression_unverified",
                    )
            if resolved.is_dir():
                is_blocked_pkg = entry_key == "packages" and handle_blocked_package(resolved, entry)
                _traverse_discovery_root(
                    resolved,
                    restricted_paths,
                    restricted_identities,
                    has_restricted_dir=has_restricted_dir,
                    check_restricted=bool(all_restricted) and not is_blocked_pkg,
                    safety_check=safety_check,
                )
                if entry_key == "packages" and not is_blocked_pkg:
                    check_package_manifest(
                        resolved, package_seen if package_seen is not None else seen_packages
                    )

    def check_package_manifest(
        pkg_path: Path,
        package_seen: dict[Path, bool],
        *,
        ignore_disable_flags: bool = False,
    ) -> None:
        pkg_dir = Path(realpath_preserving_io(pkg_path))
        prev = package_seen.get(pkg_dir)
        if prev is True or (prev is False and not ignore_disable_flags):
            return
        package_seen[pkg_dir] = ignore_disable_flags
        pkg_json = pkg_dir / "package.json"
        _check_discovery_root_safety(
            (pkg_json,),
            env,
            denied_roots,
            public_only=effective_public_only,
            check_filename=True,
            protected_identities=protected_identities,
        )
        if all_restricted and _check_path_matches_restricted(
            pkg_json,
            restricted_paths,
            restricted_identities,
            has_restricted_dir=has_restricted_dir,
        ):
            raise ConflictOrDeniedError(
                "Pi package manifest overlaps a restricted resource",
                code="surface_suppression_unverified",
            )
        try:
            linfo = os.lstat(pkg_json)
        except FileNotFoundError:
            return
        except OSError as exc:
            reraise_if_io_error(exc)
            raise ConflictOrDeniedError(
                "Pi package manifest cannot be verified",
                code="surface_suppression_unverified",
            ) from None
        if not stat.S_ISREG(linfo.st_mode):
            raise ConflictOrDeniedError(
                "Pi package manifest must be a regular non-symlink file",
                code="surface_suppression_unverified",
            )
        try:
            package, _ = _read_json_object(
                pkg_dir, "package.json", allow_empty=True, allow_duplicates=True
            )
        except (PathError, OSError) as exc:
            reraise_if_io_error(exc)
            raise ConflictOrDeniedError(
                "Pi package manifest cannot be verified",
                code="surface_suppression_unverified",
            ) from None
        except (ValueError, RecursionError):
            if all_restricted:
                raise ConflictOrDeniedError(
                    "Pi package manifest cannot be verified against restricted resources",
                    code="surface_suppression_unverified",
                ) from None
            return
        pi_section = package.get("pi")
        if pi_section is None:
            return
        if not isinstance(pi_section, dict):
            if all_restricted:
                raise ConflictOrDeniedError(
                    "Pi package manifest cannot be verified against restricted resources",
                    code="surface_suppression_unverified",
                )
            return
        for manifest_key, manifest_disabled in (
            ("skills", skill_disabled),
            ("prompts", prompts_disabled),
            ("extensions", ext_disabled),
            ("themes", themes_disabled),
        ):
            if manifest_disabled and not ignore_disable_flags:
                continue
            check_entry_list(
                pi_section.get(manifest_key),
                str(pkg_dir),
                pkg_dir,
                entry_key=manifest_key,
                forbid_escape=True,
                package_seen=package_seen,
            )

    def check_extension_dir(path: Path) -> None:
        try:
            is_dir = stat.S_ISDIR(os.stat(path).st_mode)
        except (FileNotFoundError, NotADirectoryError):
            is_dir = False
        except OSError as exc:
            reraise_if_io_error(exc)
            if all_restricted:
                raise ConflictOrDeniedError(
                    "Pi caller path cannot be verified against restricted resources",
                    code="surface_suppression_unverified",
                ) from None
            is_dir = False
        if is_dir:
            _traverse_discovery_root(
                path,
                restricted_paths,
                restricted_identities,
                has_restricted_dir=has_restricted_dir,
                check_restricted=bool(all_restricted),
                safety_check=safety_check,
            )
            check_package_manifest(path, seen_packages, ignore_disable_flags=True)

    if not check_settings_only:
        caller_paths: list[tuple[Path, str]] = []
        for option, value, _ in real_groups:
            if not value:
                continue
            if option == "--extension":
                trimmed = _js_trim(value)
                ref_kind, local_ref = _classify_settings_ref(
                    trimmed, cwd, home, allow_remote=True, allow_builtin=True
                )
                if ref_kind == "invalid":
                    raise ConflictOrDeniedError(
                        "Pi caller extension reference cannot be verified",
                        code="surface_suppression_unverified",
                    )
                if ref_kind == "builtin":
                    continue
                if ref_kind == "non_local":
                    if all_restricted:
                        raise ConflictOrDeniedError(
                            "Pi non-local caller extension cannot be verified against "
                            "restricted resources",
                            code="surface_suppression_unverified",
                        )
                    continue
                assert local_ref is not None
                caller_paths.append(
                    (
                        Path(local_ref)
                        if ref_kind == "file_url"
                        else _caller_path(local_ref, cwd, home),
                        option,
                    )
                )
            elif option in _RESOURCE_PATH_OPTIONS:
                trimmed = _js_trim(value)
                ref_kind, local_ref = _classify_settings_ref(
                    trimmed, cwd, home, allow_remote=False, allow_builtin=False
                )
                if ref_kind == "invalid":
                    raise ConflictOrDeniedError(
                        "Pi caller resource path cannot be verified",
                        code="surface_suppression_unverified",
                    )
                assert local_ref is not None
                caller_paths.append(
                    (
                        Path(local_ref)
                        if ref_kind == "file_url"
                        else _caller_path(local_ref, cwd, home),
                        option,
                    )
                )
            elif option in _PROMPT_INPUT_OPTIONS:
                caller_paths.append((Path(cwd, value), option))

        non_prompt_caller = [
            (path, option) for path, option in caller_paths if option not in _PROMPT_INPUT_OPTIONS
        ]
        existing_prompt_caller: list[Path] = []
        for path, option in caller_paths:
            if option not in _PROMPT_INPUT_OPTIONS:
                continue
            try:
                os.lstat(path)
            except FileNotFoundError:
                continue
            except OSError as exc:
                reraise_if_io_error(exc)
                if all_restricted:
                    raise ConflictOrDeniedError(
                        "Pi prompt input path cannot be verified against restricted resources",
                        code="surface_suppression_unverified",
                    ) from None
                continue
            existing_prompt_caller.append(path)

        # Always enforce denied_roots, protected/runtime paths, projected/, and Daily store.
        _check_discovery_root_safety(
            [*[path for path, _ in non_prompt_caller], *existing_prompt_caller],
            env,
            denied_roots,
            public_only=effective_public_only,
            check_filename=True,
            protected_identities=protected_identities,
        )

        skill_roots = tuple(
            dict.fromkeys(
                Path(os.path.abspath(root))
                for root in (
                    Path(agent_dir) / "skills",
                    Path(home) / ".agents" / "skills",
                    cwd_path / _PROJECT_DIR / "skills",
                    *(parent / ".agents" / "skills" for parent in (cwd_path, *cwd_path.parents)),
                )
            )
        )
        prompt_roots = tuple(
            dict.fromkeys(
                Path(os.path.abspath(root))
                for root in (
                    Path(agent_dir) / "prompts",
                    cwd_path / _PROJECT_DIR / "prompts",
                )
            )
        )
        system_prompt_files = [
            directory / name
            for directory in (Path(agent_dir), cwd_path / _PROJECT_DIR)
            for name in ("SYSTEM.md", "APPEND_SYSTEM.md")
        ]
        context_files = [
            directory / name
            for directory in (Path(agent_dir), cwd_path, *cwd_path.parents)
            for name in _CONTEXT_FILENAMES
        ]

        # Also enforce safety (including filenames and hardlinks) on all native discovery roots,
        # ancestor `.agents/skills`, SYSTEM/APPEND, and AGENTS/CLAUDE even without restrictions.
        native_root_candidates = [
            *skill_roots,
            *prompt_roots,
            *system_prompt_files,
            *context_files,
        ]
        _check_discovery_root_safety(
            native_root_candidates,
            env,
            denied_roots,
            public_only=effective_public_only,
            check_filename=True,
            protected_identities=protected_identities,
        )

        if all_restricted:
            if parsed.has_unverifiable_session_workspace and parsed.pi_assistant:
                raise ConflictOrDeniedError(
                    "Pi session workspace cannot be verified against restricted resources",
                    code="surface_suppression_unverified",
                )
            for path, option in caller_paths:
                if option == "--extension" and _is_blocked_plugin_path(
                    path,
                    blocked_ext_names=blocked_ext_names,
                    blocked_paths=blocked_paths,
                    blocked_identities=blocked_identities,
                    relative_roots=blocked_relative_roots,
                ):
                    continue
                if _check_path_matches_restricted(
                    path,
                    restricted_paths,
                    restricted_identities,
                    allow_missing_literal=option in _PROMPT_INPUT_OPTIONS,
                    has_restricted_dir=has_restricted_dir,
                ):
                    raise ConflictOrDeniedError(
                        "Pi native discovery can reload a restricted resource",
                        code="surface_suppression_unverified",
                    )

        for path, option in non_prompt_caller:
            if option == "--extension":
                if _is_blocked_plugin_path(
                    path,
                    blocked_ext_names=blocked_ext_names,
                    blocked_paths=blocked_paths,
                    blocked_identities=blocked_identities,
                    relative_roots=blocked_relative_roots,
                ):
                    continue
                check_extension_dir(path)
                continue
            try:
                is_dir = stat.S_ISDIR(os.stat(path).st_mode)
            except (FileNotFoundError, NotADirectoryError):
                is_dir = False
            except OSError as exc:
                reraise_if_io_error(exc)
                if all_restricted:
                    raise ConflictOrDeniedError(
                        "Pi caller path cannot be verified against restricted resources",
                        code="surface_suppression_unverified",
                    ) from None
                is_dir = False
            if is_dir:
                _traverse_discovery_root(
                    path,
                    restricted_paths,
                    restricted_identities,
                    has_restricted_dir=has_restricted_dir,
                    check_restricted=bool(all_restricted),
                    safety_check=safety_check,
                    prune_protected_entries=option == "--skill",
                )

        # A discovery disable does not expand the automatic skill scan. Keep
        # the full walk when restricted assets exist or the boundary cannot be verified.
        automatic_skill_pin = is_pinned_version if not all_restricted else None
        for path in skill_roots:
            check_res = bool(all_restricted) and not skill_disabled
            if check_res and _check_path_matches_restricted(
                path,
                restricted_paths,
                restricted_identities,
                has_restricted_dir=has_restricted_dir,
            ):
                raise ConflictOrDeniedError(
                    "Pi native discovery can reload a surface-excluded resource",
                    code="surface_suppression_unverified",
                )
            _traverse_discovery_root(
                path,
                restricted_paths,
                restricted_identities,
                has_restricted_dir=has_restricted_dir,
                check_restricted=check_res,
                safety_check=safety_check,
                is_pinned_version=automatic_skill_pin,
            )

        for path in prompt_roots:
            check_res = bool(all_restricted) and not prompts_disabled
            if check_res and _check_path_matches_restricted(
                path,
                restricted_paths,
                restricted_identities,
                has_restricted_dir=has_restricted_dir,
            ):
                raise ConflictOrDeniedError(
                    "Pi native discovery can reload a restricted resource",
                    code="surface_suppression_unverified",
                )
            _traverse_discovery_root(
                path,
                restricted_paths,
                restricted_identities,
                has_restricted_dir=has_restricted_dir,
                check_restricted=check_res,
                safety_check=safety_check,
            )

        if all_restricted:
            # SYSTEM.md and APPEND_SYSTEM.md are loaded regardless of --no-context-files.
            rule_paths = list(system_prompt_files)
            if not context_disabled:
                rule_paths.extend(context_files)
            for path in rule_paths:
                if _check_path_matches_restricted(
                    path,
                    restricted_paths,
                    restricted_identities,
                    has_restricted_dir=has_restricted_dir,
                ):
                    raise ConflictOrDeniedError(
                        "Pi native discovery can reload a surface-excluded resource",
                        code="surface_suppression_unverified",
                    )

    if extra_extension_groups:
        extra_ext_paths: list[Path] = []
        for option, value, _ in extra_extension_groups:
            if option == "--":
                break
            if option != "--extension" or not value:
                continue
            trimmed = _js_trim(value)
            ref_kind, local_ref = _classify_settings_ref(
                trimmed, cwd, home, allow_remote=True, allow_builtin=True
            )
            if ref_kind == "invalid":
                raise ConflictOrDeniedError(
                    "Pi extension reference cannot be verified",
                    code="surface_suppression_unverified",
                )
            if ref_kind == "builtin":
                continue
            if ref_kind == "non_local":
                if all_restricted:
                    raise ConflictOrDeniedError(
                        "Pi non-local extension cannot be verified against restricted resources",
                        code="surface_suppression_unverified",
                    )
                continue
            assert local_ref is not None
            extra_ext_paths.append(
                Path(local_ref) if ref_kind == "file_url" else _caller_path(local_ref, cwd, home)
            )
        if extra_ext_paths:
            _check_discovery_root_safety(
                extra_ext_paths,
                env,
                denied_roots,
                public_only=effective_public_only,
                check_filename=True,
                protected_identities=protected_identities,
            )
            if all_restricted:
                for path in extra_ext_paths:
                    if _check_path_matches_restricted(
                        path,
                        restricted_paths,
                        restricted_identities,
                        has_restricted_dir=has_restricted_dir,
                    ):
                        raise ConflictOrDeniedError(
                            "Pi native discovery can reload a restricted resource",
                            code="surface_suppression_unverified",
                        )
            for path in extra_ext_paths:
                if _is_blocked_plugin_path(
                    path,
                    blocked_ext_names=blocked_ext_names,
                    blocked_paths=blocked_paths,
                    blocked_identities=blocked_identities,
                    relative_roots=blocked_relative_roots,
                ):
                    continue
                check_extension_dir(path)

    if not settings:
        return

    for item in settings:
        if isinstance(item, tuple):
            config_dir, relative_root, config = item
        else:
            config_dir, relative_root, config = cwd, cwd, item
        abs_relative_root = Path(os.path.abspath(relative_root))
        for key, disabled in (
            ("skills", skill_disabled),
            ("prompts", prompts_disabled),
            ("extensions", ext_disabled),
            ("themes", themes_disabled),
            (
                "packages",
                ext_disabled and skill_disabled and prompts_disabled and themes_disabled,
            ),
        ):
            if disabled:
                continue
            check_entry_list(
                config.get(key),
                config_dir,
                abs_relative_root,
                entry_key=key,
                package_seen=seen_packages,
            )


def _check_isolated_caller_extension_packages(
    groups: Sequence[_ArgGroup],
    resolution: EffectiveResolution,
    loaded_config: LoadedConfig | None,
    *,
    cwd: str,
    agent_dir: str | None = None,
    home: str | None = None,
    env: dict[str, str] | None = None,
    denied_roots: tuple[str, ...] = (),
    blocked_refs: Collection[str] | None = None,
    blocked_ext_names: Collection[str] = (),
    blocked_paths: Collection[Path] = (),
    blocked_identities: Collection[tuple[int, int]] = (),
) -> None:
    """Reject caller ``-e <pkg_dir>`` exposing skills or prompts under resource isolation."""
    all_restricted, _ = _restricted_resource_assets(resolution, loaded_config)
    restricted_paths: tuple[Path, ...] = ()
    restricted_identities: set[tuple[int, int]] = set()
    has_restricted_dir = False
    if all_restricted:
        restricted_paths, restricted_identities, has_restricted_dir = _collect_restricted_index(
            all_restricted
        )
    protected_identities = (
        _collect_protected_identities(
            agent_dir or (str(Path(home) / ".pi" / "agent") if home is not None else ""),
            home or "",
            cwd,
            env,
            denied_roots,
        )
        if agent_dir is not None or home is not None or env is not None
        else frozenset()
    )
    effective_blocked_refs = (
        _blocked_pi_plugin_refs(resolution, loaded_config) if blocked_refs is None else blocked_refs
    )
    if effective_blocked_refs and not (blocked_ext_names or blocked_paths or blocked_identities):
        eff_blocked_ext_names, eff_blocked_paths, eff_blocked_identities = (
            _collect_blocked_plugin_metadata(
                effective_blocked_refs,
                cwd=cwd,
                agent_dir=agent_dir,
                home=home,
                env=env,
                denied_roots=denied_roots,
                protected_identities=protected_identities,
                scan_settings=True,
                scan_project=True,
            )
        )
    else:
        eff_blocked_ext_names = blocked_ext_names
        eff_blocked_paths = blocked_paths
        eff_blocked_identities = blocked_identities
    blocked_relative_roots = tuple(
        Path(os.path.abspath(d)) / "extensions"
        for d in (agent_dir, str(Path(cwd) / _PROJECT_DIR))
        if d is not None
    )
    for option, value, _ in groups:
        if option == "--":
            break
        if option != "--extension" or not value:
            continue
        trimmed = _js_trim(value)
        ref_kind, local_ref = _classify_settings_ref(
            trimmed, cwd, home or "", allow_remote=True, allow_builtin=True
        )
        if ref_kind == "builtin":
            continue
        if ref_kind in ("non_local", "invalid"):
            raise ConflictOrDeniedError(
                "caller non-local or unverifiable Pi extension cannot be used under "
                "resource isolation",
                code="resource_discovery_override",
            )
        assert local_ref is not None
        if ref_kind == "file_url":
            pkg_path = Path(os.path.abspath(local_ref))
        else:
            if (local_ref == "~" or local_ref.startswith("~/")) and home is None:
                continue
            pkg_path = Path(os.path.abspath(_local_path(local_ref, cwd, home or "")))
        pkg_dir = Path(realpath_preserving_io(pkg_path))
        if (
            (
                denied_roots
                and path_uses_denied_instance_root(
                    (pkg_path, pkg_dir), denied_roots, check_overlap=True
                )
            )
            or _is_protected_runtime_path(
                pkg_path, check_filename=True, protected_identities=protected_identities
            )
            or _is_protected_runtime_path(
                pkg_dir, check_filename=True, protected_identities=protected_identities
            )
        ):
            continue
        if _is_blocked_plugin_path(
            pkg_path,
            blocked_ext_names=eff_blocked_ext_names,
            blocked_paths=eff_blocked_paths,
            blocked_identities=eff_blocked_identities,
            relative_roots=blocked_relative_roots,
        ) or (
            pkg_dir != pkg_path
            and _is_blocked_plugin_path(
                pkg_dir,
                blocked_ext_names=eff_blocked_ext_names,
                blocked_paths=eff_blocked_paths,
                blocked_identities=eff_blocked_identities,
                relative_roots=blocked_relative_roots,
            )
        ):
            continue
        try:
            info = os.stat(pkg_path)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            reraise_if_io_error(exc)
            raise ConflictOrDeniedError(
                "caller Pi extension package cannot be verified under resource isolation",
                code="resource_discovery_override",
            ) from None
        if not stat.S_ISDIR(info.st_mode):
            continue
        for subdir in ("skills", "prompts"):
            sub_path = pkg_dir / subdir
            if (
                denied_roots
                and path_uses_denied_instance_root((sub_path,), denied_roots, check_overlap=True)
            ) or _is_protected_runtime_path(
                sub_path, check_filename=True, protected_identities=protected_identities
            ):
                continue
            try:
                sub_info = os.stat(sub_path)
            except (FileNotFoundError, NotADirectoryError):
                continue
            except OSError as exc:
                reraise_if_io_error(exc)
                raise ConflictOrDeniedError(
                    "caller Pi extension package cannot be verified under resource isolation",
                    code="resource_discovery_override",
                ) from None
            if stat.S_ISDIR(sub_info.st_mode):
                raise ConflictOrDeniedError(
                    f"caller Pi extension package exposes {subdir} under resource isolation",
                    code="resource_discovery_override",
                )
        pkg_json = pkg_dir / "package.json"
        if (
            denied_roots
            and path_uses_denied_instance_root((pkg_json,), denied_roots, check_overlap=True)
        ) or _is_protected_runtime_path(
            pkg_json, check_filename=True, protected_identities=protected_identities
        ):
            continue
        if all_restricted and _check_path_matches_restricted(
            pkg_json,
            restricted_paths,
            restricted_identities,
            has_restricted_dir=has_restricted_dir,
        ):
            continue
        try:
            linfo = os.lstat(pkg_json)
        except FileNotFoundError:
            continue
        except OSError as exc:
            reraise_if_io_error(exc)
            raise ConflictOrDeniedError(
                "caller Pi extension package manifest cannot be verified under resource isolation",
                code="resource_discovery_override",
            ) from None
        if not stat.S_ISREG(linfo.st_mode) or linfo.st_nlink > 1:
            raise ConflictOrDeniedError(
                "caller Pi extension package manifest cannot be verified under resource isolation",
                code="resource_discovery_override",
            )
        try:
            package, _ = _read_json_object(
                pkg_dir, "package.json", allow_empty=False, allow_duplicates=True
            )
        except (PathError, ValueError, RecursionError, OSError) as exc:
            reraise_if_io_error(exc)
            raise ConflictOrDeniedError(
                "caller Pi extension package manifest cannot be verified under resource isolation",
                code="resource_discovery_override",
            ) from None
        pi_section = package.get("pi")
        if pi_section is None:
            continue
        if not isinstance(pi_section, dict):
            raise ConflictOrDeniedError(
                "caller Pi extension package manifest cannot be verified under resource isolation",
                code="resource_discovery_override",
            )
        for key in ("skills", "prompts"):
            val = pi_section.get(key)
            if val is not None and val != []:
                raise ConflictOrDeniedError(
                    f"caller Pi extension package exposes {key} under resource isolation",
                    code="resource_discovery_override",
                )


# Detect renamed copies after an upgrade, including the previous Daily footer.
# Historical digests are for suppression only, never launch qualification.
_SUPPRESSED_FOOTERS = (
    (PI_FOOTER.content_size, PI_FOOTER.content_digest),
    (PI_DAILY_FOOTER.content_size, PI_DAILY_FOOTER.content_digest),
    (18382, "dfdcfee3f6fe7ffd495a085e540de268902f0298feaf5621475c60df8b8cc9bc"),
)


def _matches_footer(path: Path, info: os.stat_result) -> bool:
    if (
        not stat.S_ISREG(info.st_mode)
        or path.suffix not in _LOCAL_EXTENSION_SUFFIXES
        or not any(size == info.st_size for size, _ in _SUPPRESSED_FOOTERS)
    ):
        return False
    size = info.st_size
    try:
        raw, opened = safe_read_bytes(path.parent, path.name, max_bytes=size)
        if not os.path.samestat(info, opened):
            raise ValueError("extension changed during read")
    except (PathError, OSError, ValueError) as exc:
        reraise_if_io_error(exc)
        raise ConflictOrDeniedError(
            "Pi extension content could not be verified", code="surface_suppression_unverified"
        ) from None
    return (size, sha256_bytes(raw)) in _SUPPRESSED_FOOTERS


def _path_overlaps_managed_store(path: Path, env: dict[str, str] | None) -> bool:
    """Return True when ``path`` lies inside Sheba's projected or Pi Daily asset stores."""
    lexical = Path(os.path.abspath(path))
    canonical = Path(realpath_preserving_io(path))
    for candidate in (lexical, canonical):
        if _PROJECTION_PATH_RE.search(candidate.as_posix()):
            return True
    if env is None:
        return False
    try:
        state_dir = resolve_state_dir(env).absolute()
    except (ShebaError, OSError, ValueError):
        return False
    for store_root in (state_dir / "projected", state_dir / "pi-daily"):
        for target in (
            Path(os.path.abspath(store_root)),
            Path(realpath_preserving_io(store_root)),
        ):
            for candidate in (lexical, canonical):
                if _path_is_or_under(candidate, target):
                    return True
    return False


def _is_forbidden_digest_candidate(
    path: Path,
    info: os.stat_result | None = None,
    *,
    lexical_path: Path | None = None,
    blocked_paths: Collection[Path] = (),
    blocked_identities: Collection[tuple[int, int]] = (),
    restricted_paths: Sequence[Path] = (),
    restricted_identities: set[tuple[int, int]] | None = None,
    has_restricted_dir: bool = False,
    protected_identities: Collection[tuple[int, int]] = (),
    denied_roots: tuple[str, ...] = (),
    env: dict[str, str] | None = None,
) -> bool:
    """Reject restricted, protected, denied, or managed-store paths before any content read."""
    restricted_ids = restricted_identities if restricted_identities is not None else set()
    checks = (path,) if lexical_path is None or lexical_path == path else (lexical_path, path)
    if blocked_paths:
        for candidate in checks:
            if candidate in blocked_paths or not all(
                parent not in blocked_paths for parent in candidate.parents
            ):
                return True
    if info is not None and blocked_identities and (info.st_dev, info.st_ino) in blocked_identities:
        return True
    if denied_roots and path_uses_denied_instance_root(checks, denied_roots, check_overlap=True):
        return True
    for candidate in checks:
        if _path_overlaps_managed_store(candidate, env):
            return True
        if _is_protected_runtime_path(
            candidate, check_filename=True, protected_identities=protected_identities
        ):
            return True
        if (
            restricted_paths or restricted_ids or has_restricted_dir
        ) and _check_path_matches_restricted(
            candidate,
            restricted_paths,
            restricted_ids,
            has_restricted_dir=has_restricted_dir,
        ):
            return True
    return False


def _hard_limited_extension_discovery(
    cwd: str,
    agent_dir: str,
    home: str,
    references: Sequence[str],
    denied_roots: tuple[str, ...],
    *,
    limit_footer: bool,
    limit_guardrails: bool = True,
    caller_references: Sequence[str] = (),
    blocked_plugin_refs: Collection[str] = (),
    scan_settings: bool = True,
    scan_project: bool = True,
    restricted_paths: Sequence[Path] = (),
    restricted_identities: set[tuple[int, int]] | None = None,
    has_restricted_dir: bool = False,
    protected_identities: Collection[tuple[int, int]] = (),
    env: dict[str, str] | None = None,
) -> tuple[set[str], set[Path], list[_PackageEntry], set[Path]]:
    """Identify known hard-limited extensions before replaying native discovery."""
    restricted_ids = restricted_identities if restricted_identities is not None else set()
    discovery_dirs: tuple[Path, ...] = ()
    if scan_settings:
        discovery_dirs = (
            (Path(agent_dir), Path(cwd) / _PROJECT_DIR) if scan_project else (Path(agent_dir),)
        )
    candidates = set()
    automatic = set()
    configured = set()
    caller_paths = set()
    blocked_refs = set()
    blocked_ext_paths: set[Path] = set()
    candidate_roots: dict[Path, list[Path]] = {}
    direct = set(references)
    caller_direct = set(caller_references)
    blocked_ext_names = _blocked_ext_names(blocked_plugin_refs)
    blocked_paths: set[Path] = set()
    for ref in blocked_plugin_refs:
        if (
            not ref.startswith("ext:")
            and (path := _local_extension_path(ref, cwd, home)) is not None
        ):
            blocked_paths.add(Path(os.path.abspath(path)))
            blocked_paths.add(Path(realpath_preserving_io(path)))
    ext_probe_dirs = (Path(agent_dir) / "extensions", Path(cwd) / _PROJECT_DIR / "extensions")
    for name in blocked_ext_names:
        local_name = name
        with suppress(UnicodeEncodeError):
            local_name = path_from_utf8_surrogateescape(name)
        for ext_dir in ext_probe_dirs:
            for suffix in ("", *_LOCAL_EXTENSION_SUFFIXES):
                blocked_paths.add(Path(realpath_preserving_io(ext_dir / (local_name + suffix))))
    if blocked_plugin_refs:
        meta_dirs: list[Path] = []
        if not scan_settings:
            meta_dirs.extend((Path(agent_dir), Path(cwd) / _PROJECT_DIR))
        elif not scan_project:
            meta_dirs.append(Path(cwd) / _PROJECT_DIR)
        if meta_dirs:
            meta_paths, _ = _scan_settings_blocked_ext_paths(
                meta_dirs,
                cwd=cwd,
                home=home,
                blocked_ext_names=blocked_ext_names,
                denied_roots=denied_roots,
                protected_identities=protected_identities,
                env=env,
                raise_on_escape=True,
            )
            blocked_ext_paths.update(meta_paths)
            blocked_paths.update(meta_paths)
        # Also run metadata-only walk on scanned scopes so blocked files inside packages
        # (e.g. secret-pkg/secret.ts) are always collected without relying on package.json.
        if discovery_dirs:
            scanned_meta_paths, _ = _scan_settings_blocked_ext_paths(
                discovery_dirs,
                cwd=cwd,
                home=home,
                blocked_ext_names=blocked_ext_names,
                denied_roots=denied_roots,
                protected_identities=protected_identities,
                env=env,
                raise_on_escape=True,
            )
            blocked_ext_paths.update(scanned_meta_paths)
            blocked_paths.update(scanned_meta_paths)
    for directory in discovery_dirs:
        if (
            (
                denied_roots
                and path_uses_denied_instance_root((directory,), denied_roots, check_overlap=True)
            )
            or _path_overlaps_managed_store(directory, env)
            or _is_protected_runtime_path(
                directory, check_filename=False, protected_identities=protected_identities
            )
        ):
            continue
        try:
            data, _ = _read_json_object(
                directory, "settings.json", allow_empty=True, allow_duplicates=True
            )
        except (PathError, OSError, ValueError, RecursionError) as exc:
            reraise_if_io_error(exc)
            data = {}
        for key in ("extensions", "packages"):
            entries = data.get(key)
            if not isinstance(entries, list):
                continue
            for entry in entries:
                ref = entry.get("source") if isinstance(entry, dict) else entry
                if not isinstance(ref, str):
                    continue
                trimmed = _js_trim(ref)
                if not trimmed:
                    continue
                if key == "extensions":
                    if trimmed.startswith(("!", "-")):
                        continue
                    effective_ref = trimmed[1:] if trimmed.startswith("+") else trimmed
                else:
                    if trimmed.startswith(("!", "+", "-")):
                        continue
                    effective_ref = trimmed
                relative_root = cwd if directory == Path(cwd) / _PROJECT_DIR else str(directory)
                is_abs_or_url = effective_ref == "~" or effective_ref.startswith(
                    ("/", "~/", "file://")
                )
                path = _local_extension_path(
                    effective_ref, str(directory), home, relative_root=None
                )
                if path is not None and not is_abs_or_url and ".." in Path(effective_ref).parts:
                    abs_path = Path(os.path.abspath(path))
                    if not abs_path.is_relative_to(Path(relative_root).absolute()):
                        if limit_footer or limit_guardrails or blocked_plugin_refs:
                            raise ConflictOrDeniedError(
                                "Pi settings relative extension path escapes its root",
                                code="surface_suppression_unverified",
                            )
                        path = None
                if guardrails_reference(effective_ref) and (
                    path is None or effective_ref.startswith(GUARDRAILS_PACKAGE)
                ):
                    blocked_refs.add(ref)
                if path is not None:
                    normalized = Path(os.path.abspath(path))
                    candidates.add(normalized)
                    configured.add(normalized)
                    candidate_roots.setdefault(normalized, []).append(
                        Path(os.path.abspath(relative_root))
                    )
        extensions = directory / "extensions"
        automatic.add(extensions)
        candidate_roots.setdefault(extensions, []).append(extensions)
        try:
            with _directory_fd(extensions, ()) as fd, os.scandir(fd) as entries:
                for entry in entries:
                    if not entry.name.startswith(".") and not is_protected_segment(entry.name):
                        auto_path = extensions / entry.name
                        automatic.add(auto_path)
                        candidate_roots.setdefault(auto_path, []).append(extensions)
        except FileNotFoundError:
            pass
        except (PathError, OSError, ValueError) as exc:
            reraise_if_io_error(exc)
            if limit_footer:
                raise ConflictOrDeniedError(
                    "Pi extension discovery cannot be verified",
                    code="surface_suppression_unverified",
                ) from None
        candidates.add(directory / "npm" / "node_modules" / GUARDRAILS_PACKAGE)

    for ref in direct:
        path = _local_extension_path(ref, cwd, home)
        if path is None and guardrails_reference(ref):
            blocked_refs.add(ref)
        if path is not None:
            candidates.add(path)
            if ref in caller_direct:
                caller_paths.add(path)

    guardrails_paths: set[Path] = set()
    inspected: set[Path] = set()
    fail_closed_candidates = automatic | configured | caller_paths
    digest_candidates: list[_PackageEntry] = []
    for candidate in sorted(candidates | automatic):
        path = Path(realpath_preserving_io(candidate))
        if _is_forbidden_digest_candidate(
            path,
            lexical_path=candidate,
            blocked_paths=blocked_paths,
            restricted_paths=restricted_paths,
            restricted_identities=restricted_ids,
            has_restricted_dir=has_restricted_dir,
            protected_identities=protected_identities,
            denied_roots=denied_roots,
            env=env,
        ):
            continue
        info: os.stat_result | None = None
        is_dir = False
        if limit_footer or blocked_ext_names:
            try:
                info = path.lstat()
                is_dir = stat.S_ISDIR(info.st_mode)
            except FileNotFoundError:
                info = None
            except (PathError, OSError, ValueError) as exc:
                reraise_if_io_error(exc)
                if limit_footer and candidate in fail_closed_candidates:
                    raise ConflictOrDeniedError(
                        "Pi extension discovery cannot be verified",
                        code="surface_suppression_unverified",
                    ) from None
                info = None
            if blocked_ext_names:
                rel_roots = candidate_roots.get(candidate, ())
                if (
                    _matches_blocked_ext_name(candidate, blocked_ext_names, is_dir=is_dir)
                    or _matches_blocked_ext_name(path, blocked_ext_names, is_dir=is_dir)
                    or any(
                        _matches_blocked_ext_name(
                            candidate, blocked_ext_names, is_dir=is_dir, relative_to=root
                        )
                        for root in rel_roots
                    )
                ):
                    blocked_ext_paths.add(candidate)
                    blocked_ext_paths.add(path)
                    blocked_paths.add(candidate)
                    blocked_paths.add(path)
                    continue
        if limit_footer or (blocked_ext_names and is_dir):
            entries = []
            try:
                if info is not None and is_dir:
                    entries = _package_manifest_entries(
                        path,
                        info,
                        allow_empty=True,
                        blocked_ext_names=blocked_ext_names,
                        blocked_paths=blocked_paths,
                    )
                elif limit_footer and info is not None and stat.S_ISREG(info.st_mode):
                    entries = [(path, info)]
            except FileNotFoundError:
                pass
            except (PathError, OSError, ValueError, ConflictOrDeniedError) as exc:
                reraise_if_io_error(exc)
                if limit_footer and candidate in fail_closed_candidates:
                    message = (
                        exc.message
                        if candidate in caller_paths and isinstance(exc, ConflictOrDeniedError)
                        else "Pi extension discovery cannot be verified"
                    )
                    raise ConflictOrDeniedError(
                        message,
                        code="surface_suppression_unverified",
                    ) from None
            for entry_path, entry_info in entries:
                if _is_forbidden_digest_candidate(
                    entry_path,
                    entry_info,
                    blocked_paths=blocked_paths,
                    restricted_paths=restricted_paths,
                    restricted_identities=restricted_ids,
                    has_restricted_dir=has_restricted_dir,
                    protected_identities=protected_identities,
                    denied_roots=denied_roots,
                    env=env,
                ):
                    continue
                if blocked_ext_names and _matches_blocked_ext_name(
                    entry_path,
                    blocked_ext_names,
                    is_dir=stat.S_ISDIR(entry_info.st_mode),
                    relative_to=path,
                ):
                    blocked_ext_paths.add(entry_path)
                    blocked_paths.add(entry_path)
                    continue
                if limit_footer:
                    digest_candidates.append((entry_path, entry_info))

        roots = [path]
        if path.name == "extensions":
            roots.append(path.parent)
        for entrypoint in GUARDRAILS_ALL_ENTRYPOINTS:
            parts = Path(entrypoint).parent.parts
            directory = path.parent if path.name in _EXTENSION_INDEXES else path
            if directory.parts[-len(parts) :] == parts:
                roots.append(directory.parents[len(parts) - 1])
        for root in roots:
            if root in inspected:
                continue
            inspected.add(root)
            if (
                not root.is_dir()
                or _matches_blocked_ext_name(root, blocked_ext_names, is_dir=True)
                or _is_forbidden_digest_candidate(
                    root,
                    blocked_paths=blocked_paths,
                    restricted_paths=restricted_paths,
                    restricted_identities=restricted_ids,
                    has_restricted_dir=has_restricted_dir,
                    protected_identities=protected_identities,
                    denied_roots=denied_roots,
                    env=env,
                )
            ):
                continue
            known_path = guardrails_reference(str(root))
            manifest = None
            try:
                manifest, _ = _read_package_manifest(
                    root,
                    blocked_ext_names=blocked_ext_names,
                    blocked_paths=blocked_paths,
                )
                if not known_path and (manifest or {}).get("name") != GUARDRAILS_PACKAGE:
                    continue
                if manifest is None or manifest.get("name") != GUARDRAILS_PACKAGE:
                    raise ValueError("missing Guardrails package identity")
                members = set()
                for entrypoint in GUARDRAILS_ALL_ENTRYPOINTS:
                    directory_parts = Path(entrypoint).parent.parts
                    indexed = {
                        member[0]
                        for name in _EXTENSION_INDEXES
                        if (member := _package_entry(root, (*directory_parts, name))) is not None
                        and stat.S_ISREG(member[1].st_mode)
                    }
                    if not indexed and entrypoint in GUARDRAILS_ENTRYPOINTS:
                        raise ValueError("missing Guardrails package entrypoint")
                    members.update(indexed)
            except (PathError, OSError, ValueError, RecursionError) as exc:
                reraise_if_io_error(exc)
                if not known_path and (manifest or {}).get("name") != GUARDRAILS_PACKAGE:
                    continue
                raise ConflictOrDeniedError(
                    "Guardrails package entrypoints cannot be verified",
                    code="surface_suppression_unverified",
                ) from None
            guardrails_paths.update(members)
    return blocked_refs, guardrails_paths, digest_candidates, blocked_ext_paths


def _project_extensions(
    parsed: ParsedHostArgs,
    resolution: EffectiveResolution,
    loaded_config: LoadedConfig | None,
    agent_dir: str,
    home: str,
    *,
    for_readiness: bool = False,
    denied_roots: tuple[str, ...] = (),
    extension_identities: list[tuple[str, int, int, int, int]] | None = None,
    managed_extensions: Sequence[PiDailyExtensionRef] = (),
    has_managed_pre_trust: bool = False,
    env: dict[str, str] | None = None,
) -> tuple[_ArgGroup, ...]:
    groups = parsed.parsed_groups or tuple(_arg_groups(parsed.passthrough_args))
    enabled = [plugin for plugin in resolution.plugins_enabled if plugin.host is HostId.PI]
    blocked_refs = _blocked_pi_plugin_refs(resolution, loaded_config)
    blocked_ext_names = _blocked_ext_names(blocked_refs)
    all_restricted, _ = _restricted_resource_assets(resolution, loaded_config)
    restricted_paths: tuple[Path, ...] = ()
    restricted_identities: set[tuple[int, int]] = set()
    has_restricted_dir = False
    if all_restricted:
        restricted_paths, restricted_identities, has_restricted_dir = _collect_restricted_index(
            all_restricted
        )
    protected_identities = _collect_protected_identities(
        agent_dir, home, parsed.effective_cwd, env, denied_roots
    )
    caller_no_extensions = any(flag in _NO_EXTENSIONS for flag, _, _ in groups)
    approval_override = _project_trust_override(groups)
    guardrails_paths = set()
    digest_candidates = []
    footer_paths = set()
    hard_refs = set()
    blocked_ext_paths: set[Path] = set()
    context = resolution.surface_context
    if context is not None and context.entry_mode is not None:
        limit_guardrails = (
            context.surface not in PI_GUARDRAILS.allowed_surfaces
            or PI_GUARDRAILS.qualification is not CapabilityState.PASSED
        )
        hard_refs, guardrails_paths, digest_candidates, blocked_ext_paths = (
            _hard_limited_extension_discovery(
                parsed.effective_cwd,
                agent_dir,
                home,
                (
                    *parsed.caller_extensions,
                    *(plugin.native_ref for plugin in enabled),
                ),
                denied_roots,
                limit_footer=context.surface not in PI_FOOTER.allowed_surfaces,
                limit_guardrails=limit_guardrails,
                caller_references=parsed.caller_extensions,
                blocked_plugin_refs=blocked_refs,
                scan_settings=not caller_no_extensions,
                scan_project=approval_override != "untrusted",
                restricted_paths=restricted_paths,
                restricted_identities=restricted_identities,
                has_restricted_dir=has_restricted_dir,
                protected_identities=protected_identities,
                env=env,
            )
        )
    elif blocked_refs and blocked_ext_names:
        meta_paths, _ = _scan_settings_blocked_ext_paths(
            (Path(agent_dir), Path(parsed.effective_cwd) / _PROJECT_DIR),
            cwd=parsed.effective_cwd,
            home=home,
            blocked_ext_names=blocked_ext_names,
            denied_roots=denied_roots,
            protected_identities=protected_identities,
            env=env,
            raise_on_escape=True,
        )
        blocked_ext_paths.update(meta_paths)
    if not blocked_refs:
        footer_paths.update(
            file
            for file, info in digest_candidates
            if not _is_forbidden_digest_candidate(
                file,
                info,
                restricted_paths=restricted_paths,
                restricted_identities=restricted_identities,
                has_restricted_dir=has_restricted_dir,
                protected_identities=protected_identities,
                denied_roots=denied_roots,
                env=env,
            )
            and not _matches_blocked_ext_name(file, blocked_ext_names, is_dir=False)
            and _matches_footer(file, info)
        )
    hard_paths = guardrails_paths | footer_paths
    if (
        not enabled
        and not blocked_refs
        and not parsed.caller_extensions
        and not hard_paths
        and not hard_refs
        and not managed_extensions
    ):
        return groups

    restrict_discovery = bool(blocked_refs or hard_paths or hard_refs) or any(
        (source := resolution.provenance.get(f"plugin:{plugin.id}")) is not None
        and source.source_layer
        in (SourceLayer.PROJECT, SourceLayer.MACHINE_CLONE, SourceLayer.PROFILE)
        for plugin in enabled
    )
    enabled_refs = [plugin.native_ref for plugin in enabled]
    cwd = parsed.effective_cwd
    keep_discovered = restrict_discovery and not any(
        flag in _NO_EXTENSIONS for flag, _, _ in groups
    )
    no_extensions = ("--no-extensions", None, ("--no-extensions",))
    pre_trust_groups = (no_extensions, *groups) if restrict_discovery else groups
    agent_extensions = Path(agent_dir) / "extensions"
    project_settings_dir = os.path.join(cwd, _PROJECT_DIR)
    project_extensions = Path(project_settings_dir) / "extensions"
    authorized_roots = [agent_extensions]
    sources: dict[Path, tuple[Path, bool]] = {}
    available: dict[Path, tuple[Path, bool]] = {}
    auto_entries: dict[Path, Path] = {}
    global_sources: dict[Path, tuple[Path, bool]] = {}
    pre_blocked_paths = _blocked_ext_paths_from_refs(blocked_refs, cwd, home) | blocked_ext_paths
    approval = _project_trust_override(groups)
    verify_replay_trust = (
        keep_discovered
        and approval is None
        and _has_pre_trust_extensions(
            project_settings_dir,
            blocked_ext_names=blocked_ext_names,
            blocked_paths=pre_blocked_paths,
        )
    )
    project_scope = None

    if keep_discovered or any(ref.startswith("ext:") for ref in (*enabled_refs, *blocked_refs)):
        if keep_discovered:
            approval = _effective_project_trust(
                cwd,
                agent_dir,
                pre_trust_groups,
                home=home,
                has_injected_extensions=bool(managed_extensions) or has_managed_pre_trust,
                for_readiness=for_readiness,
                blocked_ext_names=blocked_ext_names,
                blocked_paths=pre_blocked_paths,
            )
        elif approval is None:
            # Include saved-trusted entries when checking an ext: identifier for ambiguity.
            approval, _ = _observe_trust(
                cwd,
                agent_dir,
                home=home,
                blocked_ext_names=blocked_ext_names,
                blocked_paths=pre_blocked_paths,
            )
        project_trusted = approval == "trusted"
        need_settings_sources = keep_discovered or any(
            ref.startswith("ext:") for ref in enabled_refs
        )
        agent_entries = _extension_entries(
            agent_extensions,
            read_manifest=need_settings_sources,
            blocked_ext_names=blocked_ext_names,
            blocked_paths=pre_blocked_paths,
        )
        project_entries = _extension_entries(
            project_extensions,
            read_manifest=project_trusted or verify_replay_trust,
            blocked_ext_names=blocked_ext_names,
            blocked_paths=pre_blocked_paths,
        )
        project_scope = (project_settings_dir, cwd, project_entries)
        agent_scope = (agent_dir, agent_dir, agent_entries)
        scopes = [agent_scope]
        if project_trusted:
            authorized_roots.append(project_extensions)
            scopes.insert(0, project_scope)
        sources = (
            _settings_extension_sources(
                scopes,
                home,
                blocked_ext_names=blocked_ext_names,
                blocked_paths=pre_blocked_paths,
            )
            if need_settings_sources
            else {}
        )
        if verify_replay_trust:
            global_sources = (
                _settings_extension_sources(
                    [agent_scope],
                    home,
                    blocked_ext_names=blocked_ext_names,
                    blocked_paths=pre_blocked_paths,
                )
                if project_trusted
                else sources
            )
        auto_entries = agent_entries | project_entries
        available = sources.copy()
        # Explicit caller paths can include untrusted project entries. Keep them in the deny check.
        for path, origin in auto_entries.items():
            available.setdefault(path, (origin, False))

    project_sources = (
        _settings_extension_sources(
            [project_scope],
            home,
            blocked_ext_names=blocked_ext_names,
            blocked_paths=pre_blocked_paths,
        )
        if project_scope is not None and verify_replay_trust
        else {}
    )
    for path, record in project_sources.items():
        available.setdefault(path, record)

    def named_extensions(
        name: str, entries: dict[Path, tuple[Path, bool]]
    ) -> dict[Path, list[Path]]:
        with suppress(UnicodeEncodeError):
            name = path_to_utf8_surrogateescape(name)
        matches: dict[Path, list[Path]] = {}
        for path, (origin, _) in entries.items():
            if path_to_utf8_surrogateescape(origin.name) == name:
                matches.setdefault(origin, []).append(path)
            elif path_to_utf8_surrogateescape(path.stem) == name:
                matches.setdefault(path, []).append(path)
        return matches

    def reference_path(ref: str) -> Path:
        return _local_extension_path(ref, cwd, home) or Path(_local_path(ref, cwd, home)).absolute()

    def canonical_path(ref: str) -> Path:
        return Path(realpath_preserving_io(reference_path(ref)))

    indexed = {
        (path := canonical_path(str(entry))).parent: path
        for entry in auto_entries
        if entry.name in _EXTENSION_INDEXES
    }

    blocked_paths = (
        hard_paths
        | blocked_ext_paths
        | {canonical_path(ref) for ref in blocked_refs if not ref.startswith("ext:")}
    )
    # Probe identifier candidates that discovery skips, including hardlinks to managed entries.
    for ref in blocked_refs:
        if not ref.startswith("ext:"):
            continue
        name = ref.removeprefix("ext:")
        with suppress(UnicodeEncodeError):
            name = path_from_utf8_surrogateescape(name)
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
        if path_uses_denied_instance_root((path,), denied_roots):
            return None
        try:
            return path.stat()
        except (FileNotFoundError, NotADirectoryError):
            return None
        except (OSError, ValueError) as exc:
            reraise_if_io_error(exc)
            raise ConflictOrDeniedError("Pi extension identity cannot be verified") from None

    def extension_members(
        path: Path, *, reference_path: Path | None = None, allow_empty: bool = False
    ) -> Iterator[tuple[Path, os.stat_result | None]]:
        info = extension_stat(path)
        yield path, info
        if info is not None and stat.S_ISDIR(info.st_mode):
            if reference_path is not None and reference_path != path:
                raise ConflictOrDeniedError("Pi extension package path must not traverse symlinks")
            yield from _package_manifest_entries(
                path,
                info,
                allow_empty=allow_empty,
                blocked_ext_names=blocked_ext_names,
                blocked_paths=blocked_paths,
            )

    guardrails_identities = {
        (info.st_dev, info.st_ino)
        for path in guardrails_paths
        if (info := extension_stat(path)) is not None
    }
    blocked_identities: set[tuple[int, int]] = set()
    for path in blocked_paths:
        info = extension_stat(path)
        if info is None:
            continue
        blocked_identities.add((info.st_dev, info.st_ino))
        if stat.S_ISDIR(info.st_mode):
            _, sub_ids = _walk_blocked_dir_metadata(
                Path(realpath_preserving_io(path)),
                denied_roots=denied_roots,
                protected_identities=protected_identities,
                env=env,
                collect_all_files=True,
            )
            blocked_identities.update(sub_ids)

    def _is_blocked_extension(ref: str) -> bool:
        if (
            context is not None
            and context.entry_mode is not None
            and (ref in hard_refs or guardrails_reference(ref))
        ):
            return True
        if ref.startswith("ext:"):
            name = ref.removeprefix("ext:")
            return ref in blocked_refs or any(
                _is_blocked_extension(str(file))
                for files in named_extensions(name, available).values()
                for file in files
            )
        path = canonical_path(ref)
        key = indexed.get(path, path)
        if (
            path in blocked_paths
            or any(member.is_relative_to(path) for member in hard_paths)
            or key in blocked_paths
            or not blocked_paths.isdisjoint(key.parents)
        ):
            return True
        if blocked_ext_names:
            path_info = extension_stat(path)
            path_is_dir = path_info is not None and stat.S_ISDIR(path_info.st_mode)
            if _matches_blocked_ext_name(
                path, blocked_ext_names, is_dir=path_is_dir
            ) or _matches_blocked_ext_name(key, blocked_ext_names, is_dir=path_is_dir):
                return True
        members = list(
            extension_members(path, reference_path=Path(os.path.abspath(reference_path(ref))))
        )
        if any(
            member in blocked_paths
            or not blocked_paths.isdisjoint(member.parents)
            or (info is not None and (info.st_dev, info.st_ino) in blocked_identities)
            or (
                blocked_ext_names
                and _matches_blocked_ext_name(
                    member,
                    blocked_ext_names,
                    is_dir=info is not None and stat.S_ISDIR(info.st_mode),
                    relative_to=path,
                )
            )
            for member, info in members
        ):
            return True
        if any(
            info is not None
            and (
                (member != path and info.st_nlink != 1)
                or (
                    bool(blocked_refs)
                    and member == path
                    and stat.S_ISREG(info.st_mode)
                    and info.st_nlink != 1
                )
            )
            for member, info in members
        ):
            raise ConflictOrDeniedError("Pi extension package entry point has multiple hard links")
        return False

    if blocked_refs and any(_is_blocked_extension(ref) for ref in parsed.caller_extensions):
        raise ConflictOrDeniedError(
            "caller extension matches an unauthorized or disabled Sheba plugin",
            code="unauthorized_plugin_override",
        )
    if blocked_refs:
        # Resolve disabled and unauthorized paths, package members and inode aliases
        # before opening any extension for Footer digest matching.
        for file, info in digest_candidates:
            identity = (info.st_dev, info.st_ino)
            if (
                not _is_forbidden_digest_candidate(
                    file,
                    info,
                    blocked_paths=blocked_paths,
                    blocked_identities=blocked_identities,
                    restricted_paths=restricted_paths,
                    restricted_identities=restricted_identities,
                    has_restricted_dir=has_restricted_dir,
                    protected_identities=protected_identities,
                    denied_roots=denied_roots,
                    env=env,
                )
                and not _matches_blocked_ext_name(file, blocked_ext_names, is_dir=False)
                and _matches_footer(file, info)
            ):
                footer_paths.add(file)
                blocked_identities.add(identity)
        hard_paths.update(footer_paths)
        blocked_paths.update(footer_paths)

    if (not blocked_refs or footer_paths) and any(
        _is_blocked_extension(ref) for ref in parsed.caller_extensions
    ):
        raise ConflictOrDeniedError(
            "caller extension matches an unauthorized or disabled Sheba plugin",
            code="unauthorized_plugin_override",
        )

    remaining_project_paths = [
        path
        for path, (_, enabled) in project_sources.items()
        if enabled and not _is_blocked_extension(str(path))
    ]

    def require_resolved_trust(trust: str | None) -> None:
        if remaining_project_paths and trust == "unresolved":
            raise ConflictOrDeniedError(
                "cannot safely replay project extensions while project trust is unresolved, "
                "pass --approve or --no-approve",
                code="project_trust_unresolved",
            )

    require_resolved_trust(approval)
    # Deduplication may map a package directory to its index. Keep the actual
    # loaded paths for the fingerprint so every resolved package member is covered.
    loaded_paths = {canonical_path(ref) for ref in parsed.caller_extensions}
    seen = {indexed.get(path, path) for path in loaded_paths}
    enabled_paths = []
    all_blocked_paths = pre_blocked_paths | blocked_paths
    for ref in enabled_refs:
        if ref.startswith("ext:"):
            name = ref.removeprefix("ext:")
            with suppress(UnicodeEncodeError):
                name = path_from_utf8_surrogateescape(name)
            matches = {
                origin: entries
                for origin, entries in named_extensions(name, sources).items()
                if all(
                    _is_verified_extension(
                        entry,
                        blocked_ext_names=blocked_ext_names,
                        blocked_paths=all_blocked_paths,
                    )
                    for entry in entries
                )
            }
            if not matches and name and name not in (".", "..") and Path(name).name == name:
                # Explicit names may also refer to local entries Pi does not auto-discover.
                for root in authorized_roots:
                    for suffix in ("", *_LOCAL_EXTENSION_SUFFIXES):
                        path = root / (name + suffix)
                        if _is_verified_extension(
                            path,
                            blocked_ext_names=blocked_ext_names,
                            blocked_paths=all_blocked_paths,
                        ):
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

    injected: list[_ArgGroup] = [no_extensions] if restrict_discovery else []
    if restrict_discovery:
        groups = tuple(group for group in groups if group[0] not in _NO_EXTENSIONS)

    paths = dict.fromkeys(enabled_paths, True)
    if keep_discovered:
        for path, (_, enabled) in sources.items():
            if enabled:
                paths.setdefault(path, False)
    has_injected_pre_trust = False
    for path, required in paths.items():
        if not _is_verified_extension(
            path,
            blocked_ext_names=blocked_ext_names,
            blocked_paths=all_blocked_paths,
        ):
            if required:
                raise MissingBindingError(
                    "Pi plugin extension could not be resolved", code="missing_plugin_binding"
                )
            continue
        ref = str(path)
        canonical = canonical_path(ref)
        key = indexed.get(canonical, canonical)
        if (
            required
            and context is not None
            and context.surface is Surface.TERMINAL_TUI
            and any(
                member in guardrails_paths
                or (info is not None and (info.st_dev, info.st_ino) in guardrails_identities)
                for member, info in extension_members(key)
            )
        ):
            raise ConflictOrDeniedError(
                "Pi Guardrails is unverified for ordinary terminal launches",
                code="pi_guardrails_unverified",
            )
        if key in seen or _is_blocked_extension(ref):
            continue
        injected.append(("--extension", ref, ("-e", ref)))
        has_injected_pre_trust |= required or (path in global_sources and global_sources[path][1])
        seen.add(key)
        loaded_paths.add(canonical)
    if remaining_project_paths and (
        has_injected_pre_trust or managed_extensions or has_managed_pre_trust
    ):
        require_resolved_trust(
            _effective_project_trust(
                cwd,
                agent_dir,
                pre_trust_groups,
                home=home,
                has_injected_extensions=True,
                for_readiness=for_readiness,
                blocked_ext_names=blocked_ext_names,
                blocked_paths=all_blocked_paths,
            )
        )
    if extension_identities is not None and context is not None:
        extension_identities.extend(
            (str(member), info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
            for path in sorted(blocked_paths | loaded_paths)
            for member, info in sorted(extension_members(path, allow_empty=True))
            if info is not None
        )
    return (*injected, *groups)


_SKILL_YAML_ENTRY = re.compile(r"( *)([a-zA-Z_][a-zA-Z0-9_.-]*):(?:[ \t]+(.*))?")
_SKILL_YAML_BLOCK = re.compile(r"[|>](?:[+-]([1-9])?|([1-9])[+-]?)?")
_SKILL_YAML_NON_STRING = re.compile(
    r"~|[Nn]ull|NULL|[Tt]rue|TRUE|[Ff]alse|FALSE|0x[0-9a-fA-F]+|0o[0-7]+"
    r"|[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?"
    r"|[+-]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN)"
)


def _skill_yaml_scalar(raw: str) -> str | None:
    if raw.startswith(('"', "'")):
        if raw.startswith('"'):
            value, end = json.JSONDecoder().raw_decode(raw)
        else:
            match = re.match(r"'((?:[^']|'')*)'", raw)
            if match is None:
                raise ValueError("unterminated quoted scalar")
            value, end = match[1].replace("''", "'"), match.end()
        if not re.fullmatch(r"(?:[ \t]+#.*|[ \t]*)", raw[end:]):
            raise ValueError("invalid quoted scalar suffix")
        return value
    value = re.split(r"[ \t]+#", raw, maxsplit=1)[0].rstrip()
    if re.search(r"^[][{},&*!|>%@`#]|^[-?](?:[ \t]|$)|:(?:[ \t]|$)", value):
        raise ValueError("invalid or unsupported plain scalar")
    return None if _SKILL_YAML_NON_STRING.fullmatch(value) else value


def _has_pi_skill_description(markdown: bytes) -> bool:
    from sheba.resources.collect import skill_frontmatter

    # Recognize the skill format's block mapping without a runtime YAML dependency.
    # Ambiguous syntax is rejected before Pi can silently omit the skill.
    frontmatter = skill_frontmatter(markdown)
    if re.search(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", frontmatter):
        return False
    lines = iter(frontmatter.split("\n"))
    levels: list[tuple[int, set[str]]] = [(0, set())]
    line = next(lines, None)
    can_open_mapping = False
    has_description = False
    try:
        while line is not None:
            if not line.strip() or line.lstrip().startswith("#"):
                line = next(lines, None)
                continue
            entry = _SKILL_YAML_ENTRY.fullmatch(line)
            if entry is None:
                return False
            indent, key, raw = len(entry[1]), entry[2], entry[3] or ""
            if can_open_mapping and indent > levels[-1][0]:
                levels.append((indent, set()))
            while indent < levels[-1][0]:
                levels.pop()
            level, keys = levels[-1]
            if indent != level or key in keys or _SKILL_YAML_NON_STRING.fullmatch(key):
                return False
            keys.add(key)
            line = next(lines, None)
            can_open_mapping = not raw or raw.startswith("#")
            if block := _SKILL_YAML_BLOCK.fullmatch(
                re.split(r"[ \t]+#", raw, maxsplit=1)[0].rstrip()
            ):
                explicit_indent = int(block[1] or block[2] or "0")
                block_indent = indent + explicit_indent
                leading_blank_max = 0
                value = ""
                while line is not None:
                    if "\t" in line[: len(line) - len(line.lstrip(" \t"))]:
                        return False
                    width = len(line) - len(line.lstrip(" "))
                    if line.strip():
                        if width <= indent:
                            break
                        if block_indent == indent:
                            block_indent = width
                        if leading_blank_max > block_indent:
                            return False
                        if width < block_indent:
                            return False
                        value = line.strip()
                    elif not value:
                        leading_blank_max = max(leading_blank_max, len(line))
                        if explicit_indent and leading_blank_max > block_indent:
                            return False
                    line = next(lines, None)
            elif not can_open_mapping:
                value = _skill_yaml_scalar(raw)
                if not raw.startswith(('"', "'")):
                    parts = [value] if value is not None else []
                    while line is not None:
                        if not line.strip():
                            line = next(lines, None)
                            continue
                        width = len(line) - len(line.lstrip(" "))
                        if width <= indent:
                            break
                        stripped = line.lstrip(" ")
                        if stripped.startswith("#"):
                            line = next(lines, None)
                            continue
                        cont = _skill_yaml_scalar(stripped)
                        if cont is None:
                            # Continuation line with non-string token turns the whole multiline
                            # plain scalar into a string in YAML.
                            cont = re.split(r"[ \t]+#", stripped, maxsplit=1)[0].rstrip()
                        parts.append(cont)
                        line = next(lines, None)
                    if len(parts) > 1:
                        value = " ".join(parts)
            else:
                value = None
            if indent == 0 and key == "description":
                has_description = bool(value and value.strip(JS_TRIM_CHARS))
    except ValueError:
        return False
    return has_description


def _render_pi_resources(
    generation_root: str, items: tuple[ResourceRenderInput, ...]
) -> ResourceRenderPlan:
    args: list[str] = []
    for entry in items:
        if entry.item.kind is ResourceKind.SKILL:
            skill_root = Path("items") / entry.item.item_key
            (markdown,) = (
                out.content
                for out in entry.files
                if Path(out.relative_path) == skill_root / "SKILL.md"
            )
            if not _has_pi_skill_description(markdown):
                raise InvalidInputError(
                    "Pi skill SKILL.md requires a non-empty string description in YAML frontmatter",
                    code="invalid_pi_skill_description",
                )
            args.extend(("--skill", str(Path(generation_root) / "items" / entry.item.item_key)))
        elif entry.item.kind is ResourceKind.RULE:
            (rule,) = entry.files
            args.extend(("--append-system-prompt", str(Path(generation_root) / rule.relative_path)))
        else:
            raise ConflictOrDeniedError(
                "Pi MCP projection is unverified", code="resource_projection_unverified"
            )
    return ResourceRenderPlan(
        item_outputs=tuple(output for entry in items for output in entry.files),
        args=tuple(args),
    )


@dataclass(frozen=True)
class _PiAssistantPlan:
    groups: tuple[_ArgGroup, ...]
    trust: Literal["trusted", "untrusted", "unresolved"]
    agent_settings: dict[str, object]
    candidates: list[dict[str, object]]
    startup_settings: tuple[dict[str, object], ...]
    layer_branches: tuple[tuple[dict[str, object], ...], ...]
    has_active_extensions: bool
    pi_plan: PiDailyPlan | None
    extension_identities: list[tuple[str, int, int, int, int]]
    settings_with_dirs: tuple[tuple[str, str, Mapping[str, object]], ...]
    internal_no_extensions: bool
    replay_codemode: bool
    has_native_extensions: bool = False
    guardrails_codemode_enabled: bool | None = None
    guardrails_error: GuardrailsError | None = None
    guardrails_candidates: list[dict[str, object]] | None = None

    @property
    def endpoint_candidates(self) -> list[dict[str, object]]:
        # Endpoint policy also checks routes a pending Guardrails launch could select.
        return self.guardrails_candidates or self.candidates


def _resolve_native_append_prefix(
    cwd: str,
    agent_dir: str,
    trust: Literal["trusted", "untrusted", "unresolved"],
    *,
    env: dict[str, str],
    denied_roots: tuple[str, ...],
    public_only: bool,
    unknown_workspace: bool,
    has_required_v1_rules: bool,
    has_optional_daily_rules: bool,
    caller_has_append: bool,
) -> tuple[tuple[str, ...], bool, tuple[tuple[str, object], ...]]:
    """Verify effective native APPEND_SYSTEM.md using metadata only.

    Returns ``(append_prefix, unverified, observations)``.
    """
    if caller_has_append:
        return (), False, ()
    if not has_required_v1_rules and not has_optional_daily_rules:
        return (), False, ()

    project_append = Path(cwd) / _PROJECT_DIR / "APPEND_SYSTEM.md"
    agent_append = Path(agent_dir) / "APPEND_SYSTEM.md"
    guard_native_roots_before_private_denial((project_append, agent_append), env, denied_roots)
    if denied_roots and path_uses_denied_instance_root(
        (project_append, agent_append), denied_roots, check_overlap=True
    ):
        if public_only:
            raise _session_workspace_denied()
        raise ConflictOrDeniedError(
            "native root overlaps an unauthorized private instance",
            code="private_instance_denied",
        )
    reject_protected_path(project_append)
    reject_protected_path(agent_append)

    proj_meta = _safe_lstat_metadata(project_append, root=Path(cwd))
    agent_meta = _safe_lstat_metadata(agent_append, root=Path(agent_dir))
    observations: tuple[tuple[str, object], ...] = (
        ("project_append", (str(project_append), cwd, proj_meta)),
        ("agent_append", (str(agent_append), agent_dir, agent_meta)),
    )

    def handle_unverified() -> tuple[tuple[str, ...], bool, tuple[tuple[str, object], ...]]:
        if has_required_v1_rules:
            raise ConflictOrDeniedError(
                "native Pi APPEND_SYSTEM.md cannot be verified",
                code="native_append_unverified",
            )
        return (), True, observations

    if unknown_workspace:
        return handle_unverified()

    proj_state, proj_reg, proj_link, proj_nlink = proj_meta[:4]
    agent_state, agent_reg, agent_link, agent_nlink = agent_meta[:4]

    def verified_regular(state: str, is_reg: bool, is_link: bool, nlink: int | None) -> bool:
        return state == "present" and is_reg and not is_link and nlink == 1

    if trust == "unresolved":
        if proj_state != "absent":
            # Untrusted branch ignores project APPEND_SYSTEM.md while trusted uses it.
            return handle_unverified()
        if agent_state == "unverified":
            return handle_unverified()
        if agent_state == "present":
            if not verified_regular(agent_state, agent_reg, agent_link, agent_nlink):
                return handle_unverified()
            return (str(agent_append),), False, observations
        return (), False, observations

    if trust == "trusted":
        if proj_state == "unverified":
            return handle_unverified()
        if proj_state == "present":
            if not verified_regular(proj_state, proj_reg, proj_link, proj_nlink):
                return handle_unverified()
            return (str(project_append),), False, observations
        if agent_state == "unverified":
            return handle_unverified()
        if agent_state == "present":
            if not verified_regular(agent_state, agent_reg, agent_link, agent_nlink):
                return handle_unverified()
            return (str(agent_append),), False, observations
        return (), False, observations

    # trust == "untrusted"
    if agent_state == "unverified":
        return handle_unverified()
    if agent_state == "present":
        if not verified_regular(agent_state, agent_reg, agent_link, agent_nlink):
            return handle_unverified()
        return (str(agent_append),), False, observations
    return (), False, observations


def _is_codemode_extension_group(group: _ArgGroup) -> bool:
    option, value, _ = group
    return (
        option == "--extension"
        and value is not None
        and _js_trim(value) == PI_DAILY_CODEMODE_BUILTIN
    )


def _evaluate_daily_guardrails(
    *,
    pi_intent,
    parsed: ParsedHostArgs,
    resolution: EffectiveResolution,
    loaded_config: LoadedConfig | None,
    groups: tuple[_ArgGroup, ...],
    trust: Literal["trusted", "untrusted", "unresolved"],
    agent_settings: dict[str, object],
    candidates: list[dict[str, object]],
    layer_branches: tuple[tuple[dict[str, object], ...], ...],
    agent_dir: str,
    cwd: str,
    env: dict[str, str],
    real_binary: str | None,
    denied_roots: tuple[str, ...],
    public_only: bool,
    footer_planned: bool,
    codemode_enabled: bool,
    assistant_blocked_ext_names: Collection[str],
    assistant_blocked_paths: Collection[Path],
    evidence_table: Sequence[DailyGuardrailsEvidenceRecord] | None = None,
) -> tuple[
    PiDailyGuardrailsState | None,
    SurfaceDecision | None,
    GuardrailsError | None,
    tuple[tuple[str, object], ...],
]:
    """Evaluate Daily-profile Guardrails intent without opening any policy or secret file."""
    if not pi_intent.guardrails_requested:
        return None, None, None, ()
    context = resolution.surface_context
    if not pi_intent.is_assistant or (
        context is not None and context.surface not in PI_GUARDRAILS.allowed_surfaces
    ):
        return (
            build_guardrails_state(
                requested=True,
                planned=False,
                materialization="not_checked",
                qualification=CapabilityState.UNVERIFIED,
                detail=None,
            ),
            SurfaceDecision("pi.guardrails", "excluded", "terminal_ui_only"),
            None,
            (),
        )
    if context is None or context.surface is not Surface.TERMINAL_TUI:
        err = GuardrailsError(
            "Pi Guardrails launch surface cannot be verified",
            detail="extension_conflict",
        )
        return (
            build_guardrails_state(
                requested=True,
                planned=False,
                materialization="not_checked",
                qualification=CapabilityState.UNVERIFIED,
                detail="extension_conflict",
            ),
            SurfaceDecision("pi.guardrails", "blocked", "pi_guardrails_unverified"),
            err,
            (),
        )

    materialization: Literal["not_checked", "missing", "verified", "invalid"] = "not_checked"
    qualification = CapabilityState.UNVERIFIED

    def _fail(detail: str, message: str, hint: str | None = None):
        err = GuardrailsError(message, detail=detail, hint=hint)
        return (
            build_guardrails_state(
                requested=True,
                planned=False,
                materialization=materialization,
                qualification=qualification,
                detail=detail,
            ),
            SurfaceDecision("pi.guardrails", "blocked", "pi_guardrails_unverified"),
            err,
            (),
        )

    if public_only or parsed.has_unverifiable_session_workspace or parsed.can_restore_session_model:
        return _fail(
            "workspace_unknown",
            "Pi Guardrails requires a verifiable workspace without unknown session resume",
        )
    if not (context.stdin_tty and context.stdout_tty):
        return _fail(
            "extension_conflict",
            "Pi Guardrails requires a real dual TTY",
        )
    try:
        policy_obs = check_guardrails_policy_overrides(cwd, agent_dir)
    except GuardrailsError as exc:
        return _fail(exc.detail, exc.message, exc.hint)

    caller_groups = tuple(
        group for group in parsed.parsed_groups if not _is_codemode_extension_group(group)
    )
    if (
        pi_intent.caller_no_extensions
        or any(
            group[0] == "--extension" and not _is_codemode_extension_group(group)
            for group in groups
        )
        or any(plugin.host is HostId.PI for plugin in resolution.plugins_enabled)
        or _has_active_extensions(
            cwd,
            agent_dir,
            caller_groups,
            trust,
            (agent_settings, *candidates),
            unknown_workspace=parsed.can_restore_session_model,
            blocked_ext_names=assistant_blocked_ext_names,
            blocked_paths=assistant_blocked_paths,
        )
        or is_tool_search_activated(groups, layer_branches, caller_no_extensions=False)
    ):
        return _fail(
            "extension_conflict",
            "Pi Guardrails cannot run alongside conflicting extensions, --no-extensions, "
            "or delegates",
        )

    state_dir_abs = resolve_state_dir(env).absolute()
    cache_hint = (
        "Check the Guardrails store location, parent node_modules directories, "
        "and sealed contents. "
        "Then re-run `sheba bootstrap pi --profile daily --with-guardrails "
        "--guardrails-source <DIR>` with the original Guardrails 0.24.2 source directory."
    )
    try:
        guard_store_destination(
            state_dir_abs,
            config=loaded_config,
            env=env,
            denied_roots=denied_roots,
        )
        mat = verify_sealed_guardrails_tree(state_dir_abs)
    except GuardrailsError:
        materialization = "invalid"
        return _fail(
            "tree_invalid",
            "Pi Guardrails sealed cache could not be verified",
            cache_hint,
        )
    except ConflictOrDeniedError:
        materialization = "invalid"
        return _fail(
            "tree_invalid",
            "Pi Guardrails sealed store overlaps a forbidden directory",
            cache_hint,
        )
    if mat == "missing":
        materialization = "missing"
        return _fail(
            "source_missing",
            "The current sealed Pi Guardrails 0.24.2 object is missing",
            "Run `sheba bootstrap pi --profile daily --with-guardrails --guardrails-source <DIR>` "
            "with the restored original Guardrails 0.24.2 source directory.",
        )
    materialization = "verified"
    try:
        check_guardrails_shadow_node_modules(state_dir_abs)
    except GuardrailsError as exc:
        materialization = "invalid"
        return _fail(exc.detail, exc.message, cache_hint)

    if real_binary is None:
        return _fail(
            "host_mismatch",
            "Pi Guardrails requires the pinned standalone Pi 1.10.0 binary",
        )
    try:
        verify_guardrails_host_target(real_binary, denied_roots=denied_roots)
    except GuardrailsError as exc:
        return _fail(exc.detail, exc.message, exc.hint)

    ev_state = guardrails_evidence_state(
        footer_enabled=footer_planned,
        codemode_enabled=codemode_enabled,
        surface=Surface.TERMINAL_TUI,
        evidence_table=evidence_table,
    )
    qualification = ev_state
    if ev_state is not CapabilityState.PASSED:
        return _fail(
            "evidence_missing",
            "No passing L2 evidence matches this Pi Guardrails launch combination",
        )

    sealed_root = str(guardrails_sealed_root(state_dir_abs))
    entry_paths = guardrails_entry_paths(state_dir_abs)
    return (
        build_guardrails_state(
            requested=True,
            planned=True,
            materialization="verified",
            qualification=CapabilityState.PASSED,
            detail=None,
            tree_sha256=PI_GUARDRAILS_TREE_SHA256,
            sealed_root=sealed_root,
            entry_paths=entry_paths,
        ),
        SurfaceDecision("pi.guardrails", "enabled", "surface_allowed"),
        None,
        (
            ("guardrails_policy_obs", policy_obs),
            ("guardrails_tree_sha256", PI_GUARDRAILS_TREE_SHA256),
        ),
    )


def _plan_pi_assistant(
    parsed: ParsedHostArgs,
    resolution: EffectiveResolution,
    loaded_config: LoadedConfig | None,
    agent_dir: str,
    home: str,
    env: dict[str, str],
    *,
    denied_roots: tuple[str, ...],
    for_readiness: bool,
    public_only: bool,
    collect_identities: bool = False,
    is_preset: bool = False,
    real_binary: str | None = None,
    evidence_table: Sequence[DailyGuardrailsEvidenceRecord] | None = None,
    is_pinned_version: Callable[[], bool] | None = None,
) -> _PiAssistantPlan:
    """Shared planning path for Pi readiness and launch projection."""
    cwd = parsed.effective_cwd
    pi_intent = resolve_pi_intent(
        resolution,
        parsed.parsed_groups,
        is_assistant=parsed.pi_assistant,
        surface_context=resolution.surface_context,
        skill_ids_enabled=[item.id for item in resolution.skills_enabled],
        is_preset=is_preset,
    )
    assistant_blocked_refs, assistant_blocked_ext_names, assistant_blocked_paths = (
        _blocked_pi_plugin_filters(
            resolution,
            loaded_config,
            cwd=cwd,
            home=home,
            agent_dir=agent_dir,
            denied_roots=denied_roots,
            env=env,
        )
    )
    if is_pinned_version is None and real_binary is not None and not is_preset:
        is_pinned_version = cache(partial(_matches_pi_package_pin, real_binary, denied_roots))
    configured_isolated = effective_resource_loading(resolution) is PiResourceLoading.ISOLATED
    if is_preset:
        if not pi_intent.caller_no_skills:
            is_pinned_version = None
    elif not pi_intent.is_assistant and (configured_isolated or pi_intent.caller_no_skills):
        is_pinned_version = None
    isolate_discovery = (
        pi_intent.is_assistant and pi_intent.resource_loading is PiResourceLoading.ISOLATED
    )
    # Pre-discovery defense line: check roots and restricted assets before reading settings.
    _check_surface_resource_paths(
        parsed,
        resolution,
        agent_dir,
        home,
        loaded_config=loaded_config,
        env=env,
        denied_roots=denied_roots,
        public_only=public_only,
        blocked_refs=assistant_blocked_refs,
        is_pinned_version=is_pinned_version,
        isolate_discovery=isolate_discovery,
    )
    if configured_isolated:
        _check_isolated_caller_extension_packages(
            parsed.parsed_groups,
            resolution,
            loaded_config,
            cwd=cwd,
            agent_dir=agent_dir,
            home=home,
            env=env,
            denied_roots=denied_roots,
            blocked_refs=assistant_blocked_refs,
        )
    extension_identities: list[tuple[str, int, int, int, int]] = []
    footer_planned = (
        (not is_preset)
        and pi_intent.footer_requested
        and pi_intent.ui_eligible
        and not pi_intent.caller_no_extensions
    )
    footer_nerd_font = bool(footer_planned and pi_intent.footer_nerd_font_requested)
    needs_store_paths = (not is_preset) and (
        footer_planned
        or (
            pi_intent.engineering_rules_requested
            and pi_intent.is_assistant
            and not (
                pi_intent.resource_loading is PiResourceLoading.ADDITIVE
                and pi_intent.caller_no_context_files
            )
        )
        or bool(
            pi_intent.prompt_templates_requested
            and pi_intent.is_assistant
            and not (
                pi_intent.resource_loading is PiResourceLoading.ADDITIVE
                and pi_intent.caller_no_prompt_templates
            )
        )
    )
    state_dir_abs = resolve_state_dir(env).absolute() if needs_store_paths else None
    footer_path: str | None = None
    managed_extensions: tuple[PiDailyExtensionRef, ...] = ()
    if footer_planned and state_dir_abs is not None:
        footer_path = str(planned_asset_path(state_dir_abs, PI_DAILY_FOOTER_RELPATH))
        managed_extensions = (
            PiDailyExtensionRef(
                component="pi.footer",
                kind="footer",
                path=footer_path,
                required=True,
            ),
        )
    groups = _project_extensions(
        parsed,
        resolution,
        loaded_config,
        agent_dir,
        home,
        for_readiness=for_readiness,
        denied_roots=denied_roots,
        extension_identities=extension_identities if collect_identities else None,
        managed_extensions=managed_extensions,
        env=env,
    )
    internal_no_extensions = not pi_intent.caller_no_extensions and any(
        flag in NO_EXTENSIONS_OPTIONS for flag, _, _ in groups
    )
    trust = _effective_project_trust(
        cwd,
        agent_dir,
        groups,
        home=home,
        has_injected_extensions=bool(managed_extensions),
        for_readiness=for_readiness,
        blocked_ext_names=assistant_blocked_ext_names,
        blocked_paths=assistant_blocked_paths,
    )
    agent_settings, candidates, layer_branches = _native_settings_layers(cwd, agent_dir, trust)
    startup_settings: tuple[dict[str, object], ...] = (agent_settings, *candidates)
    project_settings_entry: dict[str, object] = {}
    if trust == "untrusted":
        try:
            project_settings_entry, _ = _read_json_object(
                cwd, _PROJECT_SETTINGS, allow_empty=True, allow_duplicates=True
            )
        except FileNotFoundError:
            project_settings_entry = {}
        except (ValueError, RecursionError):
            project_settings_entry = {}
        except (PathError, OSError) as exc:
            reraise_if_io_error(exc)
            if not for_readiness:
                location = redact_secret_path(
                    path_to_utf8_surrogateescape(Path(cwd) / _PROJECT_DIR)
                )
                raise ConflictOrDeniedError(
                    f"Native Pi session directory settings could not be verified at {location!r}.",
                    code="session_directory_outside_agent_root",
                    hint="Use a readable .pi directory with readable settings.json if present, "
                    "and remove or relocate any conflicting file or symlink.",
                ) from None
        if project_settings_entry:
            startup_settings = (*startup_settings, project_settings_entry)
    elif len(layer_branches) > 0 and len(layer_branches[-1]) > 1:
        project_settings_entry = layer_branches[-1][1]

    settings_with_dirs: list[tuple[str, str, Mapping[str, object]]] = [
        (agent_dir, agent_dir, agent_settings)
    ]
    if project_settings_entry:
        settings_with_dirs.append((os.path.join(cwd, _PROJECT_DIR), cwd, project_settings_entry))

    _check_surface_resource_paths(
        parsed,
        resolution,
        agent_dir,
        home,
        settings_with_dirs,
        loaded_config=loaded_config,
        env=env,
        denied_roots=denied_roots,
        check_settings_only=True,
        public_only=public_only,
        extra_extension_groups=groups,
        blocked_refs=assistant_blocked_refs,
        isolate_discovery=isolate_discovery,
    )

    tool_delta, tool_reasons, replay_codemode = merge_tool_deltas(
        pi_intent,
        parsed.parsed_groups,
        layer_branches,
        internal_no_extensions=internal_no_extensions,
    )
    guardrails_state: PiDailyGuardrailsState | None = None
    guardrails_decision: SurfaceDecision | None = None
    guardrails_error: GuardrailsError | None = None
    guardrails_obs: tuple[tuple[str, object], ...] = ()
    guardrails_no_extensions = False
    guardrails_entries: tuple[str, ...] = ()
    guardrails_codemode_enabled: bool | None = None
    guardrails_candidates: list[dict[str, object]] | None = None
    if not is_preset and pi_intent.guardrails_requested:
        gr_trust = trust
        gr_agent, gr_candidates, gr_layers = agent_settings, candidates, layer_branches
        gr_delta, gr_reasons = tool_delta, tool_reasons
        if pi_intent.ui_eligible:
            # Guardrails runs before project trust, even without the footer or codemode.
            gr_trust = _effective_project_trust(
                cwd,
                agent_dir,
                groups,
                home=home,
                has_injected_extensions=True,
                for_readiness=for_readiness,
                blocked_ext_names=assistant_blocked_ext_names,
                blocked_paths=assistant_blocked_paths,
            )
            if gr_trust != trust:
                gr_agent, gr_candidates, gr_layers = _native_settings_layers(
                    cwd, agent_dir, gr_trust
                )
                gr_delta, gr_reasons, _ = merge_tool_deltas(
                    pi_intent,
                    parsed.parsed_groups,
                    gr_layers,
                    internal_no_extensions=True,
                )
            guardrails_codemode_enabled = (
                any(_is_codemode_extension_group(group) for group in parsed.parsed_groups)
                or "+codemode" in gr_delta
                or is_codemode_activated(
                    parsed.parsed_groups,
                    gr_layers,
                    caller_no_extensions=pi_intent.caller_no_extensions,
                )
            )
        guardrails_state, guardrails_decision, guardrails_error, guardrails_obs = (
            _evaluate_daily_guardrails(
                pi_intent=pi_intent,
                parsed=parsed,
                resolution=resolution,
                loaded_config=loaded_config,
                groups=groups,
                trust=gr_trust,
                agent_settings=gr_agent,
                candidates=gr_candidates,
                layer_branches=gr_layers,
                agent_dir=agent_dir,
                cwd=cwd,
                env=env,
                real_binary=real_binary,
                denied_roots=denied_roots,
                public_only=public_only,
                footer_planned=footer_planned,
                codemode_enabled=bool(guardrails_codemode_enabled),
                assistant_blocked_ext_names=assistant_blocked_ext_names,
                assistant_blocked_paths=assistant_blocked_paths,
                evidence_table=evidence_table,
            )
        )
        if guardrails_state is not None and guardrails_state.planned:
            if gr_trust != trust:
                trust, agent_settings, candidates, layer_branches = (
                    gr_trust,
                    gr_agent,
                    gr_candidates,
                    gr_layers,
                )
                startup_settings = (agent_settings, *candidates)
            tool_delta, tool_reasons = gr_delta, gr_reasons
            guardrails_no_extensions = True
            internal_no_extensions = True
            guardrails_entries = guardrails_state.entry_paths
            guardrails_refs = tuple(
                PiDailyExtensionRef(
                    component="pi.guardrails",
                    kind="guardrails",
                    path=entry_path,
                    required=True,
                )
                for entry_path in guardrails_entries
            )
            managed_extensions = (*guardrails_refs, *managed_extensions)
            replay_codemode = bool(guardrails_codemode_enabled)
            # Compose the builtin once, before the Guardrails entries and footer.
            groups = tuple(group for group in groups if not _is_codemode_extension_group(group))
        elif gr_trust != trust:
            guardrails_candidates = gr_candidates
    if replay_codemode and not guardrails_no_extensions:
        replay_trust = _effective_project_trust(
            cwd,
            agent_dir,
            groups,
            home=home,
            has_injected_extensions=True,
            for_readiness=for_readiness,
            blocked_ext_names=assistant_blocked_ext_names,
            blocked_paths=assistant_blocked_paths,
        )
        if replay_trust != trust:
            orig_state = (trust, agent_settings, candidates, layer_branches, startup_settings)
            trust = replay_trust
            agent_settings, candidates, layer_branches = _native_settings_layers(
                cwd, agent_dir, trust
            )
            startup_settings = (agent_settings, *candidates)
            if trust == "untrusted" and project_settings_entry:
                startup_settings = (*startup_settings, project_settings_entry)
            tool_delta, tool_reasons, replay_codemode = merge_tool_deltas(
                pi_intent,
                parsed.parsed_groups,
                layer_branches,
                internal_no_extensions=internal_no_extensions,
            )
            if not replay_codemode:
                trust, agent_settings, candidates, layer_branches, startup_settings = orig_state
        if replay_codemode and replay_trust == "unresolved":
            _project_extensions(
                parsed,
                resolution,
                loaded_config,
                agent_dir,
                home,
                for_readiness=for_readiness,
                denied_roots=denied_roots,
                extension_identities=None,
                managed_extensions=managed_extensions,
                has_managed_pre_trust=True,
                env=env,
            )
    engineering_rules_planned = (
        pi_intent.engineering_rules_requested
        and pi_intent.is_assistant
        and not (
            pi_intent.resource_loading is PiResourceLoading.ADDITIVE
            and pi_intent.caller_no_context_files
        )
    )
    prompt_templates_planned = (
        pi_intent.prompt_templates_requested
        if (
            pi_intent.is_assistant
            and not (
                pi_intent.resource_loading is PiResourceLoading.ADDITIVE
                and pi_intent.caller_no_prompt_templates
            )
        )
        else ()
    )

    decisions = list(pi_intent.decisions)
    if guardrails_decision is not None:
        decisions = [d for d in decisions if d.scope != "pi.guardrails"]
        decisions.append(guardrails_decision)
    append_prefix: tuple[str, ...] = ()
    append_unverified = False
    append_obs: tuple[tuple[str, object], ...] = ()
    if parsed.pi_assistant:
        append_prefix, append_unverified, append_obs = _resolve_native_append_prefix(
            cwd,
            agent_dir,
            trust,
            env=env,
            denied_roots=denied_roots,
            public_only=public_only,
            unknown_workspace=parsed.has_unverifiable_session_workspace,
            has_required_v1_rules=bool(resolution.rules_enabled),
            has_optional_daily_rules=engineering_rules_planned,
            caller_has_append=pi_intent.caller_has_append_system_prompt,
        )
        if append_unverified and engineering_rules_planned:
            engineering_rules_planned = False
            decisions.append(
                SurfaceDecision("pi.engineering_rules", "excluded", "native_append_unverified")
            )

    static_assets: list[PiDailyStaticAsset] = []
    if engineering_rules_planned:
        assert state_dir_abs is not None
        rules_path = str(planned_asset_path(state_dir_abs, PI_DAILY_ENGINEERING_RULES_RELPATH))
        append_prefix = (*append_prefix, rules_path)
        static_assets.append(
            PiDailyStaticAsset(
                component="pi.engineering_rules",
                kind="rule",
                id="sheba-engineering",
                relpath=PI_DAILY_ENGINEERING_RULES_RELPATH,
                path=rules_path,
            )
        )
    for template_id in prompt_templates_planned:
        assert state_dir_abs is not None
        relpath = f"prompts/{template_id}.md"
        static_assets.append(
            PiDailyStaticAsset(
                component=f"pi.prompt:{template_id}",
                kind="prompt",
                id=template_id,
                relpath=relpath,
                path=str(planned_asset_path(state_dir_abs, relpath)),
            )
        )
    if footer_planned and footer_path is not None:
        static_assets.append(
            PiDailyStaticAsset(
                component="pi.footer",
                kind="extension",
                id="sheba-pi-footer",
                relpath=PI_DAILY_FOOTER_RELPATH,
                path=footer_path,
            )
        )

    has_native_extensions = _has_active_extensions(
        cwd,
        agent_dir,
        groups,
        trust,
        (agent_settings, *candidates),
        unknown_workspace=parsed.can_restore_session_model,
        blocked_ext_names=assistant_blocked_ext_names,
        blocked_paths=assistant_blocked_paths,
    )
    has_active_extensions = (
        has_native_extensions
        or bool(managed_extensions)
        or (not is_preset and pi_intent.guardrails_requested and pi_intent.ui_eligible)
        or ("+codemode" in tool_delta)
        or replay_codemode
        or is_codemode_activated(
            groups,
            layer_branches,
            caller_no_extensions=pi_intent.caller_no_extensions or internal_no_extensions,
        )
        or is_tool_search_activated(
            groups,
            layer_branches,
            caller_no_extensions=pi_intent.caller_no_extensions or internal_no_extensions,
        )
    )

    should_attach_plan = (not is_preset) and (
        pi_intent.has_daily_config
        or pi_intent.resource_loading is PiResourceLoading.ISOLATED
        or bool(tool_delta)
        or bool(tool_reasons)
        or bool(append_prefix)
        or bool(static_assets)
        or bool(managed_extensions)
        or guardrails_state is not None
        or replay_codemode
        or append_unverified
        or bool(append_obs)
    )
    pi_plan: PiDailyPlan | None = None
    if should_attach_plan:
        observations = (
            ("trust", trust),
            ("tool_delta", tool_delta),
            ("has_active_extensions", has_active_extensions),
            ("replay_codemode", replay_codemode),
            ("tighten_no_ext", False),
            ("resource_loading", pi_intent.resource_loading.value),
            ("ui_eligible", pi_intent.ui_eligible),
            ("footer_planned", footer_planned),
            ("footer_nerd_font", footer_nerd_font),
            *append_obs,
            *guardrails_obs,
        )
        draft = PiDailyPlan(
            intent=pi_intent,
            tool_delta=tool_delta,
            tool_reasons=tool_reasons,
            append_prefix=append_prefix,
            static_assets=tuple(static_assets),
            extension_refs=managed_extensions,
            guardrails=guardrails_entries,
            decisions=tuple(decisions),
            observations=observations,
            engineering_rules_planned=engineering_rules_planned,
            prompt_templates_planned=prompt_templates_planned,
            footer_planned=footer_planned,
            footer_nerd_font=footer_nerd_font,
            native_append_unverified=append_unverified,
            replay_codemode_builtin=replay_codemode,
            tighten_endpoint_lock_no_ext=False,
            guardrails_state=guardrails_state,
            guardrails_no_extensions=guardrails_no_extensions,
        )
        pi_plan = replace(draft, needs_lock=needs_launch_lock(draft))

    return _PiAssistantPlan(
        groups=groups,
        trust=trust,
        agent_settings=agent_settings,
        candidates=candidates,
        startup_settings=startup_settings,
        layer_branches=layer_branches,
        has_active_extensions=has_active_extensions,
        pi_plan=pi_plan,
        extension_identities=extension_identities,
        settings_with_dirs=tuple(settings_with_dirs),
        internal_no_extensions=internal_no_extensions,
        replay_codemode=replay_codemode,
        has_native_extensions=has_native_extensions,
        guardrails_codemode_enabled=guardrails_codemode_enabled,
        guardrails_error=guardrails_error,
        guardrails_candidates=guardrails_candidates,
    )


def _maybe_tighten_endpoint_lock(
    assistant_plan: _PiAssistantPlan,
    parsed: ParsedHostArgs,
    resolution: EffectiveResolution,
    loaded_config: LoadedConfig | None,
    catalogs: tuple[_NativeModelCatalog, ...],
    startup_env: dict[str, str],
    agent_dir: str,
    home: str,
    *,
    for_readiness: bool,
    public_only: bool,
    static_registry_verified: bool,
    builtin_auth_verified: bool,
    possible_external_auth: frozenset[str],
    has_locked_route: bool,
    denied_roots: tuple[str, ...] = (),
    is_preset: bool = False,
) -> _PiAssistantPlan:
    """Tighten locked extension-free Pi launches with internal ``--no-extensions``.

    Never strips selected or active extensions to mask a conflict.
    """
    if (
        not has_locked_route
        or assistant_plan.has_active_extensions
        or any(flag in NO_EXTENSIONS_OPTIONS for flag, _, _ in assistant_plan.groups)
    ):
        return assistant_plan

    cwd = parsed.effective_cwd
    model_id = _selected_model_id(resolution)
    tightened_groups = (
        ("--no-extensions", None, ("--no-extensions",)),
        *assistant_plan.groups,
    )
    _, tighten_blocked_ext_names, tighten_blocked_paths = _blocked_pi_plugin_filters(
        resolution,
        loaded_config,
        cwd=cwd,
        home=home,
        agent_dir=agent_dir,
        denied_roots=denied_roots,
        env=startup_env,
    )
    tightened_trust = _effective_project_trust(
        cwd,
        agent_dir,
        tightened_groups,
        home=home,
        for_readiness=for_readiness,
        blocked_ext_names=tighten_blocked_ext_names,
        blocked_paths=tighten_blocked_paths,
    )
    if tightened_trust != assistant_plan.trust:
        raise _pi_endpoint_lock_violation()
    try:
        t_agent, t_candidates, t_layers = _native_settings_layers(cwd, agent_dir, tightened_trust)
    except ConflictOrDeniedError:
        raise _pi_endpoint_lock_violation() from None
    if _has_active_extensions(
        cwd,
        agent_dir,
        tightened_groups,
        tightened_trust,
        (t_agent, *t_candidates),
        unknown_workspace=parsed.can_restore_session_model,
        blocked_ext_names=tighten_blocked_ext_names,
        blocked_paths=tighten_blocked_paths,
    ):
        raise _pi_endpoint_lock_violation()

    # Verify route invariance before and after tightening.
    before_defaults, before_selections = _native_model_selections(
        loaded_config,
        assistant_plan.candidates,
        catalogs,
        startup_env,
        groups=assistant_plan.groups,
        inherit_defaults=model_id is None,
        possible_external_auth=possible_external_auth,
        static_registry_verified=static_registry_verified,
        builtin_auth_verified=builtin_auth_verified,
        can_restore_session=parsed.can_restore_session_model,
        has_active_extensions=False,
    )
    after_defaults, after_selections = _native_model_selections(
        loaded_config,
        t_candidates,
        catalogs,
        startup_env,
        groups=tightened_groups,
        inherit_defaults=model_id is None,
        possible_external_auth=possible_external_auth,
        static_registry_verified=static_registry_verified,
        builtin_auth_verified=builtin_auth_verified,
        can_restore_session=parsed.can_restore_session_model,
        has_active_extensions=False,
    )
    if (
        before_defaults != after_defaults
        or before_selections != after_selections
        or t_layers != assistant_plan.layer_branches
    ):
        raise _pi_endpoint_lock_violation()

    pi_plan = assistant_plan.pi_plan
    if pi_plan is not None:
        new_obs = tuple(
            ("tighten_no_ext", True) if k == "tighten_no_ext" else (k, v)
            for k, v in pi_plan.observations
        )
        updated = replace(
            pi_plan,
            tighten_endpoint_lock_no_ext=True,
            observations=new_obs,
        )
        pi_plan = replace(updated, needs_lock=needs_launch_lock(updated))
    else:
        intent = resolve_pi_intent(
            resolution,
            parsed.parsed_groups,
            is_assistant=parsed.pi_assistant,
            surface_context=resolution.surface_context,
            skill_ids_enabled=[item.id for item in resolution.skills_enabled],
            is_preset=is_preset,
        )
        draft = PiDailyPlan(
            intent=intent,
            observations=(
                ("trust", tightened_trust),
                ("tighten_no_ext", True),
                ("has_active_extensions", False),
            ),
            tighten_endpoint_lock_no_ext=True,
        )
        pi_plan = replace(draft, needs_lock=needs_launch_lock(draft))

    return replace(
        assistant_plan,
        groups=tightened_groups,
        agent_settings=t_agent,
        candidates=t_candidates,
        layer_branches=t_layers,
        pi_plan=pi_plan,
        internal_no_extensions=True,
    )


class PiAdapter(HostAdapter):
    host_id = HostId.PI
    binary_name = "pi"

    def prepare_import_observations(
        self,
        env: dict[str, str],
        machine_config: MachineConfig | None,
        global_config: GlobalConfig | None = None,
    ) -> object:
        from sheba.hosts.import_config import (
            ImportProposalBuilder,
            _auth_header_values,
            _credential_reference,
            _safe_selector,
            import_table,
            prepare_import_host,
        )

        def collect(
            builder: ImportProposalBuilder, documents: dict[str, dict[str, object]]
        ) -> None:
            settings = documents.get("settings.json", {})
            registry = documents.get("models.json", {})
            native_providers = import_table(registry.get("providers"))
            builder.collect_credentials(
                json_pointer_get(document, spec.pointer)[1]
                for file, document in ((_PROJECT_SETTINGS, settings), (_PROJECT_MODELS, registry))
                for spec in self.native_auth_fields(file, native_config=document)
            )
            for raw in native_providers.values():
                route = import_table(raw)
                builder.collect_endpoint_credentials(route.get("baseUrl"))
                builder.collect_credentials((route.get("apiKey"),))
                builder.collect_credentials(_auth_header_values(route.get("headers")))

        def extract(
            builder: ImportProposalBuilder, documents: dict[str, dict[str, object]]
        ) -> None:
            settings = documents.get("settings.json", {})
            registry = documents.get("models.json", {})
            providers = {}
            native_providers = import_table(registry.get("providers"))
            for name, route in builder.entries(native_providers, "providers"):
                field = f"providers.{name}"
                api = route.get("api")
                models = route.get("models")
                try:
                    _validate_models_json_schema({"providers": {name: route}})
                except ValueError:
                    builder.diagnostic(field, "invalid_native_models")
                    continue
                if models is not None and any(not model["id"].strip() for model in models):
                    builder.diagnostic(field, "invalid_native_models")
                    continue
                if api not in (None, "openai-completions", "anthropic-messages") or (
                    isinstance(models, list)
                    and any(
                        set(import_table(model)) & {"api", "apiKey", "headers", "baseUrl"}
                        for model in models
                    )
                ):
                    builder.diagnostic(field, "native_auth_unverified")
                    continue
                ref = route.get("apiKey")
                if (
                    route.get("headers")
                    or "authHeader" in route
                    or (ref is not None and not isinstance(ref, str))
                    or (isinstance(ref, str) and ref.lstrip().startswith("!"))
                ):
                    builder.diagnostic(field, "native_auth_unverified")
                    continue
                credential = builder.credential(field + ".apiKey", inline=ref)
                provider = builder.provider(
                    name,
                    field,
                    verified_env=(
                        isinstance(ref, str)
                        and _credential_reference(ref) == credential
                        and credential is not None
                        and set(route) <= {"apiKey", "baseUrl", "api", "models"}
                        and api is not None
                    ),
                    verified_no_auth=api is not None and set(route) <= {"baseUrl", "api", "models"},
                    url=route.get("baseUrl"),
                    credential=credential,
                    protocol="anthropic-messages"
                    if route.get("api") == "anthropic-messages"
                    else "openai-compatible",
                )
                providers[name] = provider
                models = route.get("models")
                if isinstance(models, list):
                    for model in models:
                        builder.model(import_table(model).get("id"), provider, field + ".models")

            selected = settings.get("defaultProvider")
            if (
                isinstance(selected, str)
                and selected in bundled_provider_ids()
                and selected not in native_providers
            ):
                raw_model = settings.get("defaultModel")
                observed = {
                    name: value
                    for name, value in (("provider", selected), ("model", raw_model))
                    if _safe_selector(value) and not builder.contains_inline_credential(value)
                }
                builder.diagnostic("defaultProvider", "native_auth_unverified", **observed)
            provider = providers.get(selected) if isinstance(selected, str) else None
            builder.model(settings.get("defaultModel"), provider, "defaultModel", default=True)
            extensions = settings.get("extensions")
            if isinstance(extensions, list):
                for extension in extensions:
                    builder.extension(extension)

        return prepare_import_host(
            self.host_id,
            env,
            machine_config,
            global_config,
            files={
                "settings.json": _parse_json_object,
                "models.json": _parse_model_registry_document,
            },
            collect=collect,
            extract=extract,
        )

    def extract_import_observations(
        self,
        env: dict[str, str],
        machine_config: MachineConfig | None,
        global_config: GlobalConfig | None = None,
    ) -> ImportHostProposal:
        from sheba.hosts.import_config import PreparedImportHost, finalize_import_host

        prepared = self.prepare_import_observations(env, machine_config, global_config)
        if isinstance(prepared, PreparedImportHost):
            return finalize_import_host(prepared)
        assert isinstance(prepared, ImportHostProposal)
        return prepared

    def capability(self) -> HostAdapterCapability:
        return validate_host_adapter_capability(
            HostAdapterCapability(
                host=self.host_id,
                pinned_version=_PINNED_VERSION,
                accepted_launch_versions=(_PINNED_VERSION,),
                renderer_format_version=1,
                # Isolated 1.10.0 runs exercised 0500/0400 discovery and native session writes.
                discovery_tree_read_only={
                    (_PINNED_VERSION, mode): True for mode in HOST_ENTRY_MODES[self.host_id]
                },
                version_resource_capabilities={
                    (_PINNED_VERSION, mode): {
                        ResourceKind.SKILL: CapabilityState.PASSED,
                        ResourceKind.RULE: CapabilityState.PASSED,
                    }
                    for mode in HOST_ENTRY_MODES[self.host_id]
                },
                version_mcp_transport_capabilities={
                    (_PINNED_VERSION, mode, transport): CapabilityState.UNVERIFIED
                    for mode in HOST_ENTRY_MODES[self.host_id]
                    for transport in McpTransport
                },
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

    def validate_resource_args(
        self,
        parsed: ParsedHostArgs,
        resolution: EffectiveResolution | None = None,
        *,
        loaded_config: LoadedConfig | None = None,
        env: dict[str, str] | None = None,
    ) -> None:
        real_options = {
            option.partition("=")[0] for option, _, _ in parsed.parsed_groups if option != "--"
        }
        if resolution is None:
            if not real_options.isdisjoint(_RESOURCE_DISCOVERY_OPTIONS):
                raise ConflictOrDeniedError(
                    "caller Pi discovery overrides conflict with resource isolation",
                    code="resource_discovery_override",
                )
            return

        loading = effective_resource_loading(resolution)
        if loading is PiResourceLoading.ISOLATED:
            has_v1_resources = bool(resolution.skills_enabled or resolution.rules_enabled)
            blocked = (
                _RESOURCE_DISCOVERY_OPTIONS
                if has_v1_resources
                else (DISCOVERY_PATH_OPTIONS | _PROMPT_INPUT_OPTIONS)
            )
            if not real_options.isdisjoint(blocked):
                raise ConflictOrDeniedError(
                    "caller Pi discovery overrides conflict with resource isolation",
                    code="resource_discovery_override",
                )
            denied_roots = (
                _machine_denied_instance_roots(
                    loaded_config.machine_config,
                    authorized_instance=(
                        resolution.instance
                        if resolution.authorization_verdict == "allowed"
                        else None
                    ),
                )
                if loaded_config is not None
                else ()
            )
            val_home: str | None = None
            val_agent_dir: str | None = None
            if env is not None:
                val_home = env.get("HOME") or os.path.expanduser("~")
                machine = loaded_config.machine_config if loaded_config is not None else None
                instance = (
                    resolution.instance if resolution.authorization_verdict == "allowed" else None
                )
                default_agent_dir = os.path.join(val_home, ".pi", "agent")
                val_agent_dir = _local_path(
                    _agent_dir_override(env, machine, instance) or default_agent_dir,
                    parsed.effective_cwd,
                    val_home,
                )
            _check_isolated_caller_extension_packages(
                parsed.parsed_groups,
                resolution,
                loaded_config,
                cwd=parsed.effective_cwd,
                agent_dir=val_agent_dir,
                home=val_home,
                env=env,
                denied_roots=denied_roots,
                blocked_refs=_blocked_pi_plugin_refs(resolution, loaded_config),
            )
            return

        # Additive mode: preserve caller discovery/prompt flags, but refuse
        # disabling flags that conflict with explicitly required non-Daily v1 resources.
        clone_id = resolution.grant.clone_id if resolution.grant is not None else None
        if clone_id is None and loaded_config is not None and not resolution.public_only:
            details = resolve_worktree_details(resolution.effective_cwd)
            identity = details[0] if details is not None else None
            clone_id, _, _ = _clone_authorization(identity, loaded_config.machine_config)
        explicit_skills = explicit_non_daily_skills(
            loaded_config, clone_id=clone_id, public_only=resolution.public_only
        )
        has_v1_skills = any(
            not is_daily_profile_only_skill(
                item,
                resolution.profile,
                resolution.provenance,
                explicit_skills=explicit_skills,
            )
            for item in resolution.skills_enabled
        )
        if has_v1_skills and not real_options.isdisjoint(NO_SKILLS_OPTIONS):
            raise ConflictOrDeniedError(
                "caller --no-skills conflicts with enabled Sheba skills; "
                "remove the flag or disable the skills",
                code="resource_discovery_override",
            )
        if resolution.rules_enabled and not real_options.isdisjoint(NO_CONTEXT_FILES_OPTIONS):
            raise ConflictOrDeniedError(
                "caller --no-context-files conflicts with enabled Sheba rules; "
                "remove the flag or disable the rules",
                code="resource_discovery_override",
            )

    def plan_resource_projection(
        self,
        parsed_args: ParsedHostArgs,
        resolution: EffectiveResolution,
        generation_root: str,
        items: tuple[ResourceRenderInput, ...],
    ) -> ResourceRenderPlan:
        if parsed_args.pi_assistant:
            self.validate_resource_args(parsed_args, resolution)
        return _render_pi_resources(generation_root, items)

    def render_retained_projection(
        self,
        generation: ProjectionGeneration,
        generation_root: str,
        retained_items: tuple[ResourceRenderInput, ...],
    ) -> ResourceRenderPlan:
        return _render_pi_resources(generation_root, retained_items)

    def managed_fields(self, target_relpath: str) -> tuple[ManagedFieldSpec, ...]:
        return _MANAGED_FIELDS if target_relpath == _PROJECT_SETTINGS else ()

    def native_auth_fields(
        self,
        target_relpath: str,
        *,
        native_config: dict[str, object] | None = None,
        declared_mcp_env_vars: frozenset[str] = frozenset(),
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
        scrubbed_vars: frozenset[str] = frozenset(),
        resolution: EffectiveResolution | None = None,
    ) -> NativeObservation:
        machine = loaded_config.machine_config if loaded_config is not None else None
        instances = loaded_config.instances.values() if loaded_config is not None else ()
        home = env.get("HOME") or os.path.expanduser("~")
        default_agent_dir = os.path.join(home, ".pi", "agent")
        agent_dir = _local_path(
            _agent_dir_override(env, machine, authorized_instance) or default_agent_dir, cwd, home
        )
        ambient = _local_path(env.get("PI_CODING_AGENT_DIR") or default_agent_dir, cwd, home)
        denied_roots = denied_private_instance_roots(
            instances, authorized_instance=authorized_instance
        )
        worktree_root = _worktree_root(cwd)
        project_roots = (
            _local_path(_PROJECT_DIR, cwd, home),
            os.path.join(worktree_root, _PROJECT_DIR),
        )
        guard_native_roots_before_private_denial(
            (ambient, agent_dir, *project_roots), env, denied_roots
        )
        if path_uses_denied_instance_root(
            (ambient, agent_dir, *project_roots),
            denied_roots,
            check_overlap=True,
        ):
            return NativeObservation(
                host_binary_status="unverified",
                observed_target_unreadable=True,
                blockers=("private_instance_denied",),
            )
        binary_status, version, binary_blockers, _ = _observe_binary(
            cwd,
            env,
            machine,
            authorized_instance=authorized_instance,
            scrubbed_vars=scrubbed_vars,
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
                except (OSError, ValueError) as exc:
                    reraise_if_io_error(exc)
                    continue

        _, observe_blocked_ext_names, observe_blocked_paths = _blocked_pi_plugin_filters(
            resolution,
            loaded_config,
            cwd=cwd,
            home=home,
            agent_dir=agent_dir,
            denied_roots=denied_roots,
            env=env,
        )
        trust_verdict, trust_source = _observe_trust(
            cwd,
            agent_dir,
            home=home,
            for_diagnostics=True,
            blocked_ext_names=observe_blocked_ext_names,
            blocked_paths=observe_blocked_paths,
        )
        target_blockers: list[str] = []
        selection_blockers: list[str] = []

        def read_settings(root: str, path: str) -> dict[str, object]:
            try:
                return _read_json_object(root, path, allow_empty=True, allow_duplicates=True)[0]
            except FileNotFoundError:
                pass
            except (PathError, OSError) as exc:
                reraise_if_io_error(exc)
                selection_blockers.append("Pi settings cannot be read safely")
            except (ValueError, RecursionError):
                selection_blockers.append("Invalid Pi settings JSON")
            return {}

        target_data: dict[str, object] = {}
        target_info = None
        target_unreadable = False
        worktree_native_data: dict[str, object] = {}
        try:
            raw, info = safe_read_bytes(worktree_root, _PROJECT_SETTINGS)
        except FileNotFoundError:
            pass
        except (PathError, OSError) as exc:
            reraise_if_io_error(exc)
            target_unreadable = True
            target_blockers.append("Pi settings cannot be read safely")
        else:
            # Compare the baseline using the same parser as sync.
            try:
                target_data = parse_json_object(raw).value
            except (ShebaError, ValueError, RecursionError):
                target_unreadable = True
            else:
                target_info = info
            try:
                if raw:
                    worktree_native_data = _parse_json_object(
                        raw.decode("utf-8"), allow_duplicates=True
                    )
            except (ValueError, RecursionError):
                target_blockers.append("Invalid Pi settings JSON")

        fields = {
            field.pointer: target_data[field.pointer[1:]]
            for field in _MANAGED_FIELDS
            if field.pointer[1:] in target_data
        }
        agent_data = read_settings(agent_dir, "settings.json")
        cwd_data = {}
        if trust_verdict != "untrusted":
            if realpath_preserving_io(cwd) == realpath_preserving_io(worktree_root):
                cwd_data = worktree_native_data
                selection_blockers.extend(target_blockers)
            else:
                cwd_data = read_settings(cwd, _PROJECT_SETTINGS)

        merged_data = agent_data | cwd_data
        active_data = merged_data if trust_verdict == "trusted" else agent_data
        uncertain_trust = trust_verdict not in ("trusted", "untrusted")
        candidates = (agent_data, merged_data) if uncertain_trust else (active_data,)
        if any(
            key in candidate and not isinstance(candidate[key], str)
            for candidate in candidates
            for key in ("defaultProvider", "defaultModel")
        ):
            selection_blockers.append("native_config_unverified")

        raw_selection = _native_default_selectors(active_data)
        provider = model = selection_source = None
        config_observe_status = self.capability().config_observe_state
        if selection_blockers:
            config_observe_status = CapabilityState.FAILED
        elif uncertain_trust and raw_selection != _native_default_selectors(merged_data):
            config_observe_status = CapabilityState.UNVERIFIED
        elif any(raw_selection):
            raw_provider, raw_model = raw_selection
            provider = _sanitize_native_label(raw_provider)
            model = (
                raw_model
                if is_bundled_model_id(raw_provider, raw_model)
                else _sanitize_native_label(raw_model)
            )
            selection_source = (
                _PROJECT_SETTINGS
                if trust_verdict == "trusted" and any(_native_default_selectors(cwd_data))
                else "pi-agent/settings.json"
            )
        return NativeObservation(
            provider=provider,
            model=model,
            source=selection_source,
            config_observe_status=config_observe_status,
            affected_instances=tuple(dict.fromkeys(affected_instances)),
            host_binary_status=binary_status,
            host_binary_version=version,
            native_trust_verdict=trust_verdict,
            native_trust_source=trust_source,
            # Pi 1.10.0 has global/project settings and project trust, with no managed policy.
            host_managed_policy_status="none" if version == _PINNED_VERSION else "unverified",
            observed_managed_fields=fields,
            observed_target_relpath=_PROJECT_SETTINGS if target_info is not None else None,
            observed_target_dev=target_info.st_dev if target_info is not None else None,
            observed_target_ino=target_info.st_ino if target_info is not None else None,
            observed_target_unreadable=target_unreadable,
            blockers=tuple(
                dict.fromkeys((*target_blockers, *selection_blockers, *binary_blockers))
            ),
        )

    def guard_native_write_roots(
        self,
        cwd: str,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        *,
        authorized_instance: HostInstance | None = None,
    ) -> None:
        """Authorize Pi discovery roots before a ledger operation reads a target."""
        machine = loaded_config.machine_config if loaded_config is not None else None
        home = env.get("HOME") or os.path.expanduser("~")
        default = os.path.join(home, ".pi", "agent")
        roots = (
            _local_path(env.get("PI_CODING_AGENT_DIR") or default, cwd, home),
            _local_path(
                _agent_dir_override(env, machine, authorized_instance) or default, cwd, home
            ),
            _local_path(_PROJECT_DIR, cwd, home),
            os.path.join(_worktree_root(cwd), _PROJECT_DIR),
        )
        denied = denied_private_instance_roots(
            loaded_config.instances.values() if loaded_config is not None else (),
            authorized_instance=authorized_instance,
        )
        guard_native_roots_before_private_denial(roots, env, denied)
        if denied and path_uses_denied_instance_root(roots, denied, check_overlap=True):
            raise ConflictOrDeniedError(
                "native instance root requires authorization", code="private_instance_denied"
            )

    def inspect_agent_models_readonly(
        self,
        cwd: str,
        env: dict[str, str],
        config: LoadedConfig | None,
        resolution: EffectiveResolution,
    ) -> Iterator[tuple[str, str, tuple[tuple[str, ...], ...], tuple[str, ...]]]:
        instance = resolution.instance
        self.guard_native_write_roots(cwd, env, config, authorized_instance=instance)
        machine = config.machine_config if config is not None else None
        home = env.get("HOME") or os.path.expanduser("~")
        agent_dir = _local_path(
            _agent_dir_override(env, machine, instance) or os.path.join(home, ".pi", "agent"),
            cwd,
            home,
        )
        (catalog,) = _native_model_catalogs(None, agent_dir, include_store=False)
        for provider, route in catalog.routes.items():
            key = route.get("apiKey")
            if isinstance(key, str):
                names = tuple(dict.fromkeys(_pi_config_value_env_names(key)))
                groups = (names,) if names else ()
            else:
                auth_id = "radius" if _uses_radius_catalog(provider, route) else provider
                groups = PI_PROVIDER_ENV_AUTH_GROUPS.get(auth_id, ())
            for model in catalog.models.get(provider, ()):
                route_names = tuple(_pi_route_env_names(route, model.id, include_headers=True))
                key_names = frozenset(_pi_route_env_names(route, None, include_headers=False))
                headers = tuple(name for name in route_names if name not in key_names)
                yield provider, model.id, groups, headers

    def effective_native_providers_readonly(
        self,
        cwd: str,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        resolution: EffectiveResolution,
    ) -> tuple[ProviderRoute, ...]:
        return self.effective_native_readiness_readonly(
            cwd, env, loaded_config, resolution
        ).providers

    def effective_native_readiness_readonly(
        self,
        cwd: str,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        resolution: EffectiveResolution,
        parsed: ParsedHostArgs | None = None,
    ) -> NativeReadiness:
        instance = resolution.instance if resolution.authorization_verdict == "allowed" else None
        machine = loaded_config.machine_config if loaded_config is not None else None
        instances = loaded_config.instances.values() if loaded_config is not None else ()
        startup_updates, startup_env = _effective_pi_startup_env(
            env, resolution, _agent_dir_override(env, machine, instance)
        )
        home = env.get("HOME") or os.path.expanduser("~")
        default_agent_dir = os.path.join(home, ".pi", "agent")
        agent_dir = _local_path(
            startup_env.get("PI_CODING_AGENT_DIR") or default_agent_dir, cwd, home
        )
        ambient = _local_path(env.get("PI_CODING_AGENT_DIR") or default_agent_dir, cwd, home)
        denied_roots = denied_private_instance_roots(instances, authorized_instance=instance)
        project_roots = (
            _local_path(_PROJECT_DIR, cwd, home),
            _local_path(_PROJECT_DIR, _worktree_root(cwd), home),
        )
        guard_native_roots_before_private_denial(
            (ambient, agent_dir, *project_roots), env, denied_roots
        )
        if denied_roots and path_uses_denied_instance_root(
            (ambient, agent_dir, *project_roots),
            denied_roots,
            check_overlap=True,
        ):
            return NativeReadiness(providers=(), blockers=("private_instance_denied",))

        model_id = _selected_model_id(resolution)
        providers: dict[ProviderRoute, None] = {}
        blockers: dict[str, None] = {}
        native_selections: dict[tuple[str, str | None], tuple[bool, bool]] = {}

        def add_selection(provider: str, model: str | None, headers: bool, required: bool) -> None:
            key = (provider, model)
            old_headers, old_required = native_selections.get(key, (False, False))
            native_selections[key] = old_headers or headers, old_required or required

        catalogs = None
        has_active_extensions = False
        _, version, _, generated_at = _observe_binary(
            cwd,
            env,
            machine,
            authorized_instance=instance,
            scrubbed_vars=resolution.env_vars_to_scrub,
        )
        try:
            catalogs = _native_model_catalogs(cwd, agent_dir, generated_at=generated_at)
        except ConflictOrDeniedError:
            blockers["native_models_unverified"] = None

        def check_route(
            effective: EffectiveResolution,
            *,
            inherited_model: bool = False,
            scoped_models: tuple[str | None, ...] = (),
        ) -> None:
            route = effective.provider
            if route is None:
                return
            providers[route] = None
            try:
                _check_pi_provider_host(route)
            except MissingBindingError:
                blockers["host_provider_mismatch"] = None
            if catalogs is not None:
                try:
                    _check_pi_endpoint_lock(
                        effective,
                        catalogs,
                        startup_env,
                        inherited_model=inherited_model,
                        scoped_models=scoped_models,
                        has_active_extensions=has_active_extensions,
                    )
                except InvalidInputError:
                    blockers["endpoint_lock_violation"] = None

        inherited_providers = set()
        if parsed is None:
            parsed = self.parse_args([], cwd)
        readiness_pi_plan: PiDailyPlan | None = None
        native_injected_conflicts: frozenset[str] = frozenset()
        try:
            active_resources = (
                *resolution.skills_enabled,
                *resolution.mcps_enabled,
                *resolution.rules_enabled,
            )
            pi_isolated = effective_resource_loading(resolution) is PiResourceLoading.ISOLATED
            has_pi_cfg = resolution.profile is not None and resolution.profile.pi is not None
            if parsed.pi_assistant and (active_resources or pi_isolated or has_pi_cfg):
                self.validate_resource_args(
                    parsed, resolution, loaded_config=loaded_config, env=env
                )
            observed_binary_path: str | None = None
            if (
                resolution.profile is not None
                and resolution.profile.name == "pi-daily"
                and resolution.profile.pi is not None
                and resolution.profile.pi.guardrails
                and resolution.surface_context is not None
                and resolution.surface_context.surface is Surface.TERMINAL_TUI
            ):
                try:
                    observed_binary_path = resolve_trusted_host_binary(
                        HostId.PI, "pi", cwd, env, machine, authorized_instance=instance
                    )
                except (ShebaError, OSError) as exc:
                    reraise_if_io_error(exc)
                    observed_binary_path = None
            assistant_plan = _plan_pi_assistant(
                parsed,
                resolution,
                loaded_config,
                agent_dir,
                home,
                env,
                denied_roots=denied_roots,
                for_readiness=True,
                public_only=bool(
                    loaded_config is not None
                    and (
                        parsed.has_unverifiable_session_workspace
                        or parsed.can_restore_session_model
                    )
                ),
                real_binary=observed_binary_path,
                is_pinned_version=lambda: version == _PINNED_VERSION,
            )
            groups = assistant_plan.groups
            agent_settings = assistant_plan.agent_settings
            candidates = assistant_plan.candidates
            has_active_extensions = assistant_plan.has_active_extensions
            readiness_pi_plan = assistant_plan.pi_plan
            if assistant_plan.guardrails_error is not None:
                blockers["pi_guardrails_unverified"] = None
            if catalogs is not None:
                catalogs = _include_legacy_pi_api_keys(catalogs, agent_settings)
                static_registry_verified = (
                    (loaded_config is not None or bool(catalogs[0].routes))
                    and not has_active_extensions
                    and version == _PINNED_VERSION
                )
                if static_registry_verified:
                    try:
                        _check_pi_native_provider(resolution.provider, model_id, catalogs[0])
                    except MissingBindingError as exc:
                        blockers[exc.code] = None
                # Opaque credentials can change auth even when the registry is static.
                builtin_auth_verified = (
                    static_registry_verified
                    and model_id is None
                    and not catalogs[0].auth_store_may_override
                )
                possible_external_auth = _possible_external_pi_auth(startup_env, cwd, home)
                defaults, selections = _native_model_selections(
                    loaded_config,
                    assistant_plan.endpoint_candidates,
                    catalogs,
                    startup_env,
                    groups=groups,
                    inherit_defaults=model_id is None,
                    possible_external_auth=possible_external_auth,
                    static_registry_verified=static_registry_verified,
                    builtin_auth_verified=builtin_auth_verified,
                    has_active_extensions=has_active_extensions,
                )
                bindings = list(
                    _native_route_bindings(
                        loaded_config, resolution, defaults, selections, blockers=blockers
                    )
                )
                has_locked_route = bool(
                    (resolution.provider is not None and resolution.provider.allowed_origins)
                    or any(
                        effective.provider is not None and effective.provider.allowed_origins
                        for effective, _ in bindings
                    )
                )
                if has_locked_route and not has_active_extensions:
                    try:
                        assistant_plan = _maybe_tighten_endpoint_lock(
                            assistant_plan,
                            parsed,
                            resolution,
                            loaded_config,
                            catalogs,
                            startup_env,
                            agent_dir,
                            home,
                            for_readiness=True,
                            public_only=bool(
                                loaded_config is not None
                                and (
                                    parsed.has_unverifiable_session_workspace
                                    or parsed.can_restore_session_model
                                )
                            ),
                            static_registry_verified=static_registry_verified,
                            builtin_auth_verified=builtin_auth_verified,
                            possible_external_auth=possible_external_auth,
                            has_locked_route=True,
                            denied_roots=denied_roots,
                        )
                        groups = assistant_plan.groups
                        readiness_pi_plan = assistant_plan.pi_plan
                    except InvalidInputError:
                        blockers["endpoint_lock_violation"] = None
                for effective, model_ids in bindings:
                    if model_ids is None:
                        inherited_providers.add(effective.provider)
                    check_route(
                        effective, inherited_model=model_ids is None, scoped_models=model_ids or ()
                    )
                if model_id is None and catalogs[0].routes:
                    for provider_id, candidate_model, required in _native_readiness_selections(
                        candidates,
                        catalogs[0],
                        startup_env,
                        groups,
                        possible_external_auth=possible_external_auth,
                        builtin_auth_verified=builtin_auth_verified,
                        has_active_extensions=has_active_extensions,
                    ):
                        add_selection(provider_id, candidate_model, True, required)
                    if not native_selections:
                        # Report keys that could make a saved or scoped model available.
                        for settings in candidates:
                            provider_id, saved_model = _native_default_selectors(settings)
                            if provider_id is None:
                                continue
                            key = catalogs[0].routes.get(provider_id, {}).get("apiKey")
                            if (
                                isinstance(key, str)
                                and any(_pi_config_value_env_names(key))
                                and any(
                                    model.id == saved_model
                                    for model in catalogs[0].models.get(provider_id, ())
                                )
                            ):
                                add_selection(provider_id, saved_model, False, True)
                        if builtin_auth_verified:
                            for model, required in _missing_pi_key_models(
                                candidates, catalogs[0], startup_env, groups
                            ):
                                add_selection(model.provider, model.id, False, required)
                native_injected_conflicts = _native_injected_env_conflicts(
                    catalogs[0],
                    assistant_plan,
                    startup_env,
                    _pi_daily_injected_env(readiness_pi_plan),
                    provider=resolution.provider,
                    model_id=model_id,
                    possible_external_auth=possible_external_auth,
                    can_restore_session_model=parsed.can_restore_session_model,
                )
        except (ShebaError, ValueError, RecursionError, OSError) as exc:
            reraise_if_io_error(exc)
            if isinstance(exc, ShebaError) and exc.code in (
                "endpoint_lock_violation",
                "surface_suppression_unverified",
                "native_append_unverified",
                "resource_discovery_override",
                "pi_guardrails_unverified",
                "unauthorized_plugin_override",
                "private_instance_denied",
                "projected_root_reuse_denied",
                "pi_daily_asset_invalid",
                "pi_daily_store_overlap",
                "root_execution_unsupported_for_writable_projection",
            ):
                blockers[exc.code] = None
            else:
                blockers["native_config_unverified"] = None

        native_env_names: dict[str, bool] = {}
        if catalogs is not None:
            _authorize_explicit_cli_model(
                loaded_config,
                resolution,
                model_id,
                catalogs,
                startup_env,
                has_active_extensions=has_active_extensions,
                blockers=blockers,
            )
            # Pi loads the agent registry. Project models are considered for policy checks.
            agent_catalog = catalogs[0]
            allowed = resolution.authorization_verdict == "allowed"
            if allowed and (route := resolution.provider) is not None:
                winners = []
                if model_id is not None:
                    winners, _ = _explicit_cli_winner_models(
                        route.id,
                        model_id,
                        agent_catalog,
                        verified_english=_is_verified_english_locale(startup_env),
                    )
                for selected_model in [winner.id for winner in winners] or [model_id]:
                    for provider_id in _matching_pi_provider_ids(route.id, agent_catalog.routes):
                        add_selection(provider_id, selected_model, True, True)
            for (provider_id, selected_model), (
                include_headers,
                required,
            ) in native_selections.items():
                if (native_route := agent_catalog.routes.get(provider_id)) is None:
                    continue
                try:
                    authorize_native_defaults(
                        loaded_config,
                        resolution,
                        native_provider=provider_id,
                        native_model=selected_model,
                        preserve_selected_authorization=allowed,
                    )
                except (ConflictOrDeniedError, MissingBindingError):
                    continue
                for name in _pi_route_env_names(
                    native_route, selected_model, include_headers=include_headers
                ):
                    native_env_names[name] = native_env_names.get(name, False) or required
        if model_id is not None or resolution.provider not in inherited_providers:
            check_route(resolution, inherited_model=model_id is None)
        if (
            "endpoint_lock_violation" in blockers
            and readiness_pi_plan is not None
            and readiness_pi_plan.guardrails_state is not None
            and readiness_pi_plan.guardrails_state.requested
            and resolution.surface_context is not None
            and resolution.surface_context.surface is Surface.TERMINAL_TUI
        ):
            blockers.pop("pi_guardrails_unverified", None)
            updated_gs = replace(
                readiness_pi_plan.guardrails_state,
                planned=False,
                detail="endpoint_lock_violation",
            )
            updated_decisions = tuple(
                SurfaceDecision("pi.guardrails", "blocked", "endpoint_lock_violation")
                if d.scope == "pi.guardrails"
                else d
                for d in readiness_pi_plan.decisions
            )
            readiness_pi_plan = replace(
                readiness_pi_plan,
                guardrails=(),
                extension_refs=tuple(
                    r for r in readiness_pi_plan.extension_refs if r.kind != "guardrails"
                ),
                guardrails_state=updated_gs,
                decisions=updated_decisions,
            )
        extra_scrub_vars: frozenset[str] = frozenset()
        injected_env = _pi_daily_injected_env(readiness_pi_plan)
        if PI_FOOTER_NERD_FONT_ENV not in injected_env:
            startup_updates.pop(PI_FOOTER_NERD_FONT_ENV, None)
            extra_scrub_vars = frozenset({PI_FOOTER_NERD_FONT_ENV})
        if "endpoint_lock_violation" in blockers:
            for key in GUARDRAILS_FORCED_LOADER_ENV_KEYS:
                injected_env.pop(key, None)
        if not GUARDRAILS_FORCED_LOADER_ENV_KEYS.isdisjoint(injected_env):
            extra_scrub_vars |= guardrails_scrub_env_keys(env)
        startup_updates.update(injected_env)
        # Use the same selected native routes as launch for injected keys.
        for key in injected_env:
            native_env_names.pop(key, None)
        native_env_names.update(
            dict.fromkeys(sorted(native_injected_conflicts.intersection(injected_env)), True)
        )
        if (
            readiness_pi_plan is not None
            and readiness_pi_plan.static_assets
            and "endpoint_lock_violation" not in blockers
        ):
            try:
                state_dir_abs = resolve_state_dir(env).absolute()
                guard_store_destination(
                    state_dir_abs,
                    config=loaded_config,
                    env=env,
                    denied_roots=denied_roots,
                )
                for pin, _ in iter_verified_distribution_assets(
                    asset.relpath for asset in readiness_pi_plan.static_assets
                ):
                    verify_sealed_asset_readonly(state_dir_abs, pin.path)
            except ConflictOrDeniedError as exc:
                blockers[exc.code] = None
        return NativeReadiness(
            providers=tuple(providers),
            blockers=tuple(blockers),
            native_env_vars=tuple(native_env_names.items()),
            startup_env_updates=tuple(startup_updates.items()),
            extra_scrub_vars=extra_scrub_vars,
            pi_daily=readiness_pi_plan,
        )

    def parse_args(self, host_args: list[str], default_cwd: str) -> ParsedHostArgs:
        if any(arg.partition("=")[0] == "--agent-dir" for arg in host_args):
            raise InvalidInputError(
                "Pi --agent-dir is disallowed by Sheba", code="invalid_arguments"
            )
        selections: dict[str, str] = {}
        selection_tokens = 0
        subcommand = None
        passthrough = []
        extensions = []
        groups: list[_ArgGroup] = []
        mode_rpc = False
        mode = "text"
        has_mode = False
        pi_print = False
        session_workspace_unverified = False
        has_no_session = False
        for option, value, raw in _arg_groups(host_args):
            if option == "mcp" and not groups:
                raise ConflictOrDeniedError(
                    "Pi MCP subcommand isolation is unverified",
                    code="resource_projection_unverified",
                )
            if option == "--extension" and value is not None and _js_trim(value) == "builtin:mcp":
                raise ConflictOrDeniedError(
                    "Pi MCP extension isolation is unverified",
                    code="resource_projection_unverified",
                )
            if (
                (option in _PACKAGE_COMMANDS or option == "auth")
                and not groups
                and selections.keys().isdisjoint(("--model", "--provider"))
            ):
                # Leading Sheba-only cwd/profile options are consumed before native dispatch.
                # The native subcommand owns every token from the command onward.
                subcommand = option
                command_args = host_args[selection_tokens:]
                if subcommand == "auth":
                    groups.extend(_parse_auth_command_args(command_args[1:]))
                else:
                    _validate_package_command_args(subcommand, command_args[1:])
                passthrough.extend(command_args)
                break
            if value is not None and option in {"--cwd", "--model", "--provider", "--profile"}:
                selections[option] = value
                selection_tokens += len(raw)
                continue
            if (
                value is None
                and option.startswith("-")
                and not option.startswith("--")
                and option not in _NATIVE_SHORT_SWITCHES
            ):
                raise InvalidInputError("unknown Pi short option", code="invalid_arguments")
            if option == "--mode":
                has_mode = True
                if value is None:
                    raise InvalidInputError("--mode requires a value", code="invalid_arguments")
                if value in _VALID_MODES:
                    mode = value
                    mode_rpc = value == "rpc"
            if option in ("-p", "--print"):
                pi_print = True
            if option == "--extension" and value is not None:
                extensions.append(value)
            if option in _SESSION_WORKSPACE_FLAGS:
                session_workspace_unverified = True
            if option == "--no-session":
                has_no_session = True
            if option == "--models" and value is not None:
                # Empty patterns participate in Pi's model scope.
                value = ",".join(_split_cli_models(value))
                raw = (option, value)
            elif value is not None and len(raw) == 1:
                raw = (raw[0].partition("=")[0], value)
            passthrough.extend(raw)
            groups.append((option, value, raw))

        if has_mode and not any(
            flag == "--mode" and value in _VALID_MODES for flag, value, _ in groups
        ):
            raise InvalidInputError("invalid Pi mode", code="invalid_arguments")
        if subcommand is None:
            _validate_assistant_args(groups, mode_rpc=mode_rpc)
        export = next(
            (
                value
                for flag, value, _ in reversed(groups)
                if flag == "--export" and value is not None
            ),
            None,
        )

        cwd = default_cwd
        if "--cwd" in selections:
            cwd = resolve_existing_dir(os.path.join(cwd, selections["--cwd"]))

        return ParsedHostArgs(
            subcommand=subcommand,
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
            can_restore_session_model=session_workspace_unverified and not has_no_session,
            parsed_groups=tuple(groups),
            pi_mode=mode,
            pi_print=pi_print,
            pi_assistant=subcommand is None
            and not (export and _js_trim(export))
            and not any(
                flag.partition("=")[0] in {"--version", "-v", "--help", "-h", "--list-models"}
                for flag, _, _ in groups
            ),
        )

    def build_launch_projection(
        self,
        parsed_args: ParsedHostArgs,
        resolution: EffectiveResolution,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        real_binary: str,
        *,
        is_preset: bool = False,
    ) -> LaunchProjection:
        if env.get("PI_PACKAGE_DIR") and "PI_PACKAGE_DIR" not in resolution.env_vars_to_scrub:
            raise ConflictOrDeniedError(
                "PI_PACKAGE_DIR overrides verified Pi startup files", code="invalid_pi_package_dir"
            )
        generated_at = _model_data_generated_at(real_binary)
        machine = loaded_config.machine_config if loaded_config is not None else None
        instances = loaded_config.instances.values() if loaded_config is not None else ()
        instance = resolution.instance if resolution.authorization_verdict == "allowed" else None
        env_updates, startup_env = _effective_pi_startup_env(
            env,
            resolution,
            _agent_dir_override(env, machine, instance),
            scrub_footer_nerd_font=not is_preset,
        )
        default_extra_scrub = frozenset() if is_preset else frozenset({PI_FOOTER_NERD_FONT_ENV})
        cwd = parsed_args.effective_cwd
        home = env.get("HOME") or os.path.expanduser("~")
        default_agent_dir = os.path.join(home, ".pi", "agent")
        effective_agent_dir = _local_path(
            startup_env.get("PI_CODING_AGENT_DIR") or default_agent_dir, cwd, home
        )
        public_only = loaded_config is not None and (
            parsed_args.has_unverifiable_session_workspace or parsed_args.can_restore_session_model
        )
        if public_only:
            _require_public_session_bindings(
                resolution.provider,
                resolution.model,
                resolution.instance,
                *resolution.plugins_enabled,
            )
        ambient = _local_path(env.get("PI_CODING_AGENT_DIR") or default_agent_dir, cwd, home)
        denied_roots = denied_private_instance_roots(instances, authorized_instance=instance)
        project_roots = (
            _local_path(_PROJECT_DIR, cwd, home),
            _local_path(_PROJECT_DIR, _worktree_root(cwd), home),
        )
        session_paths = tuple(
            _caller_path(value, cwd, home)
            for value in (
                env.get(_SESSION_DIR_ENV),
                *(
                    value
                    for option, value, _ in parsed_args.parsed_groups
                    if option == "--session-dir"
                ),
            )
            if value
        )
        for option, value, _ in parsed_args.parsed_groups:
            if value and "\0" in value and option in _PROMPT_INPUT_OPTIONS:
                raise ConflictOrDeniedError(
                    "Pi path cannot contain NUL bytes", code="invalid_native_path"
                )
        discovery_paths = tuple(
            _caller_path(_js_trim(value), cwd, home)
            if option in _RESOURCE_PATH_OPTIONS
            else Path(cwd, value)
            for option, value, _ in parsed_args.parsed_groups
            if value and option in _RESOURCE_PATH_OPTIONS | _PROMPT_INPUT_OPTIONS
        )
        candidates = (
            ambient,
            effective_agent_dir,
            *project_roots,
            *session_paths,
            *discovery_paths,
        )
        guard_native_roots_before_private_denial(candidates, env, denied_roots)
        if denied_roots and path_uses_denied_instance_root(
            candidates,
            denied_roots,
            check_overlap=True,
        ):
            if public_only:
                raise _session_workspace_denied()
            raise ConflictOrDeniedError(
                "native root overlaps an unauthorized private instance",
                code="private_instance_denied",
            )
        if discovery_paths:
            try:
                contains_projection = path_contains_projection_root(
                    discovery_paths, env, denied_roots=denied_roots
                )
            except ConflictOrDeniedError as exc:
                if public_only and exc.code == "private_instance_denied":
                    raise _session_workspace_denied() from None
                raise
            if contains_projection:
                raise ConflictOrDeniedError(
                    "native root overlaps a Sheba projection", code="projected_root_reuse_denied"
                )
        _check_pi_session_dirs(session_paths, effective_agent_dir)
        if parsed_args.subcommand == "auth":
            if parsed_args.parsed_groups and path_uses_denied_instance_root(
                (Path(effective_agent_dir) / "auth.json",), denied_roots
            ):
                raise ConflictOrDeniedError(
                    "Pi credential store overlaps an unauthorized private instance",
                    code="private_instance_denied",
                )
            auth_grant_usage: list[bool] = []
            _authorize_auth_request(
                parsed_args,
                resolution,
                loaded_config,
                effective_agent_dir,
                startup_env,
                grant_usage=auth_grant_usage,
                generated_at=generated_at,
            )
            return LaunchProjection(
                argv=(real_binary, *parsed_args.passthrough_args),
                env_updates=env_updates,
                extra_scrub_vars=default_extra_scrub,
                effective_cwd=cwd,
                uses_clone_grant=bool(auth_grant_usage),
            )
        if parsed_args.subcommand in _PACKAGE_COMMANDS:
            args = parsed_args.passthrough_args
            options = args[1:]
            help_requested = not {"--help", "-h"}.isdisjoint(options)
            trust_override = next(
                (
                    _PROJECT_TRUST_FLAGS[option]
                    for option in reversed(options)
                    if option in _PROJECT_TRUST_FLAGS
                ),
                None,
            )
            refresh_models = parsed_args.subcommand == "update" and "--models" in options
            # Pi reads global settings before dispatch, even when serving help.
            global_settings_only = help_requested or refresh_models or trust_override is False
            trust = "untrusted" if global_settings_only else "unresolved"
            agent_settings, _ = _native_settings_candidates(cwd, effective_agent_dir, trust)
            if refresh_models and not help_requested:
                _native_model_catalogs(cwd, effective_agent_dir, generated_at=generated_at)
            # These commands can load global extensions to resolve project trust. They
            # do not accept --no-extensions, but explicit trust and help skip that loading.
            if (
                loaded_config is not None
                and parsed_args.subcommand != "update"
                and not help_requested
                and trust_override is None
                and _has_trust_requiring_project_resources(cwd, home)
            ):
                pkg_blocked_refs, pkg_blocked_ext_names, pkg_blocked_paths = (
                    _blocked_pi_plugin_filters(
                        resolution,
                        loaded_config,
                        cwd=cwd,
                        home=home,
                        agent_dir=effective_agent_dir,
                        denied_roots=denied_roots,
                        env=env,
                    )
                )
                if pkg_blocked_refs and _has_active_extensions(
                    cwd,
                    effective_agent_dir,
                    (),
                    "untrusted",
                    (agent_settings,),
                    blocked_ext_names=pkg_blocked_ext_names,
                    blocked_paths=pkg_blocked_paths,
                ):
                    raise ConflictOrDeniedError(
                        "Pi package command may load a disabled or unauthorized extension. "
                        "Pass --approve or --no-approve to skip extension-based trust",
                        code="unauthorized_plugin_override",
                    )
            return LaunchProjection(
                argv=(real_binary, *args),
                env_updates=env_updates,
                extra_scrub_vars=default_extra_scrub,
                effective_cwd=cwd,
            )
        _validate_startup_benchmark(parsed_args.parsed_groups, startup_env)
        route = resolution.provider
        model = resolution.model
        model_id = _selected_model_id(resolution)
        pinned_version = cache(
            partial(
                _matches_pi_package_pin,
                real_binary,
                _machine_denied_instance_roots(machine, authorized_instance=instance),
            )
        )
        assistant_plan = _plan_pi_assistant(
            parsed_args,
            resolution,
            loaded_config,
            effective_agent_dir,
            home,
            env,
            denied_roots=denied_roots,
            for_readiness=False,
            public_only=public_only,
            collect_identities=True,
            is_preset=is_preset,
            real_binary=real_binary,
            is_pinned_version=pinned_version,
        )
        groups = assistant_plan.groups
        trust = assistant_plan.trust
        agent_settings = assistant_plan.agent_settings
        startup_settings = assistant_plan.startup_settings
        extension_identities = assistant_plan.extension_identities
        settings_session_paths = tuple(
            _caller_path(raw.strip(), cwd, home)
            for settings in startup_settings
            if isinstance(raw := settings.get("sessionDir"), str) and raw.strip()
        )
        if settings_session_paths:
            guard_native_roots_before_private_denial(settings_session_paths, env, denied_roots)
            if denied_roots and path_uses_denied_instance_root(
                settings_session_paths, denied_roots, check_overlap=True
            ):
                if public_only:
                    raise _session_workspace_denied()
                raise ConflictOrDeniedError(
                    "native root overlaps an unauthorized private instance",
                    code="private_instance_denied",
                )
            _check_pi_session_dirs(settings_session_paths, effective_agent_dir)
        # Pi loads agent extensions even when project settings override defaults.
        has_active_extensions = assistant_plan.has_active_extensions
        extension_endpoint_unverifiable = (
            parsed_args.can_restore_session_model and has_active_extensions
        )
        try:
            catalogs = _native_model_catalogs(cwd, effective_agent_dir, generated_at=generated_at)
            catalogs = _include_legacy_pi_api_keys(catalogs, agent_settings)
        except ConflictOrDeniedError:
            if route is not None and route.allowed_origins:
                raise _pi_endpoint_lock_violation() from None
            raise
        static_registry_verified = (
            loaded_config is not None and not has_active_extensions and pinned_version()
        )
        builtin_auth_verified = (
            static_registry_verified
            and model_id is None
            and not catalogs[0].auth_store_may_override
        )
        possible_external_auth = _possible_external_pi_auth(startup_env, cwd, home)
        defaults, selections = _native_model_selections(
            loaded_config,
            assistant_plan.endpoint_candidates,
            catalogs,
            startup_env,
            groups=groups,
            inherit_defaults=model_id is None,
            possible_external_auth=possible_external_auth,
            static_registry_verified=static_registry_verified,
            builtin_auth_verified=builtin_auth_verified,
            can_restore_session=parsed_args.can_restore_session_model,
            has_active_extensions=has_active_extensions,
        )
        inherited_providers: dict[ProviderRoute, None] = {}
        scoped_providers: dict[ProviderRoute, None] = {}
        grant_usage: list[bool] = []
        bindings = list(
            _native_route_bindings(
                loaded_config,
                resolution,
                defaults,
                selections,
                public_only=public_only,
                grant_usage=grant_usage,
            )
        )
        has_locked_route = bool(
            (route is not None and route.allowed_origins)
            or any(
                effective.provider is not None and effective.provider.allowed_origins
                for effective, _ in bindings
            )
        )
        if has_locked_route and not has_active_extensions:
            assistant_plan = _maybe_tighten_endpoint_lock(
                assistant_plan,
                parsed_args,
                resolution,
                loaded_config,
                catalogs,
                startup_env,
                effective_agent_dir,
                home,
                for_readiness=False,
                public_only=public_only,
                static_registry_verified=static_registry_verified,
                builtin_auth_verified=builtin_auth_verified,
                possible_external_auth=possible_external_auth,
                has_locked_route=True,
                denied_roots=denied_roots,
                is_preset=is_preset,
            )
            groups = assistant_plan.groups
        for effective, model_ids in bindings:
            _check_pi_endpoint_lock(
                effective,
                catalogs,
                startup_env,
                inherited_model=model_ids is None,
                scoped_models=model_ids or (),
                has_active_extensions=has_active_extensions,
                extension_endpoint_unverifiable=extension_endpoint_unverifiable,
            )
            if effective.provider is not None:
                providers = inherited_providers if model_ids is None else scoped_providers
                providers[effective.provider] = None
        if model_id is not None or route not in inherited_providers:
            if route is not None:
                _check_pi_provider_host(route)
            _check_pi_endpoint_lock(
                resolution,
                catalogs,
                startup_env,
                inherited_model=model_id is None,
                has_active_extensions=has_active_extensions,
                extension_endpoint_unverifiable=extension_endpoint_unverifiable,
            )

        if static_registry_verified:
            _check_pi_native_provider(route, model_id, catalogs[0])

        # Endpoint lock (exit 2) runs above and takes priority over Guardrails (exit 4).
        if assistant_plan.guardrails_error is not None:
            raise assistant_plan.guardrails_error

        extra_scrub_vars = default_extra_scrub
        injected_env = {} if is_preset else _pi_daily_injected_env(assistant_plan.pi_plan)
        if not is_preset:
            if PI_FOOTER_NERD_FONT_ENV in injected_env:
                extra_scrub_vars = frozenset()
            else:
                env_updates.pop(PI_FOOTER_NERD_FONT_ENV, None)
                extra_scrub_vars = frozenset({PI_FOOTER_NERD_FONT_ENV})
        if assistant_plan.pi_plan is not None and assistant_plan.pi_plan.static_assets:
            for _ in iter_verified_distribution_assets(
                asset.relpath for asset in assistant_plan.pi_plan.static_assets
            ):
                pass

        provider = route.id if route is not None else None
        if loaded_config is None and model_id is None and provider is None:
            provider, model_id = parsed_args.cli_provider, parsed_args.cli_model

        compat = model.native.get(self.host_id) if model is not None else None
        has_explicit_thinking = False

        def normalize_thinking_group(group: _ArgGroup) -> tuple[str, ...] | None:
            nonlocal has_explicit_thinking
            option, value, raw = group
            if (
                option == "--thinking"
                and value is not None
                and isinstance(compat, PiModelNativeCompat)
            ):
                level = compat.thinking_level_map.get(value, value)
                if level in compat.disabled_thinking_levels:
                    return None
                if level != value:
                    value = level
                    raw = ("--thinking", level)
            has_explicit_thinking |= option == "--thinking" and value in VALID_PI_THINKING_LEVELS
            return raw

        argv = compose_pi_argv(
            real_binary,
            groups,
            provider=provider,
            model_id=model_id,
            plan=assistant_plan.pi_plan,
            add_no_mcp=True,
            replay_codemode=assistant_plan.replay_codemode,
            tighten_no_ext=(
                assistant_plan.pi_plan is not None
                and (
                    assistant_plan.pi_plan.tighten_endpoint_lock_no_ext
                    or assistant_plan.pi_plan.guardrails_no_extensions
                )
            ),
            is_preset=is_preset,
            normalize_group=normalize_thinking_group,
        )
        _authorize_explicit_cli_model(
            loaded_config,
            resolution,
            model_id,
            catalogs,
            startup_env,
            public_only=public_only,
            has_explicit_thinking=has_explicit_thinking,
            has_active_extensions=has_active_extensions,
            grant_usage=grant_usage,
        )
        if _native_injected_env_conflicts(
            catalogs[0],
            assistant_plan,
            startup_env,
            injected_env,
            provider=route,
            model_id=model_id,
            possible_external_auth=possible_external_auth,
            can_restore_session_model=parsed_args.can_restore_session_model,
        ):
            raise MissingBindingError(
                "required native Pi credential overlaps an injected Pi Daily environment variable",
                code="missing_env_var",
            )
        if not GUARDRAILS_FORCED_LOADER_ENV_KEYS.isdisjoint(injected_env):
            extra_scrub_vars |= guardrails_scrub_env_keys(env)
        env_updates.update(injected_env)
        return LaunchProjection(
            argv=argv,
            env_updates=env_updates,
            extra_scrub_vars=extra_scrub_vars,
            effective_cwd=cwd,
            effective_provider=next(iter(inherited_providers), None)
            or route
            or next(iter(scoped_providers), None),
            effective_providers=tuple(dict.fromkeys((*inherited_providers, *scoped_providers))),
            uses_clone_grant=bool(grant_usage),
            extension_identities=tuple(extension_identities),
            pi_daily=assistant_plan.pi_plan,
        )

    def check_multi_instance_models(
        self,
        cwd: str,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        *,
        resolution: EffectiveResolution | None = None,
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
        post_scrub_env: Mapping[str, str] = env
        denied_roots: tuple[str, ...] = ()
        authorized_instance = None
        if loaded_config is not None:
            if resolution is None:
                from sheba.policy import resolve_effective

                resolution = resolve_effective(
                    loaded_config,
                    effective_cwd=cwd,
                    env=env,
                    host=self.host_id,
                    raise_on_denied=False,
                )
            authorized_instance = (
                resolution.instance if resolution.authorization_verdict == "allowed" else None
            )
            if resolution.instance is not None and authorized_instance is None:
                return MultiInstanceModelsCheck(
                    ok=False,
                    reason="affected Pi instance root is not authorized",
                    models_json_digests={},
                )
            instances = loaded_config.instances.values()
            grant_scopes = resolution.grant.scopes if resolution.grant is not None else ()
            authorized_instances = tuple(
                instance
                for instance in instances
                if instance.host is self.host_id
                and (
                    instance.visibility is Visibility.PUBLIC
                    or (authorized_instance is not None and instance.id == authorized_instance.id)
                    or (
                        instance.visibility is Visibility.GRANTED_PROJECTS
                        and ("*" in grant_scopes or f"instance:{instance.id}" in grant_scopes)
                    )
                )
            )
            denied_roots = tuple(
                instance.root_dir
                for instance in instances
                if instance.visibility is not Visibility.PUBLIC
                and instance not in authorized_instances
            )
            if authorized_instance is not None:
                roots.append(authorized_instance.root_dir)
            roots.extend(instance.root_dir for instance in authorized_instances)
            selected_provider = resolution.provider.id if resolution.provider is not None else None
            selected_model = _selected_model_id(resolution)
            post_scrub_env = _post_scrub_env(env, resolution)

        instance_roots = [(_local_path(path, cwd, home), True) for path in roots]
        cwd_project_dir = _local_path(_PROJECT_DIR, cwd, home)
        worktree_project_dir = _local_path(_PROJECT_DIR, _worktree_root(cwd), home)
        instance_roots.append((cwd_project_dir, False))
        if worktree_project_dir != cwd_project_dir:
            instance_roots.append((worktree_project_dir, False))
        if denied_roots and path_uses_denied_instance_root(
            (
                *(root for root, _ in instance_roots),
                worktree_project_dir,
            ),
            denied_roots,
            check_overlap=True,
        ):
            return MultiInstanceModelsCheck(
                ok=False,
                reason="affected Pi instance root is not authorized",
                models_json_digests={},
            )
        guard_native_roots((root for root, _ in instance_roots), env)
        _, _, _, generated_at = _observe_binary(
            cwd,
            env,
            machine,
            authorized_instance=authorized_instance,
            scrubbed_vars=resolution.env_vars_to_scrub if resolution is not None else frozenset(),
        )

        digests = {}
        registry_digests = {}
        providers: dict[str, list[_RegistryOutcome]] = {}
        declared_providers = set(loaded_config.providers) if loaded_config is not None else set()
        affected_radius_providers: set[str] = set()
        agent_stores: list[frozenset[str]] = []
        unreadable = False
        affected_instances = 0
        seen_roots: set[str] = set()
        for root, is_agent in instance_roots:
            try:
                resolved = realpath_preserving_io(root)
                if resolved in seen_roots:
                    continue
                seen_roots.add(resolved)
                try:
                    raw, info = safe_read_bytes(root, "models.json")
                except FileNotFoundError:
                    if not is_agent:
                        continue
                    registry = {}
                else:
                    digest = sha256_bytes(raw)
                    digests[os.path.abspath(os.path.join(root, "models.json"))] = digest
                    identity = (info.st_dev, info.st_ino)
                    unreadable |= registry_digests.setdefault(identity, digest) != digest
                    registry = _validate_models_json_schema(
                        _parse_json_object(
                            raw.decode("utf-8"), pi_comments=True, allow_duplicates=True
                        )
                    )
                overlay = {}
                if is_agent:
                    overlay, stored_providers, store_digest = _read_models_store(
                        root, registry, generated_at=generated_at
                    )
                    agent_stores.append(stored_providers)
                    if store_digest is not None:
                        digests[os.path.abspath(os.path.join(root, _MODELS_STORE))] = store_digest
                affected_radius_providers.update(
                    _radius_catalog_providers(registry).intersection(
                        registry.keys() | overlay.keys() | declared_providers
                    )
                )
                affected_instances += 1
                for provider_id, endpoint in _registry_endpoints(
                    registry, overlay, selected_provider, selected_model, post_scrub_env
                ).items():
                    providers.setdefault(provider_id, []).append(endpoint)
            except (OSError, PathError, InvalidInputError, ValueError, RecursionError) as exc:
                reraise_if_io_error(exc)
                unreadable = True

        if unreadable:
            reason = "affected Pi model registries cannot be read safely"
        elif any(affected_radius_providers - stored_providers for stored_providers in agent_stores):
            reason = "affected Pi model registries have unknown legacy Radius catalog endpoints"
        else:
            reason = None
            for provider_id, endpoints in providers.items():
                outcomes = set(endpoints)
                if len(endpoints) < affected_instances and (
                    provider_id == selected_provider
                    or provider_id == "radius"
                    or provider_id in bundled_provider_ids()
                ):
                    outcomes.add(
                        _registry_outcome(
                            provider_id,
                            {},
                            {},
                            selected_model if provider_id == selected_provider else None,
                            post_scrub_env,
                        )
                    )
                if len(outcomes) > 1 or any(
                    isinstance(outcome, tuple) and len(outcome[0]) > 1 for outcome in outcomes
                ):
                    reason = "affected Pi model registries define conflicting provider endpoints"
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
        authorized_instance: HostInstance | None = None,
        discovery_cwd: str | None = None,
        scrubbed_vars: frozenset[str] = frozenset(),
    ) -> bool:
        if target_relpath != _PROJECT_SETTINGS:
            return False
        if env.get("PI_PACKAGE_DIR") and "PI_PACKAGE_DIR" not in scrubbed_vars:
            return False
        probe_cwd = cwd if discovery_cwd is None else discovery_cwd
        lock_root = cwd if discovery_cwd is not None else _worktree_root(cwd)
        try:
            machine, _ = load_machine_config(env)
            executable = resolve_trusted_host_binary(
                HostId.PI, "pi", probe_cwd, env, machine, authorized_instance=authorized_instance
            )
            version = read_pi_package_version(
                executable,
                denied_roots=_machine_denied_instance_roots(
                    machine, authorized_instance=authorized_instance
                ),
            )
            if version != _PINNED_VERSION:
                return False
            probe_env = _pi_handoff_probe_env(
                env, machine, authorized_instance=authorized_instance, scrubbed_vars=scrubbed_vars
            )
            if missing_shebang_interpreter(executable, probe_env, cwd=probe_cwd) is not None:
                return False
            try:
                with _directory_fd(lock_root, (_PROJECT_DIR,)) as parent_fd:
                    lock = os.stat(_SETTINGS_LOCK, dir_fd=parent_fd, follow_symlinks=False)
                    return reclaim_stale and _is_stale_owned_lock(lock)
            except FileNotFoundError:
                return True
        except (OSError, ValueError, ShebaError) as exc:
            reraise_if_io_error(exc)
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
        authorized_instance: HostInstance | None = None,
        discovery_cwd: str | None = None,
        scrubbed_vars: frozenset[str] = frozenset(),
    ) -> Iterator[None]:
        lock_root = cwd if discovery_cwd is not None else _worktree_root(cwd)

        def check_available() -> None:
            from inspect import Parameter, signature

            verify = self.verify_write_window
            parameters = signature(verify).parameters
            accepts_kwargs = any(p.kind is Parameter.VAR_KEYWORD for p in parameters.values())
            options: dict[str, object] = {"authorized_instance": authorized_instance}
            if discovery_cwd is not None:
                options["discovery_cwd"] = discovery_cwd
            if scrubbed_vars:
                options["scrubbed_vars"] = scrubbed_vars
            if reclaim_stale and type(self) is PiAdapter:
                options["reclaim_stale"] = True
            supported_options = {
                name: value
                for name, value in options.items()
                if accepts_kwargs
                or (
                    name in parameters
                    and parameters[name].kind
                    in (Parameter.POSITIONAL_OR_KEYWORD, Parameter.KEYWORD_ONLY)
                )
            }
            if not verify(cwd, target_relpath, env, **supported_options):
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
                    _directory_fd(lock_root, (_PROJECT_DIR,), create_parents=create_parent)
                )
            except (OSError, PathError, ValueError) as exc:
                reraise_if_io_error(exc)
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

            def lease_is_current(mtime_ns: int) -> bool:
                return (
                    not lock_lost
                    and time.monotonic_ns() - lease_start_ns < _LEASE_BUDGET_NS
                    and time.time_ns() - mtime_ns < _LEASE_BUDGET_NS
                )

            def release_lock(expected: os.stat_result, mtime_ns: int) -> None:
                if not stat.S_ISDIR(expected.st_mode) or expected.st_uid != os.geteuid():
                    return
                for attempt in range(2):
                    try:
                        if not lease_is_current(mtime_ns):
                            return
                        current = stat_lock()
                        if (
                            os.path.samestat(expected, current)
                            and current.st_mtime_ns == mtime_ns
                            and lease_is_current(mtime_ns)
                        ):
                            os.rmdir(_SETTINGS_LOCK, dir_fd=parent_fd)
                        return
                    except FileNotFoundError:
                        return
                    except OSError as exc:
                        if exc.errno != errno.EIO or attempt:
                            raise

            def check_active() -> None:
                nonlocal lock_lost
                try:
                    if not lease_is_current(lock.st_mtime_ns):
                        raise _write_window_unavailable()
                    with _directory_fd(lock_root, (_PROJECT_DIR,)) as live_fd:
                        if not os.path.samestat(parent, os.fstat(live_fd)):
                            raise _write_window_unavailable()
                    if not _same_lock(lock, stat_lock()) or not lease_is_current(lock.st_mtime_ns):
                        raise _write_window_unavailable()
                except (ConflictOrDeniedError, OSError, PathError) as exc:
                    # Cleanup can recheck the inode and lease after EIO.
                    if not isinstance(exc, OSError) or exc.errno != errno.EIO:
                        lock_lost = True
                    raise _write_window_unavailable() from None

            cleanup_lock: tuple[os.stat_result, int] | None = None
            acquired = False
            released = False

            def finalize_lock() -> None:
                nonlocal released
                if released or cleanup_lock is None:
                    return
                with defer_termination_signals():
                    try:
                        release_lock(*cleanup_lock)
                    except OSError:
                        if acquired:
                            raise
                    finally:
                        released = True

            # Keep both descriptors open if a signal interrupts the first cleanup call.
            lock_stack = stack.enter_context(ExitStack())
            stack.callback(finalize_lock)
            try:
                with defer_termination_signals():
                    parent = os.fstat(parent_fd)
                    lease_start_ns = time.monotonic_ns()
                    try:
                        os.mkdir(_SETTINGS_LOCK, 0o700, dir_fd=parent_fd)
                    except FileExistsError:
                        if not reclaim_stale:
                            raise ConflictOrDeniedError(
                                "Pi native settings.json.lock is already held",
                                code="write_window_unavailable",
                            ) from None
                    else:
                        try:
                            created = stat_lock()
                        except OSError as exc:
                            if exc.errno == errno.EIO and (
                                time.monotonic_ns() - lease_start_ns < _LEASE_BUDGET_NS
                            ):
                                # Retry identity capture for cleanup within the lease budget.
                                created = stat_lock()
                                cleanup_lock = (created, created.st_mtime_ns)
                            raise
                        cleanup_lock = (created, created.st_mtime_ns)

                    lock_fd = os.open(
                        _SETTINGS_LOCK,
                        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                        dir_fd=parent_fd,
                    )
                    lock_stack.callback(os.close, lock_fd)
                    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    lock = os.fstat(lock_fd)
                    if not stat.S_ISDIR(lock.st_mode) or lock.st_uid != os.geteuid():
                        raise _write_window_unavailable()
                    reclaiming = cleanup_lock is None
                    if cleanup_lock is None:
                        if not _is_stale_owned_lock(lock) or os.listdir(lock_fd):
                            raise _write_window_unavailable()
                        # Record the renewed lease before utime or the following stat can fail.
                        # Whole seconds also work on coarser filesystems.
                        renewed_mtime_ns = time.time_ns() // 1_000_000_000 * 1_000_000_000
                        lease_start_ns = time.monotonic_ns()
                        cleanup_lock = (lock, renewed_mtime_ns)
                        os.utime(lock_fd, ns=(renewed_mtime_ns, renewed_mtime_ns))
                        adopted = os.fstat(lock_fd)
                        if (
                            adopted.st_mtime_ns == lock.st_mtime_ns
                            or time.time_ns() - adopted.st_mtime_ns >= 2_000_000_000
                        ):
                            raise _write_window_unavailable()
                        lock = adopted
                        cleanup_lock = (lock, lock.st_mtime_ns)
                    elif not _same_lock(cleanup_lock[0], lock):
                        lock_lost = True
                        raise _write_window_unavailable()
                    if not _same_lock(lock, stat_lock()):
                        lock_lost = True
                        raise _write_window_unavailable()
                    if reclaiming:
                        # A native stale reclaimer may already have inspected the old mtime.
                        time.sleep(0.05)
                        if not _same_lock(lock, stat_lock()):
                            lock_lost = True
                            raise _write_window_unavailable()
                    if not lease_is_current(lock.st_mtime_ns):
                        lock_lost = True
                        raise _write_window_unavailable()
                    acquired = True
                with _active_window_check(check_active):
                    yield
            except OSError:
                if acquired:
                    raise
                raise _write_window_unavailable() from None
            finally:
                finalize_lock()

    def require_active_write_window(self) -> None:
        check = _ACTIVE_WINDOW_CHECK.get()
        if check is None:
            raise _write_window_unavailable()
        check()


ADAPTER = PiAdapter()
