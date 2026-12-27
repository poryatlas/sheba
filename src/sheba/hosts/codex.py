"""Codex launch projection and read-only observation of native configuration."""

from __future__ import annotations

import json
import math
import os
import re
import stat
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, replace
from functools import partial
from ipaddress import IPv6Address, ip_address
from itertools import chain
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from sheba.config import _CODEX_PLUGIN_REF, normalize_origin, normalize_url_host
from sheba.git_identity import resolve_worktree_identity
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
    ResourceRenderOutput,
    ResourceRenderPlan,
    guard_native_roots,
    guard_native_roots_before_private_denial,
    validate_host_adapter_capability,
)
from sheba.policy import (
    authorize_native_defaults,
    native_defaults_require_grant,
    unauthorized_host_plugins,
)
from sheba.safeio import (
    RUST_TRIM_CHARS,
    _directory_fd,
    _open_child_directory,
    is_io_oserror,
    is_protected_segment,
    parse_native_toml,
    path_exists_preserving_io,
    path_from_utf8_surrogateescape,
    path_to_utf8_surrogateescape,
    realpath_preserving_io,
    redact_secret_label,
    redact_secret_path,
    reject_path_interpolation,
    reject_protected_path,
    reraise_if_io_error,
    resolve_existing_dir,
    safe_read_bytes_at,
    safe_read_text,
)
from sheba.shim_state import (
    denied_private_instance_roots,
    missing_shebang_interpreter,
    path_uses_denied_instance_root,
    read_codex_package_version,
    resolve_trusted_host_binary,
)
from sheba.types import (
    CODEX_NATIVE_PROFILE_RE,
    HOST_ENTRY_MODES,
    VALID_CODEX_REASONING_EFFORTS,
    CapabilityState,
    CodexModelNativeCompat,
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
    McpResource,
    McpTransport,
    MissingBindingError,
    PathError,
    ProjectionGeneration,
    ProviderRoute,
    ResourceKind,
    TargetPurpose,
    Visibility,
    WriteTargetAdmission,
)

_CONFIG_PATH = "config.toml"
_PINNED_VERSION = "0.179.0"
_CONFIG_SOURCE = "CODEX_HOME/config.toml"
_PROJECT_CONFIG_PATH = ".codex/config.toml"
_DEFAULT_NATIVE_PROVIDER = "openai"
_DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"
_SYSTEM_POLICY_DIR = "/etc/codex"
_SYSTEM_CONFIG_SOURCE = "/etc/codex/config.toml"
_MANAGED_POLICY_FILES = ("managed_config.toml", "requirements.toml")
_PROJECT_TRUST_LEVELS = {"trusted", "untrusted"}
_NATIVE_SELECTION_KEYS = ("model_provider", "model")
_MANAGED_FIELDS = (
    ManagedFieldSpec("/model_provider", JsonValueType.STRING),
    ManagedFieldSpec("/model", JsonValueType.STRING),
)
_AUTH_KEYS = {"api_key", "bearer_token", "experimental_bearer_token", "openai_api_key"}
_RESOURCE_DISCOVERY_KEYS = frozenset(
    {
        "skills",
        "mcp_servers",
        "model_instructions_file",
        "model_catalog_json",
        "experimental_compact_prompt_file",
        "developer_instructions",
        "instructions",
        "project_doc_fallback_filenames",
    }
)
_MCP_OAUTH_STORE_KEY = "mcp_oauth_credentials_store"
_PROJECTED_STATE_KEYS = frozenset({"sqlite_home", "log_dir"})
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.+-]+)?")
# Native --profile values name V2 overlays. CODEX_NATIVE_PROFILE_RE validates
# Sheba's dot-free lowercase CodexModelNativeCompat.native_profile bindings.
_V2_PROFILE_NAME = re.compile(r"[A-Za-z0-9_-]+")
_DISCOVERY_DIRS = (
    ("plugins",),
    (".agents", "plugins"),
    ("marketplaces",),
    (".tmp", "marketplaces"),
    (".claude-plugin",),
    (".cursor-plugin",),
)
_PLUGIN_MANIFESTS = {"plugin.json", "marketplace.json", "api_marketplace.json"}
_REUSED_CONFIG_ROOTS = {
    "model",
    "model_provider",
    "model_reasoning_effort",
    "model_verbosity",
    "hide_agent_reasoning",
    "approval_policy",
    "web_search",
    "check_for_update_on_startup",
} | {f"{quote}{key}{quote}" for key in _NATIVE_SELECTION_KEYS for quote in ('"', "'")}
_ENV_NAME = re.compile(r"\b[A-Z_][A-Z0-9_]*\b")
_IGNORED_PROJECT_DEFAULTS = {
    "model_provider",
    "model_providers",
    "openai_base_url",
    "profile",
    "profiles",
}
_SHORT_VALUE_OPTIONS = {
    "-p": "--profile",
    "-m": "--model",
    "-c": "--config",
    "-C": "--cd",
    "-i": "--image",
    "-o": "--output-last-message",
    "-s": "--sandbox",
    "-a": "--ask-for-approval",
}
_MANAGED_VALUE_OPTIONS = {"--profile", "--model", "--config", "--cd"}
_PROVIDER_API_ENDPOINT_FIELDS = ("base_url", "usage_url")
_ENDPOINT_OVERRIDE_ROOTS = {"model_providers", "openai_base_url"}
_UNVERIFIED_BACKEND_OPTIONS = {"--remote", "--code-mode-host", "--worktree"}
_ISOLATION_OVERRIDE_OPTIONS = {
    "--cloud",
    "--cloud-skills-snapshot",
    "--env",
    "--log-dir",
    "--startup-oauth",
    "--startup-sign-out",
}
_FEATURE_VALUE_OPTIONS = {"--disable", "--enable"}
_GLOBAL_VALUE_OPTIONS = {"--config"} | _FEATURE_VALUE_OPTIONS
_REMOTE_VALUE_OPTIONS = {"--remote", "--remote-auth-token-env"}
_HELP_VERSION_OPTIONS = {"--help", "--version"}
_ROOT_VALUE_OPTIONS = (
    _GLOBAL_VALUE_OPTIONS
    | _MANAGED_VALUE_OPTIONS
    | _REMOTE_VALUE_OPTIONS
    | {
        "--add-dir",
        "--ask-for-approval",
        "--image",
        "--local-provider",
        "--sandbox",
    }
)
_ROOT_UNIT_OPTIONS = _HELP_VERSION_OPTIONS | {
    "--approve-for-me",
    "--dangerously-bypass-approvals-and-sandbox",
    "--dangerously-bypass-hook-trust",
    "--no-alt-screen",
    "--no-daemon",
    "--oss",
    "--search",
    "--strict-config",
    "--worktree",
}
_WEBSOCKET_AUTH_VALUE_OPTIONS = {
    "--ws-audience",
    "--ws-auth",
    "--ws-issuer",
    "--ws-max-clock-skew-seconds",
    "--ws-shared-secret-file",
    "--ws-token-file",
    "--ws-token-sha256",
}
_SERVER_GLOBAL_VALUE_OPTIONS = _GLOBAL_VALUE_OPTIONS | {
    "--aws-profile",
    "--aws-region",
    "--aws-service",
    "--environment-id",
    "--linux-sandbox-pid-namespace",
    "--name",
    "--remote",
    "--remote-transport",
    "--tcp-upstream-proxy",
}
_SERVER_GLOBAL_UNIT_OPTIONS = {
    "--aws-sigv4",
    "--executor-credential-stdin",
    "--exit-on-stdin-close",
    "--help",
    "--linux-sandbox-transparent-tcp",
    "--proxy-private-ips-via-upstream",
    "--registration-bearer-stdin",
    "--strict-config",
    "--use-agent-identity-auth",
}
_APP_SERVER_VALUE_OPTIONS = (
    _GLOBAL_VALUE_OPTIONS
    | _WEBSOCKET_AUTH_VALUE_OPTIONS
    | {
        "--cloud-skills-snapshot",
        "--code-mode-host",
        "--listen",
        "--startup-client-info",
    }
)
_APP_SERVER_UNIT_OPTIONS = {
    "--analytics-default-enabled",
    "--help",
    "--managed-daemon",
    "--print-startup-config",
    "--remote-control",
    "--startup-sign-out",
    "--stdio",
    "--strict-config",
}
_REPEATABLE_OPTIONS = {"--add-dir", "--config", "--disable", "--enable", "--image"}
_CODEX_SUBCOMMANDS = {
    None: {
        "a",
        "agents",
        "app",
        "app-server",
        "apply",
        "archive",
        "cloud",
        "cloud-tasks",
        "completion",
        "debug",
        "delete",
        "doctor",
        "e",
        "exec",
        "exec-server",
        "execpolicy",
        "features",
        "fork",
        "git-credential",
        "help",
        "login",
        "logout",
        "mcp",
        "migrate-nfs-db",
        "migrate-rollouts",
        "plugin",
        "queue",
        "remote-control",
        "responses-api-proxy",
        "resume",
        "review",
        "sandbox",
        "tcp-tunnel",
        "unarchive",
        "update",
    },
    "exec": {"resume", "fork", "review", "help"},
    "app-server": {
        "daemon",
        "generate-ts",
        "generate-json-schema",
        "generate-internal-json-schema",
        "help",
        "proxy",
    },
    "app-server daemon": {
        "bootstrap",
        "disable-remote-control",
        "enable-remote-control",
        "help",
        "restart",
        "start",
        "stop",
        "update",
        "version",
    },
    "debug": {"app-server", "help", "models", "prompt-input"},
    "exec-server": {"forward", "help"},
    "remote-control": {"help", "pair", "start", "stop"},
}
# Clap accepts globals on each side of a subcommand, counting each scope separately.
_EXEC_GLOBAL_VALUE_OPTIONS = (
    _GLOBAL_VALUE_OPTIONS
    | _REMOTE_VALUE_OPTIONS
    | {
        "--cyber-access-program",
        "--model",
        "--output-last-message",
        "--output-schema",
        "--thread-source",
    }
)
_EXEC_GLOBAL_UNIT_OPTIONS = {
    "--dangerously-bypass-approvals-and-sandbox",
    "--dangerously-bypass-hook-trust",
    "--ephemeral",
    "--help",
    "--ignore-rules",
    "--ignore-user-config",
    "--json",
    "--skip-git-repo-check",
    "--strict-config",
    "--trust",
    "--worktree",
}
_REVIEW_VALUE_OPTIONS = {"--base", "--commit", "--title"}
_REVIEW_UNIT_OPTIONS = {"--uncommitted"}
_SCOPED_OPTIONS = {
    None: (_ROOT_VALUE_OPTIONS, _ROOT_UNIT_OPTIONS),
    "agents": (
        _GLOBAL_VALUE_OPTIONS | _REMOTE_VALUE_OPTIONS | {"--cd"},
        {"--help", "--no-alt-screen", "--no-daemon"},
    ),
    "app-server": (_APP_SERVER_VALUE_OPTIONS, _APP_SERVER_UNIT_OPTIONS),
    "app-server daemon": (_GLOBAL_VALUE_OPTIONS, {"--help"}),
    "app-server proxy": (_GLOBAL_VALUE_OPTIONS | {"--sock"}, {"--help"}),
    "debug": (_GLOBAL_VALUE_OPTIONS, {"--help"}),
    "debug prompt-input": (_GLOBAL_VALUE_OPTIONS | {"--image"}, {"--help"}),
    "exec-server": (
        _SERVER_GLOBAL_VALUE_OPTIONS
        | _WEBSOCKET_AUTH_VALUE_OPTIONS
        | {
            "--chatgpt-account-id",
            "--concurrent-requests",
            "--listen",
        },
        _SERVER_GLOBAL_UNIT_OPTIONS | {"--chatgpt-token-stdin"},
    ),
    "exec-server forward": (
        _SERVER_GLOBAL_VALUE_OPTIONS | {"--connect"},
        _SERVER_GLOBAL_UNIT_OPTIONS,
    ),
    "exec": (
        _EXEC_GLOBAL_VALUE_OPTIONS
        | {"--add-dir", "--cd", "--color", "--image", "--local-provider", "--profile", "--sandbox"},
        _EXEC_GLOBAL_UNIT_OPTIONS | {"--approve-for-me", "--oss", "--version"},
    ),
    "exec resume": (
        _EXEC_GLOBAL_VALUE_OPTIONS | {"--image"},
        _EXEC_GLOBAL_UNIT_OPTIONS | {"--all", "--last"},
    ),
    "exec fork": (_EXEC_GLOBAL_VALUE_OPTIONS | {"--image"}, _EXEC_GLOBAL_UNIT_OPTIONS),
    "exec review": (
        _EXEC_GLOBAL_VALUE_OPTIONS | _REVIEW_VALUE_OPTIONS,
        _EXEC_GLOBAL_UNIT_OPTIONS | _REVIEW_UNIT_OPTIONS,
    ),
    "fork": (_ROOT_VALUE_OPTIONS, _ROOT_UNIT_OPTIONS | {"--all", "--last"}),
    "remote-control": (_GLOBAL_VALUE_OPTIONS, {"--help", "--json", "--no-daemon"}),
    "resume": (
        _ROOT_VALUE_OPTIONS,
        _ROOT_UNIT_OPTIONS | {"--all", "--last", "--include-non-interactive"},
    ),
    "review": (
        _GLOBAL_VALUE_OPTIONS | _REVIEW_VALUE_OPTIONS,
        {"--help", "--strict-config", "--trust"} | _REVIEW_UNIT_OPTIONS,
    ),
}
# Consume known option values in unmodeled commands and after metadata.
_VALUE_OPTIONS = set().union(*(values for values, _ in _SCOPED_OPTIONS.values()))
_POSITIONAL_LIMIT = {
    None: 1,
    "debug prompt-input": 1,
    "exec": 1,
    "exec fork": 2,
    "exec resume": 2,
    "exec review": 1,
    "fork": 2,
    "resume": 2,
    "review": 1,
}
_APPROVAL_OPTION_CONFLICTS = (
    {"--approve-for-me", "--sandbox"},
    {"--approve-for-me", "--dangerously-bypass-approvals-and-sandbox"},
    {"--approve-for-me", "--ask-for-approval"},
    {"--dangerously-bypass-approvals-and-sandbox", "--ask-for-approval"},
)
# Pinned Codex rust-v0.179.0 registry from codex-rs/features/src/lib.rs.
_CLI_FEATURE_NAMES = {
    "agent_message_board",
    "agent_message_board_mcp",
    "analytics_plan_history",
    "api_key_cyber_access_programs",
    "api_key_model_discovery",
    "app_server_websocket_compression",
    "apply_patch_freeform",
    "apply_patch_preserve_line_endings",
    "apply_patch_streaming_events",
    "apps",
    "apps_early_resource_discovery",
    "apps_mcp_path_override",
    "artifact",
    "async_compaction",
    "async_compaction_root_only",
    "auth_elicitation",
    "background_paginated_rollout_migration",
    "bedrock_setup_wizard",
    "browser_annotation_api",
    "browser_use",
    "browser_use_external",
    "browser_use_full_cdp_access",
    "catalog_apps_instructions",
    "chatgpt_account_switching",
    "chronicle",
    "cli_daybreak",
    "cli_resume_account_check",
    "code_mode",
    "code_mode_all_tools_schema",
    "code_mode_buffered_exec",
    "code_mode_host",
    "code_mode_host_grpc",
    "code_mode_host_output_truncation",
    "code_mode_interrupt",
    "code_mode_mcp_result_dedup",
    "code_mode_only",
    "code_mode_only_strict_3p_tools",
    "code_mode_prewarm",
    "code_mode_schema_composition",
    "code_mode_tool_description_first",
    "code_mode_tool_search",
    "codex_apps_mcp_2026_07_28",
    "codex_git_commit",
    "collaboration_modes",
    "command_sessions_world_state",
    "compact_filesystem_context",
    "compaction_image_budget",
    "compress_skill_paths",
    "computer_use",
    "concurrent_reasoning_summaries",
    "config_tools",
    "connector_tool_result_passthrough",
    "content_item_kinds",
    "context_management",
    "credential_masking",
    "critical_path_timing",
    "current_time_reminder",
    "cwd_relative_turn_diffs",
    "daemon_auto_start",
    "daemon_updates",
    "daybreak_program_propagation",
    "default_mode_request_user_input",
    "defer_async_user_messaging",
    "defer_current_time_tool",
    "defer_environment_context",
    "defer_goal_tools",
    "defer_image_generation",
    "defer_mailbox_preemption",
    "deferred_executor",
    "deferred_tool_world_state",
    "elevated_windows_sandbox",
    "enable_fanout",
    "enable_mcp_apps",
    "enable_request_compression",
    "exec_permission_approvals",
    "executed_tool_call_metadata",
    "executor_capability_discovery",
    "executor_capability_discovery_v2",
    "experimental_windows_sandbox",
    "external_agent_memory_import",
    "external_migration",
    "fast_mode",
    "file_backed_tool_audio",
    "gateway_setup_wizard",
    "gcp_setup_wizard",
    "goals",
    "guardian_approval",
    "guardian_audio_transcription",
    "guardian_conversation_history_tools",
    "guardian_denial_reconsideration",
    "guardian_enhanced_node_repl_transcripts",
    "guardian_ext",
    "guardian_include_additional_context",
    "guardian_native_action_framing",
    "guardian_native_multi_agent_history",
    "guardian_nested_approval_context",
    "guardian_node_repl_transcript_images",
    "guardian_recorded_items",
    "guardian_reuse_parent_compaction",
    "guardian_root_handoff_context",
    "guardian_trust_orchestrator_connectors",
    "guardianv2",
    "guardianv2.thread_context",
    "guardianv2_decisions_comparison",
    "guardianv3",
    "guardianv3.shadow_enabled",
    "hide_model_catalog_in_context",
    "hooks",
    "host_skills_read",
    "image_detail_original",
    "image_generation",
    "image_generation_animation",
    "image_resize_notice",
    "in_app_browser",
    "in_app_chat",
    "in_app_dictation",
    "in_app_local_automation",
    "in_app_updates",
    "in_app_voice",
    "incremental_exec_tools",
    "incremental_tools",
    "incremental_tools_legacy",
    "incremental_tools_legacy_gcp",
    "instant_interrupt",
    "interrupt_on_cancel",
    "item_ids",
    "js_repl",
    "js_repl_tools_only",
    "local_thread_store_compression",
    "local_thread_store_shared_compression",
    "login_shell_package_path",
    "mcp_2026_07_28",
    "mcp_connection_sharing",
    "mcp_lazy_stdio_startup",
    "mcp_oauth_refresh_coordination",
    "mcp_refresh_reason_telemetry",
    "mcp_shared_repl_cwd",
    "mcp_tool_list_changed",
    "memories",
    "mentions_v2",
    "model_catalog_in_context",
    "model_catalog_lookup",
    "multi_agent",
    "multi_agent_mode",
    "multi_agent_v2",
    "multi_agent_v2_dynamic_tools",
    "multi_env_copy_file",
    "multi_environment_mcp",
    "network_proxy",
    "non_prefixed_mcp_tool_names",
    "nonfatal_clock_read_errors",
    "omit_app_server_notification_media",
    "omit_skill_descriptions",
    "omit_tool_namespace_descriptions",
    "output_token_replay",
    "pathless_host_skills",
    "per_environment_context",
    "personality",
    "pets",
    "pets_creation",
    "plugin_discovery_prefetch",
    "plugin_hooks",
    "plugin_sharing",
    "plugins",
    "powershell_shell_version",
    "prediction_preserve_parent_tools",
    "prefer_mxc",
    "prefer_search_mcp",
    "prevent_idle_sleep",
    "psp",
    "realtime_conversation",
    "realtime_frames_local",
    "reasoning_effort_override",
    "recommended_plugins",
    "remote_compaction_v2",
    "remote_control",
    "remote_models",
    "remote_plugin",
    "request_permissions_tool",
    "request_rule",
    "resize_all_images",
    "respect_system_proxy",
    "responses_websockets",
    "responses_websockets_v2",
    "restored_history_prewarm",
    "retain_client_developer_messages",
    "retain_client_tool_outputs",
    "reuse_executor_config_for_mcp",
    "rollout_budget",
    "runtime_agent_instances",
    "runtime_metrics",
    "safe_image_decoder",
    "search_tool",
    "secret_auth_storage",
    "send_async_message",
    "send_message_to_user_async",
    "shell_snapshot",
    "shell_snapshot_v2",
    "shell_tool",
    "shell_zsh_fork",
    "simplified_selection_hints",
    "skill_catalog_deltas",
    "skill_env_var_dependency_prompt",
    "skill_mcp_dependency_install",
    "skill_search",
    "skip_host_skill_discovery",
    "sleep_tool",
    "sqlite",
    "stable_environment_tools",
    "standalone_web_search",
    "statsig_gates",
    "steer",
    "step_model_switching",
    "subagent_default_context_limits",
    "subagent_thread_environments",
    "suppress_model_change_announcements",
    "system_proxy_fallback",
    "terminal_resize_reflow",
    "terminal_visualization_instructions",
    "token_budget",
    "tool_call_mcp_elicitation",
    "tool_search",
    "tool_search_always_defer_mcp_tools",
    "tool_suggest",
    "transcript_v2",
    "tui_app_server",
    "tui_dots",
    "tui_extensions_statusline",
    "tui_multi_backend",
    "tui_workspace",
    "ultrafast_mode",
    "unavailable_dummy_tools",
    "unbounded_connection_retries",
    "undo",
    "unified_exec",
    "unified_exec_tty",
    "unified_exec_zsh_fork",
    "unified_image_budget",
    "untrusted_as_tool_output",
    "use_agent_identity",
    "use_legacy_landlock",
    "use_linux_sandbox_bwrap",
    "use_xaa",
    "utc_environment_date",
    "view_image",
    "wake_on_agent_messages",
    "web_search_cached",
    "web_search_indexed_default",
    "web_search_request",
    "windows_sandbox_service",
    "workspace_dependencies",
    "workspace_owner_usage_nudge",
    "worktrees",
    "write_stdin_approval",
    # Legacy aliases from codex-rs/features/src/legacy.rs.
    "codex_hooks",
    "collab",
    "connectors",
    "enable_experimental_windows_sandbox",
    "experimental_use_unified_exec_tool",
    "imagegenext",
    "memory_tool",
    "request_permissions",
    "telepathy",
    "web_search",
}


def _read_toml(root: str, relpath: str) -> tuple[dict[str, object], os.stat_result]:
    text, info = safe_read_text(root, relpath)
    return parse_native_toml(text), info


def _read_optional_toml(root: str, relpath: str) -> dict[str, object]:
    try:
        config, _ = _read_toml(root, relpath)
    except FileNotFoundError:
        return {}
    return config


def _check_system_policy_root(denied_roots: Sequence[str]) -> None:
    if path_uses_denied_instance_root((_SYSTEM_POLICY_DIR,), denied_roots, check_overlap=True):
        raise ConflictOrDeniedError(
            "native system root overlaps an unauthorized private instance",
            code="private_instance_denied",
        )


def _read_base_codex_config(
    codex_home: str, *, denied_roots: Sequence[str] = ()
) -> tuple[dict[str, object], dict[str, object]]:
    _check_system_policy_root(denied_roots)
    system_config = _read_optional_toml(_SYSTEM_POLICY_DIR, _CONFIG_PATH)
    user_config = _read_optional_toml(codex_home, _CONFIG_PATH)
    return system_config, user_config


def _has_invalid_native_selection(config: Mapping[str, object]) -> bool:
    return any(
        (value := config.get(key)) is not None and not isinstance(value, str)
        for key in _NATIVE_SELECTION_KEYS
    )


def _effective_native_provider_id(config: dict[str, object]) -> str:
    provider = config.get("model_provider")
    return provider if isinstance(provider, str) else _DEFAULT_NATIVE_PROVIDER


def _valid_native_env_var_name(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(value.strip(RUST_TRIM_CHARS))
        and "=" not in value
        and not re.search(r"[\x00-\x1f\x7f-\x9f]", value)
    )


def _check_native_home(codex_home: str) -> None:
    try:
        with _directory_fd(codex_home):
            pass
    except FileNotFoundError:
        return
    except (OSError, PathError, ValueError) as exc:
        reraise_if_io_error(exc)
        raise InvalidInputError(
            "Codex home cannot be verified safely", code="unsafe_codex_home"
        ) from None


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
        if (
            len(segment) >= 32
            and re.search(r"[A-Z]", segment)
            and re.search(r"[a-z]", segment)
            and re.search(r"[0-9]", segment)
        ):
            return "<redacted>"
    return redact_secret_label(value)


def _native_trust_verdict(projects: object, canonical_path: Path) -> str:
    if not isinstance(projects, dict):
        return "unverified"
    project = projects.get(path_to_utf8_surrogateescape(canonical_path))
    if project is None:
        project = projects.get(str(canonical_path))
    return _project_trust_level(project)


def _project_trust_level(project: object) -> str:
    if isinstance(project, dict):
        trust_level = project.get("trust_level")
    elif isinstance(project, list) and len(project) == 1:
        trust_level = project[0]
    else:
        return "unverified"
    trust_level = _normalize_native_enums(trust_level, _PROJECT_TRUST_LEVELS)
    if not isinstance(trust_level, str) or not trust_level:
        return "unverified"
    return trust_level if trust_level in _PROJECT_TRUST_LEVELS else "unknown"


_APPROVAL_POLICIES = {"untrusted", "on-request", "never"}


def _valid_approval_policy(value: object, *, ordinary_config: bool = False) -> bool:
    if ordinary_config:
        if _matches_native_config_value(value, _APPROVAL_POLICIES | {"on-failure"}):
            return True
    elif isinstance(value, str):
        return value in _APPROVAL_POLICIES
    required = {"mcp_elicitations", "rules", "sandbox_approval"}
    fields = required | {"request_permissions", "skill_approval"}
    return (
        isinstance(value, dict)
        and value.keys() == {"granular"}
        and isinstance(granular := value["granular"], dict)
        and required <= granular.keys()
        and (ordinary_config or granular.keys() <= fields)
        and all(type(granular[key]) is bool for key in fields & granular.keys())
    )


def _valid_policy_port(value: object) -> bool:
    return type(value) is int and 0 <= value <= 65535


# Shapes for the policy-bearing keys in the pinned Codex 0.179.0 schemas.
# A list describes array items, a tuple describes alternatives, and "*" describes table entries.
type _PolicyShape = (
    type
    | set[str]
    | list[_PolicyShape]
    | tuple[_PolicyShape, ...]
    | dict[str, _PolicyShape]
    | Callable[[object], bool]
)


def _required_policy_fields(
    shape: dict[str, _PolicyShape], *required: str, aliases: Mapping[str, str] | None = None
) -> Callable[[object], bool]:
    if aliases:
        shape = shape | {alias: shape[key] for alias, key in aliases.items()}

    def matches(value: object) -> bool:
        return (
            isinstance(value, dict)
            and all(key in value for key in required)
            and (
                not aliases
                or not any(alias in value and key in value for alias, key in aliases.items())
            )
            and _matches_policy_shape(value, shape)
        )

    return matches


def _policy_int_range(minimum: int, maximum: int) -> Callable[[object], bool]:
    def matches(value: object) -> bool:
        return type(value) is int and minimum <= value <= maximum

    return matches


_I64 = _policy_int_range(-(2**63), 2**63 - 1)
_NONZERO_I64 = _policy_int_range(1, 2**63 - 1)
_NONZERO_U16 = _policy_int_range(1, 65535)
_U32 = _policy_int_range(0, 2**32 - 1)
_U64 = _policy_int_range(0, 2**64 - 1)
_NONZERO_U64 = _policy_int_range(1, 2**64 - 1)


def _valid_policy_numbers(value: object, *, finite_floats: bool = False) -> bool:
    # The native loader parses TOML integers as i64 before deserializing typed fields.
    if type(value) is int:
        return _I64(value)
    if finite_floats and type(value) is float:
        return math.isfinite(value)
    if isinstance(value, (dict, list)):
        items = value.values() if isinstance(value, dict) else value
        return all(_valid_policy_numbers(item, finite_floats=finite_floats) for item in items)
    return True


def _valid_policy_duration_seconds(value: object) -> bool:
    return type(value) in (int, float) and 0 <= value < 2**64


def _policy_url_host(host: str) -> str:
    return normalize_url_host(host)


_URL_EDGE_WHITESPACE = "".join(map(chr, range(33)))
_URL_LINE_WHITESPACE = str.maketrans("", "", "\t\r\n")


def _policy_endpoint_origin(value: object) -> tuple[str, str, int] | None:
    """Apply Codex's credential-bearing endpoint rules without resolving the host."""
    if not isinstance(value, str) or "#" in value:
        return None
    url = value.strip(_URL_EDGE_WHITESPACE).translate(_URL_LINE_WHITESPACE)
    scheme, separator, rest = url.partition(":")
    scheme = scheme.lower()
    if not separator or scheme not in {"https", "http"}:
        return None
    # Rust's URL parser treats slashes and backslashes alike for HTTP(S) authority parsing.
    authority = re.split(r"[/\\?]", rest.lstrip("/\\"), maxsplit=1)[0]
    match = re.fullmatch(r"(?::?@)?(?:\[([^\]%]+)\]|([^:@\[\]]+))(?::([0-9]*))?", authority)
    if match is None:
        return None
    ipv6, domain, port_text = match.groups()
    try:
        if ipv6 is None:
            host = _policy_url_host(domain)
        else:
            address = IPv6Address(ipv6)
            if (mapped := address.ipv4_mapped) is None:
                host = address.compressed
            else:
                # WHATWG serializes both mapped IPv4 pieces in hexadecimal.
                bits = int(mapped)
                host = f"::ffff:{bits >> 16:x}:{bits & 0xFFFF:x}"
        port = int(port_text) if port_text else (443 if scheme == "https" else 80)
        if port > 65535:
            return None
        if scheme == "http" and host != "localhost":
            loopback = host == "::1" if ipv6 is not None else ip_address(host).is_loopback
            if not loopback:
                return None
    except (ValueError, OSError):
        return None
    return scheme, host, port


def _valid_policy_endpoint_url(value: object) -> bool:
    return _policy_endpoint_origin(value) is not None


def _valid_policy_https_url(value: object) -> bool:
    origin = _policy_endpoint_origin(value)
    return origin is not None and origin[0] == "https"


def _valid_config_server_base_url(value: object) -> bool:
    return isinstance(value, str) and "?" not in value and _valid_policy_https_url(value)


def _valid_openai_catalog_url(value: object) -> bool:
    # That built-in override is parsed as an HTTP URI and limited to ChatGPT hosts.
    if not isinstance(value, str):
        return False
    value = value.partition("#")[0]
    if re.search(r"[^!-~]", value):
        return False
    try:
        uri = urlsplit(value)
    except ValueError:
        return False
    if (
        uri.scheme != "https"
        or not uri.hostname
        or re.fullmatch(r"[!$&'()*+,.;=_~0-9A-Za-z-]+(?::[!$&'()*+,.;=_~0-9A-Za-z-]*)?", uri.netloc)
        is None
        or re.search(r"[<>\x60]", uri.path)
        or re.search(r'["<>]', uri.query)
    ):
        return False
    return uri.hostname in {"chatgpt.com", "chat.openai.com", "chatgpt-staging.com"} or (
        uri.hostname.endswith((".chatgpt.com", ".chatgpt-staging.com"))
    )


def _catalog_endpoint_origin(url: str) -> str:
    if any(char.isspace() for char in url):
        raise InvalidInputError("invalid Codex model catalog URL")
    reject_path_interpolation(url)
    # Validate the same authority as for API endpoints, allowing a catalog suffix.
    return normalize_origin(url.partition("#")[0].partition("?")[0])


_SANDBOX_MODES = {"read-only", "workspace-write", "danger-full-access"}
_CLI_VALUE_CHOICES = {
    "--ask-for-approval": {"on-request", "never"},
    "--color": {"always", "never", "auto"},
    "--cyber-access-program": {"standard", "daybreak_blue", "daybreak_red"},
    "--linux-sandbox-pid-namespace": {"inherit", "isolate"},
    "--remote-transport": {"direct", "noise"},
    "--sandbox": _SANDBOX_MODES,
    "--ws-auth": {"capability-token", "signed-bearer-token"},
}
_CLI_PATH_OPTIONS = {
    "--add-dir",
    "--cd",
    "--cloud-skills-snapshot",
    "--output-last-message",
    "--output-schema",
    "--ws-shared-secret-file",
    "--ws-token-file",
}
_REQUIREMENT_SANDBOX_MODES = _SANDBOX_MODES | {"external-sandbox"}
_WEB_SEARCH_MODES = {"disabled", "cached", "indexed", "live"}
_LOGIN_METHODS = {"chatgpt", "api"}
_APPROVALS_REVIEWERS = {"user", "auto_review", "guardian_subagent"}
_WINDOWS_SANDBOX_IMPLEMENTATIONS = {"elevated", "unelevated"}
_TEXT_LIST = [str]
_TEXT_MAP = {"*": str}
_BOOL_MAP = {"*": bool}
# Desktop settings and MCP tool arguments are intentionally open JSON objects.
_POLICY_JSON_OBJECT = {"*": lambda value: _valid_policy_numbers(value, finite_floats=True)}
_NEW_THREAD_MODEL_POLICY = {
    "new_thread": {"model": str, "model_reasoning_effort": str, "service_tier": str}
}
_ALLOW_DENY = {"allow", "deny"}
_ALLOW_DENY_MAP = {"*": _ALLOW_DENY}
_PROXY_SECRET_SOURCE = (
    _required_policy_fields({"env_var": str}, "env_var"),
    _required_policy_fields({"file": str}, "file"),
)
_MITM_MAX_BODY_BYTES = _policy_int_range(0, 16 * 1024 * 1024)
_MITM_ACTION = {
    "body_secret_substitution": _required_policy_fields(
        {
            "max_body_bytes": _MITM_MAX_BODY_BYTES,
            "port": _NONZERO_U16,
            "replacements": [
                _required_policy_fields(
                    {"placeholder": str, "secret": _PROXY_SECRET_SOURCE}, "placeholder", "secret"
                )
            ],
        },
        "replacements",
    ),
    "aws_sigv4": _required_policy_fields(
        {
            "access_key_id": _PROXY_SECRET_SOURCE,
            "max_body_bytes": _MITM_MAX_BODY_BYTES,
            "placeholder_access_key_id": str,
            "port": _NONZERO_U16,
            "region": str,
            "secret_access_key": _PROXY_SECRET_SOURCE,
            "service": str,
            "session_token": _PROXY_SECRET_SOURCE,
        },
        "access_key_id",
        "placeholder_access_key_id",
        "region",
        "secret_access_key",
        "service",
    ),
    "inject_request_headers": [
        {"name": str, "placeholder": str, "prefix": str, "secret_env_var": str, "secret_file": str}
    ],
    "strip_request_headers": _TEXT_LIST,
}
_MITM_HOOK = _required_policy_fields(
    {
        "action": _TEXT_LIST,
        "headers": {"*": _TEXT_LIST},
        "host": str,
        "methods": _TEXT_LIST,
        "path_prefixes": _TEXT_LIST,
        "ports": [_NONZERO_U16],
        "query": {"*": _TEXT_LIST},
        "schemes": [lambda value: isinstance(value, str) and value.lower() in {"http", "https"}],
        # The native proxy rejects the reserved hook body matcher.
    },
    "action",
    "host",
    "methods",
    "path_prefixes",
)
_NETWORK_MITM = {
    "version": _policy_int_range(2, 2),
    "actions": {"*": _MITM_ACTION},
    "hooks": {"*": _MITM_HOOK},
}


def _valid_network_mitm(value: object) -> bool:
    if not isinstance(value, dict) or not _matches_policy_shape(value, _NETWORK_MITM):
        return False
    actions = value.get("actions", {})
    hooks = value.get("hooks", {})
    if any(not any(action.values()) for action in actions.values()) or any(
        not all(hook[key] for key in ("action", "methods", "path_prefixes"))
        for hook in hooks.values()
    ):
        return False
    if "version" in value:
        return True
    return all(not (hook.get("schemes") or hook.get("ports")) for hook in hooks.values()) and all(
        not (
            "aws_sigv4" in action
            or "body_secret_substitution" in action
            or any("placeholder" in header for header in action.get("inject_request_headers", []))
        )
        for action in actions.values()
    )


_NETWORK_POLICY = {
    "enabled": bool,
    "allow_upstream_proxy": bool,
    "allow_local_binding": bool,
    "dangerously_allow_non_loopback_proxy": bool,
    "dangerously_allow_all_unix_sockets": bool,
    "transparent_tcp": bool,
    "managed_allowed_domains_only": bool,
    "http_port": _valid_policy_port,
    "socks_port": _valid_policy_port,
    "allowed_domains": _TEXT_LIST,
    "denied_domains": _TEXT_LIST,
    "review_domains": _TEXT_LIST,
    "allow_unix_sockets": _TEXT_LIST,
    "domains": _ALLOW_DENY_MAP,
    "unix_sockets": _ALLOW_DENY_MAP,
    "header_injections": [
        _required_policy_fields(
            {"host": str, "methods": _TEXT_LIST, "path_prefixes": _TEXT_LIST, "headers": _TEXT_MAP},
            "host",
            "methods",
            "path_prefixes",
            "headers",
        )
    ],
}
_PROFILE_NETWORK_POLICY = {
    **_NETWORK_POLICY,
    "proxy_url": str,
    "socks_url": str,
    "enable_socks5": bool,
    "enable_socks5_udp": bool,
    "mode": {"limited", "full"},
    "mitm": _valid_network_mitm,
}
_FILESYSTEM_ACCESS = {"deny", "none", "read", "write"}
_FILESYSTEM_DENY = {"deny", "none"}
_FILESYSTEM_GLOB = set("*?[]")
_PERMISSION_PATH_GLOB = _FILESYSTEM_GLOB | set("{}")
_PERMISSION_GLOB_BASE = _PERMISSION_PATH_GLOB | ({"\\"} if os.name != "nt" else set())
_WHOLE_PATH_FILESYSTEM_KEYS = {":root", ":minimal", ":tmpdir", ":slash_tmp"}
_WORKSPACE_FILESYSTEM_KEYS = {":workspace_roots", ":project_roots"}
_PERMISSION_PROFILE = {
    "description": str,
    "extends": str,
    "workspace_roots": _BOOL_MAP,
    "filesystem": {
        "glob_scan_max_depth": _NONZERO_U64,
        "*": (_FILESYSTEM_ACCESS, {"*": _FILESYSTEM_ACCESS}),
    },
    "network": _PROFILE_NETWORK_POLICY,
    "credentials": {},
}


def _nonblank_policy_text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _valid_credential_export_command(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(value.strip())
        and (os.path.isabs(value) or value not in {".", ".."} and Path(value).name == value)
    )


_COMMAND_TIMEOUT_POLICY = {"args": _TEXT_LIST, "timeout_ms": _NONZERO_U64}
_CREDENTIAL_EXPORT_OVERLAY_POLICY = _COMMAND_TIMEOUT_POLICY | {
    "command": _valid_credential_export_command,
}
_CREDENTIAL_EXPORT_POLICY = _required_policy_fields(_CREDENTIAL_EXPORT_OVERLAY_POLICY, "command")
_OAUTH_SESSION_REQUIRED = ("authorization_url", "token_url", "client_id")
_OAUTH_ENDPOINT_FIELDS = ("authorization_url", "token_url", "device_authorization_url")
_OAUTH_SESSION_POLICY = {
    **dict.fromkeys(_OAUTH_ENDPOINT_FIELDS, _valid_policy_endpoint_url),
    "client_id": _nonblank_policy_text,
    "resource": str,
    "scopes": _TEXT_LIST,
    "redirect_port": _NONZERO_U16,
}
_CONFIG_SERVER_OAUTH = _required_policy_fields(
    _OAUTH_SESSION_POLICY | dict.fromkeys(_OAUTH_ENDPOINT_FIELDS, _valid_policy_https_url),
    *_OAUTH_SESSION_REQUIRED,
)


def _valid_http_token(value: object) -> bool:
    return (
        isinstance(value, str) and re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", value) is not None
    )


_GATEWAY_DELIVERY_POLICY = (
    _required_policy_fields(
        {"kind": {"header"}, "name": _valid_http_token, "scheme": _valid_http_token}, "kind", "name"
    ),
    _required_policy_fields({"kind": {"cookie"}, "name": _valid_http_token}, "kind", "name"),
)
_GATEWAY_DELIVERY_OVERLAY_POLICY = {
    "kind": {"authorization", "header", "cookie"},
    "name": str,
    "scheme": str,
}
_GATEWAY_RESERVED_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "chatgpt-account-id",
}


def _gateway_uses_authorization(delivery: dict[str, str]) -> bool:
    return (
        delivery.get("kind", "header") == "header"
        and delivery.get("name", "authorization").lower() == "authorization"
        and delivery.get("scheme", "Bearer").lower() == "bearer"
    )


def _valid_gateway_delivery(value: object) -> bool:
    if not isinstance(value, dict) or not _matches_policy_shape(value, _GATEWAY_DELIVERY_POLICY):
        return False
    header = value["name"].lower()
    return (
        value["kind"] == "cookie"
        or _gateway_uses_authorization(value)
        or (
            header not in _GATEWAY_RESERVED_HEADERS
            and not header.startswith(("x-codex-", "x-openai-", "sec-websocket-"))
        )
    )


_GATEWAY_OAUTH_SESSION_POLICY = _OAUTH_SESSION_POLICY | {
    "credentials_store": {"file", "keyring"},
    "delivery": _valid_gateway_delivery,
}
_GATEWAY_OAUTH_OVERLAY_POLICY = _GATEWAY_OAUTH_SESSION_POLICY | {
    "credential_export": _CREDENTIAL_EXPORT_OVERLAY_POLICY,
    "delivery": _GATEWAY_DELIVERY_OVERLAY_POLICY,
}
_GATEWAY_OAUTH_POLICY = (
    _required_policy_fields(_GATEWAY_OAUTH_SESSION_POLICY, *_OAUTH_SESSION_REQUIRED),
    _required_policy_fields(
        {"credential_export": _CREDENTIAL_EXPORT_POLICY, "delivery": _valid_gateway_delivery},
        "credential_export",
    ),
)
_MODEL_PROVIDER_AUTH_OVERLAY_POLICY = _COMMAND_TIMEOUT_POLICY | {
    "command": _nonblank_policy_text,
    "cwd": str,
    "refresh_interval_ms": _U64,
}
_AWS_AUTH_REFRESH_OVERLAY_POLICY = _COMMAND_TIMEOUT_POLICY | {"command": {"aws"}}
_MODEL_PROVIDER_AWS_OVERLAY_POLICY = {
    "profile": str,
    "region": str,
    "auth_refresh": _AWS_AUTH_REFRESH_OVERLAY_POLICY,
    "credential_export": _CREDENTIAL_EXPORT_OVERLAY_POLICY,
}
_MODEL_PROVIDER_CAPABILITIES = {
    "cyber_access_programs": bool,
    "external_web_access": bool,
    "remote_compaction": {"unsupported", "v2"},
}
_MODEL_PROVIDER_POLICY = {
    "name": str,
    "base_url": str,
    "usage_url": str,
    "env_key": str,
    "env_key_instructions": str,
    "experimental_bearer_token": str,
    "model_catalog_url": str,
    "credential_file": str,
    "project_id": str,
    "location": str,
    "wire_api": {"responses"},
    "requires_openai_auth": bool,
    "supports_standalone_web_search": bool,
    "supports_websockets": bool,
    "request_max_retries": _U64,
    "stream_max_retries": _U64,
    "stream_idle_timeout_ms": _U64,
    "websocket_connect_timeout_ms": _U64,
    "http_headers": _TEXT_MAP,
    "env_http_headers": _TEXT_MAP,
    "query_params": _TEXT_MAP,
    "auth": _required_policy_fields(_MODEL_PROVIDER_AUTH_OVERLAY_POLICY, "command"),
    "capabilities": _MODEL_PROVIDER_CAPABILITIES,
    "aws": _MODEL_PROVIDER_AWS_OVERLAY_POLICY
    | {
        "auth_refresh": _required_policy_fields(_AWS_AUTH_REFRESH_OVERLAY_POLICY, "command"),
        "credential_export": _CREDENTIAL_EXPORT_POLICY,
    },
    "gateway_oauth": _GATEWAY_OAUTH_POLICY,
}
_MODEL_PROVIDER_OVERLAY_POLICY = _MODEL_PROVIDER_POLICY | {
    "auth": _MODEL_PROVIDER_AUTH_OVERLAY_POLICY,
    "aws": _MODEL_PROVIDER_AWS_OVERLAY_POLICY,
    "gateway_oauth": _GATEWAY_OAUTH_OVERLAY_POLICY,
}
# These native provider structs ignore unknown fields while still checking known values.
_IGNORE_UNKNOWN_FIELDS = {"*": lambda _: True}
_ORDINARY_CREDENTIAL_EXPORT_POLICY = _required_policy_fields(
    _CREDENTIAL_EXPORT_OVERLAY_POLICY | _IGNORE_UNKNOWN_FIELDS, "command"
)
_ORDINARY_MODEL_PROVIDER_POLICY = _MODEL_PROVIDER_POLICY | {
    "auth": _required_policy_fields(
        _MODEL_PROVIDER_AUTH_OVERLAY_POLICY | _IGNORE_UNKNOWN_FIELDS, "command"
    ),
    "capabilities": _MODEL_PROVIDER_CAPABILITIES
    | _IGNORE_UNKNOWN_FIELDS
    | {
        "remote_compaction": lambda value: _matches_native_config_value(
            value, _MODEL_PROVIDER_CAPABILITIES["remote_compaction"]
        ),
    },
    "aws": _MODEL_PROVIDER_AWS_OVERLAY_POLICY
    | _IGNORE_UNKNOWN_FIELDS
    | {
        "auth_refresh": _required_policy_fields(
            _AWS_AUTH_REFRESH_OVERLAY_POLICY | _IGNORE_UNKNOWN_FIELDS, "command"
        ),
        "credential_export": _ORDINARY_CREDENTIAL_EXPORT_POLICY,
    },
    "gateway_oauth": (
        _GATEWAY_OAUTH_POLICY[0],
        _required_policy_fields(
            {
                "credential_export": _ORDINARY_CREDENTIAL_EXPORT_POLICY,
                "delivery": _valid_gateway_delivery,
            },
            "credential_export",
        ),
    ),
}


def _valid_model_provider_policy(
    value: object,
    *,
    base_provider: Mapping[str, object] | None = None,
    ordinary_config: bool = False,
) -> bool:
    if not isinstance(value, dict):
        return False
    effective = value
    if base_provider is not None:
        if not _matches_policy_shape(value, _MODEL_PROVIDER_OVERLAY_POLICY):
            return False
        effective = _merge_codex_config(base_provider, value)
    shape = _ORDINARY_MODEL_PROVIDER_POLICY if ordinary_config else _MODEL_PROVIDER_POLICY
    if not _matches_policy_shape(effective, shape):
        return False
    if "aws" in effective:
        if (
            "auth" in effective
            or "gateway_oauth" in effective
            or effective.get("supports_websockets") is True
        ):
            return False
        aws = effective["aws"]
        if isinstance(aws, dict) and {"profile", "credential_export"} <= aws.keys():
            return False
    if "auth" in effective and (
        {"env_key", "experimental_bearer_token"} & effective.keys()
        or effective.get("requires_openai_auth") is True
    ):
        return False
    gateway = effective.get("gateway_oauth")
    if gateway is None:
        return True
    # A legacy managed-config layer can inherit the endpoint from lower-priority config.
    base_origin = _policy_endpoint_origin(effective.get("base_url"))
    if base_origin is None:
        return False
    delivery = gateway.get("delivery", {})
    authorization = _gateway_uses_authorization(delivery)
    if "model_catalog_url" in effective and (authorization or "credential_export" in gateway):
        catalog_origin = _policy_endpoint_origin(effective["model_catalog_url"])
        if catalog_origin != base_origin:
            return False
    if authorization and (
        {"env_key", "experimental_bearer_token", "auth"} & effective.keys()
        or effective.get("requires_openai_auth") is True
    ):
        return False
    header = "cookie" if delivery.get("kind") == "cookie" else delivery.get("name", "authorization")
    for key in ("http_headers", "env_http_headers"):
        headers = effective.get(key, {})
        if not isinstance(headers, dict) or any(name.lower() == header.lower() for name in headers):
            return False
    return True


_BUILTIN_PROVIDER_FIELDS = {"base_url", "auth", "http_headers", "wire_api", "supports_websockets"}
_BEDROCK_PROVIDER_FIELDS = _BUILTIN_PROVIDER_FIELDS | {"aws"}
_GCP_PROVIDER_FIELDS = _BUILTIN_PROVIDER_FIELDS | {"project_id", "location", "credential_file"}
_BUILTIN_MODEL_PROVIDER_FIELDS = {
    "amazon-bedrock": _BEDROCK_PROVIDER_FIELDS,
    "amazon-bedrock-runtime": _BEDROCK_PROVIDER_FIELDS,
    "gcp": _GCP_PROVIDER_FIELDS,
}
_BUILTIN_CODEX_PROVIDERS = {
    _DEFAULT_NATIVE_PROVIDER,
    "ollama",
    "lmstudio",
    *_BUILTIN_MODEL_PROVIDER_FIELDS,
}
_BUILTIN_PROVIDER_OVERRIDE_DEFAULTS = {
    "name": "",
    "wire_api": "responses",
    "requires_openai_auth": False,
    "supports_websockets": False,
    "supports_standalone_web_search": False,
}


def _native_registry_lacks(config: dict[str, object], provider_id: str) -> bool:
    providers = config.get("model_providers", {})
    return (
        provider_id not in _BUILTIN_CODEX_PROVIDERS
        and isinstance(providers, dict)
        and provider_id not in providers
    )


def _valid_model_providers_policy(
    value: object,
    *,
    is_requirements: bool,
    base_providers: Mapping[str, object] | None = None,
    ordinary_config: bool = False,
) -> bool:
    if not isinstance(value, dict):
        return False
    # Requirements replace the entire provider entry.
    base_providers = {} if is_requirements else base_providers or {}
    for provider_id, provider in value.items():
        if not isinstance(provider, dict) or provider_id in {"ollama", "lmstudio"}:
            return False
        if ordinary_config:
            # Native startup ignores unknown provider fields by default.
            provider = {
                key: item for key, item in provider.items() if key in _MODEL_PROVIDER_POLICY
            }
            if provider_id in _BUILTIN_CODEX_PROVIDERS:
                provider = {
                    key: item
                    for key, item in provider.items()
                    if (default := _BUILTIN_PROVIDER_OVERRIDE_DEFAULTS.get(key)) is None
                    or type(item) is not type(default)
                    or item != default
                }
        if provider_id == "openai":
            if not _matches_policy_shape(
                provider, {"model_catalog_url": _valid_openai_catalog_url}
            ):
                return False
            continue
        base = base_providers.get(provider_id)
        base_provider = base if isinstance(base, Mapping) else None
        if (fields := _BUILTIN_MODEL_PROVIDER_FIELDS.get(provider_id)) is not None:
            if (
                provider.keys() - fields
                or provider.get("supports_websockets") is True
                or not _valid_model_provider_policy(
                    provider, base_provider=base_provider, ordinary_config=ordinary_config
                )
            ):
                return False
            if "credential_file" in provider and not os.path.isabs(provider["credential_file"]):
                return False
            continue
        if "aws" in provider or not _valid_model_provider_policy(
            provider, base_provider=base_provider, ordinary_config=ordinary_config
        ):
            return False
        base_name = base_provider.get("name") if base_provider is not None else None
        if not _nonblank_policy_text(provider.get("name", base_name)):
            return False
    return True


_TOOL_APPROVAL = {"auto", "prompt", "writes", "approve"}
_TOOL_EXPOSURE_SURFACES = [{"code_mode", "deferred", "direct"}]
_MCP_TOOLS = {"*": {"approval_mode": _TOOL_APPROVAL, "output_token_limit": _NONZERO_U64}}
_MCP_POLICY = {
    "enabled": bool,
    "disabled_tools": _TEXT_LIST,
    "enabled_tools": _TEXT_LIST,
    "default_tools_approval_mode": _TOOL_APPROVAL,
    "tools": _MCP_TOOLS,
}
_MCP_SERVER = {
    **_MCP_POLICY,
    "command": str,
    "args": _TEXT_LIST,
    "cwd": str,
    "name": str,
    "environment_id": str,
    "env": _TEXT_MAP,
    "env_vars": [
        (str, _required_policy_fields({"name": str, "source": {"local", "remote"}}, "name"))
    ],
    "required": bool,
    "url": str,
    "bearer_token_env_var": str,
    "http_headers": _TEXT_MAP,
    "env_http_headers": _TEXT_MAP,
    "http_headers_helper": str,
    "auth": {"oauth", "chatgpt", "ema_auth"},
    "oauth": {
        "authorization_server_issuer": str,
        "callback_port": _valid_policy_port,
        "callback_url": str,
        "client_id": str,
        "client_secret": str,
        "token_endpoint_auth_method": {"client_secret_basic", "client_secret_post"},
    },
    "oauth_resource": str,
    "scopes": _TEXT_LIST,
    "omit_tools_from": _TOOL_EXPOSURE_SURFACES,
    "startup_readiness": {"connection", "catalog"},
    "startup_timeout_ms": _U64,
    "startup_timeout_sec": _valid_policy_duration_seconds,
    "tool_timeout_sec": _valid_policy_duration_seconds,
    "tool_input_schema_max_bytes": _NONZERO_U64,
    "supports_parallel_tool_calls": bool,
}
_MCP_STDIO_KEYS = {"command", "args", "env", "env_vars", "cwd"}
_MCP_HTTP_KEYS = {
    "url",
    "bearer_token_env_var",
    "http_headers",
    "env_http_headers",
    "http_headers_helper",
    "auth",
    "oauth",
    "oauth_resource",
}
_MCP_ENTERPRISE_SINGLE_LAYER_KEYS = frozenset(
    {
        "command",
        "args",
        "env",
        "env_vars",
        "cwd",
        "url",
        "environment_id",
        "auth",
        "oauth",
        "bearer_token_env_var",
        "http_headers",
        "env_http_headers",
        "http_headers_helper",
        "scopes",
        "oauth_resource",
    }
)


def _valid_mcp_server_policy(
    value: object,
    *,
    base_layers: Sequence[Mapping[str, object]] = (),
    ordinary_config: bool = False,
) -> bool:
    shape = _ORDINARY_MCP_SERVER if ordinary_config else _MCP_SERVER
    if not isinstance(value, dict) or not _matches_policy_shape(value, shape):
        return False
    layers = (*base_layers, value)
    effective = _merge_codex_config({}, *layers)
    enterprise = _matches_native_config_value(effective.get("auth"), {"ema_auth"})
    if (
        enterprise
        and sum(not _MCP_ENTERPRISE_SINGLE_LAYER_KEYS.isdisjoint(layer) for layer in layers) > 1
    ):
        return False
    if ("command" in effective) == ("url" in effective):
        return False
    transport, incompatible_keys = (
        ("command", _MCP_HTTP_KEYS) if "command" in effective else ("url", _MCP_STDIO_KEYS)
    )
    if not isinstance(effective[transport], str) or incompatible_keys & effective.keys():
        return False
    if "http_headers_helper" in effective and (
        "environment_id" in effective or not _nonblank_policy_text(effective["http_headers_helper"])
    ):
        return False
    oauth = effective.get("oauth", {})
    if not isinstance(oauth, dict):
        return False
    has_secret = "client_secret" in oauth
    if has_secret and (
        not _nonblank_policy_text(oauth.get("client_secret"))
        or not _nonblank_policy_text(oauth.get("client_id"))
    ):
        return False
    if "token_endpoint_auth_method" in oauth and not has_secret:
        return False
    return enterprise or {
        "authorization_server_issuer",
        "token_endpoint_auth_method",
    }.isdisjoint(oauth)


def _has_split_enterprise_mcp(layers: Sequence[Mapping[str, object]]) -> bool:
    server_names = {
        name
        for layer in layers
        if isinstance(servers := layer.get("mcp_servers"), dict)
        for name, server in servers.items()
        if isinstance(server, dict)
    }
    for name in server_names:
        server_layers = [
            server
            for layer in layers
            if isinstance(servers := layer.get("mcp_servers"), dict)
            and isinstance(server := servers.get(name), dict)
        ]
        effective = _merge_codex_config({}, *server_layers)
        if (
            _matches_native_config_value(effective.get("auth"), {"ema_auth"})
            and sum(
                not _MCP_ENTERPRISE_SINGLE_LAYER_KEYS.isdisjoint(layer) for layer in server_layers
            )
            > 1
        ):
            return True
    return False


def _valid_mcp_servers_policy(
    value: object,
    *,
    base_layers: Sequence[Mapping[str, object]] = (),
    ordinary_config: bool = False,
) -> bool:
    if not isinstance(value, dict):
        return False
    for name, server in value.items():
        server_layers = []
        for layer in base_layers:
            servers = layer.get("mcp_servers")
            if isinstance(servers, dict) and isinstance(base_server := servers.get(name), dict):
                server_layers.append(base_server)
        if not _valid_mcp_server_policy(
            server, base_layers=server_layers, ordinary_config=ordinary_config
        ):
            return False
    return True


_MCP_VALUE_MATCHER = (
    _required_policy_fields({"match": {"exact", "prefix"}, "value": str}, "match", "value"),
    _required_policy_fields({"match": {"regex"}, "expression": str}, "match", "expression"),
)
_MCP_COMMAND_MATCHER = _required_policy_fields(
    {"executable": str, "args": [_MCP_VALUE_MATCHER]}, "executable", "args"
)
_MCP_REQUIREMENTS = {
    "*": _required_policy_fields(
        {
            "identity": (
                _required_policy_fields({"command": (str, _MCP_COMMAND_MATCHER)}, "command"),
                _required_policy_fields({"url": (str, *_MCP_VALUE_MATCHER)}, "url"),
            ),
        },
        "identity",
    ),
}
_APP_POLICY = {
    "enabled": bool,
    "approvals_reviewer": _APPROVALS_REVIEWERS,
    "default_tools_approval_mode": _TOOL_APPROVAL,
    "default_tools_enabled": bool,
    "destructive_enabled": bool,
    "open_world_enabled": bool,
    "omit_tools_from": _TOOL_EXPOSURE_SURFACES,
    "links": {
        "*": {
            "approvals_reviewer": _APPROVALS_REVIEWERS,
            "default_tools_approval_mode": _TOOL_APPROVAL,
        },
    },
    "tools": {
        "*": {
            "approval_mode": _TOOL_APPROVAL,
            "enabled": bool,
            "approvals_reviewer": _APPROVALS_REVIEWERS,
            "analytics_result_source": {"format": str, "type": str},
        },
    },
}
_BROWSER_ORIGIN_POLICY = {
    "access": _ALLOW_DENY,
    "downloads": _ALLOW_DENY,
    "uploads": _ALLOW_DENY,
    "full_cdp_access": _ALLOW_DENY,
    "auto_review": _ALLOW_DENY,
    "persistent_approval": bool,
    "access_approval_lifetime": {"turn", "thread"},
}
_HOOK_HANDLER_FIELDS = (
    (
        {
            "type": {"command"},
            "command": str,
            "commandWindows": str,
            "command_windows": str,
            "async": bool,
            "timeout": _U64,
            "statusMessage": str,
            "additionalContextLimit": _U64,
        },
        ("type", "command"),
    ),
    (
        {
            "type": {"mcp_tool"},
            "server": str,
            "tool": str,
            "input": _POLICY_JSON_OBJECT,
            "timeout": _U64,
            "statusMessage": str,
        },
        ("type", "server", "tool"),
    ),
    ({"type": {"prompt", "agent"}}, ("type",)),
)
_HOOK_HANDLER = tuple(
    _required_policy_fields(fields, *required) for fields, required in _HOOK_HANDLER_FIELDS
)
_HOOK_GROUP = _required_policy_fields({"matcher": str, "hooks": [_HOOK_HANDLER]}, "hooks")
_OTEL_TRANSPORT = {
    "endpoint": str,
    "headers": _TEXT_MAP,
    "tls": {"ca-certificate": str, "client-certificate": str, "client-private-key": str},
}
_OTEL_EXPORTER = (
    {"none", "statsig", "gateway"},
    _required_policy_fields(
        {
            "otlp-http": _required_policy_fields(
                _OTEL_TRANSPORT | {"protocol": {"binary", "json"}}, "endpoint", "protocol"
            ),
        },
        "otlp-http",
    ),
    _required_policy_fields(
        {"otlp-grpc": _required_policy_fields(_OTEL_TRANSPORT, "endpoint")}, "otlp-grpc"
    ),
)
_SHARED_POLICY_TYPES: dict[str, _PolicyShape] = {
    "allow_login_shell": bool,
    "chatgpt_base_url": str,
    "check_for_update_on_startup": bool,
    "cli_auth_credentials_store": {"file", "keyring", "auto", "ephemeral"},
    "default_permissions": str,
    "features": _BOOL_MAP,
    "feedback": {"enabled": bool},
    "log_dir": str,
    "model_catalog_json": str,
    "model_provider": str,
    "sqlite_home": str,
    "apps": {"*": _APP_POLICY},
    "browser_use": {
        "allow_webmcp": bool,
        "allow_history_access": bool,
        "disable_auto_review": bool,
        "allow_global_persistent_approval": bool,
        "default_origin_policy": _BROWSER_ORIGIN_POLICY,
        "origins": {"*": _BROWSER_ORIGIN_POLICY},
        "extension": {"request_headers": [{"name": str, "value": str}]},
    },
    "computer_use": {
        "allow_locked_computer_use": bool,
        "allow_persistent_approval": bool,
        "default_app_access": _ALLOW_DENY,
        "macos": {"bundle_ids": _ALLOW_DENY_MAP},
        "windows": {
            "aumids": _ALLOW_DENY_MAP,
            "exes": [
                {
                    "publisher_name": str,
                    "product_name": str,
                    "binary_name": str,
                    "access": _ALLOW_DENY,
                }
            ],
        },
    },
    "hooks": {
        "managed_dir": str,
        "windows_managed_dir": str,
        "state": {"*": {"enabled": bool, "trusted_hash": str, "trusted_content_hash": str}},
        "*": [_HOOK_GROUP],
    },
    "otel": {
        "environment": str,
        "headers_helper": str,
        "headers_helper_refresh_interval_ms": _NONZERO_U64,
        "exporter": _OTEL_EXPORTER,
        "metrics_exporter": _OTEL_EXPORTER,
        "trace_exporter": _OTEL_EXPORTER,
        "log_agent_responses": bool,
        "log_guardian_assessments": bool,
        "log_sse_deltas": bool,
        "log_user_prompt": bool,
        "span_attributes": _TEXT_MAP,
        "tool_result": {"max_bytes": _U64},
        "tracestate": {"*": _TEXT_MAP},
    },
}
_REQUIREMENTS_POLICY_TYPES = _SHARED_POLICY_TYPES | {
    "additional_developer_instructions": str,
    "allow_appshots": bool,
    "allow_browser_and_computer_use": bool,
    "allow_managed_hooks_only": bool,
    "allow_remote_control": bool,
    "enforce_residency": {"us"},
    "guardian_extra_policy": str,
    "guardian_policy_config": str,
    "unsafe_enforce_sqlite_journal_mode": bool,
    "application": {
        "network": {"enabled": bool, "domains": _ALLOW_DENY_MAP},
        "storage": {"default_project_parent": str, "projectless_workspace_root": str},
    },
    "config_server": _required_policy_fields(
        {"base_url": _valid_config_server_base_url, "oauth": _CONFIG_SERVER_OAUTH}, "base_url"
    ),
    "experimental_network": _NETWORK_POLICY,
    "in_app_browser": {"allow_external_browser_settings_import": bool},
    "models": _NEW_THREAD_MODEL_POLICY,
    "model_providers": partial(_valid_model_providers_policy, is_requirements=True),
    "network_proxy": _NETWORK_POLICY,
    "remote_sandbox_config": [
        _required_policy_fields(
            {
                "hostname_patterns": _TEXT_LIST,
                "allowed_sandbox_modes": [_REQUIREMENT_SANDBOX_MODES],
            },
            "hostname_patterns",
            "allowed_sandbox_modes",
        )
    ],
    "rules": {
        "prefix_rules": [
            _required_policy_fields(
                {
                    "canonical_matching": bool,
                    "pattern": [
                        (
                            _required_policy_fields({"token": str}, "token"),
                            _required_policy_fields({"any_of": _TEXT_LIST}, "any_of"),
                        ),
                    ],
                    "decision": {"prompt", "prompt-user", "forbidden"},
                    "justification": str,
                },
                "pattern",
                "decision",
            ),
        ],
    },
    "allowed_approval_policies": [_valid_approval_policy],
    "allowed_approvals_reviewers": [_APPROVALS_REVIEWERS],
    "allowed_chatgpt_workspaces": _TEXT_LIST,
    "allowed_login_methods": [_LOGIN_METHODS],
    "allowed_permission_profiles": _BOOL_MAP,
    "allowed_sandbox_modes": [_REQUIREMENT_SANDBOX_MODES],
    "allowed_web_search_modes": [_WEB_SEARCH_MODES],
    "auto_review": {"required_on_models": _TEXT_LIST, "ignore_rules": _TEXT_LIST},
    "feature_requirements": _BOOL_MAP,
    "marketplaces": {
        "restrict_to_allowed_sources": bool,
        "allowed_sources": {
            "*": {
                "source": {"git", "host_pattern", "local"},
                "url": str,
                "ref": str,
                "host_pattern": str,
                "path": str,
            },
        },
    },
    "mcp_servers": _MCP_REQUIREMENTS,
    "permissions": {
        "filesystem": {"deny_read": _TEXT_LIST},
        "network": _NETWORK_POLICY,
        "credentials": {},
        "*": _PERMISSION_PROFILE,
    },
    "plugins": {"*": {"mcp_servers": _MCP_REQUIREMENTS}},
    "windows": {
        "allowed_sandbox_implementations": [_WINDOWS_SANDBOX_IMPLEMENTATIONS],
        "allow_mxc": bool,
        "require_mxc": bool,
    },
}

# Codex also accepts model-defined effort labels. Sheba verifies the built-in values.
_MANAGED_REASONING_EFFORTS = {
    "none",
    "minimal",
    "low",
    "medium",
    "high",
    "xhigh",
    "max",
    "ultra",
    "persistent",
}
_MANAGED_FREE_TEXT_KEYS = {
    "compact_prompt",
    "developer_instructions",
    "experimental_realtime_start_instructions",
    "experimental_realtime_ws_backend_prompt",
    "experimental_realtime_ws_startup_context",
    "instructions",
    "service_tier",
}
_SHELL_ENVIRONMENT_POLICY = {
    "inherit": {"core", "all", "none"},
    "ignore_default_excludes": bool,
    "exclude": _TEXT_LIST,
    "set": _TEXT_MAP,
    "include_only": _TEXT_LIST,
    "filters": {"*": {"include", "exclude"}},
    "experimental_use_profile": bool,
}


def _valid_shell_environment_policy(value: object) -> bool:
    return (
        isinstance(value, dict)
        and not ("filters" in value and {"exclude", "include_only"} & value.keys())
        and _matches_policy_shape(value, _SHELL_ENVIRONMENT_POLICY)
    )


_TUI_KEYMAP = {
    context: {action: (str, _TEXT_LIST) for action in actions.split()}
    for context, actions in {
        "agents": (
            "archive delete fork hide new_task new_worktree next_group previous_group rename "
            "resume search stop toggle_grouping toggle_pin"
        ),
        "approval": (
            "approve approve_for_prefix approve_for_session cancel decline deny open_fullscreen "
            "open_thread"
        ),
        "chat": (
            "decrease_reasoning_effort edit_queued_message increase_reasoning_effort "
            "interrupt_turn next_permission_mode open_presets previous_permission_mode "
            "prompt_stack_back scroll_down scroll_up skip_question toggle_voice toggle_voice_mute"
        ),
        "composer": (
            "history_search_next history_search_previous queue redo submit toggle_shortcuts undo"
        ),
        "editor": (
            "delete_backward delete_backward_word delete_forward delete_forward_word "
            "insert_newline kill_line_end kill_line_start kill_whole_line move_down move_left "
            "move_line_end move_line_start move_right move_up move_word_left move_word_right yank"
        ),
        "global": (
            "change_host choose_cloud_environment clear_terminal close_sidebar_tab copy "
            "equalize_pane_widths find_transcript focus_activity focus_main_composer "
            "focus_pane_left focus_pane_right focus_sidebar_content focus_sidebar_tabs "
            "hide_all_sidebars hide_pane leader maximize_pane_width minimize_pane_width "
            "move_divider_left move_divider_right "
            "open_agents open_external_editor open_transcript queue resize_panes "
            "select_transcript sidebar_down sidebar_up submit toggle_fast_mode toggle_pane_zoom "
            "toggle_raw_output toggle_shortcuts toggle_side_conversation toggle_vim_mode"
        ),
        "list": (
            "accept cancel jump_bottom jump_top move_down move_left move_right move_up "
            "page_down page_up"
        ),
        "pager": (
            "close close_transcript find half_page_down half_page_up jump_bottom jump_top "
            "mark_markdown page_down page_up scroll_down scroll_up"
        ),
        "vim_normal": (
            "append_after_cursor append_line_end cancel_operator change_to_line_end delete_char "
            "delete_char_backward delete_to_line_end enter_insert enter_replace_mode "
            "find_backward find_forward insert_line_start jump_bottom jump_top move_down move_left "
            "move_line_end move_line_start move_right move_up move_word_backward move_word_end "
            "move_word_forward open_line_above open_line_below paste_after paste_before redo "
            "repeat_last_change replace_char start_change_operator start_delete_operator "
            "start_yank_operator substitute_char substitute_line till_backward till_forward "
            "undo yank_line"
        ),
        "vim_operator": (
            "cancel delete_line motion_down motion_find_backward motion_find_forward "
            "motion_jump_bottom motion_jump_top motion_left motion_line_end motion_line_start "
            "motion_right motion_till_backward motion_till_forward motion_up "
            "motion_word_backward motion_word_end motion_word_forward select_around_text_object "
            "select_inner_text_object yank_line"
        ),
        "vim_search": "backward forward next previous",
        "vim_text_object": (
            "backtick big_word braces brackets cancel double_quote parentheses single_quote word"
        ),
    }.items()
}
_TUI_POLICY = {
    "agents_overview_grouping": {"project", "status", "model"},
    "alternate_screen": {"auto", "always", "never"},
    "animations": bool,
    "auto_recap": bool,
    "close_command_center_on_chat_switch": bool,
    "collapse_turn_details": bool,
    "copy_on_select": {"auto", "always", "never"},
    "copy_on_select_clear_selection": bool,
    "default_cloud_environments": {"*": _TEXT_MAP},
    "default_hosts": {"*": _TEXT_MAP},
    "disable_paste_burst": bool,
    "effects": {
        "effort": bool,
        "progress": bool,
        "shimmer": bool,
        "starfield": bool,
        "title": bool,
        "welcome": bool,
    },
    "fullscreen_transcript": bool,
    "keymap": _TUI_KEYMAP,
    "max_conversation_width": _policy_int_range(20, 65535),
    "model_availability_nux": {"*": lambda value: type(value) is int and 0 <= value < 2**32},
    "mouse_scroll_speed": lambda value: type(value) in (int, float) and 0 < value < float("inf"),
    "notification_condition": {"unfocused", "always"},
    "notification_method": {"auto", "osc9", "osc777", "bel"},
    "notifications": (bool, _TEXT_LIST),
    "pet": str,
    "pet_anchor": {"composer", "screen-bottom"},
    "presets": {"*": _required_policy_fields({"input": str, "label": str}, "input")},
    "question_esc_back": bool,
    "raw_output_mode": bool,
    "recap_2026_seen": bool,
    "rendering": {"lists": bool, "math": bool, "mermaid": bool, "tables": bool},
    "resume_cwd": {"current", "session"},
    "right_click_paste": {"auto", "on", "off"},
    "screen_reader_detection_done": bool,
    "session_picker_view": {"comfortable", "dense"},
    "show_server_version_notice": bool,
    "show_tooltips": bool,
    "sidebar_width_percent": lambda value: type(value) is int and 0 <= value <= 255,
    "status_line": _TEXT_LIST,
    "status_line_provider": (
        {"default"},
        _required_policy_fields({"server": str, "tool": str}, "server", "tool"),
    ),
    "status_line_use_colors": bool,
    "terminal_resize_reflow_max_rows": _U64,
    "terminal_title": _TEXT_LIST,
    "theme": str,
    "vim_mode_default": bool,
}
_MICROPHONE_CHANNEL = _policy_int_range(1, 65535)
_FEATURE_TOGGLE = {"enabled": bool}
_GUARDIAN_TOKEN_LIMIT = _policy_int_range(100, 100_000)
_GUARDIAN_ELASTIC_SECTION = _required_policy_fields(
    {
        "max_section_entry_tokens": _U64,
        "max_total_section_tokens": _U64,
        "min_total_section_tokens": _U64,
        "nested_tool_names": _TEXT_LIST,
    },
    "max_section_entry_tokens",
    "min_total_section_tokens",
)
_AGENT_WAIT_TIMEOUT_MS = _policy_int_range(0, 3_600_000)
# ConfigToml and ConfigProfile both accept these structured FeaturesToml entries.
_MANAGED_FEATURE_CONFIGS = {
    "apps_mcp_path_override": _FEATURE_TOGGLE | {"path": str},
    "async_compaction": _FEATURE_TOGGLE
    | {"model_async_compact_threshold_percent": _policy_int_range(1, 100)},
    "code_mode": _FEATURE_TOGGLE
    | {
        "default_exec_yield_time_ms": _U64,
        "direct_only_tool_namespaces": _TEXT_LIST,
        "excluded_tool_namespaces": _TEXT_LIST,
        "experimental_show_cell_overhead": bool,
        "tool_input_schema_max_bytes": _NONZERO_U64,
    },
    "code_mode_host": _FEATURE_TOGGLE | {"disable_in_process_fallback": bool},
    "context_management": {"experimental_mode": bool},
    "current_time_reminder": _FEATURE_TOGGLE
    | {
        "clock_source": {"system", "external"},
        "delivery_mode": {"any_inference", "after_user_or_tool_output"},
        "reminder_interval_seconds": _U64,
        "sleep_tool": bool,
    },
    "guardianv2": _FEATURE_TOGGLE
    | {
        "async_classifier_conversation_token_limit": _NONZERO_U64,
        "async_classifier_mode": {"snapshot", "conversation"},
        "async_elastic_budgeting": bool,
        "async_elastic_sections": {"*": _GUARDIAN_ELASTIC_SECTION},
        "classifier_instructions": str,
        "free_guardian": bool,
        "max_action_tokens": _GUARDIAN_TOKEN_LIMIT,
        "max_classifier_instruction_tokens": _GUARDIAN_TOKEN_LIMIT,
        "max_parent_compaction_tokens": _GUARDIAN_TOKEN_LIMIT,
        "max_tool_call_lag": _U64,
        "persist_scores": bool,
        "reasoning_effort": _MANAGED_REASONING_EFFORTS,
        "reuse_parent_compaction": bool,
        "review_scope": {"computer_use_only": bool, "sandboxed_exec_commands": bool},
        "review_threshold": lambda value: type(value) in (int, float) and 0 <= value <= 1,
        "sync_elastic_budgeting": bool,
        "sync_elastic_sections": {"*": _GUARDIAN_ELASTIC_SECTION},
        "thread_context": bool,
        "transcript": {
            "include_images": bool,
            "max_message_entry_tokens": _GUARDIAN_TOKEN_LIMIT,
            "max_message_transcript_tokens": _GUARDIAN_TOKEN_LIMIT,
            "max_recent_non_user_entries": _NONZERO_U64,
            "max_tool_entry_tokens": _GUARDIAN_TOKEN_LIMIT,
            "max_tool_transcript_tokens": _GUARDIAN_TOKEN_LIMIT,
            "sources": [{"tool_calls", "tool_outputs", "reasoning"}],
        },
        "transcript_mode": {"line", "json"},
    },
    "guardianv3": _FEATURE_TOGGLE
    | {
        "housekeeper": {
            "batch_limit": _required_policy_fields(
                {"mode": {"tokens", "messages"}, "limit": _policy_int_range(1, 2**32 - 1)},
                "mode",
                "limit",
            ),
            "batch_timeout_ms": _policy_int_range(1, 2**32 - 1),
            "routing_instructions": str,
        },
        "max_instruction_tokens": _U64,
        "message_board_in_memory": bool,
        "reviewer": {"retrieval_instructions": str},
        "shadow_board_limit_mib": _policy_int_range(1, 2**32 - 1),
        "shadow_enabled": bool,
    },
    "multi_agent_v2": _FEATURE_TOGGLE
    | {
        "default_wait_timeout_ms": _AGENT_WAIT_TIMEOUT_MS,
        "disable_direct_message": bool,
        "disable_native_tools": bool,
        "expose_spawn_agent_environment_ids": bool,
        "expose_spawn_agent_model_overrides": bool,
        "expose_spawn_agent_service_tier": bool,
        "hide_spawn_agent_metadata": bool,
        "interrupt_at_item_boundary": bool,
        "max_concurrent_threads_per_session": _NONZERO_U64,
        "max_wait_timeout_ms": _AGENT_WAIT_TIMEOUT_MS,
        "message_board_in_memory": bool,
        "message_board_remote": _required_policy_fields(
            {"bearer_token": str, "bearer_token_env_var": str, "url": str}, "url"
        ),
        "min_wait_timeout_ms": _AGENT_WAIT_TIMEOUT_MS,
        "multi_agent_mode_hint_text": str,
        "non_code_mode_only": bool,
        "preserve_fork_prefix": bool,
        "root_agent_usage_hint_text": str,
        "subagent_developer_instructions": str,
        "subagent_usage_hint_text": str,
        "tool_namespace": lambda value: (
            isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", value) is not None
        ),
        "usage_hint_enabled": bool,
        "usage_hint_text": str,
        "wait_agent_enabled": bool,
    },
    "network_proxy": _FEATURE_TOGGLE
    | {
        "allow_local_binding": bool,
        "allow_upstream_proxy": bool,
        "credential_broker": bool,
        "credentials": {
            "*": {
                "auth": [{"bearer", "token", "basic", "header"}],
                "env": _TEXT_LIST,
                "header": str,
                "patterns": _TEXT_LIST,
                "prefix": str,
                "url_prefix_from_env": str,
                "url_prefixes": _TEXT_LIST,
            }
        },
        "dangerously_allow_all_unix_sockets": bool,
        "dangerously_allow_non_loopback_proxy": bool,
        "domains": _ALLOW_DENY_MAP,
        "enable_socks5": bool,
        "enable_socks5_udp": bool,
        "mode": {"limited", "full"},
        "proxy_url": str,
        "socks_url": str,
        "transparent_tcp": bool,
        "unix_sockets": _ALLOW_DENY_MAP,
    },
    "non_prefixed_mcp_tool_names": _FEATURE_TOGGLE | {"server_names": _TEXT_LIST},
    "rollout_budget": _FEATURE_TOGGLE
    | {
        "enforce_limit": bool,
        "limit_budget": lambda value: type(value) in (int, float) and 0 < value < float("inf"),
        "limit_tokens": _NONZERO_I64,
        "prefill_token_weight": lambda value: (
            type(value) in (int, float) and 0 <= value < float("inf")
        ),
        "reminder_at_context_start": bool,
        "reminder_at_remaining_tokens": [_I64],
        "sampling_token_weight": lambda value: (
            type(value) in (int, float) and 0 <= value < float("inf")
        ),
    },
    "runtime_agent_instances": _FEATURE_TOGGLE | {"mode": {"dual_header", "assertion_only"}},
    "sleep_tool": _FEATURE_TOGGLE | {"mode": {"model_driven", "always_on"}},
    "token_budget": _FEATURE_TOGGLE
    | {
        "auto_compact_fallback_buffer_tokens": _NONZERO_I64,
        "auto_compact_fallback_prompt": lambda value: isinstance(value, str) and len(value) <= 2000,
        "context_window_as_tool_output": bool,
        "guidance_message": lambda value: isinstance(value, str) and len(value) <= 2000,
        "reminder_message_template": lambda value: (
            isinstance(value, str) and 1 <= len(value) <= 2000
        ),
        "reminder_threshold_tokens": _NONZERO_I64,
        "use_history_notes_extension": bool,
    },
}
_TOOL_SUGGEST_ENTRY = _required_policy_fields(
    {"id": str, "type": {"connector", "plugin"}}, "id", "type"
)
_MANAGED_FEATURE_TYPES = (
    _BOOL_MAP
    | {key: (bool, shape) for key, shape in _MANAGED_FEATURE_CONFIGS.items()}
    | {
        "tool_registry": {
            "error_on_tool_collisions": bool,
            "turn_metadata_includes_tool_info": bool,
        }
    }
)
_MANAGED_POLICY_TYPES = _SHARED_POLICY_TYPES | {
    "agents": {
        "enabled": bool,
        # The pinned alias and canonical field both require a positive usize.
        "max_threads": _NONZERO_U64,
        "max_concurrent_threads_per_session": _NONZERO_U64,
        "max_depth": _policy_int_range(-(2**31), 2**31 - 1),
        "job_max_runtime_seconds": _U64,
        "default_subagent_model": str,
        "default_subagent_reasoning_effort": _MANAGED_REASONING_EFFORTS,
        "interrupt_message": bool,
        "*": {"description": str, "config_file": str, "nickname_candidates": _TEXT_LIST},
    },
    "allow_symlinked_codex_home": bool,
    "analytics": _FEATURE_TOGGLE,
    "approval_policy": _valid_approval_policy,
    "approvals_reviewer": _APPROVALS_REVIEWERS,
    "apps_mcp_product_sku": str,
    "audio": {
        "microphone": str,
        "microphone_channel": (_MICROPHONE_CHANNEL, [_MICROPHONE_CHANNEL]),
        "speaker": str,
    },
    "auto_review": {
        "circuit_break_action": {"default", "strict"},
        "conversation_history_max_output_tokens": _NONZERO_U64,
        "experimental_conversation_history_prompt": str,
        "policy": str,
        "timeout_ms": _U32,
    },
    "background_terminal_max_timeout": _U64,
    "cloud": {"skills": _FEATURE_TOGGLE},
    "code_mode": {"heartbeat_interval_s": _U32},
    "compact_prompt": str,
    "daybreak": bool,
    "desktop": _POLICY_JSON_OBJECT,
    "developer_instructions": str,
    "disable_paste_burst": bool,
    "experimental_compact_prompt_file": str,
    "experimental_realtime_start_instructions": str,
    "experimental_realtime_webrtc_call_base_url": str,
    "experimental_realtime_ws_backend_prompt": str,
    "experimental_realtime_ws_base_url": str,
    "experimental_realtime_ws_model": str,
    "experimental_realtime_ws_startup_context": str,
    "experimental_thread_store": (
        _required_policy_fields({"type": {"local"}}, "type"),
        _required_policy_fields({"type": {"in_memory"}, "id": str}, "type", "id"),
    ),
    # The pinned loader rejects this retired setting whenever it is present.
    "experimental_thread_store_endpoint": lambda _: False,
    "experimental_use_unified_exec_tool": bool,
    "features": _MANAGED_FEATURE_TYPES,
    "file_opener": {"vscode", "vscode-insiders", "windsurf", "cursor", "none"},
    "forced_chatgpt_workspace_id": (
        lambda value: isinstance(value, str) and "," not in value,
        _TEXT_LIST,
    ),
    "forced_login_method": _LOGIN_METHODS,
    "ghost_snapshot": {
        "disable_warnings": bool,
        "ignore_large_untracked_dirs": _I64,
        "ignore_large_untracked_files": _I64,
    },
    "goals": {"max_goal_token_budget": _NONZERO_U64},
    "hide_agent_reasoning": bool,
    "history": {
        "max_bytes": _U64,
        "persistence": {"save-all", "none"},
    },
    "include_apps_instructions": bool,
    "include_collaboration_mode_instructions": bool,
    "include_environment_context": bool,
    "include_environment_context_time": bool,
    "include_permissions_instructions": bool,
    "instructions": str,
    "js_repl_node_module_dirs": _TEXT_LIST,
    "js_repl_node_path": str,
    "mcp_enterprise_managed_auth": _required_policy_fields(
        {
            "idp": _required_policy_fields(
                {
                    "client_id": str,
                    "client_secret": str,
                    "issuer": str,
                    "token_endpoint_auth_method": {"client_secret_basic", "client_secret_post"},
                },
                "client_id",
                "issuer",
            ),
        },
        "idp",
    ),
    "mcp_oauth_callback_port": _valid_policy_port,
    "mcp_oauth_callback_url": str,
    _MCP_OAUTH_STORE_KEY: {"auto", "file", "keyring", "disabled"},
    "mcp_optional_startup_grace_ms": _U64,
    "memories": {
        "consolidation_model": str,
        "consolidation_service_tier": str,
        "dedicated_tools": bool,
        "disable_on_external_context": bool,
        "dual_write": bool,
        "extract_model": str,
        "generate_memories": bool,
        "max_raw_memories_for_consolidation": _policy_int_range(1, 4096),
        "max_rollout_age_days": _I64,
        "max_rollouts_per_startup": _policy_int_range(1, 128),
        "max_unused_days": _I64,
        "min_rate_limit_remaining_percent": _policy_int_range(0, 100),
        "min_rollout_idle_hours": _I64,
        "use_memories": bool,
        "version": {"v1", "v2"},
    },
    "model": str,
    "model_auto_compact_token_limit": _I64,
    "model_auto_compact_token_limit_scope": {"total", "body_after_prefix"},
    "model_context_window": _I64,
    "model_instructions_file": str,
    "model_post_turn_compact_threshold_percent": _policy_int_range(0, 100),
    "model_reasoning_effort": _MANAGED_REASONING_EFFORTS,
    "model_reasoning_summary": {"auto", "concise", "detailed", "none"},
    "model_verbosity": {"low", "medium", "high"},
    "notice": {
        "external_config_migration_prompts": {
            "home": bool,
            "home_last_prompted_at": _I64,
            "project_last_prompted_at": {"*": _I64},
            "projects": _BOOL_MAP,
        },
        "fast_default_opt_out": bool,
        "hide_full_access_warning": bool,
        "hide_gov_cloud_guidance": bool,
        "hide_gpt-5.1-codex-max_migration_prompt": bool,
        "hide_gpt5_1_migration_prompt": bool,
        "hide_rate_limit_model_nudge": bool,
        "hide_world_writable_warning": bool,
        "model_migrations": _TEXT_MAP,
    },
    "notify": _TEXT_LIST,
    "openai_base_url": str,
    "orchestrator": {"mcp": _FEATURE_TOGGLE, "skills": _FEATURE_TOGGLE},
    "oss_provider": str,
    "personality": {"none", "friendly", "pragmatic"},
    "plan_mode_reasoning_effort": _MANAGED_REASONING_EFFORTS,
    "profile": str,
    "project_doc_fallback_filenames": _TEXT_LIST,
    "project_doc_max_bytes": _U64,
    "project_root_markers": _TEXT_LIST,
    "projects": {"*": {"trust_level": _PROJECT_TRUST_LEVELS}},
    "realtime": {
        "transport": {"webrtc", "websocket"},
        "type": {"conversational", "transcription"},
        "version": {"v1", "v2", "v3"},
        "voice": {
            "alloy",
            "arbor",
            "ash",
            "aube",
            "ballad",
            "breeze",
            "bubbie",
            "cedar",
            "coral",
            "cove",
            "echo",
            "ember",
            "haetsal",
            "hanul",
            "himari",
            "juniper",
            "leher",
            "maple",
            "marin",
            "miko",
            "neer",
            "porto",
            "rindo",
            "rio",
            "rivage",
            "sage",
            "selva",
            "shimmer",
            "sol",
            "sonna",
            "spruce",
            "tinta",
            "vale",
            "verse",
            "viola",
        },
    },
    "responses": {"process_mode": {"streaming", "after_complete_response"}},
    "responses_api_metadata": _TEXT_MAP,
    "review_model": str,
    "rollout_trace": {"max_bytes": _U64, "max_payload_bytes": _U64},
    "sandbox_mode": _SANDBOX_MODES,
    "sandbox_workspace_write": {
        "exclude_slash_tmp": bool,
        "exclude_tmpdir_env_var": bool,
        "network_access": bool,
        "writable_roots": _TEXT_LIST,
    },
    "service_tier": str,
    "shell_environment_policy": _valid_shell_environment_policy,
    "show_raw_agent_reasoning": bool,
    "skills": {
        "bundled": _FEATURE_TOGGLE,
        "catalog_layout": {"legacy", "descriptions", "descriptions_and_names"},
        "config": [_required_policy_fields({"enabled": bool, "name": str, "path": str}, "enabled")],
        "include_instructions": bool,
        "max_context_tokens": _NONZERO_U64,
    },
    "suppress_unstable_features_warning": bool,
    "thread_unload_delay_secs": _U64,
    "tool_output_token_limit": _U64,
    "tool_suggest": {
        "disabled_tools": [_TOOL_SUGGEST_ENTRY],
        "discoverables": [_TOOL_SUGGEST_ENTRY],
    },
    "tools": {
        "client_search_provider": {"standalone", "search_mcp"},
        "experimental_request_user_input": {"enabled": bool},
        "update_plan": {"enabled": bool},
        "web_search": (
            bool,
            {
                "allowed_domains": _TEXT_LIST,
                "context_size": {"low", "medium", "high"},
                "location": {"city": str, "country": str, "region": str, "timezone": str},
            },
        ),
    },
    "tui": _TUI_POLICY,
    "web_search": _WEB_SEARCH_MODES,
    "windows": {"allow_mxc": bool, "sandbox": _WINDOWS_SANDBOX_IMPLEMENTATIONS | {"mxc"}},
    "marketplaces": {
        "*": {
            "source_type": {"git", "local"},
            "source": str,
            "ref": str,
            "auto_update": bool,
            "last_revision": str,
            "last_updated": str,
            "sparse_paths": _TEXT_LIST,
        },
    },
    "mcp_servers": _valid_mcp_servers_policy,
    "model_providers": partial(_valid_model_providers_policy, is_requirements=False),
    "permissions": {"*": _PERMISSION_PROFILE},
    "plugins": {
        "*": {
            "enabled": bool,
            "auto_provision": bool,
            "release_id": str,
            "remote_plugin_id": str,
            "apps": {"*": _APP_POLICY},
            "mcp_servers": {"*": _MCP_POLICY},
        },
    },
}
# ConfigProfile accepts a subset of ConfigToml, with a smaller TUI table.
_MANAGED_POLICY_TYPES["profiles"] = {
    "*": {
        **{
            key: _MANAGED_POLICY_TYPES[key]
            for key in (
                "analytics",
                "approval_policy",
                "approvals_reviewer",
                "chatgpt_base_url",
                "experimental_compact_prompt_file",
                "experimental_use_unified_exec_tool",
                "features",
                "include_apps_instructions",
                "include_collaboration_mode_instructions",
                "include_environment_context",
                "include_environment_context_time",
                "include_permissions_instructions",
                "model",
                "model_catalog_json",
                "model_instructions_file",
                "model_provider",
                "model_reasoning_effort",
                "model_reasoning_summary",
                "model_verbosity",
                "oss_provider",
                "personality",
                "plan_mode_reasoning_effort",
                "sandbox_mode",
                "service_tier",
                "tools",
                "web_search",
                "windows",
            )
        },
        "tui": {"session_picker_view": _TUI_POLICY["session_picker_view"]},
    },
}

_NATIVE_PROFILE_STARTUP_TYPES = {
    **{
        key: _MANAGED_POLICY_TYPES[key]
        for key in (
            "approvals_reviewer",
            "model",
            "model_catalog_json",
            "model_instructions_file",
            "model_provider",
            "model_reasoning_summary",
            "model_verbosity",
            "personality",
            "sandbox_mode",
            "service_tier",
            "web_search",
        )
    },
    "approval_policy": partial(_valid_approval_policy, ordinary_config=True),
    **dict.fromkeys(
        ("model_reasoning_effort", "plan_mode_reasoning_effort"),
        lambda value: isinstance(value, str) and bool(value),
    ),
    # Codex only enforces the 1–100 threshold when configuring active features.
    "features": _MANAGED_FEATURE_TYPES
    | {
        "async_compaction": (
            bool,
            _MANAGED_FEATURE_CONFIGS["async_compaction"]
            | {"model_async_compact_threshold_percent": _policy_int_range(0, 255)},
        )
    },
}


class _CatalogObject(dict[str, object]):
    """Keep the earlier values of repeated JSON members for schema validation."""

    def __init__(self, pairs: list[tuple[str, object]]) -> None:
        super().__init__()
        self.repeated_members: list[tuple[str, object]] = []
        for key, value in pairs:
            if key in self:
                self.repeated_members.append((key, self[key]))
            self[key] = value


def _matches_policy_shape(value: object, shape: _PolicyShape) -> bool:
    if isinstance(shape, type):
        return type(value) is shape
    if isinstance(shape, set):
        return isinstance(value, str) and value in shape
    if isinstance(shape, tuple):
        return any(_matches_policy_shape(value, choice) for choice in shape)
    if isinstance(shape, list):
        return isinstance(value, list) and all(
            _matches_policy_shape(item, shape[0]) for item in value
        )
    if isinstance(shape, dict):
        if not isinstance(value, dict):
            return False
        fallback = shape.get("*")
        if isinstance(value, _CatalogObject) and any(
            (key != "*" and key in shape)
            or fallback is None
            or not _matches_policy_shape(item, fallback)
            for key, item in value.repeated_members
        ):
            return False
        return all(
            (field := shape.get(key, fallback)) is not None and _matches_policy_shape(item, field)
            for key, item in value.items()
        )
    return shape(value)


_TOML_UNIT_FIELDS = ({}, [])
_JSON_UNIT_FIELDS = ({}, None)


def _matches_native_config_value(
    value: object, shape: _PolicyShape, *, empty_fields: tuple[object, ...] = _TOML_UNIT_FIELDS
) -> bool:
    if isinstance(shape, set):
        value = _normalize_native_enums(value, shape, empty_fields=empty_fields)
    return _matches_policy_shape(value, shape)


def _normalize_native_enums(
    value: object,
    shape: _PolicyShape | None,
    *,
    empty_fields: tuple[object, ...] = _TOML_UNIT_FIELDS,
) -> object:
    if not isinstance(value, dict):
        return value
    if isinstance(shape, set) and len(value) == 1:
        variant, fields = next(iter(value.items()))
        if variant in shape and fields in empty_fields:
            return variant
    if isinstance(shape, dict):
        return {
            key: _normalize_native_enums(
                item, shape.get(key, shape.get("*")), empty_fields=empty_fields
            )
            for key, item in value.items()
        }
    return value


def _native_enum(
    variants: set[str], *, empty_fields: tuple[object, ...] = _TOML_UNIT_FIELDS
) -> Callable[[object], bool]:
    return partial(_matches_native_config_value, shape=variants, empty_fields=empty_fields)


def _native_struct_array(
    *fields: _PolicyShape, minimum_fields: int = 0
) -> Callable[[object], bool]:
    # Serde also accepts positional arrays for some of the native structs.
    def matches(value: object) -> bool:
        return (
            isinstance(value, list)
            and minimum_fields <= len(value) <= len(fields)
            and all(
                _matches_policy_shape(item, shape)
                for item, shape in zip(value, fields, strict=False)
            )
        )

    return matches


def _native_struct(
    fields: dict[str, _PolicyShape],
    *,
    required: tuple[str, ...] = (),
    minimum_fields: int = 0,
    aliases: Mapping[str, str] | None = None,
) -> _PolicyShape:
    named = fields | _IGNORE_UNKNOWN_FIELDS
    return (
        _required_policy_fields(named, *required, aliases=aliases)
        if required or aliases
        else named,
        _native_struct_array(*fields.values(), minimum_fields=minimum_fields),
    )


def _startup_struct(
    fields: dict[str, _PolicyShape],
    *,
    required: tuple[str, ...] = (),
    minimum_fields: int | None = None,
    aliases: Mapping[str, str] | None = None,
) -> _PolicyShape:
    return _native_struct(
        {
            key: _native_enum(shape) if isinstance(shape, set) else shape
            for key, shape in fields.items()
        },
        required=required,
        minimum_fields=len(fields) if minimum_fields is None else minimum_fields,
        aliases=aliases,
    )


_ORDINARY_MCP_SERVER = (
    _MCP_SERVER
    | _IGNORE_UNKNOWN_FIELDS
    | {
        "auth": _native_enum(_MCP_SERVER["auth"]),
        "default_tools_approval_mode": _native_enum(_TOOL_APPROVAL),
        "oauth": _MCP_SERVER["oauth"]
        | _IGNORE_UNKNOWN_FIELDS
        | {
            "token_endpoint_auth_method": _native_enum(
                {"client_secret_basic", "client_secret_post"}
            )
        },
        "omit_tools_from": [_native_enum(_TOOL_EXPOSURE_SURFACES[0])],
        "startup_readiness": _native_enum(_MCP_SERVER["startup_readiness"]),
        "tools": {
            "*": _MCP_TOOLS["*"]
            | _IGNORE_UNKNOWN_FIELDS
            | {"approval_mode": _native_enum(_TOOL_APPROVAL)}
        },
    }
)
_ORDINARY_OTEL_TRANSPORT = (
    _OTEL_TRANSPORT
    | _IGNORE_UNKNOWN_FIELDS
    | {"tls": _OTEL_TRANSPORT["tls"] | _IGNORE_UNKNOWN_FIELDS}
)
_ORDINARY_OTEL_EXPORTER = (
    _native_enum({"none", "statsig", "gateway"}),
    _required_policy_fields(
        {
            "otlp-http": _required_policy_fields(
                _ORDINARY_OTEL_TRANSPORT | {"protocol": _native_enum({"binary", "json"})},
                "endpoint",
                "protocol",
            )
        },
        "otlp-http",
    ),
    _required_policy_fields(
        {"otlp-grpc": _required_policy_fields(_ORDINARY_OTEL_TRANSPORT, "endpoint")}, "otlp-grpc"
    ),
)
_ORDINARY_SHELL_POLICY = (
    _SHELL_ENVIRONMENT_POLICY
    | _IGNORE_UNKNOWN_FIELDS
    | {
        "inherit": _native_enum(_SHELL_ENVIRONMENT_POLICY["inherit"]),
        "filters": {"*": _native_enum({"include", "exclude"})},
    }
)
_SHELL_FILTER_KEYS = {"filters", "exclude", "include_only"}
_ORDINARY_PERMISSIONS = {
    "*": _PERMISSION_PROFILE
    | _IGNORE_UNKNOWN_FIELDS
    | {
        "filesystem": _PERMISSION_PROFILE["filesystem"] | {"glob_scan_max_depth": _U64},
        "network": _PROFILE_NETWORK_POLICY | _IGNORE_UNKNOWN_FIELDS,
    }
}
_BUILTIN_PERMISSIONS = {":read-only", ":workspace", ":danger-full-access"}
_HISTORY_PERSISTENCE = _native_enum(_MANAGED_POLICY_TYPES["history"]["persistence"])
_TUI_PRESET = _required_policy_fields(
    {"input": str, "label": str} | _IGNORE_UNKNOWN_FIELDS, "input"
)
_TUI_PRESET_ARRAY = _native_struct_array(str, str, minimum_fields=2)


def _valid_native_tui_presets(value: object) -> bool:
    return isinstance(value, dict) and all(
        len(slot) == 1
        and slot in "0123456789"
        and (
            (_TUI_PRESET(preset) and bool(preset["input"].strip(RUST_TRIM_CHARS)))
            or (_TUI_PRESET_ARRAY(preset) and bool(preset[0].strip(RUST_TRIM_CHARS)))
        )
        for slot, preset in value.items()
    )


# These notification settings use JSON-style unit variant payloads.
_TUI_JSON_ENUMS = {"notification_condition", "notification_method"}
_ORDINARY_TUI = (
    {
        key: (
            _native_enum(
                shape,
                empty_fields=_JSON_UNIT_FIELDS if key in _TUI_JSON_ENUMS else _TOML_UNIT_FIELDS,
            )
            if isinstance(shape, set)
            else shape
        )
        for key, shape in _TUI_POLICY.items()
        if key != "status_line_provider"
    }
    | _IGNORE_UNKNOWN_FIELDS
    | {
        "effects": (
            _TUI_POLICY["effects"] | _IGNORE_UNKNOWN_FIELDS,
            _native_struct_array(*(bool,) * len(_TUI_POLICY["effects"])),
        ),
        "keymap": (
            {context: actions | _IGNORE_UNKNOWN_FIELDS for context, actions in _TUI_KEYMAP.items()}
            | _IGNORE_UNKNOWN_FIELDS,
            [dict],
        ),
        "presets": _valid_native_tui_presets,
        "rendering": (
            _TUI_POLICY["rendering"] | _IGNORE_UNKNOWN_FIELDS,
            _native_struct_array(*(bool,) * len(_TUI_POLICY["rendering"])),
        ),
    }
)
_ORDINARY_WEB_SEARCH = _MANAGED_POLICY_TYPES["tools"]["web_search"][1]
_ORDINARY_TOOLS = _startup_struct(
    {
        "client_search_provider": {"standalone", "search_mcp"},
        "web_search": (
            bool,
            _native_struct(
                {
                    "context_size": _ORDINARY_WEB_SEARCH["context_size"],
                    "allowed_domains": _TEXT_LIST,
                    "location": _startup_struct(
                        dict.fromkeys(("country", "region", "city", "timezone"), str)
                    ),
                },
                minimum_fields=3,
            ),
        ),
        "experimental_request_user_input": _native_struct(_FEATURE_TOGGLE),
        "update_plan": _native_struct(_FEATURE_TOGGLE),
    }
)
_ORDINARY_APP = _native_struct(
    {
        key: _APP_POLICY[key]
        for key in (
            "enabled",
            "omit_tools_from",
            "approvals_reviewer",
            "destructive_enabled",
            "open_world_enabled",
            "default_tools_approval_mode",
            "default_tools_enabled",
        )
    }
    | {
        "tools": {
            "*": _native_struct(
                {
                    key: _APP_POLICY["tools"]["*"][key]
                    for key in ("enabled", "approval_mode", "approvals_reviewer")
                }
            )
        },
        "links": {"*": _native_struct(_APP_POLICY["links"]["*"])},
    }
)
_ORDINARY_APPS = {
    "_default": _startup_struct(
        {
            key: _APP_POLICY[key]
            for key in (
                "enabled",
                "approvals_reviewer",
                "destructive_enabled",
                "open_world_enabled",
                "default_tools_approval_mode",
            )
        },
        minimum_fields=0,
    ),
    "*": _ORDINARY_APP,
}
_ORDINARY_PLUGIN_MCP_SERVER = _native_struct(
    {
        # Omission inherits the plugin manifest; only explicit booleans override it.
        "enabled": bool,
        "ema_auth": lambda _: True,  # Serde consumes any value and disables the server.
        "default_tools_approval_mode": _TOOL_APPROVAL,
        "enabled_tools": _TEXT_LIST,
        "disabled_tools": _TEXT_LIST,
        "tools": {"*": _native_struct(_MCP_TOOLS["*"])},
    }
)
_ORDINARY_PLUGINS = {
    "_default": _native_struct({"enabled": bool}),
    "*": _native_struct(
        {
            "enabled": bool,
            "remote_plugin_id": str,
            "release_id": str,
            "auto_provision": bool,
            "mcp_servers": {"*": _ORDINARY_PLUGIN_MCP_SERVER},
            "apps": {"*": _ORDINARY_APP},
        }
    ),
}

_ORDINARY_FEATURE_TOGGLE = _startup_struct(_FEATURE_TOGGLE)
_ORDINARY_BROWSER_ORIGIN = _startup_struct(
    {
        key: _BROWSER_ORIGIN_POLICY[key]
        for key in ("access", "downloads", "uploads", "full_cdp_access")
    }
)
_ORDINARY_APP_ACCESS_MAP = {"*": _native_enum(_ALLOW_DENY)}
_ORDINARY_COMPUTER_USE_WINDOWS = _startup_struct(
    {
        "aumids": _ORDINARY_APP_ACCESS_MAP,
        "exes": [
            _startup_struct(
                _SHARED_POLICY_TYPES["computer_use"]["windows"]["exes"][0],
                required=("publisher_name", "product_name", "access"),
            )
        ],
    }
)
_ORDINARY_HOOK_HANDLER = tuple(
    _required_policy_fields(
        fields | _IGNORE_UNKNOWN_FIELDS,
        *required,
        aliases={"command_windows": "commandWindows"} if "commandWindows" in fields else None,
    )
    for fields, required in _HOOK_HANDLER_FIELDS
)
_ORDINARY_HOOK_GROUP = _native_struct({"matcher": str, "hooks": [_ORDINARY_HOOK_HANDLER]})
_ORDINARY_HOOKS = (
    {
        "state": {"*": _native_struct(_SHARED_POLICY_TYPES["hooks"]["state"]["*"])},
    }
    | dict.fromkeys(
        (
            "PreModelRequest",
            "PostModelRequest",
            "PreToolUse",
            "PermissionRequest",
            "PostToolUse",
            "PreCompact",
            "PostCompact",
            "SessionStart",
            "SessionEnd",
            "UserPromptSubmit",
            "SubagentStart",
            "SubagentStop",
            "Stop",
            "Interrupt",
        ),
        [_ORDINARY_HOOK_GROUP],
    )
    | _IGNORE_UNKNOWN_FIELDS
)
_ORDINARY_TOOL_SUGGEST_ENTRY = _startup_struct(
    {"type": {"connector", "plugin"}, "id": str}, required=("type", "id")
)
_ORDINARY_MCP_ENTERPRISE_IDP = _required_policy_fields(
    {
        "issuer": str,
        "client_id": str,
        "client_secret": str,
        "token_endpoint_auth_method": _native_enum({"client_secret_basic", "client_secret_post"}),
    },
    "issuer",
    "client_id",
)
_ORDINARY_MCP_ENTERPRISE_AUTH = (
    _ORDINARY_MCP_ENTERPRISE_IDP,
    _native_struct_array(
        str,
        str,
        str,
        _native_enum({"client_secret_basic", "client_secret_post"}),
        minimum_fields=2,
    ),
)
_ORDINARY_NOTICE = _startup_struct(
    {
        key: _MANAGED_POLICY_TYPES["notice"][key]
        for key in (
            "hide_gov_cloud_guidance",
            "hide_full_access_warning",
            "hide_world_writable_warning",
            "fast_default_opt_out",
            "hide_rate_limit_model_nudge",
            "hide_gpt5_1_migration_prompt",
            "hide_gpt-5.1-codex-max_migration_prompt",
            "model_migrations",
        )
    }
    | {
        "external_config_migration_prompts": _startup_struct(
            {
                "home": bool,
                "home_last_prompted_at": _I64,
                "projects": _BOOL_MAP,
                "project_last_prompted_at": {"*": _I64},
            },
            minimum_fields=2,
        )
    },
    minimum_fields=7,
)
_ORDINARY_MEMORIES = _startup_struct(
    {
        "version": _MANAGED_POLICY_TYPES["memories"]["version"],
        **dict.fromkeys(
            (
                "dual_write",
                "disable_on_external_context",
                "generate_memories",
                "use_memories",
                "dedicated_tools",
            ),
            bool,
        ),
        "max_raw_memories_for_consolidation": _U64,
        **dict.fromkeys(("max_unused_days", "max_rollout_age_days"), _I64),
        "max_rollouts_per_startup": _U64,
        **dict.fromkeys(("min_rollout_idle_hours", "min_rate_limit_remaining_percent"), _I64),
        **dict.fromkeys(
            ("extract_model", "consolidation_model", "consolidation_service_tier"), str
        ),
    }
)
_NATIVE_STARTUP_TYPES = (
    _NATIVE_PROFILE_STARTUP_TYPES
    | {
        key: _MANAGED_POLICY_TYPES[key]
        for key in (
            "allow_login_shell",
            "allow_symlinked_codex_home",
            "apps_mcp_product_sku",
            "background_terminal_max_timeout",
            "chatgpt_base_url",
            "check_for_update_on_startup",
            "cli_auth_credentials_store",
            "compact_prompt",
            "daybreak",
            "default_permissions",
            "developer_instructions",
            "desktop",
            "disable_paste_burst",
            "experimental_compact_prompt_file",
            "experimental_realtime_start_instructions",
            "experimental_realtime_webrtc_call_base_url",
            "experimental_realtime_ws_backend_prompt",
            "experimental_realtime_ws_base_url",
            "experimental_realtime_ws_model",
            "experimental_realtime_ws_startup_context",
            "experimental_thread_store_endpoint",
            "experimental_use_unified_exec_tool",
            "features",
            "file_opener",
            "forced_chatgpt_workspace_id",
            "forced_login_method",
            "hide_agent_reasoning",
            "include_apps_instructions",
            "include_collaboration_mode_instructions",
            "include_environment_context",
            "include_environment_context_time",
            "include_permissions_instructions",
            "instructions",
            "js_repl_node_module_dirs",
            "js_repl_node_path",
            "log_dir",
            "mcp_oauth_callback_port",
            "mcp_oauth_callback_url",
            _MCP_OAUTH_STORE_KEY,
            "mcp_optional_startup_grace_ms",
            "model_auto_compact_token_limit",
            "model_auto_compact_token_limit_scope",
            "model_context_window",
            "model_post_turn_compact_threshold_percent",
            "notify",
            "openai_base_url",
            "oss_provider",
            "project_doc_fallback_filenames",
            "project_doc_max_bytes",
            "project_root_markers",
            "responses_api_metadata",
            "review_model",
            "show_raw_agent_reasoning",
            "sqlite_home",
            "suppress_unstable_features_warning",
            "thread_unload_delay_secs",
            "tool_output_token_limit",
        )
    }
    | {
        key: (
            _MANAGED_POLICY_TYPES[key] | _IGNORE_UNKNOWN_FIELDS,
            _native_struct_array(bool, minimum_fields=1),
        )
        for key in ("analytics", "feedback")
    }
    | {
        "agents": _MANAGED_POLICY_TYPES["agents"]
        | {
            "default_subagent_reasoning_effort": lambda value: (
                isinstance(value, str) and bool(value)
            ),
            "*": _MANAGED_POLICY_TYPES["agents"]["*"] | _IGNORE_UNKNOWN_FIELDS,
        },
        "apps": _ORDINARY_APPS,
        "audio": _startup_struct(
            {
                "microphone_channel": (_MICROPHONE_CHANNEL, [_MICROPHONE_CHANNEL]),
                "microphone": str,
                "speaker": str,
            }
        ),
        "auto_review": _startup_struct(
            {
                "timeout_ms": _U32,
                "circuit_break_action": {"default", "strict"},
                "policy": str,
                "experimental_conversation_history_prompt": str,
                "conversation_history_max_output_tokens": _NONZERO_U64,
            }
        ),
        "browser_use": _startup_struct(
            {
                "allow_history_access": bool,
                "default_origin_policy": _ORDINARY_BROWSER_ORIGIN,
                "origins": {"*": _ORDINARY_BROWSER_ORIGIN},
            }
        ),
        "cloud": _startup_struct({"skills": _ORDINARY_FEATURE_TOGGLE}),
        "code_mode": _startup_struct(_MANAGED_POLICY_TYPES["code_mode"]),
        "computer_use": _startup_struct(
            {
                "default_app_access": _ALLOW_DENY,
                "macos": _startup_struct({"bundle_ids": _ORDINARY_APP_ACCESS_MAP}),
                "windows": _ORDINARY_COMPUTER_USE_WINDOWS,
            }
        ),
        "experimental_thread_store": (
            _required_policy_fields({"type": {"local"}} | _IGNORE_UNKNOWN_FIELDS, "type"),
            _required_policy_fields(
                {"type": {"in_memory"}, "id": str} | _IGNORE_UNKNOWN_FIELDS, "type", "id"
            ),
        ),
        "ghost_snapshot": _startup_struct(
            {
                "ignore_large_untracked_files": _I64,
                "ignore_large_untracked_dirs": _I64,
                "disable_warnings": bool,
            },
            aliases={
                "ignore_untracked_files_over_bytes": "ignore_large_untracked_files",
                "large_untracked_dir_warning_threshold": "ignore_large_untracked_dirs",
            },
        ),
        "goals": _startup_struct(_MANAGED_POLICY_TYPES["goals"]),
        "history": (
            _MANAGED_POLICY_TYPES["history"]
            | _IGNORE_UNKNOWN_FIELDS
            | {"persistence": _HISTORY_PERSISTENCE},
            _native_struct_array(_HISTORY_PERSISTENCE, _U64),
        ),
        "hooks": _ORDINARY_HOOKS,
        "marketplaces": {
            "*": _startup_struct(
                {
                    "auto_update": bool,
                    "last_updated": str,
                    "last_revision": str,
                    "source_type": {"git", "local"},
                    "source": str,
                    "ref": str,
                    "sparse_paths": _TEXT_LIST,
                },
                minimum_fields=0,
            )
        },
        "mcp_enterprise_managed_auth": (
            _required_policy_fields({"idp": _ORDINARY_MCP_ENTERPRISE_AUTH}, "idp"),
            _native_struct_array(_ORDINARY_MCP_ENTERPRISE_AUTH, minimum_fields=1),
        ),
        "mcp_servers": partial(_valid_mcp_servers_policy, ordinary_config=True),
        "memories": _ORDINARY_MEMORIES,
        "notice": _ORDINARY_NOTICE,
        "orchestrator": _startup_struct(dict.fromkeys(("skills", "mcp"), _ORDINARY_FEATURE_TOGGLE)),
        "otel": _MANAGED_POLICY_TYPES["otel"]
        | _IGNORE_UNKNOWN_FIELDS
        | dict.fromkeys(("exporter", "metrics_exporter", "trace_exporter"), _ORDINARY_OTEL_EXPORTER)
        | {"tool_result": _MANAGED_POLICY_TYPES["otel"]["tool_result"] | _IGNORE_UNKNOWN_FIELDS},
        "permissions": _ORDINARY_PERMISSIONS,
        "plugins": _ORDINARY_PLUGINS,
        "projects": {"*": _startup_struct({"trust_level": _PROJECT_TRUST_LEVELS})},
        "realtime": _startup_struct(
            {
                key: _MANAGED_POLICY_TYPES["realtime"][key]
                for key in ("version", "type", "transport", "voice")
            }
        ),
        "responses": _startup_struct(_MANAGED_POLICY_TYPES["responses"]),
        "rollout_trace": _startup_struct({"max_payload_bytes": _U64, "max_bytes": _U64}),
        "sandbox_workspace_write": (
            _MANAGED_POLICY_TYPES["sandbox_workspace_write"] | _IGNORE_UNKNOWN_FIELDS,
            _native_struct_array(_TEXT_LIST, bool, bool, bool),
        ),
        "shell_environment_policy": _ORDINARY_SHELL_POLICY,
        "skills": _startup_struct(
            {
                "catalog_layout": _MANAGED_POLICY_TYPES["skills"]["catalog_layout"],
                "bundled": _native_struct(_FEATURE_TOGGLE),
                "include_instructions": bool,
                "max_context_tokens": _NONZERO_U64,
                "config": [
                    _startup_struct(
                        {"path": str, "name": str, "enabled": bool}, required=("enabled",)
                    )
                ],
            },
            minimum_fields=0,
        ),
        "tool_suggest": _native_struct(
            dict.fromkeys(("discoverables", "disabled_tools"), [_ORDINARY_TOOL_SUGGEST_ENTRY])
        ),
        "tools": _ORDINARY_TOOLS,
        "tui": _ORDINARY_TUI,
        "windows": _startup_struct(
            {"sandbox": _MANAGED_POLICY_TYPES["windows"]["sandbox"], "allow_mxc": bool}
        ),
    }
)


_NATIVE_STARTUP_TYPES["profiles"] = {
    "*": _startup_struct(
        {
            key: _NATIVE_STARTUP_TYPES[key]
            for key in (
                "model",
                "service_tier",
                "model_provider",
                "approval_policy",
                "approvals_reviewer",
                "sandbox_mode",
                "model_reasoning_effort",
                "plan_mode_reasoning_effort",
                "model_reasoning_summary",
                "model_verbosity",
                "model_catalog_json",
                "personality",
                "chatgpt_base_url",
                "model_instructions_file",
                "js_repl_node_path",
                "js_repl_node_module_dirs",
                "experimental_compact_prompt_file",
                "include_permissions_instructions",
                "include_apps_instructions",
                "include_collaboration_mode_instructions",
                "include_environment_context",
                "include_environment_context_time",
                "experimental_use_unified_exec_tool",
                "tools",
                "web_search",
                "analytics",
            )
        }
        | {
            "tui": _startup_struct(
                {"session_picker_view": _TUI_POLICY["session_picker_view"]}, minimum_fields=0
            )
        }
        | {key: _NATIVE_STARTUP_TYPES[key] for key in ("windows", "features", "oss_provider")}
    )
}
_NATIVE_STARTUP_ENUMS = {
    key: shape for key, shape in _NATIVE_STARTUP_TYPES.items() if isinstance(shape, set)
} | {
    "approval_policy": _APPROVAL_POLICIES | {"on-failure"},
    "history": {"persistence": _MANAGED_POLICY_TYPES["history"]["persistence"]},
    "memories": {"version": _MANAGED_POLICY_TYPES["memories"]["version"]},
    "model_providers": {"*": {"capabilities": _MODEL_PROVIDER_CAPABILITIES}},
    "projects": {"*": {"trust_level": _PROJECT_TRUST_LEVELS}},
    "shell_environment_policy": _SHELL_ENVIRONMENT_POLICY,
}


def _normalize_native_startup_layer(config: dict[str, object]) -> dict[str, object]:
    # Unit enums replace the entire previous variant even when written as tables.
    config = {
        key: _normalize_native_enums(value, _NATIVE_STARTUP_ENUMS.get(key))
        for key, value in config.items()
    }
    if isinstance(tui := config.get("tui"), dict):
        config["tui"] = {
            key: _normalize_native_enums(
                value,
                _TUI_POLICY.get(key),
                empty_fields=_JSON_UNIT_FIELDS if key in _TUI_JSON_ENUMS else _TOML_UNIT_FIELDS,
            )
            for key, value in tui.items()
        }
    # Codex canonicalizes these aliases in each layer before merging.
    for table, alias, key in (
        ("agents", "max_threads", "max_concurrent_threads_per_session"),
        ("memories", "no_memories_if_mcp_or_web_search", "disable_on_external_context"),
    ):
        if isinstance(values := config.get(table), dict) and alias in values:
            values = dict(values)
            values.setdefault(key, values.pop(alias))
            config[table] = values
    return config


def _is_home_relative_permission_path(path: str) -> bool:
    return path == "~" or path.startswith("~/") or (os.name == "nt" and path.startswith("~\\"))


def _is_absolute_permission_path(path: str) -> bool:
    if "\x00" in path:
        return False
    if _is_home_relative_permission_path(path):
        return True
    # Codex interprets a drive-shaped first URI segment as a Windows drive.
    return os.path.isabs(path) and (
        os.name == "nt" or not re.match(r"/+[A-Za-z]:(?:/|$)", os.path.normpath(path))
    )


def _valid_scoped_permission(path: str, subpath: str, access: str) -> bool:
    special = path.startswith(":")
    workspace = path in _WORKSPACE_FILESYSTEM_KEYS
    home_relative = _is_home_relative_permission_path(subpath)
    deny_glob = (
        access in _FILESYSTEM_DENY
        and (workspace or not special)
        and bool(_FILESYSTEM_GLOB.intersection(subpath))
    )
    # Codex retains deny patterns for ordinary paths and workspace roots. In
    # other modes it first compiles a trailing /** into an exact subtree root.
    if not deny_glob:
        subpath = subpath.removesuffix("/**")
        if _FILESYSTEM_GLOB.intersection(subpath):
            return False
        if subpath == ".":
            return special or _is_absolute_permission_path(path)

    components = (subpath.replace("\\", "/") if os.name == "nt" else subpath).split("/")
    if (
        components[0] in {"", ".", ".."}
        or ".." in components
        or (os.name == "nt" and re.match(r"[A-Za-z]:", subpath))
    ):
        return False
    if special:
        return path not in _WHOLE_PATH_FILESYSTEM_KEYS and (
            not workspace or not home_relative or _is_absolute_permission_path(subpath)
        )
    if not _is_absolute_permission_path(path) or "\x00" in subpath:
        return False
    # On POSIX the resolver rejects foreign absolute path spellings. It also
    # requires a literal base directory for glob syntax, including braces.
    if os.name != "nt" and re.match(r"(?:[A-Za-z]:[/\\]|[/\\]{2})", subpath):
        return False
    if not home_relative and not _is_absolute_permission_path(os.path.join(path, subpath)):
        return False
    return not (
        not home_relative
        and _PERMISSION_PATH_GLOB.intersection(subpath)
        and _PERMISSION_GLOB_BASE.intersection(os.path.normpath(path))
    )


def _valid_filesystem_permission(path: str, permission: str | Mapping[str, str]) -> bool:
    if isinstance(permission, str):
        if _FILESYSTEM_GLOB.intersection(path):
            if permission in _FILESYSTEM_DENY:
                return _is_absolute_permission_path(path)
            path = path.removesuffix("/**")
            if _FILESYSTEM_GLOB.intersection(path):
                return False
        return path.startswith(":") or _is_absolute_permission_path(path)
    return all(
        _valid_scoped_permission(path, subpath, access) for subpath, access in permission.items()
    )


def _valid_native_permissions(config: Mapping[str, object]) -> bool:
    profiles = config.get("permissions", {})
    if any(name.startswith(":") for name in profiles):
        return False
    selected = config.get("default_permissions")
    if selected is None:
        return not profiles or "sandbox_mode" in config
    if selected.startswith(":"):
        return selected in _BUILTIN_PERMISSIONS
    visited = set()
    filesystems = []
    while selected in profiles and selected not in visited:
        visited.add(selected)
        profile = profiles[selected]
        filesystems.append(profile.get("filesystem", {}))
        selected = profile.get("extends")
        if selected is None or selected in {":read-only", ":workspace"}:
            # Codex compiles the merged profile. Child scalars replace tables,
            # and child table entries can change an inherited rule's access.
            filesystem = _merge_codex_config({}, *reversed(filesystems))
            return filesystem.pop("glob_scan_max_depth", None) != 0 and all(
                _valid_filesystem_permission(path, permission)
                for path, permission in filesystem.items()
            )
    return False


def _valid_native_startup_settings(layers: Sequence[dict[str, object]]) -> bool:
    # Codex validates the filter spelling in each layer before merging the shell policy.
    for layer in layers:
        shell = layer.get("shell_environment_policy")
        if isinstance(shell, dict) and (
            ("filters" in shell and {"exclude", "include_only"} & shell.keys())
            or any(
                not _matches_policy_shape(shell[key], _ORDINARY_SHELL_POLICY[key])
                for key in _SHELL_FILTER_KEYS & shell.keys()
            )
        ):
            return False
    config = _merge_codex_config({}, *layers)
    return (
        "profile" not in config
        and config.get("approval_policy") != "untrusted"
        and all(
            _matches_native_config_value(config[key], shape)
            for key, shape in _NATIVE_STARTUP_TYPES.items()
            if key in config
        )
        and _valid_native_permissions(config)
    )


def _valid_native_enterprise_registration(layers: Sequence[Mapping[str, object]]) -> bool:
    # Codex chooses a complete registration from one layer, preferring system sources.
    key = "mcp_enterprise_managed_auth"
    for layer in layers:
        if key not in layer:
            continue
        registration = layer[key]
        if not _matches_policy_shape(registration, _NATIVE_STARTUP_TYPES[key]):
            return False
        idp = registration["idp"] if isinstance(registration, dict) else registration[0]
        if isinstance(idp, list):
            return len(idp) == 2 or bool(idp[2].strip(RUST_TRIM_CHARS))
        if "client_secret" in idp:
            return bool(idp["client_secret"].strip(RUST_TRIM_CHARS))
        return "token_endpoint_auth_method" not in idp
    return True


def _catalog_struct(fields: dict[str, _PolicyShape]) -> _PolicyShape:
    return _native_struct(fields, required=tuple(fields), minimum_fields=len(fields))


def _catalog_messages(
    *text_fields: str,
    minimum_fields: int = 0,
    aliases: Mapping[str, str] | None = None,
    **fields: _PolicyShape,
) -> _PolicyShape:
    # Serde treats missing optionals differently in named and positional records.
    return _native_struct(
        {
            name: (shape, type(None))
            for name, shape in (dict.fromkeys(text_fields, str) | fields).items()
        },
        minimum_fields=minimum_fields,
        aliases=aliases,
    )


def _catalog_enum(variants: set[str]) -> Callable[[object], bool]:
    def matches(value: object) -> bool:
        return (
            not isinstance(value, _CatalogObject) or not value.repeated_members
        ) and _matches_native_config_value(value, variants, empty_fields=_JSON_UNIT_FIELDS)

    return matches


def _catalog_open_enum(value: object) -> bool:
    # Some catalog enums accept unknown variant names for forwards compatibility.
    return isinstance(value, str) or (
        isinstance(value, _CatalogObject)
        and not value.repeated_members
        and len(value) == 1
        and next(iter(value.values())) in _JSON_UNIT_FIELDS
    )


_CATALOG_REASONING_EFFORT = _NATIVE_PROFILE_STARTUP_TYPES["model_reasoning_effort"]
_CATALOG_APPROVAL_MESSAGES = _catalog_messages(
    "on_request",
    "on_request_auto_review",
    "never",
    "unless_trusted",
    "request_permissions",
    "auto_review_suffix",
    granular=_catalog_messages("intro", "prompted_categories", "rejected_categories"),
    minimum_fields=4,
    aliases={"request_permissions_tool": "request_permissions"},
)


_CATALOG_TOOL_MESSAGE = _catalog_messages("description", "parameters")
_CATALOG_TOKEN_BUDGET_FIELDS = {
    "reminder_threshold_tokens": _I64,
    "reminder_message_template": str,
    "guidance_message": str,
    "auto_compact_fallback_prompt": str,
    "auto_compact_fallback_buffer_tokens": _I64,
}
_CATALOG_MESSAGE_FIELDS = {
    "apps": _catalog_messages("usage_instructions"),
    "plugins": _catalog_messages(
        generic=_catalog_messages("intro", "usage_instructions"),
        selected=_catalog_messages(
            "intro", "search_tools", "skill_namespace", "apps", "mcp_servers", "closing", "omitted"
        ),
        recommendations=_catalog_messages("intro"),
    ),
    "content_filter_guidance": str,
    "persistent_instructions": str,
    "tools": _catalog_messages(
        history=_catalog_messages(
            "namespace_description",
            **dict.fromkeys(
                ("list_windows", "list_items", "read_item", "search_contents"),
                _CATALOG_TOOL_MESSAGE,
            ),
        ),
        notes=_catalog_messages(
            "namespace_description",
            **dict.fromkeys(
                (
                    "list_files_by_prefix",
                    "read_file",
                    "search_contents",
                    "append_to_file",
                    "write_file",
                ),
                _CATALOG_TOOL_MESSAGE,
            ),
        ),
        context_management=_catalog_messages(
            new_context=_CATALOG_TOOL_MESSAGE, get_context_remaining=_CATALOG_TOOL_MESSAGE
        ),
        incremental_tools=_catalog_messages(
            "tool_update_hint",
            "removed_tools_header",
            "removed_namespaces_header",
            "namespace_instructions_prefix",
            "namespace_instructions_cleared",
            "exec_tools_update_hint",
            "exec_tools_removed_definitions_header",
        ),
        functions_namespace_functions_description_prefixes=_TEXT_MAP,
        indirect_description_prefixes=_catalog_messages(
            namespaces=_TEXT_MAP, mcp_servers=_TEXT_MAP
        ),
        send_user_message_async=_CATALOG_TOOL_MESSAGE,
        multi_agent=_catalog_messages(
            **dict.fromkeys(
                (
                    "spawn_agent",
                    "send_message",
                    "followup_task",
                    "wait_agent",
                    "interrupt_agent",
                    "list_agents",
                    "create_channel",
                    "get_channels",
                    "list_threads",
                    "search_posts",
                    "read_thread",
                    "read_post",
                    "subscribe",
                    "unsubscribe",
                    "post",
                ),
                _CATALOG_TOOL_MESSAGE,
            )
        ),
        code_mode=_catalog_messages(
            exec=_CATALOG_TOOL_MESSAGE,
            wait=_CATALOG_TOOL_MESSAGE,
            deferred_nested_tools_guidance=str,
            mcp_typescript_preamble=str,
        ),
        mcp_resources=_catalog_messages(
            list_mcp_resources=_CATALOG_TOOL_MESSAGE,
            list_mcp_resource_templates=_CATALOG_TOOL_MESSAGE,
            read_mcp_resource=_CATALOG_TOOL_MESSAGE,
        ),
    ),
    "instructions_template": str,
    "approvals": _CATALOG_APPROVAL_MESSAGES,
    "collaboration_modes": _catalog_messages("default", "plan", minimum_fields=2),
    "auto_review": _catalog_messages(
        "policy",
        "policy_template",
        "node_repl_policy",
        "rejection_instructions",
        "timeout_instructions",
        minimum_fields=5,
    ),
    "permissions": _catalog_messages(
        "danger_full_access",
        "workspace_write",
        "read_only",
        "approved_prefixes",
        "approved_command_prefix_saved",
        "writable_root",
        "writable_roots",
        "omitted_paths",
        "denied_reads",
        minimum_fields=3,
    ),
    "multi_agent": _catalog_messages(
        role=_catalog_messages("root", "subagent", minimum_fields=2),
        mode=_catalog_messages("explicit", "proactive", "hint_text", minimum_fields=3),
        minimum_fields=2,
    ),
    "token_budget": _native_struct(
        {"enabled": bool, "use_history_notes_extension": bool} | _CATALOG_TOKEN_BUDGET_FIELDS,
        required=tuple(_CATALOG_TOKEN_BUDGET_FIELDS),
        minimum_fields=7,
    ),
    "guardian_v2": _catalog_messages(
        async_classifier_mode=_catalog_enum({"snapshot", "conversation"}),
        async_classifier_conversation_token_limit=_U64,
        classifier_instructions=str,
        review_threshold_basis_points=_policy_int_range(0, 65535),
        max_tool_call_lag=_U64,
        reasoning_effort=_CATALOG_REASONING_EFFORT,
        transcript=_catalog_messages(
            sources=_TEXT_LIST,
            include_images=bool,
            max_message_entry_tokens=_U64,
            max_tool_entry_tokens=_U64,
            max_message_transcript_tokens=_U64,
            max_tool_transcript_tokens=_U64,
            max_recent_non_user_entries=_U64,
        ),
        max_action_tokens=_U64,
        max_classifier_instruction_tokens=_U64,
        reuse_parent_compaction=bool,
        max_parent_compaction_tokens=_U64,
    ),
    "confirmation_policies": _catalog_messages("browser_use", "computer_use"),
}
_CATALOG_TEMPLATE_POSITION = tuple(_CATALOG_MESSAGE_FIELDS).index("instructions_template")
_CATALOG_REQUIRED_MODEL_FIELDS = {
    "slug": str,
    "display_name": str,
    "supported_reasoning_levels": [
        _catalog_struct({"effort": _CATALOG_REASONING_EFFORT, "description": str})
    ],
    "shell_type": _catalog_enum({"default", "local", "shell_command", "unified_exec", "disabled"}),
    "visibility": _catalog_enum({"list", "hide", "none"}),
    "supported_in_api": bool,
    "priority": _policy_int_range(-(2**31), 2**31 - 1),
    "support_verbosity": bool,
    "truncation_policy": _catalog_struct(
        {"mode": _catalog_enum({"bytes", "tokens"}), "limit": _I64}
    ),
    "experimental_supported_tools": _TEXT_LIST,
}
_CATALOG_MODEL = _required_policy_fields(
    _CATALOG_REQUIRED_MODEL_FIELDS
    | _IGNORE_UNKNOWN_FIELDS
    | dict.fromkeys(
        (
            "include_skills_usage_instructions",
            "include_plugin_usage_instructions",
            "include_apps_usage_instructions",
            "supports_image_detail_original",
            "supports_reasoning_summary_parameter",
            "supports_search_tool",
            "supports_experimental_context",
            "use_responses_lite",
            "supports_reasoning_effort_updates",
            "node_repl_auto_review_required",
            "node_repl_disabled",
        ),
        bool,
    )
    | dict.fromkeys(
        (
            "base_instructions",
            "auto_review_model_override",
            "description",
            "comp_hash",
            "default_service_tier",
            "model_specialty",
            "multi_agent_version",
            "tool_mode",
        ),
        (str, type(None)),
    )
    | {
        "additional_speed_tiers": _TEXT_LIST,
        "apply_patch_tool_type": (_catalog_enum({"freeform"}), type(None)),
        "auto_compact_token_limit": (_I64, type(None)),
        "available_access_programs": (
            _native_struct(
                {"cyber": _TEXT_LIST, "daybreak_availability": _catalog_open_enum},
                required=("cyber",),
                minimum_fields=1,
            ),
            type(None),
        ),
        "availability_nux": (_catalog_struct({"message": str}), type(None)),
        "context_window": (_I64, type(None)),
        "default_reasoning_level": (_CATALOG_REASONING_EFFORT, type(None)),
        "default_reasoning_summary": _catalog_enum({"auto", "concise", "detailed", "none"}),
        "default_verbosity": (_catalog_enum({"low", "medium", "high"}), type(None)),
        "effective_context_window_percent": _I64,
        "guardian": (
            _native_struct(
                dict.fromkeys(
                    ("computer_use", "shell", "file_changes", "mcp", "network", "permissions"),
                    (_catalog_open_enum, type(None)),
                )
                | dict.fromkeys(("other_tools", "unscored_action"), _catalog_open_enum)
                | dict.fromkeys(
                    ("initial_cua_call", "sandboxed_exec_commands"), (bool, type(None))
                ),
            ),
            type(None),
        ),
        "input_modalities": [_catalog_enum({"text", "image", "audio"})],
        "max_context_window": (_I64, type(None)),
        "model_messages": (
            _catalog_messages(**_CATALOG_MESSAGE_FIELDS, minimum_fields=11),
            type(None),
        ),
        "multi_agent_reasoning_effort": (_CATALOG_REASONING_EFFORT, type(None)),
        "multi_agent_tools_in_code_mode": (bool, type(None)),
        "service_tiers": [_catalog_struct({"id": str, "name": str, "description": str})],
        "upgrade": (
            _native_struct(
                {"model": str, "migration_markdown": str, "retirement_at": lambda _: True},
                required=("model", "migration_markdown"),
                minimum_fields=2,
            ),
            type(None),
        ),
        "web_search_provider": (_catalog_enum({"standalone", "search_mcp"}), type(None)),
        "web_search_tool_type": _catalog_enum({"text", "text_and_image"}),
    },
    *_CATALOG_REQUIRED_MODEL_FIELDS,
)


def _valid_catalog_model(model: object) -> bool:
    # Serde flattens model records, decoding their strings before discarding unknown fields.
    if (
        not isinstance(model, dict)
        or not _valid_catalog_strings(model)
        or not _CATALOG_MODEL(model)
    ):
        return False
    if isinstance(model.get("base_instructions"), str):
        return True
    messages = model.get("model_messages")
    if isinstance(messages, dict):
        return isinstance(messages.get("instructions_template"), str)
    return isinstance(messages, list) and isinstance(messages[_CATALOG_TEMPLATE_POSITION], str)


_JSON_SURROGATE = re.compile(r"[\ud800-\udfff]")


def _valid_catalog_strings(value: object) -> bool:
    if isinstance(value, _CatalogObject):
        return all(
            not _JSON_SURROGATE.search(key) and _valid_catalog_strings(item)
            for key, item in chain(value.items(), value.repeated_members)
        )
    if isinstance(value, list):
        return all(map(_valid_catalog_strings, value))
    return not isinstance(value, str) or _JSON_SURROGATE.search(value) is None


def _catalog_integer(raw: str) -> int | float:
    # Larger integers can occur in ignored metadata but exceed every typed integer range.
    return int(raw) if len(raw) <= 20 else math.inf


def _reject_catalog_constant(_: str) -> None:
    raise ValueError("invalid JSON number in model catalog")


def _valid_model_catalog(data: bytes) -> bool:
    catalog = json.loads(
        data.decode("utf-8"),
        object_pairs_hook=_CatalogObject,
        parse_int=_catalog_integer,
        parse_constant=_reject_catalog_constant,
    )
    if isinstance(catalog, _CatalogObject):
        # Serde decodes envelope keys and skips the values of unknown members.
        if any(map(_JSON_SURROGATE.search, catalog)) or any(
            key == "models" for key, _ in catalog.repeated_members
        ):
            return False
        models = catalog.get("models")
    elif isinstance(catalog, list) and len(catalog) == 1:
        models = catalog[0]
    else:
        return False
    return isinstance(models, list) and bool(models) and all(map(_valid_catalog_model, models))


def _nonempty_startup_text(data: bytes) -> bool:
    return bool(data.decode("utf-8").strip(RUST_TRIM_CHARS))


_NATIVE_STARTUP_FILES = {
    "model_catalog_json": _valid_model_catalog,
    "model_instructions_file": _nonempty_startup_text,
    "experimental_compact_prompt_file": _nonempty_startup_text,
}


def _startup_directory_is_private(dir_fd: int, owner: int, *, system_root: bool) -> bool:
    info = os.fstat(dir_fd)
    if info.st_mode & 0o022 or (info.st_uid != owner and not (system_root and info.st_uid == 0)):
        raise PathError("unsafe Codex startup directory")
    return info.st_uid == owner and not info.st_mode & 0o077


def _read_native_startup_file(root: Path, directory: Path, relative: Path) -> bytes:
    owner = os.geteuid()
    system_root = root == Path(_SYSTEM_POLICY_DIR)
    with _directory_fd(root) as root_fd:
        dir_fd = root_fd
        verified_dir = root
        try:
            private_root = _startup_directory_is_private(dir_fd, owner, system_root=system_root)
            for part in relative.parts[:-1]:
                child_fd = _open_child_directory(dir_fd, part, create=False, required_mode=None)
                if dir_fd != root_fd:
                    os.close(dir_fd)
                dir_fd = child_fd
                verified_dir /= part
                private_dir = _startup_directory_is_private(dir_fd, owner, system_root=system_root)
                # A trusted project's declaring .codex directory can also be private.
                private_root |= verified_dir == directory and private_dir

            info = os.stat(relative.name, dir_fd=dir_fd, follow_symlinks=False)
            mode = stat.S_IMODE(info.st_mode)
            system_owned = system_root and info.st_uid == 0 and not mode & stat.S_IWGRP
            read_mask = 0o444 if system_owned else stat.S_IRUSR
            if (
                (info.st_uid != owner and not system_owned)
                or mode & stat.S_IWOTH
                or (mode & stat.S_IWGRP and not private_root)
                or not mode & read_mask
            ):
                raise PathError("unsafe Codex startup file")
            data, opened_info = safe_read_bytes_at(
                dir_fd, relative.name, require_owner=not system_owned, required_mode=mode
            )
            if info.st_uid != opened_info.st_uid:
                raise PathError("Codex startup file owner changed during open")
            return data
        finally:
            if dir_fd != root_fd:
                os.close(dir_fd)


def _valid_native_startup_files(
    layers: Sequence[tuple[Mapping[str, object], Path, Path | None]],
    env: Mapping[str, str],
    denied_roots: Sequence[str],
) -> bool:
    # Only the effective references are read. Each keeps its declaring layer's base and root.
    references = {
        key: (layer[key], directory, root)
        for layer, directory, root in layers
        for key in _NATIVE_STARTUP_FILES.keys() & layer.keys()
    }
    if not references:
        return True
    try:
        denied_paths = {
            Path(path)
            for root in denied_roots
            for path in (os.path.abspath(root), realpath_preserving_io(root))
        }
        for key, (value, directory, root) in references.items():
            if root is None or not isinstance(value, str) or not value or value == "~":
                return False
            reject_path_interpolation(value)
            if value.startswith("~/"):
                home = env.get("HOME", "")
                if not os.path.isabs(home):
                    return False
                value = os.path.join(home, value[2:].lstrip("/"))
            path = Path(os.path.normpath(directory / value))
            if not path.is_relative_to(root) or path == root:
                return False
            relative = path.relative_to(root)
            reject_protected_path(root, relative.as_posix())
            if any(path.is_relative_to(denied) for denied in denied_paths):
                return False
            if not _NATIVE_STARTUP_FILES[key](_read_native_startup_file(root, directory, relative)):
                return False
    except (
        ConflictOrDeniedError,
        InvalidInputError,
        OSError,
        PathError,
        RecursionError,
        ValueError,
    ):
        return False
    return True


def _evaluate_policy_file(
    relpath: str,
    config: dict[str, object],
    *,
    base_config: Mapping[str, object] | None = None,
    base_layers: Sequence[Mapping[str, object]] = (),
) -> Literal["none", "enforced", "unverified"]:
    if not _valid_policy_numbers(config):
        return "unverified"
    is_requirements = relpath == "requirements.toml"
    source_types = _REQUIREMENTS_POLICY_TYPES if is_requirements else _MANAGED_POLICY_TYPES
    if not base_layers and base_config is not None:
        base_layers = (base_config,)
    if _has_split_enterprise_mcp(base_layers):
        return "unverified"
    enforced = False
    for key, value in config.items():
        shape = source_types.get(key)
        if shape is None:
            continue
        if not is_requirements:
            if key == "model_providers":
                base = _merge_codex_config({}, *base_layers).get(key)
                if isinstance(base, dict):
                    shape = partial(
                        _valid_model_providers_policy, is_requirements=False, base_providers=base
                    )
            elif key == "mcp_servers":
                shape = partial(_valid_mcp_servers_policy, base_layers=base_layers)
        allow_blank = relpath == "managed_config.toml" and key in _MANAGED_FREE_TEXT_KEYS
        if not _matches_policy_shape(value, shape) or (
            isinstance(value, str) and not value.strip() and not allow_blank
        ):
            return "unverified"
        # Scalars and explicit empty arrays override earlier layers.
        if not isinstance(value, dict) or value:
            enforced = True
    return "enforced" if enforced else "none"


def _load_managed_policy_layers(
    codex_home: str | None,
    *,
    base_config: Mapping[str, object] | None = None,
    base_layers: Sequence[Mapping[str, object]] = (),
    denied_roots: Sequence[str] = (),
) -> tuple[dict[str, object], ...]:
    """Read policy in overlay order, with the two requirements files last."""
    _check_system_policy_root(denied_roots)
    if not base_layers and base_config is not None:
        base_layers = (base_config,)
    layers = []
    try:
        for relpath in _MANAGED_POLICY_FILES:
            for root in (_SYSTEM_POLICY_DIR, codex_home):
                if root is None:
                    layers.append({})
                    continue
                try:
                    config, _ = _read_toml(root, relpath)
                except FileNotFoundError:
                    layers.append({})
                    continue
                # Validate routing settings in either source before composing launch defaults.
                if _evaluate_policy_file(
                    relpath, config, base_layers=base_layers
                ) == "unverified" or any(
                    key in config and not _matches_policy_shape(config[key], shape)
                    for key, shape in (
                        ("model", str),
                        ("openai_base_url", str),
                    )
                ):
                    raise ValueError("invalid managed policy shape")
                layers.append(config)
                if relpath == "managed_config.toml":
                    base_layers = (*base_layers, config)
    except (PathError, ValueError, RecursionError, OSError) as exc:
        reraise_if_io_error(exc)
        raise ConflictOrDeniedError(
            "native Codex managed policy could not be verified", code="native_default_denied"
        ) from None
    return tuple(layers)


def _managed_policy_views(
    layers: tuple[dict[str, object], ...],
) -> tuple[tuple[dict[str, object], ...], ...]:
    if not layers:
        return (layers,)
    system_managed, home_managed, system_requirements, home_requirements = layers
    pinned_requirements = {
        key: value
        for key, value in system_requirements.items()
        if key in _REQUIREMENTS_POLICY_TYPES
    }
    if home_managed or home_requirements or pinned_requirements != system_requirements:
        # Pinned Unix Codex loads policy from /etc/codex and ignores unknown requirement keys.
        return layers, (system_managed, {}, pinned_requirements, {})
    return (layers,)


def _enforced_requirements(
    layers: tuple[dict[str, object], ...],
) -> tuple[dict[str, object], ...]:
    # Pinned Unix Codex enforces only the system requirements file.
    return layers[-2:] if sys.platform == "win32" else layers[-2:-1]


def _observe_managed_policy(
    codex_home: str | None,
    *,
    base_config: Mapping[str, object] | None = None,
    base_layers: Sequence[Mapping[str, object]] = (),
    denied_roots: Sequence[str] = (),
) -> tuple[str, str | None, list[tuple[dict[str, object], str]], bool]:
    """Observe applicable policy, trust inputs, and whether policy shadows selection."""
    _check_system_policy_root(denied_roots)
    if not base_layers and base_config is not None:
        base_layers = (base_config,)
    roots = ((_SYSTEM_POLICY_DIR, "/etc/codex"),)
    if sys.platform == "win32" and codex_home is not None:
        roots += ((codex_home, "CODEX_HOME"),)
    source = None
    managed_configs = []
    selection_shadowed = False
    for root, label in roots:
        for relpath in ("requirements.toml", "managed_config.toml"):
            try:
                config, _ = _read_toml(root, relpath)
                status = _evaluate_policy_file(relpath, config, base_layers=base_layers)
            except FileNotFoundError:
                continue
            except (PathError, ValueError, RecursionError, OSError) as exc:
                reraise_if_io_error(exc)
                return "unverified", None, [], False
            if status == "unverified":
                return "unverified", None, [], False
            layer_source = f"{label}/{relpath}"
            if status == "enforced" and source is None:
                source = layer_source
            # Requirements can set model_provider. Only managed config sets model.
            selection_shadowed |= "model_provider" in config
            if relpath == "managed_config.toml":
                selection_shadowed |= "model" in config
                base_layers = (*base_layers, config)
                managed_configs.append((config, layer_source))
    if source is not None:
        return "enforced", source, managed_configs, selection_shadowed
    if codex_home is None:
        return "unverified", None, [], False
    return "none", None, managed_configs, False


def _codex_handoff_probe_env(
    env: dict[str, str],
    machine_config: MachineConfig | None,
    *,
    authorized_instance: HostInstance | None = None,
    scrubbed_vars: frozenset[str] = frozenset(),
) -> dict[str, str]:
    updates: dict[str, str] = {"SHEBA_SHIM_DEPTH": "1"}
    host = machine_config.hosts.get(HostId.CODEX) if machine_config is not None else None
    codex_home = (
        authorized_instance.root_dir
        if authorized_instance is not None
        else (
            host.codex_home
            if host is not None and host.codex_home is not None
            else env.get("CODEX_HOME")
        )
    )
    if codex_home is not None:
        updates["CODEX_HOME"] = codex_home
    probe_env = {key: value for key, value in (env | updates).items() if key not in scrubbed_vars}
    probe_env["SHEBA_SHIM_DEPTH"] = "1"
    return probe_env


def _observe_binary(
    cwd: str,
    env: dict[str, str],
    machine_config: MachineConfig | None,
    *,
    authorized_instance: HostInstance | None = None,
    scrubbed_vars: frozenset[str] = frozenset(),
) -> tuple[str, str | None, tuple[str, ...]]:
    try:
        executable = resolve_trusted_host_binary(
            HostId.CODEX, "codex", cwd, env, machine_config, authorized_instance=authorized_instance
        )
        denied_roots = (
            denied_private_instance_roots(
                (
                    instance
                    for host in machine_config.hosts.values()
                    for instance in host.instances.values()
                ),
                authorized_instance=authorized_instance,
            )
            if machine_config is not None
            else ()
        )
        version = read_codex_package_version(executable, denied_roots=denied_roots)
    except HostUnavailableError:
        return "missing", None, ()
    except (InvalidInputError, ConflictOrDeniedError) as exc:
        return "unverified", None, (exc.code,)
    valid_version = version if version and _VERSION.fullmatch(version) else None
    probe_env = _codex_handoff_probe_env(
        env, machine_config, authorized_instance=authorized_instance, scrubbed_vars=scrubbed_vars
    )
    if missing_shebang_interpreter(executable, probe_env, cwd=cwd) is not None:
        return "unverified", valid_version, ("missing_host_interpreter",)
    if valid_version is None:
        return "unverified", None, ()
    return "available", valid_version, ()


def _split_option(arg: str) -> tuple[str, str | None]:
    # Clap handles a short help/version action before reading the rest of its cluster.
    if (help_option := {"-h": "--help", "-V": "--version"}.get(arg[:2])) is not None:
        return help_option, None
    short = _SHORT_VALUE_OPTIONS.get(arg[:2])
    if short is not None:
        tail = arg[2:]
        return short, tail.removeprefix("=") if tail else None
    name, equals, value = arg.partition("=")
    name = {
        "--experimental-json": "--json",
        "--not-so-yolo": "--approve-for-me",
        "--yolo": "--dangerously-bypass-approvals-and-sandbox",
    }.get(name, name)
    return name, value if equals else None


def _valid_cli_option_value(scope: str | None, option: str, value: str) -> bool:
    if (choices := _CLI_VALUE_CHOICES.get(option)) is not None:
        return value in choices
    if option == "--profile":
        return _V2_PROFILE_NAME.fullmatch(value) is not None
    if option == "--image":
        return all(value.split(","))
    if option == "--listen" and scope == "app-server":
        if value in {"stdio://", "off"} or value.startswith("unix://"):
            return True
        match = re.fullmatch(r"ws://(\[[^\[\]]+\]|[0-9.]+):([0-9]+)", value)
        if match is None:
            return False
        address, zone_separator, zone = match[1].strip("[]").partition("%")
        try:
            return (
                int(match[2].lstrip("0") or "0") <= 65535
                and (ip_address(address).version == 6) == match[1].startswith("[")
                and (
                    not zone_separator
                    or (
                        re.fullmatch(r"[0-9]+", zone) is not None
                        and int(zone.lstrip("0") or "0") <= 2**32 - 1
                    )
                )
            )
        except ValueError:
            return False
    if option in {"--concurrent-requests", "--ws-max-clock-skew-seconds"}:
        try:
            count = int(value) if re.fullmatch(r"\+?[0-9]+", value) else -1
        except ValueError:
            return False
        return (_NONZERO_U64 if option == "--concurrent-requests" else _U64)(count)
    return bool(value) or option not in _CLI_PATH_OPTIONS


def _is_positional(arg: str) -> bool:
    return arg == "-" or not arg.startswith("-")


def _codex_subcommand(scope: str | None, arg: str) -> str | None:
    if arg in _CODEX_SUBCOMMANDS.get(scope, ()):
        return f"{scope} {arg}" if scope is not None else {"a": "apply", "e": "exec"}.get(arg, arg)
    return None


def _validate_codex_help_target(scope: str | None, args: Sequence[str]) -> None:
    for arg in args:
        child = _codex_subcommand(scope, arg)
        if child is not None:
            scope = child
        elif (
            scope is not None
            and scope not in _CODEX_SUBCOMMANDS
            and scope not in _SCOPED_OPTIONS
            and scope.rsplit(" ", 1)[-1] != "help"
        ):
            return  # The target's own command tree is outside Sheba's model.
        else:
            raise InvalidInputError("invalid Codex help target", code="invalid_arguments")


def _validate_codex_positionals(scope: str | None, count: int) -> None:
    if scope in _SCOPED_OPTIONS and count > _POSITIONAL_LIMIT.get(scope, 0):
        raise InvalidInputError("too many Codex positional arguments", code="invalid_arguments")


def _validate_codex_requirements(
    scope: str | None, count: int, options_by_scope: Mapping[str | None, set[str]]
) -> None:
    seen_options = options_by_scope.get(scope, set())
    if scope == "exec fork" and not count:
        raise InvalidInputError("Codex exec fork requires a session ID", code="invalid_arguments")
    if scope in {"review", "exec review"}:
        targets = len(seen_options & {"--uncommitted", "--base", "--commit"}) + count
        if targets > 1:
            raise InvalidInputError("Codex review selectors conflict", code="invalid_arguments")
        if "--title" in seen_options and targets == 0:
            raise InvalidInputError(
                "--title requires a review target or prompt", code="invalid_arguments"
            )
    if scope in {"resume", "fork"} and count == 2 and "--last" in seen_options:
        raise InvalidInputError("--last conflicts with a session ID", code="invalid_arguments")
    if {"--stdio", "--listen"} <= options_by_scope.get("app-server", set()):
        raise InvalidInputError("Codex app-server transports conflict", code="invalid_arguments")
    for name in (None, "exec", "resume", "fork"):
        options = options_by_scope.get(name, set())
        if any(conflict <= options for conflict in _APPROVAL_OPTION_CONFLICTS):
            raise InvalidInputError("Codex approval options conflict", code="invalid_arguments")


def _config_root(key: str) -> str:
    return key.partition(".")[0]


def _config_value(value: str) -> object:
    # Codex strips surrounding quotes when its TOML value parser fails.
    try:
        return parse_native_toml(f"value = {value}")["value"]
    except (ValueError, RecursionError):
        return value.strip(RUST_TRIM_CHARS).strip("\"'")


def _discovery_override_fields(key: str, value: str) -> Iterator[tuple[str, object]]:
    parts = tuple(part.strip(" \"'") for part in key.split("."))
    if parts[0] != "profiles":
        if parts[0] in _RESOURCE_DISCOVERY_KEYS | _PROJECTED_STATE_KEYS | {_MCP_OAUTH_STORE_KEY}:
            yield parts[0], _config_value(value)
    elif len(parts) >= 3:
        if parts[2] in _RESOURCE_DISCOVERY_KEYS | _PROJECTED_STATE_KEYS | {_MCP_OAUTH_STORE_KEY}:
            yield parts[2], _config_value(value)
    elif isinstance(table := _config_value(value), dict):
        profiles = table.values() if len(parts) == 1 else (table,)
        for profile in profiles:
            if isinstance(profile, dict):
                yield from profile.items()


def _discovery_path_values(value: object) -> Iterator[str]:
    if isinstance(value, str):
        if value and "\0" not in value:
            yield value
    elif isinstance(value, list):
        for item in value:
            yield from _discovery_path_values(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from _discovery_path_values(item)


def _deny_projected_state_override() -> ConflictOrDeniedError:
    return ConflictOrDeniedError(
        "Codex SQLite and log directories must stay inside the disposable home",
        code="projected_state_override",
    )


def _deny_projected_mcp_oauth_store_override() -> ConflictOrDeniedError:
    return ConflictOrDeniedError(
        "Codex MCP OAuth credential storage must stay disabled in the disposable home",
        code="projected_state_override",
    )


def _check_projected_managed_state(layers: Sequence[Mapping[str, object]]) -> None:
    if any(_PROJECTED_STATE_KEYS & layer.keys() for layer in layers):
        raise _deny_projected_state_override()
    if any(layer.get(_MCP_OAUTH_STORE_KEY, "disabled") != "disabled" for layer in layers):
        raise _deny_projected_mcp_oauth_store_override()


def _native_endpoint(config: dict[str, object], provider_id: str, field: str) -> object:
    if field == "openai_base_url":
        return config.get(field)
    definitions = config.get("model_providers")
    route = definitions.get(provider_id) if isinstance(definitions, dict) else None
    return route.get(field) if isinstance(route, dict) else None


def _sheba_provider_registration(provider: ProviderRoute) -> dict[str, object] | None:
    """Build an authorized Codex provider registration for an isolated projected CODEX_HOME."""
    if provider.base_url is None or provider.auth_kind not in {"api-key", "none"}:
        return None
    entry: dict[str, object] = {
        "name": provider.id,
        "base_url": provider.base_url,
        "wire_api": "responses",
    }
    if provider.auth_kind == "api-key":
        if not provider.env_var:
            return None
        entry["env_key"] = provider.env_var
    if not _valid_model_providers_policy({provider.id: entry}, is_requirements=False):
        return None
    return entry


def _cli_provider_registration(
    provider: ProviderRoute, overrides: Mapping[str, str]
) -> dict[str, object] | None:
    """Accept a new provider entry bound to the declared endpoint and environment."""
    entry: dict[str, object] = {}
    prefix = f"model_providers.{provider.id}"
    supports_dotted_key = "." not in provider.id
    for key, raw in overrides.items():
        value = _config_value(raw)
        if supports_dotted_key and key.startswith(f"{prefix}."):
            entry[key.removeprefix(f"{prefix}.")] = value
            continue
        if key == "model_providers" and isinstance(value, dict) and value.keys() == {provider.id}:
            value = value[provider.id]
        elif not supports_dotted_key or key != prefix:
            return None
        if not isinstance(value, dict):
            return None
        # A table assignment replaces the preceding dotted entries in the CLI layer.
        entry = value.copy()

    if (
        entry.keys()
        - {"name", "base_url", "usage_url", "wire_api", "env_key", "requires_openai_auth"}
        or provider.base_url is None
        or entry.get("base_url", provider.base_url) != provider.base_url
        or ("env_key" in entry and entry["env_key"] != provider.env_var)
        or entry.get("requires_openai_auth", False) is not False
    ):
        return None
    entry["base_url"] = provider.base_url
    if not _valid_model_providers_policy({provider.id: entry}, is_requirements=False):
        return None
    if isinstance(usage_url := entry.get("usage_url"), str):
        try:
            allowed = provider.allowed_origins or (normalize_origin(provider.base_url),)
            usage_allowed = normalize_origin(usage_url) in allowed
        except InvalidInputError:
            usage_allowed = False
        if not usage_allowed:
            raise InvalidInputError(
                "caller Codex usage endpoint violates allowed_origins",
                code="endpoint_lock_violation",
            )
    return entry


def _check_endpoint_overrides(
    overrides: dict[str, str],
    native_views: Sequence[tuple[dict[str, object], tuple[dict[str, object], ...]]],
    *,
    locked_endpoints: Mapping[str, str],
) -> None:
    """Allow an endpoint override only when it repeats a verified value."""
    projection = {}
    custom = {
        provider_id: {"base_url": endpoint}
        for provider_id, endpoint in locked_endpoints.items()
        if provider_id != _DEFAULT_NATIVE_PROVIDER
    }
    if custom:
        projection["model_providers"] = custom
    if _DEFAULT_NATIVE_PROVIDER in locked_endpoints:
        projection["openai_base_url"] = locked_endpoints[_DEFAULT_NATIVE_PROVIDER]
    # Managed policy has higher priority than the projected CLI endpoint.
    native_configs = tuple(
        _merge_managed_policy(_merge_codex_config(config, projection), layers)
        if projection
        else config
        for config, layers in native_views
    )
    for key, value in overrides.items():
        root, dot, path = key.partition(".")
        if root not in _ENDPOINT_OVERRIDE_ROOTS:
            continue
        provider_id, _, field = path.partition(".")
        top_level_endpoint = root == "openai_base_url" and not dot
        if top_level_endpoint:
            provider_id, field = _DEFAULT_NATIVE_PROVIDER, root
        provider_endpoint = (
            root == "model_providers"
            and bool(provider_id)
            and field in {*_PROVIDER_API_ENDPOINT_FIELDS, "model_catalog_url"}
            and (field != "base_url" or provider_id != _DEFAULT_NATIVE_PROVIDER)
        )
        endpoint = _config_value(value)
        if (
            (top_level_endpoint or provider_endpoint)
            and native_configs
            and isinstance(endpoint, str)
            and all(
                (
                    provider_id in locked_endpoints
                    or provider_id == _effective_native_provider_id(config)
                )
                and endpoint == _native_endpoint(config, provider_id, field)
                for config in native_configs
            )
        ):
            normalize = (
                _catalog_endpoint_origin if field == "model_catalog_url" else normalize_origin
            )
            try:
                normalize(endpoint)
            except InvalidInputError:
                pass
            else:
                continue
        raise InvalidInputError(
            "caller config override cannot modify provider endpoint", code="endpoint_lock_violation"
        )


def _locked_endpoint_override(
    config: dict[str, object],
    provider: ProviderRoute,
    *,
    managed_layers: tuple[dict[str, object], ...] = (),
) -> str | None:
    providers = config.get("model_providers")
    route = providers.get(provider.id) if isinstance(providers, dict) else None
    builtin_openai = provider.id == _DEFAULT_NATIVE_PROVIDER
    if (
        builtin_openai
        and isinstance(providers, dict)
        and provider.id in providers
        and not _valid_model_providers_policy(
            {provider.id: route}, is_requirements=False, ordinary_config=True
        )
    ):
        raise InvalidInputError(
            "native Codex config redefines the built-in OpenAI provider",
            code="endpoint_lock_violation",
        )

    has_base_url = isinstance(route, dict) and "base_url" in route
    api_endpoints = []
    catalog_endpoints = []
    if isinstance(route, dict):
        api_endpoints.extend(route[key] for key in _PROVIDER_API_ENDPOINT_FIELDS if key in route)
        if "model_catalog_url" in route:
            catalog_endpoints.append(route["model_catalog_url"])
    if builtin_openai and "openai_base_url" in config:
        api_endpoints.append(config["openai_base_url"])
    try:
        endpoints_allowed = all(
            isinstance(endpoint, str) and normalize_origin(endpoint) in provider.allowed_origins
            for endpoint in api_endpoints
        ) and all(
            isinstance(endpoint, str)
            and _catalog_endpoint_origin(endpoint) in provider.allowed_origins
            for endpoint in catalog_endpoints
        )
    except InvalidInputError:
        endpoints_allowed = False
    if not endpoints_allowed:
        raise InvalidInputError(
            "native Codex provider endpoint violates allowed_origins",
            code="endpoint_lock_violation",
        )

    if (
        not builtin_openai
        and not has_base_url
        and any(
            isinstance(definitions := layer.get("model_providers"), dict)
            and provider.id in definitions
            for layer in managed_layers[-2:]
        )
    ):
        # A custom requirements provider replaces even the projected API endpoint override.
        raise InvalidInputError(
            "cannot establish verified managed Codex endpoint origin",
            code="endpoint_lock_violation",
        )
    if provider.base_url is None and (has_base_url or builtin_openai and api_endpoints):
        return None
    base_url = provider.base_url
    if base_url is None and builtin_openai:
        base_url = _DEFAULT_OPENAI_BASE_URL
    try:
        if base_url is not None and normalize_origin(base_url) in provider.allowed_origins:
            return base_url
    except InvalidInputError:
        pass
    raise InvalidInputError(
        "cannot establish verified native Codex endpoint origin", code="endpoint_lock_violation"
    )


def _default_codex_home(env: dict[str, str]) -> str:
    return os.path.join(env.get("HOME") or os.path.expanduser("~"), ".codex")


def _codex_home_override(
    env: dict[str, str], config: LoadedConfig | None, instance: HostInstance | None
) -> str | None:
    if instance is not None:
        return instance.root_dir
    machine = config.machine_config if config is not None else None
    host = machine.hosts.get(HostId.CODEX) if machine is not None else None
    if host is not None and host.codex_home is not None:
        return host.codex_home
    return env.get("CODEX_HOME")


def _codex_startup_env_updates(codex_home: str | None) -> dict[str, str]:
    return {"CODEX_HOME": codex_home} if codex_home is not None else {}


def _directories_overlap(first: str, second: str) -> bool:
    first_path = Path(realpath_preserving_io(first))
    second_path = Path(realpath_preserving_io(second))
    if first_path.is_relative_to(second_path) or second_path.is_relative_to(first_path):
        return True
    try:
        return os.path.samefile(first, second)
    except FileNotFoundError:
        return False
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        raise


def _non_public_codex_plugin_refs(config: LoadedConfig) -> set[str]:
    return {
        ref
        for plugin in config.plugins.values()
        if plugin.host is HostId.CODEX and plugin.visibility is not Visibility.PUBLIC
        for ref in (plugin.native_ref, plugin.native_ref.partition("@")[0])
    }


def _mcp_url_identity(value: object) -> tuple[str, str] | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = urlsplit(value)
        origin = normalize_origin(f"{parsed.scheme}://{parsed.netloc}", origin_only=True)
    except (InvalidInputError, ValueError):
        return None
    # Normalize URL dot segments without folding distinct slash-separated routes.
    segments = parsed.path.removeprefix("/").split("/")
    path: list[str] = []
    for index, segment in enumerate(segments):
        dots = re.sub(r"%2e", ".", segment, flags=re.I)
        if dots in (".", ".."):
            if dots == ".." and path:
                path.pop()
            if index == len(segments) - 1:
                path.append("")
        else:
            path.append(segment)
    return origin, "/" + "/".join(path)


def _mcp_command_paths(root: str, command: str) -> set[str]:
    path = os.path.join(root, command)
    try:
        return {os.path.normpath(path), realpath_preserving_io(path)}
    except (OSError, ValueError) as exc:
        reraise_if_io_error(exc)
        raise ConflictOrDeniedError(
            "native Codex MCP command cannot be verified", code="surface_suppression_unverified"
        ) from None


def _check_surface_excluded_mcps(
    config: Mapping[str, object],
    excluded: tuple[McpResource, ...],
    loaded_config: LoadedConfig | None,
    cwd: str,
) -> None:
    if not excluded:
        return
    ids = {item.id for item in excluded}
    commands = {item.command for item in excluded if item.command is not None}
    command_paths = {
        path
        for item in excluded
        if item.command is not None
        for path in _mcp_command_paths(item.asset_root or cwd, item.command)
    }
    urls = {
        identity
        for item in excluded
        if loaded_config is not None
        and (provider := loaded_config.providers.get(item.endpoint_ref)) is not None
        and (identity := _mcp_url_identity(provider.base_url)) is not None
    }
    profiles = config.get("profiles")
    tables = (
        (config, *(profile for profile in profiles.values() if isinstance(profile, dict)))
        if isinstance(profiles, dict)
        else (config,)
    )
    for table in tables:
        servers = table.get("mcp_servers")
        if not isinstance(servers, dict):
            continue
        for name, server in servers.items():
            if not isinstance(server, dict) or server.get("enabled") is False:
                continue
            command = server.get("command")
            command_cwd = server.get("cwd")
            root = os.path.join(cwd, command_cwd) if isinstance(command_cwd, str) else cwd
            same_command = isinstance(command, str) and (
                command in commands
                or (
                    command_paths
                    and "/" in command
                    and not command_paths.isdisjoint(_mcp_command_paths(root, command))
                )
            )
            if (
                name in ids
                or (urls and _mcp_url_identity(server.get("url")) in urls)
                or same_command
            ):
                raise ConflictOrDeniedError(
                    "native Codex config can enable a surface-excluded MCP server",
                    code="surface_suppression_unverified",
                )


def _surface_exclusions(
    resolution: EffectiveResolution,
) -> tuple[tuple[McpResource, ...], set[str]]:
    excluded = {
        decision.scope for decision in resolution.surface_decisions if decision.action == "excluded"
    }
    return (
        tuple(item for item in resolution.mcps_disabled if f"mcp:{item.id}" in excluded),
        {
            item.native_ref
            for item in resolution.plugins_disabled
            if f"plugin:{item.id}" in excluded
        },
    )


def _check_surface_excluded_plugins(
    layers: Sequence[Mapping[str, object]], suppressed: set[str]
) -> None:
    if not suppressed:
        return
    for layer in layers:
        plugins = layer.get("plugins")
        if isinstance(plugins, dict) and any(
            isinstance(spec := plugins.get(ref), dict)
            and (spec.get("enabled") is True or spec.get("auto_provision") is True)
            for ref in suppressed
        ):
            raise ConflictOrDeniedError(
                "Codex managed policy can re-enable a surface-excluded plugin",
                code="surface_suppression_unverified",
            )


def _validate_public_codex_home(
    codex_home: str,
    cwd: str,
    loaded_config: LoadedConfig,
    env: dict[str, str],
    resolution: EffectiveResolution,
) -> tuple[tuple[dict[str, object], tuple[ProviderRoute, ...], tuple[dict[str, object], ...]], ...]:
    ambient = env.get("CODEX_HOME") or _default_codex_home(env)
    denied_roots = denied_private_instance_roots(
        loaded_config.instances.values(), authorized_instance=resolution.instance
    )
    _check_system_policy_root(denied_roots)
    machine = loaded_config.machine_config
    host = machine.hosts.get(HostId.CODEX) if machine is not None else None
    private_roots = set(denied_private_instance_roots(loaded_config.instances.values()))
    private_roots.add(ambient)
    if host is not None and host.codex_home is not None:
        private_roots.add(host.codex_home)
    try:
        overlaps = any(
            _directories_overlap(codex_home, os.path.join(cwd, root)) for root in private_roots
        )
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        raise ConflictOrDeniedError(
            "Codex public discovery root could not be verified", code="codex_public_root_unverified"
        ) from None
    except ValueError:
        raise ConflictOrDeniedError(
            "Codex public discovery root could not be verified", code="codex_public_root_unverified"
        ) from None
    if overlaps:
        raise ConflictOrDeniedError(
            "Codex public discovery root overlaps a private Codex directory",
            code="codex_public_root_overlap",
        )
    guard_native_roots((os.path.join(cwd, ambient), codex_home), env)

    try:
        system_config, public_config = _read_base_codex_config(
            codex_home, denied_roots=denied_roots
        )
        if _has_split_enterprise_mcp((system_config, public_config)):
            raise ConflictOrDeniedError(
                "native Codex enterprise MCP server spans multiple config layers",
                code="native_default_denied",
            )
        config = _merge_codex_config(system_config, public_config)
    except PathError as exc:
        if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
            raise
        raise ConflictOrDeniedError(
            "Codex public discovery config could not be verified",
            code="codex_public_config_unverified",
        ) from None
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        raise ConflictOrDeniedError(
            "Codex public discovery config could not be verified",
            code="codex_public_config_unverified",
        ) from None
    except (ValueError, RecursionError):
        raise ConflictOrDeniedError(
            "Codex public discovery config could not be verified",
            code="codex_public_config_unverified",
        ) from None
    private_plugins = _non_public_codex_plugin_refs(loaded_config)
    try:
        managed_layers = _load_managed_policy_layers(
            codex_home, base_layers=(system_config, public_config), denied_roots=denied_roots
        )
        views = tuple(
            (_merge_managed_policy(config, layers), layers)
            for layers in _managed_policy_views(managed_layers)
        )
    except (ConflictOrDeniedError, RecursionError) as exc:
        if isinstance(exc, ConflictOrDeniedError) and exc.code == "private_instance_denied":
            raise
        raise ConflictOrDeniedError(
            "public Codex managed policy could not be verified",
            code="reused_daemon_requires_public",
        ) from None
    projected_provider = resolution.provider.id if resolution.provider is not None else None
    base_provider = _effective_native_provider_id({"model_provider": projected_provider} | config)
    if system_config:
        _check_public_config(
            system_config,
            loaded_config,
            resolution,
            private_plugins,
            effective_provider=_effective_native_provider_id(
                {"model_provider": base_provider} | system_config
            ),
        )
    _check_public_config(
        config, loaded_config, resolution, private_plugins, effective_provider=base_provider
    )
    private_env_vars = _non_public_env_vars(loaded_config)
    if private_env_vars and any(
        _references_env(layer, private_env_vars) for layer in managed_layers
    ):
        raise ConflictOrDeniedError(
            "public Codex managed policy references a non-public environment variable",
            code="reused_daemon_requires_public",
        )

    native_defaults = []
    for effective, layers in views:
        has_managed_policy = any(layers)
        requirements = _enforced_requirements(layers)
        effective_provider = (
            _effective_native_provider_id({"model_provider": projected_provider} | effective)
            if has_managed_policy
            else base_provider
        )
        selectors = [effective_provider] if projected_provider is None else []
        if has_managed_policy:
            inherited_provider = effective_provider
            if projected_provider is not None and not any(
                "model_provider" in layer for layer in layers
            ):
                inherited_provider = projected_provider
            for layer in layers:
                layer_provider = (
                    _effective_native_provider_id(layer)
                    if "model_provider" in layer
                    else inherited_provider
                )
                layer_requirements = (
                    (layer,) if any(layer is required for required in requirements) else ()
                )
                _check_public_config(
                    layer,
                    loaded_config,
                    resolution,
                    private_plugins,
                    effective_provider=layer_provider,
                    requirements=layer_requirements,
                    scope_error_code="reused_daemon_requires_public",
                )
                if "model_provider" in layer:
                    selectors.append(layer_provider)
            _check_public_config(
                effective,
                loaded_config,
                resolution,
                private_plugins,
                effective_provider=effective_provider,
                requirements=requirements,
                scope_error_code="reused_daemon_requires_public",
            )
        _check_public_plugin_dirs(codex_home, effective, private_plugins)
        native_defaults.append(
            (effective, _matching_native_providers(loaded_config, *selectors), layers)
        )
    return tuple(native_defaults)


def _check_codex_provider_host(route: ProviderRoute) -> None:
    if route.hosts and HostId.CODEX not in route.hosts:
        raise MissingBindingError(
            "provider does not support target host", code="host_provider_mismatch"
        )


def _check_public_defaults(
    provider_id: str, model_id: str | None, loaded_config: LoadedConfig
) -> None:
    route = loaded_config.providers.get(provider_id)
    if route is not None and route.visibility is not Visibility.PUBLIC:
        raise ConflictOrDeniedError(
            "public Codex config defaults to a non-public provider",
            code="reused_daemon_requires_public",
        )
    if route is not None:
        _check_codex_provider_host(route)
    if model_id is not None and any(
        model.visibility is not Visibility.PUBLIC
        and model.provider == provider_id
        and model_id in (model.id, model.remote_id)
        for model in loaded_config.models.values()
    ):
        raise ConflictOrDeniedError(
            "public Codex config defaults to a non-public model",
            code="reused_daemon_requires_public",
        )


def _matching_native_providers(
    loaded_config: LoadedConfig, *effective_provider_ids: str
) -> tuple[ProviderRoute, ...]:
    return tuple(
        loaded_config.providers[provider_id]
        for provider_id in dict.fromkeys(effective_provider_ids)
        if provider_id in loaded_config.providers
    )


def _native_models(
    model: object, *, requirements: Sequence[Mapping[str, object]] = ()
) -> tuple[str | None, ...]:
    default = model if isinstance(model, str) else None
    # The pinned TUI reads the new-thread model from requirements.
    for layer in reversed(requirements):
        models = layer.get("models")
        new_thread = models.get("new_thread") if isinstance(models, dict) else None
        thread_model = new_thread.get("model") if isinstance(new_thread, dict) else None
        if isinstance(thread_model, str):
            if thread_model != default:
                return default, thread_model
            break
    return (default,)


def _non_public_env_vars(config: LoadedConfig) -> frozenset[str]:
    return frozenset(
        item.env_var
        for item in (*config.providers.values(), *config.mcp_env.values())
        if item.visibility is not Visibility.PUBLIC and item.env_var
    )


def _references_env(value: object, names: frozenset[str]) -> bool:
    pending = [value]
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            pending.extend(value)
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
        elif isinstance(value, str) and any(
            match.group() in names for match in _ENV_NAME.finditer(value)
        ):
            return True
    return False


def _is_public_endpoint(url: object, private_origins: set[str], *, catalog: bool = False) -> bool:
    normalize = _catalog_endpoint_origin if catalog else normalize_origin
    try:
        return isinstance(url, str) and normalize(url) not in private_origins
    except InvalidInputError:
        return False


def _check_public_config(
    config: dict[str, object],
    loaded_config: LoadedConfig,
    resolution: EffectiveResolution,
    private_plugins: set[str],
    *,
    effective_provider: str,
    requirements: Sequence[Mapping[str, object]] = (),
    scope_error_code: str = "codex_public_config_not_public",
) -> None:
    profiles = config.get("profiles", {})
    if (
        "profile" in config
        or not isinstance(profiles, dict)
        or any(not isinstance(profile, dict) for profile in profiles.values())
    ):
        raise ConflictOrDeniedError(
            "Codex public discovery config contains settings outside public scope",
            code=scope_error_code,
        )
    projects = config.get("projects", {})
    if (
        not isinstance(projects, dict)
        or any(_project_trust_level(project) != "untrusted" for project in projects.values())
        or any("projects" in profile for profile in profiles.values())
    ):
        raise ConflictOrDeniedError(
            "Codex public discovery config trusts external project layers",
            code=scope_error_code,
        )

    private_routes = [
        provider
        for provider in loaded_config.providers.values()
        if provider.visibility is not Visibility.PUBLIC
    ]
    private_providers = {route.id for route in private_routes}
    private_origins = {
        normalize_origin(url)
        for route in private_routes
        for url in (route.base_url, *route.allowed_origins)
        if url is not None
    }
    private_env_vars = _non_public_env_vars(loaded_config)
    projected_provider = resolution.provider.id if resolution.provider is not None else None
    for table in (config, *profiles.values()):
        table_provider = (
            _effective_native_provider_id(table)
            if table is not config and "model_provider" in table
            else effective_provider
        )
        for model in _native_models(
            table.get("model", config.get("model")),
            requirements=requirements if table is config else (),
        ):
            _check_public_defaults(table_provider, model, loaded_config)
        if resolution.model is not None and table_provider != projected_provider:
            _check_public_defaults(
                table_provider, resolution.remote_model_id or resolution.model.id, loaded_config
            )
        native_providers = table.get("model_providers")
        providers = native_providers if isinstance(native_providers, dict) else {}
        plugins = table.get("plugins")
        mcp_servers = table.get("mcp_servers")
        if (
            (
                "openai_base_url" in table
                and not _is_public_endpoint(table["openai_base_url"], private_origins)
            )
            or not private_providers.isdisjoint(providers)
            or any(
                not isinstance(route, dict)
                or any(
                    key in route and not _is_public_endpoint(route[key], private_origins)
                    for key in _PROVIDER_API_ENDPOINT_FIELDS
                )
                or (
                    "model_catalog_url" in route
                    and not _is_public_endpoint(
                        route["model_catalog_url"], private_origins, catalog=True
                    )
                )
                or (
                    isinstance(gateway := route.get("gateway_oauth"), dict)
                    and any(
                        key in gateway and not _is_public_endpoint(gateway[key], private_origins)
                        for key in (*_OAUTH_ENDPOINT_FIELDS, "authorize_url", "issuer")
                    )
                )
                or (private_env_vars and _references_env(route, private_env_vars))
                for route in providers.values()
            )
            or (isinstance(plugins, dict) and not private_plugins.isdisjoint(plugins))
            or (private_env_vars and _references_env(mcp_servers, private_env_vars))
        ):
            raise ConflictOrDeniedError(
                "Codex public discovery config contains settings outside public scope",
                code=scope_error_code,
            )

    if projected_provider is not None and (resolution.model is None or requirements):
        for model in _native_models(
            config.get("model") if resolution.model is None else None, requirements=requirements
        ):
            _check_public_defaults(projected_provider, model, loaded_config)


def _manifest_lists_private_plugin(dir_fd: int, filename: str, private_plugins: set[str]) -> bool:
    data, _ = safe_read_bytes_at(dir_fd, filename)
    manifest = json.loads(data.decode("utf-8"), parse_constant=_reject_catalog_constant)
    if not isinstance(manifest, dict):
        raise ValueError("expected a plugin or marketplace manifest")
    plugins = [manifest] if filename == "plugin.json" else manifest.get("plugins", [])
    if not isinstance(plugins, list):
        raise ValueError("expected a marketplace plugin list")
    return any(
        isinstance(plugin, dict)
        and isinstance(name := plugin.get("name"), str)
        and name in private_plugins
        for plugin in plugins
    )


def _check_public_plugin_dirs(
    codex_home: str, config: dict[str, object], private_plugins: set[str]
) -> None:
    directories = list(_DISCOVERY_DIRS)
    marketplaces = config.get("marketplaces")
    visited: set[tuple[str, ...]] = set()
    try:
        if isinstance(marketplaces, dict):
            for marketplace in marketplaces.values():
                if isinstance(marketplace, dict) and marketplace.get("source_type") == "local":
                    source = marketplace.get("source")
                    if not isinstance(source, str):
                        raise ValueError("expected a local marketplace source")
                    with suppress(UnicodeEncodeError):
                        source = path_from_utf8_surrogateescape(source)
                    relative = Path(source).relative_to(codex_home)
                    if ".." in relative.parts:
                        raise ValueError("marketplace source escapes the public Codex home")
                    if relative.parts:
                        directories.append(relative.parts)

        while directories:
            parts = directories.pop()
            if parts in visited:
                continue
            visited.add(parts)
            try:
                with _directory_fd(codex_home, parts) as fd, os.scandir(fd) as entries:
                    for entry in entries:
                        if entry.is_symlink() or is_protected_segment(entry.name):
                            raise PathError("unsafe plugin discovery path")
                        if entry.name == ".git":
                            continue
                        directory = entry.is_dir(follow_symlinks=False)
                        if (
                            directory
                            and path_to_utf8_surrogateescape(entry.name) in private_plugins
                        ) or (
                            private_plugins
                            and entry.name in _PLUGIN_MANIFESTS
                            and _manifest_lists_private_plugin(fd, entry.name, private_plugins)
                        ):
                            raise ConflictOrDeniedError(
                                "Codex public discovery root contains a non-public plugin",
                                code="codex_public_config_not_public",
                            )
                        if directory:
                            directories.append((*parts, entry.name))
            except FileNotFoundError:
                continue
    except PathError as exc:
        if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
            raise
        raise ConflictOrDeniedError(
            "Codex public plugin discovery could not be verified",
            code="codex_public_config_unverified",
        ) from None
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        raise ConflictOrDeniedError(
            "Codex public plugin discovery could not be verified",
            code="codex_public_config_unverified",
        ) from None
    except (ValueError, RecursionError):
        raise ConflictOrDeniedError(
            "Codex public plugin discovery could not be verified",
            code="codex_public_config_unverified",
        ) from None


def _toml_str(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def codex_mcp_fields(mcp: Mapping[str, object]) -> dict[str, object]:
    """Translate an authorized MCP input into reference-only Codex settings."""
    credential = mcp["credential_env_var"]
    if mcp["transport"] == McpTransport.STDIO:
        fields = {"command": mcp["command"], "args": mcp["args"]}
        if credential is not None:
            fields["env_vars"] = [credential]
    else:
        fields = {"url": mcp["base_url"]}
        if credential is not None:
            fields["bearer_token_env_var"] = credential
    return fields


def _render_codex_resources(
    generation_root: str, items: tuple[ResourceRenderInput, ...]
) -> ResourceRenderPlan:
    from sheba.tomledit import _format_inline_value, _format_key

    native = []
    servers = []
    rules = []
    for entry in sorted(items, key=lambda entry: (entry.item.kind, entry.item.id)):
        item = entry.item
        if item.kind is ResourceKind.SKILL:
            native.extend(
                replace(
                    output,
                    relative_path=(
                        f"native/skills/{item.id}/" + output.relative_path.split("/", 2)[2]
                    ),
                )
                for output in entry.files
            )
        elif item.kind is ResourceKind.RULE:
            rules.extend(entry.files)
        else:
            assert entry.mcp is not None
            fields = codex_mcp_fields(entry.mcp)
            section = f"[mcp_servers.{_format_key(item.id)}]\n"
            section += "".join(
                f"{name} = {_format_inline_value(value)}\n" for name, value in fields.items()
            )
            servers.append((item.item_key, section))

    if servers:
        native.append(
            ResourceRenderOutput(
                "native/config.toml",
                "\n".join(section for _, section in servers).encode("utf-8"),
                tuple(key for key, _ in servers),
            )
        )
    native_home = os.path.join(generation_root, "native")
    args = (
        "-c",
        f"sqlite_home={_toml_str(native_home)}",
        "-c",
        f'{_MCP_OAUTH_STORE_KEY}="disabled"',
        "-c",
        f"log_dir={_toml_str(os.path.join(native_home, 'log'))}",
    )
    if rules:
        rule_path = "native/rules/AGENTS.md"
        native.append(
            ResourceRenderOutput(
                rule_path,
                b"\n\n".join(rule.content for rule in rules),
                tuple(rule.contributors[0] for rule in rules),
            )
        )
        args += (
            "-c",
            f"model_instructions_file={_toml_str(str(Path(generation_root) / rule_path))}",
        )
    return ResourceRenderPlan(
        item_outputs=tuple(output for item in items for output in item.files),
        native_outputs=tuple(native),
        args=args,
        env_updates={
            "CODEX_HOME": native_home,
            "CODEX_SQLITE_HOME": native_home,
            "TMPDIR": native_home,
        },
    )


def _endpoint_config_overrides(
    endpoints: dict[str, str], registration: tuple[str, dict[str, object]] | None
) -> list[str]:
    overrides = []
    custom = {
        provider_id: url
        for provider_id, url in endpoints.items()
        if provider_id != _DEFAULT_NATIVE_PROVIDER
    }
    if _DEFAULT_NATIVE_PROVIDER in endpoints:
        overrides.append(f"openai_base_url={_toml_str(endpoints[_DEFAULT_NATIVE_PROVIDER])}")
    if registration is not None or any("." in provider_id for provider_id in custom):
        # One table preserves dotted IDs and every projected endpoint in the CLI layer.
        definitions: dict[str, dict[str, object]] = {
            provider_id: {"base_url": url} for provider_id, url in custom.items()
        }
        if registration is not None:
            provider_id, entry = registration
            definitions[provider_id] = entry
        entries = []
        for provider_id, definition in definitions.items():
            fields = ", ".join(
                f"{key}={json.dumps(value, ensure_ascii=False)}"
                for key, value in definition.items()
            )
            entries.append(f"{_toml_str(provider_id)}={{{fields}}}")
        overrides.append("model_providers={" + ", ".join(entries) + "}")
    else:
        overrides.extend(
            f"model_providers.{provider_id}.base_url={_toml_str(url)}"
            for provider_id, url in custom.items()
        )
    return overrides


def _codex_project_roots(
    directory: Path, native_config: Mapping[str, object]
) -> tuple[Path, Path, Path]:
    worktree = resolve_worktree_identity(directory)
    worktree_root = Path(worktree.worktree_root) if worktree is not None else directory
    project_root = worktree_root
    if "project_root_markers" in native_config:
        markers = native_config["project_root_markers"]
        if not isinstance(markers, list) or any(not isinstance(mark, str) for mark in markers):
            raise ValueError("expected a list of project root markers")

        def _marker_path(base: Path, mark: str) -> Path:
            with suppress(UnicodeEncodeError):
                mark = path_from_utf8_surrogateescape(mark)
            return base / mark

        project_root = next(
            (
                path
                for path in (directory, *directory.parents)
                if any(path_exists_preserving_io(_marker_path(path, mark)) for mark in markers)
            ),
            directory,
        )

    repo_root = worktree_root
    if worktree is not None and worktree.is_linked_worktree and worktree.reverse_gitdir_valid:
        repo_root = Path(worktree.common_dir_realpath).parent
    return project_root, repo_root, worktree_root


def _resolve_native_trust(
    cwd: str, config_layers: Sequence[tuple[Mapping[str, object], str]]
) -> tuple[str, str | None]:
    def _trust_at(path: Path) -> tuple[str, str | None]:
        verdict = _native_trust_verdict(effective_projects, path)
        if verdict != "unverified":
            for config, source in reversed(config_layers):
                if _native_trust_verdict(config.get("projects"), path) == verdict:
                    return verdict, source
        return "unverified", None

    try:
        effective_config = _merge_codex_config({}, *(config for config, _ in config_layers))
        effective_projects = effective_config.get("projects")
        if not isinstance(effective_projects, dict) or not effective_projects:
            return "unverified", None
        directory = Path(realpath_preserving_io(cwd))
        verdict, source = _trust_at(directory)
        if verdict != "unverified":
            return verdict, source
        project_root, repo_root, _ = _codex_project_roots(directory, effective_config)
    except PathError as exc:
        if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
            raise
        return "unverified", None
    except OSError as exc:
        if is_io_oserror(exc):
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        return "unverified", None
    except (InvalidInputError, ValueError, RecursionError):
        return "unverified", None
    verdict, source = _trust_at(project_root)
    if verdict == "unverified" and repo_root != project_root:
        return _trust_at(repo_root)
    return verdict, source


def _trusted_project_codex_configs(
    cwd: str,
    native_config: dict[str, object],
    *,
    denied_roots: Sequence[str] = (),
    read_configs: bool = True,
) -> list[tuple[dict[str, object], Path, Path, str]]:
    """Check project directories for denied roots and optionally read trusted layers."""
    projects = native_config.get("projects")
    has_trusted_project = isinstance(projects, dict) and any(
        _project_trust_level(project) == "trusted" for project in projects.values()
    )
    if not denied_roots and not has_trusted_project:
        return []

    directory = Path(realpath_preserving_io(cwd))
    project_root, repo_root, worktree_root = _codex_project_roots(directory, native_config)
    project_paths = [
        path
        for path in reversed((directory, *directory.parents))
        if path.is_relative_to(project_root)
    ]
    if denied_roots and any(
        path_uses_denied_instance_root((path / ".codex",), denied_roots, check_overlap=True)
        for path in project_paths
    ):
        raise ConflictOrDeniedError(
            "native project layer overlaps an unauthorized private instance",
            code="private_instance_denied",
        )
    if not has_trusted_project or not read_configs:
        return []

    root_trust = _native_trust_verdict(projects, project_root)
    if root_trust == "unverified":
        root_trust = _native_trust_verdict(projects, repo_root)

    configs = []
    for path in project_paths:
        trust = _native_trust_verdict(projects, path)
        if trust == "trusted" or (trust == "unverified" and root_trust == "trusted"):
            relpath = (path.relative_to(project_root) / _PROJECT_CONFIG_PATH).as_posix()
            config = _read_optional_toml(str(project_root), relpath)
            if config:
                config_dir = (project_root / relpath).parent
                # Configured root markers can locate layers above the verified worktree.
                startup_root = config_dir
                if path.is_relative_to(worktree_root):
                    startup_root = path
                    if root_trust == "trusted" and project_root.is_relative_to(worktree_root):
                        startup_root = project_root
                configs.append((config, config_dir, startup_root, redact_secret_path(relpath)))
    return configs


def _merge_codex_config(
    base: Mapping[str, object], *overlays: Mapping[str, object]
) -> dict[str, object]:
    merged = dict(base)
    for overlay in overlays:
        for key, value in overlay.items():
            original = merged.get(key)
            merged[key] = (
                _merge_codex_config(original, value)
                if isinstance(original, dict) and isinstance(value, dict)
                else value
            )
    return merged


def _merge_managed_policy(
    config: dict[str, object], layers: tuple[dict[str, object], ...]
) -> dict[str, object]:
    if not layers:
        return config
    *legacy, system_requirements, home_requirements = layers
    requirements = _merge_codex_config(system_requirements, home_requirements)
    merged = _merge_codex_config(config, *legacy, requirements)
    if isinstance(required_providers := requirements.get("model_providers"), dict):
        # Required providers are whole definitions applied after regular config merging.
        configured = merged.get("model_providers")
        merged["model_providers"] = (configured if isinstance(configured, dict) else {}) | (
            required_providers
        )
    return merged


def _active_native_defaults(
    codex_home: str,
    cwd: str,
    base_layers: tuple[dict[str, object], dict[str, object]],
    native_profile: str | None,
    managed_layers: tuple[dict[str, object], ...] = (),
    *,
    overrides: dict[str, object] | None = None,
    denied_roots: Sequence[str] = (),
    readiness_env: Mapping[str, str] | None = None,
    read_home_profiles: bool = True,
) -> tuple[tuple[dict[str, object], ...], bool]:
    """Return native default views and whether the primary config is unverifiable."""
    base_layers = tuple(map(_normalize_native_startup_layer, base_layers))
    config = _merge_codex_config(*base_layers)
    legacy_managed = _merge_codex_config({}, *managed_layers[:-2])
    managed = _merge_codex_config(legacy_managed, *managed_layers[-2:])
    profile = (
        native_profile
        if native_profile is not None
        else managed.get("profile", config.get("profile"))
    )
    profile_config = {}
    if profile is not None:
        if not isinstance(profile, str) or not _V2_PROFILE_NAME.fullmatch(profile):
            raise ValueError("invalid native Codex profile name")
        if read_home_profiles:
            profile_config = _normalize_native_startup_layer(
                _read_optional_toml(codex_home, f"{profile}.config.toml")
            )

    user_config = _merge_codex_config(config, profile_config)
    project_layers = [
        (_normalize_native_startup_layer(layer), directory, root)
        for layer, directory, root, _ in _trusted_project_codex_configs(
            cwd, _merge_codex_config(user_config, managed), denied_roots=denied_roots
        )
    ]
    merged = _merge_codex_config(user_config, *(layer for layer, _, _ in project_layers))
    candidates = (merged,)
    if any(_IGNORED_PROJECT_DEFAULTS & layer.keys() for layer, _, _ in project_layers):
        # Prefer the route from the view Codex loads and retain the trusted project
        # declarations for authorization.
        native = user_config | {
            key: value for key, value in merged.items() if key not in _IGNORED_PROJECT_DEFAULTS
        }
        candidates = (native, merged)

    overrides = overrides or {}
    active = []
    for candidate in candidates:
        active.append(_merge_managed_policy(candidate | overrides, managed_layers))
        profiles = candidate.get("profiles")
        legacy = profiles.get(profile) if isinstance(profiles, dict) else None
        if isinstance(legacy, dict):
            # Legacy profile settings are still subject to authorization.
            legacy_view = _merge_codex_config(candidate, legacy)
            active.append(_merge_managed_policy(legacy_view | overrides, managed_layers))
    provider_id = _effective_native_provider_id(active[0])
    providers = active[0].get("model_providers")
    # The pinned host cannot start a thread with an explicitly blank model.
    model = active[0].get("model")
    # Codex type-checks merged config and resolves the provider after applying requirements.
    system_dir, home_dir = Path(_SYSTEM_POLICY_DIR), Path(codex_home)
    startup_layers = (
        (base_layers[0], system_dir, system_dir),
        (base_layers[1], home_dir, home_dir),
        (profile_config, home_dir, home_dir),
        *(
            (
                {
                    key: value
                    for key, value in layer.items()
                    if key not in _IGNORED_PROJECT_DEFAULTS
                },
                directory,
                root,
            )
            for layer, directory, root in project_layers
        ),
        (overrides, Path(cwd), None),
        *(
            (_normalize_native_startup_layer(layer), directory, directory)
            for layer, directory in zip(managed_layers[:-2], (system_dir, home_dir), strict=False)
        ),
    )
    config_unverified = (
        (isinstance(model, str) and not model.strip(RUST_TRIM_CHARS))
        or not _valid_native_startup_settings(tuple(layer for layer, _, _ in startup_layers))
        or not _valid_native_enterprise_registration(
            (
                *reversed(managed_layers[:-2]),
                base_layers[0],
                overrides,
                profile_config,
                base_layers[1],
            )
        )
        or (
            "model_providers" in active[0]
            and not _valid_model_providers_policy(
                providers, is_requirements=False, ordinary_config=True
            )
        )
        or not provider_id
        or (
            readiness_env is not None
            and not _native_registry_lacks(active[0], provider_id)
            and not _valid_native_startup_files(startup_layers, readiness_env, denied_roots)
        )
    )
    return tuple(active), config_unverified


def _forwarded_profile_overlays(
    codex_home: str,
    config: dict[str, object],
    native_profile: str,
    *,
    read_home_profiles: bool = True,
) -> tuple[dict[str, object], ...]:
    overlay: dict[str, object] = {}
    if read_home_profiles and _V2_PROFILE_NAME.fullmatch(native_profile):
        overlay = _read_optional_toml(codex_home, f"{native_profile}.config.toml")
    profiles = config.get("profiles")
    legacy = profiles.get(native_profile) if isinstance(profiles, dict) else None
    if isinstance(legacy, dict):
        return overlay, _merge_codex_config(overlay, legacy)
    return (overlay,)


def _native_default_overrides(resolution: EffectiveResolution) -> dict[str, object]:
    overrides: dict[str, object] = {}
    if resolution.provider is not None:
        overrides["model_provider"] = resolution.provider.id
    if resolution.model is not None:
        overrides["model"] = resolution.remote_model_id or resolution.model.id
    return overrides


def _authorize_forwarded_profile(
    codex_home: str,
    config: dict[str, object],
    native_profile: str,
    overrides: dict[str, object],
    loaded_config: LoadedConfig,
    resolution: EffectiveResolution,
    *,
    read_home_profiles: bool = True,
) -> bool:
    uses_grant = False
    for overlay in _forwarded_profile_overlays(
        codex_home, config, native_profile, read_home_profiles=read_home_profiles
    ):
        overlay_model = overlay.get("model")
        selects_provider = "model_provider" in overlay
        if selects_provider or isinstance(overlay_model, str):
            effective_res = replace(
                resolution,
                provider=None if selects_provider else resolution.provider,
                model=None,
            )
            native_provider = _effective_native_provider_id(config | overrides | overlay)
            native_model = overlay_model if isinstance(overlay_model, str) else None
            authorize_native_defaults(
                loaded_config,
                effective_res,
                native_provider=native_provider,
                native_model=native_model,
            )
            uses_grant |= native_defaults_require_grant(
                loaded_config,
                effective_res,
                native_provider=native_provider,
                native_model=native_model,
            )
    return uses_grant


def _authorize_native_candidate(
    effective: dict[str, object],
    loaded_config: LoadedConfig,
    resolution: EffectiveResolution,
    *,
    model_override: object,
    requirements: Sequence[Mapping[str, object]],
) -> bool:
    provider = resolution.provider
    effective_provider = _effective_native_provider_id(effective)
    same_provider = provider is not None and effective_provider == provider.id
    if (route := loaded_config.providers.get(effective_provider)) is not None:
        _check_codex_provider_host(route)
    uses_grant = False
    for native_model in _native_models(effective.get("model"), requirements=requirements):
        effective_res = replace(
            resolution,
            provider=provider if same_provider else None,
            model=resolution.model if same_provider and native_model == model_override else None,
        )
        authorize_native_defaults(
            loaded_config,
            effective_res,
            native_provider=effective_provider,
            native_model=native_model,
        )
        uses_grant |= native_defaults_require_grant(
            loaded_config,
            effective_res,
            native_provider=effective_provider,
            native_model=native_model,
        )
    return uses_grant


def _check_native_defaults(
    codex_home: str,
    base_layers: tuple[dict[str, object], dict[str, object]],
    loaded_config: LoadedConfig | None,
    resolution: EffectiveResolution,
    native_profile: str | None,
    managed_layers: tuple[dict[str, object], ...],
    *,
    overrides: dict[str, object],
    denied_roots: Sequence[str] = (),
    read_home_profiles: bool = True,
) -> tuple[tuple[dict[str, object], ...], tuple[ProviderRoute, ...], bool]:
    candidates, _ = _active_native_defaults(
        codex_home,
        resolution.effective_cwd,
        base_layers,
        native_profile,
        managed_layers,
        overrides=overrides,
        denied_roots=denied_roots,
        read_home_profiles=read_home_profiles,
    )
    if loaded_config is None:
        return candidates, (), False

    uses_grant = False
    if native_profile is not None:
        uses_grant |= _authorize_forwarded_profile(
            codex_home,
            _merge_codex_config(*base_layers),
            native_profile,
            overrides,
            loaded_config,
            resolution,
            read_home_profiles=read_home_profiles,
        )
    provider_ids = tuple(map(_effective_native_provider_id, candidates))
    views = tuple(zip(candidates, provider_ids, strict=True))
    requirements = _enforced_requirements(managed_layers)
    for effective in reversed(candidates):
        uses_grant |= _authorize_native_candidate(
            effective,
            loaded_config,
            resolution,
            model_override=overrides.get("model"),
            requirements=requirements,
        )
    for effective, effective_provider in views[1:]:
        route = loaded_config.providers.get(effective_provider)
        if route is not None and route.allowed_origins:
            _locked_endpoint_override(effective, route, managed_layers=managed_layers)
    return candidates, _matching_native_providers(loaded_config, *provider_ids), uses_grant


def _pointer_part(key: str) -> str:
    return key.replace("~", "~0").replace("/", "~1")


def _native_auth_pointers(
    config: dict[str, object], *, declared_mcp_env_vars: frozenset[str] = frozenset()
) -> set[str]:
    pointers = {f"/{key}" for key in _AUTH_KEYS} | {"/http_headers/Authorization"}
    pending = [("", config)]
    while pending:
        parent, table = pending.pop()
        pointers.update(f"{parent}/{key}" for key in _AUTH_KEYS & table.keys())
        headers = table.get("http_headers")
        if isinstance(headers, dict):
            pointers.update(
                f"{parent}/http_headers/{_pointer_part(key)}"
                for key in headers
                if key.lower() in AUTH_HEADERS
            )
        oauth = table.get("oauth")
        if isinstance(oauth, dict) and "client_secret" in oauth:
            pointers.add(f"{parent}/oauth/client_secret")
        for section in ("model_providers", "mcp_servers", "profiles"):
            entries = table.get(section)
            if isinstance(entries, dict):
                for name, entry in entries.items():
                    if not isinstance(entry, dict):
                        continue
                    pointer = f"{parent}/{section}/{_pointer_part(name)}"
                    pending.append((pointer, entry))
                    if section == "mcp_servers" and isinstance(env := entry.get("env"), dict):
                        pointers.update(
                            f"{pointer}/env/{_pointer_part(key)}"
                            for key in env
                            if key in declared_mcp_env_vars or key.lower() in _AUTH_KEYS
                        )
    return pointers


@dataclass(frozen=True)
class _ParsedCodexArgs(ParsedHostArgs):
    displays_metadata: bool = False
    added_directories: tuple[str, ...] = ()
    caller_overrides: tuple[tuple[str, str], ...] = ()


class CodexAdapter(HostAdapter):
    host_id = HostId.CODEX
    binary_name = "codex"

    def prepare_import_observations(
        self,
        env: dict[str, str],
        machine_config: MachineConfig | None,
        global_config: GlobalConfig | None = None,
    ) -> object:
        from sheba.hosts.import_config import (
            ImportProposalBuilder,
            first_auth_header,
            import_table,
            prepare_import_host,
        )
        from sheba.jsonedit import json_pointer_get

        def collect(
            builder: ImportProposalBuilder, documents: dict[str, dict[str, object]]
        ) -> None:
            config = documents["config.toml"]
            native_providers = import_table(config.get("model_providers"))
            servers = config.get("mcp_servers")
            builder.collect_credentials(
                json_pointer_get(config, pointer)[1] for pointer in _native_auth_pointers(config)
            )
            builder.collect_mcp_credentials(servers)
            for raw in native_providers.values():
                route = import_table(raw)
                builder.collect_endpoint_credentials(route.get("base_url"))
                builder.collect_query_param_credentials(route.get("query_params"))

        def extract(
            builder: ImportProposalBuilder, documents: dict[str, dict[str, object]]
        ) -> None:
            config = documents["config.toml"]
            native_providers = import_table(config.get("model_providers"))
            servers = config.get("mcp_servers")
            providers = {}
            auth_fields = _AUTH_KEYS | {
                "auth",
                "aws",
                "credential_file",
                "env_http_headers",
                "gateway_oauth",
                "http_headers",
                "oauth",
            }
            profile_name = config.get("profile")
            profile = (
                import_table(import_table(config.get("profiles")).get(profile_name))
                if isinstance(profile_name, str)
                else {}
            )
            inherited = config | profile
            unverified_auth = (
                bool((auth_fields | {"env_key"}) & inherited.keys())
                or inherited.get("requires_openai_auth", False) is not False
            )
            for name, route in builder.entries(native_providers, "model_providers"):
                field = f"model_providers.{name}"
                if "env_key" in route and (
                    unverified_auth
                    or auth_fields & route.keys()
                    or route.get("requires_openai_auth", False) is not False
                ):
                    builder.diagnostic(field, "native_auth_unverified")
                    continue
                inline_key = next((key for key in sorted(_AUTH_KEYS) if key in route), None)
                credential = builder.credential(
                    field + "." + (inline_key or "credential"),
                    inline=(
                        route[inline_key]
                        if inline_key is not None
                        else first_auth_header(route.get("http_headers"))
                    ),
                    env_name=route.get("env_key"),
                )
                providers[name] = builder.provider(
                    name,
                    field,
                    url=route.get("base_url"),
                    credential=credential,
                    verified_env=(
                        set(route)
                        <= {"name", "base_url", "env_key", "wire_api", "requires_openai_auth"}
                        and route.get("wire_api", "responses") == "responses"
                        and credential is not None
                        and credential == route.get("env_key")
                    ),
                    protocol="codex-native"
                    if route.get("requires_openai_auth") is True
                    else "openai-compatible",
                    auth_kind="oauth" if route.get("requires_openai_auth") is True else "none",
                )

            selected = config.get("model_provider", "openai")
            if selected == "openai" and selected not in native_providers and "model" in config:
                providers[selected] = builder.provider(
                    selected, "model_provider", protocol="codex-native", auth_kind="oauth"
                )
            provider = providers.get(selected) if isinstance(selected, str) else None
            effort = config.get("model_reasoning_effort")
            native = (
                {"reasoning_effort": effort}
                if isinstance(effort, str) and effort in VALID_CODEX_REASONING_EFFORTS
                else None
            )
            builder.model(config.get("model"), provider, "model", default=True, native=native)
            for name, spec in builder.entries(servers, "mcp_servers"):
                builder.mcp(name, f"mcp_servers.{name}", spec, url=spec.get("url"))
            for ref, plugin in sorted(import_table(config.get("plugins")).items()):
                enabled = import_table(plugin).get("enabled")
                if type(enabled) is bool and _CODEX_PLUGIN_REF.fullmatch(ref):
                    builder.plugin(ref, enabled, "plugins")

        return prepare_import_host(
            self.host_id,
            env,
            machine_config,
            global_config,
            files={"config.toml": parse_native_toml},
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
                discovery_tree_read_only={},
                version_resource_capabilities={
                    (_PINNED_VERSION, mode): {
                        ResourceKind.SKILL: CapabilityState.PASSED,
                        ResourceKind.RULE: CapabilityState.PASSED,
                    }
                    for mode in HOST_ENTRY_MODES[self.host_id]
                },
                version_mcp_transport_capabilities={
                    (_PINNED_VERSION, mode, transport): CapabilityState.PASSED
                    for mode in HOST_ENTRY_MODES[self.host_id]
                    for transport in McpTransport
                },
                subcommand_matrix={
                    "": "requires_no_daemon",
                    "app-server": "spawned_reused_daemon",
                    "app-server daemon": "fail_closed_unverified",
                    "app-server proxy": "fail_closed_unverified",
                    "remote-control": "fail_closed_unverified",
                    "exec-server": "fail_closed_unverified",
                    "exec": "fail_closed_unverified",
                    "review": "fail_closed_unverified",
                },
                launch_projection_state=CapabilityState.PASSED,
                plugin_toggle_state=CapabilityState.PASSED,
                config_observe_state=CapabilityState.PASSED,
                write_targets={
                    _CONFIG_PATH: WriteTargetAdmission(
                        _CONFIG_PATH,
                        TargetPurpose.SHARED_HOST_CONFIG,
                        CapabilityState.UNVERIFIED,
                        CapabilityState.UNVERIFIED,
                    )
                },
            )
        )

    def managed_fields(self, target_relpath: str) -> tuple[ManagedFieldSpec, ...]:
        return _MANAGED_FIELDS if target_relpath == _CONFIG_PATH else ()

    def validate_resource_args(self, parsed_args: ParsedHostArgs) -> None:
        if isinstance(parsed_args, _ParsedCodexArgs) and (
            parsed_args.added_directories
            or any(
                field in _RESOURCE_DISCOVERY_KEYS
                for key, value in parsed_args.caller_overrides
                for field, _ in _discovery_override_fields(key, value)
            )
        ):
            raise ConflictOrDeniedError(
                "caller Codex discovery overrides conflict with resource isolation",
                code="resource_discovery_override",
            )

    def _guard_caller_paths(
        self,
        parsed: _ParsedCodexArgs,
        env: dict[str, str],
        native_home: str,
        denied_roots: Sequence[str],
    ) -> None:
        cwd = Path(parsed.effective_cwd)
        home = env.get("HOME") or os.path.expanduser("~")
        paths = [cwd / directory for directory in parsed.added_directories]
        paths.extend(
            Path(home) / name[2:] for name in parsed.added_directories if name.startswith("~/")
        )
        for key, value in parsed.caller_overrides:
            for field, config_value in _discovery_override_fields(key, value):
                if field in {
                    "instructions",
                    "developer_instructions",
                    *_PROJECTED_STATE_KEYS,
                    _MCP_OAUTH_STORE_KEY,
                }:
                    continue  # Literal prompt text or state redirection, not discovery.
                bases = (
                    (cwd, *cwd.parents)
                    if field == "project_doc_fallback_filenames"
                    else (cwd, Path(native_home))
                )
                for ref in _discovery_path_values(config_value):
                    paths.extend(base / ref for base in bases)
                    if ref.startswith("~/"):
                        paths.append(Path(home) / ref[2:])
        guard_native_roots_before_private_denial(paths, env, denied_roots)
        if path_uses_denied_instance_root(paths, denied_roots, check_overlap=True):
            raise ConflictOrDeniedError(
                "caller Codex path overlaps an unauthorized private instance",
                code="private_instance_denied",
            )

    def plan_resource_projection(
        self,
        parsed_args: ParsedHostArgs,
        resolution: EffectiveResolution,
        generation_root: str,
        items: tuple[ResourceRenderInput, ...],
    ) -> ResourceRenderPlan:
        self.validate_resource_args(parsed_args)
        return _render_codex_resources(generation_root, items)

    def render_retained_projection(
        self,
        generation: ProjectionGeneration,
        generation_root: str,
        retained_items: tuple[ResourceRenderInput, ...],
    ) -> ResourceRenderPlan:
        if generation.host_writable_native:
            raise ConflictOrDeniedError(
                "writable Codex discovery cannot be narrowed",
                code="resource_projection_unverified",
            )
        return _render_codex_resources(generation_root, retained_items)

    def native_auth_fields(
        self,
        target_relpath: str,
        *,
        native_config: dict[str, object] | None = None,
        declared_mcp_env_vars: frozenset[str] = frozenset(),
    ) -> tuple[NativeAuthFieldSpec, ...]:
        """Declare credential leaves, expanding provider and server IDs from parsed TOML."""
        if target_relpath != _CONFIG_PATH:
            return ()
        return tuple(
            NativeAuthFieldSpec(target_relpath, pointer)
            for pointer in sorted(
                _native_auth_pointers(
                    native_config or {}, declared_mcp_env_vars=declared_mcp_env_vars
                )
            )
        )

    def observe_native_write_version(
        self,
        cwd: str,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        *,
        authorized_instance: HostInstance | None = None,
        scrubbed_vars: frozenset[str] = frozenset(),
    ) -> NativeObservation:
        status, version, blockers = _observe_binary(
            cwd,
            env,
            loaded_config.machine_config if loaded_config is not None else None,
            authorized_instance=authorized_instance,
            scrubbed_vars=scrubbed_vars,
        )
        return NativeObservation(
            host_binary_status=status, host_binary_version=version, blockers=blockers
        )

    def native_config_root(
        self,
        cwd: str,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        *,
        authorized_instance: HostInstance | None = None,
    ) -> str:
        """Select the native config root for descriptor-relative, read-only access."""
        codex_home = _codex_home_override(env, loaded_config, authorized_instance)
        default_home = _default_codex_home(env)
        root = os.path.join(cwd, codex_home or default_home)
        ambient = os.path.join(cwd, env.get("CODEX_HOME") or default_home)
        denied_roots = (
            denied_private_instance_roots(
                loaded_config.instances.values(), authorized_instance=authorized_instance
            )
            if loaded_config is not None
            else ()
        )
        guard_native_roots_before_private_denial((ambient, root), env, denied_roots)
        if denied_roots and path_uses_denied_instance_root(
            (ambient, root), denied_roots, check_overlap=True
        ):
            raise ConflictOrDeniedError(
                "ambient native root belongs to an unauthorized private instance",
                code="private_instance_denied",
            )
        return root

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
        """Verify active native config layers and their effective catalog routes."""
        if parsed is not None and (resolution.public_only or parsed.codex_exec):
            try:
                projection = self.build_launch_projection(
                    parsed,
                    resolution,
                    env,
                    loaded_config,
                    self.binary_name,
                    isolated_home=bool(
                        resolution.skills_enabled
                        or resolution.mcps_enabled
                        or resolution.rules_enabled
                    ),
                )
            except (ConflictOrDeniedError, InvalidInputError, MissingBindingError) as exc:
                if exc.code == "projected_root_reuse_denied":
                    raise
                return NativeReadiness(blockers=(exc.code,))
            return NativeReadiness(
                providers=projection.effective_providers,
                startup_env_updates=tuple(projection.env_updates.items()),
                extra_scrub_vars=projection.extra_scrub_vars,
            )
        model = resolution.model
        compat = model.native.get(self.host_id) if model is not None else None
        native_profile = (
            compat.native_profile if isinstance(compat, CodexModelNativeCompat) else None
        )
        if native_profile is not None and (
            not isinstance(native_profile, str)
            or not CODEX_NATIVE_PROFILE_RE.fullmatch(native_profile)
        ):
            return NativeReadiness(blockers=("native_config_unverified",))

        instances = loaded_config.instances.values() if loaded_config is not None else ()
        denied_roots = denied_private_instance_roots(
            instances, authorized_instance=resolution.instance
        )
        try:
            codex_home = self.native_config_root(
                cwd, env, loaded_config, authorized_instance=resolution.instance
            )
            system_config, user_config = _read_base_codex_config(
                codex_home, denied_roots=denied_roots
            )
            config_blockers = (
                ("native_config_unverified",)
                if _has_split_enterprise_mcp((system_config, user_config))
                else ()
            )
            config = _merge_codex_config(system_config, user_config)
        except ConflictOrDeniedError as exc:
            if exc.code == "projected_root_reuse_denied":
                raise
            return NativeReadiness(blockers=(exc.code,))
        except (PathError, ValueError, RecursionError, OSError) as exc:
            reraise_if_io_error(exc)
            return NativeReadiness(blockers=("native_config_unverified",))
        try:
            policy_views = _managed_policy_views(
                _load_managed_policy_layers(
                    codex_home, base_layers=(system_config, user_config), denied_roots=denied_roots
                )
            )
        except (ConflictOrDeniedError, RecursionError) as exc:
            if isinstance(exc, ConflictOrDeniedError) and exc.code == "private_instance_denied":
                return NativeReadiness(blockers=(exc.code,))
            if "profile" in config:
                config_blockers = ("native_config_unverified",)
            return NativeReadiness(blockers=(*config_blockers, "native_policy_unverified"))
        if config_blockers:
            return NativeReadiness(blockers=config_blockers)

        startup_updates = _codex_startup_env_updates(
            _codex_home_override(env, loaded_config, resolution.instance)
        )
        startup_env = env | startup_updates
        for key in resolution.env_vars_to_scrub:
            startup_env.pop(key, None)
        startup_env["SHEBA_SHIM_DEPTH"] = "1"

        overrides = _native_default_overrides(resolution)
        if isinstance(compat, CodexModelNativeCompat) and compat.reasoning_effort:
            overrides["model_reasoning_effort"] = compat.reasoning_effort
        views = []
        excluded_mcps, excluded_plugins = _surface_exclusions(resolution)
        try:
            for layers in policy_views:
                candidates, config_unverified = _active_native_defaults(
                    codex_home,
                    cwd,
                    (system_config, user_config),
                    native_profile,
                    layers,
                    overrides=overrides,
                    denied_roots=denied_roots,
                    readiness_env=startup_env if layers is policy_views[-1] else None,
                )
                for candidate in (*candidates, *layers):
                    _check_surface_excluded_mcps(candidate, excluded_mcps, loaded_config, cwd)
                _check_surface_excluded_plugins(layers, excluded_plugins)
                views.append((candidates, layers))
        except ConflictOrDeniedError as exc:
            return NativeReadiness(blockers=(exc.code,))
        except (PathError, ValueError, RecursionError, OSError) as exc:
            reraise_if_io_error(exc)
            return NativeReadiness(blockers=("native_config_unverified",))
        # The last policy view contains the layers loaded by the pinned native host.
        # Codex checks the legacy table collision in the main user config before merging.
        legacy_profiles = user_config.get("profiles")
        if isinstance(legacy_profiles, dict) and native_profile in legacy_profiles:
            config_unverified = True
        pinned_config = views[-1][0][0]
        native_provider_id = _effective_native_provider_id(pinned_config)
        blockers = set()
        if _native_registry_lacks(pinned_config, native_provider_id):
            # Package metadata establishes the registry rules without running Codex.
            if (
                not config_unverified
                and loaded_config is not None
                and native_provider_id in loaded_config.providers
                and _observe_binary(
                    cwd,
                    env,
                    loaded_config.machine_config,
                    authorized_instance=resolution.instance,
                    scrubbed_vars=resolution.env_vars_to_scrub,
                )[1]
                in self.capability().accepted_launch_versions
            ):
                blockers.add("missing_provider_binding")
            else:
                config_unverified = True
        if config_unverified:
            blockers.add("native_config_unverified")

        env_bindings: dict[str, bool] = {}
        definitions = pinned_config.get("model_providers")
        native_route = (
            definitions.get(native_provider_id) if isinstance(definitions, dict) else None
        )
        # The pinned view can select a different binding than Sheba's declared defaults.
        native_authorized = not config_unverified
        if native_authorized and isinstance(native_route, dict) and loaded_config is not None:
            try:
                _authorize_native_candidate(
                    pinned_config,
                    loaded_config,
                    resolution,
                    model_override=overrides.get("model"),
                    requirements=_enforced_requirements(views[-1][1]),
                )
            except (ConflictOrDeniedError, InvalidInputError, MissingBindingError) as exc:
                blockers.add(exc.code)
                native_authorized = False
        if native_authorized and isinstance(native_route, dict):
            if "env_key" in native_route:
                env_key = native_route["env_key"]
                if _valid_native_env_var_name(env_key):
                    # Codex checks an explicit env_key before other credential sources.
                    env_bindings[env_key] = True
                else:
                    blockers.add("native_config_unverified")
            if isinstance(headers := native_route.get("env_http_headers"), dict):
                for env_var in headers.values():
                    if _valid_native_env_var_name(env_var):
                        env_bindings.setdefault(env_var, False)
        native_env_vars = tuple(env_bindings.items())
        if loaded_config is None:
            return NativeReadiness(
                blockers=tuple(sorted(blockers)),
                native_env_vars=native_env_vars,
                startup_env_updates=tuple(startup_updates.items()),
            )

        explicit_providers = (resolution.provider,) if resolution.provider is not None else ()
        if native_profile is not None:
            try:
                _authorize_forwarded_profile(
                    codex_home, config, native_profile, overrides, loaded_config, resolution
                )
            except (ConflictOrDeniedError, InvalidInputError, MissingBindingError) as exc:
                blockers.add(exc.code)
            except (PathError, ValueError, RecursionError, OSError) as exc:
                reraise_if_io_error(exc)
                return NativeReadiness(blockers=("native_config_unverified",))

        matched = {route.id: route for route in explicit_providers}
        for candidates, layers in views:
            requirements = _enforced_requirements(layers)
            provider_ids = tuple(map(_effective_native_provider_id, candidates))
            routes = _matching_native_providers(loaded_config, *provider_ids)
            primary_routes = tuple(dict.fromkeys((*explicit_providers, *routes)))
            # Launch locks every selected route against its primary view and verifies alternate
            # project views against the route each selects.
            endpoint_views = ((candidates[0], primary_routes),) + tuple(
                (alternate, _matching_native_providers(loaded_config, provider_id))
                for alternate, provider_id in zip(candidates[1:], provider_ids[1:], strict=True)
            )
            for native_config, view_routes in endpoint_views:
                try:
                    _authorize_native_candidate(
                        native_config,
                        loaded_config,
                        resolution,
                        model_override=overrides.get("model"),
                        requirements=requirements,
                    )
                except (ConflictOrDeniedError, InvalidInputError, MissingBindingError) as exc:
                    blockers.add(exc.code)
                else:
                    provider_id = _effective_native_provider_id(native_config)
                    if route := loaded_config.providers.get(provider_id):
                        matched[provider_id] = route
                for route in view_routes:
                    if not route.allowed_origins:
                        continue
                    try:
                        _locked_endpoint_override(native_config, route, managed_layers=layers)
                    except InvalidInputError:
                        blockers.add("endpoint_lock_violation")
                    except (PathError, ValueError, RecursionError, OSError) as exc:
                        reraise_if_io_error(exc)
                        blockers.add("native_config_unverified")
        providers = tuple(
            route for route in matched.values() if not route.hosts or self.host_id in route.hosts
        )
        if len(providers) != len(matched):
            blockers.add("host_provider_mismatch")
        return NativeReadiness(
            providers=providers,
            blockers=tuple(sorted(blockers)),
            native_env_vars=native_env_vars,
            provider_env_keys=tuple(
                (provider_id, key)
                for provider_id, definition in definitions.items()
                if provider_id in loaded_config.providers
                and isinstance(definition, dict)
                and _valid_native_env_var_name(key := definition.get("env_key"))
            )
            if not config_unverified and isinstance(definitions, dict)
            else (),
            startup_env_updates=tuple(startup_updates.items()),
        )

    def observe_launch_readonly(
        self,
        cwd: str,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        resolution: EffectiveResolution,
    ) -> NativeObservation:
        context = resolution.surface_context
        if (
            not resolution.public_only
            and context is not None
            and context.entry_mode == "standalone"
        ):
            return self.observe_readonly(
                cwd,
                env,
                loaded_config,
                authorized_instance=resolution.instance,
                scrubbed_vars=resolution.env_vars_to_scrub,
            )
        status, version, blockers = _observe_binary(
            cwd,
            env,
            loaded_config.machine_config if loaded_config is not None else None,
            authorized_instance=resolution.instance,
            scrubbed_vars=resolution.env_vars_to_scrub,
        )
        return NativeObservation(
            host_binary_status=status, host_binary_version=version, blockers=blockers
        )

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
        instances = loaded_config.instances.values() if loaded_config is not None else ()
        denied_roots = denied_private_instance_roots(
            instances, authorized_instance=authorized_instance
        )
        try:
            codex_home = self.native_config_root(
                cwd, env, loaded_config, authorized_instance=authorized_instance
            )
            _check_system_policy_root(denied_roots)
        except ConflictOrDeniedError as exc:
            if exc.code == "projected_root_reuse_denied":
                raise
            # The Codex installation and policy files can also live under the denied root.
            return NativeObservation(
                host_binary_status="unverified",
                observed_target_unreadable=True,
                blockers=(exc.code,),
            )
        machine_config = loaded_config.machine_config if loaded_config else None
        binary_status, binary_version, binary_blockers = _observe_binary(
            cwd,
            env,
            machine_config,
            authorized_instance=authorized_instance,
            scrubbed_vars=scrubbed_vars,
        )
        user_config: dict[str, object] = {}
        target_info = None
        target_unreadable = False
        status = self.capability().config_observe_state
        blockers: tuple[str, ...] = ()
        try:
            user_config, target_info = _read_toml(codex_home, _CONFIG_PATH)
        except FileNotFoundError:
            pass
        except (PathError, OSError) as exc:
            reraise_if_io_error(exc)
            target_unreadable = True
            status = CapabilityState.FAILED
            blockers = (f"{_CONFIG_SOURCE} could not be read safely",)
        except (ValueError, RecursionError):
            target_unreadable = True
            status = CapabilityState.FAILED
            blockers = (f"{_CONFIG_SOURCE} could not be parsed as TOML",)

        try:
            system_config = _read_optional_toml(_SYSTEM_POLICY_DIR, _CONFIG_PATH)
        except (PathError, ValueError, RecursionError, OSError) as exc:
            reraise_if_io_error(exc)
            system_config = {}
            status = CapabilityState.FAILED
            blockers += (f"{_SYSTEM_CONFIG_SOURCE} could not be verified safely",)

        try:
            policy_status, policy_source, managed_configs, selection_shadowed = (
                _observe_managed_policy(
                    codex_home,
                    base_layers=(system_config, user_config) if not blockers else (),
                    denied_roots=denied_roots,
                )
            )
        except ConflictOrDeniedError as exc:
            return NativeObservation(
                host_binary_status="unverified",
                observed_target_unreadable=True,
                blockers=(exc.code,),
            )
        selection_layers = [(system_config, _SYSTEM_CONFIG_SOURCE), (user_config, _CONFIG_SOURCE)]
        trust_verdict, trust_source = ("unverified", None)
        if not blockers and policy_status != "unverified":
            trust_layers = (*selection_layers, *managed_configs)
            trust_verdict, trust_source = _resolve_native_trust(cwd, trust_layers)
            try:
                trust_config = _merge_codex_config({}, *(layer for layer, _ in trust_layers))
                project_configs = _trusted_project_codex_configs(
                    cwd, trust_config, denied_roots=denied_roots
                )
            except ConflictOrDeniedError as exc:
                status = CapabilityState.FAILED
                blockers += (exc.code,)
            except PathError as exc:
                if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                    raise
                status = CapabilityState.FAILED
                blockers = (f"{_PROJECT_CONFIG_PATH} could not be verified safely",)
            except OSError as exc:
                if is_io_oserror(exc):
                    raise PathError(
                        "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
                    ) from None
                status = CapabilityState.FAILED
                blockers = (f"{_PROJECT_CONFIG_PATH} could not be verified safely",)
            except (InvalidInputError, ValueError, RecursionError):
                status = CapabilityState.FAILED
                blockers = (f"{_PROJECT_CONFIG_PATH} could not be verified safely",)
            else:
                # Codex accepts a project model and strips the project's provider selection.
                selection_layers.extend(
                    ({"model": layer["model"]}, label)
                    for layer, _, _, label in project_configs
                    if "model" in layer
                )
        provider = model = source = None
        if not blockers:
            selection = {}
            selection_source = None
            for layer, label in (*selection_layers, *managed_configs):
                for key in _NATIVE_SELECTION_KEYS:
                    if key in layer:
                        selection[key] = layer[key]
                        selection_source = label
            if policy_status == "unverified":
                status = CapabilityState.UNVERIFIED
            elif _has_invalid_native_selection(selection):
                status = CapabilityState.FAILED
                blockers += ("native_config_unverified",)
            elif selection_shadowed:
                status = CapabilityState.UNVERIFIED
            else:
                provider = _sanitize_native_label(selection.get("model_provider"))
                model = _sanitize_native_label(selection.get("model"))
                source = selection_source
        return NativeObservation(
            provider=provider,
            model=model,
            source=source,
            config_observe_status=status,
            affected_instances=(os.path.abspath(codex_home),),
            host_binary_status=binary_status,
            host_binary_version=binary_version,
            native_trust_verdict=trust_verdict,
            native_trust_source=trust_source,
            host_managed_policy_status=policy_status,
            host_managed_policy_source=policy_source,
            observed_managed_fields={
                field.pointer: user_config[key]
                for field in _MANAGED_FIELDS
                if (key := field.pointer[1:]) in user_config
            },
            observed_target_relpath=_CONFIG_PATH if target_info is not None else None,
            observed_target_dev=target_info.st_dev if target_info is not None else None,
            observed_target_ino=target_info.st_ino if target_info is not None else None,
            observed_target_unreadable=target_unreadable,
            blockers=(*blockers, *binary_blockers),
        )

    def parse_args(self, host_args: list[str], default_cwd: str) -> ParsedHostArgs:
        is_probe = len(host_args) == 1 and host_args[0] in ("--version", "-V", "--help", "-h")
        selections: dict[str, str] = {}
        config_model: str | None = None
        overrides: dict[str, str] = {}
        caller_overrides: list[tuple[str, str]] = []
        added_directories: list[str] = []
        conflicting_endpoint_overrides = False
        passthrough: list[str] = []
        scope = None
        positional_count = 0
        unknown_root_subcommand = None
        options_by_scope: dict[str | None, set[str]] = {}
        deferred_value_error: InvalidInputError | None = None
        startup_error: InvalidInputError | None = None
        displays_metadata = False

        index = 0
        while index < len(host_args):
            start = index
            arg = host_args[index]
            index += 1
            if _is_positional(arg):
                child = _codex_subcommand(scope, arg)
                if child is None:
                    positional_count += 1
                    if not displays_metadata:
                        _validate_codex_positionals(scope, positional_count)
                    if scope is None and positional_count == 1 and len(arg.split(maxsplit=1)) < 2:
                        # Ambiguous single-word prompts require an explicit -- delimiter.
                        unknown_root_subcommand = arg
                elif arg == "help" and not displays_metadata:
                    _validate_codex_help_target(scope, host_args[index:])
                    scope = child
                    displays_metadata = True
                    passthrough.extend(host_args[start:])
                    break
                else:
                    scope = child
                    positional_count = 0
                passthrough.append(arg)
                continue

            if arg == "--":
                if not displays_metadata:
                    positional_count += len(host_args) - index
                    _validate_codex_positionals(scope, positional_count)
                passthrough.extend(host_args[start:])
                break
            value_options, unit_options = _SCOPED_OPTIONS.get(scope, (_VALUE_OPTIONS, {"--help"}))
            scope_options_seen = options_by_scope.setdefault(scope, set())
            option, attached = _split_option(arg)
            if option in _ISOLATION_OVERRIDE_OPTIONS:
                raise ConflictOrDeniedError(
                    f"{option} can override Codex launch isolation",
                    code="resource_discovery_override",
                )
            if option == "--full-auto" and not displays_metadata:
                raise InvalidInputError(
                    "Codex no longer accepts --full-auto", code="invalid_arguments"
                )
            # Retain the existing fail-closed classification for an explicit bare
            # backend request. Native code-mode-host belongs to app-server.
            bare_backend_request = (
                scope is None
                and start == 0
                and option == "--code-mode-host"
                and len(host_args) == (2 if attached is None else 1)
            )
            # Metadata ends Clap's syntax checks, but Sheba still resolves selectors
            # and checks the requested backend in the rest of a mixed invocation.
            takes_value = (
                option in (_VALUE_OPTIONS if displays_metadata else value_options)
                or bare_backend_request
            )
            if (
                not displays_metadata
                and not takes_value
                and option not in unit_options
                and (scope in _SCOPED_OPTIONS or option == "--version")
            ):
                raise InvalidInputError(
                    "invalid option for Codex command", code="invalid_arguments"
                )

            values = ()
            value = attached
            if takes_value:
                if value is None and index < len(host_args) and _is_positional(host_args[index]):
                    value = host_args[index]
                    index += 1
                if value is None:
                    if displays_metadata:
                        passthrough.append(arg)
                        continue
                    raise InvalidInputError(f"{option} requires a value", code="invalid_arguments")
                values = (value,)
                if (
                    option == "--image"
                    and attached is None
                    and scope not in {"exec resume", "exec fork"}
                ):
                    # Prevent stripped options from changing which tokens Codex consumes as images.
                    while index < len(host_args) and _is_positional(host_args[index]):
                        index += 1
                    values = host_args[start + 1 : index]

            error = None
            if attached is not None and option in unit_options:
                error = f"{option} does not take a value"
            elif (
                (takes_value or option in unit_options)
                and option in scope_options_seen
                and option not in _REPEATABLE_OPTIONS
            ):
                error = f"{option} cannot be used multiple times"
            elif (
                scope in _SCOPED_OPTIONS
                and any(not _valid_cli_option_value(scope, option, item) for item in values)
                or (displays_metadata and option == "--model" and not _nonblank_policy_text(value))
            ):
                error = f"{option} has an invalid value"
            if error is not None:
                if displays_metadata:
                    passthrough.extend(host_args[start:index])
                    continue
                invalid = InvalidInputError(error, code="invalid_arguments")
                if not (
                    takes_value
                    and attached is None
                    and index < len(host_args)
                    and _codex_subcommand(scope, host_args[index]) is not None
                ):
                    raise invalid
                # Clap parses a child command before finalizing a parent option
                # with a separate value. Help in the child can still win.
                deferred_value_error = deferred_value_error or invalid
                passthrough.extend(host_args[start:index])
                continue

            scope_options_seen.add(option)
            if option in _HELP_VERSION_OPTIONS and option in unit_options:
                displays_metadata = True
            if not takes_value:
                passthrough.append(arg)
                continue

            # Codex validates startup values after Clap handles help and version.
            if option in _FEATURE_VALUE_OPTIONS and value not in _CLI_FEATURE_NAMES:
                startup_error = startup_error or InvalidInputError(
                    f"{option} requires a known Codex feature name", code="invalid_arguments"
                )
            elif option == "--remote-auth-token-env" and not _valid_native_env_var_name(value):
                startup_error = startup_error or InvalidInputError(
                    "--remote-auth-token-env requires an environment variable name",
                    code="invalid_arguments",
                )
            elif option == "--config":
                key, equals, config_value = value.partition("=")
                # Codex trims the full key, then splits on each dot literally.
                key, config_value = key.strip(RUST_TRIM_CHARS), config_value.strip(RUST_TRIM_CHARS)
                if not key or not equals:
                    startup_error = startup_error or InvalidInputError(
                        "Codex config override must use key=value"
                    )
                    passthrough.extend(host_args[start:index])
                    continue
                root = _config_root(key)
                caller_overrides.append((key, config_value))
                if root in _ENDPOINT_OVERRIDE_ROOTS and key in overrides:
                    conflicting_endpoint_overrides |= _config_value(
                        overrides[key]
                    ) != _config_value(config_value)
                if root in {"model", "model_provider"}:
                    selection = _config_value(config_value)
                    if "." in key or not isinstance(selection, str) or not selection.strip():
                        startup_error = startup_error or InvalidInputError(
                            "Codex model and provider overrides require strings"
                        )
                        passthrough.extend(host_args[start:index])
                        continue
                    overrides[key] = config_value
                    if root == "model":
                        config_model = selection
                    else:
                        selections["model_provider"] = selection
                    continue
                if root == "model_providers":
                    # Keep the final assignment in order relative to parent-table overrides.
                    overrides.pop(key, None)
                overrides[key] = config_value
                if root in _ENDPOINT_OVERRIDE_ROOTS or root == "plugins":
                    # These overrides are checked according to the subcommand and provider.
                    continue
            elif option in _MANAGED_VALUE_OPTIONS:
                selections[option] = value
                continue
            elif option == "--add-dir":
                added_directories.append(value)
            elif option == "--image" and attached is None and not displays_metadata:
                passthrough.extend(f"{arg}={image}" for image in values)
                continue
            passthrough.extend(host_args[start:index])

        seen_options = set().union(*options_by_scope.values())
        if not displays_metadata:
            if deferred_value_error is not None:
                raise deferred_value_error
            _validate_codex_requirements(scope, positional_count, options_by_scope)
            if "--remote-auth-token-env" in seen_options and "--remote" not in seen_options:
                raise InvalidInputError(
                    "--remote-auth-token-env requires --remote", code="invalid_arguments"
                )
            if startup_error is not None:
                raise startup_error
        subcommand = scope or unknown_root_subcommand

        cwd = default_cwd
        if "--cd" in selections:
            directory = selections["--cd"]
            if not directory:
                raise InvalidInputError("cwd must be an existing directory", code="invalid_cwd")
            cwd = resolve_existing_dir(os.path.join(default_cwd, directory))

        if seen_options & _UNVERIFIED_BACKEND_OPTIONS or subcommand == "":
            kind = "fail_closed_unverified"
        elif is_probe:
            kind = "probe"
        else:
            kind = self.capability().subcommand_matrix.get(
                subcommand or "", "fail_closed_unverified"
            )
        if kind == "requires_no_daemon" and conflicting_endpoint_overrides:
            raise InvalidInputError(
                "caller config endpoint overrides must agree", code="endpoint_lock_violation"
            )
        if kind != "spawned_reused_daemon" and any(
            _config_root(key) == "plugins" for key in overrides
        ):
            raise InvalidInputError(
                "caller config override cannot modify managed Codex plugins",
                code="unmanaged_plugin_override",
            )
        return _ParsedCodexArgs(
            subcommand=subcommand,
            subcommand_kind=kind,
            is_standalone_probe=is_probe,
            effective_cwd=cwd,
            cli_profile=selections.get("--profile"),
            cli_model=selections.get("--model", config_model),
            cli_provider=selections.get("model_provider"),
            cli_config_overrides=overrides,
            passthrough_args=tuple(passthrough),
            has_remote="--remote" in seen_options,
            has_code_mode_host="--code-mode-host" in seen_options,
            has_worktree="--worktree" in seen_options,
            has_no_daemon="--no-daemon" in seen_options,
            has_oss_or_local_provider=bool(seen_options & {"--oss", "--local-provider"}),
            codex_exec=scope is not None and scope.split()[0] in {"exec", "e"},
            displays_metadata=displays_metadata,
            added_directories=tuple(added_directories),
            caller_overrides=tuple(caller_overrides),
        )

    def build_launch_projection(
        self,
        parsed_args: ParsedHostArgs,
        resolution: EffectiveResolution,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        real_binary: str,
        *,
        isolated_home: bool = False,
    ) -> LaunchProjection:
        return self._build_launch_projection(
            parsed_args,
            resolution,
            env,
            loaded_config,
            real_binary,
            pin_verified=False,
            isolated_home=isolated_home,
        )

    def verify_pinned_launch_provider(
        self,
        parsed_args: ParsedHostArgs,
        resolution: EffectiveResolution,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        real_binary: str,
    ) -> None:
        if loaded_config is not None and loaded_config.providers:
            self._build_launch_projection(
                parsed_args, resolution, env, loaded_config, real_binary, pin_verified=True
            )

    def _build_launch_projection(
        self,
        parsed_args: ParsedHostArgs,
        resolution: EffectiveResolution,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        real_binary: str,
        *,
        pin_verified: bool,
        isolated_home: bool = False,
    ) -> LaunchProjection:
        provider, model, instance = resolution.provider, resolution.model, resolution.instance
        excluded_mcps, excluded_plugins = _surface_exclusions(resolution)
        uses_clone_grant = False
        compat = model.native.get(self.host_id) if model is not None else None
        native_profile = (
            compat.native_profile if isinstance(compat, CodexModelNativeCompat) else None
        )
        if native_profile is not None and (
            not isinstance(native_profile, str)
            or not CODEX_NATIVE_PROFILE_RE.fullmatch(native_profile)
        ):
            raise InvalidInputError("invalid native Codex profile name", code="invalid_profile")
        if parsed_args.has_oss_or_local_provider:
            raise InvalidInputError(
                "--oss and --local-provider are disallowed by Sheba policy",
                code="unmanaged_provider_override",
            )

        kind = parsed_args.subcommand_kind
        standalone = kind == "requires_no_daemon" and parsed_args.subcommand is None
        has_endpoint_override = standalone and any(
            _config_root(key) in _ENDPOINT_OVERRIDE_ROOTS
            for key in parsed_args.cli_config_overrides
        )
        reused = kind == "spawned_reused_daemon" and parsed_args.subcommand == "app-server"
        if isolated_home or reused:
            self.validate_resource_args(parsed_args)
        if (
            isolated_home
            and isinstance(parsed_args, _ParsedCodexArgs)
            and any(
                field in _PROJECTED_STATE_KEYS
                for key, value in parsed_args.caller_overrides
                for field, _ in _discovery_override_fields(key, value)
            )
        ):
            raise _deny_projected_state_override()
        if (
            isolated_home
            and isinstance(parsed_args, _ParsedCodexArgs)
            and any(
                field == _MCP_OAUTH_STORE_KEY
                and (key != _MCP_OAUTH_STORE_KEY or config_value != "disabled")
                for key, value in parsed_args.caller_overrides
                for field, config_value in _discovery_override_fields(key, value)
            )
        ):
            raise _deny_projected_mcp_oauth_store_override()
        if isolated_home and env.get("CODEX_SQLITE_HOME"):
            raise _deny_projected_state_override()
        if (
            not (standalone or reused)
            or parsed_args.has_remote
            or parsed_args.has_code_mode_host
            or parsed_args.has_worktree
        ):
            raise ConflictOrDeniedError(
                "Codex backend mode lacks verified isolation and is blocked by Sheba",
                code="unsupported_codex_backend",
            )

        explicit_providers = (provider,) if provider is not None else ()
        provider_overrides = {
            key: value
            for key, value in parsed_args.cli_config_overrides.items()
            if _config_root(key) == "model_providers"
        }
        native_defaults = []
        endpoint_views = []
        registry_config = None
        extra_scrub_vars: frozenset[str] = frozenset()
        if reused:
            if any(
                key not in provider_overrides and _config_root(key) not in _REUSED_CONFIG_ROOTS
                for key in parsed_args.cli_config_overrides
            ):
                raise ConflictOrDeniedError(
                    "caller Codex config override is not permitted on reused app-server",
                    code="reused_daemon_disallowed_config",
                )
            if any(
                item is not None and item.visibility is not Visibility.PUBLIC
                for item in (provider, model, instance, *resolution.plugins_enabled)
            ):
                raise ConflictOrDeniedError(
                    "reused Codex app-server permits strictly public items only",
                    code="reused_daemon_requires_public",
                )
            public_instance = (
                loaded_config.instances.get((self.host_id, "public")) if loaded_config else None
            )
            instances = loaded_config.instances.values() if loaded_config is not None else ()
            denied_roots = denied_private_instance_roots(instances, authorized_instance=instance)
            if loaded_config is not None:
                extra_scrub_vars = _non_public_env_vars(loaded_config)
            if isolated_home:
                assert loaded_config is not None
                codex_home = None
                if public_instance is None:
                    self.native_config_root(parsed_args.effective_cwd, env, loaded_config)
                # The disposable home starts without the public/ambient home config.
                _check_system_policy_root(denied_roots)
                try:
                    system_config = _read_optional_toml(_SYSTEM_POLICY_DIR, _CONFIG_PATH)
                    managed_layers = _load_managed_policy_layers(
                        None, base_layers=(system_config,), denied_roots=denied_roots
                    )
                    _check_projected_managed_state(managed_layers)
                    if extra_scrub_vars and any(
                        _references_env(layer, extra_scrub_vars) for layer in managed_layers
                    ):
                        raise ConflictOrDeniedError(
                            "public Codex managed policy references a non-public "
                            "environment variable",
                            code="reused_daemon_requires_public",
                        )
                    private_plugins = _non_public_codex_plugin_refs(loaded_config)
                    overrides = _native_default_overrides(resolution)
                    for layers in _managed_policy_views(managed_layers):
                        effective = _merge_managed_policy(system_config | overrides, layers)
                        effective_id = _effective_native_provider_id(effective)
                        _check_public_config(
                            effective,
                            loaded_config,
                            resolution,
                            private_plugins,
                            effective_provider=effective_id,
                            requirements=_enforced_requirements(layers),
                        )
                        matched = _matching_native_providers(loaded_config, effective_id)
                        native_defaults.append((effective, matched, layers))
                except (PathError, ValueError, RecursionError, OSError) as exc:
                    reraise_if_io_error(exc)
                    raise ConflictOrDeniedError(
                        "native Codex defaults could not be verified",
                        code="native_default_denied",
                    ) from None
            elif public_instance is None:
                raise ConflictOrDeniedError(
                    "reused Codex app-server requires configured [hosts.codex.public].codex_home",
                    code="missing_public_codex_home",
                )
            else:
                if public_instance.visibility is not Visibility.PUBLIC:
                    raise ConflictOrDeniedError(
                        "reused Codex app-server requires a public discovery root",
                        code="missing_public_codex_home",
                    )
                codex_home = public_instance.root_dir
                native_defaults.extend(
                    _validate_public_codex_home(
                        codex_home, parsed_args.effective_cwd, loaded_config, env, resolution
                    )
                )
            if denied_roots:
                _trusted_project_codex_configs(
                    parsed_args.effective_cwd,
                    _merge_codex_config({}, *(cfg for cfg, _, _ in native_defaults)),
                    denied_roots=denied_roots,
                    read_configs=False,
                )
        else:
            codex_home = _codex_home_override(env, loaded_config, instance)
            native_home = self.native_config_root(
                parsed_args.effective_cwd, env, loaded_config, authorized_instance=instance
            )
            instances = loaded_config.instances.values() if loaded_config is not None else ()
            denied_roots = denied_private_instance_roots(instances, authorized_instance=instance)

            if isinstance(parsed_args, _ParsedCodexArgs):
                self._guard_caller_paths(parsed_args, env, native_home, denied_roots)
            endpoint_locked = provider is not None and bool(provider.allowed_origins)
            if not endpoint_locked:
                _check_native_home(native_home)
            check_defaults = loaded_config is not None and (
                provider is None or model is None or native_profile is not None or excluded_mcps
            )
            try:
                if isolated_home:
                    _check_system_policy_root(denied_roots)
                    system_config = _read_optional_toml(_SYSTEM_POLICY_DIR, _CONFIG_PATH)
                    user_config: dict[str, object] = {}
                else:
                    system_config, user_config = _read_base_codex_config(
                        native_home, denied_roots=denied_roots
                    )
                if _has_split_enterprise_mcp((system_config, user_config)):
                    raise ConflictOrDeniedError(
                        "native Codex enterprise MCP server spans multiple config layers",
                        code="native_default_denied",
                    )
                config = _merge_codex_config(system_config, user_config)
                managed_layers = _load_managed_policy_layers(
                    None if isolated_home else native_home,
                    base_layers=(system_config, user_config),
                    denied_roots=denied_roots,
                )
                if isolated_home:
                    _check_projected_managed_state(managed_layers)
                check_defaults = check_defaults or (
                    loaded_config is not None and (bool(system_config) or any(managed_layers))
                )
                verify_defaults = check_defaults or endpoint_locked or has_endpoint_override
                changes_discovery = any(
                    _config_root(key) in {"profile", "profiles", "projects", "project_root_markers"}
                    for key in parsed_args.cli_config_overrides
                )
                if (verify_defaults or denied_roots) and changes_discovery:
                    raise ConflictOrDeniedError(
                        "caller Codex config override changes native default discovery",
                        code="native_default_denied",
                    )
                if verify_defaults:
                    overrides = _native_default_overrides(resolution)
                    if loaded_config is None and parsed_args.cli_provider is not None:
                        overrides["model_provider"] = parsed_args.cli_provider
                    for layers in _managed_policy_views(managed_layers):
                        candidates, matched, used_grant = _check_native_defaults(
                            native_home,
                            (system_config, user_config),
                            loaded_config,
                            resolution,
                            native_profile,
                            layers,
                            overrides=overrides,
                            denied_roots=denied_roots,
                            read_home_profiles=not isolated_home,
                        )
                        for candidate in candidates:
                            _check_surface_excluded_mcps(
                                candidate, excluded_mcps, loaded_config, parsed_args.effective_cwd
                            )
                        uses_clone_grant |= used_grant
                        native_defaults.append((candidates[0], matched, layers))
                        if has_endpoint_override:
                            endpoint_views.extend((candidate, layers) for candidate in candidates)
                elif denied_roots:
                    # Codex still opens project .codex layers with an explicitly projected model.
                    _trusted_project_codex_configs(
                        parsed_args.effective_cwd,
                        _merge_codex_config(config, *managed_layers),
                        denied_roots=denied_roots,
                        read_configs=False,
                    )
                if not verify_defaults and not changes_discovery and "profile" not in config:
                    registry_config = config | _native_default_overrides(resolution)
            except (PathError, ValueError, RecursionError, OSError) as exc:
                reraise_if_io_error(exc)
                if endpoint_locked and not check_defaults:
                    raise InvalidInputError(
                        "native Codex provider endpoint could not be verified",
                        code="endpoint_lock_violation",
                    ) from None
                raise ConflictOrDeniedError(
                    "native Codex defaults could not be verified",
                    code="native_default_denied",
                ) from None
        if native_defaults:
            # The last view represents the policy layers loaded by the pinned host.
            registry_config, _, layers = native_defaults[-1]
            if reused and not isolated_home:
                registry_config = _merge_managed_policy(
                    registry_config | _native_default_overrides(resolution), layers
                )

        missing_provider = None
        registration = None
        if (
            registry_config is not None
            and loaded_config is not None
            and not (isinstance(parsed_args, _ParsedCodexArgs) and parsed_args.displays_metadata)
        ):
            native_provider_id = _effective_native_provider_id(registry_config)
            route = loaded_config.providers.get(native_provider_id)
            if route is not None and _native_registry_lacks(registry_config, route.id):
                capability = self.capability()
                pinned_version = capability.pinned_version
                accepted = capability.accepted_launch_versions
                version = (
                    pinned_version
                    if pin_verified
                    else read_codex_package_version(real_binary, denied_roots=denied_roots)
                )
                if version is None or version in accepted:
                    # Project an authorized CLI registration before the runtime pin check.
                    pin_verified = pin_verified or version is not None
                    missing_provider = route
                    views = native_defaults if reused else endpoint_views
                    if provider_overrides and all(
                        _native_registry_lacks(view[0], route.id) for view in views
                    ):
                        registration = _cli_provider_registration(route, provider_overrides)
                    elif isolated_home and not provider_overrides:
                        registration = _sheba_provider_registration(route)
                    if registration is not None and reused:
                        _check_public_config(
                            {"model_providers": {route.id: registration}},
                            loaded_config,
                            resolution,
                            set(),
                            effective_provider=route.id,
                        )
        if reused and provider_overrides and registration is None:
            raise ConflictOrDeniedError(
                "caller Codex config override is not permitted on reused app-server",
                code="reused_daemon_disallowed_config",
            )

        for native_config, _, layers in native_defaults:
            for layer in (native_config, *layers):
                _check_surface_excluded_mcps(
                    layer, excluded_mcps, loaded_config, parsed_args.effective_cwd
                )
            _check_surface_excluded_plugins(layers, excluded_plugins)

        effective_routes = dict.fromkeys(explicit_providers)
        for _, routes, _ in native_defaults:
            effective_routes.update(dict.fromkeys(routes))
        effective_providers = tuple(effective_routes)
        for route in effective_providers:
            _check_codex_provider_host(route)
        effective_provider = effective_providers[0] if effective_providers else None

        locked_endpoints = {}
        for native_config, matched, layers in native_defaults:
            for route in dict.fromkeys((*explicit_providers, *matched)):
                if route.allowed_origins:
                    endpoint = _locked_endpoint_override(
                        native_config, route, managed_layers=layers
                    )
                    if endpoint is not None:
                        locked_endpoints[route.id] = endpoint
        if has_endpoint_override:
            _check_endpoint_overrides(
                {
                    key: value
                    for key, value in parsed_args.cli_config_overrides.items()
                    if registration is None or key not in provider_overrides
                },
                endpoint_views,
                locked_endpoints=locked_endpoints,
            )
        if (
            (pin_verified or isolated_home)
            and missing_provider is not None
            and registration is None
        ):
            raise MissingBindingError(
                "selected Sheba provider is missing from the native Codex registry",
                code="missing_provider_binding",
            )
        provider_id = provider.id if provider is not None else None
        model_id = (resolution.remote_model_id or model.id) if model is not None else None
        if loaded_config is None:
            provider_id = provider_id if provider_id is not None else parsed_args.cli_provider
            model_id = model_id if model_id is not None else parsed_args.cli_model

        argv = [real_binary]
        if standalone and not parsed_args.has_no_daemon:
            argv.append("--no-daemon")
        if provider_id is not None:
            argv.extend(("-c", f"model_provider={_toml_str(provider_id)}"))
        provider_registration = (
            (missing_provider.id, registration)
            if missing_provider is not None and registration is not None
            else None
        )
        for override in _endpoint_config_overrides(locked_endpoints, provider_registration):
            argv.extend(("-c", override))
        if model_id is not None:
            argv.extend(("-c", f"model={_toml_str(model_id)}"))
        if standalone and native_profile:
            argv.extend(("--profile", native_profile))
        if isinstance(compat, CodexModelNativeCompat) and compat.reasoning_effort:
            argv.extend(("-c", f"model_reasoning_effort={_toml_str(compat.reasoning_effort)}"))

        plugin_states = {
            plugin.native_ref: enabled
            for enabled, plugins in (
                (True, resolution.plugins_enabled),
                (False, resolution.plugins_disabled),
            )
            for plugin in plugins
            if plugin.host is self.host_id
            and (not reused or plugin.visibility is Visibility.PUBLIC)
        }
        if standalone:
            plugin_states.update(
                (plugin.native_ref, False)
                for plugin in unauthorized_host_plugins(loaded_config, resolution)
            )
        if resolution.public_only and loaded_config is not None:
            for ref in _non_public_codex_plugin_refs(loaded_config):
                plugin_states.pop(ref, None)
        if plugin_states:
            # Codex 0.179.0 splits dotted override keys literally. An inline table preserves
            # complete plugin IDs, and Codex merges its entries with the native plugin table.
            entries = ", ".join(
                f"{_toml_str(ref)}={{enabled={str(enabled).lower()}}}"
                for ref, enabled in plugin_states.items()
            )
            argv.extend(("-c", "plugins={" + entries + "}"))
        argv.extend(parsed_args.passthrough_args)
        return LaunchProjection(
            argv=tuple(argv),
            env_updates=_codex_startup_env_updates(codex_home),
            extra_scrub_vars=extra_scrub_vars,
            effective_cwd=parsed_args.effective_cwd,
            effective_provider=effective_provider,
            effective_providers=effective_providers,
            uses_clone_grant=uses_clone_grant,
        )

    def check_multi_instance_models(
        self,
        cwd: str,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        *,
        resolution: EffectiveResolution | None = None,
    ) -> MultiInstanceModelsCheck:
        del cwd, env, loaded_config, resolution
        return MultiInstanceModelsCheck(
            ok=False, reason="Codex native writes are unavailable", models_json_digests={}
        )

    def verify_write_window(
        self,
        cwd: str,
        target_relpath: str,
        env: dict[str, str],
        *,
        authorized_instance: HostInstance | None = None,
    ) -> bool:
        del cwd, target_relpath, env, authorized_instance
        return False


ADAPTER = CodexAdapter()
