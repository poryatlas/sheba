"""Codex launch projection and read-only observation of native configuration."""

from __future__ import annotations

import json
import os
import re
import tomllib
from collections.abc import Iterable
from pathlib import Path

from sheba.config import normalize_origin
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
from sheba.policy import check_native_default_authorized, unauthorized_host_plugins
from sheba.safeio import (
    _directory_fd,
    is_protected_segment,
    redact_secret_label,
    resolve_configured_binary,
    safe_read_bytes_at,
    safe_read_text,
)
from sheba.shim_state import read_codex_package_version
from sheba.types import (
    CapabilityState,
    CodexModelNativeCompat,
    ConflictOrDeniedError,
    EffectiveResolution,
    HostAdapterCapability,
    HostId,
    HostInstance,
    InvalidInputError,
    JsonValueType,
    LoadedConfig,
    PathError,
    ProviderRoute,
    TargetPurpose,
    Visibility,
    WriteTargetAdmission,
)

_CONFIG_PATH = "config.toml"
_CONFIG_SOURCE = "CODEX_HOME/config.toml"
_SYSTEM_POLICY_DIR = "/etc/codex"
_POLICY_KEYS = {
    "allowed_approval_policies",
    "allowed_approvals_reviewers",
    "allowed_chatgpt_workspaces",
    "allowed_login_methods",
    "allowed_permission_profiles",
    "allowed_sandbox_modes",
    "allowed_web_search_modes",
    "allow_appshots",
    "allow_browser_and_computer_use",
    "allow_login_shell",
    "allow_managed_hooks_only",
    "allow_remote_control",
    "application",
    "approval_policy",
    "approvals_reviewer",
    "apps",
    "auto_review",
    "browser_use",
    "computer_use",
    "config_server",
    "default_permissions",
    "enforce_residency",
    "experimental_network",
    "feature_requirements",
    "features",
    "forced_chatgpt_workspace_id",
    "forced_login_method",
    "hooks",
    "in_app_browser",
    "marketplaces",
    "mcp_servers",
    "model",
    "model_provider",
    "model_providers",
    "models",
    "network_proxy",
    "permissions",
    "plugins",
    "remote_sandbox_config",
    "rules",
    "sandbox_mode",
    "web_search",
}
_MANAGED_FIELDS = (
    ManagedFieldSpec("/model_provider", JsonValueType.STRING),
    ManagedFieldSpec("/model", JsonValueType.STRING),
)
_AUTH_KEYS = {"api_key", "bearer_token", "experimental_bearer_token", "openai_api_key"}
_AUTH_HEADERS = {"api-key", "authorization", "proxy-authorization", "x-api-key"}
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.+-]+)?")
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
}
_ENV_NAME = re.compile(r"\b[A-Z_][A-Z0-9_]*\b")
_SHORT_VALUE_OPTIONS = {
    "-p": "--profile",
    "-m": "--model",
    "-c": "--config",
    "-C": "--cd",
    "-i": "--image",
    "-s": "--sandbox",
    "-a": "--ask-for-approval",
}
_MANAGED_VALUE_OPTIONS = {"--profile", "--model", "--config", "--cd"}
_UNVERIFIED_BACKEND_OPTIONS = {"--remote", "--code-mode-host", "--worktree"}
_BLOCKED_VALUE_OPTIONS = {"--remote", "--code-mode-host", "--local-provider"}
# Pinned options whose values must not be mistaken for subcommand tokens.
_VALUE_OPTIONS = (
    _MANAGED_VALUE_OPTIONS
    | _BLOCKED_VALUE_OPTIONS
    | {
        "--add-dir",
        "--ask-for-approval",
        "--aws-profile",
        "--aws-region",
        "--aws-service",
        "--chatgpt-account-id",
        "--cloud-skills-snapshot",
        "--concurrent-requests",
        "--disable",
        "--enable",
        "--environment-id",
        "--image",
        "--linux-sandbox-pid-namespace",
        "--listen",
        "--name",
        "--remote-auth-token-env",
        "--remote-transport",
        "--sandbox",
        "--startup-client-info",
        "--tcp-upstream-proxy",
        "--ws-audience",
        "--ws-auth",
        "--ws-issuer",
        "--ws-max-clock-skew-seconds",
        "--ws-shared-secret-file",
        "--ws-token-file",
        "--ws-token-sha256",
    }
)


def _read_toml(root: str, relpath: str) -> tuple[dict[str, object], os.stat_result]:
    text, info = safe_read_text(root, relpath)
    return tomllib.loads(text), info


def _read_optional_toml(root: str, relpath: str) -> dict[str, object]:
    try:
        config, _ = _read_toml(root, relpath)
    except FileNotFoundError:
        return {}
    return config


def _check_native_home(codex_home: str) -> None:
    try:
        with _directory_fd(codex_home):
            pass
    except FileNotFoundError:
        return
    except (OSError, PathError, ValueError):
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


def _native_trust_verdict(projects: object, cwd: str) -> str:
    if not isinstance(projects, dict):
        return "unverified"

    canonical_cwd = os.path.realpath(cwd)
    project = projects.get(canonical_cwd)
    if not isinstance(project, dict):
        for path, candidate in projects.items():
            if (
                isinstance(candidate, dict)
                and "\0" not in path
                and os.path.realpath(path) == canonical_cwd
            ):
                project = candidate
                break

    trust_level = project.get("trust_level") if isinstance(project, dict) else None
    if not isinstance(trust_level, str) or not trust_level:
        return "unverified"
    return trust_level if trust_level in ("trusted", "untrusted") else "unknown"


def _has_policy_settings(config: dict[str, object]) -> bool:
    pending = [config[key] for key in _POLICY_KEYS & config.keys()]
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
        elif not isinstance(value, str) or value.strip():
            return True
    return False


def _observe_managed_policy(codex_home: str | None) -> tuple[str, str | None]:
    unverified = codex_home is None
    source = None
    for root, label in ((_SYSTEM_POLICY_DIR, "/etc/codex"), (codex_home, "CODEX_HOME")):
        if root is None:
            continue
        for relpath in ("requirements.toml", "managed_config.toml"):
            try:
                config = _read_optional_toml(root, relpath)
            except (PathError, ValueError, RecursionError):
                unverified = True
                continue
            if source is None and _has_policy_settings(config):
                source = f"{label}/{relpath}"
    if source is not None:
        return "enforced", source
    return ("unverified" if unverified else "none"), None


def _observe_binary(binary: str | None, path_value: str) -> tuple[str, str | None]:
    executable = resolve_configured_binary(binary, "codex", path_value)
    if executable is None:
        return "missing", None
    version = read_codex_package_version(os.path.realpath(executable))
    if not version or not _VERSION.fullmatch(version) or redact_secret_label(version) != version:
        return "unverified", None
    return "available", version


def _split_option(arg: str) -> tuple[str, str | None]:
    if arg[:2] in _SHORT_VALUE_OPTIONS:
        tail = arg[2:]
        return _SHORT_VALUE_OPTIONS[arg[:2]], tail.removeprefix("=") if tail else None
    name, equals, value = arg.partition("=")
    return ("--cd" if name == "--cwd" else name), value if equals else None


def _is_positional(arg: str) -> bool:
    return arg == "-" or not arg.startswith("-")


def _subcommand_path(positionals: list[str]) -> str | None:
    if not positionals:
        return None
    command, *nested = positionals
    if command == "app-server" and nested:
        depth = 2 if nested[0] == "daemon" else 1
        return " ".join((command, *nested[:depth]))
    if command == "exec-server" and nested and nested[0] in {"forward", "help"}:
        return f"{command} {nested[0]}"
    return command


def _config_root(key: str) -> str:
    return key.partition(".")[0].strip().strip("\"'")


def _config_value(value: str) -> object:
    # Codex falls back to a literal string when its TOML value parser fails.
    try:
        return tomllib.loads(f"value = {value}")["value"]
    except (ValueError, RecursionError):
        return value


def _check_endpoint_overrides(overrides: dict[str, str], resolution: EffectiveResolution) -> None:
    provider = resolution.provider
    for key, value in overrides.items():
        root, _, path = key.partition(".")
        root = _config_root(root)
        if root not in {"model_providers", "openai_base_url"}:
            continue
        provider_id, _, field = path.rpartition(".")
        if not (
            root == "model_providers"
            and field.strip() == "base_url"
            and provider is not None
            and provider_id.strip().strip("\"'") == provider.id
            and _config_value(value) == provider.base_url
        ):
            raise InvalidInputError(
                "caller config override cannot modify provider endpoint",
                code="endpoint_lock_violation",
            )


def _locked_endpoint_override(config: dict[str, object], provider: ProviderRoute) -> str | None:
    providers = config.get("model_providers")
    route = providers.get(provider.id) if isinstance(providers, dict) else None
    endpoints = []
    if isinstance(route, dict) and "base_url" in route:
        endpoints.append(route["base_url"])
    if provider.id == "openai" and "openai_base_url" in config:
        endpoints.append(config["openai_base_url"])
    for endpoint in endpoints:
        try:
            if isinstance(endpoint, str) and normalize_origin(endpoint) in provider.allowed_origins:
                continue
        except InvalidInputError:
            pass
        raise InvalidInputError(
            "native Codex provider endpoint violates allowed_origins",
            code="endpoint_lock_violation",
        )

    if provider.id == "openai" and isinstance(providers, dict) and provider.id in providers:
        raise InvalidInputError(
            "native Codex config redefines the built-in OpenAI provider",
            code="endpoint_lock_violation",
        )
    if provider.base_url is None and endpoints:
        return None
    try:
        if (
            provider.base_url is not None
            and normalize_origin(provider.base_url) in provider.allowed_origins
        ):
            return provider.base_url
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


def _uses_private_instance_root(instances: Iterable[HostInstance], *roots: str) -> bool:
    private_roots = [
        instance.root_dir
        for instance in instances
        if instance.host is HostId.CODEX and instance.visibility is not Visibility.PUBLIC
    ]
    if not private_roots:
        return False
    try:
        canonical = {os.path.realpath(root) for root in roots}
        return any(os.path.realpath(root) in canonical for root in private_roots)
    except (OSError, ValueError):
        return True


def _directories_overlap(first: str, second: str) -> bool:
    first_path = Path(os.path.realpath(first))
    second_path = Path(os.path.realpath(second))
    if first_path.is_relative_to(second_path) or second_path.is_relative_to(first_path):
        return True
    try:
        return os.path.samefile(first, second)
    except FileNotFoundError:
        return False


def _validate_public_codex_home(
    codex_home: str,
    cwd: str,
    loaded_config: LoadedConfig,
    env: dict[str, str],
    resolution: EffectiveResolution,
) -> dict[str, object]:
    machine = loaded_config.machine_config
    host = machine.hosts.get(HostId.CODEX) if machine is not None else None
    private_roots = {
        instance.root_dir
        for instance in loaded_config.instances.values()
        if instance.host is HostId.CODEX and instance.visibility is not Visibility.PUBLIC
    }
    private_roots.add(env.get("CODEX_HOME") or _default_codex_home(env))
    if host is not None and host.codex_home is not None:
        private_roots.add(host.codex_home)
    try:
        overlaps = any(
            _directories_overlap(codex_home, os.path.join(cwd, root)) for root in private_roots
        )
    except (OSError, ValueError):
        raise ConflictOrDeniedError(
            "Codex public discovery root could not be verified", code="codex_public_root_unverified"
        ) from None
    if overlaps:
        raise ConflictOrDeniedError(
            "Codex public discovery root overlaps a private Codex directory",
            code="codex_public_root_overlap",
        )

    try:
        config = _read_optional_toml(codex_home, _CONFIG_PATH)
    except (PathError, ValueError, RecursionError):
        raise ConflictOrDeniedError(
            "Codex public discovery config could not be verified",
            code="codex_public_config_unverified",
        ) from None
    private_plugins = {
        ref
        for plugin in loaded_config.plugins.values()
        if plugin.host is HostId.CODEX and plugin.visibility is not Visibility.PUBLIC
        for ref in (plugin.native_ref, plugin.native_ref.partition("@")[0])
    }
    _check_public_config(config, loaded_config, resolution, private_plugins)
    _check_public_plugin_dirs(codex_home, config, private_plugins)
    return config


def _check_public_defaults(provider: object, model_id: object, loaded_config: LoadedConfig) -> None:
    route = loaded_config.providers.get(provider) if isinstance(provider, str) else None
    if route is not None and route.visibility is not Visibility.PUBLIC:
        raise ConflictOrDeniedError(
            "public Codex config defaults to a non-public provider",
            code="reused_daemon_requires_public",
        )
    if isinstance(model_id, str) and any(
        model.visibility is not Visibility.PUBLIC
        and (not isinstance(provider, str) or model.provider == provider)
        and model_id in (model.id, model.remote_id)
        for model in loaded_config.models.values()
    ):
        raise ConflictOrDeniedError(
            "public Codex config defaults to a non-public model",
            code="reused_daemon_requires_public",
        )


def _references_env(value: object, names: set[str]) -> bool:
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


def _check_public_config(
    config: dict[str, object],
    loaded_config: LoadedConfig,
    resolution: EffectiveResolution,
    private_plugins: set[str],
) -> None:
    profiles = config.get("profiles", {})
    if (
        "profile" in config
        or not isinstance(profiles, dict)
        or any(not isinstance(profile, dict) for profile in profiles.values())
    ):
        raise ConflictOrDeniedError(
            "Codex public discovery config contains settings outside public scope",
            code="codex_public_config_not_public",
        )
    private_providers = {
        provider.id
        for provider in loaded_config.providers.values()
        if provider.visibility is not Visibility.PUBLIC
    }
    private_mcp_vars = {
        binding.env_var
        for binding in loaded_config.mcp_env.values()
        if binding.visibility is not Visibility.PUBLIC
    }
    native_provider = config.get("model_provider")
    projected_provider = resolution.provider.id if resolution.provider is not None else None
    default_provider = native_provider if isinstance(native_provider, str) else projected_provider
    for table in (config, *profiles.values()):
        _check_public_defaults(
            table.get("model_provider", default_provider),
            table.get("model", config.get("model")),
            loaded_config,
        )
        providers = table.get("model_providers")
        plugins = table.get("plugins")
        mcp_servers = table.get("mcp_servers")
        if (
            (isinstance(providers, dict) and not private_providers.isdisjoint(providers))
            or (isinstance(plugins, dict) and not private_plugins.isdisjoint(plugins))
            or (private_mcp_vars and _references_env(mcp_servers, private_mcp_vars))
        ):
            raise ConflictOrDeniedError(
                "Codex public discovery config contains settings outside public scope",
                code="codex_public_config_not_public",
            )

    if projected_provider is not None and resolution.model is None:
        _check_public_defaults(projected_provider, config.get("model"), loaded_config)


def _manifest_lists_private_plugin(dir_fd: int, filename: str, private_plugins: set[str]) -> bool:
    data, _ = safe_read_bytes_at(dir_fd, filename)
    manifest = json.loads(data)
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
                        if (directory and entry.name in private_plugins) or (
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
    except (OSError, PathError, ValueError, RecursionError):
        raise ConflictOrDeniedError(
            "Codex public plugin discovery could not be verified",
            code="codex_public_config_unverified",
        ) from None


def _toml_str(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _endpoint_config_override(provider_id: str, endpoint: str) -> str:
    value = _toml_str(endpoint)
    if provider_id == "openai":
        return f"openai_base_url={value}"
    if "." in provider_id:
        # Codex splits dotted override keys literally, including within provider IDs.
        return f"model_providers={{{_toml_str(provider_id)}={{base_url={value}}}}}"
    return f"model_providers.{provider_id}.base_url={value}"


def _check_native_defaults(
    codex_home: str,
    config: dict[str, object],
    loaded_config: LoadedConfig,
    resolution: EffectiveResolution,
    profile: str | None,
    caller_profile: str | None,
) -> None:
    profiles = config.get("profiles")
    candidates = []
    names = (profile, caller_profile) if caller_profile not in (None, profile) else (profile,)
    for name in names:
        effective = config
        if name is not None and re.fullmatch(r"[A-Za-z0-9_-]+", name):
            effective = effective | _read_optional_toml(codex_home, f"{name}.config.toml")
        candidates.append(effective)
    if isinstance(profiles, dict):
        # Check legacy named tables as well as the file-backed Codex profile.
        for name in (config.get("profile"), profile, caller_profile):
            legacy = profiles.get(name) if isinstance(name, str) else None
            if isinstance(legacy, dict):
                candidates.append(config | legacy)
    for effective in candidates:
        provider = effective.get("model_provider")
        model = effective.get("model")
        check_native_default_authorized(
            loaded_config,
            resolution,
            native_provider=provider if isinstance(provider, str) else None,
            native_model=model if isinstance(model, str) else None,
        )


def _native_auth_pointers(config: dict[str, object]) -> set[str]:
    pointers = {f"/{key}" for key in _AUTH_KEYS} | {"/http_headers/Authorization"}
    pending = [("", config)]
    while pending:
        parent, table = pending.pop()
        pointers.update(f"{parent}/{key}" for key in _AUTH_KEYS & table.keys())
        headers = table.get("http_headers")
        if isinstance(headers, dict):
            pointers.update(
                f"{parent}/http_headers/{key}" for key in headers if key.lower() in _AUTH_HEADERS
            )
        oauth = table.get("oauth")
        if isinstance(oauth, dict) and "client_secret" in oauth:
            pointers.add(f"{parent}/oauth/client_secret")
        for section in ("model_providers", "mcp_servers", "profiles"):
            entries = table.get(section)
            if isinstance(entries, dict):
                pending.extend(
                    (f"{parent}/{section}/" + name.replace("~", "~0").replace("/", "~1"), entry)
                    for name, entry in entries.items()
                    if isinstance(entry, dict)
                )
    return pointers


class CodexAdapter(HostAdapter):
    host_id = HostId.CODEX
    binary_name = "codex"

    def capability(self) -> HostAdapterCapability:
        return validate_host_adapter_capability(
            HostAdapterCapability(
                host=self.host_id,
                pinned_version="0.172.0",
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

    def native_auth_fields(
        self, target_relpath: str, *, native_config: dict[str, object] | None = None
    ) -> tuple[NativeAuthFieldSpec, ...]:
        """Declare credential leaves, expanding provider and server IDs from parsed TOML."""
        if target_relpath != _CONFIG_PATH:
            return ()
        return tuple(
            NativeAuthFieldSpec(target_relpath, pointer)
            for pointer in sorted(_native_auth_pointers(native_config or {}))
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
        root = os.path.join(cwd, codex_home or _default_codex_home(env))
        if (
            authorized_instance is None
            and loaded_config is not None
            and _uses_private_instance_root(loaded_config.instances.values(), root)
        ):
            raise ConflictOrDeniedError(
                "ambient native root belongs to an unauthorized private instance",
                code="private_instance_denied",
            )
        return root

    def observe_readonly(
        self,
        cwd: str,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        *,
        authorized_instance: HostInstance | None = None,
    ) -> NativeObservation:
        machine_config = loaded_config.machine_config if loaded_config else None
        host_config = machine_config.hosts.get(self.host_id) if machine_config else None
        binary = host_config.binary if host_config is not None else None
        binary_status, binary_version = _observe_binary(binary, env.get("PATH", ""))
        try:
            codex_home = self.native_config_root(
                cwd, env, loaded_config, authorized_instance=authorized_instance
            )
        except ConflictOrDeniedError:
            policy_status, policy_source = _observe_managed_policy(None)
            return NativeObservation(
                host_binary_status=binary_status,
                host_binary_version=binary_version,
                host_managed_policy_status=policy_status,
                host_managed_policy_source=policy_source,
            )
        config: dict[str, object] = {}
        target_info = None
        source = None
        status = self.capability().config_observe_state
        blockers: tuple[str, ...] = ()
        try:
            config, target_info = _read_toml(codex_home, _CONFIG_PATH)
        except FileNotFoundError:
            pass
        except PathError:
            status = CapabilityState.FAILED
            blockers = (f"{_CONFIG_SOURCE} could not be read safely",)
        except (ValueError, RecursionError):
            status = CapabilityState.FAILED
            source = _CONFIG_SOURCE
            blockers = (f"{_CONFIG_SOURCE} could not be parsed as TOML",)
        else:
            source = _CONFIG_SOURCE

        trust_verdict = _native_trust_verdict(config.get("projects"), cwd)
        policy_status, policy_source = _observe_managed_policy(codex_home)
        return NativeObservation(
            provider=_sanitize_native_label(config.get("model_provider")),
            model=_sanitize_native_label(config.get("model")),
            source=source,
            config_observe_status=status,
            affected_instances=(os.path.abspath(codex_home),),
            host_binary_status=binary_status,
            host_binary_version=binary_version,
            native_trust_verdict=trust_verdict,
            native_trust_source=_CONFIG_SOURCE if trust_verdict != "unverified" else None,
            host_managed_policy_status=policy_status,
            host_managed_policy_source=policy_source,
            observed_managed_fields={
                field.pointer: config[key]
                for field in _MANAGED_FIELDS
                if (key := field.pointer[1:]) in config
            },
            observed_target_relpath=_CONFIG_PATH if target_info is not None else None,
            observed_target_dev=target_info.st_dev if target_info is not None else None,
            observed_target_ino=target_info.st_ino if target_info is not None else None,
            blockers=blockers,
        )

    def parse_args(self, host_args: list[str], default_cwd: str) -> ParsedHostArgs:
        is_probe = len(host_args) == 1 and host_args[0] in ("--version", "-V", "--help", "-h")
        selections: dict[str, str] = {}
        overrides: dict[str, str] = {}
        passthrough: list[str] = []
        positionals: list[str] = []
        seen_options: set[str] = set()

        index = 0
        while index < len(host_args):
            start = index
            arg = host_args[index]
            index += 1
            if arg == "--":
                passthrough.extend(host_args[start:])
                break
            if _is_positional(arg):
                positionals.append(arg)
                passthrough.append(arg)
                continue

            option, attached = _split_option(arg)
            if option == "--no-daemon" and attached not in (None, "true"):
                raise InvalidInputError("invalid --no-daemon value", code="invalid_codex_args")
            seen_options.add(option)
            if option not in _VALUE_OPTIONS:
                passthrough.append(option if option == "--no-daemon" else arg)
                continue

            value = attached
            if value is None and index < len(host_args) and _is_positional(host_args[index]):
                value = host_args[index]
                index += 1
            if value is None:
                if option in _BLOCKED_VALUE_OPTIONS:
                    passthrough.append(arg)
                    continue
                raise InvalidInputError(f"{option} requires a value", code="invalid_codex_args")

            if option == "--config":
                key, equals, config_value = value.partition("=")
                key, config_value = key.strip(), config_value.strip()
                if not key or not equals:
                    raise InvalidInputError("Codex config override must use key=value")
                overrides[key] = config_value
                root = _config_root(key)
                if root in {"model", "model_provider"}:
                    selection = _config_value(config_value)
                    if "." in key or not isinstance(selection, str) or not selection.strip():
                        raise InvalidInputError(
                            "Codex model and provider overrides require strings"
                        )
                    selections["--model" if root == "model" else "model_provider"] = selection
                    continue
                if root in {"model_providers", "openai_base_url", "plugins"}:
                    # These overrides are checked according to the subcommand and provider.
                    continue
            elif option in _MANAGED_VALUE_OPTIONS:
                selections[option] = value
                continue
            elif option == "--image" and attached is None:
                # Prevent stripped options from changing which tokens Codex consumes as images.
                while index < len(host_args) and _is_positional(host_args[index]):
                    index += 1
                passthrough.extend(f"{arg}={image}" for image in host_args[start + 1 : index])
                continue
            passthrough.extend(host_args[start:index])

        cwd = default_cwd
        if "--cd" in selections:
            directory = selections["--cd"]
            try:
                cwd = os.path.realpath(os.path.join(default_cwd, directory), strict=True)
            except (OSError, ValueError):
                raise InvalidInputError(
                    "cwd must be an existing directory", code="invalid_cwd"
                ) from None
            if not directory or not os.path.isdir(cwd):
                raise InvalidInputError("cwd must be an existing directory", code="invalid_cwd")

        subcommand = _subcommand_path(positionals)
        if seen_options & _UNVERIFIED_BACKEND_OPTIONS or subcommand == "":
            kind = "fail_closed_unverified"
        elif is_probe:
            kind = "probe"
        else:
            kind = self.capability().subcommand_matrix.get(
                subcommand or "", "fail_closed_unverified"
            )
        if kind != "spawned_reused_daemon" and any(
            _config_root(key) == "plugins" for key in overrides
        ):
            raise InvalidInputError(
                "caller config override cannot modify managed Codex plugins",
                code="unmanaged_plugin_override",
            )
        return ParsedHostArgs(
            subcommand=subcommand,
            subcommand_kind=kind,
            is_standalone_probe=is_probe,
            effective_cwd=cwd,
            cli_profile=selections.get("--profile"),
            cli_model=selections.get("--model"),
            cli_provider=selections.get("model_provider"),
            cli_config_overrides=overrides,
            passthrough_args=tuple(passthrough),
            has_remote="--remote" in seen_options,
            has_code_mode_host="--code-mode-host" in seen_options,
            has_worktree="--worktree" in seen_options,
            has_no_daemon="--no-daemon" in seen_options,
            has_oss_or_local_provider=bool(seen_options & {"--oss", "--local-provider"}),
        )

    def build_launch_projection(
        self,
        parsed_args: ParsedHostArgs,
        resolution: EffectiveResolution,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        real_binary: str,
    ) -> LaunchProjection:
        if parsed_args.has_oss_or_local_provider:
            raise InvalidInputError(
                "--oss and --local-provider are disallowed by Sheba policy",
                code="unmanaged_provider_override",
            )

        kind = parsed_args.subcommand_kind
        standalone = kind == "requires_no_daemon" and parsed_args.subcommand is None
        reused = kind == "spawned_reused_daemon" and parsed_args.subcommand == "app-server"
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

        provider, model, instance = resolution.provider, resolution.model, resolution.instance
        compat = model.native.get(self.host_id) if model is not None else None
        native_profile = (
            compat.native_profile if isinstance(compat, CodexModelNativeCompat) else None
        )
        endpoint_locked = provider is not None and bool(provider.allowed_origins)
        extra_scrub_vars: frozenset[str] = frozenset()
        if reused:
            if any(
                _config_root(key) not in _REUSED_CONFIG_ROOTS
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
            if public_instance is None or public_instance.visibility is not Visibility.PUBLIC:
                raise ConflictOrDeniedError(
                    "reused Codex app-server requires configured [hosts.codex.public].codex_home",
                    code="missing_public_codex_home",
                )
            codex_home = public_instance.root_dir
            native_config = _validate_public_codex_home(
                codex_home, parsed_args.effective_cwd, loaded_config, env, resolution
            )
            extra_scrub_vars = frozenset(
                item.env_var
                for item in (*loaded_config.providers.values(), *loaded_config.mcp_env.values())
                if item.visibility is not Visibility.PUBLIC and item.env_var
            )
        else:
            codex_home = _codex_home_override(env, loaded_config, instance)
            default_home = _default_codex_home(env)
            cwd = parsed_args.effective_cwd
            native_home = os.path.join(cwd, codex_home or default_home)
            if instance is None and loaded_config is not None:
                ambient = os.path.join(cwd, env.get("CODEX_HOME") or default_home)
                if _uses_private_instance_root(
                    loaded_config.instances.values(), ambient, native_home
                ):
                    raise ConflictOrDeniedError(
                        "ambient native root belongs to an unauthorized private instance",
                        code="private_instance_denied",
                    )

            _check_endpoint_overrides(parsed_args.cli_config_overrides, resolution)
            check_defaults = loaded_config is not None and (provider is None or model is None)
            if not endpoint_locked:
                _check_native_home(native_home)
            native_config = {}
            if endpoint_locked or check_defaults:
                try:
                    native_config = _read_optional_toml(native_home, _CONFIG_PATH)
                    if check_defaults:
                        _check_native_defaults(
                            native_home,
                            native_config,
                            loaded_config,
                            resolution,
                            native_profile,
                            parsed_args.cli_profile,
                        )
                except (PathError, ValueError, RecursionError):
                    if check_defaults:
                        raise ConflictOrDeniedError(
                            "native Codex defaults could not be verified",
                            code="native_default_denied",
                        ) from None
                    raise InvalidInputError(
                        "native Codex provider endpoint could not be verified",
                        code="endpoint_lock_violation",
                    ) from None

        locked_endpoint = (
            _locked_endpoint_override(native_config, provider) if endpoint_locked else None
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
            if locked_endpoint is not None:
                argv.extend(("-c", _endpoint_config_override(provider_id, locked_endpoint)))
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
        if plugin_states:
            # Codex 0.172.0 splits dotted override keys literally. An inline table preserves
            # complete plugin IDs, and Codex merges its entries with the native plugin table.
            entries = ", ".join(
                f"{_toml_str(ref)}={{enabled={str(enabled).lower()}}}"
                for ref, enabled in plugin_states.items()
            )
            argv.extend(("-c", "plugins={" + entries + "}"))
        argv.extend(parsed_args.passthrough_args)
        return LaunchProjection(
            argv=tuple(argv),
            env_updates={"CODEX_HOME": codex_home} if codex_home is not None else {},
            extra_scrub_vars=extra_scrub_vars,
            effective_cwd=parsed_args.effective_cwd,
        )

    def check_multi_instance_models(
        self, cwd: str, env: dict[str, str], loaded_config: LoadedConfig | None
    ) -> MultiInstanceModelsCheck:
        return MultiInstanceModelsCheck(
            ok=False, reason="Codex native writes are unavailable", models_json_digests={}
        )

    def verify_write_window(self, cwd: str, target_relpath: str, env: dict[str, str]) -> bool:
        return False


ADAPTER = CodexAdapter()
