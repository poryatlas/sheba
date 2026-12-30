"""Pinned AGY launch, ACP isolation, and native resource rendering."""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Iterator, Mapping
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, replace
from pathlib import Path

from sheba import safeio
from sheba.config import AGY_EFFORTS, AGY_MODES, validate_agy_plugin_ref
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
    resolve_configured_native_root,
    shared_targets,
    validate_host_adapter_capability,
)
from sheba.policy import unauthorized_host_plugins
from sheba.shim_state import open_digest_pinned_binary, resolve_trusted_host_binary
from sheba.types import (
    HOST_ENTRY_MODES,
    ID_RE,
    AgyModelNativeCompat,
    CapabilityState,
    ConflictOrDeniedError,
    EffectiveResolution,
    GlobalConfig,
    HostAdapterCapability,
    HostId,
    HostInstance,
    HostUnavailableError,
    ImportHostProposal,
    InvalidInputError,
    LoadedConfig,
    MachineConfig,
    McpTransport,
    MissingBindingError,
    PathError,
    ProjectionGeneration,
    ResourceKind,
    TargetPurpose,
    Visibility,
    WriteTargetAdmission,
)

_PINNED_VERSION = "1.6.2"
# This native Linux binary's --version was traced in an isolated read-only home.
_PINNED_SHA256 = "d44ab3fb5911bb0d5cf11ec64b53c6bb5f53d2958b01431c99ab3c3750052fab"
_FD_EXEC_SUPPORTED = os.execve in os.supports_fd
_MCP_CONFIG = "config/mcp_config.json"
_PLUGIN_CONFIG = "config/config.json"
_PROBES = frozenset({"--version", "-V", "--help", "-h"})
_DISCOVERY_OPTIONS = frozenset(
    {
        "--settings",
        "--add-dir",
        "--gemini-dir",
        "--app-data-dir",
        "--cli-dir-name",
        "--cli-log-file",
        "--log-file",
        "--cloud-code-endpoint",
        "--override-user-agent-name",
        "--ide-mcp-port",
        "--process-per-session",
        "--worker",
        "--login",
        "--use-stubby-auth",
        "--is-google3-workspace",
        "--is-google-internal",
    }
)
_SELECTORS = frozenset({"--model", "--effort", "--mode", "--agent"})
_STANDALONE_VALUES = _SELECTORS | {
    "--print",
    "--prompt-interactive",
    "--input-format",
    "--output-format",
    "--json-schema",
    "--print-timeout",
}
_STANDALONE_SWITCHES = _PROBES | {
    "--disable-slash-commands",
    "--sandbox",
}
_SHARED_BACKENDS = frozenset({"server", "--server", "--hub", "--hub-port", "remote-control"})
_ACP_SWITCHES = _PROBES | {"--stdio", "--disable-telemetry", "--sandbox"}
_ALIASES = {
    "-p": "--print",
    "--prompt": "--print",
    "-i": "--prompt-interactive",
}


@dataclass(frozen=True)
class _AgyArgs(ParsedHostArgs):
    joined_selectors: frozenset[str] = frozenset()
    effort: str | None = None
    mode: str | None = None
    agent: str | None = None
    disables_slash_commands: bool = False


def _unsupported() -> ConflictOrDeniedError:
    return ConflictOrDeniedError(
        "AGY command or option lacks verified isolation", code="unsupported_agy_backend"
    )


def _discovery_override() -> ConflictOrDeniedError:
    return ConflictOrDeniedError(
        "caller AGY discovery overrides conflict with isolation", code="resource_discovery_override"
    )


def _json_bytes(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")


def _acp_root_args(gemini_dir: Path, public_root: str) -> tuple[str, ...]:
    # AGY 1.6.2 resolves this path relative to --gemini-dir.
    app_data = Path(public_root) / "antigravity-cli"
    return (
        "--gemini-dir",
        str(gemini_dir),
        "--app-data-dir",
        os.path.relpath(app_data, gemini_dir),
    )


def agy_mcp_fields(spec: Mapping[str, object]) -> dict[str, object]:
    credential = spec.get("credential_env_var")
    if spec["transport"] == McpTransport.STDIO:
        fields = {"command": spec["command"], "args": list(spec["args"])}
        if credential is not None:
            fields["env"] = {credential: f"${{{credential}}}"}
    else:
        fields = {"serverUrl": spec["base_url"]}
        if credential is not None:
            fields["headers"] = {"Authorization": f"${{{credential}}}"}
    return fields


def managed_plugin_manifest(kind: ResourceKind, resource_id: str, digest: str) -> dict[str, object]:
    name = f"sheba-{kind}-{resource_id}"
    if len(name) > 64:
        raise InvalidInputError(
            "kind-qualified AGY plugin ID exceeds 64 characters", code="invalid_agy_plugin_id"
        )
    return {
        "name": name,
        "x-sheba-managed": True,
        "x-sheba-resource-kind": kind,
        "x-sheba-resource-id": resource_id,
        "x-sheba-content-digest": digest,
    }


def _plugin_toggles(resolution: EffectiveResolution) -> dict[str, dict[str, bool]]:
    # AGY checks the exact identity first, then falls back to the bare name for
    # qualified plugins. Keep explicit values for both identities when declared.
    plugins: dict[str, dict[str, bool]] = {}
    for enabled, declarations in (
        (False, resolution.plugins_disabled),
        (True, resolution.plugins_enabled),
    ):
        for plugin in declarations:
            ref = plugin.native_ref
            if ref in plugins and plugins[ref]["enabled"] != enabled:
                raise ConflictOrDeniedError(
                    "conflicting toggles for the same AGY plugin identity",
                    code="agy_plugin_identity_collision",
                )
            plugins[ref] = {"enabled": enabled}
    excluded = {
        decision.scope for decision in resolution.surface_decisions if decision.action == "excluded"
    }
    for plugin in resolution.plugins_disabled:
        if f"plugin:{plugin.id}" not in excluded:
            continue
        bare, qualifier, _ = plugin.native_ref.partition("@")
        if any(
            value["enabled"] and (ref == bare or (not qualifier and ref.partition("@")[0] == bare))
            for ref, value in plugins.items()
        ):
            raise ConflictOrDeniedError(
                "surface-excluded AGY plugin has an enabled native alias",
                code="agy_plugin_identity_collision",
            )
    return plugins


def _validate_standalone_plugins(
    loaded_config: LoadedConfig | None, resolution: EffectiveResolution
) -> None:
    _plugin_toggles(resolution)
    if unauthorized_host_plugins(loaded_config, resolution):
        raise ConflictOrDeniedError(
            "AGY standalone cannot suppress an unauthorized native plugin",
            code="unauthorized_plugin_override",
        )
    if resolution.plugins_enabled or resolution.plugins_disabled:
        raise ConflictOrDeniedError(
            "AGY standalone plugin isolation is unverified for configured plugin selections",
            code="agy_standalone_isolation_unverified",
        )


def _validate_acp_plugin_projection(resolution: EffectiveResolution) -> None:
    if _plugin_toggles(resolution) and not (
        resolution.skills_enabled or resolution.mcps_enabled or resolution.rules_enabled
    ):
        raise ConflictOrDeniedError(
            "AGY ACP plugin toggles require isolated resource rendering",
            code="agy_plugin_projection_unverified",
        )


def _render_resources(
    generation_root: str,
    items: tuple[ResourceRenderInput, ...],
    *,
    public_root: str | None,
    plugin_toggles: dict[str, dict[str, bool]] | None = None,
) -> ResourceRenderPlan:
    native = []
    mcp = {}
    mcp_keys = []
    plugins = dict(plugin_toggles or {})
    plugin_keys = []
    for entry in sorted(items, key=lambda value: (value.item.kind, value.item.id)):
        item = entry.item
        if item.kind is ResourceKind.MCP:
            assert entry.mcp is not None
            mcp[item.id] = agy_mcp_fields(entry.mcp)
            mcp_keys.append(item.item_key)
            continue
        manifest = managed_plugin_manifest(item.kind, item.id, item.content_digest)
        name = str(manifest["name"])
        package = f"native/config/plugins/{name}"
        native.append(
            ResourceRenderOutput(
                f"{package}/plugin.json",
                _json_bytes(manifest),
                (item.item_key,),
            )
        )
        plugins[name] = {"enabled": True}
        plugin_keys.append(item.item_key)
        for output in entry.files:
            relative = output.relative_path.split("/", 2)[2]
            if item.kind is ResourceKind.SKILL:
                payload = f"skills/{item.id}/{relative}"
                native.append(replace(output, relative_path=f"native/config/{payload}"))
            else:
                payload = "rules/AGENTS.md"
            native.append(replace(output, relative_path=f"{package}/{payload}"))
    if mcp:
        native.append(
            ResourceRenderOutput(
                f"native/{_MCP_CONFIG}",
                _json_bytes({"mcpServers": mcp}),
                tuple(mcp_keys),
            )
        )
    if plugins:
        keys = (
            tuple(entry.item.item_key for entry in items) if plugin_toggles else tuple(plugin_keys)
        )
        native.append(
            ResourceRenderOutput(
                f"native/{_PLUGIN_CONFIG}",
                _json_bytes({"plugins": plugins}),
                keys,
            )
        )
    return ResourceRenderPlan(
        item_outputs=tuple(output for entry in items for output in entry.files),
        native_outputs=tuple(native),
        args=(
            _acp_root_args(Path(generation_root) / "native", public_root)
            if public_root is not None
            else ()
        ),
    )


class AgyAdapter(HostAdapter):
    host_id = HostId.AGY
    binary_name = "agy"

    def prepare_import_observations(
        self,
        env: dict[str, str],
        machine_config: MachineConfig | None,
        global_config: GlobalConfig | None = None,
    ) -> object:
        from sheba.hosts.import_config import (
            ImportProposalBuilder,
            import_json,
            import_table,
            prepare_import_host,
        )
        from sheba.jsonedit import json_pointer_get

        settings_file = "antigravity-cli/settings.json"

        def collect(
            builder: ImportProposalBuilder, documents: dict[str, dict[str, object]]
        ) -> None:
            mcp_config = documents.get(_MCP_CONFIG, {})
            servers = mcp_config.get("mcpServers")
            builder.collect_credentials(
                json_pointer_get(mcp_config, spec.pointer)[1]
                for spec in self.native_auth_fields(_MCP_CONFIG, native_config=mcp_config)
            )
            builder.collect_mcp_credentials(servers)

        def extract(
            builder: ImportProposalBuilder, documents: dict[str, dict[str, object]]
        ) -> None:
            settings = documents.get(settings_file, {})
            mcp_config = documents.get(_MCP_CONFIG, {})
            servers = mcp_config.get("mcpServers")
            if "model" in settings:
                provider = builder.provider(
                    "agy-native", "model", protocol="native-oauth", auth_kind="oauth"
                )
                native = {}
                for key, allowed in (("effort", AGY_EFFORTS), ("mode", AGY_MODES)):
                    value = settings.get(key)
                    if isinstance(value, str) and value in allowed:
                        native[key] = value
                builder.model(settings["model"], provider, "model", default=True, native=native)

            for name, spec in builder.entries(servers, "mcpServers"):
                url = spec.get("serverUrl", spec.get("url"))
                builder.mcp(name, f"mcpServers.{name}", spec, url=url)
            plugins = import_table(documents.get(_PLUGIN_CONFIG, {}).get("plugins"))
            for name, plugin in sorted(plugins.items()):
                enabled = import_table(plugin).get("enabled")
                if type(enabled) is not bool:
                    continue
                try:
                    validate_agy_plugin_ref(name)
                except InvalidInputError:
                    builder.redact("plugins", "omitted_unsafe_plugin")
                    continue
                builder.plugin(name, enabled, "plugins")

        return prepare_import_host(
            self.host_id,
            env,
            machine_config,
            global_config,
            files={name: import_json for name in (settings_file, _MCP_CONFIG, _PLUGIN_CONFIG)},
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
                subcommand_matrix={
                    "": "standalone_verified",
                    "acp": "spawned_reused_daemon",
                    "remote-control": "fail_closed_unverified",
                },
                renderer_format_version=1,
                discovery_tree_read_only={},
                version_resource_capabilities={
                    (_PINNED_VERSION, mode): {} for mode in HOST_ENTRY_MODES[self.host_id]
                },
                version_mcp_transport_capabilities={
                    (_PINNED_VERSION, mode, transport): CapabilityState.UNVERIFIED
                    for mode in HOST_ENTRY_MODES[self.host_id]
                    for transport in McpTransport
                },
                write_targets={
                    spec.target_relpath: WriteTargetAdmission(
                        spec.target_relpath, TargetPurpose.SHARED_HOST_CONFIG
                    )
                    for spec in shared_targets(self.host_id).values()
                },
            )
        )

    def native_config_root(
        self,
        cwd: str,
        env: dict[str, str],
        config: LoadedConfig | None,
        *,
        authorized_instance: HostInstance | None = None,
    ) -> str:
        ambient = os.path.abspath(os.path.join(cwd, safeio.resolve_home_dir(env), ".gemini"))
        selected = resolve_configured_native_root(
            self.host_id,
            env,
            config,
            ambient_root=ambient,
            authorized_instance=authorized_instance,
        )
        assert selected is not None
        return selected

    def inspect_binary_version(self, binary: str, cwd: str, env: dict[str, str]) -> str | None:
        try:
            with self.open_verified_launch_binary(binary, cwd, env):
                return _PINNED_VERSION
        except HostUnavailableError:
            return None

    @contextmanager
    def open_verified_launch_binary(
        self, binary: str, cwd: str, env: dict[str, str]
    ) -> Iterator[int]:
        """Probe and hand off the same digest-pinned, close-on-exec descriptor."""
        with ExitStack() as stack:
            fd = None
            version_verified = False
            try:
                if _FD_EXEC_SUPPORTED:
                    fd = stack.enter_context(open_digest_pinned_binary(binary, _PINNED_SHA256))
                    if fd is not None:
                        version_verified = self._probe_pinned_version(fd, binary, cwd, env)
            except (OSError, subprocess.TimeoutExpired, PathError) as exc:
                safeio.reraise_if_io_error(exc)
            if not version_verified or fd is None:
                raise HostUnavailableError(
                    f"AGY requires a verified {_PINNED_VERSION} binary",
                    code="unsupported_agy_binary",
                )
            yield fd

    def _probe_pinned_version(self, fd: int, binary: str, cwd: str, env: dict[str, str]) -> bool:
        before = os.fstat(fd)
        probe = subprocess.run(
            [binary, "--version"],
            executable=f"/proc/self/fd/{fd}",
            pass_fds=(fd,),
            env={"LC_ALL": "C", "PATH": os.defpath, "HOME": safeio.resolve_home_dir(env)},
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=5,
            check=False,
        )
        after = os.fstat(fd)
        return (
            os.path.samestat(before, after)
            and (before.st_mode, before.st_size, before.st_mtime_ns)
            == (after.st_mode, after.st_size, after.st_mtime_ns)
            and probe.returncode == 0
            and probe.stdout.strip() == _PINNED_VERSION.encode()
            and _PINNED_VERSION in self.capability().accepted_launch_versions
        )

    def observe_native_write_version(
        self,
        cwd: str,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        *,
        authorized_instance: HostInstance | None = None,
    ) -> NativeObservation:
        machine = loaded_config.machine_config if loaded_config is not None else None
        try:
            binary = resolve_trusted_host_binary(
                self.host_id,
                self.binary_name,
                cwd,
                env,
                machine,
                authorized_instance=authorized_instance,
            )
        except HostUnavailableError:
            return NativeObservation(host_binary_status="missing")
        except (InvalidInputError, ConflictOrDeniedError) as exc:
            return NativeObservation(blockers=(exc.code,))
        version = self.inspect_binary_version(binary, cwd, env)
        return NativeObservation(
            host_binary_status="available" if version else "unverified",
            host_binary_version=version,
        )

    def observe_launch_readonly(
        self,
        cwd: str,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        resolution: EffectiveResolution,
    ) -> NativeObservation:
        if not resolution.public_only:
            self.native_config_root(
                cwd, env, loaded_config, authorized_instance=resolution.instance
            )
        machine = loaded_config.machine_config if loaded_config is not None else None
        try:
            binary = resolve_trusted_host_binary(
                self.host_id,
                self.binary_name,
                cwd,
                env,
                machine,
                authorized_instance=resolution.instance,
            )
            with open_digest_pinned_binary(binary, _PINNED_SHA256) as fd:
                if fd is not None:
                    return NativeObservation(
                        host_binary_status="available", host_binary_version=_PINNED_VERSION
                    )
        except HostUnavailableError:
            return NativeObservation(host_binary_status="missing")
        except (InvalidInputError, ConflictOrDeniedError) as exc:
            return NativeObservation(blockers=(exc.code,))
        except (PathError, OSError) as exc:
            safeio.reraise_if_io_error(exc)
        return NativeObservation()

    def observe_readonly(
        self,
        cwd: str,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        *,
        authorized_instance: HostInstance | None = None,
        resolution: EffectiveResolution | None = None,
    ) -> NativeObservation:
        self.native_config_root(cwd, env, loaded_config, authorized_instance=authorized_instance)
        return self.observe_native_write_version(
            cwd,
            env,
            loaded_config,
            authorized_instance=authorized_instance,
        )

    def observe_model_readonly(
        self,
        cwd: str,
        env: dict[str, str],
        config: LoadedConfig | None,
        resolution: EffectiveResolution,
    ) -> NativeObservation:
        from sheba.jsonedit import parse_json_object

        try:
            root = self.native_config_root(
                cwd, env, config, authorized_instance=resolution.instance
            )
            raw, _ = safeio.safe_read_bytes(root, "antigravity-cli/settings.json")
            model = parse_json_object(raw).value.get("model")
        except FileNotFoundError:
            return NativeObservation()
        except ConflictOrDeniedError as exc:
            return NativeObservation(blockers=(exc.code,))
        except (InvalidInputError, PathError, OSError, ValueError, RecursionError) as exc:
            safeio.reraise_if_io_error(exc)
            return NativeObservation(
                config_observe_status=CapabilityState.FAILED,
                blockers=("native_config_unverified",),
            )
        if model is None:
            return NativeObservation()
        if not isinstance(model, str):
            return NativeObservation(
                config_observe_status=CapabilityState.FAILED,
                blockers=("native_config_unverified",),
            )
        return NativeObservation(
            provider="agy-native", model=model, config_observe_status=CapabilityState.PASSED
        )

    def effective_native_readiness_readonly(
        self,
        cwd: str,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        resolution: EffectiveResolution,
        parsed: ParsedHostArgs | None = None,
    ) -> NativeReadiness:
        if parsed is not None:
            if resolution.public_only and resolution.instance is None:
                return NativeReadiness(blockers=("missing_public_agy_root",))
            try:
                self.build_launch_projection(
                    parsed, resolution, env, loaded_config, self.binary_name
                )
            except (ConflictOrDeniedError, InvalidInputError, MissingBindingError) as exc:
                if exc.code == "projected_root_reuse_denied":
                    raise
                return NativeReadiness(blockers=(exc.code,))
            return NativeReadiness()
        self.native_config_root(
            cwd,
            env,
            loaded_config,
            authorized_instance=resolution.instance
            if resolution.authorization_verdict == "allowed"
            else None,
        )
        try:
            _validate_standalone_plugins(loaded_config, resolution)
        except ConflictOrDeniedError as exc:
            return NativeReadiness(blockers=(exc.code,))
        return NativeReadiness()

    def parse_args(self, host_args: list[str], default_cwd: str) -> ParsedHostArgs:
        acp = bool(host_args and host_args[0] == "acp")
        args = ["acp"] if acp else []
        selectors = {}
        joined_selectors: set[str] = set()
        disables_slash_commands = False
        prompt_options = set()
        pending = iter(host_args[int(acp) :])
        for raw in pending:
            name, equals, value = raw.partition("=")
            if name.startswith("--"):
                name = name.replace("_", "-")
            option = _ALIASES.get(name, name)
            if option.startswith("--remote-") or option in _SHARED_BACKENDS:
                raise _unsupported()
            if option == "--no-server":
                if acp or (equals and value != "true"):
                    raise _unsupported()
                # Emit exactly one mandatory flag when forming the standalone argv.
                continue
            if option in _DISCOVERY_OPTIONS or (
                option == "--include-default-customizations"
                and not (acp and equals and value == "false")
            ):
                raise _discovery_override()
            if option == "--include-default-customizations":
                continue
            if option in ({"--agent"} if acp else _STANDALONE_VALUES):
                value = value if equals else next(pending, "")
                if not value or (not equals and value.startswith("--")):
                    raise InvalidInputError(f"{option} requires a value", code="invalid_arguments")
                if option in {"--print", "--prompt-interactive"}:
                    prompt_options.add(option)
                if option in _SELECTORS:
                    selectors[option] = value
                    if equals:
                        joined_selectors.add(option)
                    else:
                        joined_selectors.discard(option)
                elif equals:
                    args.append(f"{name}={value}")
                else:
                    args.extend((option, value))
                continue
            if option not in (_ACP_SWITCHES if acp else _STANDALONE_SWITCHES):
                raise _unsupported()
            if option == "--disable-slash-commands":
                if equals and value not in {"true", "false"}:
                    raise InvalidInputError("invalid AGY boolean flag", code="invalid_arguments")
                disables_slash_commands = not equals or value == "true"
            elif not equals:
                args.append(option)
            else:
                raise InvalidInputError("invalid AGY flag assignment", code="invalid_arguments")
        for name, allowed in (("--effort", AGY_EFFORTS), ("--mode", AGY_MODES)):
            if name in selectors and selectors[name] not in allowed:
                raise InvalidInputError(f"invalid AGY {name} selection", code="invalid_arguments")
        if "--agent" in selectors and not ID_RE.fullmatch(selectors["--agent"]):
            raise InvalidInputError("invalid AGY --agent selection", code="invalid_arguments")
        if len(prompt_options) > 1:
            raise InvalidInputError("conflicting AGY prompt modes", code="invalid_arguments")
        if disables_slash_commands:
            args.append("--disable-slash-commands")
        return _AgyArgs(
            subcommand="acp" if acp else None,
            subcommand_kind="spawned_reused_daemon" if acp else "standalone_verified",
            is_standalone_probe=len(host_args) == 1 and host_args[0] in _PROBES,
            effective_cwd=default_cwd,
            cli_model=selectors.get("--model"),
            passthrough_args=tuple(args),
            agy_print="--print" in prompt_options,
            agy_interactive="--prompt-interactive" in prompt_options,
            joined_selectors=frozenset(joined_selectors),
            effort=selectors.get("--effort"),
            mode=selectors.get("--mode"),
            agent=selectors.get("--agent"),
            disables_slash_commands=disables_slash_commands,
        )

    def build_launch_projection(
        self,
        parsed_args: ParsedHostArgs,
        resolution: EffectiveResolution,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        real_binary: str,
    ) -> LaunchProjection:
        assert isinstance(parsed_args, _AgyArgs)
        cwd = parsed_args.effective_cwd
        acp = parsed_args.subcommand == "acp"
        root = self.native_config_root(
            cwd, env, loaded_config, authorized_instance=resolution.instance
        )
        active = (*resolution.skills_enabled, *resolution.mcps_enabled, *resolution.rules_enabled)
        _plugin_toggles(resolution)
        plugins = (*resolution.plugins_enabled, *resolution.plugins_disabled)
        compat = resolution.model.native.get(self.host_id) if resolution.model is not None else None
        compat = compat if isinstance(compat, AgyModelNativeCompat) else AgyModelNativeCompat()
        model = resolution.remote_model_id or (
            parsed_args.cli_model if loaded_config is None else None
        )
        effort = parsed_args.effort or compat.effort
        mode = parsed_args.mode or compat.mode
        agent = parsed_args.agent or compat.agent
        if parsed_args.disables_slash_commands and resolution.skills_enabled:
            raise _discovery_override()
        args = [real_binary, *parsed_args.passthrough_args]
        if acp:
            if any(
                item is not None and item.visibility is not Visibility.PUBLIC
                for item in (
                    resolution.model,
                    resolution.provider,
                    resolution.instance,
                    *active,
                    *plugins,
                )
            ):
                raise ConflictOrDeniedError(
                    "AGY ACP permits strictly public items only",
                    code="reused_daemon_requires_public",
                )
            if model or effort or mode:
                raise _unsupported()
            public = (
                loaded_config.instances.get((self.host_id, "public")) if loaded_config else None
            )
            if public is None:
                raise ConflictOrDeniedError(
                    "AGY ACP requires [hosts.agy.public].root_dir", code="missing_public_agy_root"
                )
            if resolution.instance != public:
                raise ConflictOrDeniedError(
                    "AGY ACP requires the configured public instance",
                    code="reused_daemon_requires_public",
                )
            self.native_config_root(cwd, env, loaded_config, authorized_instance=public)
            app_data = Path(public.root_dir) / "antigravity-cli"
            args.append("--include-default-customizations=false")
            # A resource launch receives its Gemini root from the generation renderer.
            # The empty case uses dedicated public directories outside the user's Gemini tree.
            empty_root = Path(public.root_dir) / "customizations"
            for candidate in (app_data, empty_root):
                guard_native_roots((candidate,), env, probe_descendants=False)
                try:
                    with safeio._directory_fd(candidate):
                        pass
                except FileNotFoundError:
                    pass
                except (PathError, OSError) as exc:
                    safeio.reraise_if_io_error(exc)
                    raise ConflictOrDeniedError(
                        "AGY public paths cannot be verified", code="unsafe_public_agy_root"
                    ) from None
            _validate_acp_plugin_projection(resolution)
            if not active:
                args.extend(_acp_root_args(empty_root, public.root_dir))
        else:
            if not parsed_args.is_standalone_probe:
                args.append("--no-server")
            ambient = os.path.abspath(os.path.join(cwd, safeio.resolve_home_dir(env), ".gemini"))
            provider = resolution.provider
            if provider is not None:
                if provider.allowed_origins:
                    raise ConflictOrDeniedError(
                        "AGY cannot enforce the selected provider endpoint lock",
                        code="endpoint_lock_violation",
                    )
                if provider.base_url is not None or (
                    provider.protocol != "native-oauth" or provider.auth_kind != "oauth"
                ):
                    raise ConflictOrDeniedError(
                        "AGY cannot bind the selected provider to its native service",
                        code="unverifiable_native_provider",
                    )
            _validate_standalone_plugins(loaded_config, resolution)
            private_selection = any(
                item is not None and item.visibility is not Visibility.PUBLIC
                for item in (resolution.model, resolution.provider, resolution.instance)
            )
            if not active and (root != ambient or private_selection):
                raise ConflictOrDeniedError(
                    "AGY standalone customization isolation is unverified",
                    code="agy_standalone_isolation_unverified",
                )
        selectors = (
            (("--agent", agent),)
            if acp
            else (
                ("--model", model),
                ("--effort", effort),
                ("--mode", mode),
                ("--agent", agent),
            )
        )
        for option, value in selectors:
            if value is not None:
                if option in parsed_args.joined_selectors:
                    args.append(f"{option}={value}")
                else:
                    args.extend((option, value))
        return LaunchProjection(
            tuple(args),
            {},
            effective_cwd=cwd,
        )

    def plan_resource_projection(
        self,
        parsed_args: ParsedHostArgs,
        resolution: EffectiveResolution,
        generation_root: str,
        items: tuple[ResourceRenderInput, ...],
    ) -> ResourceRenderPlan:
        plugins = _plugin_toggles(resolution)
        public_root = None
        if parsed_args.subcommand == "acp":
            instance = resolution.instance
            if (
                instance is None
                or instance.id != "public"
                or instance.visibility is not Visibility.PUBLIC
            ):
                raise ConflictOrDeniedError(
                    "AGY ACP requires the configured public instance",
                    code="missing_public_agy_root",
                )
            public_root = instance.root_dir
        return _render_resources(
            generation_root, items, public_root=public_root, plugin_toggles=plugins
        )

    def render_retained_projection(
        self,
        generation: ProjectionGeneration,
        generation_root: str,
        retained_items: tuple[ResourceRenderInput, ...],
    ) -> ResourceRenderPlan:
        return _render_resources(generation_root, retained_items, public_root=None)

    def managed_fields(self, target_relpath: str) -> tuple[ManagedFieldSpec, ...]:
        return ()

    def native_auth_fields(
        self,
        target_relpath: str,
        *,
        native_config: dict[str, object] | None = None,
        declared_mcp_env_vars: frozenset[str] = frozenset(),
    ) -> tuple[NativeAuthFieldSpec, ...]:
        if target_relpath != _MCP_CONFIG or native_config is None:
            return ()
        servers = native_config.get("mcpServers")
        if not isinstance(servers, dict):
            return ()
        fields = []
        for name, spec in servers.items():
            if not isinstance(spec, dict):
                continue
            for section in ("headers", "env"):
                values = spec.get(section)
                if not isinstance(values, dict):
                    continue
                for key in values:
                    if key in declared_mcp_env_vars or self._is_auth_key(key):
                        path = ("mcpServers", name, section, key)
                        pointer = "/" + "/".join(
                            part.replace("~", "~0").replace("/", "~1") for part in path
                        )
                        fields.append(NativeAuthFieldSpec(target_relpath, pointer))
        return tuple(fields)

    @staticmethod
    def _is_auth_key(key: str) -> bool:
        key = key.casefold().replace("_", "-")
        return key in AUTH_HEADERS or any(
            part in key for part in ("token", "api-key", "secret", "password")
        )

    def check_multi_instance_models(
        self,
        cwd: str,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        *,
        resolution: EffectiveResolution | None = None,
    ) -> MultiInstanceModelsCheck:
        return MultiInstanceModelsCheck(True, None, {})

    def verify_write_window(
        self,
        cwd: str,
        target_relpath: str,
        env: dict[str, str],
        *,
        authorized_instance: HostInstance | None = None,
    ) -> bool:
        # ACP/customization evidence cannot establish an exclusive native write window.
        return False


ADAPTER = AgyAdapter()
