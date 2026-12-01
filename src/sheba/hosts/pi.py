"""Pi launch projection and read-only observation of native settings."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
from collections.abc import Iterator, Sequence
from pathlib import Path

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
from sheba.safeio import _directory_fd, safe_read_text
from sheba.types import (
    CapabilityState,
    ConflictOrDeniedError,
    EffectiveResolution,
    HostAdapterCapability,
    HostId,
    InvalidInputError,
    JsonValueType,
    LoadedConfig,
    PathError,
    PiModelNativeCompat,
    SourceLayer,
    TargetPurpose,
    WriteTargetAdmission,
)

_PROJECT_SETTINGS = ".pi/settings.json"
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


def _reject_constant(_value: str) -> None:
    raise ValueError("non-finite JSON constant")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def _read_json_object(root: str | Path, path: str) -> tuple[dict[str, object], os.stat_result]:
    text, info = safe_read_text(root, path)
    data = json.loads(
        text.removeprefix("\ufeff"),
        parse_constant=_reject_constant,
        object_pairs_hook=_unique_object,
    )
    if not isinstance(data, dict):
        raise ValueError("expected a JSON object")
    return data, info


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


def _observe_binary(binary: str, path: str) -> tuple[str, str | None]:
    executable = shutil.which(binary, path=path)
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
                if entry.name.startswith(".") or entry.name in {"node_modules", "sessions"}:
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


def _local_path(path: str, cwd: str, home: str) -> str:
    if path == "~":
        path = home
    elif path.startswith("~/"):
        path = os.path.join(home, path[2:])
    return os.path.join(cwd, path)


def _project_extensions(
    parsed: ParsedHostArgs, resolution: EffectiveResolution, agent_dir: str, home: str
) -> tuple[list[str], tuple[str, ...]]:
    enabled = [plugin for plugin in resolution.plugins_enabled if plugin.host is HostId.PI]
    disabled = [
        plugin.native_ref for plugin in resolution.plugins_disabled if plugin.host is HostId.PI
    ]
    if not enabled and not disabled:
        return [], parsed.passthrough_args

    restrict_discovery = bool(disabled) or any(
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
    discovered: list[str] = []
    if keep_discovered or any(ref.startswith("ext:") for ref in (*enabled_refs, *disabled)):
        discovered = _extension_entries(os.path.join(agent_dir, "extensions"))
        project_entries = _extension_entries(os.path.join(cwd, ".pi", "extensions"))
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

    def resolve_ref(ref: str) -> str:
        if not ref.startswith("ext:"):
            return ref
        name = ref.removeprefix("ext:")
        matches = [
            entry
            for entry in discovered
            if (path := Path(entry)).stem == name
            or (path.name in _EXTENSION_INDEXES and path.parent.name == name)
        ]
        if len(matches) > 1:
            raise ConflictOrDeniedError("Pi extension identifier matches multiple entries")
        return matches[0] if matches else name

    indexed = {
        path.parent: path
        for entry in discovered
        if (path := Path(entry)).name in _EXTENSION_INDEXES
    }

    def path_key(ref: str) -> Path:
        path = Path(os.path.realpath(_local_path(ref, cwd, home)))
        return indexed.get(path, path)

    disabled_paths = {path_key(resolve_ref(ref)) for ref in disabled}
    refs = enabled_refs + (discovered if keep_discovered else [])
    seen: set[Path] = set()
    argv = ["--no-extensions"] if restrict_discovery else []
    passthrough = parsed.passthrough_args
    if restrict_discovery:
        kept = []
        for flag, value, raw in groups:
            if flag in _NO_EXTENSIONS:
                continue
            if disabled and flag == "--extension" and value is not None:
                key = path_key(value)
                if key not in seen:
                    seen.add(key)
                    argv.extend(("-e", value))
                continue
            kept.extend(raw)
        passthrough = tuple(kept)
    if not disabled:
        seen.update(path_key(ref) for ref in parsed.caller_extensions)

    for ref in refs:
        ref = resolve_ref(ref)
        key = path_key(ref)
        if key in seen or key in disabled_paths or any(p in disabled_paths for p in key.parents):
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
                pinned_version=None,
                subcommand_matrix={"": _STANDALONE_KIND},
                config_observe_state=CapabilityState.PASSED,
                write_targets={
                    _PROJECT_SETTINGS: WriteTargetAdmission(
                        target_relpath=_PROJECT_SETTINGS, purpose=TargetPurpose.SHARED_HOST_CONFIG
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
        self, cwd: str, env: dict[str, str], loaded_config: LoadedConfig | None
    ) -> NativeObservation:
        agent_dir = env.get("PI_CODING_AGENT_DIR") or os.path.join(
            env.get("HOME", ""), ".pi", "agent"
        )
        binary = self.binary_name
        instance_dirs = [agent_dir]
        if loaded_config is not None:
            machine = loaded_config.machine_config
            host = machine.hosts.get(self.host_id) if machine is not None else None
            if host is not None:
                binary = host.binary or binary
                if host.agent_dir:
                    instance_dirs.append(host.agent_dir)
                instance_dirs.extend(instance.root_dir for instance in host.instances.values())
            instance_dirs.extend(
                instance.root_dir
                for instance in loaded_config.instances.values()
                if instance.host is self.host_id
            )
        affected_instances = []
        for path in instance_dirs:
            if path:
                try:
                    affected_instances.append(os.path.realpath(path))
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

        fields = {
            field.pointer: settings[field.pointer[1:]]
            for field in _MANAGED_FIELDS
            if field.pointer[1:] in settings
        }
        provider = fields.get("/defaultProvider")
        model = fields.get("/defaultModel")
        binary_status, version = _observe_binary(binary, env.get("PATH", ""))
        trust_verdict, trust_source = _observe_trust(cwd, agent_dir)
        return NativeObservation(
            provider=provider if isinstance(provider, str) else None,
            model=model if isinstance(model, str) else None,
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

        argv = [real_binary]
        model = resolution.model
        provider = resolution.provider.id if resolution.provider is not None else None
        model_id = (resolution.remote_model_id or model.id) if model is not None else None
        if loaded_config is None and model_id is None and provider is None:
            provider, model_id = parsed_args.cli_provider, parsed_args.cli_model
        if provider is not None:
            argv.extend(("--provider", provider))
        if model_id is not None:
            argv.extend(("--model", model_id))

        cwd = parsed_args.effective_cwd
        home = env.get("HOME") or os.path.expanduser("~")
        discovery_root = os.path.normpath(
            _local_path(agent_dir or os.path.join(home, ".pi", "agent"), cwd, home)
        )
        extension_args, passthrough = _project_extensions(
            parsed_args, resolution, discovery_root, home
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
        raise NotImplementedError

    def verify_write_window(self, cwd: str, target_relpath: str, env: dict[str, str]) -> bool:
        return False


ADAPTER = PiAdapter()
