"""Read-only observation of Pi's native settings and readiness."""

from __future__ import annotations

import json
import os
import re
import shutil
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
from sheba.safeio import safe_read_text
from sheba.types import (
    CapabilityState,
    EffectiveResolution,
    HostAdapterCapability,
    HostId,
    JsonValueType,
    LoadedConfig,
    PathError,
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


class PiAdapter(HostAdapter):
    host_id = HostId.PI
    binary_name = "pi"

    def capability(self) -> HostAdapterCapability:
        return validate_host_adapter_capability(
            HostAdapterCapability(
                host=self.host_id,
                pinned_version=None,
                subcommand_matrix={"": "fail_closed_unverified"},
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
        raise NotImplementedError

    def build_launch_projection(
        self,
        parsed_args: ParsedHostArgs,
        resolution: EffectiveResolution,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        real_binary: str,
    ) -> LaunchProjection:
        raise NotImplementedError

    def check_multi_instance_models(
        self, cwd: str, env: dict[str, str], loaded_config: LoadedConfig | None
    ) -> MultiInstanceModelsCheck:
        raise NotImplementedError

    def verify_write_window(self, cwd: str, target_relpath: str, env: dict[str, str]) -> bool:
        return False


ADAPTER = PiAdapter()
