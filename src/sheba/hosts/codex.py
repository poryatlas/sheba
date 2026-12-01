"""Read-only observation of Codex native configuration."""

from __future__ import annotations

import os
import shutil
import tomllib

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
    LoadedConfig,
    PathError,
)

_CONFIG_PATH = "config.toml"
_CONFIG_SOURCE = "CODEX_HOME/config.toml"


def _read_toml(codex_home: str, relpath: str) -> dict[str, object]:
    text, _ = safe_read_text(codex_home, relpath)
    return tomllib.loads(text)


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


def _managed_policy_source(codex_home: str) -> str | None:
    for relpath in ("managed_config.toml", "requirements.toml"):
        try:
            if _read_toml(codex_home, relpath):
                return f"CODEX_HOME/{relpath}"
        except (FileNotFoundError, PathError, ValueError, RecursionError):
            continue
    return None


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
                launch_projection_state=CapabilityState.UNVERIFIED,
                plugin_toggle_state=CapabilityState.UNVERIFIED,
                config_observe_state=CapabilityState.PASSED,
                write_targets={},
            )
        )

    def managed_fields(self, target_relpath: str) -> tuple[ManagedFieldSpec, ...]:
        return ()

    def native_auth_fields(self, target_relpath: str) -> tuple[NativeAuthFieldSpec, ...]:
        return ()

    def observe_readonly(
        self, cwd: str, env: dict[str, str], loaded_config: LoadedConfig | None
    ) -> NativeObservation:
        machine_config = loaded_config.machine_config if loaded_config else None
        host_config = machine_config.hosts.get(self.host_id) if machine_config else None
        binary = host_config.binary if host_config and host_config.binary else self.binary_name
        # Even --version may initialize Codex state. Only check executable presence.
        binary_found = shutil.which(binary, path=env.get("PATH", "")) is not None

        codex_home = os.path.realpath(
            env.get("CODEX_HOME") or os.path.join(env.get("HOME", ""), ".codex")
        )
        config: dict[str, object] = {}
        source = None
        blockers: tuple[str, ...] = ()
        try:
            config = _read_toml(codex_home, _CONFIG_PATH)
        except FileNotFoundError:
            status = CapabilityState.UNVERIFIED
        except PathError:
            status = CapabilityState.FAILED
            blockers = (f"{_CONFIG_SOURCE} could not be read safely",)
        except (ValueError, RecursionError):
            status = CapabilityState.FAILED
            source = _CONFIG_SOURCE
            blockers = (f"{_CONFIG_SOURCE} could not be parsed as TOML",)
        else:
            status = CapabilityState.PASSED
            source = _CONFIG_SOURCE

        provider = config.get("model_provider")
        model = config.get("model")
        trust_verdict = _native_trust_verdict(config.get("projects"), cwd)
        policy_source = _managed_policy_source(codex_home)
        return NativeObservation(
            provider=provider if isinstance(provider, str) else None,
            model=model if isinstance(model, str) else None,
            source=source,
            config_observe_status=status,
            affected_instances=(codex_home,),
            host_binary_status="unverified" if binary_found else "missing",
            native_trust_verdict=trust_verdict,
            native_trust_source=_CONFIG_SOURCE if trust_verdict != "unverified" else None,
            host_managed_policy_status="enforced" if policy_source else "unverified",
            host_managed_policy_source=policy_source,
            blockers=blockers,
        )

    def parse_args(self, host_args: list[str], default_cwd: str) -> ParsedHostArgs:
        raise NotImplementedError("Codex launch argument parsing is unavailable")

    def build_launch_projection(
        self,
        parsed_args: ParsedHostArgs,
        resolution: EffectiveResolution,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        real_binary: str,
    ) -> LaunchProjection:
        raise NotImplementedError("Codex launch projection is unavailable")

    def check_multi_instance_models(
        self, cwd: str, env: dict[str, str], loaded_config: LoadedConfig | None
    ) -> MultiInstanceModelsCheck:
        return MultiInstanceModelsCheck(
            ok=False, reason="Codex native writes are unavailable", models_json_digests={}
        )

    def verify_write_window(self, cwd: str, target_relpath: str, env: dict[str, str]) -> bool:
        return False


ADAPTER = CodexAdapter()
