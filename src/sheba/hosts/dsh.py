"""Fail-closed adapter for an unmodified, independently pinned dsh binary."""

from __future__ import annotations

from pathlib import Path

from sheba import safeio
from sheba.hosts.base import (
    HostAdapter,
    LaunchProjection,
    ManagedFieldSpec,
    MultiInstanceModelsCheck,
    NativeAuthFieldSpec,
    NativeObservation,
    NativeReadiness,
    ParsedHostArgs,
    resolve_configured_native_root,
    validate_host_adapter_capability,
)
from sheba.shim_state import (
    _read_binary_header,
    open_digest_pinned_binary,
    resolve_trusted_host_binary,
)
from sheba.types import (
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
    PathError,
)

# Set only after identifying a standalone native distribution.
_PINNED_VERSION: str | None = None
_PINNED_SHA256: str | None = None
_NATIVE_DEFAULT_ROOT: str | None = None
_PROBES = frozenset({"--version", "-V", "--help", "-h"})


class DshAdapter(HostAdapter):
    host_id = HostId.DSH
    binary_name = "dsh"

    @staticmethod
    def preset_blocker() -> str:
        """No PATH lookup or wrapper probe can qualify a DSH terminal."""
        if not (_PINNED_VERSION and _PINNED_SHA256):
            return "dsh_stable_artifact_unverified"
        return "dsh_core_tui_isolation_unverified"

    def prepare_import_observations(
        self,
        env: dict[str, str],
        machine_config: MachineConfig | None,
        global_config: GlobalConfig | None = None,
    ) -> object:
        from sheba.hosts.import_config import prepare_import_host

        return prepare_import_host(self.host_id, env, machine_config, global_config, files={})

    def extract_import_observations(
        self,
        env: dict[str, str],
        machine_config: MachineConfig | None,
        global_config: GlobalConfig | None = None,
    ) -> ImportHostProposal:
        from sheba.hosts.import_config import read_import_proposal

        return read_import_proposal(self.host_id, env, machine_config, global_config, files={})

    def capability(self) -> HostAdapterCapability:
        version = _PINNED_VERSION
        return validate_host_adapter_capability(
            HostAdapterCapability(
                host=self.host_id,
                pinned_version=version,
                accepted_launch_versions=() if version is None else (version,),
                subcommand_matrix={"": "fail_closed_unverified"},
                renderer_format_version=1,
                discovery_tree_read_only={},
            )
        )

    def _guard_roots(
        self, env: dict[str, str], config: LoadedConfig | None, instance: HostInstance | None
    ) -> None:
        resolve_configured_native_root(
            self.host_id,
            env,
            config,
            ambient_root=_NATIVE_DEFAULT_ROOT,
            authorized_instance=instance,
        )

    def observe_readonly(
        self,
        cwd: str,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        *,
        authorized_instance: HostInstance | None = None,
        resolution: EffectiveResolution | None = None,
    ) -> NativeObservation:
        self._guard_roots(env, loaded_config, authorized_instance)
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
            self.reject_incompatible_wrapper(binary)
            with open_digest_pinned_binary(binary, _PINNED_SHA256) as fd:
                if fd is not None and _PINNED_VERSION is not None:
                    return NativeObservation(
                        host_binary_status="available",
                        host_binary_version=_PINNED_VERSION,
                        blockers=("dsh_isolation_unverified",),
                    )
        except (HostUnavailableError, ConflictOrDeniedError, InvalidInputError) as exc:
            status = "missing" if exc.code == "missing_host_binary" else "unverified"
            return NativeObservation(host_binary_status=status, blockers=(exc.code,))
        except (OSError, PathError) as exc:
            safeio.reraise_if_io_error(exc)
            if isinstance(exc, PathError):
                return NativeObservation(blockers=(exc.code,))
        return NativeObservation(blockers=("dsh_standalone_binary_unverified",))

    def effective_native_readiness_readonly(
        self,
        cwd: str,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        resolution: EffectiveResolution,
        parsed: ParsedHostArgs | None = None,
    ) -> NativeReadiness:
        self._guard_roots(
            env,
            loaded_config,
            resolution.instance if resolution.authorization_verdict == "allowed" else None,
        )
        return NativeReadiness()

    def parse_args(self, host_args: list[str], default_cwd: str) -> ParsedHostArgs:
        # Standalone metadata probes may pass through. Ordinary commands require
        # evidence for the native argument grammar as well as root isolation.
        return ParsedHostArgs(
            None,
            "fail_closed_unverified",
            len(host_args) == 1 and host_args[0] in _PROBES,
            default_cwd,
            passthrough_args=tuple(host_args),
        )

    def reject_incompatible_wrapper(self, binary: str) -> None:
        path = Path(binary)
        try:
            header = _read_binary_header(path, path.stat())
        except OSError as exc:
            safeio.reraise_if_io_error(exc)
            raise HostUnavailableError(
                "dsh binary could not be inspected", code="invalid_host_binary"
            ) from None
        if "agentcfg" in path.parts or (
            header.startswith(b"#!")
            and any(marker in header for marker in (b"agentcfg", b"dsh-config"))
        ):
            raise HostUnavailableError(
                "dsh requires a pinned standalone binary. The agentcfg wrapper is incompatible",
                code="incompatible_dsh_wrapper",
            )

    def build_launch_projection(
        self,
        parsed_args: ParsedHostArgs,
        resolution: EffectiveResolution,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        real_binary: str,
    ) -> LaunchProjection:
        self._guard_roots(env, loaded_config, resolution.instance)
        self.reject_incompatible_wrapper(real_binary)
        with open_digest_pinned_binary(real_binary, _PINNED_SHA256) as fd:
            if fd is None or _PINNED_VERSION is None:
                raise HostUnavailableError(
                    "dsh requires a pinned standalone binary",
                    code="dsh_standalone_binary_unverified",
                )
        raise ConflictOrDeniedError(
            "dsh native isolation has no pinned L2 evidence", code="dsh_isolation_unverified"
        )

    def managed_fields(self, target_relpath: str) -> tuple[ManagedFieldSpec, ...]:
        return ()

    def native_auth_fields(
        self,
        target_relpath: str,
        *,
        native_config: dict[str, object] | None = None,
        declared_mcp_env_vars: frozenset[str] = frozenset(),
    ) -> tuple[NativeAuthFieldSpec, ...]:
        return ()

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
        return False


ADAPTER = DshAdapter()
