"""Shared contracts for native host adapters."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import PureWindowsPath

from sheba.types import (
    VALID_SUBCOMMAND_KINDS,
    CapabilityState,
    EffectiveResolution,
    ExitCode,
    HostAdapterCapability,
    HostId,
    HostInstance,
    InvalidInputError,
    JsonValueType,
    LoadedConfig,
    PathError,
    ProviderRoute,
    TargetPurpose,
    WriteTargetAdmission,
)

TYPE_CHECKING = False
if TYPE_CHECKING:
    from types import TracebackType
    from typing import Protocol
else:
    Protocol = object


def _is_subcommand_kind(kind: object) -> bool:
    return isinstance(kind, str) and kind in VALID_SUBCOMMAND_KINDS


@dataclass(frozen=True)
class ManagedFieldSpec:
    """Declare an adapter-managed JSON Pointer and its expected value type."""

    pointer: str
    expected_type: JsonValueType
    required_for_sync: bool = True


@dataclass(frozen=True)
class NativeAuthFieldSpec:
    """Identify a native auth leaf for the pre-diff credential-reference guard."""

    target_relpath: str
    pointer: str
    description: str = ""


@dataclass(frozen=True)
class ParsedHostArgs:
    """Normalized host arguments, including the exact full subcommand path."""

    subcommand: str | None
    subcommand_kind: str
    is_standalone_probe: bool
    effective_cwd: str
    cli_profile: str | None = None
    cli_model: str | None = None
    cli_provider: str | None = None
    cli_config_overrides: dict[str, str] = field(default_factory=dict)
    passthrough_args: tuple[str, ...] = ()
    has_remote: bool = False
    has_code_mode_host: bool = False
    has_worktree: bool = False
    has_no_daemon: bool = False
    has_oss_or_local_provider: bool = False
    caller_extensions: tuple[str, ...] = ()
    mode_rpc: bool = False
    has_unverifiable_session_workspace: bool = False
    can_restore_session_model: bool = False
    parsed_groups: tuple[tuple[str, str | None, tuple[str, ...]], ...] = ()

    def __post_init__(self) -> None:
        if not _is_subcommand_kind(self.subcommand_kind):
            raise InvalidInputError(
                "invalid parsed host subcommand kind", code="invalid_subcommand_kind"
            )


@dataclass(frozen=True)
class NativeObservation:
    """Read-only observations of native config, trust, policy, and binary metadata."""

    provider: str | None = None
    model: str | None = None
    source: str | None = None
    config_observe_status: CapabilityState = CapabilityState.UNVERIFIED
    affected_instances: tuple[str, ...] = ()
    host_binary_status: str = "unverified"
    host_binary_version: str | None = None
    native_trust_verdict: str = "unverified"
    native_trust_source: str | None = None
    host_managed_policy_status: str = "unverified"
    host_managed_policy_source: str | None = None
    # Parsed values keyed by JSON Pointer for the baseline drift comparison.
    observed_managed_fields: dict[str, object] = field(default_factory=dict)
    observed_target_relpath: str | None = None
    observed_target_dev: int | None = None
    observed_target_ino: int | None = None
    observed_target_unreadable: bool = False
    blockers: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if (
            not isinstance(self.config_observe_status, CapabilityState)
            or self.host_binary_status not in ("available", "missing", "unverified")
            or self.native_trust_verdict not in ("trusted", "untrusted", "unknown", "unverified")
            or self.host_managed_policy_status not in ("none", "enforced", "unverified")
        ):
            raise InvalidInputError("invalid native observation status", code="invalid_observation")


@dataclass(frozen=True)
class NativeReadiness:
    """Effective native catalog routes and redacted readiness blockers."""

    providers: tuple[ProviderRoute, ...] = ()
    blockers: tuple[str, ...] = ()
    native_env_vars: tuple[tuple[str, bool], ...] = ()
    startup_env_updates: tuple[tuple[str, str], ...] = ()
    extra_scrub_vars: frozenset[str] = frozenset()


@dataclass(frozen=True)
class LaunchProjection:
    """Native argv starting with the real binary and the verified launch environment updates."""

    argv: tuple[str, ...]
    env_updates: dict[str, str]
    extra_scrub_vars: frozenset[str] = frozenset()
    effective_cwd: str = ""
    effective_provider: ProviderRoute | None = None
    effective_providers: tuple[ProviderRoute, ...] = ()


class WriteWindowHandle(Protocol):
    """Context manager that holds an exclusive native write window for its lifetime."""

    def __enter__(self) -> object: ...

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
        /,
    ) -> bool | None: ...


@dataclass(frozen=True)
class MultiInstanceModelsCheck:
    """Endpoint consistency result and affected models.json digests for the locked re-read."""

    ok: bool
    reason: str | None
    models_json_digests: dict[str, str]


def validate_write_target_admission(admission: WriteTargetAdmission) -> WriteTargetAdmission:
    """Validate one target's declaration and require both proofs for admission."""
    code = "invalid_write_target_admission"
    if not isinstance(admission, WriteTargetAdmission):
        raise InvalidInputError("write target must be a WriteTargetAdmission", code=code)

    path = admission.target_relpath
    if (
        not isinstance(path, str)
        or "\x00" in path
        or "\\" in path
        or any(part in ("", ".", "..") for part in path.split("/"))
        or PureWindowsPath(path).drive
    ):
        raise PathError(
            "write target must be a safe relative path", exit_code=ExitCode.CONFLICT_OR_DENIED
        )

    if not isinstance(admission.purpose, TargetPurpose):
        raise InvalidInputError("write target purpose must be a TargetPurpose", code=code)

    version_state = admission.version_write_window_state
    write_state = admission.real_state_changing_write_state
    if not isinstance(version_state, CapabilityState) or not isinstance(
        write_state, CapabilityState
    ):
        raise InvalidInputError("write target states must be CapabilityState values", code=code)

    expected = version_state is CapabilityState.PASSED and write_state is CapabilityState.PASSED
    if admission.admitted is not expected:
        raise InvalidInputError(
            "write target admission does not match its evidence states", code=code
        )

    return admission


def validate_host_adapter_capability(cap: HostAdapterCapability) -> HostAdapterCapability:
    """Validate an adapter's capability states, subcommand matrix, and target map."""
    code = "invalid_host_adapter_capability"
    if not isinstance(cap, HostAdapterCapability) or not isinstance(cap.host, HostId):
        raise InvalidInputError("adapter capability must declare a valid HostId", code=code)
    if cap.pinned_version is not None and not isinstance(cap.pinned_version, str):
        raise InvalidInputError("adapter pinned version must be a string or None", code=code)
    if not isinstance(cap.subcommand_matrix, dict) or any(
        not isinstance(path, str) or not _is_subcommand_kind(kind)
        for path, kind in cap.subcommand_matrix.items()
    ):
        raise InvalidInputError("invalid adapter subcommand matrix", code=code)

    states = (cap.launch_projection_state, cap.plugin_toggle_state, cap.config_observe_state)
    if any(not isinstance(state, CapabilityState) for state in states):
        raise InvalidInputError("adapter states must be CapabilityState values", code=code)

    if not isinstance(cap.write_targets, dict):
        raise InvalidInputError("adapter write targets must be a dict", code=code)
    for path, admission in cap.write_targets.items():
        validate_write_target_admission(admission)
        if not isinstance(path, str) or path != admission.target_relpath:
            raise InvalidInputError("write target key must match the admission path", code=code)

    return cap


class HostAdapter(Protocol):
    """Host-specific behavior used by the CLI, launch, and native-file operations."""

    host_id: HostId
    binary_name: str

    def capability(self) -> HostAdapterCapability: ...

    def managed_fields(self, target_relpath: str) -> tuple[ManagedFieldSpec, ...]: ...

    def native_auth_fields(
        self,
        target_relpath: str,
        *,
        native_config: dict[str, object] | None = None,
        declared_mcp_env_vars: frozenset[str] = frozenset(),
    ) -> tuple[NativeAuthFieldSpec, ...]: ...

    def observe_readonly(
        self, cwd: str, env: dict[str, str], loaded_config: LoadedConfig | None
    ) -> NativeObservation: ...

    def parse_args(self, host_args: list[str], default_cwd: str) -> ParsedHostArgs: ...

    def build_launch_projection(
        self,
        parsed_args: ParsedHostArgs,
        resolution: EffectiveResolution,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        real_binary: str,
    ) -> LaunchProjection: ...

    def check_multi_instance_models(
        self,
        cwd: str,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        *,
        resolution: EffectiveResolution | None = None,
    ) -> MultiInstanceModelsCheck: ...

    def verify_write_window(
        self,
        cwd: str,
        target_relpath: str,
        env: dict[str, str],
        *,
        authorized_instance: HostInstance | None = None,
    ) -> bool: ...
