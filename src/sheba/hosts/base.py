"""Shared contracts for native host adapters."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath

from sheba import safeio
from sheba.types import (
    HEX64_RE,
    HOST_ENTRY_MODES,
    ID_RE,
    VALID_SUBCOMMAND_KINDS,
    VALID_UNMET_REASONS,
    CapabilityState,
    ConflictOrDeniedError,
    EffectiveResolution,
    ExecutionStatus,
    ExitCode,
    GlobalConfig,
    HostAdapterCapability,
    HostId,
    HostInstance,
    HostResourceEvidence,
    ImportHostProposal,
    InvalidInputError,
    JsonValueType,
    LoadedConfig,
    MachineConfig,
    McpTransport,
    PathError,
    ProjectionGeneration,
    ProjectionItemRecord,
    ProviderRoute,
    ResourceKind,
    SharedResourceSelection,
    TargetPurpose,
    WriteTargetAdmission,
    is_valid_host_version,
)

AUTH_HEADERS = frozenset({"api-key", "authorization", "proxy-authorization", "x-api-key"})

TYPE_CHECKING = False
if TYPE_CHECKING:
    from types import TracebackType
    from typing import Literal, Protocol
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

    pi_mode: Literal["text", "json", "rpc"] = field(default="text", kw_only=True)
    pi_print: bool = field(default=False, kw_only=True)
    pi_assistant: bool = field(default=True, kw_only=True)
    agy_print: bool = field(default=False, kw_only=True)
    agy_interactive: bool = field(default=False, kw_only=True)
    codex_exec: bool = field(default=False, kw_only=True)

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
    provider_env_keys: tuple[tuple[str, str], ...] = ()
    startup_env_updates: tuple[tuple[str, str], ...] = ()
    extra_scrub_vars: frozenset[str] = frozenset()
    pi_daily: object | None = None


@dataclass(frozen=True)
class LaunchProjection:
    """Native argv starting with the real binary and the verified launch environment updates."""

    argv: tuple[str, ...]
    env_updates: dict[str, str]
    extra_scrub_vars: frozenset[str] = frozenset()
    effective_cwd: str = ""
    effective_provider: ProviderRoute | None = None
    effective_providers: tuple[ProviderRoute, ...] = ()
    uses_clone_grant: bool = False
    extension_identities: tuple[tuple[str, int, int, int, int], ...] = ()
    pi_daily: object | None = None


@dataclass(frozen=True)
class ResourceRenderOutput:
    """Materialized bytes and owners at a generation-relative UTF-8+surrogateescape path."""

    relative_path: str
    content: bytes
    contributors: tuple[str, ...]
    exec_bits: int = 0


@dataclass(frozen=True)
class ResourceRenderInput:
    """Collected and authorized inputs for an adapter's pure resource renderer."""

    item: ProjectionItemRecord
    files: tuple[ResourceRenderOutput, ...] = ()
    mcp: Mapping[str, object] | None = None


@dataclass(frozen=True)
class ResourceRenderPlan:
    """In-memory generation output and launch overrides for its final paths."""

    item_outputs: tuple[ResourceRenderOutput, ...] = ()
    native_outputs: tuple[ResourceRenderOutput, ...] = ()
    args: tuple[str, ...] = ()
    env_updates: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class SharedTargetSpec:
    """A closed logical target and the configuration surface it can manage."""

    target_relpath: str
    root_kind: Literal["worktree", "native"]
    allowed_kinds: tuple[ResourceKind, ...] = ()
    managed_section: str | None = None


_SHARED_TARGETS: dict[HostId, dict[str, SharedTargetSpec]] = {
    HostId.PI: {
        "project_settings": SharedTargetSpec(".pi/settings.json", "worktree"),
        "project_models": SharedTargetSpec(".pi/models.json", "worktree"),
    },
    HostId.CODEX: {
        "user_config": SharedTargetSpec(
            "config.toml", "native", (ResourceKind.MCP,), "[mcp_servers.<id>]"
        )
    },
    HostId.DSH: {},
    HostId.AGY: {
        "user_mcp_config": SharedTargetSpec(
            "config/mcp_config.json", "native", (ResourceKind.MCP,), "/mcpServers/<id>"
        ),
        "user_plugins": SharedTargetSpec(
            "config/config.json",
            "native",
            (ResourceKind.SKILL, ResourceKind.RULE),
            "/plugins/sheba-<kind>-<id>/enabled",
        ),
    },
}
NATIVE_TARGET_IDS = tuple(
    sorted({target for targets in _SHARED_TARGETS.values() for target in targets})
)


def shared_targets(host: HostId) -> dict[str, SharedTargetSpec]:
    """Return the logical selectors for a host, including legacy Pi project targets."""
    return _SHARED_TARGETS[host].copy()


def validate_shared_resource_selection(
    host: HostId, target_id: str, selection: SharedResourceSelection
) -> SharedTargetSpec:
    """Verify a host's opt-in lists against the target's closed resource surface."""
    target = _SHARED_TARGETS[host].get(target_id)
    code = "invalid_shared_resource_selection"
    if (
        target is None
        or not target.allowed_kinds
        or not isinstance(selection, SharedResourceSelection)
    ):
        raise InvalidInputError("invalid shared resource target", code=code)
    for kind, selected in (
        (ResourceKind.SKILL, selection.skills),
        (ResourceKind.MCP, selection.mcps),
        (ResourceKind.RULE, selection.rules),
    ):
        if (
            not isinstance(selected, tuple)
            or (selected and kind not in target.allowed_kinds)
            or any(
                not isinstance(name, str)
                or not ID_RE.fullmatch(name)
                or safeio.contains_secret_component(name)
                or (target_id == "user_plugins" and len(f"sheba-{kind}-{name}") > 64)
                for name in selected
            )
        ):
            raise InvalidInputError("invalid shared resource IDs or kinds", code=code)
    return target


def guard_native_roots(
    candidates: Iterable[str | Path | None],
    env: dict[str, str],
    *,
    probe_descendants: bool = True,
) -> None:
    """Prevent ambient or selected native roots from adopting a Sheba projection."""
    if safeio.paths_overlap_projection_root(candidates, env, probe_descendants=probe_descendants):
        raise ConflictOrDeniedError(
            "native root overlaps a Sheba projection", code="projected_root_reuse_denied"
        )


def guard_native_roots_before_private_denial(
    candidates: Iterable[str | Path | None],
    env: dict[str, str],
    denied_roots: Sequence[str],
) -> None:
    """Enforce projection-root denial first without probing inside denied private roots."""
    from sheba.shim_state import path_uses_denied_instance_root

    items = tuple(candidates)
    guard_native_roots(items, env, probe_descendants=False)
    non_denied = tuple(
        item
        for item in items
        if item is not None
        and item != ""
        and (
            not denied_roots
            or not path_uses_denied_instance_root(
                (item, Path(item) / "sheba"), denied_roots, check_overlap=True
            )
        )
    )
    if non_denied:
        guard_native_roots(non_denied, env, probe_descendants=True)


def resolve_configured_native_root(
    host: HostId,
    env: dict[str, str],
    config: LoadedConfig | None,
    *,
    ambient_root: str | None,
    authorized_instance: HostInstance | None,
) -> str | None:
    """Resolve a root_dir-based host without opening content in its native directories."""
    from sheba.shim_state import denied_private_instance_roots, path_uses_denied_instance_root

    machine = config.machine_config if config is not None else None
    settings = machine.hosts.get(host) if machine is not None else None
    primary = settings.root_dir if settings is not None else None
    public = settings.public_root_dir if settings is not None else None
    instances = config.instances.values() if config is not None else ()
    host_instances = tuple(inst for inst in instances if inst.host is host)
    denied_roots = denied_private_instance_roots(instances, authorized_instance=authorized_instance)
    selected = authorized_instance.root_dir if authorized_instance is not None else primary
    selected = selected or ambient_root
    guard_native_roots_before_private_denial(
        (ambient_root, selected, primary, public, *(inst.root_dir for inst in host_instances)),
        env,
        denied_roots,
    )
    if public is not None:
        private = (
            ambient_root,
            primary,
            *(inst.root_dir for inst in host_instances if inst.id != "public"),
        )
        try:
            overlaps = any(safeio.directories_overlap(public, root) for root in private if root)
        except PathError as exc:
            safeio.reraise_if_io_error(exc)
            raise ConflictOrDeniedError(
                f"{host} public root cannot be verified", code=f"{host}_public_root_unverified"
            ) from None
        if overlaps:
            raise ConflictOrDeniedError(
                f"{host} public root overlaps a private native root",
                code=f"{host}_public_root_overlap",
            )
    if selected is not None and path_uses_denied_instance_root(
        (selected,), denied_roots, check_overlap=True
    ):
        raise ConflictOrDeniedError(
            "native instance root requires authorization", code="private_instance_denied"
        )
    return selected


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
    if type(admission.covers_plugin_packages) is not bool:
        raise InvalidInputError("write window package coverage must be a bool", code=code)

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


def validate_host_resource_evidence(evidence: HostResourceEvidence) -> HostResourceEvidence:
    """Validate a pinned observation without promoting partial or blocked evidence."""
    code = "invalid_host_resource_evidence"
    if not isinstance(evidence, HostResourceEvidence):
        raise InvalidInputError("invalid host resource evidence", code=code)
    if (
        not isinstance(evidence.host, HostId)
        or evidence.entry_mode not in HOST_ENTRY_MODES[evidence.host]
        or (
            evidence.version is not None
            and (
                not is_valid_host_version(evidence.version)
                or safeio.redact_host_version(evidence.version) != evidence.version
            )
        )
        or (
            evidence.binary_sha256 is not None
            and (
                not isinstance(evidence.binary_sha256, str)
                or not HEX64_RE.fullmatch(evidence.binary_sha256)
            )
        )
        or not isinstance(evidence.resource_kind, ResourceKind)
        or not isinstance(evidence.execution_status, ExecutionStatus)
        or not isinstance(evidence.evidence_notes, str)
        or "\0" in evidence.evidence_notes
        or safeio.contains_secret_component(evidence.evidence_notes)
    ):
        raise InvalidInputError("invalid host resource evidence fields", code=code)

    stages = (evidence.projected, evidence.enumerated, evidence.selected)
    state = evidence.capability_state
    if any(not isinstance(value, CapabilityState) for value in (*stages, state)):
        raise InvalidInputError("invalid host resource evidence states", code=code)
    if evidence.resource_kind is ResourceKind.MCP:
        if not (
            isinstance(evidence.mcp_transport, McpTransport)
            or (evidence.mcp_transport is None and state is CapabilityState.UNMET)
        ):
            raise InvalidInputError("invalid MCP evidence transport", code=code)
    elif evidence.mcp_transport is not None:
        raise InvalidInputError("only MCP evidence can specify a transport", code=code)

    if state is CapabilityState.UNMET:
        if not isinstance(evidence.unmet_reason, str) or evidence.unmet_reason not in (
            VALID_UNMET_REASONS
        ):
            raise InvalidInputError("invalid host resource unmet reason", code=code)
    elif evidence.unmet_reason is not None:
        raise InvalidInputError("unmet reason requires an unmet capability", code=code)

    status = evidence.execution_status
    if (
        (
            state in (CapabilityState.PASSED, CapabilityState.UNMET)
            and (
                status is not ExecutionStatus.PASS
                or evidence.version is None
                or evidence.binary_sha256 is None
            )
        )
        or (state is CapabilityState.PASSED and set(stages) != {CapabilityState.PASSED})
        or (
            status is ExecutionStatus.NOT_RUN
            and (
                state is not CapabilityState.UNVERIFIED
                or any(stage is not CapabilityState.UNVERIFIED for stage in stages)
            )
        )
        or (status is ExecutionStatus.BLOCKED and state is not CapabilityState.UNVERIFIED)
    ):
        raise InvalidInputError("host resource evidence does not support its capability", code=code)
    return evidence


def serialize_host_resource_evidence(evidence: HostResourceEvidence) -> dict[str, object]:
    """Return a validated JSON-compatible record with the closed evidence field set."""
    validated = validate_host_resource_evidence(evidence)
    return {
        "host": validated.host.value,
        "version": validated.version,
        "binary_sha256": validated.binary_sha256,
        "entry_mode": validated.entry_mode,
        "resource_kind": validated.resource_kind.value,
        "mcp_transport": (
            validated.mcp_transport.value if validated.mcp_transport is not None else None
        ),
        "projected": validated.projected.value,
        "enumerated": validated.enumerated.value,
        "selected": validated.selected.value,
        "execution_status": validated.execution_status.value,
        "capability_state": validated.capability_state.value,
        "unmet_reason": validated.unmet_reason,
        "evidence_notes": validated.evidence_notes,
    }


class HostAdapter(Protocol):
    """Host-specific behavior used by the CLI, launch, and native-file operations."""

    host_id: HostId
    binary_name: str

    def capability(self) -> HostAdapterCapability: ...

    def shared_targets(self) -> dict[str, SharedTargetSpec]:
        return shared_targets(self.host_id)

    def plan_resource_projection(
        self,
        parsed_args: ParsedHostArgs,
        resolution: EffectiveResolution,
        generation_root: str,
        items: tuple[ResourceRenderInput, ...],
    ) -> ResourceRenderPlan:
        """Plan isolated discovery from verified inputs, with zero filesystem I/O."""
        raise ConflictOrDeniedError(
            "host resource projection is unverified", code="resource_projection_unverified"
        )

    def render_retained_projection(
        self,
        generation: ProjectionGeneration,
        generation_root: str,
        retained_items: tuple[ResourceRenderInput, ...],
    ) -> ResourceRenderPlan:
        """Return a pure plan whose native outputs use only verified retained inputs.

        The engine preserves retained item files and only applies the plan's native outputs.
        Their paths must be a subset of the generation's indexed native paths.
        """
        raise ConflictOrDeniedError(
            "host resource projection is unverified", code="resource_projection_unverified"
        )

    def prepare_import_observations(
        self,
        env: dict[str, str],
        machine_config: MachineConfig | None,
        global_config: GlobalConfig | None = None,
    ) -> object:
        """Prepare allowlisted host import state for single- or multi-host dry-run import."""
        return self.extract_import_observations(env, machine_config, global_config)

    def extract_import_observations(
        self,
        env: dict[str, str],
        machine_config: MachineConfig | None,
        global_config: GlobalConfig | None = None,
    ) -> ImportHostProposal:
        """Extract allowlisted settings read-only. The default exposes no import surfaces."""
        return ImportHostProposal(self.host_id, "absent", None, (), (), ExitCode.SUCCESS)

    def managed_fields(self, target_relpath: str) -> tuple[ManagedFieldSpec, ...]: ...

    def native_auth_fields(
        self,
        target_relpath: str,
        *,
        native_config: dict[str, object] | None = None,
        declared_mcp_env_vars: frozenset[str] = frozenset(),
    ) -> tuple[NativeAuthFieldSpec, ...]: ...

    def observe_readonly(
        self,
        cwd: str,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        *,
        resolution: EffectiveResolution | None = None,
    ) -> NativeObservation: ...

    def effective_native_readiness_readonly(
        self,
        cwd: str,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        resolution: EffectiveResolution,
        parsed: ParsedHostArgs | None = None,
    ) -> NativeReadiness: ...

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


@dataclass(frozen=True, kw_only=True)
class QualificationEvidence:
    """An observed trial, independent of the v1 coding-session input format.

    Components are the shared ordered digests including the runtime and loader.
    The scope digest binds any reviewer-specific components and route.
    """

    recipe_revision: tuple[str, str] | None
    mode: str | None
    host: str
    version: str
    artifact: str
    platform: tuple[str, str]
    components: tuple[str, ...]
    rules: str
    instance_type: str
    entry: str
    scope: str
    capability: str
    tier: str
    date: str
    trial: str
    test_status: str
    capability_state: str
    observations: tuple[str, ...] = ()
    requested_reviewer: str | None = None
    observed_reviewer: str | None = None
    counts: tuple[int, ...] | None = None
    cost: float | None = None
    latency: float | None = None

    def __post_init__(self):
        import math
        import re
        from datetime import date

        from sheba.presets.store import digest, valid_id

        try:
            date.fromisoformat(self.date)
            status = ExecutionStatus(self.test_status)
            capability = CapabilityState(self.capability_state)
        except (ValueError, TypeError):
            raise InvalidInputError("invalid qualification status or date") from None
        if (
            self.host not in HostId
            or self.tier not in ("L0", "L1", "L2", "L3")
            or self.mode not in (None, "manual", "smart")
            or (self.recipe_revision is None and self.mode is not None)
            or (self.recipe_revision is not None and len(self.recipe_revision) != 2)
            or not re.fullmatch(r"\d+\.\d+\.\d+", self.version)
            or len(self.platform) != 2
            or not all(
                valid_id(x)
                for x in (
                    *(self.recipe_revision or ()),
                    *self.platform,
                    self.entry,
                    self.instance_type,
                    self.capability,
                    self.trial,
                    *self.observations,
                    *(
                        x
                        for x in (self.requested_reviewer, self.observed_reviewer)
                        if x is not None
                    ),
                )
            )
            or not all(digest(x) for x in (self.artifact, self.rules, self.scope, *self.components))
            or (capability == CapabilityState.PASSED and status != ExecutionStatus.PASS)
            or (self.counts is not None and any(type(n) is not int or n < 0 for n in self.counts))
            or any(
                type(x) not in (int, float) or not math.isfinite(x) or x < 0
                for x in (self.cost, self.latency)
                if x is not None
            )
        ):
            raise InvalidInputError("invalid qualification evidence")

    def _shared(self):
        return (
            self.recipe_revision,
            self.host,
            self.version,
            self.artifact,
            self.platform,
            self.components,
            self.rules,
            self.instance_type,
            self.entry,
            self.tier,
        )

    def admits(
        self,
        target: QualificationEvidence,
        *,
        mode: str,
        baseline: QualificationEvidence | None = None,
    ) -> bool:
        """Compare a release trial with an independently identified stable target."""
        if (
            self._shared() != target._shared()
            or self.mode != mode
            or target.mode != mode
            or self.capability != target.capability
            or self.scope != target.scope
            or self.date != target.date
            or self.test_status != ExecutionStatus.PASS
            or self.capability_state != CapabilityState.PASSED
            or not self.components
            or self.recipe_revision is None
            or self.tier != ("L2" if self.entry == "terminal" else "L3")
        ):
            return False
        if mode == "manual":
            return (
                self.capability == "manual"
                and self.requested_reviewer is None
                and self.observed_reviewer is None
            )
        return (
            mode == "smart"
            and self.capability == "smart"
            and self.requested_reviewer is not None
            and self.requested_reviewer == target.requested_reviewer == self.observed_reviewer
            and baseline is not None
            and baseline._shared() == self._shared()
            and baseline.admits(baseline, mode="manual")
        )

    def report(self) -> dict:
        """Only controlled labels and aggregate measurements may be exported."""
        from dataclasses import asdict

        return asdict(self)


@dataclass(frozen=True)
class PendingDecision:
    """Opaque host observations used to qualify one effect. Never stored or executed."""

    session: str
    turn: str
    request: str
    cwd: str
    tool: str
    arguments: str
    targets: str
    instructions: str
    policy: str
    expiry: float
    route: str

    def verified_effect(self, final: PendingDecision, *, now: float, consumptions: int) -> bool:
        import math

        return (
            self == final
            and type(consumptions) is int
            and consumptions == 1
            and all(
                isinstance(value, str) and value
                for key, value in vars(self).items()
                if key != "expiry"
            )
            and math.isfinite(self.expiry)
            and 0 <= now < self.expiry
        )


@dataclass(frozen=True, kw_only=True)
class ApprovalObservation:
    """Public host signals for this request only. Never infer them from a coding reply."""

    state: str = "unknown"
    requested: str | None = None
    observed: str | None = None
    requests: int | None = None
    latency_ms: float | None = None
    cost: float | None = None

    def report(self) -> dict:
        import math

        from sheba.presets.store import valid_id

        actual = self.observed is not None
        if (
            self.state
            not in (
                "unknown",
                "configured",
                "registered",
                "consulted",
                "waiting",
                "fallback",
                "refused",
                "stale",
            )
            or any(not valid_id(x) for x in (self.requested, self.observed) if x is not None)
            or self.requests is not None
            and (type(self.requests) is not int or self.requests < 0)
            or any(
                type(x) not in (float, int) or not math.isfinite(x) or x < 0
                for x in (self.latency_ms, self.cost)
                if x is not None
            )
            or (actual or self.state == "consulted")
            and not self.requests
            or actual
            and self.state in ("unknown", "registered", "configured", "stale")
        ):
            raise InvalidInputError("inconsistent approval observation")
        status = "unverified"
        if actual and self.requested is not None:
            status = "passed" if self.observed == self.requested else "failed"
        return dict(
            review_state=self.state,
            reviewer=dict(requested=self.requested, observed=self.observed, status=status),
            usage=dict(
                coding=dict(requests=None, latency_ms=None, cost=None),
                review=dict(requests=self.requests, latency_ms=self.latency_ms, cost=self.cost),
            ),
        )
