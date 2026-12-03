"""Canonical enumerations, error types, constants, and dataclasses for Sheba v0.1."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Literal

# ---------------------------------------------------------------------------
# Canonical validation patterns & closed vocabularies (data-model.md)
# ---------------------------------------------------------------------------

ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
CODEX_NATIVE_PROFILE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
PLUGIN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,63}$")
ENV_VAR_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,127}$")
HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
HEX16_RE = re.compile(r"^[0-9a-f]{16}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

RESERVED_DEFAULT_SHIM_NAMES: frozenset[str] = frozenset(
    {"sheba-pi", "sheba-codex", "sheba-dsh", "sheba-agy"}
)
SHIM_MARKER = "# managed-by: sheba export-bin"

RESERVED_ENV_VARS: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "TERM",
        "TMPDIR",
        "LC_ALL",
        "SHEBA_SHIM_DEPTH",
        "PI_OFFLINE",
        "PI_CODING_AGENT_DIR",
        "CODEX_HOME",
        "T3_MCP_URL",
        "T3_MCP_BEARER_TOKEN",
    }
)
RESERVED_ENV_VAR_PREFIXES: tuple[str, ...] = ("XDG_", "SHEBA_")

VALID_PROTOCOLS: frozenset[str] = frozenset(
    {"openai-compatible", "anthropic-messages", "native-oauth", "codex-native"}
)
VALID_AUTH_KINDS: frozenset[str] = frozenset({"api-key", "oauth", "none"})
VALID_REASONING_EFFORTS: frozenset[str] = frozenset(
    {"minimal", "low", "medium", "high", "xhigh", "max"}
)
VALID_PI_THINKING_LEVELS: frozenset[str] = frozenset(
    {"off", "minimal", "low", "medium", "high", "xhigh", "max"}
)
VALID_PI_MAX_TOKENS_FIELDS: frozenset[str] = frozenset({"max_tokens", "max_completion_tokens"})
VALID_CODEX_REASONING_EFFORTS: frozenset[str] = frozenset({"low", "medium", "high", "xhigh", "max"})
VALID_SCOPE_PREFIXES: frozenset[str] = frozenset(
    {"provider", "model", "plugin", "instance", "mcp_env"}
)
VALID_UNMET_REASONS: frozenset[str] = frozenset(
    {
        "unsupported_host_flag",
        "missing_plugin_api",
        "missing_write_window",
        "unsupported_subcommand",
        "other_unmet",
    }
)
VALID_TRUST_STATUSES: frozenset[str] = frozenset({"trusted", "untrusted", "unknown"})
VALID_SUBCOMMAND_KINDS: frozenset[str] = frozenset(
    {
        "standalone_verified",
        "requires_no_daemon",
        "spawned_reused_daemon",
        "fail_closed_unverified",
        "probe",
    }
)


# ---------------------------------------------------------------------------
# Section 1: Core Enumerations & Status Vocabularies
# ---------------------------------------------------------------------------


class ExitCode(IntEnum):
    SUCCESS = 0
    CI_POLICY_FAILURE = 1
    INVALID_INPUT_OR_SECURITY = 2
    MISSING_BINDING = 3
    CONFLICT_OR_DENIED = 4
    HOST_UNAVAILABLE = 5
    IO_OR_CORRUPT_STATE = 6


class Visibility(StrEnum):
    PUBLIC = "public"
    GRANTED_PROJECTS = "granted-projects"
    PROJECT_OPT_IN = "project-opt-in"


class SourceLayer(StrEnum):
    GLOBAL = "global"
    MACHINE = "machine"
    PROJECT = "project"
    MACHINE_CLONE = "machine_clone"
    PROFILE = "profile"
    CLI = "cli"


class HostId(StrEnum):
    PI = "pi"
    CODEX = "codex"


class ExecutionStatus(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    BLOCKED = "BLOCKED"
    NOT_RUN = "NOT RUN"


class CapabilityState(StrEnum):
    PASSED = "passed"
    FAILED = "failed"
    UNMET = "unmet"
    UNVERIFIED = "unverified"


class ArgPrecedence(StrEnum):
    CALLER_WINS = "caller-wins"
    PROFILE_WINS = "profile-wins"


class TargetPurpose(StrEnum):
    SHEBA_OWNED = "sheba_owned"
    SHARED_HOST_CONFIG = "shared_host_config"
    GIT_TRACKED = "git_tracked"


class JsonValueType(StrEnum):
    STRING = "string"
    NUMBER = "number"
    BOOLEAN = "boolean"
    NULL = "null"
    ARRAY = "array"
    OBJECT = "object"


class FieldDecisionState(StrEnum):
    IGNORE = "ignore"
    UNMANAGED = "unmanaged"
    CREATE = "create"
    NEEDS_CLAIM_MATCHED = "needs_claim_matched"
    NEEDS_CLAIM_DIFFERS = "needs_claim_differs"
    NOOP = "noop"
    UPDATE = "update"
    DRIFTED = "drifted"
    CONVERGED_UNRECORDED = "converged_unrecorded"
    CONFLICT = "conflict"
    ORPHANED = "orphaned"


# ---------------------------------------------------------------------------
# Redacted Error Hierarchy
# ---------------------------------------------------------------------------


class ShebaError(Exception):
    """Base error carrying a semantic ExitCode and redacted user message."""

    exit_code: ExitCode = ExitCode.IO_OR_CORRUPT_STATE

    def __init__(
        self,
        message: str,
        *,
        exit_code: ExitCode | None = None,
        code: str = "sheba_error",
        hint: str | None = None,
    ) -> None:
        super().__init__(message)
        if exit_code is not None:
            self.exit_code = exit_code
        self.message = message
        self.code = code
        self.hint = hint


class InvalidInputError(ShebaError):
    exit_code = ExitCode.INVALID_INPUT_OR_SECURITY


class MissingBindingError(ShebaError):
    exit_code = ExitCode.MISSING_BINDING


class ConflictOrDeniedError(ShebaError):
    exit_code = ExitCode.CONFLICT_OR_DENIED


class LockBusyError(ConflictOrDeniedError):
    def __init__(self, message: str = "state lock is currently held by another process") -> None:
        super().__init__(message, code="lock_busy")


class HostUnavailableError(ShebaError):
    exit_code = ExitCode.HOST_UNAVAILABLE


class StateIOError(ShebaError):
    exit_code = ExitCode.IO_OR_CORRUPT_STATE


class PathError(ShebaError):
    """Redacted local I/O boundary error (never exposes raw paths or OS error text)."""

    exit_code = ExitCode.INVALID_INPUT_OR_SECURITY

    def __init__(
        self,
        reason: str,
        *,
        exit_code: ExitCode = ExitCode.INVALID_INPUT_OR_SECURITY,
        code: str = "unsafe_path",
    ) -> None:
        super().__init__(reason, exit_code=exit_code, code=code)


# ---------------------------------------------------------------------------
# Section 2: Configuration & Authorization Entities
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ModelTemplate:
    id: str
    remote_id: str
    context_window: int | None = None
    max_output_tokens: int | None = None
    reasoning_efforts: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProviderRoute:
    id: str
    protocol: str
    auth_kind: str
    base_url: str | None = None
    allowed_origins: tuple[str, ...] = ()
    env_var: str | None = None
    visibility: Visibility = Visibility.PUBLIC
    hosts: tuple[HostId, ...] = ()
    source_layer: SourceLayer = SourceLayer.GLOBAL


@dataclass(frozen=True)
class PiModelNativeCompat:
    disabled_thinking_levels: tuple[str, ...] = ()
    thinking_level_map: dict[str, str] = field(default_factory=dict)
    max_tokens_field: str | None = None


@dataclass(frozen=True)
class CodexModelNativeCompat:
    reasoning_effort: str | None = None
    native_profile: str | None = None


@dataclass(frozen=True)
class ModelBinding:
    id: str
    template: str | None
    remote_id: str | None
    provider: str
    visibility: Visibility = Visibility.PUBLIC
    hosts: tuple[HostId, ...] = ()
    native: dict[HostId, PiModelNativeCompat | CodexModelNativeCompat] = field(default_factory=dict)
    source_layer: SourceLayer = SourceLayer.GLOBAL


@dataclass(frozen=True)
class PluginDeclaration:
    id: str
    host: HostId
    native_ref: str
    visibility: Visibility = Visibility.PUBLIC
    enabled_by_default: bool = False
    source_layer: SourceLayer = SourceLayer.GLOBAL


@dataclass(frozen=True)
class McpEnvBinding:
    id: str
    env_var: str
    visibility: Visibility = Visibility.GRANTED_PROJECTS
    hosts: tuple[HostId, ...] = ()
    source_layer: SourceLayer = SourceLayer.MACHINE


@dataclass(frozen=True)
class HostInstance:
    id: str
    host: HostId
    root_dir: str
    visibility: Visibility = Visibility.GRANTED_PROJECTS


@dataclass(frozen=True)
class ProfileConfig:
    name: str
    host: HostId
    shim_name: str
    default_model: str | None = None
    plugins_enable: tuple[str, ...] = ()
    plugins_disable: tuple[str, ...] = ()
    arg_precedence: ArgPrecedence = ArgPrecedence.CALLER_WINS
    instance_id: str | None = None
    source_layer: SourceLayer = SourceLayer.GLOBAL


@dataclass(frozen=True)
class ProjectHostSelection:
    default_model: str | None = None
    profile: str | None = None
    plugins_enable: tuple[str, ...] = ()
    plugins_disable: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProjectConfig:
    schema_version: int = 1
    default_host: HostId | None = None
    default_profile: str | None = None
    default_model: str | None = None
    hosts: dict[HostId, ProjectHostSelection] = field(default_factory=dict)


@dataclass(frozen=True)
class CloneOverride:
    clone_id: str
    default_model: str | None = None
    profile: str | None = None
    plugins_enable: tuple[str, ...] = ()
    plugins_disable: tuple[str, ...] = ()


@dataclass(frozen=True)
class CloneGrant:
    clone_id: str
    common_dir_realpath: str
    common_dir_dev: int
    common_dir_ino: int
    granted_at: str
    scopes: tuple[str, ...]


@dataclass(frozen=True)
class CloneIdentityRecord:
    clone_id: str
    common_dir_realpath: str
    common_dir_dev: int
    common_dir_ino: int


@dataclass(frozen=True)
class WorktreeIdentity:
    worktree_root: str
    is_linked_worktree: bool
    common_dir_realpath: str
    common_dir_dev: int
    common_dir_ino: int
    reverse_gitdir_valid: bool
    git_dir: str = ""
    clone_id: str | None = None


# ---------------------------------------------------------------------------
# Section 3: Resolution, Adapter Capability & Diagnostic Entities
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProvenanceField:
    value: str | bool | tuple[str, ...] | None
    source_layer: SourceLayer
    source_label: str


@dataclass(frozen=True)
class EffectiveResolution:
    effective_cwd: str
    host: HostId
    subcommand: str | None
    provider: ProviderRoute | None
    model: ModelBinding | None
    instance: HostInstance | None
    plugins_enabled: tuple[PluginDeclaration, ...]
    plugins_disabled: tuple[PluginDeclaration, ...]
    provenance: dict[str, ProvenanceField]
    env_vars_to_scrub: frozenset[str]
    authorization_verdict: Literal["allowed", "denied"]
    denial_reason: str | None = None
    recovery_hint: str | None = None
    profile: ProfileConfig | None = None
    remote_model_id: str | None = None
    grant: CloneGrant | None = None
    denial_exit_code: ExitCode = ExitCode.CONFLICT_OR_DENIED


@dataclass(frozen=True)
class WriteTargetAdmission:
    target_relpath: str
    purpose: TargetPurpose
    version_write_window_state: CapabilityState = CapabilityState.UNVERIFIED
    real_state_changing_write_state: CapabilityState = CapabilityState.UNVERIFIED
    admitted: bool = False

    def __post_init__(self) -> None:
        expected = (
            self.version_write_window_state == CapabilityState.PASSED
            and self.real_state_changing_write_state == CapabilityState.PASSED
        )
        if self.admitted != expected:
            object.__setattr__(self, "admitted", expected)


@dataclass(frozen=True)
class HostAdapterCapability:
    host: HostId
    pinned_version: str | None
    subcommand_matrix: dict[str, str]
    launch_projection_state: CapabilityState = CapabilityState.UNVERIFIED
    plugin_toggle_state: CapabilityState = CapabilityState.UNVERIFIED
    config_observe_state: CapabilityState = CapabilityState.UNVERIFIED
    write_targets: dict[str, WriteTargetAdmission] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Section 4: State Artifacts (v1/shims.json & v1/ledger.json)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ShimRecord:
    name: str
    host: HostId
    profile: str | None
    sha256: str
    sheba_bin: str


@dataclass(frozen=True)
class ShimManifest:
    schema_version: int = 1
    directories: dict[str, dict[str, ShimRecord]] = field(default_factory=dict)


@dataclass(frozen=True)
class FieldBaseline:
    pointer: str
    value_type: JsonValueType
    normalized_sha256: str


@dataclass(frozen=True)
class PendingIntent:
    txid: str
    parent_dev: int
    parent_ino: int
    pre_exists: bool
    pre_dev: int | None
    pre_ino: int | None
    pre_digest: str | None
    expected_digest: str
    staged_dev: int
    staged_ino: int
    temp_name: str
    next_fields: dict[str, FieldBaseline]


@dataclass(frozen=True)
class LedgerTarget:
    target_key: str
    worktree_root: str
    git_dir: str
    relative_path: str
    target_dev: int | None
    target_ino: int | None
    fields: dict[str, FieldBaseline] = field(default_factory=dict)
    pending: PendingIntent | None = None


# ---------------------------------------------------------------------------
# Aggregate Config & Adapter Runtime Containers
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HostHostConfig:
    """Machine-local [hosts.<id>] settings in host.toml."""

    binary: str | None = None
    agent_dir: str | None = None
    offline: bool = True
    codex_home: str | None = None
    public_codex_home: str | None = None
    instances: dict[str, HostInstance] = field(default_factory=dict)


@dataclass(frozen=True)
class GlobalConfig:
    schema_version: int = 1
    default_host: HostId | None = None
    default_model: str | None = None
    model_templates: dict[str, ModelTemplate] = field(default_factory=dict)
    providers: dict[str, ProviderRoute] = field(default_factory=dict)
    models: dict[str, ModelBinding] = field(default_factory=dict)
    plugins: dict[str, PluginDeclaration] = field(default_factory=dict)
    profiles: dict[str, ProfileConfig] = field(default_factory=dict)


@dataclass(frozen=True)
class MachineConfig:
    schema_version: int = 1
    default_host: HostId | None = None
    default_model: str | None = None
    global_dir: str | None = None
    export_bin_dir: str | None = None
    hosts: dict[HostId, HostHostConfig] = field(default_factory=dict)
    providers: dict[str, ProviderRoute] = field(default_factory=dict)
    mcp_env: dict[str, McpEnvBinding] = field(default_factory=dict)
    models: dict[str, ModelBinding] = field(default_factory=dict)
    plugins: dict[str, PluginDeclaration] = field(default_factory=dict)
    profiles: dict[str, ProfileConfig] = field(default_factory=dict)
    clone_identities: dict[str, CloneIdentityRecord] = field(default_factory=dict)
    grants: dict[str, CloneGrant] = field(default_factory=dict)
    clone_overrides: dict[str, CloneOverride] = field(default_factory=dict)


@dataclass(frozen=True)
class LoadedConfig:
    """Loaded 3-layer configuration plus merged registries."""

    global_config: GlobalConfig | None
    machine_config: MachineConfig | None
    project_config: ProjectConfig | None
    global_path: str | None
    machine_path: str | None
    project_path: str | None
    model_templates: dict[str, ModelTemplate]
    providers: dict[str, ProviderRoute]
    mcp_env: dict[str, McpEnvBinding]
    models: dict[str, ModelBinding]
    plugins: dict[str, PluginDeclaration]
    profiles: dict[str, ProfileConfig]
    instances: dict[tuple[HostId, str], HostInstance]
    worktree_identity: WorktreeIdentity | None = None
    active_clone_override: CloneOverride | None = None
    active_grant: CloneGrant | None = None
    copy_detected: bool = False
    copy_reason: str | None = None
