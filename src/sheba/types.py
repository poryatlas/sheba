"""Canonical enumerations, error types, constants, and dataclasses for Sheba."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import StrEnum

from sheba._errors import ConflictOrDeniedError as ConflictOrDeniedError
from sheba._errors import ExitCode as ExitCode
from sheba._errors import HostUnavailableError as HostUnavailableError
from sheba._errors import InvalidInputError as InvalidInputError
from sheba._errors import LockBusyError as LockBusyError
from sheba._errors import MissingBindingError as MissingBindingError
from sheba._errors import PathError as PathError
from sheba._errors import ShebaError as ShebaError
from sheba._errors import StateIOError as StateIOError
from sheba.mux._types import REX_TIMEOUT_RANGE as REX_TIMEOUT_RANGE
from sheba.mux._types import MuxBackendId as MuxBackendId
from sheba.mux._types import MuxSelectionSource as MuxSelectionSource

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

# Mux and ReviewBridge bounds (003-v03-mux-review/data-model.md §1.3).
REVIEW_MODULE_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
REVIEW_CMD_RE = re.compile(r"^[A-Z][A-Za-z0-9_]*$")
BARE_EXEC_NAME_RE = re.compile(r"^[A-Za-z0-9._+-]{1,128}$")
REVIEW_SESSION_ID_RE = re.compile(r"^rev_[0-9a-f]{24,32}$")
MUX_SESSION_NAME_RE = re.compile(r"^(?!-)[^\x00-\x1f\x7f-\x9f]{1,128}$")
TMUX_SOCKET_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
SPLIT_SIZE_RANGE = range(10, 91)
AF_UNIX_PATH_MAX_SAFE = 100
MAX_REVIEW_ANNOTATIONS = 1000
MAX_REVIEW_COMMENTS = 1000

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
    {"provider", "model", "plugin", "instance", "mcp_env", "skill", "mcp", "rule"}
)
VALID_UNMET_REASONS: frozenset[str] = frozenset(
    {
        "unsupported_host_flag",
        "missing_plugin_api",
        "missing_write_window",
        "missing_resource_surface",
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


class Visibility(StrEnum):
    PUBLIC = "public"
    GRANTED_PROJECTS = "granted-projects"
    PROJECT_OPT_IN = "project-opt-in"


class SourceLayer(StrEnum):
    BUNDLED = "bundled"
    GLOBAL = "global"
    MACHINE = "machine"
    PROJECT = "project"
    MACHINE_CLONE = "machine_clone"
    PROFILE = "profile"
    CLI = "cli"


class HostId(StrEnum):
    PI = "pi"
    CODEX = "codex"
    DSH = "dsh"
    AGY = "agy"


HOST_ENTRY_MODES: dict[HostId, tuple[str, ...]] = {
    HostId.PI: ("standalone", "rpc"),
    HostId.CODEX: ("standalone", "app-server"),
    HostId.DSH: ("standalone",),
    HostId.AGY: ("standalone", "acp"),
}
REUSED_DAEMON_ENTRY_MODES: dict[HostId, str] = {
    HostId.CODEX: "app-server",
    HostId.AGY: "acp",
}


def is_valid_host_version(value: object) -> bool:
    """Check the version token used to bind projection and evidence records."""
    return (
        isinstance(value, str)
        and 0 < len(value) <= 64
        and value.isascii()
        and value.isprintable()
        and not any(char.isspace() for char in value)
    )


class Surface(StrEnum):
    TERMINAL_TUI = "terminal-tui"
    T3_RPC = "t3-rpc"
    HEADLESS_PRINT = "headless-print"
    HEADLESS_JSON = "headless-json"
    CODEX_APP_SERVER = "codex-app-server"
    CODEX_EXEC = "codex-exec"
    AGY_ACP = "agy-acp"


@dataclass(frozen=True)
class SurfaceContext:
    host: HostId
    surface: Surface | None
    entry_mode: str | None
    public_only: bool
    stdin_tty: bool
    stdout_tty: bool


@dataclass(frozen=True)
class SurfaceDecision:
    scope: str
    action: Literal["enabled", "excluded", "blocked"]
    reason: str


class PiResourceLoading(StrEnum):
    ADDITIVE = "additive"
    ISOLATED = "isolated"


class ResourceKind(StrEnum):
    SKILL = "skill"
    MCP = "mcp"
    RULE = "rule"


class McpTransport(StrEnum):
    STDIO = "stdio"
    STREAMABLE_HTTP = "streamable-http"


class ProjectionNamespaceKind(StrEnum):
    GRANT = "grant"
    WORKTREE = "worktree"
    PUBLIC = "public"


class ProjectionGenerationState(StrEnum):
    PREPARING = "preparing"
    LIVE = "live"
    NARROWING = "narrowing"
    RETIRING = "retiring"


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


class MuxSplitDirection(StrEnum):
    RIGHT = "right"
    LEFT = "left"
    ABOVE = "above"
    BELOW = "below"


class MuxTargetMode(StrEnum):
    PANE = "pane"
    WINDOW = "window"


class VisibleRunStatus(StrEnum):
    EXITED = "exited"
    SIGNALED = "signaled"
    SPAWN_FAILED = "spawn_failed"
    CLOSED_EXTERNALLY = "closed_externally"
    SERVER_DISCONNECTED = "server_disconnected"
    INDETERMINATE = "indeterminate"


class ReviewHookMode(StrEnum):
    LUA_MODULE = "lua_module"
    EX_COMMAND = "ex_command"
    ARGV_TEMPLATE = "argv_template"


class ReviewTargetMode(StrEnum):
    PANE = "pane"
    WINDOW = "window"
    DIRECT = "direct"


class ReviewDiffMode(StrEnum):
    WORKING_TREE = "working_tree"
    RANGE = "range"
    PATHS = "paths"


class ReviewSide(StrEnum):
    OLD = "old"
    NEW = "new"


class ReviewSeverity(StrEnum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


class ReviewResultStatus(StrEnum):
    SUBMITTED = "submitted"
    CANCELLED = "cancelled"


class ReviewCommentAction(StrEnum):
    COMMENT = "comment"
    REQUEST_CHANGE = "request_change"
    APPROVE = "approve"
    QUESTION = "question"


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
class AgyModelNativeCompat:
    effort: str | None = None
    mode: str | None = None
    agent: str | None = None


@dataclass(frozen=True)
class ModelBinding:
    id: str
    template: str | None
    remote_id: str | None
    provider: str
    visibility: Visibility = Visibility.PUBLIC
    hosts: tuple[HostId, ...] = ()
    native: dict[HostId, PiModelNativeCompat | CodexModelNativeCompat | AgyModelNativeCompat] = (
        field(default_factory=dict)
    )
    source_layer: SourceLayer = SourceLayer.GLOBAL


@dataclass(frozen=True)
class PluginDeclaration:
    id: str
    host: HostId
    native_ref: str
    visibility: Visibility = Visibility.PUBLIC
    enabled_by_default: bool = False
    source_layer: SourceLayer = SourceLayer.GLOBAL
    surfaces: tuple[Surface, ...] | None = field(default=None, kw_only=True)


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
    resource_loading: PiResourceLoading | None = None


@dataclass(frozen=True)
class ResourceDeclaration:
    id: str
    kind: ResourceKind
    source_layer: SourceLayer
    asset_root: str | None
    visibility: Visibility
    enabled_by_default: bool = False
    hosts: tuple[HostId, ...] = ()
    field_provenance: dict[str, ProvenanceField] = field(default_factory=dict)
    worktree_confined: bool = False
    surfaces: tuple[Surface, ...] | None = field(default=None, kw_only=True)


@dataclass(frozen=True, kw_only=True)
class SkillResource(ResourceDeclaration):
    kind: ResourceKind = field(default=ResourceKind.SKILL, init=False)
    path: str


@dataclass(frozen=True, kw_only=True)
class RuleResource(ResourceDeclaration):
    kind: ResourceKind = field(default=ResourceKind.RULE, init=False)
    path: str | None = None
    text: str | None = None


@dataclass(frozen=True, kw_only=True)
class McpResource(ResourceDeclaration):
    kind: ResourceKind = field(default=ResourceKind.MCP, init=False)
    transport: McpTransport
    command: str | None = None
    args: tuple[str, ...] = ()
    endpoint_ref: str | None = None
    env_ref: str | None = None
    env_var: str | None = None


@dataclass(frozen=True)
class SharedResourceSelection:
    skills: tuple[str, ...] = ()
    mcps: tuple[str, ...] = ()
    rules: tuple[str, ...] = ()


@dataclass(frozen=True)
class PiProfileConfig:
    guardrails: bool = False
    resource_loading: PiResourceLoading = PiResourceLoading.ADDITIVE
    tools_add: tuple[str, ...] = ()
    engineering_rules: bool = False
    prompt_templates: tuple[str, ...] = ()
    footer: bool = False
    footer_nerd_font: bool = False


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
    skills: tuple[str, ...] = ()
    mcps: tuple[str, ...] = ()
    rules: tuple[str, ...] = ()
    skills_disable: tuple[str, ...] = ()
    mcps_disable: tuple[str, ...] = ()
    rules_disable: tuple[str, ...] = ()
    pi: PiProfileConfig | None = None


@dataclass(frozen=True)
class ProjectHostSelection:
    default_model: str | None = None
    profile: str | None = None
    plugins_enable: tuple[str, ...] = ()
    plugins_disable: tuple[str, ...] = ()
    skills_enable: tuple[str, ...] = ()
    skills_disable: tuple[str, ...] = ()
    mcps_enable: tuple[str, ...] = ()
    mcps_disable: tuple[str, ...] = ()
    rules_enable: tuple[str, ...] = ()
    rules_disable: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProjectConfig:
    schema_version: int = 1
    default_host: HostId | None = None
    default_profile: str | None = None
    default_model: str | None = None
    hosts: dict[HostId, ProjectHostSelection] = field(default_factory=dict)
    skills_enable: tuple[str, ...] = ()
    skills_disable: tuple[str, ...] = ()
    mcps_enable: tuple[str, ...] = ()
    mcps_disable: tuple[str, ...] = ()
    rules_enable: tuple[str, ...] = ()
    rules_disable: tuple[str, ...] = ()
    skills: dict[str, SkillResource] = field(default_factory=dict)
    rules: dict[str, RuleResource] = field(default_factory=dict)


@dataclass(frozen=True)
class CloneOverride:
    clone_id: str
    default_model: str | None = None
    profile: str | None = None
    plugins_enable: tuple[str, ...] = ()
    plugins_disable: tuple[str, ...] = ()
    skills_enable: tuple[str, ...] = ()
    skills_disable: tuple[str, ...] = ()
    mcps_enable: tuple[str, ...] = ()
    mcps_disable: tuple[str, ...] = ()
    rules_enable: tuple[str, ...] = ()
    rules_disable: tuple[str, ...] = ()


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
    source_field: str | None = None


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
    skills_enabled: tuple[SkillResource, ...] = ()
    skills_disabled: tuple[SkillResource, ...] = ()
    mcps_enabled: tuple[McpResource, ...] = ()
    mcps_disabled: tuple[McpResource, ...] = ()
    rules_enabled: tuple[RuleResource, ...] = ()
    rules_disabled: tuple[RuleResource, ...] = ()
    required_private_scopes: dict[tuple[ResourceKind, str], tuple[str, ...]] = field(
        default_factory=dict
    )
    grant_dependent_env_vars: frozenset[str] = frozenset()
    surface_context: SurfaceContext | None = None
    surface_decisions: tuple[SurfaceDecision, ...] = ()
    public_only: bool = False
    instance_remapped: bool = False
    filtered_only_env: frozenset[str] = frozenset()
    surface_authorization_uses_grant: bool = False


@dataclass(frozen=True)
class SkillFileEntry:
    relpath: str
    content: bytes
    exec_bits: int
    sha256: str
    is_license: bool


@dataclass(frozen=True)
class SkillSnapshot:
    skill_id: str
    entries: tuple[SkillFileEntry, ...]
    skill_index_bytes: int
    skill_body_bytes: int
    license_files: tuple[str, ...]
    tree_sha256: str


@dataclass(frozen=True)
class ResourceFootprint:
    rule_bytes: int = 0
    skill_index_bytes: int = 0
    skill_body_bytes: int = 0
    mcp_schema_bytes: Literal["unknown"] = "unknown"


@dataclass(frozen=True)
class WriteTargetAdmission:
    target_relpath: str
    purpose: TargetPurpose
    version_write_window_state: CapabilityState = CapabilityState.UNVERIFIED
    real_state_changing_write_state: CapabilityState = CapabilityState.UNVERIFIED
    admitted: bool = False
    covers_plugin_packages: bool = False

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
    accepted_launch_versions: tuple[str, ...] = ()
    renderer_format_version: int = 1
    discovery_tree_read_only: dict[tuple[str, str], bool] = field(default_factory=dict)
    resource_capabilities: dict[ResourceKind, CapabilityState] = field(default_factory=dict)
    version_resource_capabilities: dict[tuple[str, str], dict[ResourceKind, CapabilityState]] = (
        field(default_factory=dict)
    )
    version_mcp_transport_capabilities: dict[tuple[str, str, McpTransport], CapabilityState] = (
        field(default_factory=dict)
    )

    def __post_init__(self) -> None:
        if self.accepted_launch_versions == () and self.pinned_version is not None:
            object.__setattr__(self, "accepted_launch_versions", (self.pinned_version,))
        self._validate_resource_capabilities()

        pairs = self.version_resource_capabilities.keys() | {
            (version, mode) for version, mode, _ in self.version_mcp_transport_capabilities
        }
        object.__setattr__(
            self,
            "version_resource_capabilities",
            {
                (version, mode): {
                    kind: self.resource_state(version, mode, kind) for kind in ResourceKind
                }
                for version, mode in sorted(pairs)
            },
        )
        object.__setattr__(
            self,
            "resource_capabilities",
            {
                kind: self.resource_state(self.pinned_version, "standalone", kind)
                for kind in ResourceKind
            },
        )

    def _validate_resource_capabilities(self) -> None:
        def is_version_entry(key: object, length: int) -> bool:
            return (
                isinstance(key, tuple)
                and len(key) == length
                and is_valid_host_version(key[0])
                and isinstance(self.host, HostId)
                and key[1] in HOST_ENTRY_MODES[self.host]
            )

        def is_kind_map(states: object) -> bool:
            return isinstance(states, dict) and all(
                isinstance(kind, ResourceKind) and isinstance(state, CapabilityState)
                for kind, state in states.items()
            )

        if (
            (self.pinned_version is not None and not is_valid_host_version(self.pinned_version))
            or not isinstance(self.accepted_launch_versions, tuple)
            or any(not is_valid_host_version(version) for version in self.accepted_launch_versions)
            or type(self.renderer_format_version) is not int
            or self.renderer_format_version < 1
            or not is_kind_map(self.resource_capabilities)
            or not isinstance(self.discovery_tree_read_only, dict)
            or any(
                not is_version_entry(key, 2) or type(read_only) is not bool
                for key, read_only in self.discovery_tree_read_only.items()
            )
            or not isinstance(self.version_resource_capabilities, dict)
            or any(
                not is_version_entry(key, 2) or not is_kind_map(states)
                for key, states in self.version_resource_capabilities.items()
            )
            or not isinstance(self.version_mcp_transport_capabilities, dict)
            or any(
                not is_version_entry(key, 3)
                or not isinstance(key[2], McpTransport)
                or not isinstance(state, CapabilityState)
                for key, state in self.version_mcp_transport_capabilities.items()
            )
        ):
            raise InvalidInputError(
                "invalid versioned resource capabilities", code="invalid_host_adapter_capability"
            )

    def mcp_transport_state(
        self, observed_version: str | None, entry_mode: str, transport: McpTransport
    ) -> CapabilityState:
        if observed_version is None:
            return CapabilityState.UNVERIFIED
        return self.version_mcp_transport_capabilities.get(
            (observed_version, entry_mode, transport), CapabilityState.UNVERIFIED
        )

    def resource_state(
        self, observed_version: str | None, entry_mode: str, kind: ResourceKind
    ) -> CapabilityState:
        if kind is ResourceKind.MCP:
            states = {
                self.mcp_transport_state(observed_version, entry_mode, transport)
                for transport in McpTransport
            }
            for state in (CapabilityState.FAILED, CapabilityState.PASSED):
                if state in states:
                    return state
            if states == {CapabilityState.UNMET}:
                return CapabilityState.UNMET
        elif observed_version is not None:
            states_by_kind = self.version_resource_capabilities.get((observed_version, entry_mode))
            if states_by_kind is not None:
                return states_by_kind.get(kind, CapabilityState.UNVERIFIED)
        return CapabilityState.UNVERIFIED


@dataclass(frozen=True)
class HostResourceEvidence:
    host: HostId
    version: str | None
    binary_sha256: str | None
    entry_mode: str
    resource_kind: ResourceKind
    mcp_transport: McpTransport | None
    projected: CapabilityState
    enumerated: CapabilityState
    selected: CapabilityState
    execution_status: ExecutionStatus
    capability_state: CapabilityState
    unmet_reason: str | None
    evidence_notes: str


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
    physical_path: str | None = None


@dataclass(frozen=True)
class LedgerTarget:
    target_key: str
    worktree_root: str
    git_dir: str
    relative_path: str  # Relative to the adapter's authoritative native target root.
    target_dev: int | None
    target_ino: int | None
    fields: dict[str, FieldBaseline] = field(default_factory=dict)
    pending: PendingIntent | None = None  # Occupies this worktree's ledger slot until recovery.


@dataclass(frozen=True)
class ProjectionItemRecord:
    item_key: str
    kind: ResourceKind
    id: str
    source_layer: SourceLayer
    visibility: Visibility
    required_scopes: tuple[str, ...]
    content_digest: str


@dataclass(frozen=True)
class ProjectionOutputRecord:
    relative_path: str
    contributors: tuple[str, ...]
    sha256: str


@dataclass(frozen=True)
class PendingNarrowIntent:
    retained_item_keys: tuple[str, ...]
    removed_item_keys: tuple[str, ...]
    affected_outputs: tuple[str, ...]


@dataclass(frozen=True)
class ProjectionGeneration:
    generation: str
    namespace_kind: ProjectionNamespaceKind
    namespace_dir: str
    clone_id: str | None
    common_dir_realpath: str | None
    common_dir_dev: int | None
    common_dir_ino: int | None
    worktree_key: str | None
    host: HostId
    host_version: str
    entry_mode: str
    renderer_format_version: int
    profile_key: str
    selection_digest: str
    host_writable_native: bool
    state: ProjectionGenerationState
    pending_narrow: PendingNarrowIntent | None
    items: tuple[ProjectionItemRecord, ...]
    outputs: tuple[ProjectionOutputRecord, ...]


@dataclass(frozen=True)
class ProjectionIndex:
    schema_version: int = 1
    generations: tuple[ProjectionGeneration, ...] = ()
    retired_writable_generations: tuple[str, ...] = ()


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
    root_dir: str | None = None
    public_root_dir: str | None = None
    shared_resources: dict[str, SharedResourceSelection] = field(default_factory=dict)
    preset_binary: str | None = None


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
    skills: dict[str, SkillResource] = field(default_factory=dict)
    mcps: dict[str, McpResource] = field(default_factory=dict)
    rules: dict[str, RuleResource] = field(default_factory=dict)
    default_profiles: dict[HostId, str] = field(default_factory=dict)


# Machine-local configuration (003-v03-mux-review/data-model.md §2).
@dataclass(frozen=True)
class RexBackendConfig:
    binary: str | None = None
    socket: str | None = None
    session: str | None = None
    timeout_seconds: int = 10


@dataclass(frozen=True)
class TmuxBackendConfig:
    binary: str | None = None
    socket: str | None = None
    socket_name: str | None = None
    session: str | None = None


@dataclass(frozen=True)
class MuxConfig:
    backend: MuxBackendId | None = None
    editor_binary: str | None = None
    rex: RexBackendConfig = RexBackendConfig()
    tmux: TmuxBackendConfig = TmuxBackendConfig()


@dataclass(frozen=True)
class ReviewPluginConfig:
    mode: ReviewHookMode
    module: str | None = None
    command: str | None = None
    argv_template: tuple[str, ...] = ()
    nvim_binary: str | None = None
    target_mode: ReviewTargetMode = ReviewTargetMode.DIRECT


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
    skills: dict[str, SkillResource] = field(default_factory=dict)
    mcps: dict[str, McpResource] = field(default_factory=dict)
    rules: dict[str, RuleResource] = field(default_factory=dict)
    mux: MuxConfig | None = None
    review_plugin: ReviewPluginConfig | None = None
    default_profiles: dict[HostId, str] = field(default_factory=dict)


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
    skills: dict[str, SkillResource] = field(default_factory=dict)
    mcps: dict[str, McpResource] = field(default_factory=dict)
    rules: dict[str, RuleResource] = field(default_factory=dict)


@dataclass(frozen=True)
class ImportHostProposal:
    host: HostId
    status: Literal["ok", "absent", "error"]
    proposal_toml: dict[str, str] | None
    redactions: tuple[dict[str, str], ...]
    diagnostics: tuple[dict[str, str], ...]
    exit_code: ExitCode


@dataclass(frozen=True)
class ImportReport:
    complete: bool
    hosts: tuple[ImportHostProposal, ...]
    schema_version: int = 1
    dry_run: bool = True


@dataclass(frozen=True)
class ModelSetResult:
    status: Literal["created", "updated", "unchanged"]
    path: str
    saved_declaration: dict[str, str]
    effective_next_launch: dict[str, str]
    shadowed: bool
    schema_version: int = 1
