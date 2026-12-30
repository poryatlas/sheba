"""Pure compile-time constants, immutable DTOs, and planning helpers for Pi Daily."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal

from sheba.safeio import JS_TRIM_CHARS
from sheba.types import (
    HEX64_RE,
    CapabilityState,
    ConflictOrDeniedError,
    EffectiveResolution,
    HostAdapterCapability,
    HostId,
    HostUnavailableError,
    InvalidInputError,
    LoadedConfig,
    PiResourceLoading,
    ProfileConfig,
    ProvenanceField,
    ResourceKind,
    SkillResource,
    Surface,
    SurfaceContext,
    SurfaceDecision,
)

# ---------------------------------------------------------------------------
# Compile-time catalog constants
# ---------------------------------------------------------------------------

PI_DAILY_PROFILE_ID = "pi-daily"
PI_DAILY_REVISION = 1
PI_DAILY_LAUNCHER_POLICY_REVISION = 4
PI_DAILY_PI_VERSION = "1.10.0"
PI_DAILY_GUARDRAILS_VERSION = "0.24.2"
PI_DAILY_CODEMODE_BUILTIN = "builtin:codemode"
PI_DAILY_TOOL_SEARCH_BUILTIN = "builtin:tool-search"

PI_DAILY_TOOLS_ORDER: tuple[str, ...] = ("+grep", "+find", "+ls", "+codemode")
PI_DAILY_TOOLS_SET: frozenset[str] = frozenset(PI_DAILY_TOOLS_ORDER)

PI_DAILY_PROMPT_TEMPLATES_ORDER: tuple[str, ...] = ("sheba-do", "sheba-review")
PI_DAILY_PROMPT_TEMPLATES_SET: frozenset[str] = frozenset(PI_DAILY_PROMPT_TEMPLATES_ORDER)

PI_DAILY_SKILL_IDS: tuple[str, ...] = (
    "sheba-repo-navigation",
    "sheba-safe-scripting",
    "sheba-adversarial-review",
)
PI_DAILY_SKILL_IDS_SET: frozenset[str] = frozenset(PI_DAILY_SKILL_IDS)

PI_DAILY_ENGINEERING_RULES_RELPATH = "rules/sheba-engineering.md"
PI_DAILY_FOOTER_RELPATH = "extensions/sheba-pi-footer.ts"
PI_DAILY_MANIFEST_RELPATH = "manifest.json"
PI_FOOTER_NERD_FONT_ENV = "SHEBA_PI_FOOTER_NERD_FONT"


@dataclass(frozen=True)
class PiDailyFilePin:
    """Compiled byte length, SHA-256 digest, and exec bits for one Pi Daily asset."""

    path: str
    bytes: int
    sha256: str
    exec_bits: int = 0


PI_DAILY_MANIFEST_BYTES = 2501
PI_DAILY_MANIFEST_SHA256 = "084156763a3f7dba0addc595e45f43fc3bc4d8ac5fb384d1c858d67268164f0f"

PI_DAILY_FILES: Mapping[str, PiDailyFilePin] = MappingProxyType(
    {
        "extensions/sheba-pi-footer.ts": PiDailyFilePin(
            "extensions/sheba-pi-footer.ts",
            18783,
            "0bde5c50d5cc4645d0c597364453ef956f419d89d82d714cbacc2f1b4e497676",
            0,
        ),
        "prompts/sheba-do.md": PiDailyFilePin(
            "prompts/sheba-do.md",
            180,
            "0a4db79d0a506abc49aaadf6f257c0b99886c1e94b9ed231d02c209aea1e2e5e",
            0,
        ),
        "prompts/sheba-review.md": PiDailyFilePin(
            "prompts/sheba-review.md",
            244,
            "f44b63753d7c418d8b52ae8cb3c7c6c8f88274b29d40b47cd9c9669869f40160",
            0,
        ),
        "rules/sheba-engineering.md": PiDailyFilePin(
            "rules/sheba-engineering.md",
            223,
            "2b3eceb5b213b4648915f0c59ff942c487104b29bcfc4aee7174d12f86c6cdd3",
            0,
        ),
        "skills/sheba-adversarial-review/LICENSE": PiDailyFilePin(
            "skills/sheba-adversarial-review/LICENSE",
            1066,
            "17bcf232ac89789a20fafa4bc8970dfa407e5ace1a315c42f8512f6abb93da53",
            0,
        ),
        "skills/sheba-adversarial-review/SKILL.md": PiDailyFilePin(
            "skills/sheba-adversarial-review/SKILL.md",
            374,
            "626826b6f816718ad01a68265a66156d9d1f8089ecaa9b9e0f3970ae525de305",
            0,
        ),
        "skills/sheba-repo-navigation/LICENSE": PiDailyFilePin(
            "skills/sheba-repo-navigation/LICENSE",
            1066,
            "17bcf232ac89789a20fafa4bc8970dfa407e5ace1a315c42f8512f6abb93da53",
            0,
        ),
        "skills/sheba-repo-navigation/SKILL.md": PiDailyFilePin(
            "skills/sheba-repo-navigation/SKILL.md",
            356,
            "c731aab933cc1a7b02920228510b08bb368a111f5a75d56c77db97ccb5cfb60a",
            0,
        ),
        "skills/sheba-safe-scripting/LICENSE": PiDailyFilePin(
            "skills/sheba-safe-scripting/LICENSE",
            1066,
            "17bcf232ac89789a20fafa4bc8970dfa407e5ace1a315c42f8512f6abb93da53",
            0,
        ),
        "skills/sheba-safe-scripting/SKILL.md": PiDailyFilePin(
            "skills/sheba-safe-scripting/SKILL.md",
            374,
            "b5d20f68f41a85a3c04b8c225e40aca594d21fd6b2a9c255a45228e10c113270",
            0,
        ),
    }
)
PI_DAILY_ALL_RELPATHS: tuple[str, ...] = (PI_DAILY_MANIFEST_RELPATH, *sorted(PI_DAILY_FILES))
PI_DAILY_FOOTER_PIN: PiDailyFilePin = PI_DAILY_FILES[PI_DAILY_FOOTER_RELPATH]
_MANIFEST_TOP_KEYS = frozenset(
    {"schema_version", "id", "revision", "pi_version", "files", "components"}
)
_MANIFEST_FILE_KEYS = frozenset({"path", "bytes", "sha256", "exec_bits"})
_MANIFEST_COMPONENT_KEYS = frozenset({"id", "kind", "files", "surfaces"})
_MANIFEST_COMPONENT_KINDS = frozenset({"rule", "prompt", "skill", "extension"})


@dataclass(frozen=True)
class PiDailyManifestComponent:
    """Closed manifest record for one Pi Daily distribution component."""

    id: str
    kind: str
    files: tuple[str, ...]
    surfaces: tuple[Surface, ...] | None


@dataclass(frozen=True)
class PiDailyManifest:
    """Parsed and verified Pi Daily distribution manifest."""

    schema_version: int
    id: str
    revision: int
    pi_version: str
    files: tuple[PiDailyFilePin, ...]
    components: tuple[PiDailyManifestComponent, ...]


def _invalid_asset(message: str) -> ConflictOrDeniedError:
    return ConflictOrDeniedError(message, code="pi_daily_asset_invalid")


def _validate_manifest_relpath(raw: object) -> str:
    if not isinstance(raw, str) or not raw or raw.startswith("/") or "\\" in raw or "\0" in raw:
        raise _invalid_asset("invalid Pi Daily manifest asset path")
    parts = raw.split("/")
    if any(not part or part in {".", ".."} or part.startswith(".") for part in parts):
        raise _invalid_asset("invalid Pi Daily manifest asset path segment")
    leaf = parts[-1]
    if leaf != "LICENSE" and not leaf.endswith((".md", ".ts")):
        raise _invalid_asset("unsupported Pi Daily manifest asset extension")
    return raw


def _no_duplicate_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _invalid_asset("duplicate key in Pi Daily manifest")
        result[key] = value
    return result


def parse_pi_daily_manifest(
    raw: bytes,
    *,
    expected_sha256: str | None = PI_DAILY_MANIFEST_SHA256,
) -> PiDailyManifest:
    """Parse a closed-schema Pi Daily manifest and map ``tui`` to ``Surface.TERMINAL_TUI``."""
    if expected_sha256 is not None and hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise _invalid_asset("Pi Daily manifest digest mismatch")
    try:
        decoded = raw.decode("utf-8")
        if not decoded.endswith("\n"):
            raise _invalid_asset("Pi Daily manifest must end with LF")
        doc = json.loads(decoded, object_pairs_hook=_no_duplicate_json_object)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise _invalid_asset("Pi Daily manifest is not valid JSON") from None
    if not isinstance(doc, dict) or doc.keys() != _MANIFEST_TOP_KEYS:
        raise _invalid_asset("Pi Daily manifest schema mismatch")
    schema_version = doc["schema_version"]
    manifest_id = doc["id"]
    revision = doc["revision"]
    pi_version = doc["pi_version"]
    if (
        type(schema_version) is not int
        or schema_version != 1
        or manifest_id != PI_DAILY_PROFILE_ID
        or type(revision) is not int
        or revision != PI_DAILY_REVISION
        or pi_version != PI_DAILY_PI_VERSION
    ):
        raise _invalid_asset("Pi Daily manifest header mismatch")

    raw_files = doc["files"]
    if not isinstance(raw_files, list) or not raw_files:
        raise _invalid_asset("Pi Daily manifest files must be a non-empty list")
    files_list: list[PiDailyFilePin] = []
    seen_paths: set[str] = set()
    prev_path: str | None = None
    for entry in raw_files:
        if not isinstance(entry, dict) or entry.keys() != _MANIFEST_FILE_KEYS:
            raise _invalid_asset("invalid Pi Daily manifest file entry")
        relpath = _validate_manifest_relpath(entry["path"])
        if relpath in seen_paths or (prev_path is not None and relpath < prev_path):
            raise _invalid_asset("Pi Daily manifest files must be unique and sorted")
        size = entry["bytes"]
        digest = entry["sha256"]
        exec_bits = entry["exec_bits"]
        if (
            type(size) is not int
            or size <= 0
            or not isinstance(digest, str)
            or not HEX64_RE.fullmatch(digest)
            or type(exec_bits) is not int
            or exec_bits != 0
        ):
            raise _invalid_asset("invalid Pi Daily manifest file metadata")
        seen_paths.add(relpath)
        prev_path = relpath
        files_list.append(PiDailyFilePin(relpath, size, digest, exec_bits))

    raw_components = doc["components"]
    if not isinstance(raw_components, list) or not raw_components:
        raise _invalid_asset("Pi Daily manifest components must be a non-empty list")
    components: list[PiDailyManifestComponent] = []
    seen_ids: set[str] = set()
    referenced_paths: set[str] = set()
    for entry in raw_components:
        if not isinstance(entry, dict) or entry.keys() != _MANIFEST_COMPONENT_KEYS:
            raise _invalid_asset("invalid Pi Daily manifest component entry")
        comp_id = entry["id"]
        kind = entry["kind"]
        comp_files = entry["files"]
        raw_surfaces = entry["surfaces"]
        if (
            not isinstance(comp_id, str)
            or not comp_id
            or comp_id in seen_ids
            or not isinstance(kind, str)
            or kind not in _MANIFEST_COMPONENT_KINDS
            or not isinstance(comp_files, list)
        ):
            raise _invalid_asset("invalid Pi Daily manifest component identity")
        checked_files: list[str] = []
        seen_comp_files: set[str] = set()
        for fpath in comp_files:
            relpath = _validate_manifest_relpath(fpath)
            if relpath not in seen_paths or relpath in seen_comp_files:
                raise _invalid_asset("Pi Daily manifest component file mismatch")
            seen_comp_files.add(relpath)
            referenced_paths.add(relpath)
            checked_files.append(relpath)
        if raw_surfaces is None:
            surfaces: tuple[Surface, ...] | None = None
        elif raw_surfaces == ["tui"]:
            surfaces = (Surface.TERMINAL_TUI,)
        else:
            raise _invalid_asset("invalid Pi Daily manifest component surfaces")
        seen_ids.add(comp_id)
        components.append(PiDailyManifestComponent(comp_id, kind, tuple(checked_files), surfaces))
    if referenced_paths != seen_paths:
        raise _invalid_asset("Pi Daily manifest has unreferenced files")
    if expected_sha256 is not None:
        canonical = (
            json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
        ).encode("utf-8")
        if canonical != raw:
            raise _invalid_asset("Pi Daily manifest is not canonical JSON")
    return PiDailyManifest(
        schema_version=schema_version,
        id=manifest_id,
        revision=revision,
        pi_version=pi_version,
        files=tuple(files_list),
        components=tuple(components),
    )


PI_DAILY_ONLY_PROFILE_KEYS: frozenset[str] = frozenset(
    {
        "tools_add",
        "engineering_rules",
        "prompt_templates",
        "footer",
        "footer_nerd_font",
        "guardrails",
    }
)
PI_PROFILE_ALLOWED_KEYS: frozenset[str] = frozenset({"resource_loading"})
PI_DAILY_PROFILE_ALLOWED_KEYS: frozenset[str] = PI_PROFILE_ALLOWED_KEYS | PI_DAILY_ONLY_PROFILE_KEYS

PI_DAILY_TOOL_SKIP_REASONS: frozenset[str] = frozenset(
    {
        "caller_tools",
        "caller_disabled",
        "caller_excluded",
        "native_allowlist",
        "native_disabled",
        "native_already_selected",
        "native_selection_unverified",
    }
)

PI_DAILY_COMPONENT_SURFACES: Mapping[str, tuple[Surface, ...] | None] = {
    "pi.engineering_rules": None,
    "pi.prompt:sheba-do": None,
    "pi.prompt:sheba-review": None,
    "pi.footer": (Surface.TERMINAL_TUI,),
    "pi.guardrails": (Surface.TERMINAL_TUI,),
}

# Caller CLI option families (matching Pi 1.10.0 _arg_groups output).
TOOLS_OPTIONS: frozenset[str] = frozenset({"--tools", "-t"})
NO_TOOLS_OPTIONS: frozenset[str] = frozenset({"--no-tools", "-nt", "--no-builtin-tools", "-nbt"})
ALL_TOOLS_OVERRIDE_OPTIONS: frozenset[str] = TOOLS_OPTIONS | NO_TOOLS_OPTIONS
EXCLUDE_TOOLS_OPTIONS: frozenset[str] = frozenset({"--exclude-tools", "-xt"})
NO_EXTENSIONS_OPTIONS: frozenset[str] = frozenset({"--no-extensions", "-ne"})
NO_SKILLS_OPTIONS: frozenset[str] = frozenset({"--no-skills", "-ns"})
NO_PROMPT_TEMPLATES_OPTIONS: frozenset[str] = frozenset({"--no-prompt-templates", "-np"})
NO_CONTEXT_FILES_OPTIONS: frozenset[str] = frozenset({"--no-context-files", "-nc"})
PROMPT_INPUT_OPTIONS: frozenset[str] = frozenset({"--system-prompt", "--append-system-prompt"})
DISCOVERY_PATH_OPTIONS: frozenset[str] = frozenset({"--skill", "--prompt-template"})
DISCOVERY_OVERRIDE_OPTIONS: frozenset[str] = (
    DISCOVERY_PATH_OPTIONS
    | NO_SKILLS_OPTIONS
    | NO_PROMPT_TEMPLATES_OPTIONS
    | NO_CONTEXT_FILES_OPTIONS
    | PROMPT_INPUT_OPTIONS
)

_SAFE_EXCLUDE_PATTERN = re.compile(r"^[A-Za-z0-9_:*.-]+$")
_SAFE_TOOL_NAME = re.compile(r"^[A-Za-z0-9_:-]+$")

type ArgGroup = tuple[str, str | None, tuple[str, ...]]
type ToolSkipReason = Literal[
    "caller_tools",
    "caller_disabled",
    "caller_excluded",
    "native_allowlist",
    "native_disabled",
    "native_already_selected",
    "native_selection_unverified",
]


# ---------------------------------------------------------------------------
# Immutable DTOs
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PiDailyToolSkip:
    """Redacted explanation for why a requested Daily tool delta was omitted."""

    tool: str
    reason: str


@dataclass(frozen=True)
class PiDailyStaticAsset:
    """Metadata describing a static public Pi Daily asset planned for launch."""

    component: str
    kind: Literal["rule", "prompt", "extension"]
    id: str
    relpath: str
    path: str | None = None


@dataclass(frozen=True)
class PiDailyExtensionRef:
    """Typed reference to a managed first-party Pi Daily extension."""

    component: str
    kind: Literal["footer", "guardrails"]
    path: str
    required: bool = True


@dataclass(frozen=True)
class PiDailyIntent:
    """Pure resolution of Pi resource loading and Daily component requests."""

    resource_loading: PiResourceLoading
    tools_add_requested: tuple[str, ...] = ()
    prompt_templates_requested: tuple[str, ...] = ()
    engineering_rules_requested: bool = False
    footer_requested: bool = False
    footer_nerd_font_requested: bool = False
    guardrails_requested: bool = False
    caller_no_skills: bool = False
    caller_no_prompt_templates: bool = False
    caller_no_context_files: bool = False
    caller_no_extensions: bool = False
    caller_has_tools_override: bool = False
    caller_has_append_system_prompt: bool = False
    caller_has_discovery_path: bool = False
    caller_has_prompt_input: bool = False
    ui_eligible: bool = False
    is_assistant: bool = False
    decisions: tuple[SurfaceDecision, ...] = ()
    daily_skills_canceled: tuple[str, ...] = ()
    has_daily_config: bool = False


@dataclass(frozen=True)
class PiDailyGuardrailsState:
    """Resolved Daily Guardrails launch/diagnostic state (no pending state escapes)."""

    requested: bool
    planned: bool = False
    version: str = PI_DAILY_GUARDRAILS_VERSION
    materialization: Literal["not_checked", "missing", "verified", "invalid"] = "not_checked"
    qualification: str = "unverified"
    detail: str | None = None
    tree_sha256: str | None = None
    sealed_root: str | None = None
    entry_paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class PiDailyPlan:
    """Complete pure launch plan for Pi additive/isolated resources and Daily deltas."""

    intent: PiDailyIntent
    tool_delta: tuple[str, ...] = ()
    tool_reasons: tuple[PiDailyToolSkip, ...] = ()
    append_prefix: tuple[str, ...] = ()
    static_assets: tuple[PiDailyStaticAsset, ...] = ()
    extension_refs: tuple[PiDailyExtensionRef, ...] = ()
    guardrails: tuple[str, ...] = ()
    decisions: tuple[SurfaceDecision, ...] = ()
    observations: tuple[tuple[str, object], ...] = ()
    needs_lock: bool = False
    engineering_rules_planned: bool = False
    prompt_templates_planned: tuple[str, ...] = ()
    footer_planned: bool = False
    footer_nerd_font: bool = False
    native_append_unverified: bool = False
    replay_codemode_builtin: bool = False
    tighten_endpoint_lock_no_ext: bool = False
    guardrails_state: PiDailyGuardrailsState | None = None
    guardrails_no_extensions: bool = False

    @property
    def has_enhancements(self) -> bool:
        """Return whether the plan adds Daily features or isolates native resources."""
        return bool(
            self.tool_delta
            or self.intent.resource_loading is PiResourceLoading.ISOLATED
            or self.append_prefix
            or self.static_assets
            or self.extension_refs
            or self.guardrails
            or self.replay_codemode_builtin
        )


def verify_pi_daily_enhancement_capability(
    capability: HostAdapterCapability, observed_version: str | None, entry_mode: str
) -> None:
    """Apply Pi's versioned resource admission to enhancements without v1 resources."""
    state = capability.resource_state(observed_version, entry_mode, ResourceKind.SKILL)
    if state is CapabilityState.UNMET:
        raise HostUnavailableError(
            f"{capability.host} does not support Pi Daily enhancements in {entry_mode}",
            code="resource_capability_unmet",
        )
    if state is not CapabilityState.PASSED:
        raise ConflictOrDeniedError(
            f"{capability.host} Pi Daily enhancements are {state} in {entry_mode}",
            code="resource_projection_unverified",
        )


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------


def effective_resource_loading(
    resolution: EffectiveResolution,
) -> PiResourceLoading:
    """Return isolated if either the profile or authorized instance requests it."""
    profile_mode = (
        resolution.profile.pi.resource_loading
        if resolution.profile is not None and resolution.profile.pi is not None
        else PiResourceLoading.ADDITIVE
    )
    instance_mode = (
        resolution.instance.resource_loading
        if resolution.instance is not None and resolution.instance.resource_loading is not None
        else PiResourceLoading.ADDITIVE
    )
    if profile_mode is PiResourceLoading.ISOLATED or instance_mode is PiResourceLoading.ISOLATED:
        return PiResourceLoading.ISOLATED
    return PiResourceLoading.ADDITIVE


def _real_caller_groups(groups: Sequence[ArgGroup]) -> tuple[ArgGroup, ...]:
    """Return parsed option groups before the literal `--` separator."""
    result: list[ArgGroup] = []
    for group in groups:
        if group[0] == "--":
            break
        result.append(group)
    return tuple(result)


def resolve_pi_intent(
    resolution: EffectiveResolution,
    parsed_groups: Sequence[ArgGroup] = (),
    *,
    is_assistant: bool | None = None,
    surface_context: SurfaceContext | None = None,
    skill_ids_enabled: Sequence[str] | None = None,
    daily_skill_ids: frozenset[str] = PI_DAILY_SKILL_IDS_SET,
    is_preset: bool = False,
) -> PiDailyIntent:
    """Compute pure Pi loading and Daily component intent without opening any assets."""
    ctx = surface_context if surface_context is not None else resolution.surface_context
    if is_assistant is None:
        if ctx is not None:
            is_assistant = ctx.entry_mode is not None
        else:
            is_assistant = resolution.subcommand is None

    profile = resolution.profile
    pi_cfg = profile.pi if profile is not None else None
    is_daily_profile = (
        (not is_preset) and profile is not None and profile.name == PI_DAILY_PROFILE_ID
    )
    instance_has_isolated = (
        (not is_preset)
        and resolution.instance is not None
        and resolution.instance.resource_loading is PiResourceLoading.ISOLATED
    )
    resource_loading = (
        PiResourceLoading.ADDITIVE if is_preset else effective_resource_loading(resolution)
    )
    profile_has_daily_features = bool(
        is_daily_profile
        and pi_cfg is not None
        and (
            pi_cfg.tools_add
            or pi_cfg.engineering_rules
            or pi_cfg.prompt_templates
            or pi_cfg.footer
            or pi_cfg.guardrails
        )
    )
    has_daily_config = (not is_preset) and (
        resource_loading is PiResourceLoading.ISOLATED
        or instance_has_isolated
        or profile_has_daily_features
    )
    caller_groups = _real_caller_groups(parsed_groups)
    caller_options = {option for option, _, _ in caller_groups}

    caller_no_skills = not caller_options.isdisjoint(NO_SKILLS_OPTIONS)
    caller_no_prompt_templates = not caller_options.isdisjoint(NO_PROMPT_TEMPLATES_OPTIONS)
    caller_no_context_files = not caller_options.isdisjoint(NO_CONTEXT_FILES_OPTIONS)
    caller_no_extensions = not caller_options.isdisjoint(NO_EXTENSIONS_OPTIONS)
    caller_has_tools_override = not caller_options.isdisjoint(ALL_TOOLS_OVERRIDE_OPTIONS)
    caller_has_append_system_prompt = "--append-system-prompt" in caller_options
    caller_has_discovery_path = not caller_options.isdisjoint(DISCOVERY_PATH_OPTIONS)
    caller_has_prompt_input = not caller_options.isdisjoint(PROMPT_INPUT_OPTIONS)

    ui_eligible = (
        (not is_preset)
        and is_assistant
        and ctx is not None
        and ctx.host is HostId.PI
        and ctx.surface is Surface.TERMINAL_TUI
    )

    tools_requested = pi_cfg.tools_add if (is_daily_profile and pi_cfg is not None) else ()
    templates_requested = (
        pi_cfg.prompt_templates if (is_daily_profile and pi_cfg is not None) else ()
    )
    rules_requested = bool(is_daily_profile and pi_cfg is not None and pi_cfg.engineering_rules)
    footer_requested = bool(is_daily_profile and pi_cfg is not None and pi_cfg.footer)
    nerd_font_requested = bool(is_daily_profile and pi_cfg is not None and pi_cfg.footer_nerd_font)
    guardrails_requested = bool(is_daily_profile and pi_cfg is not None and pi_cfg.guardrails)

    decisions: list[SurfaceDecision] = []
    canceled_skills: list[str] = []

    if skill_ids_enabled is not None:
        for skill_id in skill_ids_enabled:
            if skill_id not in daily_skill_ids:
                continue
            if not is_assistant:
                canceled_skills.append(skill_id)
                decisions.append(
                    SurfaceDecision(f"skill:{skill_id}", "excluded", "surface_excluded")
                )
            elif resource_loading is PiResourceLoading.ADDITIVE and caller_no_skills:
                canceled_skills.append(skill_id)
                decisions.append(
                    SurfaceDecision(f"skill:{skill_id}", "excluded", "caller_disabled")
                )

    if rules_requested:
        if not is_assistant:
            decisions.append(
                SurfaceDecision("pi.engineering_rules", "excluded", "surface_excluded")
            )
        elif resource_loading is PiResourceLoading.ADDITIVE and caller_no_context_files:
            decisions.append(SurfaceDecision("pi.engineering_rules", "excluded", "caller_disabled"))

    for template_id in templates_requested:
        scope = f"pi.prompt:{template_id}"
        if not is_assistant:
            decisions.append(SurfaceDecision(scope, "excluded", "surface_excluded"))
        elif resource_loading is PiResourceLoading.ADDITIVE and caller_no_prompt_templates:
            decisions.append(SurfaceDecision(scope, "excluded", "caller_disabled"))

    if footer_requested:
        if not is_assistant or (ctx is not None and ctx.surface is not Surface.TERMINAL_TUI):
            decisions.append(SurfaceDecision("pi.footer", "excluded", "terminal_ui_only"))
        elif caller_no_extensions:
            decisions.append(SurfaceDecision("pi.footer", "excluded", "caller_disabled"))

    return PiDailyIntent(
        resource_loading=resource_loading,
        tools_add_requested=tools_requested,
        prompt_templates_requested=templates_requested,
        engineering_rules_requested=rules_requested,
        footer_requested=footer_requested,
        footer_nerd_font_requested=nerd_font_requested,
        guardrails_requested=guardrails_requested,
        caller_no_skills=caller_no_skills,
        caller_no_prompt_templates=caller_no_prompt_templates,
        caller_no_context_files=caller_no_context_files,
        caller_no_extensions=caller_no_extensions,
        caller_has_tools_override=caller_has_tools_override,
        caller_has_append_system_prompt=caller_has_append_system_prompt,
        caller_has_discovery_path=caller_has_discovery_path,
        caller_has_prompt_input=caller_has_prompt_input,
        ui_eligible=ui_eligible,
        is_assistant=is_assistant,
        decisions=tuple(decisions),
        daily_skills_canceled=tuple(canceled_skills),
        has_daily_config=has_daily_config,
    )


def explicit_non_daily_skills(
    config: LoadedConfig | None,
    *,
    clone_id: str | None = None,
    public_only: bool = False,
) -> frozenset[str]:
    """Return skill IDs explicitly enabled outside ``profiles.pi-daily``."""
    if config is None or public_only:
        return frozenset()
    ids: set[str] = set()
    project = config.project_config
    if project is not None:
        ids.update(project.skills_enable)
        scoped = project.hosts.get(HostId.PI)
        if scoped is not None:
            ids.update(scoped.skills_enable)
    machine = config.machine_config
    if machine is not None and clone_id is not None:
        clone = machine.clone_overrides.get(clone_id)
        if clone is not None:
            ids.update(clone.skills_enable)
    return frozenset(ids)


def is_daily_profile_only_skill(
    item: SkillResource,
    profile: ProfileConfig | None,
    provenance: Mapping[str, ProvenanceField],
    *,
    explicit_skills: Collection[str] = (),
) -> bool:
    """Return True only when a Daily skill ID is enabled exclusively by ``profiles.pi-daily``."""
    if item.id not in PI_DAILY_SKILL_IDS_SET:
        return False
    if profile is None or profile.name != PI_DAILY_PROFILE_ID:
        return False
    if item.enabled_by_default or item.id in explicit_skills:
        return False
    pref = provenance.get(f"skill:{item.id}")
    if pref is None or pref.value is not True:
        return False
    return pref.source_field == f"profiles.{PI_DAILY_PROFILE_ID}.skills"


def _compile_exclude_pattern(token: str) -> re.Pattern[str] | None:
    """Compile a Pi exact or `*` exclude-tools pattern; return None if unverifiable."""
    if not token or not _SAFE_EXCLUDE_PATTERN.fullmatch(token):
        return None
    return re.compile("^" + ".*".join(re.escape(part) for part in token.split("*")) + "$")


def _parse_exclude_tools(
    caller_groups: Sequence[ArgGroup],
) -> tuple[tuple[re.Pattern[str], ...], bool]:
    """Parse the last caller `--exclude-tools` / `-xt` group.

    Returns ``(compiled_patterns, unverifiable)``.
    """
    last_value: str | None = None
    for option, value, _ in reversed(_real_caller_groups(caller_groups)):
        if option in EXCLUDE_TOOLS_OPTIONS:
            last_value = value
            break
    if last_value is None:
        return (), False
    stripped = last_value.strip(JS_TRIM_CHARS)
    if not stripped:
        return (), False
    patterns: list[re.Pattern[str]] = []
    for raw in stripped.split(","):
        token = raw.strip(JS_TRIM_CHARS)
        if not token:
            continue
        compiled = _compile_exclude_pattern(token)
        if compiled is None:
            return (), True
        patterns.append(compiled)
    return tuple(patterns), False


def _fold_default_tools_branch(
    branch: Sequence[Mapping[str, object]],
) -> tuple[Literal["signed", "allowlist", "unverifiable"], dict[str, str]]:
    """Fold layered ``defaultTools`` values (user -> trusted project) for one branch."""
    mode: Literal["signed", "allowlist", "unverifiable"] = "signed"
    states: dict[str, str] = {}
    for layer in branch:
        if "defaultTools" not in layer:
            continue
        raw = layer["defaultTools"]
        if not isinstance(raw, list) or any(not isinstance(entry, str) for entry in raw):
            return "unverifiable", {}
        if not raw:
            return "allowlist", {}
        for entry in raw:
            token = entry.strip(JS_TRIM_CHARS)
            if not token or token[0] not in ("+", "-"):
                return "allowlist", {}
            name = token[1:]
            if not _SAFE_TOOL_NAME.fullmatch(name):
                return "unverifiable", {}
            states[name] = "selected" if token[0] == "+" else "disabled"
    return mode, states


def _fold_builtin_extension_branch(
    branch: Sequence[Mapping[str, object]],
    builtin_ref: str,
) -> Literal["enabled", "disabled", "default_enabled", "unverifiable"]:
    """Fold layered settings ``extensions`` entries for a builtin extension.

    Matches empirical Pi 1.10.0 rules:
    1. ``-`` is exact exclusion only (``-*`` / ``-*name*`` do not exclude builtins).
    2. Within a single layer, ``!pattern`` glob exclusions apply before ``+`` / ``-``
       exact overrides regardless of element order.
    """
    state: Literal["enabled", "disabled", "default_enabled", "unverifiable"] = "default_enabled"
    for layer in branch:
        if "extensions" not in layer:
            continue
        raw = layer["extensions"]
        if not isinstance(raw, list) or any(not isinstance(entry, str) for entry in raw):
            return "unverifiable"
        exclusions: list[str] = []
        overrides: list[str] = []
        for entry in raw:
            ref = entry.strip(JS_TRIM_CHARS)
            if ref.startswith("!"):
                exclusions.append(ref)
            elif ref.startswith(("+", "-")) or ref == builtin_ref:
                overrides.append(ref)
            elif "*" in ref or any(ch in ref for ch in "?[{"):
                if "builtin:" in ref:
                    return "unverifiable"
                pattern = _compile_exclude_pattern(ref)
                if pattern is None:
                    if "/" not in ref and "\\" not in ref:
                        return "unverifiable"
                elif pattern.fullmatch(builtin_ref):
                    return "unverifiable"

        # Phase 1: apply all `!pattern` glob exclusions first within this layer.
        for ref in exclusions:
            target = ref[1:]
            if target == builtin_ref:
                state = "disabled"
            elif "builtin:" in target or any(ch in target for ch in "*?[{"):
                pattern = _compile_exclude_pattern(target)
                if pattern is None:
                    if "builtin:" in target or ("/" not in target and "\\" not in target):
                        return "unverifiable"
                elif pattern.fullmatch(builtin_ref):
                    state = "disabled"

        # Phase 2: apply `+` / `-` exact overrides (and matching `+` patterns) in order.
        for ref in overrides:
            if ref == f"-{builtin_ref}":
                state = "disabled"
            elif ref == f"+{builtin_ref}" or ref == builtin_ref:
                state = "enabled"
            elif ref.startswith("-"):
                # `-` is exact exclusion only; ignore non-matching `-` entries.
                continue
            elif ref.startswith("+"):
                target = ref[1:]
                if "builtin:" in target or any(ch in target for ch in "*?[{"):
                    pattern = _compile_exclude_pattern(target)
                    if pattern is None:
                        if "builtin:" in target or ("/" not in target and "\\" not in target):
                            return "unverifiable"
                    elif pattern.fullmatch(builtin_ref):
                        state = "enabled"
    return state


def _fold_codemode_extension_branch(
    branch: Sequence[Mapping[str, object]],
) -> Literal["enabled", "disabled", "default_enabled", "unverifiable"]:
    """Fold layered settings ``extensions`` entries for ``builtin:codemode``."""
    return _fold_builtin_extension_branch(branch, PI_DAILY_CODEMODE_BUILTIN)


def _fold_builtin_default_tools_branch(
    branch: Sequence[Mapping[str, object]],
    tool_name: str,
) -> bool | None:
    """Return True if ``tool_name`` is selected by layered ``defaultTools`` (None=unverifiable)."""
    selected = False
    for layer in branch:
        if "defaultTools" not in layer:
            continue
        raw = layer["defaultTools"]
        if not isinstance(raw, list) or any(not isinstance(entry, str) for entry in raw):
            return None
        if not raw:
            selected = False
            continue
        tokens = [entry.strip(JS_TRIM_CHARS) for entry in raw]
        all_signed = all(tok and tok[0] in ("+", "-") for tok in tokens)
        if all_signed:
            for tok in tokens:
                name = tok[1:]
                if not _SAFE_TOOL_NAME.fullmatch(name):
                    return None
                if name == tool_name:
                    selected = tok[0] == "+"
        else:
            selected = False
            for tok in tokens:
                if not tok:
                    continue
                if tok.startswith("-"):
                    pattern = _compile_exclude_pattern(tok[1:])
                    if pattern is None:
                        return None
                    if pattern.fullmatch(tool_name):
                        selected = False
                else:
                    raw_name = tok[1:] if tok.startswith("+") else tok
                    pattern = _compile_exclude_pattern(raw_name)
                    if pattern is None:
                        return None
                    if pattern.fullmatch(tool_name):
                        selected = True
    return selected


def _fold_codemode_default_tools_branch(
    branch: Sequence[Mapping[str, object]],
) -> bool | None:
    """Return True if ``codemode`` is selected by layered ``defaultTools``, None if unverifiable."""
    return _fold_builtin_default_tools_branch(branch, "codemode")


def _is_builtin_tool_activated(
    caller_groups: Sequence[ArgGroup],
    layer_branches: Sequence[Sequence[Mapping[str, object]]],
    *,
    builtin_ref: str,
    tool_name: str,
    caller_no_extensions: bool = False,
) -> bool:
    """Return True if a tool-registering builtin extension is active or unverifiable."""
    real_groups = _real_caller_groups(caller_groups)
    if caller_no_extensions:
        return any(
            option == "--extension"
            and value is not None
            and value.strip(JS_TRIM_CHARS) == builtin_ref
            for option, value, _ in real_groups
        )

    branches = layer_branches if layer_branches else ((),)
    ext_states = [_fold_builtin_extension_branch(branch, builtin_ref) for branch in branches]
    # If every trust branch explicitly disables the builtin extension, it cannot be loaded.
    if all(state == "disabled" for state in ext_states):
        return False

    # Last caller --tools / -t wins over --no-tools / -nt / -nbt.
    last_tools: str | None = None
    has_no_tools = False
    for option, value, _ in real_groups:
        if option in TOOLS_OPTIONS:
            last_tools = value
        elif option in NO_TOOLS_OPTIONS:
            has_no_tools = True

    exclude_patterns, exclude_unverifiable = _parse_exclude_tools(real_groups)
    excluded_by_caller = not exclude_unverifiable and any(
        pattern.fullmatch(tool_name) for pattern in exclude_patterns
    )
    if excluded_by_caller:
        return False

    if last_tools is not None:
        stripped = last_tools.strip(JS_TRIM_CHARS)
        if not stripped:
            return False
        raw_tokens = [raw.strip(JS_TRIM_CHARS) for raw in stripped.split(",")]
        tokens = [tok for tok in raw_tokens if tok]
        if not tokens:
            return False
        all_signed = all(tok[0] in ("+", "-") for tok in tokens)
        if all_signed:
            for branch in branches:
                base = _fold_builtin_default_tools_branch(branch, tool_name)
                if base is None:
                    return True
                selected = base
                for tok in tokens:
                    name = tok[1:]
                    if not _SAFE_TOOL_NAME.fullmatch(name):
                        return True
                    if name == tool_name:
                        selected = tok[0] == "+"
                if selected:
                    return True
            return False
        selected = False
        for tok in tokens:
            if tok.startswith("-"):
                pattern = _compile_exclude_pattern(tok[1:])
                if pattern is None:
                    return True
                if pattern.fullmatch(tool_name):
                    selected = False
            else:
                raw_name = tok[1:] if tok.startswith("+") else tok
                pattern = _compile_exclude_pattern(raw_name)
                if pattern is None:
                    return True
                if pattern.fullmatch(tool_name):
                    selected = True
        return selected

    if has_no_tools:
        return False

    for branch, ext_state in zip(branches, ext_states, strict=False):
        if ext_state == "disabled":
            continue
        selected = _fold_builtin_default_tools_branch(branch, tool_name)
        if selected is None or selected:
            return True
    return False


def is_codemode_activated(
    caller_groups: Sequence[ArgGroup],
    layer_branches: Sequence[Sequence[Mapping[str, object]]],
    *,
    caller_no_extensions: bool = False,
) -> bool:
    """Return True if ``builtin:codemode`` is active or cannot be proven inactive."""
    return _is_builtin_tool_activated(
        caller_groups,
        layer_branches,
        builtin_ref=PI_DAILY_CODEMODE_BUILTIN,
        tool_name="codemode",
        caller_no_extensions=caller_no_extensions,
    )


def is_tool_search_activated(
    caller_groups: Sequence[ArgGroup],
    layer_branches: Sequence[Sequence[Mapping[str, object]]],
    *,
    caller_no_extensions: bool = False,
) -> bool:
    """Return True if ``builtin:tool-search`` is active or cannot be proven inactive."""
    return _is_builtin_tool_activated(
        caller_groups,
        layer_branches,
        builtin_ref=PI_DAILY_TOOL_SEARCH_BUILTIN,
        tool_name="tool_search",
        caller_no_extensions=caller_no_extensions,
    )


def merge_tool_deltas(
    intent: PiDailyIntent,
    caller_groups: Sequence[ArgGroup],
    layer_branches: Sequence[Sequence[Mapping[str, object]]],
    *,
    settings_unverified: bool = False,
    internal_no_extensions: bool = False,
) -> tuple[tuple[str, ...], tuple[PiDailyToolSkip, ...], bool]:
    """Merge requested Daily ``tools_add`` against caller flags and layered settings.

    Returns ``(tool_delta, tool_reasons, replay_codemode_builtin)``.
    """
    requested = intent.tools_add_requested
    if not requested or not intent.is_assistant:
        return (), (), False

    if intent.caller_has_tools_override:
        return (), tuple(PiDailyToolSkip(tool, "caller_tools") for tool in requested), False

    exclude_patterns, exclude_unverifiable = _parse_exclude_tools(caller_groups)

    default_branches = [_fold_default_tools_branch(branch) for branch in layer_branches]
    if not default_branches:
        default_branches = [("signed", {})]

    codemode_branches = [_fold_codemode_extension_branch(branch) for branch in layer_branches]
    if not codemode_branches:
        codemode_branches = ["default_enabled"]

    # Track whether caller already passed explicit `-e builtin:codemode`.
    caller_explicit_codemode = any(
        option == "--extension"
        and value is not None
        and value.strip(JS_TRIM_CHARS) == PI_DAILY_CODEMODE_BUILTIN
        for option, value, _ in _real_caller_groups(caller_groups)
    )

    kept: list[str] = []
    skipped: list[PiDailyToolSkip] = []
    for tool in PI_DAILY_TOOLS_ORDER:
        if tool not in requested:
            continue
        bare = tool.removeprefix("+")

        if exclude_unverifiable:
            skipped.append(PiDailyToolSkip(tool, "native_selection_unverified"))
            continue
        if any(pattern.fullmatch(bare) for pattern in exclude_patterns):
            skipped.append(PiDailyToolSkip(tool, "caller_excluded"))
            continue

        if settings_unverified:
            skipped.append(PiDailyToolSkip(tool, "native_selection_unverified"))
            continue

        # Check layered defaultTools across all possible trust branches.
        if any(mode == "unverifiable" for mode, _ in default_branches):
            skipped.append(PiDailyToolSkip(tool, "native_selection_unverified"))
            continue
        if any(mode == "allowlist" for mode, _ in default_branches):
            skipped.append(PiDailyToolSkip(tool, "native_allowlist"))
            continue
        branch_states = [states.get(bare) for _, states in default_branches]
        if "disabled" in branch_states:
            skipped.append(PiDailyToolSkip(tool, "native_disabled"))
            continue
        if "selected" in branch_states:
            skipped.append(PiDailyToolSkip(tool, "native_already_selected"))
            continue

        if tool == "+codemode":
            if intent.caller_no_extensions:
                skipped.append(PiDailyToolSkip(tool, "caller_disabled"))
                continue
            if "unverifiable" in codemode_branches:
                skipped.append(PiDailyToolSkip(tool, "native_selection_unverified"))
                continue
            if "disabled" in codemode_branches:
                skipped.append(PiDailyToolSkip(tool, "native_disabled"))
                continue

        kept.append(tool)

    replay_codemode = (
        "+codemode" in kept
        and internal_no_extensions
        and not intent.caller_no_extensions
        and not caller_explicit_codemode
    )
    return tuple(kept), tuple(skipped), replay_codemode


def needs_launch_lock(plan: PiDailyPlan) -> bool:
    """Return True if any Daily/resource feature requires lock-time replanning."""
    intent = plan.intent
    if not intent.is_assistant:
        return False
    return bool(
        plan.has_enhancements
        or plan.tighten_endpoint_lock_no_ext
        or plan.guardrails_no_extensions
        or intent.has_daily_config
    )


def compose_pi_argv(
    real_binary: str,
    groups: Sequence[ArgGroup],
    *,
    provider: str | None,
    model_id: str | None,
    plan: PiDailyPlan | None,
    resource_args: Sequence[str] = (),
    add_no_mcp: bool = False,
    replay_codemode: bool = False,
    tighten_no_ext: bool = False,
    is_preset: bool = False,
    normalize_group: Callable[[ArgGroup], tuple[str, ...] | None] | None = None,
) -> tuple[str, ...]:
    """Compose final Pi argv once from parsed option groups, plan, and resources.

    Preserves caller option order, places rule/append prefixes before caller
    ``--append-system-prompt``, places Daily skills/templates after caller explicit
    entries and before ``--``, and never inspects flat tokens past ``--``.
    """
    argv: list[str] = [real_binary]
    head: list[ArgGroup] = []
    tail: list[str] = []
    for group in groups:
        if group[0] == "--":
            tail.extend(group[2])
            break
        head.append(group)

    has_no_ext = tighten_no_ext or any(option in NO_EXTENSIONS_OPTIONS for option, _, _ in head)
    has_no_mcp = any(option == "--no-mcp" for option, _, _ in head)

    if tighten_no_ext and not any(option in NO_EXTENSIONS_OPTIONS for option, _, _ in head):
        argv.append("--no-extensions")
    if add_no_mcp and not has_no_ext and not has_no_mcp:
        argv.append("--no-mcp")

    if provider is not None:
        argv.extend(("--provider", provider))
    if model_id is not None:
        argv.extend(("--model", model_id))

    if replay_codemode:
        already_codemode = any(
            option == "--extension"
            and value is not None
            and value.strip(JS_TRIM_CHARS) == PI_DAILY_CODEMODE_BUILTIN
            for option, value, _ in head
        )
        if not already_codemode:
            argv.extend(("-e", PI_DAILY_CODEMODE_BUILTIN))

    if plan is not None and plan.extension_refs:
        seen_ext_refs = {
            value.strip(JS_TRIM_CHARS)
            for option, value, _ in head
            if option == "--extension" and value is not None
        }
        for ref in plan.extension_refs:
            if ref.path not in seen_ext_refs:
                seen_ext_refs.add(ref.path)
                argv.extend(("-e", ref.path))

    # Extract resource_args pairs/flags cleanly (only --skill, --prompt-template,
    # --append-system-prompt, --no-skills, --no-prompt-templates, --no-context-files).
    res_appends: list[str] = []
    res_skills_and_templates: list[str] = []
    res_disable_flags: list[str] = []
    idx = 0
    while idx < len(resource_args):
        tok = resource_args[idx]
        if tok in ("--skill", "--prompt-template") and idx + 1 < len(resource_args):
            res_skills_and_templates.extend((tok, resource_args[idx + 1]))
            idx += 2
        elif tok == "--append-system-prompt" and idx + 1 < len(resource_args):
            res_appends.extend((tok, resource_args[idx + 1]))
            idx += 2
        elif tok in ("--no-skills", "--no-prompt-templates", "--no-context-files"):
            res_disable_flags.append(tok)
            idx += 1
        else:
            raise InvalidInputError(
                "unsupported Pi resource argument in launch composition",
                code="invalid_arguments",
            )

    is_isolated = (
        not is_preset
        and plan is not None
        and plan.intent.is_assistant
        and plan.intent.resource_loading is PiResourceLoading.ISOLATED
    )
    if is_isolated:
        for flag in ("--no-skills", "--no-prompt-templates", "--no-context-files"):
            argv.append(flag)
    else:
        seen_disable: set[str] = set()
        for flag in res_disable_flags:
            if flag not in seen_disable:
                seen_disable.add(flag)
                argv.append(flag)

    append_prefix = plan.append_prefix if plan is not None else ()
    # Rule prefix (verified native APPEND_SYSTEM.md + Daily + v1 rules) before caller appends.
    for path in append_prefix:
        argv.extend(("--append-system-prompt", path))
    argv.extend(res_appends)

    # Emit caller groups in original order; normalize duplicate disables in isolated mode.
    skip_disable = (
        NO_SKILLS_OPTIONS | NO_PROMPT_TEMPLATES_OPTIONS | NO_CONTEXT_FILES_OPTIONS
        if is_isolated
        else frozenset()
    )
    for group in head:
        if group[0] in skip_disable:
            continue
        if normalize_group is not None:
            raw = normalize_group(group)
            if raw is None:
                continue
            argv.extend(raw)
        else:
            argv.extend(group[2])

    # Emit Daily tool delta as a single two-token group before `--`.
    if plan is not None and plan.tool_delta:
        argv.extend(("--tools", ",".join(plan.tool_delta)))

    # Emit projected skills and templates AFTER caller explicit resources and before `--`.
    if plan is not None and plan.static_assets:
        seen_prompt_paths = {
            value.strip(JS_TRIM_CHARS)
            for option, value, _ in head
            if option == "--prompt-template" and value is not None
        }
        for asset in plan.static_assets:
            if (
                asset.kind == "prompt"
                and asset.path is not None
                and asset.path not in seen_prompt_paths
            ):
                seen_prompt_paths.add(asset.path)
                res_skills_and_templates.extend(("--prompt-template", asset.path))
    argv.extend(res_skills_and_templates)

    if tail:
        argv.extend(tail)
    return tuple(argv)


def splice_pi_resource_args(
    native_argv: Sequence[str],
    arg_groups_fn: Callable[[Sequence[str]], object],
    plan: PiDailyPlan | None,
    resource_args: Sequence[str],
) -> tuple[str, ...]:
    """Splice projected Pi resource args into already-composed native argv.

    Uses ``arg_groups_fn`` on ``native_argv[1:]`` to preserve option boundaries
    and literal ``--`` segments without duplicating prefixes, flags, or tools.
    """
    if not resource_args:
        return tuple(native_argv)
    res_appends: list[tuple[str, str]] = []
    res_skills_and_templates: list[tuple[str, str]] = []
    idx = 0
    while idx < len(resource_args):
        tok = resource_args[idx]
        if tok == "--append-system-prompt" and idx + 1 < len(resource_args):
            res_appends.append((tok, resource_args[idx + 1]))
            idx += 2
        elif tok in ("--skill", "--prompt-template") and idx + 1 < len(resource_args):
            res_skills_and_templates.append((tok, resource_args[idx + 1]))
            idx += 2
        elif tok in ("--no-skills", "--no-prompt-templates", "--no-context-files"):
            # Ignore any legacy --no-skills/--no-prompt-templates/--no-context-files flags;
            # mode flags are owned exclusively by compose_pi_argv.
            idx += 1
        else:
            raise InvalidInputError(
                "unsupported Pi resource argument in launch composition",
                code="invalid_arguments",
            )
    if not res_appends and not res_skills_and_templates:
        return tuple(native_argv)

    head: list[ArgGroup] = []
    tail: list[str] = []
    for group in arg_groups_fn(native_argv[1:]):  # type: ignore[union-attr]
        if group[0] == "--":
            tail.extend(group[2])
            break
        head.append(group)

    append_prefix_len = len(plan.append_prefix) if plan is not None else 0
    insert_append_at: int | None = None
    if res_appends:
        seen_appends = 0
        for pos, (option, _, _) in enumerate(head):
            if option == "--append-system-prompt":
                if append_prefix_len == 0:
                    insert_append_at = pos
                    break
                seen_appends += 1
                if seen_appends == append_prefix_len:
                    insert_append_at = pos + 1
                    break
        if insert_append_at is None:
            insert_append_at = len(head)

    out: list[str] = [native_argv[0]]
    for pos, group in enumerate(head):
        if insert_append_at == pos:
            for pair in res_appends:
                out.extend(pair)
        out.extend(group[2])
    if insert_append_at == len(head):
        for pair in res_appends:
            out.extend(pair)
    for pair in res_skills_and_templates:
        out.extend(pair)
    out.extend(tail)
    return tuple(out)
