"""Final-state launch authorization and copy-safe clone grant mutations."""

from __future__ import annotations

import os
import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sheba.config import (
    load_machine_config_for_mutation,
    merge_preferences,
    normalize_origin,
    plugin_native_key,
    resolve_config_dir,
    select_host_profile,
    validate_explicit_config_env,
    validate_scope,
)
from sheba.git_identity import (
    WorktreeState,
    WorktreeStateKind,
    decide_clone_id_for_grant,
    identity_matches_record,
    inspect_worktree_state,
    read_clone_id,
    resolve_worktree_details,
    verify_clone_for_authorization,
    write_clone_id,
)
from sheba.safeio import (
    acquire_state_lock,
    contains_secret_component,
    encode_toml_path,
    ensure_private_dir,
    is_host_env_value_usable,
    is_inside_any_git_worktree,
    is_io_oserror,
    realpath_preserving_io,
    redact_secret_component,
    reject_path_interpolation,
    reject_secret_persisted_paths,
    resolve_existing_dir,
    resolve_state_dir,
)
from sheba.surfaces import (
    PI_GUARDRAILS,
    decide_component,
    decide_daily_guardrails_intent,
    guardrails_reference,
)
from sheba.types import (
    ENV_VAR_RE,
    REUSED_DAEMON_ENTRY_MODES,
    ArgPrecedence,
    CloneGrant,
    CloneIdentityRecord,
    ConflictOrDeniedError,
    EffectiveResolution,
    HostId,
    HostInstance,
    InvalidInputError,
    LoadedConfig,
    MachineConfig,
    McpEnvBinding,
    McpResource,
    MissingBindingError,
    ModelBinding,
    PluginDeclaration,
    ProfileConfig,
    ProvenanceField,
    ProviderRoute,
    ResourceDeclaration,
    ResourceKind,
    RuleResource,
    SharedResourceSelection,
    SkillResource,
    SourceLayer,
    Surface,
    SurfaceContext,
    SurfaceDecision,
    TargetPurpose,
    Visibility,
    WorktreeIdentity,
    WriteTargetAdmission,
)

TYPE_CHECKING = False
if TYPE_CHECKING:
    from sheba.hosts.base import NativeAuthFieldSpec
    from sheba.jsonedit import JsonDocument
    from sheba.resources.projections import ProjectionReconciliation

_AUTHORIZED_OPT_IN = frozenset(
    {SourceLayer.PROJECT, SourceLayer.MACHINE_CLONE, SourceLayer.PROFILE}
)
_ENV_VAR_NAME_PATTERN = ENV_VAR_RE.pattern.removeprefix("^").removesuffix("$")
_CREDENTIAL_REF_RE = re.compile(rf"\$(?:{_ENV_VAR_NAME_PATTERN}|\{{{_ENV_VAR_NAME_PATTERN}\}})")


def normalize_scopes(raw_scopes: list[str] | tuple[str, ...] | None) -> tuple[str, ...]:
    """Validate and canonicalize scopes before any grant mutation."""
    if not raw_scopes:
        return ("*",)
    if any(
        isinstance(scope, str)
        and (contains_secret_component(scope) or contains_secret_component(scope.partition(":")[2]))
        for scope in raw_scopes
    ):
        raise InvalidInputError(
            "grant scope identifier cannot resemble a credential", code="invalid_scope"
        )
    try:
        return tuple(sorted({validate_scope(scope) for scope in raw_scopes}))
    except InvalidInputError:
        raise InvalidInputError("invalid grant scope syntax", code="invalid_scope") from None


def _redact_scope(scope: str) -> str:
    kind, separator, ident = scope.partition(":")
    if separator:
        return f"{kind}:{redact_secret_component(ident)}"
    return redact_secret_component(scope)


def grant_covers_scope(grant: CloneGrant | None, typed_scope: str) -> bool:
    """Check for an all-items grant or the exact typed scope."""
    return grant is not None and ("*" in grant.scopes or typed_scope in grant.scopes)


def resource_key_for_scope(
    scope: str, config: LoadedConfig | None = None
) -> tuple[ResourceKind, str] | None:
    kind, _, name = scope.partition(":")
    if kind in ResourceKind:
        return ResourceKind(kind), name
    if kind == "mcp_env" and config is not None:
        item = config.mcps.get(name)
        if item is not None and item.env_var is not None:
            return ResourceKind.MCP, name
    return None


def _canonical_cwd(cwd: str) -> str:
    return resolve_existing_dir(cwd)


def _matches_record(
    identity: WorktreeIdentity, record: CloneGrant | CloneIdentityRecord | None
) -> bool:
    return record is not None and identity_matches_record(
        identity, record.common_dir_realpath, record.common_dir_dev, record.common_dir_ino
    )


def _resolve_clone(
    cwd: str, machine: MachineConfig | None
) -> tuple[str | None, CloneGrant | None, str | None]:
    details = resolve_worktree_details(cwd)
    return _clone_authorization(details[0] if details is not None else None, machine)


def _clone_authorization(
    identity: WorktreeIdentity | None, machine: MachineConfig | None
) -> tuple[str | None, CloneGrant | None, str | None]:
    clone_id = None
    if identity is not None and identity.reverse_gitdir_valid:
        try:
            clone_id = read_clone_id(identity)
        except ConflictOrDeniedError as exc:
            return None, None, exc.code or "copied_clone_identity_mismatch"

    identities = machine.clone_identities if machine is not None else {}
    grants = machine.grants if machine is not None else {}
    grant, denial_reason = verify_clone_for_authorization(identity, clone_id, identities, grants)

    if (
        identity is not None
        and clone_id is not None
        and (grant is not None or _matches_record(identity, identities.get(clone_id)))
    ):
        return clone_id, grant, denial_reason
    return None, grant, denial_reason


def _clone_identity_denial(reason: str | None) -> ConflictOrDeniedError | None:
    if reason == "copied_linked_worktree":
        return ConflictOrDeniedError(
            "copied or unregistered linked worktree cannot use a clone grant",
            code=reason,
            hint="Register a valid git worktree (git worktree add) before running `sheba grant`.",
        )
    if reason == "copied_clone_identity_mismatch":
        return ConflictOrDeniedError(
            "the clone ID is bound to a different Git common directory",
            code=reason,
            hint="Run `sheba grant` in this copied clone to allocate an independent clone ID.",
        )
    if reason == "invalid_clone_id":
        return ConflictOrDeniedError(
            "invalid sheba-clone-id format",
            code=reason,
            hint=(
                "Restore a valid sheba-clone-id or move the damaged file aside and rerun "
                "`sheba grant`."
            ),
        )
    return None


def authorize_cwd_for_mux_or_review(
    cwd: str | Path,
    loaded_config: LoadedConfig | None,
    *,
    require_git: bool,
    worktree_state: WorktreeState | None = None,
) -> WorktreeIdentity | None:
    """Authorize the final cwd and return its verified worktree identity when present."""
    state = inspect_worktree_state(cwd) if worktree_state is None else worktree_state
    if state.kind is WorktreeStateKind.BROKEN_GIT_MARKER:
        raise ConflictOrDeniedError(
            "Git worktree registration or metadata is unverifiable",
            code="broken_git_marker",
            hint=(
                "Repair the Git worktree with `git worktree repair` or recreate it with "
                "`git worktree add`."
            ),
        )
    if state.identity is None:
        if require_git:
            raise InvalidInputError("cwd must be in a Git worktree", code="not_in_git_repo")
        return None

    machine = loaded_config.machine_config if loaded_config is not None else None
    _, _, denial_reason = _clone_authorization(state.identity, machine)
    if (denial := _clone_identity_denial(denial_reason)) is not None:
        raise denial
    return state.identity


@dataclass(frozen=True)
class _VisibilityPolicy:
    grant: CloneGrant | None
    clone_denial_reason: str | None
    reused_daemon_public_only: bool

    def allows(self, scope: str, visibility: Visibility, *, opted_in: bool = False) -> bool:
        if visibility is Visibility.PUBLIC:
            return True
        if self.reused_daemon_public_only:
            return False
        if visibility is Visibility.PROJECT_OPT_IN:
            return opted_in
        return grant_covers_scope(self.grant, scope)

    def denial(
        self,
        scope: str,
        visibility: Visibility,
        *,
        missing_scopes: tuple[str, ...],
        resource: bool = False,
        config: LoadedConfig | None = None,
    ) -> ConflictOrDeniedError:
        resource = resource or resource_key_for_scope(scope, config) is not None
        scope = "resource" if resource else _redact_scope(scope)
        if self.reused_daemon_public_only:
            return ConflictOrDeniedError(
                "reused daemons require public visibility",
                code=f"reused_daemon_requires_public:{scope}",
                hint=(
                    "Use a standalone launch or a strictly public configuration for reused daemons."
                ),
            )
        if visibility is Visibility.PROJECT_OPT_IN:
            return ConflictOrDeniedError(
                "the selected item requires explicit project opt-in",
                code=f"project_opt_in_required:{scope}",
                hint="Opt in via sheba.toml, clone_overrides, or an active profile.",
            )
        if resource:
            return ConflictOrDeniedError(
                "the selected private resource or dependency lacks authorization",
                code="grant_scope_missing:resource"
                if self.grant is not None
                else "grant_required:resource",
                hint=(
                    "Run `sheba grant` in this Git worktree "
                    "to authorize required private resources."
                ),
            )
        if (denial := _clone_identity_denial(self.clone_denial_reason)) is not None:
            return denial
        if self.grant is not None:
            if any(resource_key_for_scope(item, config) is not None for item in self.grant.scopes):
                redacted_missing = sorted({_redact_scope(item) for item in missing_scopes})
                if redacted_missing:
                    missing_text = " ".join(redacted_missing)
                    hint = (
                        f"Add missing scope(s) ({missing_text}) to this clone's existing grant "
                        "via `sheba grant --scope ...`."
                    )
                else:
                    hint = "Add the required scope to this clone's grant."
                return ConflictOrDeniedError(
                    "the clone grant does not cover the selected item",
                    code=f"grant_scope_missing:{scope}",
                    hint=hint,
                )
            scopes = " ".join(
                sorted({_redact_scope(item) for item in (*self.grant.scopes, *missing_scopes)})
            )
            return ConflictOrDeniedError(
                "the clone grant does not cover the selected item",
                code=f"grant_scope_missing:{scope}",
                hint=f"Run `sheba grant --scope {scopes}` to authorize the selected items.",
            )
        return ConflictOrDeniedError(
            "the selected private item requires a clone grant",
            code=f"grant_required:{scope}",
            hint="Run `sheba grant` in this Git worktree to authorize private items.",
        )


def _mcp_dependencies(
    config: LoadedConfig, item: ResourceDeclaration
) -> tuple[tuple[str, ProviderRoute | McpEnvBinding], ...]:
    if not isinstance(item, McpResource):
        return ()
    bindings: list[tuple[str, ProviderRoute | McpEnvBinding]] = []
    credential_id = item.id if item.env_var is not None else item.env_ref
    if credential_id is not None:
        credential = config.mcp_env.get(credential_id)
        if credential is None:
            raise MissingBindingError("missing MCP credential binding")
        bindings.append((f"mcp_env:{credential_id}", credential))
    if item.endpoint_ref is not None:
        provider = config.providers.get(item.endpoint_ref)
        if provider is None:
            raise MissingBindingError("missing MCP endpoint binding")
        bindings.append((f"provider:{item.endpoint_ref}", provider))
    return tuple(bindings)


def compute_unauthorized_env_names_for_cwd(
    cwd: str | Path,
    loaded_config: LoadedConfig | None,
    *,
    worktree_state: WorktreeState | None = None,
) -> frozenset[str]:
    """Find credential names whose full set of bindings lacks a grant for this cwd."""
    if loaded_config is None or loaded_config.machine_config is None:
        return frozenset()

    state = inspect_worktree_state(cwd) if worktree_state is None else worktree_state
    _, grant, _ = _clone_authorization(state.identity, loaded_config.machine_config)

    required_scopes: dict[str, set[str]] = defaultdict(set)
    for kind, bindings in (
        ("provider", loaded_config.providers),
        ("mcp_env", loaded_config.mcp_env),
    ):
        for binding in bindings.values():
            if binding.env_var is not None and binding.visibility is Visibility.GRANTED_PROJECTS:
                required_scopes[binding.env_var].add(f"{kind}:{binding.id}")

    private_names = set(required_scopes)
    for mcp in loaded_config.mcps.values():
        dependencies = _mcp_dependencies(loaded_config, mcp)
        names = {binding.env_var for _, binding in dependencies if binding.env_var is not None}
        if (
            mcp.visibility is Visibility.GRANTED_PROJECTS
            and mcp.source_layer is SourceLayer.MACHINE
        ):
            private_names.update(names)
        scopes = {f"mcp:{mcp.id}"} if mcp.visibility is Visibility.GRANTED_PROJECTS else set()
        scopes.update(
            scope
            for scope, binding in dependencies
            if binding.visibility is Visibility.GRANTED_PROJECTS
        )
        for name in names:
            required_scopes[name].update(scopes)

    return frozenset(
        name
        for name in private_names
        if not all(grant_covers_scope(grant, scope) for scope in required_scopes[name])
    )


def _resource_opted_in(
    item: ResourceDeclaration, preference: ProvenanceField | None, worktree_root: str | None
) -> bool:
    if item.worktree_confined:
        return worktree_root is not None and item.asset_root == worktree_root
    return (
        preference is not None
        and preference.value is True
        and preference.source_layer in _AUTHORIZED_OPT_IN
    )


def _resource_denials(
    item: ResourceDeclaration,
    dependencies: tuple[tuple[str, ProviderRoute | McpEnvBinding], ...],
    policy: _VisibilityPolicy,
    *,
    opted_in: bool,
) -> tuple[tuple[str, Visibility], ...]:
    return tuple(
        (scope, binding.visibility)
        for scope, binding in ((f"{item.kind}:{item.id}", item), *dependencies)
        if not policy.allows(scope, binding.visibility, opted_in=opted_in)
    )


def _resource_asset_paths(item: ResourceDeclaration) -> tuple[Path, Path] | None:
    if not isinstance(item, (SkillResource, RuleResource)) or item.path is None:
        return None
    if item.path.startswith("/"):
        raw = item.path
    elif item.asset_root is not None:
        raw = os.path.join(item.asset_root, item.path)
    else:
        return None
    return Path(os.path.abspath(raw)), Path(realpath_preserving_io(raw))


def _same_inode(left: Path, right: Path) -> bool:
    try:
        return os.path.samefile(left, right)
    except OSError as exc:
        if is_io_oserror(exc):
            raise
        return False


def _path_is_or_under(child: Path, ancestor: Path) -> bool:
    if child.is_relative_to(ancestor):
        return True
    return any(_same_inode(candidate, ancestor) for candidate in (child, *child.parents))


def _asset_paths_overlap(
    candidate_kind: ResourceKind,
    candidate_paths: tuple[Path, Path],
    denied_kind: ResourceKind,
    denied_paths: tuple[Path, Path],
) -> bool:
    for cand in candidate_paths:
        for denied in denied_paths:
            if candidate_kind is ResourceKind.RULE and denied_kind is ResourceKind.RULE:
                if cand == denied or _same_inode(cand, denied):
                    return True
            elif candidate_kind is ResourceKind.SKILL and denied_kind is ResourceKind.RULE:
                if _path_is_or_under(denied, cand):
                    return True
            elif _path_is_or_under(cand, denied) or _path_is_or_under(denied, cand):
                return True
    return False


def _denied_resource_assets(
    config: LoadedConfig,
    policy: _VisibilityPolicy,
    provenance: dict[str, ProvenanceField],
    worktree_root: str | None,
) -> tuple[tuple[ResourceKind, tuple[Path, Path], Visibility], ...]:
    denied_assets: list[tuple[ResourceKind, tuple[Path, Path], Visibility]] = []
    for item in (*config.skills.values(), *config.rules.values()):
        opted_in = _resource_opted_in(item, provenance.get(f"{item.kind}:{item.id}"), worktree_root)
        if _resource_denials(item, (), policy, opted_in=opted_in):
            paths = _resource_asset_paths(item)
            if paths is not None:
                denied_assets.append((item.kind, paths, item.visibility))
    return tuple(denied_assets)


def _overlapping_denied_visibility(
    item: ResourceDeclaration,
    denied_assets: Sequence[tuple[ResourceKind, tuple[Path, Path], Visibility]],
) -> Visibility | None:
    if not denied_assets or not isinstance(item, (SkillResource, RuleResource)):
        return None
    paths = _resource_asset_paths(item)
    if paths is None:
        return None
    matched = [
        vis
        for denied_kind, denied_paths, vis in denied_assets
        if _asset_paths_overlap(item.kind, paths, denied_kind, denied_paths)
    ]
    if not matched:
        return None
    return (
        Visibility.GRANTED_PROJECTS
        if Visibility.GRANTED_PROJECTS in matched
        else Visibility.PROJECT_OPT_IN
    )


def visible_resources(
    config: LoadedConfig, resolution: EffectiveResolution, *, worktree_root: str | None
) -> tuple[ResourceDeclaration, ...]:
    """Return catalog entries whose visibility and dependency closure allow reporting."""
    policy = _VisibilityPolicy(resolution.grant, None, resolution.public_only)
    denied_assets = _denied_resource_assets(config, policy, resolution.provenance, worktree_root)
    return tuple(
        item
        for item in (*config.skills.values(), *config.mcps.values(), *config.rules.values())
        if not (resolution.public_only and item.source_layer is SourceLayer.PROJECT)
        and not _resource_denials(
            item,
            _mcp_dependencies(config, item),
            policy,
            opted_in=_resource_opted_in(
                item, resolution.provenance.get(f"{item.kind}:{item.id}"), worktree_root
            ),
        )
        and _overlapping_denied_visibility(item, denied_assets) is None
    )


def _env_vars_to_scrub(
    config: LoadedConfig,
    policy: _VisibilityPolicy,
    opted_in_scopes: set[str],
    *,
    host: HostId,
) -> frozenset[str]:
    # Inspect all declarations. A single unauthorized binding is enough to scrub a name.
    names = {
        binding.env_var
        for kind, declarations in (("provider", config.providers), ("mcp_env", config.mcp_env))
        for binding in declarations.values()
        if binding.env_var
        and binding.visibility is not Visibility.PUBLIC
        and (
            (binding.hosts and host not in binding.hosts)
            or not policy.allows(
                f"{kind}:{binding.id}",
                binding.visibility,
                opted_in=f"{kind}:{binding.id}" in opted_in_scopes,
            )
        )
    }
    for item in config.mcps.values():
        if item.visibility is Visibility.PUBLIC:
            continue
        dependencies = _mcp_dependencies(config, item)
        scope = f"mcp:{item.id}"
        if any(
            binding.hosts and host not in binding.hosts
            for _, binding in ((scope, item), *dependencies)
        ) or _resource_denials(item, dependencies, policy, opted_in=scope in opted_in_scopes):
            names.update(
                binding.env_var
                for _, binding in dependencies
                if binding.env_var
                and (not isinstance(binding, ProviderRoute) or binding.auth_kind == "api-key")
            )
            if item.env_var is not None:
                names.add(item.env_var)
    return frozenset(names)


def _provider_for_host(config: LoadedConfig, provider_id: str, host: HostId) -> ProviderRoute:
    provider = config.providers.get(provider_id)
    if provider is None:
        raise MissingBindingError("missing provider binding")
    if provider.hosts and host not in provider.hosts:
        raise MissingBindingError(
            "provider does not support target host", code="host_provider_mismatch"
        )
    if provider.allowed_origins and (
        provider.base_url is None
        or normalize_origin(provider.base_url) not in provider.allowed_origins
    ):
        raise InvalidInputError(
            "provider base_url origin is outside allowed_origins", code="endpoint_lock_violation"
        )
    return provider


def _model_for_host(config: LoadedConfig, model_id: str, host: HostId) -> ModelBinding:
    model = config.models.get(model_id)
    if model is None:
        raise MissingBindingError("missing model binding")
    if model.hosts and host not in model.hosts:
        raise MissingBindingError("model does not support target host", code="host_model_mismatch")
    return model


def _authorize_project_model(
    config: LoadedConfig, model_id: str, host: HostId, policy: _VisibilityPolicy
) -> None:
    model = _model_for_host(config, model_id, host)
    provider = _provider_for_host(config, model.provider, host)
    denied = [
        (scope, item.visibility)
        for scope, item in ((f"model:{model.id}", model), (f"provider:{provider.id}", provider))
        if not policy.allows(scope, item.visibility, opted_in=True)
    ]
    if denied:
        scope, visibility = denied[0]
        raise policy.denial(
            scope, visibility, missing_scopes=tuple(scope for scope, _ in denied), config=config
        )


def select_configured_host(
    config: LoadedConfig | None,
    identity: WorktreeIdentity | None,
    profile: str | None,
) -> HostId:
    """Choose the parser before considering native flags or opening host state."""
    machine = config.machine_config if config is not None else None
    clone_id, _, _ = _clone_authorization(identity, machine)
    return select_host_profile(
        config, None, profile, verified_clone_id=clone_id, allow_short=True, validate_binding=False
    )[0]


def resolve_effective(
    config: LoadedConfig | None,
    *,
    effective_cwd: str,
    env: dict[str, str],
    host: HostId | str | None = None,
    subcommand: str | None = None,
    cli_profile: str | None = None,
    cli_model: str | None = None,
    cli_provider: str | None = None,
    cli_instance_id: str | None = None,
    reused_daemon_public_only: bool = False,
    enforce_required_env_vars: bool = False,
    raise_on_denied: bool = True,
    strict_missing_when_unconfigured: bool = False,
    requested_project_model: str | None = None,
    surface_context: SurfaceContext | None = None,
    allow_short_profile: bool = False,
    expected_host: HostId | None = None,
    pi_parsed_groups: Sequence[tuple[str, str | None, tuple[str, ...]]] = (),
    pi_assistant: bool | None = None,
) -> EffectiveResolution:
    """Authorize the merged bindings for the final host and worktree.

    A project model edit also authorizes its declaration when a different field wins.
    """
    if surface_context is not None:
        reused_daemon_public_only |= surface_context.public_only
    effective_cwd = _canonical_cwd(effective_cwd)
    machine = config.machine_config if config is not None else None
    details = resolve_worktree_details(effective_cwd)
    identity = details[0] if details is not None else None
    clone_id, grant, clone_denial_reason = (
        (None, None, None)
        if surface_context is not None and surface_context.public_only
        else _clone_authorization(identity, machine)
    )
    worktree_root = (
        identity.worktree_root if identity is not None and identity.reverse_gitdir_valid else None
    )
    effective_config = (
        replace(config, project_config=None)
        if config is not None and reused_daemon_public_only
        else config
    )
    if expected_host is not None:
        final_host, _, _ = select_host_profile(
            effective_config,
            host,
            cli_profile,
            verified_clone_id=clone_id,
            allow_short=allow_short_profile,
            validate_binding=False,
        )
        if final_host is not expected_host:
            raise ConflictOrDeniedError(
                "launch host changed after parsing; specify a host explicitly",
                code="ambiguous_launch_host",
            )
    merged = merge_preferences(
        effective_config,
        host,
        cli_profile=cli_profile,
        cli_model=cli_model,
        cli_provider=cli_provider,
        cli_instance_id=cli_instance_id,
        verified_clone_id=None if reused_daemon_public_only else clone_id,
        allow_short_profile=allow_short_profile,
    )
    if surface_context is not None and surface_context.host is not merged.host:
        raise InvalidInputError(
            "launch surface belongs to a different host", code="invalid_surface"
        )
    if config is None:
        if requested_project_model is not None or (
            strict_missing_when_unconfigured and merged.explicit_cli_model
        ):
            raise MissingBindingError("missing model binding")
        return EffectiveResolution(
            effective_cwd=effective_cwd,
            host=merged.host,
            subcommand=subcommand,
            provider=None,
            model=None,
            instance=None,
            plugins_enabled=(),
            plugins_disabled=(),
            provenance=merged.provenance,
            env_vars_to_scrub=frozenset(),
            authorization_verdict="allowed",
            surface_context=surface_context,
            public_only=reused_daemon_public_only,
        )

    policy = _VisibilityPolicy(grant, clone_denial_reason, reused_daemon_public_only)
    if requested_project_model is not None:
        _authorize_project_model(config, requested_project_model, merged.host, policy)
    provenance = merged.provenance.copy()
    model = (
        _model_for_host(config, merged.model_id, merged.host)
        if merged.model_id is not None
        else None
    )

    profile = merged.profile
    provider_override = merged.provider_override
    if (
        provider_override is not None
        and model is not None
        and profile is not None
        and profile.arg_precedence is ArgPrecedence.PROFILE_WINS
        and profile.default_model is not None
    ):
        provider_override = None
        provenance["provider"] = replace(provenance["model"], value=model.provider)
    model_provider = (
        _provider_for_host(config, model.provider, merged.host) if model is not None else None
    )
    override_provider = (
        _provider_for_host(config, provider_override, merged.host)
        if provider_override is not None and (model is None or provider_override != model.provider)
        else None
    )
    provider = override_provider or model_provider

    instance = (
        config.instances.get((merged.host, merged.instance_id)) if merged.instance_id else None
    )
    if instance is None and reused_daemon_public_only and merged.host in REUSED_DAEMON_ENTRY_MODES:
        instance = config.instances.get((merged.host, "public"))
        if instance is not None:
            root_field = "codex_home" if merged.host is HostId.CODEX else "root_dir"
            provenance["instance"] = ProvenanceField(
                instance.id,
                SourceLayer.MACHINE,
                "host:public",
                f"hosts.{merged.host}.public.{root_field}",
            )

    plugins_enabled = [config.plugins[name] for name in merged.plugins_enabled]
    plugins_disabled = [config.plugins[name] for name in merged.plugins_disabled]
    plugin_choices = set(merged.plugins_enabled).union(merged.plugins_disabled)
    for plugin in config.plugins.values():
        scope = f"plugin:{plugin.id}"
        if (
            plugin.host is merged.host
            and plugin.id not in plugin_choices
            and policy.allows(scope, plugin.visibility)
        ):
            if not plugin.enabled_by_default:
                if merged.host is HostId.AGY:
                    plugins_disabled.append(plugin)
                continue
            plugins_enabled.append(plugin)
            provenance[scope] = ProvenanceField(
                True,
                plugin.source_layer,
                "plugin:enabled_by_default",
                f"plugins.{plugin.id}.enabled_by_default",
            )

    model_opted_in = bool(merged.opt_in_sources_for_model & _AUTHORIZED_OPT_IN)
    instance_source = provenance.get("instance")
    instance_opted_in = (
        instance_source is not None and instance_source.source_layer in _AUTHORIZED_OPT_IN
    ) or (
        model_opted_in
        and instance is not None
        and profile is not None
        and profile.instance_id == instance.id
    )

    denied: list[tuple[str, Visibility]] = []
    for kind, item, opted_in in (
        ("model", model, model_opted_in),
        ("provider", model_provider, model_opted_in),
        ("provider", override_provider, False),
        ("instance", instance, instance_opted_in),
        *(("plugin", plugin, plugin.id in merged.opt_in_plugins) for plugin in plugins_enabled),
    ):
        if item is None:
            continue
        scope = f"{kind}:{item.id}"
        if not policy.allows(scope, item.visibility, opted_in=opted_in):
            denied.append((scope, item.visibility))

    denial = None
    if denied:
        scope, visibility = denied[0]
        missing_scopes = tuple(scope for scope, vis in denied if vis is Visibility.GRANTED_PROJECTS)
        denial = policy.denial(scope, visibility, missing_scopes=missing_scopes, config=config)

    opted_in_scopes = (
        {f"provider:{model_provider.id}"}
        if model_opted_in and model_provider is not None
        else set()
    )
    authorized_resources = {}
    disabled_resources = {}
    denied_assets = _denied_resource_assets(config, policy, provenance, worktree_root)
    for kind in ResourceKind:
        enabled, disabled = [], []
        for item in getattr(config, f"{kind}s").values():
            if item.hosts and merged.host not in item.hosts:
                continue
            if reused_daemon_public_only and item.source_layer is SourceLayer.PROJECT:
                continue
            scope = f"{kind}:{item.id}"
            preference = provenance.get(scope)
            selected = preference is not None and preference.value is True
            opted_in = _resource_opted_in(item, preference, worktree_root)
            dependencies = _mcp_dependencies(config, item)
            failures = _resource_denials(item, dependencies, policy, opted_in=opted_in)
            if failures:
                if selected and denial is None:
                    missing_scope, visibility = failures[0]
                    denial = policy.denial(
                        missing_scope, visibility, missing_scopes=(), resource=True
                    )
                continue
            alias_denial_vis = _overlapping_denied_visibility(item, denied_assets)
            if alias_denial_vis is not None:
                if selected and denial is None:
                    denial = policy.denial(
                        scope, alias_denial_vis, missing_scopes=(), resource=True
                    )
                continue
            if not selected:
                disabled.append(item)
                continue
            if any(
                binding.hosts and merged.host not in binding.hosts for _, binding in dependencies
            ):
                raise MissingBindingError(
                    "a resource dependency does not support the target host",
                    code="host_resource_dependency_mismatch",
                )
            if isinstance(item, McpResource) and item.endpoint_ref is not None:
                _provider_for_host(config, item.endpoint_ref, merged.host)
            enabled.append(item)
        authorized_resources[kind] = enabled
        disabled_resources[kind] = disabled

    if denial is not None and raise_on_denied:
        raise denial

    decisions = ()
    filtered_only_env = frozenset()
    surface_authorization_uses_grant = surface_context is not None and (
        any(plugin.visibility is Visibility.GRANTED_PROJECTS for plugin in plugins_enabled)
        or any(
            binding.visibility is Visibility.GRANTED_PROJECTS
            for items in authorized_resources.values()
            for item in items
            for _, binding in ((f"{item.kind}:{item.id}", item), *_mcp_dependencies(config, item))
        )
    )
    reused_entry = REUSED_DAEMON_ENTRY_MODES.get(merged.host)
    reused = reused_daemon_public_only and reused_entry is not None and subcommand == reused_entry
    if surface_context is not None:
        reused = reused_entry is not None and surface_context.entry_mode == reused_entry
        (plugins_enabled, plugins_disabled, authorized_resources, decisions, filtered_only_env) = (
            filter_authorized(
                config,
                surface_context,
                plugins_enabled,
                plugins_disabled,
                authorized_resources,
                disabled_resources,
                policy,
                provider,
                profile is not None and profile.pi is not None and profile.pi.guardrails,
                guardrails_source_is_pi_daily=(
                    profile is not None
                    and profile.name == "pi-daily"
                    and profile.pi is not None
                    and profile.pi.guardrails
                ),
            )
        )
    if denial is None and reused and cli_instance_id not in (None, "public"):
        denial = ConflictOrDeniedError(
            "reused daemons require the dedicated public instance",
            code="reused_daemon_requires_public",
        )
    instance_remapped = False
    if denial is None and surface_context is not None and reused:
        try:
            instance, instance_remapped = resolve_effective_instance(config, profile, instance)
            if instance_remapped:
                root_field = "codex_home" if merged.host is HostId.CODEX else "root_dir"
                provenance["instance"] = ProvenanceField(
                    "public",
                    SourceLayer.MACHINE,
                    "host:public",
                    f"hosts.{merged.host}.public.{root_field}",
                )
        except ConflictOrDeniedError as exc:
            denial = exc

    if merged.host is HostId.PI and (
        pi_assistant is not None
        or pi_parsed_groups
        or surface_context is not None
        or (profile is not None and profile.pi is not None)
    ):
        from sheba.pi_daily import (
            explicit_non_daily_skills,
            is_daily_profile_only_skill,
            resolve_pi_intent,
        )

        probe_resolution = EffectiveResolution(
            effective_cwd=effective_cwd,
            host=merged.host,
            subcommand=subcommand,
            provider=provider,
            model=model,
            instance=instance,
            plugins_enabled=tuple(plugins_enabled),
            plugins_disabled=tuple(plugins_disabled),
            provenance=provenance,
            env_vars_to_scrub=frozenset(),
            authorization_verdict="allowed" if denial is None else "denied",
            profile=profile,
            surface_context=surface_context,
            surface_decisions=decisions,
            public_only=reused_daemon_public_only,
        )
        explicit_skills = explicit_non_daily_skills(
            config, clone_id=clone_id, public_only=reused_daemon_public_only
        )
        enabled_skill_ids = [
            item.id
            for item in authorized_resources[ResourceKind.SKILL]
            if is_daily_profile_only_skill(
                item, profile, provenance, explicit_skills=explicit_skills
            )
        ]
        pi_intent = resolve_pi_intent(
            probe_resolution,
            pi_parsed_groups,
            is_assistant=pi_assistant,
            surface_context=surface_context,
            skill_ids_enabled=enabled_skill_ids,
        )
        if pi_intent.daily_skills_canceled:
            canceled_set = set(pi_intent.daily_skills_canceled)
            kept_skills = []
            for item in authorized_resources[ResourceKind.SKILL]:
                if item.id in canceled_set and is_daily_profile_only_skill(
                    item, profile, provenance, explicit_skills=explicit_skills
                ):
                    disabled_resources[ResourceKind.SKILL].append(item)
                else:
                    kept_skills.append(item)
            authorized_resources[ResourceKind.SKILL] = kept_skills
            skill_decisions = [d for d in pi_intent.decisions if d.scope.startswith("skill:")]
            if skill_decisions:
                existing_scopes = {d.scope for d in skill_decisions}
                decisions = (
                    *(d for d in decisions if d.scope not in existing_scopes),
                    *skill_decisions,
                )

    resource_selections = {}
    required_private_scopes = {}
    for kind, enabled in authorized_resources.items():
        resource_selections[f"{kind}s_enabled"] = tuple(enabled)
        resource_selections[f"{kind}s_disabled"] = tuple(disabled_resources[kind])
        for item in enabled:
            scope = f"{kind}:{item.id}"
            bindings = ((scope, item), *_mcp_dependencies(config, item))
            required_private_scopes[kind, item.id] = tuple(
                sorted(
                    name
                    for name, binding in bindings
                    if binding.visibility is Visibility.GRANTED_PROJECTS
                )
            )
            if _resource_opted_in(item, provenance.get(scope), worktree_root):
                opted_in_scopes.update(name for name, _ in bindings)

    scrubbed = _env_vars_to_scrub(config, policy, opted_in_scopes, host=merged.host)
    grant_dependent_env = (
        _env_vars_to_scrub(
            config,
            _VisibilityPolicy(None, None, reused_daemon_public_only),
            opted_in_scopes,
            host=merged.host,
        )
        - scrubbed
        if grant is not None
        else frozenset()
    )
    if denial is not None and raise_on_denied:
        raise denial
    if denial is None and enforce_required_env_vars and provider is not None:
        env_var = provider.env_var
        if provider.auth_kind == "api-key" and (
            not env_var
            or env_var in scrubbed
            or not is_host_env_value_usable(merged.host, env.get(env_var))
        ):
            raise MissingBindingError(
                "required provider environment variable is missing or unauthorized",
                code="missing_env_var",
            )

    return EffectiveResolution(
        effective_cwd=effective_cwd,
        host=merged.host,
        subcommand=subcommand,
        provider=provider,
        model=model,
        instance=instance,
        plugins_enabled=tuple(plugins_enabled),
        plugins_disabled=tuple(plugins_disabled),
        provenance=provenance,
        env_vars_to_scrub=scrubbed,
        authorization_verdict="allowed" if denial is None else "denied",
        denial_reason=denial.code if denial is not None else None,
        recovery_hint=denial.hint if denial is not None else None,
        profile=profile,
        remote_model_id=model.remote_id if model is not None else None,
        grant=grant,
        required_private_scopes=required_private_scopes,
        grant_dependent_env_vars=grant_dependent_env,
        surface_context=surface_context,
        surface_decisions=decisions,
        filtered_only_env=filtered_only_env,
        surface_authorization_uses_grant=surface_authorization_uses_grant,
        public_only=reused_daemon_public_only,
        instance_remapped=instance_remapped,
        **resource_selections,
    )


def resolve_effective_instance(
    config: LoadedConfig,
    profile: ProfileConfig | None,
    instance: HostInstance | None,
) -> tuple[HostInstance | None, bool]:
    """Map an already authorized standard managed instance to a dedicated daemon root."""
    if (
        instance is None
        or instance.id == "public"
        or instance.visibility is not Visibility.PUBLIC
        or profile is None
        or profile.instance_id != instance.id
        or profile.name not in {f"{instance.host}-clean", f"{instance.host}-daily"}
    ):
        return instance, False
    host = instance.host
    if host not in REUSED_DAEMON_ENTRY_MODES:
        return instance, False
    public = config.instances.get((host, "public"))
    machine = config.machine_config
    host_config = machine.hosts.get(host) if machine is not None else None
    root = None
    if host_config is not None:
        root = (
            host_config.public_codex_home if host is HostId.CODEX else host_config.public_root_dir
        )
    if public is None or public.visibility is not Visibility.PUBLIC or public.root_dir != root:
        raise ConflictOrDeniedError(
            "reused daemon requires a configured Machine public root",
            code="missing_public_codex_home" if host is HostId.CODEX else "missing_public_agy_root",
        )
    return public, True


def _resource_env_names(config: LoadedConfig, item: ResourceDeclaration) -> set[str]:
    return {
        binding.env_var
        for _, binding in _mcp_dependencies(config, item)
        if binding.env_var
        and (not isinstance(binding, ProviderRoute) or binding.auth_kind == "api-key")
    }


def _surface_masked_assets(
    config: LoadedConfig, surface: Surface | None = None
) -> list[tuple[ResourceKind, tuple[Path, Path]]]:
    return [
        (item.kind, paths)
        for item in (*config.skills.values(), *config.rules.values())
        if item.surfaces is not None
        and surface not in item.surfaces
        and (paths := _resource_asset_paths(item)) is not None
    ]


def _overlaps_surface_mask(
    item: ResourceDeclaration, masked_assets: list[tuple[ResourceKind, tuple[Path, Path]]]
) -> bool:
    return bool(
        masked_assets
        and (paths := _resource_asset_paths(item)) is not None
        and any(
            _asset_paths_overlap(item.kind, paths, kind, masked_paths)
            for kind, masked_paths in masked_assets
        )
    )


def has_surface_scoped_resources(config: LoadedConfig, resolution: EffectiveResolution) -> bool:
    items = (*resolution.skills_enabled, *resolution.rules_enabled, *resolution.mcps_enabled)
    if any(item.surfaces is not None for item in items):
        return True
    masked_assets = _surface_masked_assets(config)
    return any(_overlaps_surface_mask(item, masked_assets) for item in items)


def filter_authorized(
    config: LoadedConfig,
    context: SurfaceContext,
    plugins_enabled: list[PluginDeclaration],
    plugins_disabled: list[PluginDeclaration],
    resources: dict[ResourceKind, list[ResourceDeclaration]],
    disabled_resources: dict[ResourceKind, list[ResourceDeclaration]],
    policy: _VisibilityPolicy,
    provider: ProviderRoute | None,
    guardrails: bool,
    *,
    guardrails_source_is_pi_daily: bool = False,
) -> tuple[
    list[PluginDeclaration],
    list[PluginDeclaration],
    dict[ResourceKind, list[ResourceDeclaration]],
    tuple[SurfaceDecision, ...],
    frozenset[str],
]:
    """Filter authorized selections before reading assets or resolving plugin entrypoints."""
    decisions = {}
    if guardrails and context.entry_mode is not None:
        decisions[PI_GUARDRAILS.id] = (
            decide_daily_guardrails_intent(context)
            if guardrails_source_is_pi_daily
            else decide_component(context, None, PI_GUARDRAILS)
        )
    selected = {plugin.id for plugin in plugins_enabled}
    disabled = {plugin.id for plugin in plugins_disabled}
    unauthorized_keys = {
        plugin_native_key(plugin)
        for plugin in config.plugins.values()
        if plugin.host is HostId.CODEX
        and plugin.host is context.host
        and plugin.id not in selected
        and not policy.allows(f"plugin:{plugin.id}", plugin.visibility)
    }
    suppressed = {}
    for plugin in config.plugins.values():
        if plugin.host is not context.host or plugin.id in disabled:
            continue
        if plugin_native_key(plugin) in unauthorized_keys:
            continue
        scope = f"plugin:{plugin.id}"
        if plugin.id not in selected and not policy.allows(scope, plugin.visibility):
            continue
        hard_limit = (
            PI_GUARDRAILS
            if plugin.host is HostId.PI and guardrails_reference(plugin.native_ref)
            else None
        )
        if context.entry_mode is None:
            if plugin.surfaces is None and hard_limit is None:
                continue
            decision = SurfaceDecision(scope, "excluded", "surface_excluded")
        else:
            if plugin.id not in selected and plugin.surfaces is None and hard_limit is None:
                continue
            decision = decide_component(context, plugin, hard_limit)
        if decision.action == "enabled" and plugin.id not in selected:
            continue
        decisions[scope] = decision
        if decision.action == "excluded":
            suppressed[plugin.id] = plugin
    blocked_keys = (
        {plugin_native_key(plugin) for plugin in (*plugins_disabled, *suppressed.values())}
        if suppressed
        else set()
    )
    kept_plugins = []
    for plugin in plugins_enabled:
        if plugin_native_key(plugin) in unauthorized_keys:
            continue
        if plugin.id not in suppressed and plugin_native_key(plugin) in blocked_keys:
            suppressed[plugin.id] = plugin
            decisions[f"plugin:{plugin.id}"] = SurfaceDecision(
                f"plugin:{plugin.id}", "excluded", "surface_excluded"
            )
        if plugin.id not in suppressed:
            kept_plugins.append(plugin)

    excluded_paths = _surface_masked_assets(config, context.surface)

    excluded_env = set()
    kept_env = {provider.env_var} if provider is not None and provider.env_var else set()
    for kind, items in resources.items():
        kept = []
        for item in items:
            scope = f"{kind}:{item.id}"
            decision = (
                SurfaceDecision(scope, "excluded", "surface_excluded")
                if context.entry_mode is None and item.surfaces is not None
                else decide_component(context, item, None)
            )
            if decision.action == "enabled" and _overlaps_surface_mask(item, excluded_paths):
                decision = (
                    SurfaceDecision(scope, "blocked", "unverified_launch_surface")
                    if context.surface is None and context.entry_mode is not None
                    else SurfaceDecision(scope, "excluded", "surface_excluded")
                )
            decisions[scope] = decision
            if decision.action == "excluded":
                disabled_resources[kind].append(item)
                excluded_env.update(_resource_env_names(config, item))
            else:
                kept.append(item)
                kept_env.update(_resource_env_names(config, item))
        resources[kind] = kept

    return (
        kept_plugins,
        [
            *(
                plugin
                for plugin in plugins_disabled
                if plugin_native_key(plugin) not in unauthorized_keys
            ),
            *(suppressed[name] for name in sorted(suppressed)),
        ],
        resources,
        tuple(decisions[scope] for scope in sorted(decisions)),
        frozenset(excluded_env - kept_env),
    )


def unauthorized_host_plugins(
    config: LoadedConfig | None, resolution: EffectiveResolution
) -> tuple[PluginDeclaration, ...]:
    """Return non-public host plugins to suppress in native configuration."""
    if config is None:
        return ()
    enabled = {plugin.id for plugin in resolution.plugins_enabled}
    return tuple(
        plugin
        for plugin in config.plugins.values()
        if plugin.host is resolution.host
        and plugin.visibility is not Visibility.PUBLIC
        and plugin.id not in enabled
    )


def _authorize_native_bindings(
    config: LoadedConfig,
    provider_id: str | None,
    host: HostId,
    policy: _VisibilityPolicy,
    *,
    model: ModelBinding | None = None,
    provider_authorized: bool = False,
) -> ProviderRoute | None:
    route = (
        _provider_for_host(config, provider_id, host)
        if provider_id is not None and provider_id in config.providers
        else None
    )
    if model is not None and not policy.allows(f"model:{model.id}", model.visibility):
        raise ConflictOrDeniedError(
            "native default model requires authorization", code="native_default_denied"
        )
    if (
        route is not None
        and not provider_authorized
        and not policy.allows(f"provider:{route.id}", route.visibility)
    ):
        raise ConflictOrDeniedError(
            "native default provider requires authorization", code="native_default_denied"
        )
    return route


def model_visible_for_inspection(
    model: ModelBinding, route: ProviderRoute, resolution: EffectiveResolution
) -> bool:
    if (model.hosts and resolution.host not in model.hosts) or (
        route.hosts and resolution.host not in route.hosts
    ):
        return False
    policy = _VisibilityPolicy(resolution.grant, None, resolution.public_only)
    return policy.allows(f"model:{model.id}", model.visibility) and policy.allows(
        f"provider:{route.id}", route.visibility
    )


def authorize_native_defaults(
    config: LoadedConfig | None,
    resolution: EffectiveResolution,
    *,
    native_provider: str | None = None,
    native_model: str | None = None,
    authorize_explicit_aliases: bool = False,
    preserve_selected_authorization: bool = False,
) -> tuple[ProviderRoute | None, ModelBinding | None]:
    """Authorize native selectors, optionally reusing Phase 2 for the selected bindings."""
    if config is None:
        return None, None

    # Pi resolves native providers case-insensitively. Trusted IDs are lowercase.
    if resolution.host is HostId.PI and native_provider is not None:
        native_provider = native_provider.lower()

    policy = _VisibilityPolicy(resolution.grant, None, resolution.public_only)
    selected_provider, selected_model = resolution.provider, resolution.model
    if preserve_selected_authorization and resolution.authorization_verdict != "allowed":
        selected_provider, selected_model = None, None
    selected_provider_id = selected_provider.id if selected_provider is not None else None

    matched_provider = None
    effective_provider = native_provider
    if preserve_selected_authorization:
        if native_provider is not None:
            if native_provider == selected_provider_id:
                matched_provider = _provider_for_host(config, native_provider, resolution.host)
            else:
                matched_provider = _authorize_native_bindings(
                    config, native_provider, resolution.host, policy
                )
    else:
        if selected_provider_id is not None:
            effective_provider = selected_provider_id
        else:
            matched_provider = _authorize_native_bindings(
                config, native_provider, resolution.host, policy
            )
        if selected_model is not None and not authorize_explicit_aliases:
            return matched_provider, None
    if native_model is None:
        return matched_provider, None

    matched_model = None
    for model in config.models.values():
        if (
            (model.hosts and resolution.host not in model.hosts)
            or (effective_provider is not None and effective_provider != model.provider)
            or native_model not in (model.id, model.remote_id)
        ):
            continue
        if model is selected_model:
            if not preserve_selected_authorization:
                continue
            # The identical binding already passed Phase 2, including any project opt-in.
            route = _provider_for_host(config, model.provider, resolution.host)
        else:
            route = _authorize_native_bindings(
                config,
                model.provider,
                resolution.host,
                policy,
                model=model,
                provider_authorized=model.provider == selected_provider_id,
            )
        # A remote ID can match multiple bindings. Authorize every match.
        if matched_model is None:
            matched_model = model
            if native_provider is None:
                matched_provider = route
    return matched_provider, matched_model


def native_defaults_require_grant(
    config: LoadedConfig | None,
    resolution: EffectiveResolution,
    *,
    native_provider: str | None = None,
    native_model: str | None = None,
    authorize_explicit_aliases: bool = False,
    preserve_selected_authorization: bool = False,
) -> bool:
    """Report whether an authorized native default relies on the active clone grant."""
    if config is None or resolution.grant is None:
        return False
    try:
        authorize_native_defaults(
            config,
            replace(resolution, grant=None),
            native_provider=native_provider,
            native_model=native_model,
            authorize_explicit_aliases=authorize_explicit_aliases,
            preserve_selected_authorization=preserve_selected_authorization,
        )
    except ConflictOrDeniedError:
        return True
    return False


def check_native_default_authorized(
    config: LoadedConfig | None,
    resolution: EffectiveResolution,
    *,
    native_provider: str | None = None,
    native_model: str | None = None,
) -> None:
    """Check standalone native defaults for selectors left unset by Sheba."""
    authorize_native_defaults(
        config, resolution, native_provider=native_provider, native_model=native_model
    )


def is_approved_cred_ref(value: object) -> bool:
    """Check for a complete native environment-variable reference."""
    return isinstance(value, str) and _CREDENTIAL_REF_RE.fullmatch(value) is not None


def check_native_auth_credential_refs(
    doc: JsonDocument | dict[str, object] | None,
    auth_specs: tuple[NativeAuthFieldSpec, ...],
) -> None:
    """Reject unsafe native auth values before generating diffs or recording baselines."""
    if doc is None or not auth_specs:
        return
    from sheba.jsonedit import JsonDocument, json_pointer_get

    root_data = doc.value if isinstance(doc, JsonDocument) else doc
    for spec in auth_specs:
        exists, value = json_pointer_get(root_data, spec.pointer)
        if exists and not is_approved_cred_ref(value):
            raise ConflictOrDeniedError(
                "native auth field contains plaintext credential instead of an approved "
                "$VAR or ${VAR} reference",
                code="plaintext_native_auth",
            )


def effective_visibility(
    resolution: EffectiveResolution, config: LoadedConfig | None = None
) -> Visibility | None:
    """Return the strictest visibility among the resolved bindings."""
    model_provider = (
        config.providers.get(resolution.model.provider)
        if config is not None and resolution.model is not None
        else None
    )
    resources = (*resolution.skills_enabled, *resolution.mcps_enabled, *resolution.rules_enabled)
    if any(resolution.required_private_scopes.values()):
        return Visibility.GRANTED_PROJECTS
    visibilities = {
        item.visibility
        for item in (
            resolution.model,
            model_provider,
            resolution.provider,
            resolution.instance,
            *resolution.plugins_enabled,
            *resources,
        )
        if item is not None
    }
    if config is not None:
        visibilities.update(
            dependency.visibility
            for mcp in resolution.mcps_enabled
            for _, dependency in _mcp_dependencies(config, mcp)
        )
    for visibility in (Visibility.GRANTED_PROJECTS, Visibility.PROJECT_OPT_IN, Visibility.PUBLIC):
        if visibility in visibilities:
            return visibility
    return None


def references_private_item(resolution: EffectiveResolution) -> bool:
    """Check the selected model, provider, instance, and enabled plugins for private items."""
    return effective_visibility(resolution) is Visibility.GRANTED_PROJECTS


def check_private_write_fence(
    target_purpose: TargetPurpose, resolution: EffectiveResolution
) -> None:
    """Reject private items when writing shared or Git-tracked native files."""
    if target_purpose in (
        TargetPurpose.SHARED_HOST_CONFIG,
        TargetPurpose.GIT_TRACKED,
    ) and references_private_item(resolution):
        raise ConflictOrDeniedError(
            "private granted-projects items cannot be written to shared or Git-tracked "
            "native files",
            code="private_write_fenced",
        )


def check_surface_write_fence(
    plugins: Iterable[PluginDeclaration],
    admission: WriteTargetAdmission | None,
) -> None:
    """Reject scoped plugin switches before observing a shared target."""
    if admission is not None and admission.purpose not in {
        TargetPurpose.SHARED_HOST_CONFIG,
        TargetPurpose.GIT_TRACKED,
    }:
        return
    if any(plugin.surfaces is not None for plugin in plugins):
        raise ConflictOrDeniedError(
            "surface-scoped plugin selections cannot be written to shared native targets",
            code="surface_write_fenced",
        )


def check_shared_resource_surfaces(
    config: LoadedConfig, selection: SharedResourceSelection
) -> None:
    """Fence direct and aliased surface restrictions before a native target is inspected."""
    scoped_assets = None
    for kind in ResourceKind:
        field = f"{kind}s"
        catalog = getattr(config, field)
        for name in getattr(selection, field):
            item = catalog.get(name)
            if item is None:
                continue
            if item.surfaces is not None:
                raise _surface_resource_fenced()
            if kind is ResourceKind.MCP:
                continue
            if scoped_assets is None:
                scoped_assets = _surface_masked_assets(config)
            if _overlaps_surface_mask(item, scoped_assets):
                raise _surface_resource_fenced()


def _surface_resource_fenced() -> ConflictOrDeniedError:
    return ConflictOrDeniedError(
        "surface-scoped resources cannot be written to shared native targets",
        code="surface_write_fenced",
    )


def shared_public_resources(
    config: LoadedConfig, resolution: EffectiveResolution, selection: SharedResourceSelection
) -> tuple[ResourceDeclaration, ...]:
    """Authorize the source and complete dependency closure before opening target files."""
    check_shared_resource_surfaces(config, selection)
    trusted_layers = {SourceLayer.GLOBAL, SourceLayer.MACHINE}
    global_root = (
        Path(realpath_preserving_io(config.global_path)).parent if config.global_path else None
    )
    public_policy = _VisibilityPolicy(None, None, True)
    private_assets = _denied_resource_assets(config, public_policy, {}, None)
    selected = []
    for kind in ResourceKind:
        section = f"{kind}s"
        active = {item.id for item in getattr(resolution, f"{section}_enabled")}
        for name in getattr(selection, section):
            item = getattr(config, section).get(name)
            if item is None:
                raise MissingBindingError("missing shared resource binding")
            if (
                item.source_layer not in trusted_layers
                or item.visibility is not Visibility.PUBLIC
                or name not in active
                or any(
                    dependency.visibility is not Visibility.PUBLIC
                    or getattr(dependency, "source_layer", SourceLayer.MACHINE)
                    not in trusted_layers
                    for _, dependency in _mcp_dependencies(config, item)
                )
                or _overlapping_denied_visibility(item, private_assets) is not None
            ):
                raise _shared_resource_fenced()
            paths = _resource_asset_paths(item)
            if isinstance(item, McpResource) and item.command is not None:
                command = Path(item.asset_root or "/") / item.command
                paths = Path(os.path.abspath(command)), Path(realpath_preserving_io(command))
            if paths is not None and any(is_inside_any_git_worktree(path) for path in paths):
                asset_field = "command" if isinstance(item, McpResource) else "path"
                source = item.field_provenance.get(asset_field)
                if (
                    global_root is None
                    or source is None
                    or source.source_layer is not SourceLayer.GLOBAL
                    or not all(path.is_relative_to(global_root) for path in paths)
                ):
                    raise _shared_resource_fenced()
            selected.append(item)
    return tuple(selected)


def _shared_resource_fenced() -> ConflictOrDeniedError:
    return ConflictOrDeniedError(
        "shared native targets require active trusted public resources and dependencies",
        code="shared_resource_write_fenced",
    )


@dataclass(frozen=True)
class GrantResult:
    status: str
    clone_id: str | None
    common_dir_realpath: str
    scopes: tuple[str, ...]
    granted_at: str | None
    host_toml_path: str
    reconciliation: ProjectionReconciliation | None = None
    preset_retirement: str | None = None
    projection_cleanup: str | None = None


def _grant_worktree(cwd: str | Path, *, revoke: bool = False) -> WorktreeIdentity:
    details = resolve_worktree_details(cwd)
    if details is None:
        command = "sheba grant --revoke" if revoke else "sheba grant"
        raise ConflictOrDeniedError(f"{command} requires a Git worktree", code="not_in_git_repo")
    identity, _ = details
    if not identity.reverse_gitdir_valid:
        message = (
            "copied or unregistered linked worktree cannot revoke grants"
            if revoke
            else "copied or unregistered linked worktree requires valid git worktree "
            "registration (git worktree add) before running sheba grant"
        )
        raise ConflictOrDeniedError(message, code="copied_linked_worktree")
    return identity


def _grant_config_dir(host_toml_path: Path) -> Path:
    if host_toml_path.name != "host.toml":
        raise InvalidInputError(
            "grant mutations require a machine configuration named host.toml",
            code="invalid_host_config_path",
        )
    return host_toml_path.parent


def _grant_timestamp(previous: str | None) -> str:
    now = datetime.now(UTC)
    if previous is not None and now == datetime.fromisoformat(previous):
        now += timedelta(microseconds=1)
    return now.isoformat(timespec="microseconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class _GrantEdit:
    result: GrantResult
    set_tables: dict[tuple[str, str], dict[str, object]]
    remove_tables: tuple[tuple[str, str], ...] = ()
    write_id: bool = False

    @property
    def changed(self) -> bool:
        return bool(self.set_tables or self.remove_tables)


def _reconcile_grant_edit(
    cwd: str | Path,
    env: dict[str, str],
    identity: WorktreeIdentity,
    plan: Callable[[MachineConfig | None, Path], _GrantEdit],
    *,
    revoke: bool = False,
) -> GrantResult:
    from sheba.presets.consent import finish_retirement, prepare_retirement, target_has_proof
    from sheba.resources.projections import (
        observe_retained_renderer,
        projection_state_lock,
        reconcile_projections_locked,
    )
    from sheba.tomledit import commit_host_toml_edits
    from sheba.types import ShebaError

    state_dir = resolve_state_dir(env)

    def read_edit() -> _GrantEdit:
        machine, path = load_machine_config_for_mutation(env)
        _grant_config_dir(path)
        return plan(machine, path)

    def touches_preset(edit: _GrantEdit) -> bool:
        clone_id = edit.result.clone_id
        return clone_id is not None and target_has_proof(
            state_dir, Path(edit.result.host_toml_path), clone_id
        )

    def apply_locked(edit: _GrantEdit, *, coordinated: bool = False) -> GrantResult:
        result = edit.result
        retirement = None
        affects_preset = (edit.changed or revoke) and touches_preset(edit)
        if affects_preset:
            if _grant_worktree(cwd, revoke=revoke) != identity:
                raise ConflictOrDeniedError(
                    "worktree identity changed during grant reconciliation",
                    code="grant_identity_changed",
                )
            if coordinated:
                assert result.clone_id is not None
                retirement = prepare_retirement(
                    state_dir, Path(result.host_toml_path), result.clone_id, identity=identity
                )
            if not revoke:
                if retirement is None or not retirement.complete:
                    raise ConflictOrDeniedError(
                        "preset grant retirement is incomplete", code="preset_retirement_incomplete"
                    )
                if result.status == "granted" or retirement.existing_fence:
                    if not finish_retirement(retirement):
                        raise ConflictOrDeniedError(
                            "preset grant retirement is incomplete",
                            code="preset_retirement_incomplete",
                        )
                    retirement = replace(retirement, fence=None)

        def commit_grant() -> None:
            nonlocal result
            if edit.changed:
                if _grant_worktree(cwd, revoke=revoke) != identity:
                    raise ConflictOrDeniedError(
                        "worktree identity changed during grant reconciliation",
                        code="grant_identity_changed",
                    )
                config_dir = Path(edit.result.host_toml_path).parent
                if edit.write_id:
                    ensure_private_dir(config_dir)
                    # A retry can reuse this still-unbound ID if the config commit fails.
                    assert edit.result.clone_id is not None
                    write_clone_id(identity, edit.result.clone_id)
                commit_host_toml_edits(
                    config_dir,
                    set_tables=edit.set_tables,
                    remove_tables=list(edit.remove_tables),
                    create_if_missing=not edit.remove_tables,
                )
            if affects_preset:
                status = (
                    "retired"
                    if retirement is not None and finish_retirement(retirement)
                    else "incomplete"
                )
                result = replace(result, preset_retirement=status)

        # Withdrawal must commit even when verifying the projection tree itself fails.
        preset_withdrawal = revoke and affects_preset
        if preset_withdrawal:
            commit_grant()

        def load_grants() -> dict[str, CloneGrant]:
            if not preset_withdrawal:
                commit_grant()
            machine, _ = load_machine_config_for_mutation(env)
            return machine.grants if machine is not None else {}

        try:
            reconciliation = reconcile_projections_locked(
                state_dir,
                load_grants,
                renderer_for_generation=lambda gen: observe_retained_renderer(gen, str(cwd), env),
            )
        except (OSError, ShebaError):
            if not preset_withdrawal:
                raise
            return replace(result, projection_cleanup="incomplete")
        return replace(result, reconciliation=reconciliation)

    def coordinated(edit: _GrantEdit) -> GrantResult:
        from sheba.safeio import machine_guard

        if not edit.changed and not (revoke and touches_preset(edit)):
            return apply_locked(edit)
        parent = Path(edit.result.host_toml_path).parent
        if not parent.exists():
            if not edit.changed:
                return apply_locked(edit)
            ensure_private_dir(parent)
        with machine_guard(parent, required=False) as locked:
            return apply_locked(read_edit(), coordinated=locked)

    with projection_state_lock(state_dir) as lock:
        edit = read_edit()
        if lock is not None:
            return coordinated(edit)
        if not edit.changed and not (revoke and touches_preset(edit)):
            return edit.result
    with acquire_state_lock(state_dir):
        return coordinated(read_edit())


def grant_clone(
    cwd: str | Path,
    env: dict[str, str],
    *,
    raw_scopes: list[str] | tuple[str, ...] | None = None,
) -> GrantResult:
    """Grant or replace the verified clone's scopes under the state lock."""
    scopes = normalize_scopes(raw_scopes)
    validate_explicit_config_env(env)
    identity = _grant_worktree(cwd)
    common_dir_realpath = reject_path_interpolation(identity.common_dir_realpath)
    explicit_path = env.get("SHEBA_HOST_CONFIG")
    host_toml_path = (
        Path(explicit_path) if explicit_path is not None else resolve_config_dir(env) / "host.toml"
    ).absolute()
    reject_secret_persisted_paths(common_dir_realpath, host_toml_path, resolve_state_dir(env))

    def plan(machine: MachineConfig | None, path: Path) -> _GrantEdit:
        clone_identities = machine.clone_identities if machine is not None else {}
        grants = machine.grants if machine is not None else {}
        overrides = machine.clone_overrides if machine is not None else {}
        clone_id, write_id = decide_clone_id_for_grant(
            identity, read_clone_id(identity), clone_identities, grants, overrides
        )
        existing = grants.get(clone_id)
        record_matches = _matches_record(identity, clone_identities.get(clone_id))
        if (
            existing is not None
            and _matches_record(identity, existing)
            and (clone_id not in clone_identities or record_matches)
            and set(scopes) == set(existing.scopes)
        ):
            return _GrantEdit(
                GrantResult(
                    "unchanged",
                    clone_id,
                    common_dir_realpath,
                    scopes,
                    existing.granted_at,
                    str(path),
                ),
                {},
            )

        granted_at = _grant_timestamp(existing.granted_at if existing is not None else None)
        fields: dict[str, object] = {
            "common_dir_realpath": encode_toml_path(common_dir_realpath),
            "common_dir_dev": identity.common_dir_dev,
            "common_dir_ino": identity.common_dir_ino,
        }
        tables = {
            ("grants", clone_id): {**fields, "granted_at": granted_at, "scopes": list(scopes)}
        }
        if not record_matches:
            tables["clone_identities", clone_id] = fields
        return _GrantEdit(
            GrantResult(
                "updated" if existing is not None else "granted",
                clone_id,
                common_dir_realpath,
                scopes,
                granted_at,
                str(path),
            ),
            tables,
            write_id=write_id,
        )

    # Validate the machine path and schema before touching state.
    _, path = load_machine_config_for_mutation(env)
    _grant_config_dir(path)
    return _reconcile_grant_edit(cwd, env, identity, plan)


def revoke_clone(cwd: str | Path, env: dict[str, str]) -> GrantResult:
    """Revoke this clone's grant and reconcile projection state under the same lock."""
    validate_explicit_config_env(env)
    identity = _grant_worktree(cwd, revoke=True)

    def plan(machine: MachineConfig | None, path: Path) -> _GrantEdit:
        clone_id = read_clone_id(identity)
        result = GrantResult(
            "already_ungranted", clone_id, identity.common_dir_realpath, (), None, str(path)
        )
        if machine is None or clone_id is None:
            return _GrantEdit(result, {})
        grant = machine.grants.get(clone_id)
        record = machine.clone_identities.get(clone_id)
        if any(
            binding is not None and not _matches_record(identity, binding)
            for binding in (record, grant)
        ):
            raise ConflictOrDeniedError(
                "copied clone cannot revoke the original clone's grant",
                code="copied_clone_identity_mismatch",
            )
        if grant is None:
            return _GrantEdit(result, {})
        tables: dict[tuple[str, str], dict[str, object]] = {}
        if record is None and clone_id not in machine.clone_overrides:
            tables["clone_identities", clone_id] = {
                "common_dir_realpath": encode_toml_path(grant.common_dir_realpath),
                "common_dir_dev": grant.common_dir_dev,
                "common_dir_ino": grant.common_dir_ino,
            }
        return _GrantEdit(replace(result, status="revoked"), tables, (("grants", clone_id),))

    _, path = load_machine_config_for_mutation(env)
    _grant_config_dir(path)
    return _reconcile_grant_edit(cwd, env, identity, plan, revoke=True)
