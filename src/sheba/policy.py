"""Final-state launch authorization and copy-safe clone grant mutations."""

from __future__ import annotations

import re
from contextlib import suppress
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sheba.config import (
    load_machine_config,
    merge_preferences,
    normalize_origin,
    resolve_config_dir,
    validate_explicit_config_env,
    validate_scope,
)
from sheba.git_identity import (
    decide_clone_id_for_grant,
    identity_matches_record,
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
    redact_secret_component,
    reject_path_interpolation,
    reject_secret_persisted_paths,
    resolve_existing_dir,
    resolve_state_dir,
    try_acquire_existing_state_lock,
)
from sheba.types import (
    ENV_VAR_RE,
    ArgPrecedence,
    CloneGrant,
    CloneIdentityRecord,
    ConflictOrDeniedError,
    EffectiveResolution,
    HostId,
    InvalidInputError,
    LoadedConfig,
    MachineConfig,
    MissingBindingError,
    ModelBinding,
    PluginDeclaration,
    ProvenanceField,
    ProviderRoute,
    SourceLayer,
    TargetPurpose,
    Visibility,
    WorktreeIdentity,
)

TYPE_CHECKING = False
if TYPE_CHECKING:
    from sheba.hosts.base import NativeAuthFieldSpec
    from sheba.jsonedit import JsonDocument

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
    identity = details[0] if details is not None else None
    clone_id = None
    if identity is not None and identity.reverse_gitdir_valid:
        with suppress(ConflictOrDeniedError):
            clone_id = read_clone_id(identity)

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
        self, scope: str, visibility: Visibility, *, missing_scopes: tuple[str, ...]
    ) -> ConflictOrDeniedError:
        scope = _redact_scope(scope)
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
        if self.clone_denial_reason == "copied_linked_worktree":
            return ConflictOrDeniedError(
                "copied or unregistered linked worktree cannot use a clone grant",
                code="copied_linked_worktree",
                hint=(
                    "Register a valid git worktree (git worktree add) before running `sheba grant`."
                ),
            )
        if self.clone_denial_reason == "copied_clone_identity_mismatch":
            return ConflictOrDeniedError(
                "the clone ID is bound to a different Git common directory",
                code="copied_clone_identity_mismatch",
                hint="Run `sheba grant` in this copied clone to allocate an independent clone ID.",
            )
        if self.grant is not None:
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


def _env_vars_to_scrub(
    config: LoadedConfig,
    policy: _VisibilityPolicy,
    opted_in_provider: ProviderRoute | None,
    *,
    host: HostId,
) -> frozenset[str]:
    # Inspect all declarations. A single unauthorized binding is enough to scrub a name.
    names = {
        route.env_var
        for route in config.providers.values()
        if route.env_var
        and route.visibility is not Visibility.PUBLIC
        and (
            (route.hosts and host not in route.hosts)
            or not policy.allows(
                f"provider:{route.id}", route.visibility, opted_in=route is opted_in_provider
            )
        )
    }
    names.update(
        binding.env_var
        for binding in config.mcp_env.values()
        if binding.env_var
        and binding.visibility is not Visibility.PUBLIC
        and (
            (binding.hosts and host not in binding.hosts)
            or not policy.allows(f"mcp_env:{binding.id}", binding.visibility)
        )
    )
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
) -> EffectiveResolution:
    """Authorize the merged bindings for the final host and worktree.

    Inspection callers can require a model binding even when no catalog is configured.
    """
    effective_cwd = _canonical_cwd(effective_cwd)
    machine = config.machine_config if config is not None else None
    clone_id, grant, clone_denial_reason = _resolve_clone(effective_cwd, machine)
    effective_config = (
        replace(config, project_config=None)
        if config is not None and reused_daemon_public_only
        else config
    )
    merged = merge_preferences(
        effective_config,
        host,
        cli_profile=cli_profile,
        cli_model=cli_model,
        cli_provider=cli_provider,
        cli_instance_id=cli_instance_id,
        verified_clone_id=None if reused_daemon_public_only else clone_id,
    )
    if config is None:
        if strict_missing_when_unconfigured and merged.explicit_cli_model:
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
        )

    policy = _VisibilityPolicy(grant, clone_denial_reason, reused_daemon_public_only)
    provenance = merged.provenance.copy()
    model = config.models.get(merged.model_id) if merged.model_id is not None else None
    if model is not None and model.hosts and merged.host not in model.hosts:
        raise MissingBindingError("model does not support target host", code="host_model_mismatch")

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
    if instance is None and reused_daemon_public_only and merged.host is HostId.CODEX:
        instance = config.instances.get((HostId.CODEX, "public"))
        if instance is not None:
            provenance["instance"] = ProvenanceField(
                instance.id, SourceLayer.MACHINE, "host:public"
            )

    plugins_enabled = [config.plugins[name] for name in merged.plugins_enabled]
    plugins_disabled = tuple(config.plugins[name] for name in merged.plugins_disabled)
    plugin_choices = set(merged.plugins_enabled).union(merged.plugins_disabled)
    for plugin in config.plugins.values():
        scope = f"plugin:{plugin.id}"
        if (
            plugin.host is merged.host
            and plugin.enabled_by_default
            and plugin.id not in plugin_choices
            and policy.allows(scope, plugin.visibility)
        ):
            plugins_enabled.append(plugin)
            provenance[scope] = ProvenanceField(
                True, plugin.source_layer, "plugin:enabled_by_default"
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
        denial = policy.denial(scope, visibility, missing_scopes=missing_scopes)

    scrubbed = _env_vars_to_scrub(
        config, policy, model_provider if model_opted_in else None, host=merged.host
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
        plugins_disabled=plugins_disabled,
        provenance=provenance,
        env_vars_to_scrub=scrubbed,
        authorization_verdict="allowed" if denial is None else "denied",
        denial_reason=denial.code if denial is not None else None,
        recovery_hint=denial.hint if denial is not None else None,
        profile=profile,
        remote_model_id=model.remote_id if model is not None else None,
        grant=grant,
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

    policy = _VisibilityPolicy(resolution.grant, None, False)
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
    visibilities = {
        item.visibility
        for item in (
            resolution.model,
            model_provider,
            resolution.provider,
            resolution.instance,
            *resolution.plugins_enabled,
        )
        if item is not None
    }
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


@dataclass(frozen=True)
class GrantResult:
    status: str
    clone_id: str | None
    common_dir_realpath: str
    scopes: tuple[str, ...]
    granted_at: str | None
    host_toml_path: str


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


def grant_clone(
    cwd: str | Path,
    env: dict[str, str],
    *,
    raw_scopes: list[str] | tuple[str, ...] | None = None,
) -> GrantResult:
    """Grant or replace the verified clone's scopes under the state lock."""
    from sheba.tomledit import commit_host_toml_edits

    scopes = normalize_scopes(raw_scopes)
    validate_explicit_config_env(env)
    identity = _grant_worktree(cwd)
    common_dir_realpath = reject_path_interpolation(identity.common_dir_realpath)
    explicit_path = env.get("SHEBA_HOST_CONFIG")
    host_toml_path = (
        Path(explicit_path) if explicit_path is not None else resolve_config_dir(env) / "host.toml"
    ).absolute()
    state_dir = resolve_state_dir(env)
    reject_secret_persisted_paths(common_dir_realpath, host_toml_path, state_dir.absolute())
    preflight_machine, preflight_host_path = load_machine_config(env)
    validate_explicit_config_env(env, machine=preflight_machine, machine_path=preflight_host_path)

    def _unchanged_grant_result() -> GrantResult | None:
        machine, current_host_toml_path = load_machine_config(env)
        validate_explicit_config_env(env, machine=machine, machine_path=current_host_toml_path)
        clone_identities = machine.clone_identities if machine is not None else {}
        grants = machine.grants if machine is not None else {}
        overrides = machine.clone_overrides if machine is not None else {}
        clone_id, _needs_id_write = decide_clone_id_for_grant(
            identity, read_clone_id(identity), clone_identities, grants, overrides
        )
        existing_grant = grants.get(clone_id)
        identity_record_matches = _matches_record(identity, clone_identities.get(clone_id))
        grant_binding_matches = _matches_record(identity, existing_grant)
        if (
            existing_grant is not None
            and grant_binding_matches
            and (clone_id not in clone_identities or identity_record_matches)
            # Stored scopes were validated on load and may predate credential rejection.
            and set(scopes) == set(existing_grant.scopes)
        ):
            return GrantResult(
                status="unchanged",
                clone_id=clone_id,
                common_dir_realpath=common_dir_realpath,
                scopes=scopes,
                granted_at=existing_grant.granted_at,
                host_toml_path=str(current_host_toml_path),
            )
        return None

    with try_acquire_existing_state_lock(state_dir):
        unchanged = _unchanged_grant_result()
        if unchanged is not None:
            return unchanged

    with acquire_state_lock(state_dir):
        machine, host_toml_path = load_machine_config(env)
        validate_explicit_config_env(env, machine=machine, machine_path=host_toml_path)
        clone_identities = machine.clone_identities if machine is not None else {}
        grants = machine.grants if machine is not None else {}
        overrides = machine.clone_overrides if machine is not None else {}
        clone_id, needs_id_write = decide_clone_id_for_grant(
            identity, read_clone_id(identity), clone_identities, grants, overrides
        )
        # ID selection leaves orphan overrides associated with their original IDs.
        existing_grant = grants.get(clone_id)
        identity_record_matches = _matches_record(identity, clone_identities.get(clone_id))
        grant_binding_matches = _matches_record(identity, existing_grant)
        if (
            existing_grant is not None
            and grant_binding_matches
            and (clone_id not in clone_identities or identity_record_matches)
            # Stored scopes were validated on load and may predate credential rejection.
            and set(scopes) == set(existing_grant.scopes)
        ):
            return GrantResult(
                status="unchanged",
                clone_id=clone_id,
                common_dir_realpath=common_dir_realpath,
                scopes=scopes,
                granted_at=existing_grant.granted_at,
                host_toml_path=str(host_toml_path),
            )

        persisted_realpath = encode_toml_path(common_dir_realpath)
        config_dir = _grant_config_dir(host_toml_path)
        if needs_id_write:
            ensure_private_dir(config_dir)
            # If the config commit fails, a retry can reuse this still-unbound ID.
            write_clone_id(identity, clone_id)
        granted_at = _grant_timestamp(
            existing_grant.granted_at if existing_grant is not None else None
        )
        fields: dict[str, object] = {
            "common_dir_realpath": persisted_realpath,
            "common_dir_dev": identity.common_dir_dev,
            "common_dir_ino": identity.common_dir_ino,
        }
        tables = {
            ("grants", clone_id): {**fields, "granted_at": granted_at, "scopes": list(scopes)}
        }
        if not identity_record_matches:
            tables["clone_identities", clone_id] = fields
        commit_host_toml_edits(config_dir, set_tables=tables)
        return GrantResult(
            status="updated" if existing_grant is not None else "granted",
            clone_id=clone_id,
            common_dir_realpath=common_dir_realpath,
            scopes=scopes,
            granted_at=granted_at,
            host_toml_path=str(host_toml_path),
        )


def revoke_clone(cwd: str | Path, env: dict[str, str]) -> GrantResult:
    """Revoke only this clone's active grant under the state lock."""
    from sheba.tomledit import commit_host_toml_edits

    validate_explicit_config_env(env)
    identity = _grant_worktree(cwd, revoke=True)
    state_dir = resolve_state_dir(env)
    preflight_machine, preflight_host_path = load_machine_config(env)
    validate_explicit_config_env(env, machine=preflight_machine, machine_path=preflight_host_path)
    with try_acquire_existing_state_lock(state_dir):
        machine, host_toml_path = load_machine_config(env)
        validate_explicit_config_env(env, machine=machine, machine_path=host_toml_path)
        clone_id = read_clone_id(identity)
        if machine is None or clone_id is None:
            return GrantResult(
                status="already_ungranted",
                clone_id=clone_id,
                common_dir_realpath=identity.common_dir_realpath,
                scopes=(),
                granted_at=None,
                host_toml_path=str(host_toml_path),
            )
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
            return GrantResult(
                status="already_ungranted",
                clone_id=clone_id,
                common_dir_realpath=identity.common_dir_realpath,
                scopes=(),
                granted_at=None,
                host_toml_path=str(host_toml_path),
            )

    with acquire_state_lock(state_dir):
        machine, host_toml_path = load_machine_config(env)
        validate_explicit_config_env(env, machine=machine, machine_path=host_toml_path)
        clone_id = read_clone_id(identity)
        status = "already_ungranted"
        if machine is not None and clone_id is not None:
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
            if grant is not None:
                set_tables: dict[tuple[str, str], dict[str, object]] = {}
                if record is None and clone_id not in machine.clone_overrides:
                    set_tables["clone_identities", clone_id] = {
                        "common_dir_realpath": encode_toml_path(grant.common_dir_realpath),
                        "common_dir_dev": grant.common_dir_dev,
                        "common_dir_ino": grant.common_dir_ino,
                    }
                commit_host_toml_edits(
                    _grant_config_dir(host_toml_path),
                    set_tables=set_tables or None,
                    remove_tables=[("grants", clone_id)],
                    create_if_missing=False,
                )
                status = "revoked"
        return GrantResult(
            status=status,
            clone_id=clone_id,
            common_dir_realpath=identity.common_dir_realpath,
            scopes=(),
            granted_at=None,
            host_toml_path=str(host_toml_path),
        )
