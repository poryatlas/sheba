"""Read-only model inventory and credential readiness."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field, replace

from sheba.hosts import get_adapter
from sheba.hosts._pi_catalog import (
    PI_PROVIDER_ENV_AUTH_GROUPS,
    bundled_model_details,
    bundled_provider_ids,
    is_bundled_model_id,
)
from sheba.hosts.base import NativeObservation, NativeReadiness
from sheba.inspection import observe_host, resolve_inspection
from sheba.policy import authorize_native_defaults, model_visible_for_inspection
from sheba.provenance import provenance_source, redact_identifier
from sheba.safeio import (
    is_host_env_value_usable,
    redact_env_var_name,
)
from sheba.starters import STANDARD_RECOMMENDATIONS, load_standard_starter
from sheba.types import ConflictOrDeniedError, HostId, MissingBindingError

_SOURCE_ORDER = ("global", "machine", "starter", "builtin", "native")
type EnvGroups = tuple[tuple[str, ...], ...]
type Pair = tuple[str, str]


@dataclass
class _Inventory:
    sources: set[str] = field(default_factory=set)
    groups: EnvGroups = ()
    native_groups: EnvGroups | None = None
    headers: tuple[str, ...] = ()
    aliases: list[tuple[str, str, EnvGroups]] = field(default_factory=list)
    starter_id: str | None = None


@dataclass(frozen=True)
class ModelCatalogReport:
    schema_version: int
    host: HostId
    profile: str | None
    instance: str | None
    active: dict
    on_disk: dict
    runtime_observed: dict
    credential: dict
    recommendations: dict[str, str | None]
    blockers: list[str]
    models: list[dict] | None

    def as_report(self) -> dict:
        report = asdict(self)
        if self.models is None:
            del report["models"]
        return report


def _safe_label(value: str | None) -> str | None:
    return None if value is None else redact_identifier(value)


def _safe_remote(host: HostId, provider: str | None, remote: str | None) -> str | None:
    label = _safe_label(remote)
    if label == "<redacted>" and host is HostId.PI and is_bundled_model_id(provider, remote):
        return remote
    return label


def inspect_models(
    cwd: str,
    env: dict[str, str],
    *,
    host: HostId | None = None,
    include_catalog: bool = False,
) -> ModelCatalogReport:
    config, resolution, _ = resolve_inspection(cwd, env, host=host, raise_on_denied=False)
    host = resolution.host
    adapter = get_adapter(host)
    allowed = resolution.authorization_verdict == "allowed"
    # Browsing uses grant visibility even where an explicit launch could opt in.
    browsing = replace(resolution, model=None, provider=None)
    blockers: list[str] = []
    observation = NativeObservation()
    readiness = NativeReadiness()
    if not allowed:
        blockers.append((resolution.denial_reason or "model_selection_denied").partition(":")[0])
    else:
        try:
            if (observe_model := getattr(adapter, "observe_model_readonly", None)) is not None:
                observation = observe_model(cwd, env, config, resolution)
            else:
                observation = observe_host(adapter, cwd, env, config, resolution)
            if inspect_readiness := getattr(adapter, "effective_native_readiness_readonly", None):
                readiness = inspect_readiness(cwd, env, config, resolution)
        except ConflictOrDeniedError as exc:
            blockers.append(exc.code.partition(":")[0])
    # Only report machine-readable diagnostic categories.
    blockers.extend(
        item
        for item in (*observation.blockers, *readiness.blockers)
        if re.fullmatch(r"[a-z][a-z0-9_]*", item)
    )

    def native_visible(
        provider: str | None, model: str | None, *, preserve_selected: bool = False
    ) -> bool:
        try:
            authorize_native_defaults(
                config,
                resolution if preserve_selected and allowed else browsing,
                native_provider=provider,
                native_model=model,
                authorize_explicit_aliases=True,
                preserve_selected_authorization=preserve_selected,
            )
        except (ConflictOrDeniedError, MissingBindingError):
            return False
        return True

    def present(name: str) -> bool:
        return name not in scrubbed and is_host_env_value_usable(host, effective_env.get(name))

    def env_report(names: Iterable[str]) -> list[dict]:
        display: dict[str, bool] = {}
        for name in names:
            label = redact_env_var_name(name)
            display[label] = display.get(label, True) and present(name)
        return [{"name": name, "present": value} for name, value in sorted(display.items())]

    scrubbed = resolution.env_vars_to_scrub | readiness.extra_scrub_vars
    effective_env = env | dict(readiness.startup_env_updates) | {"SHEBA_SHIM_DEPTH": "1"}
    pairs: dict[Pair, _Inventory] = {}
    declared_ids = config.models.keys() if config is not None else ()
    model = resolution.model
    route = resolution.provider
    selected = model.id if allowed and model is not None else None
    route_visible = allowed and route is not None
    visible_ids = set()
    visible_aliases: dict[Pair, list[str]] = {}
    if config is not None:
        for binding in config.models.values():
            binding_route = config.providers[binding.provider]
            if binding.id != selected and not model_visible_for_inspection(
                binding, binding_route, browsing
            ):
                continue
            visible_ids.add(binding.id)
            if binding.remote_id is None:
                continue
            pair = (binding_route.id, binding.remote_id)
            visible_aliases.setdefault(pair, []).append(binding.id)
            if include_catalog:
                item = pairs.setdefault(pair, _Inventory())
                groups = ((binding_route.env_var,),) if binding_route.env_var else ()
                item.aliases.append((binding.id, binding.source_layer.value, groups))

    active = {
        "model": _safe_label(selected),
        "provider": _safe_label(route.id) if route_visible else None,
        "remote_id": _safe_remote(
            host, route.id if route_visible else None, resolution.remote_model_id
        )
        if selected is not None
        else None,
        "provenance": {
            name: provenance_source(item)
            for name, item in resolution.provenance.items()
            if (name == "model" and selected is not None) or (name == "provider" and route_visible)
        },
    }
    credential_names = {}
    if allowed:
        for candidate_route in readiness.providers:
            if (route_visible and candidate_route == route) or native_visible(
                candidate_route.id, None
            ):
                if candidate_route.env_var:
                    credential_names[candidate_route.env_var] = (
                        credential_names.get(candidate_route.env_var, False)
                        or candidate_route.auth_kind == "api-key"
                    )
                elif candidate_route.auth_kind == "api-key":
                    blockers.append("missing_env_var")
        if route_visible:
            if route.env_var:
                credential_names[route.env_var] = (
                    credential_names.get(route.env_var, False) or route.auth_kind == "api-key"
                )
            elif route.auth_kind == "api-key":
                blockers.append("missing_env_var")
        for name, required in readiness.native_env_vars:
            credential_names[name] = credential_names.get(name, False) or required
    blockers.extend(
        f"missing_env_var:{redact_env_var_name(name)}"
        for name, required in credential_names.items()
        if required and not present(name)
    )

    recommendations = dict.fromkeys(STANDARD_RECOMMENDATIONS)
    if host is HostId.PI:
        starter = load_standard_starter()
        for name, binding in starter.catalog.models.items():
            remote = binding.remote_id
            if not native_visible(binding.provider, remote):
                continue
            if name in declared_ids and (
                name not in visible_ids
                or (config.models[name].provider, config.models[name].remote_id)
                != (binding.provider, remote)
            ):
                continue
            for purpose, recommended in STANDARD_RECOMMENDATIONS.items():
                if name == recommended:
                    aliases = visible_aliases.get((binding.provider, remote), ())
                    recommendations[purpose] = _safe_label(
                        name if not aliases or name in aliases else min(aliases)
                    )
            if include_catalog:
                item = pairs.setdefault((binding.provider, remote), _Inventory())
                item.sources.add("starter")
                item.starter_id = name
        if include_catalog:
            for provider in bundled_provider_ids() | {"radius"}:
                groups = PI_PROVIDER_ENV_AUTH_GROUPS.get(provider, ())
                for remote, *_ in bundled_model_details(provider):
                    if native_visible(provider, remote):
                        item = pairs.setdefault((provider, remote), _Inventory())
                        item.sources.add("builtin")
                        item.groups = groups
            if allowed:
                try:
                    for provider, remote, groups, headers in adapter.inspect_agent_models_readonly(
                        cwd, env, config, resolution
                    ):
                        if native_visible(provider, remote):
                            item = pairs.setdefault((provider, remote), _Inventory())
                            item.sources.add("native")
                            item.native_groups = groups
                            item.headers = headers
                except ConflictOrDeniedError as exc:
                    blockers.append(exc.code.partition(":")[0])

    disk_provider, disk_model = observation.provider, observation.model
    disk_status = observation.config_observe_status.value
    comparable_disk_provider = (
        disk_provider.lower() if host is HostId.PI and disk_provider is not None else disk_provider
    )
    matches_selection = (
        selected is not None
        and route_visible
        and comparable_disk_provider == route.id
        and disk_model is not None
        and disk_model == resolution.remote_model_id
    )
    disk_allowed = native_visible(disk_provider, disk_model, preserve_selected=matches_selection)
    if disk_allowed and host is HostId.AGY and disk_model is not None:
        disk_allowed = native_visible(None, disk_model)
    if (disk_provider or disk_model) and not disk_allowed:
        disk_provider = disk_model = None
        disk_status = "unverified"
        blockers.append("native_default_denied")
    elif not (disk_provider or disk_model) and disk_status == "passed":
        disk_status = "unverified"
    if include_catalog and disk_provider and disk_model:
        pairs.setdefault((disk_provider, disk_model), _Inventory()).sources.add("native")

    models = None
    if include_catalog:
        models = []
        provider_env_keys = dict(readiness.provider_env_keys)
        for (provider, remote), item in pairs.items():
            if "<redacted>" in (
                _safe_label(provider),
                _safe_remote(host, provider, remote),
            ):
                continue
            native_groups = item.groups if item.native_groups is None else item.native_groups
            rows = item.aliases or [(item.starter_id, None, native_groups)]
            for name, source, groups in rows:
                if source is not None and item.native_groups:
                    groups = tuple(
                        (*declared, *native)
                        for declared in groups or ((),)
                        for native in item.native_groups
                    )
                is_selected = name is not None and name == selected
                required = item.headers
                if (key := provider_env_keys.get(provider)) is not None and native_visible(
                    provider, None, preserve_selected=is_selected
                ):
                    required += (key,)
                missing_binding = (
                    source is not None
                    and config.providers[provider].auth_kind == "api-key"
                    and not config.providers[provider].env_var
                )
                if is_selected:
                    # Adapters only report requirements from authorized native selections.
                    required += tuple(key for key, needed in readiness.native_env_vars if needed)
                if not groups and required:
                    groups = ((),)
                names = dict.fromkeys((*required, *(key for group in groups for key in group)))
                models.append(
                    {
                        "id": _safe_label(name),
                        "provider": provider,
                        "remote_id": remote,
                        "sources": [
                            origin
                            for origin in _SOURCE_ORDER
                            if origin in item.sources or origin == source
                        ],
                        "declared": source is not None,
                        "selected": is_selected,
                        "env_vars": env_report(names),
                        "credential_status": (
                            "available"
                            if not missing_binding
                            and any(
                                all(present(key) for key in (*group, *required)) for group in groups
                            )
                            else "unverified"
                        ),
                    }
                )
        models.sort(key=lambda row: (row["provider"], row["remote_id"], row["id"] or ""))

    return ModelCatalogReport(
        schema_version=1,
        host=host,
        profile=_safe_label(resolution.profile.name) if resolution.profile else None,
        instance=_safe_label(resolution.instance.id) if allowed and resolution.instance else None,
        active=active,
        on_disk={
            "model": _safe_remote(host, disk_provider, disk_model),
            "provider": _safe_label(disk_provider),
            "status": disk_status,
        },
        runtime_observed={"status": "unverified"},
        credential={"env_vars": env_report(credential_names), "native_oauth": "unverified"},
        recommendations=recommendations,
        blockers=list(dict.fromkeys(blockers)),
        models=models,
    )


def print_model_report(report: dict) -> None:
    print(f"{report['host']} active model {report['active']['model'] or 'unset'}")
    print(f"On disk {report['on_disk']['model'] or 'unobserved'}")
    print(f"Runtime selection {report['runtime_observed']['status']}")
    for item in report["credential"]["env_vars"]:
        status = "present" if item["present"] else "missing"
        print(f"Environment variable {item['name']} is {status}.")
    for row in report.get("models", ()):
        label = row["id"] or f"{row['provider']}/{row['remote_id']}"
        details = list(row["sources"])
        details.extend(
            f"{item['name']} {'present' if item['present'] else 'missing'}"
            for item in row["env_vars"]
        )
        print(f"{label} ({', '.join(details)})")
    for blocker in report["blockers"]:
        print(f"Blocker {blocker}")
