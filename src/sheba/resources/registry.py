"""Closed resource declarations and trusted cross-layer merging."""

from __future__ import annotations

import re
from dataclasses import replace

from sheba.config import (
    TomlTable,
    _boolean,
    _entries,
    _enum,
    _env_var,
    _hosts,
    _identifier,
    _list,
    _path,
    _visibility,
)
from sheba.resources import (
    BUNDLED_SKILL_IDS,
    PI_DAILY_BUNDLED_SKILL_IDS,
    bundled_skill,
    pi_daily_bundled_skill,
)
from sheba.safeio import contains_secret_component, is_protected_segment
from sheba.surfaces import HOST_SURFACES, invalid_component_surfaces, parse_surfaces
from sheba.types import (
    GlobalConfig,
    HostId,
    InvalidInputError,
    McpEnvBinding,
    McpResource,
    McpTransport,
    MissingBindingError,
    ProvenanceField,
    ProviderRoute,
    ResourceDeclaration,
    ResourceKind,
    RuleResource,
    SkillResource,
    SourceLayer,
    Visibility,
)

_CONTENT_FIELDS = {
    ResourceKind.SKILL: {"path"},
    ResourceKind.RULE: {"path", "text"},
    ResourceKind.MCP: {"transport", "command", "args", "endpoint_ref", "env_ref", "env_var"},
}
_PRIVATE_OVERRIDE_FIELDS = {"path", "text", "command", "args", "endpoint_ref", "env_ref", "env_var"}
_LAYER_LABEL = {
    SourceLayer.GLOBAL: "global:config.toml",
    SourceLayer.MACHINE: "host:host.toml",
    SourceLayer.PROJECT: "project:sheba.toml",
}
_SHELL_EXPANSION = re.compile(r"[`]|\$(?=[\w{(@*#?$!\-])")
_DRIVE = re.compile(r"^[A-Za-z]:")


def resource_id(value: object, field: str) -> str:
    name = _identifier(value, field)
    if contains_secret_component(name):
        raise InvalidInputError("resource identifier cannot resemble a credential")
    return name


def _asset_path(value: object, field: str, layer: SourceLayer) -> str:
    path = _path(value, field)
    parts = path.removeprefix("/").split("/")
    if (
        (path.startswith("/") and layer is not SourceLayer.MACHINE)
        or "\\" in path
        or _DRIVE.match(path)
        or any(
            part in {"", ".", ".."}
            or part.lower() in {".git", ".env"}
            or part.lower().startswith(".env.")
            or is_protected_segment(part)
            for part in parts
        )
        or contains_secret_component(path)
    ):
        raise InvalidInputError(f"unsafe resource {field}")
    if field == "command" and (
        any(char.isspace() or char in "|&;<>*?()[]'\"" for char in path)
        or _SHELL_EXPANSION.search(path)
    ):
        raise InvalidInputError("stdio MCP command must be a literal executable path")
    return path


def _mcp_arg(value: object) -> str:
    if (
        not isinstance(value, str)
        or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value)
        or _SHELL_EXPANSION.search(value)
        or contains_secret_component(value)
    ):
        raise InvalidInputError("stdio MCP arguments must be literal strings without credentials")
    return value


def _rule_text(value: object) -> str:
    if not isinstance(value, str) or "\0" in value or contains_secret_component(value):
        raise InvalidInputError("rule text must be a string without credentials or NUL")
    return value


def _read_fields(table: TomlTable, layer: SourceLayer) -> dict[str, object]:
    values = {}
    for field, raw in table.items():
        match field:
            case "path" | "command":
                value = _asset_path(raw, field, layer)
            case "text":
                value = _rule_text(raw)
            case "args":
                value = tuple(_mcp_arg(item) for item in _list(table, field))
            case "transport":
                value = _enum(raw, McpTransport, field)
            case "endpoint_ref" | "env_ref":
                value = resource_id(raw, field)
            case "env_var":
                value = _env_var(raw)
            case "hosts":
                value = _hosts(table, nonempty=True)
            case "visibility":
                value = _visibility(table, layer)
            case "enabled_by_default":
                value = _boolean(raw, field)
            case _:
                raise InvalidInputError("unknown resource field")
        values[field] = value
    return values


def _declaration(
    kind: ResourceKind,
    name: str,
    table: TomlTable,
    layer: SourceLayer,
    asset_root: str | None,
    inherited: ResourceDeclaration | None,
) -> ResourceDeclaration:
    values = _read_fields({key: value for key, value in table.items() if key != "surfaces"}, layer)
    bundled = inherited is not None and inherited.source_layer is SourceLayer.BUNDLED
    if not bundled and (
        inherited is None
        or (layer is SourceLayer.MACHINE and values.keys() & _PRIVATE_OVERRIDE_FIELDS)
    ):
        visibility = (
            Visibility.PROJECT_OPT_IN if layer is SourceLayer.PROJECT else _visibility({}, layer)
        )
        values.setdefault("visibility", visibility)
    if inherited is None:
        values.setdefault("enabled_by_default", layer is SourceLayer.PROJECT)
        values.setdefault("hosts", ())

    inherited_surfaces = inherited.surfaces if inherited is not None else None
    if "surfaces" in table or inherited_surfaces is not None:
        hosts = values.get("hosts", inherited.hosts if inherited is not None else ())
        if (
            bundled
            and "hosts" not in table
            and inherited.field_provenance["hosts"].source_layer is SourceLayer.BUNDLED
        ):
            hosts = tuple(host for host in hosts if host is not HostId.DSH)
        surfaces = parse_surfaces(table.get("surfaces"), hosts, inherited_surfaces)
        if inherited_surfaces is not None and inherited.hosts and surfaces:
            added = set(hosts or HOST_SURFACES) - set(inherited.hosts)
            if any(not set(surfaces).isdisjoint(HOST_SURFACES.get(host, ())) for host in added):
                raise invalid_component_surfaces()
        if "surfaces" in table or surfaces != inherited_surfaces:
            values["surfaces"] = surfaces

    field_provenance = inherited.field_provenance.copy() if inherited is not None else {}
    field_provenance.update(
        {
            key: ProvenanceField(
                value,
                layer,
                _LAYER_LABEL[layer],
                f"{kind}s.{name}.path"
                if layer is SourceLayer.PROJECT and key == "enabled_by_default"
                else f"{kind}s.{name}.{key}",
            )
            for key, value in values.items()
        }
    )
    if inherited is not None:
        if not (values.keys() & {"path", "command"}):
            asset_root = inherited.asset_root
        item = replace(
            inherited,
            source_layer=SourceLayer.BUNDLED if bundled else layer,
            asset_root=asset_root,
            field_provenance=field_provenance,
            **values,
        )
    else:
        cls = {
            ResourceKind.SKILL: SkillResource,
            ResourceKind.RULE: RuleResource,
            ResourceKind.MCP: McpResource,
        }[kind]
        if kind is ResourceKind.SKILL and "path" not in values:
            raise InvalidInputError("skill declaration requires path")
        if kind is ResourceKind.MCP and "transport" not in values:
            raise InvalidInputError("MCP declaration requires transport")
        item = cls(
            id=name,
            asset_root=asset_root,
            source_layer=layer,
            field_provenance=field_provenance,
            worktree_confined=layer is SourceLayer.PROJECT and asset_root is not None,
            **values,
        )

    if isinstance(item, RuleResource) and (item.path is None) == (item.text is None):
        raise InvalidInputError("rule declaration requires exactly one of path or text")
    if isinstance(item, McpResource):
        if item.env_ref is not None and item.env_var is not None:
            raise InvalidInputError("MCP cannot combine env_ref and env_var")
        if item.transport is McpTransport.STDIO:
            if item.command is None or item.endpoint_ref is not None:
                raise InvalidInputError("stdio MCP requires command and forbids endpoint_ref")
        elif item.endpoint_ref is None or item.command is not None or "args" in field_provenance:
            raise InvalidInputError("HTTP MCP requires endpoint_ref and forbids command and args")
    return item


def parse_resource_catalog(
    data: TomlTable,
    layer: SourceLayer,
    asset_root: str | None,
    *,
    inherited: GlobalConfig | None = None,
) -> dict[str, dict[str, ResourceDeclaration]]:
    """Parse one layer, carrying the origin of each inherited field into overrides."""
    result = {}
    for kind, content_keys in _CONTENT_FIELDS.items():
        section = f"{kind}s"
        bundle = kind is ResourceKind.SKILL and layer is not SourceLayer.PROJECT
        if layer is SourceLayer.PROJECT:
            if kind is ResourceKind.MCP:
                continue
            keys = {"path", "hosts", "surfaces"}
        else:
            keys = content_keys | {"visibility", "enabled_by_default", "hosts", "surfaces"}
            if layer is SourceLayer.GLOBAL:
                keys.discard("env_var")

        base = getattr(inherited, section, {})
        parsed = {}
        for name, table in _entries(data, section, keys):
            resource_id(name, section)
            original = base.get(name)
            if bundle and name in BUNDLED_SKILL_IDS:
                if table.keys() - {"enabled_by_default", "hosts", "surfaces"}:
                    raise InvalidInputError(
                        "bundled skills only allow enabled_by_default, hosts and surfaces overrides"
                    )
                original = original or bundled_skill(name)
            elif bundle and name in PI_DAILY_BUNDLED_SKILL_IDS:
                if table.keys() - {"enabled_by_default", "hosts", "surfaces"}:
                    raise InvalidInputError(
                        "bundled skills only allow enabled_by_default, hosts and surfaces overrides"
                    )
                original = original or pi_daily_bundled_skill(name)
            parsed_item = _declaration(kind, name, table, layer, asset_root, original)
            if bundle and name in PI_DAILY_BUNDLED_SKILL_IDS and parsed_item.hosts != (HostId.PI,):
                raise InvalidInputError("Pi Daily bundled skills are restricted to host pi")
            parsed[name] = parsed_item
        result[section] = parsed
    return result


def normalize_mcp_bindings(
    mcps: dict[str, McpResource],
    providers: dict[str, ProviderRoute],
    explicit: dict[str, McpEnvBinding],
    *,
    validate_references: bool,
) -> dict[str, McpEnvBinding]:
    """Validate the MCP closure and add a typed binding for each direct credential reference."""
    bindings = explicit.copy()
    missing_bindings: list[str] = []
    for item in mcps.values():
        if item.env_var is not None:
            if item.id in explicit:
                raise InvalidInputError(
                    "direct MCP env_var conflicts with explicit mcp_env binding"
                )
            bindings[item.id] = McpEnvBinding(
                id=item.id,
                env_var=item.env_var,
                visibility=item.visibility,
                hosts=item.hosts,
            )
        if item.endpoint_ref is not None:
            provider = providers.get(item.endpoint_ref)
            if provider is None:
                missing_bindings.append("missing MCP endpoint binding")
            else:
                if provider.base_url is None or provider.auth_kind not in {"api-key", "none"}:
                    raise InvalidInputError(
                        "MCP endpoint requires base_url and api-key or none authentication"
                    )
                if provider.auth_kind == "api-key" and (
                    item.env_ref is not None or item.env_var is not None
                ):
                    raise InvalidInputError("HTTP MCP requires a single credential source")
        if item.env_ref is not None and item.env_ref not in explicit:
            missing_bindings.append("missing MCP credential binding")
    if validate_references and missing_bindings:
        raise MissingBindingError(missing_bindings[0])
    return bindings
