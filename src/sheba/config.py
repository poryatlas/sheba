"""Closed TOML configuration layers and Phase 1 preference resolution."""

from __future__ import annotations

import ipaddress
import os
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path, PureWindowsPath
from unicodedata import bidirectional, category, combining, normalize
from urllib.parse import unquote, urlsplit

from sheba.safeio import (
    contains_secret_component,
    reject_path_interpolation,
    safe_read_bytes,
    safe_read_text,
    safe_stat,
)
from sheba.types import (
    ENV_VAR_RE,
    HEX32_RE,
    ID_RE,
    PLUGIN_ID_RE,
    RESERVED_DEFAULT_SHIM_NAMES,
    RESERVED_ENV_VAR_PREFIXES,
    RESERVED_ENV_VARS,
    VALID_AUTH_KINDS,
    VALID_CODEX_REASONING_EFFORTS,
    VALID_PI_MAX_TOKENS_FIELDS,
    VALID_PI_THINKING_LEVELS,
    VALID_PROTOCOLS,
    VALID_REASONING_EFFORTS,
    VALID_SCOPE_PREFIXES,
    ArgPrecedence,
    CloneGrant,
    CloneIdentityRecord,
    CloneOverride,
    CodexModelNativeCompat,
    GlobalConfig,
    HostHostConfig,
    HostId,
    HostInstance,
    InvalidInputError,
    LoadedConfig,
    MachineConfig,
    McpEnvBinding,
    MissingBindingError,
    ModelBinding,
    ModelTemplate,
    PathError,
    PiModelNativeCompat,
    PluginDeclaration,
    ProfileConfig,
    ProjectConfig,
    ProjectHostSelection,
    ProvenanceField,
    ProviderRoute,
    SourceLayer,
    Visibility,
)

type TomlTable = dict[str, object]

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_URL_USERINFO = re.compile(r"://[^/\s?#]*@")
_URL_AUTHORITY = re.compile(r"(?:\[([0-9a-fA-F:.]+)\]|([^:/@?#\\\[\]\s]+))(?::[0-9]+)?")
_URL_DOMAIN_LABEL = re.compile(r"[a-z0-9_-]+")
_IPV4_HEX_PART = re.compile(r"0x[0-9a-f]*")
_IDNA_DOTS = str.maketrans("。．｡", "...")
# UTS #46 (Unicode 17) ignored code points and exclusions beyond category and dot checks.
_IDNA_IGNORED = re.compile(
    r"[\u00ad\u034f\u115f-\u1160\u17b4-\u17b5\u180b-\u180f\u200b"
    r"\u2060-\u2064\u206a-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0"
    r"\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0100-\U000e01ef]"
)
_IDNA_EXCLUDED = re.compile(r"[\u2ff0-\u2fff\u31ef\ufe12\ufffc\ufffd]")
_TOML_LOCATION = re.compile(r"\(at line ([0-9]+), column ([0-9]+)\)\Z")
_UTC_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|\+00:00)"
)
_CODEX_PLUGIN_REF = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]*@[a-zA-Z0-9][a-zA-Z0-9._-]*")

_CATALOG_KEYS = {"schema_version", "defaults", "providers", "models", "plugins", "profiles"}
_SELECTION_KEYS = {"default_model", "profile", "plugins_enable", "plugins_disable"}
_CLONE_IDENTITY_KEYS = {"common_dir_realpath", "common_dir_dev", "common_dir_ino"}


def _table(value: object, field: str, keys: set[str] | None = None) -> TomlTable:
    if not isinstance(value, dict):
        raise InvalidInputError(f"{field} must be a table")
    if keys is not None and value.keys() - keys:
        raise InvalidInputError(f"unknown key in {field}")
    return value


def _entries(
    data: TomlTable, field: str, keys: set[str], *, pattern: re.Pattern[str] = ID_RE
) -> list[tuple[str, TomlTable]]:
    return [
        (_identifier(key, field, pattern), _table(value, field, keys))
        for key, value in _table(data.get(field, {}), field).items()
    ]


def _text(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.strip() or _CONTROL.search(value):
        raise InvalidInputError(f"{field} must be a nonempty string without control characters")
    if _URL_USERINFO.search(value):
        raise InvalidInputError(f"credentials in URLs are forbidden in {field}")
    return value


def _identifier(value: object, field: str, pattern: re.Pattern[str] = ID_RE) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise InvalidInputError(f"{field} must be a valid identifier")
    return value


def _optional_id(table: TomlTable, key: str) -> str | None:
    return _identifier(table[key], key) if key in table else None


def _integer(value: object, field: str, minimum: int) -> int:
    if type(value) is not int or value < minimum:
        raise InvalidInputError(f"{field} must be an integer of at least {minimum}")
    return value


def _boolean(value: object, field: str) -> bool:
    if not isinstance(value, bool):
        raise InvalidInputError(f"{field} must be a boolean")
    return value


def _list(table: TomlTable, field: str) -> list[object]:
    value = table.get(field, [])
    if not isinstance(value, list):
        raise InvalidInputError(f"{field} must be an array")
    return value


def _choice(value: object, allowed: frozenset[str], field: str) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise InvalidInputError(f"invalid {field}")
    return value


def _enum[T: str](value: object, enum: type[T], field: str) -> T:
    try:
        return enum(_text(value, field))
    except ValueError:
        raise InvalidInputError(f"invalid {field}") from None


def _path(value: object, field: str, *, canonical: bool = False) -> str:
    value = reject_path_interpolation(_text(value, field))
    if canonical and (Path(value).anchor != "/" or os.path.normpath(value) != value):
        raise InvalidInputError(f"{field} must be a canonical absolute path")
    return value


def _optional_path(table: TomlTable, key: str) -> str | None:
    return _path(table[key], key) if key in table else None


def _schema_version(table: TomlTable, *, required: bool = False) -> int:
    version = table.get("schema_version", None if required else 1)
    if type(version) is not int or version != 1:
        raise InvalidInputError("schema_version must be the integer 1")
    return version


def _defaults(table: TomlTable) -> tuple[HostId | None, str | None]:
    defaults = _table(table.get("defaults", {}), "defaults", {"host", "model"})
    host = _enum(defaults["host"], HostId, "default host") if "host" in defaults else None
    return host, _optional_id(defaults, "model")


def _visibility(table: TomlTable, layer: SourceLayer) -> Visibility:
    default = Visibility.PUBLIC if layer is SourceLayer.GLOBAL else Visibility.GRANTED_PROJECTS
    return _enum(table.get("visibility", default), Visibility, "visibility")


def _hosts(table: TomlTable, *, nonempty: bool = False) -> tuple[HostId, ...]:
    hosts = tuple(_enum(value, HostId, "hosts") for value in _list(table, "hosts"))
    if nonempty and "hosts" in table and not hosts:
        raise InvalidInputError("provider hosts must be nonempty when set")
    return hosts


def _env_var(value: object) -> str:
    if isinstance(value, str) and contains_secret_component(value):
        raise InvalidInputError(
            "plaintext secret pattern rejected in env_var", code="plaintext_secret"
        )
    name = _identifier(value, "env_var", ENV_VAR_RE)
    if name in RESERVED_ENV_VARS or name.startswith(RESERVED_ENV_VAR_PREFIXES):
        raise InvalidInputError("env_var refers to a reserved environment variable")
    return name


def _map_idna_domain(domain: str) -> str:
    # UTS #46 applies per-code-point compatibility folding, then NFC across each label.
    # Preserve the nontransitional deviations that Python's IDNA codec would fold away.
    if domain.isascii():
        return domain.lower()
    mapped = []
    for char in _IDNA_IGNORED.sub("", domain.translate(_IDNA_DOTS)):
        if char.isascii() or char in "ßς\u200c\u200d":
            mapped.append(char.lower())
            continue
        if category(char)[0] in "CZ" or _IDNA_EXCLUDED.fullmatch(char):
            raise ValueError("invalid IDNA code point")
        folded = "ß" if char == "ẞ" else normalize("NFKC", normalize("NFKC", char).casefold())
        if "." in folded or any(category(piece)[0] in "CZ" for piece in folded):
            raise ValueError("invalid IDNA mapping")
        mapped.append(folded)
    return normalize("NFC", "".join(mapped))


def _validate_idna_bidi(labels: list[str]) -> None:
    directions = [tuple(map(bidirectional, label)) for label in labels]
    if not any({"R", "AL", "AN"}.intersection(label) for label in directions):
        return
    # In a bidi domain, check the start, significant end and allowed classes of every label.
    for label in directions:
        end = next((direction for direction in reversed(label) if direction != "NSM"), "")
        classes = set(label)
        if label[0] in ("R", "AL"):
            valid = (
                end in ("R", "AL", "EN", "AN")
                and classes <= {"R", "AL", "EN", "AN", "ES", "CS", "ET", "ON", "BN", "NSM"}
                and not {"AN", "EN"} <= classes
            )
        else:
            valid = (
                label[0] == "L"
                and end in ("L", "EN")
                and classes <= {"L", "EN", "ES", "CS", "ET", "ON", "BN", "NSM"}
            )
        if not valid:
            raise ValueError("invalid IDNA bidirectional label")


def _ascii_domain_labels(domain: str) -> list[str]:
    labels = domain.removesuffix(".").split(".")
    if not all(labels):
        raise ValueError("empty domain label")
    unicode_labels = []
    ascii_labels = []
    for label in labels:
        is_punycode = label.startswith("xn--")
        if is_punycode:
            decoded = label[4:].encode("ascii").decode("punycode")
            if (
                decoded.isascii()
                or decoded.startswith("xn--")
                or "." in decoded
                or _map_idna_domain(decoded) != decoded
            ):
                raise ValueError("invalid punycode label")
        else:
            decoded = label
        if category(decoded[0]).startswith("M"):
            raise ValueError("domain label begins with a combining mark")
        # A virama verifies the joiner context using properties available in the stdlib.
        if any(
            char in "\u200c\u200d" and (index == 0 or combining(decoded[index - 1]) != 9)
            for index, char in enumerate(decoded)
        ):
            raise ValueError("unverified IDNA joiner context")
        encoded = decoded if decoded.isascii() else "xn--" + decoded.encode("punycode").decode()
        if (is_punycode and encoded != label) or not _URL_DOMAIN_LABEL.fullmatch(encoded):
            raise ValueError("invalid domain label")
        ascii_labels.append(encoded)
        unicode_labels.append(decoded)
    if any(not label.isascii() for label in unicode_labels):
        _validate_idna_bidi(unicode_labels)
    return ascii_labels


def _ipv4_number(part: str) -> int:
    if _IPV4_HEX_PART.fullmatch(part):
        return int(part[2:] or "0", 16)
    if not part.isdecimal():
        raise ValueError("invalid IPv4 part")
    return int(part, 8 if part.startswith("0") else 10)


def _normalize_url_domain(host: str) -> str:
    domain = _map_idna_domain(unquote(host, errors="strict"))
    parts = _ascii_domain_labels(domain)
    # A numeric final label requires the WHATWG IPv4 parser, including for invalid octal.
    if not (parts[-1].isdecimal() or _IPV4_HEX_PART.fullmatch(parts[-1])):
        return ".".join(parts) + ("." if domain.endswith(".") else "")
    if len(parts) > 4:
        raise ValueError("too many IPv4 parts")
    numbers = [_ipv4_number(part) for part in parts]
    last = numbers[-1]
    if any(number > 255 for number in numbers[:-1]) or last >= 256 ** (5 - len(numbers)):
        raise ValueError("IPv4 part out of range")
    address = last + sum(number << (24 - 8 * index) for index, number in enumerate(numbers[:-1]))
    return str(ipaddress.IPv4Address(address))


def normalize_origin(url: str, *, origin_only: bool = False) -> str:
    """Validate an HTTP(S) endpoint and return its normalized origin."""
    url = _text(url, "provider URL")
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        raise InvalidInputError("invalid provider URL") from None
    authority_match = _URL_AUTHORITY.fullmatch(parsed.netloc)
    if (
        parsed.scheme not in ("http", "https")
        or authority_match is None
        or any(char.isspace() for char in url)
        or any(char in url for char in "?#\\")
        or (origin_only and parsed.path not in ("", "/"))
    ):
        raise InvalidInputError("invalid provider URL or origin")
    reject_path_interpolation(parsed.path)
    ipv6, domain = authority_match.groups()
    try:
        if ipv6 is None:
            host = _normalize_url_domain(domain)
        else:
            address = ipaddress.IPv6Address(ipv6)
            mapped = address.ipv4_mapped
            if mapped is None:
                host = f"[{address.compressed}]"
            else:
                # WHATWG writes hex pieces even when ipaddress writes a dotted suffix.
                bits = int(mapped)
                host = f"[::ffff:{bits >> 16:x}:{bits & 0xFFFF:x}]"
    except ValueError:
        raise InvalidInputError("invalid provider URL or origin") from None
    default_port = 443 if parsed.scheme == "https" else 80
    authority = host if port in (None, default_port) else f"{host}:{port}"
    return f"{parsed.scheme}://{authority}"


def _model_templates(data: TomlTable) -> dict[str, ModelTemplate]:
    templates = {}
    keys = {"remote_id", "context_window", "max_output_tokens", "reasoning_efforts"}
    for name, table in _entries(data, "model_templates", keys):
        context = (
            _integer(table["context_window"], "context_window", 1024)
            if "context_window" in table
            else None
        )
        output = (
            _integer(table["max_output_tokens"], "max_output_tokens", 1)
            if "max_output_tokens" in table
            else None
        )
        if context is not None and output is not None and output > context:
            raise InvalidInputError("max_output_tokens cannot exceed context_window")
        templates[name] = ModelTemplate(
            id=name,
            remote_id=_text(table.get("remote_id"), "remote_id"),
            context_window=context,
            max_output_tokens=output,
            reasoning_efforts=tuple(
                _choice(value, VALID_REASONING_EFFORTS, "reasoning_efforts")
                for value in _list(table, "reasoning_efforts")
            ),
        )
    return templates


def _providers(data: TomlTable, layer: SourceLayer) -> dict[str, ProviderRoute]:
    providers = {}
    keys = {"protocol", "auth_kind", "base_url", "visibility", "hosts"}
    if layer is SourceLayer.MACHINE:
        keys.update({"allowed_origins", "env_var"})
    for name, table in _entries(data, "providers", keys):
        base_url = _text(table["base_url"], "base_url") if "base_url" in table else None
        origin = normalize_origin(base_url) if base_url is not None else None
        origins = tuple(
            normalize_origin(_text(value, "allowed_origins"), origin_only=True)
            for value in _list(table, "allowed_origins")
        )
        if origins and origin not in origins:
            raise InvalidInputError("provider base_url origin is outside allowed_origins")
        providers[name] = ProviderRoute(
            id=name,
            protocol=_choice(table.get("protocol"), VALID_PROTOCOLS, "provider protocol"),
            auth_kind=_choice(table.get("auth_kind"), VALID_AUTH_KINDS, "provider auth_kind"),
            base_url=base_url,
            allowed_origins=origins,
            env_var=_env_var(table["env_var"]) if "env_var" in table else None,
            visibility=_visibility(table, layer),
            hosts=_hosts(table, nonempty=True),
            source_layer=layer,
        )
    return providers


def _native_compat(table: TomlTable) -> dict[HostId, PiModelNativeCompat | CodexModelNativeCompat]:
    native = _table(table.get("native", {}), "model native compatibility", {"pi", "codex"})
    result: dict[HostId, PiModelNativeCompat | CodexModelNativeCompat] = {}
    if "pi" in native:
        pi = _table(
            native["pi"],
            "Pi native compatibility",
            {"disabled_thinking_levels", "thinking_level_map", "max_tokens_field"},
        )
        levels = _table(
            pi.get("thinking_level_map", {}), "thinking_level_map", set(VALID_PI_THINKING_LEVELS)
        )
        result[HostId.PI] = PiModelNativeCompat(
            disabled_thinking_levels=tuple(
                _choice(value, VALID_PI_THINKING_LEVELS, "disabled_thinking_levels")
                for value in _list(pi, "disabled_thinking_levels")
            ),
            thinking_level_map={
                level: _choice(value, VALID_PI_THINKING_LEVELS, "thinking_level_map")
                for level, value in levels.items()
            },
            max_tokens_field=(
                _choice(pi["max_tokens_field"], VALID_PI_MAX_TOKENS_FIELDS, "max_tokens_field")
                if "max_tokens_field" in pi
                else None
            ),
        )
    if "codex" in native:
        codex = _table(
            native["codex"], "Codex native compatibility", {"reasoning_effort", "native_profile"}
        )
        result[HostId.CODEX] = CodexModelNativeCompat(
            reasoning_effort=(
                _choice(
                    codex["reasoning_effort"], VALID_CODEX_REASONING_EFFORTS, "reasoning_effort"
                )
                if "reasoning_effort" in codex
                else None
            ),
            native_profile=_optional_id(codex, "native_profile"),
        )
    return result


def _models(data: TomlTable, layer: SourceLayer) -> dict[str, ModelBinding]:
    models = {}
    keys = {"template", "remote_id", "provider", "visibility", "hosts", "native"}
    for name, table in _entries(data, "models", keys):
        template = _optional_id(table, "template")
        remote_id = _text(table["remote_id"], "remote_id") if "remote_id" in table else None
        if template is None and remote_id is None:
            raise InvalidInputError("model requires a template or remote_id")
        if "provider" not in table:
            raise MissingBindingError("model requires a provider binding")
        models[name] = ModelBinding(
            id=name,
            template=template,
            remote_id=remote_id,
            provider=_identifier(table["provider"], "provider"),
            visibility=_visibility(table, layer),
            hosts=_hosts(table),
            native=_native_compat(table),
            source_layer=layer,
        )
    return models


def _plugins(data: TomlTable, layer: SourceLayer) -> dict[str, PluginDeclaration]:
    plugins = {}
    keys = {"host", "native_ref", "visibility", "enabled_by_default"}
    for name, table in _entries(data, "plugins", keys, pattern=PLUGIN_ID_RE):
        host = _enum(table.get("host"), HostId, "plugin host")
        ref = _path(table.get("native_ref"), "native_ref")
        if host is HostId.CODEX and not _CODEX_PLUGIN_REF.fullmatch(ref):
            raise InvalidInputError("Codex native_ref must have the form plugin@marketplace")
        if host is HostId.PI and "://" in ref:
            raise InvalidInputError("Pi native_ref must be a local path or identifier")
        if layer is SourceLayer.GLOBAL and (
            Path(ref).is_absolute() or PureWindowsPath(ref).is_absolute()
        ):
            raise InvalidInputError("global native_ref cannot be a machine-specific absolute path")
        plugins[name] = PluginDeclaration(
            id=name,
            host=host,
            native_ref=ref,
            visibility=_visibility(table, layer),
            enabled_by_default=_boolean(
                table.get("enabled_by_default", False), "enabled_by_default"
            ),
            source_layer=layer,
        )
    return plugins


def _plugin_toggles(table: TomlTable) -> tuple[tuple[str, ...], tuple[str, ...]]:
    enabled = tuple(
        _identifier(value, "plugins_enable", PLUGIN_ID_RE)
        for value in _list(table, "plugins_enable")
    )
    disabled = tuple(
        _identifier(value, "plugins_disable", PLUGIN_ID_RE)
        for value in _list(table, "plugins_disable")
    )
    if set(enabled).intersection(disabled):
        raise InvalidInputError("plugins_enable and plugins_disable must be disjoint")
    return enabled, disabled


def _profiles(data: TomlTable, layer: SourceLayer) -> dict[str, ProfileConfig]:
    profiles = {}
    keys = (_SELECTION_KEYS - {"profile"}) | {"host", "shim_name", "arg_precedence", "instance_id"}
    for name, table in _entries(data, "profiles", keys):
        host = _enum(table.get("host"), HostId, "profile host")
        shim = _identifier(table.get("shim_name", f"{host}-{name}"), "shim_name")
        if shim in RESERVED_DEFAULT_SHIM_NAMES:
            raise InvalidInputError("profile shim_name is reserved")
        enabled, disabled = _plugin_toggles(table)
        profiles[name] = ProfileConfig(
            name=name,
            host=host,
            shim_name=shim,
            default_model=_optional_id(table, "default_model"),
            plugins_enable=enabled,
            plugins_disable=disabled,
            arg_precedence=_enum(
                table.get("arg_precedence", ArgPrecedence.CALLER_WINS),
                ArgPrecedence,
                "arg_precedence",
            ),
            instance_id=_optional_id(table, "instance_id"),
            source_layer=layer,
        )
    return profiles


def _project_selection(table: TomlTable) -> ProjectHostSelection:
    enabled, disabled = _plugin_toggles(table)
    return ProjectHostSelection(
        default_model=_optional_id(table, "default_model"),
        profile=_optional_id(table, "profile"),
        plugins_enable=enabled,
        plugins_disable=disabled,
    )


def _parse_project(data: TomlTable) -> ProjectConfig:
    _table(
        data,
        "sheba.toml",
        {"schema_version", "default_host", "default_profile", "default_model", "hosts"},
    )
    hosts = _table(data.get("hosts", {}), "project hosts", {"pi", "codex"})
    return ProjectConfig(
        schema_version=_schema_version(data, required=True),
        default_host=_enum(data["default_host"], HostId, "default_host")
        if "default_host" in data
        else None,
        default_profile=_optional_id(data, "default_profile"),
        default_model=_optional_id(data, "default_model"),
        hosts={
            HostId(host): _project_selection(
                _table(selection, "project host selection", _SELECTION_KEYS)
            )
            for host, selection in hosts.items()
        },
    )


def _parse_global(data: TomlTable) -> GlobalConfig:
    _table(data, "global config", _CATALOG_KEYS | {"model_templates"})
    host, model = _defaults(data)
    return GlobalConfig(
        schema_version=_schema_version(data),
        default_host=host,
        default_model=model,
        model_templates=_model_templates(data),
        providers=_providers(data, SourceLayer.GLOBAL),
        models=_models(data, SourceLayer.GLOBAL),
        plugins=_plugins(data, SourceLayer.GLOBAL),
        profiles=_profiles(data, SourceLayer.GLOBAL),
    )


def _same_codex_root(public_home: str, private_home: str) -> bool:
    try:
        same_path = os.path.realpath(public_home) == os.path.realpath(private_home)
        return same_path or os.path.samefile(public_home, private_home)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        raise PathError("cannot inspect Codex directory identity") from None


def _host_binary(table: TomlTable) -> str | None:
    if "binary" not in table:
        return None
    path = table["binary"]
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        raise InvalidInputError("host binary must be an absolute path", code="invalid_host_binary")
    return _path(path, "binary")


def _machine_hosts(data: TomlTable) -> dict[HostId, HostHostConfig]:
    hosts = {}
    for key, value in _table(data.get("hosts", {}), "machine hosts", {"pi", "codex"}).items():
        host = HostId(key)
        keys = {"binary", "instances"} | (
            {"agent_dir", "offline"} if host is HostId.PI else {"codex_home", "public"}
        )
        table = _table(value, "machine host", keys)
        binary = _host_binary(table)
        instances = {}
        for name, instance in _entries(table, "instances", {"root_dir", "visibility"}):
            if host is HostId.CODEX and name == "public":
                raise InvalidInputError(
                    "Codex instance ID public is reserved for hosts.codex.public"
                )
            instances[name] = HostInstance(
                id=name,
                host=host,
                root_dir=_path(instance.get("root_dir"), "root_dir", canonical=True),
                visibility=_visibility(instance, SourceLayer.MACHINE),
            )
        codex_home = _optional_path(table, "codex_home")
        public_home = None
        if "public" in table:
            public = _table(table["public"], "hosts.codex.public", {"codex_home"})
            public_home = _path(public.get("codex_home"), "public codex_home", canonical=True)
            private_homes = [instance.root_dir for instance in instances.values()]
            if codex_home is not None:
                private_homes.append(codex_home)
            if any(_same_codex_root(public_home, private_home) for private_home in private_homes):
                raise InvalidInputError(
                    "[hosts.codex.public].codex_home must be distinct from "
                    "private Codex directories",
                    code="codex_public_root_overlap",
                )
            instances["public"] = HostInstance("public", host, public_home, Visibility.PUBLIC)
        hosts[host] = HostHostConfig(
            binary=binary,
            agent_dir=_optional_path(table, "agent_dir"),
            offline=_boolean(table.get("offline", True), "offline"),
            codex_home=codex_home,
            public_codex_home=public_home,
            instances=instances,
        )
    return hosts


def _clone_identity(clone_id: str, table: TomlTable) -> CloneIdentityRecord:
    return CloneIdentityRecord(
        clone_id=clone_id,
        common_dir_realpath=_path(
            table.get("common_dir_realpath"), "common_dir_realpath", canonical=True
        ),
        common_dir_dev=_integer(table.get("common_dir_dev"), "common_dir_dev", 0),
        common_dir_ino=_integer(table.get("common_dir_ino"), "common_dir_ino", 0),
    )


def validate_scope(value: object) -> str:
    """Validate an exact typed grant scope or the all-items wildcard."""
    scope = _text(value, "grant scope")
    if scope == "*":
        return scope
    prefix, _, name = scope.partition(":")
    if prefix not in VALID_SCOPE_PREFIXES:
        raise InvalidInputError("invalid grant scope")
    _identifier(name, "grant scope ID", PLUGIN_ID_RE if prefix == "plugin" else ID_RE)
    return scope


def _grants(data: TomlTable) -> dict[str, CloneGrant]:
    grants = {}
    keys = _CLONE_IDENTITY_KEYS | {"granted_at", "scopes"}
    for name, table in _entries(data, "grants", keys, pattern=HEX32_RE):
        identity = _clone_identity(name, table)
        stamp = _text(table.get("granted_at"), "granted_at")
        if not _UTC_TIMESTAMP.fullmatch(stamp):
            raise InvalidInputError("granted_at must be an ISO-8601 UTC timestamp")
        try:
            tomllib.loads(f"stamp = {stamp}")  # Validate the calendar date and time.
        except ValueError:
            raise InvalidInputError("granted_at must be an ISO-8601 UTC timestamp") from None
        scopes = tuple(validate_scope(value) for value in _list(table, "scopes"))
        if not scopes:
            raise InvalidInputError("grant scopes must be nonempty")
        grants[name] = CloneGrant(
            clone_id=name,
            common_dir_realpath=identity.common_dir_realpath,
            common_dir_dev=identity.common_dir_dev,
            common_dir_ino=identity.common_dir_ino,
            granted_at=stamp,
            scopes=scopes,
        )
    return grants


def _clone_overrides(data: TomlTable) -> dict[str, CloneOverride]:
    overrides = {}
    for name, table in _entries(data, "clone_overrides", _SELECTION_KEYS, pattern=HEX32_RE):
        selection = _project_selection(table)
        overrides[name] = CloneOverride(
            clone_id=name,
            default_model=selection.default_model,
            profile=selection.profile,
            plugins_enable=selection.plugins_enable,
            plugins_disable=selection.plugins_disable,
        )
    return overrides


def _parse_machine_host_settings(data: TomlTable) -> MachineConfig:
    schema_version = _schema_version(data)
    export = _table(data.get("export", {}), "export", {"bin_dir"})
    return MachineConfig(
        schema_version=schema_version,
        export_bin_dir=_optional_path(export, "bin_dir"),
        hosts=_machine_hosts(data),
    )


def _parse_machine(data: TomlTable) -> MachineConfig:
    keys = {"global", "export", "hosts", "mcp_env", "clone_identities", "grants", "clone_overrides"}
    _table(data, "host.toml", _CATALOG_KEYS | keys)
    global_settings = _table(data.get("global", {}), "global", {"dir"})
    host, model = _defaults(data)
    return replace(
        _parse_machine_host_settings(data),
        default_host=host,
        default_model=model,
        global_dir=_optional_path(global_settings, "dir"),
        providers=_providers(data, SourceLayer.MACHINE),
        mcp_env={
            name: McpEnvBinding(
                id=name,
                env_var=_env_var(table.get("env_var")),
                visibility=_visibility(table, SourceLayer.MACHINE),
                hosts=_hosts(table),
            )
            for name, table in _entries(data, "mcp_env", {"env_var", "visibility", "hosts"})
        },
        models=_models(data, SourceLayer.MACHINE),
        plugins=_plugins(data, SourceLayer.MACHINE),
        profiles=_profiles(data, SourceLayer.MACHINE),
        clone_identities={
            name: _clone_identity(name, table)
            for name, table in _entries(
                data, "clone_identities", _CLONE_IDENTITY_KEYS, pattern=HEX32_RE
            )
        },
        grants=_grants(data),
        clone_overrides=_clone_overrides(data),
    )


def _parse_toml(contents: str, layer: SourceLayer) -> TomlTable:
    try:
        return tomllib.loads(contents)
    except (ValueError, RecursionError) as exc:
        if layer is SourceLayer.MACHINE:
            if not isinstance(exc, tomllib.TOMLDecodeError):
                raise InvalidInputError("local.line.1.column.1", code="toml_parse_error") from None
            line = getattr(exc, "lineno", None)
            column = getattr(exc, "colno", None)
            if line is None or column is None:
                # Python 3.12 and 3.13 expose scanner coordinates only in the message suffix.
                match = _TOML_LOCATION.search(str(exc))
                if match:
                    line, column = match.groups()
                else:
                    line = contents.count("\n") + 1
                    column = len(contents.rsplit("\n", 1)[-1]) + 1
            raise InvalidInputError(
                f"local.line.{line}.column.{column}", code="toml_parse_error"
            ) from None
        label = "global config" if layer is SourceLayer.GLOBAL else "sheba.toml"
        raise InvalidInputError(f"invalid TOML in {label}") from None


def resolve_config_dir(env: Mapping[str, str]) -> Path:
    """Return the Sheba configuration directory for the supplied environment."""
    if config_home := env.get("XDG_CONFIG_HOME"):
        return Path(_path(config_home, "XDG_CONFIG_HOME")) / "sheba"
    home = env.get("HOME")
    home_dir = Path(_path(home, "HOME")) if home else Path.home()
    return home_dir / ".config" / "sheba"


def _has_link(path: Path) -> bool:
    """Identify link violations after the descriptor-relative reader rejects a path."""
    try:
        return any(part.is_symlink() for part in (*reversed(path.parents), path)) or (
            path.is_file() and path.lstat().st_nlink > 1
        )
    except OSError:
        return False


def _read_config(path: Path, layer: SourceLayer, *, required: bool = False) -> TomlTable | None:
    if (
        any(part.casefold() in {"sessions", "keychains", "keyrings"} for part in path.parts)
        or path.name.casefold() == "auth.json"
        or path.suffix.casefold() in {".keyring", ".keychain", ".keychain-db"}
    ):
        raise InvalidInputError("configuration path points to credential or session storage")
    try:
        if layer is SourceLayer.MACHINE:
            # A global-only installation needs no private directory until host.toml exists.
            if not required:
                try:
                    if safe_stat(path.parent, path.name) is None:
                        return None
                except PathError:
                    # The private reader can diagnose a root mode or owner mismatch.
                    pass
            data, _ = safe_read_bytes(
                path.parent,
                path.name,
                require_owner=True,
                required_mode=0o600,
                require_root_mode=0o700,
            )
            try:
                contents = data.decode("utf-8")
            except UnicodeDecodeError:
                raise InvalidInputError("local.line.1.column.1", code="toml_parse_error") from None
        else:
            contents, _ = safe_read_text(path.parent, path.name)
    except FileNotFoundError:
        if required:
            raise InvalidInputError("explicit configuration path is missing") from None
        return None
    except PathError:
        if required and (layer is not SourceLayer.MACHINE or not _has_link(path)):
            raise InvalidInputError("explicit configuration path is unreadable") from None
        raise
    return _parse_toml(contents, layer)


def _read_machine_config(env: Mapping[str, str]) -> tuple[TomlTable | None, Path]:
    explicit = "SHEBA_HOST_CONFIG" in env
    path = (
        Path(_path(env["SHEBA_HOST_CONFIG"], "SHEBA_HOST_CONFIG"))
        if explicit
        else resolve_config_dir(env) / "host.toml"
    ).absolute()
    return _read_config(path, SourceLayer.MACHINE, required=explicit), path


def load_machine_config(env: Mapping[str, str]) -> tuple[MachineConfig | None, Path]:
    """Read only the machine layer, returning its target path even when absent."""
    data, path = _read_machine_config(env)
    return (_parse_machine(data) if data is not None else None), path


def load_machine_host_settings(env: Mapping[str, str]) -> tuple[MachineConfig | None, Path]:
    """Read machine settings needed to resolve a trusted native executable."""
    data, path = _read_machine_config(env)
    return (_parse_machine_host_settings(data) if data is not None else None), path


def load_machine_probe_settings(
    env: Mapping[str, str], host: HostId
) -> tuple[MachineConfig | None, Path | None]:
    """Read trusted binary settings and best-effort private roots for a standalone probe."""
    data, path = _read_machine_config(env)
    if data is None:
        return None, None
    schema_version = _schema_version(data)
    hosts = data.get("hosts")
    host_configs: dict[HostId, HostHostConfig] = {}
    for host_id in HostId:
        host_settings = hosts.get(host_id.value) if isinstance(hosts, dict) else None
        if not isinstance(host_settings, dict):
            continue
        binary = _host_binary(host_settings) if host_id is host else None
        instances: dict[str, HostInstance] = {}
        raw_instances = host_settings.get("instances")
        if isinstance(raw_instances, dict):
            for inst_id, raw_instance in raw_instances.items():
                if (
                    not isinstance(inst_id, str)
                    or not inst_id
                    or not isinstance(raw_instance, dict)
                    or raw_instance.get("visibility") == Visibility.PUBLIC.value
                ):
                    continue
                try:
                    root_dir = _path(raw_instance.get("root_dir"), "root_dir", canonical=True)
                except InvalidInputError:
                    continue
                instances[inst_id] = HostInstance(
                    id=inst_id,
                    host=host_id,
                    root_dir=root_dir,
                    visibility=Visibility.GRANTED_PROJECTS,
                )
        if binary is not None or instances:
            host_configs[host_id] = HostHostConfig(binary=binary, instances=instances)
    export = data.get("export")
    return MachineConfig(
        schema_version=schema_version,
        hosts=host_configs,
        export_bin_dir=_optional_path(export, "bin_dir") if isinstance(export, dict) else None,
    ), path


def _require_binding[K, V](key: K | None, bindings: dict[K, V], kind: str) -> None:
    if key is not None and key not in bindings:
        raise MissingBindingError(f"missing {kind} binding")


def _require_plugin_binding(
    plugin_id: str, plugins: dict[str, PluginDeclaration], host: HostId | None
) -> PluginDeclaration:
    _require_binding(plugin_id, plugins, "plugin")
    plugin = plugins[plugin_id]
    if host is not None and plugin.host is not host:
        raise MissingBindingError(
            "plugin does not support target host", code="host_plugin_mismatch"
        )
    return plugin


def _validate_references(config: LoadedConfig) -> None:
    shim_names: set[str] = set()
    for profile in config.profiles.values():
        if profile.shim_name in shim_names:
            raise InvalidInputError("profile shim_name collision")
        shim_names.add(profile.shim_name)
        if profile.instance_id is not None:
            _require_binding((profile.host, profile.instance_id), config.instances, "instance")
        for plugin_id in (*profile.plugins_enable, *profile.plugins_disable):
            _require_plugin_binding(plugin_id, config.plugins, profile.host)
        _require_binding(profile.default_model, config.models, "model")

    for layer in (config.global_config, config.machine_config, config.project_config):
        if layer is not None:
            _require_binding(layer.default_model, config.models, "model")

    selections: list[tuple[HostId | None, ProjectHostSelection | CloneOverride]] = []
    if config.project_config is not None:
        _require_binding(config.project_config.default_profile, config.profiles, "profile")
        for host, selection in config.project_config.hosts.items():
            profile = (
                config.profiles.get(selection.profile) if selection.profile is not None else None
            )
            if profile is not None and profile.host is not host:
                raise MissingBindingError("project profile has no binding for the selected host")
            selections.append((host, selection))
    if config.machine_config is not None:
        selections.extend((None, clone) for clone in config.machine_config.clone_overrides.values())
    for host, selection in selections:
        _require_binding(selection.default_model, config.models, "model")
        _require_binding(selection.profile, config.profiles, "profile")
        for plugin_id in (*selection.plugins_enable, *selection.plugins_disable):
            _require_plugin_binding(plugin_id, config.plugins, host)


def load_config(
    cwd: str | Path, env: dict[str, str], *, worktree_root: str | None = None
) -> LoadedConfig | None:
    """Load the three layers and resolve references against the merged catalogs."""
    machine, machine_path = load_machine_config(env)
    if "SHEBA_GLOBAL_CONFIG" in env:
        global_path = Path(_path(env["SHEBA_GLOBAL_CONFIG"], "SHEBA_GLOBAL_CONFIG"))
        explicit_global = True
    elif "SHEBA_GLOBAL_DIR" in env:
        global_path = Path(_path(env["SHEBA_GLOBAL_DIR"], "SHEBA_GLOBAL_DIR")) / "config.toml"
        explicit_global = True
    elif machine is not None and machine.global_dir is not None:
        global_path = machine_path.parent / machine.global_dir / "config.toml"
        explicit_global = True
    else:
        global_path = resolve_config_dir(env) / "global" / "config.toml"
        explicit_global = False
    global_path = global_path.absolute()
    global_data = _read_config(global_path, SourceLayer.GLOBAL, required=explicit_global)
    global_config = _parse_global(global_data) if global_data is not None else None

    try:
        project_path = Path(worktree_root or os.path.realpath(cwd)).absolute() / "sheba.toml"
    except (OSError, ValueError):
        raise InvalidInputError("invalid project configuration directory") from None
    project_data = _read_config(project_path, SourceLayer.PROJECT)
    project = _parse_project(project_data) if project_data is not None else None
    if global_config is None and machine is None and project is None:
        return None

    global_catalog = global_config or GlobalConfig()
    machine_catalog = machine or MachineConfig()
    templates = global_catalog.model_templates
    providers = global_catalog.providers | machine_catalog.providers
    models = global_catalog.models | machine_catalog.models
    for name, model in models.items():
        _require_binding(model.provider, providers, "provider")
        if model.template is not None:
            _require_binding(model.template, templates, "model template")
            if model.remote_id is None:
                models[name] = replace(model, remote_id=templates[model.template].remote_id)

    config = LoadedConfig(
        global_config=global_config,
        machine_config=machine,
        project_config=project,
        global_path=str(global_path) if global_config is not None else None,
        machine_path=str(machine_path) if machine is not None else None,
        project_path=str(project_path) if project is not None else None,
        model_templates=templates,
        providers=providers,
        mcp_env=machine_catalog.mcp_env,
        models=models,
        plugins=global_catalog.plugins | machine_catalog.plugins,
        profiles=global_catalog.profiles | machine_catalog.profiles,
        instances={
            (host, name): instance
            for host, host_config in machine_catalog.hosts.items()
            for name, instance in host_config.instances.items()
        },
    )
    _validate_references(config)
    return config


@dataclass(frozen=True)
class MergedPreferences:
    host: HostId
    profile_name: str | None
    profile: ProfileConfig | None
    model_id: str | None
    provider_override: str | None
    instance_id: str | None
    plugins_enabled: tuple[str, ...]
    plugins_disabled: tuple[str, ...]
    provenance: dict[str, ProvenanceField]
    opt_in_sources_for_model: frozenset[SourceLayer]
    opt_in_sources_for_profile: frozenset[SourceLayer]
    opt_in_plugins: frozenset[str]
    explicit_cli_model: bool
    explicit_cli_profile: bool


type _Preference = tuple[str | None, tuple[SourceLayer, str]]


def merge_preferences(
    config: LoadedConfig | None,
    host: HostId | str | None = None,
    *,
    cli_profile: str | None = None,
    cli_model: str | None = None,
    cli_provider: str | None = None,
    cli_instance_id: str | None = None,
    verified_clone_id: str | None = None,
) -> MergedPreferences:
    """Resolve desired settings and their sources before Phase 2 authorization."""
    provenance: dict[str, ProvenanceField] = {}

    def choose(
        field: str, preferences: list[_Preference]
    ) -> tuple[str | None, frozenset[SourceLayer]]:
        for value, source in reversed(preferences):
            if value is not None:
                provenance[field] = ProvenanceField(value, *source)
                return value, frozenset(
                    layer for other, (layer, _) in preferences if other == value
                )
        provenance.pop(field, None)
        return None, frozenset()

    machine = config.machine_config if config is not None else None
    project = config.project_config if config is not None else None
    global_config = config.global_config if config is not None else None
    profiles = config.profiles if config is not None else {}
    clone = (
        machine.clone_overrides.get(verified_clone_id)
        if config is not None
        and not config.copy_detected
        and machine is not None
        and verified_clone_id is not None
        else None
    )
    global_source = (SourceLayer.GLOBAL, "global:defaults")
    machine_source = (SourceLayer.MACHINE, "host:defaults")
    project_source = (SourceLayer.PROJECT, "project:sheba.toml")
    clone_source = (SourceLayer.MACHINE_CLONE, "clone_override")
    cli_source = (SourceLayer.CLI, "cli")
    defaults = [
        (layer, source)
        for layer, source in ((global_config, global_source), (machine, machine_source))
        if layer is not None
    ]
    cli_host = _enum(host, HostId, "CLI host") if host is not None else None
    cli_profile = _text(cli_profile, "CLI profile") if cli_profile is not None else None
    cli_model = _text(cli_model, "CLI model") if cli_model is not None else None
    cli_provider = _text(cli_provider, "CLI provider") if cli_provider is not None else None
    if cli_instance_id is not None:
        cli_instance_id = _identifier(cli_instance_id, "CLI instance")
    host_name, _ = choose(
        "host",
        [
            *((layer.default_host, source) for layer, source in defaults),
            (project.default_host if project is not None else None, project_source),
            (cli_host, cli_source),
        ],
    )
    selected_host = HostId(host_name) if host_name is not None else HostId.PI
    scoped = project.hosts.get(selected_host) if project is not None else None

    def choose_profile(
        selection: ProjectHostSelection | None,
    ) -> tuple[ProfileConfig | None, frozenset[SourceLayer]]:
        project_profile = (selection.profile if selection is not None else None) or (
            project.default_profile if project is not None else None
        )
        name, sources = choose(
            "profile",
            [
                (project_profile, project_source),
                (clone.profile if clone is not None else None, clone_source),
                (cli_profile, cli_source),
            ],
        )
        _require_binding(name, profiles, "profile")
        return (profiles[name] if name is not None else None), sources

    profile, profile_sources = choose_profile(scoped)
    if cli_host is None and profile is not None and profile.host is not selected_host:
        # Host-specific choices must come from the same host as the effective profile.
        selected_host = profile.host
        scoped = project.hosts.get(selected_host) if project is not None else None
        profile, profile_sources = choose_profile(scoped)
    profile_name = profile.name if profile is not None else None
    profile_source = (SourceLayer.PROFILE, f"profile:{profile_name}")
    if profile is not None:
        if profile.host is not selected_host:
            raise MissingBindingError("profile has no binding for the selected host")
        if cli_host is None:
            provenance["host"] = ProvenanceField(selected_host, *profile_source)

    project_model = (scoped.default_model if scoped is not None else None) or (
        project.default_model if project is not None else None
    )
    model_options: list[_Preference] = [
        (profile.default_model if profile is not None else None, profile_source),
        (cli_model, cli_source),
    ]
    instance_options: list[_Preference] = [
        (profile.instance_id if profile is not None else None, profile_source),
        (cli_instance_id, cli_source),
    ]
    if profile is not None and profile.arg_precedence is ArgPrecedence.PROFILE_WINS:
        model_options.reverse()
        instance_options.reverse()
    model_id, model_sources = choose(
        "model",
        [
            *((layer.default_model, source) for layer, source in defaults),
            (project_model, project_source),
            (clone.default_model if clone is not None else None, clone_source),
            *model_options,
        ],
    )
    instance_id, _ = choose("instance", instance_options)

    if config is not None:
        _require_binding(model_id, config.models, "model")
        _require_binding(cli_provider, config.providers, "provider")
        if instance_id is not None:
            _require_binding((selected_host, instance_id), config.instances, "instance")
        if model_id is not None:
            model_source = provenance["model"]
            provenance["provider"] = ProvenanceField(
                config.models[model_id].provider,
                model_source.source_layer,
                model_source.source_label,
            )
    if cli_provider is not None:
        provenance["provider"] = ProvenanceField(cli_provider, *cli_source)

    # Phase 2 authorizes catalog defaults. These preferences reflect explicit selections.
    plugin_preferences: dict[str, ProvenanceField] = {}
    if config is not None:
        for selection, source, target_host in (
            (scoped, project_source, selected_host),
            (clone, clone_source, None),
            (profile, profile_source, selected_host),
        ):
            if selection is not None:
                for plugin_ids, enabled in (
                    (selection.plugins_enable, True),
                    (selection.plugins_disable, False),
                ):
                    for plugin_id in plugin_ids:
                        plugin = _require_plugin_binding(plugin_id, config.plugins, target_host)
                        if plugin.host is selected_host:
                            plugin_preferences[plugin_id] = ProvenanceField(enabled, *source)
    provenance.update(
        {f"plugin:{name}": preference for name, preference in plugin_preferences.items()}
    )
    enabled = tuple(
        name for name, preference in plugin_preferences.items() if preference.value is True
    )
    return MergedPreferences(
        host=selected_host,
        profile_name=profile_name,
        profile=profile,
        model_id=model_id,
        provider_override=cli_provider,
        instance_id=instance_id,
        plugins_enabled=enabled,
        plugins_disabled=tuple(
            name for name, preference in plugin_preferences.items() if preference.value is False
        ),
        provenance=provenance,
        opt_in_sources_for_model=model_sources,
        opt_in_sources_for_profile=profile_sources,
        opt_in_plugins=frozenset(enabled),
        explicit_cli_model=cli_model is not None,
        explicit_cli_profile=cli_profile is not None,
    )
