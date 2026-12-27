"""Build the Day-0 setup plan without touching native credentials or project files."""

from __future__ import annotations

import hashlib
import os
import subprocess
import tomllib
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from shlex import join

from sheba import safeio
from sheba.config import _has_link, merge_preferences
from sheba.hosts import get_adapter
from sheba.hosts.agy import _validate_acp_plugin_projection, _validate_standalone_plugins
from sheba.hosts.import_config import _HOME_DEFAULTS, _ROOT_FIELDS, _expand_home
from sheba.pi_daily import PI_DAILY_PROFILE_ID, PI_DAILY_SKILL_IDS_SET
from sheba.policy import resolve_effective
from sheba.provenance import redact_identifier, redact_launcher_label, redact_path
from sheba.setup_plan import (
    SUPPORTED_HOSTS,
    SetupPlan,
    Snapshot,
    Write,
    _load_layers,
    _project_native_roots,
    _stamp,
)
from sheba.shim_state import (
    _denied_machine_instance_roots,
    inspect_codex_package_version,
    read_pi_package_version,
    resolve_bin_dir,
    resolve_trusted_host_binary,
)
from sheba.shims import _export_configured_shims
from sheba.starters import load_standard_starter
from sheba.tomledit import decode_host_toml_bytes
from sheba.types import (
    ID_RE,
    CapabilityState,
    ConflictOrDeniedError,
    HostId,
    HostUnavailableError,
    InvalidInputError,
    LoadedConfig,
    MissingBindingError,
    Visibility,
)

_PINS = {HostId.PI: "1.10.0", HostId.CODEX: "0.179.0", HostId.AGY: "1.6.2"}
_INITIAL_FILES = {
    HostId.PI: ("settings.json", b"{}\n"),
    HostId.CODEX: ("config.toml", b""),
    HostId.AGY: ("antigravity-cli/settings.json", b"{}\n"),
}


@dataclass(frozen=True)
class BootstrapOptions:
    host: HostId | None = None
    profile: str | None = None
    instance: str | None = None
    instance_name: str | None = None
    model: str | None = None
    guardrails: bool = False
    dry_run: bool = False


_NATIVE_DIR_NAMES = frozenset({".pi", ".codex", ".gemini", "antigravity-cli"})
_LEGACY_PI_DAILY_KEYS = frozenset(
    {"host", "shim_name", "arg_precedence", "instance_id", "default_model", "pi"}
)
_PI_DAILY_PRESERVED_KEYS = frozenset({"instance_id", "default_model", "pi"})
_PI_DAILY_PRESERVED_PI_KEYS = frozenset({"guardrails", "footer_nerd_font"})


def _flatten_leaf_fields(
    prefix: tuple[str, ...], table: Mapping[str, object]
) -> dict[tuple[str, ...], object]:
    """Expand nested TOML tables into leaf key tuples, preserving empty nested tables."""
    leaves: dict[tuple[str, ...], object] = {}
    for key, value in table.items():
        path = (*prefix, key)
        if isinstance(value, dict) and value:
            leaves.update(_flatten_leaf_fields(path, value))
        else:
            leaves[path] = value
    return leaves


def _set_leaf_field(
    fields: dict[tuple[str, ...], object], key: tuple[str, ...], value: object
) -> None:
    """Insert a leaf key and remove any empty ancestor table placeholder."""
    for idx in range(1, len(key)):
        if fields.get(key[:idx]) == {}:
            fields.pop(key[:idx], None)
    fields[key] = value


def _prune_empty_ancestors(fields: dict[tuple[str, ...], object]) -> None:
    """Remove empty table placeholders whenever a descendant leaf key is present."""
    for key in list(fields):
        for idx in range(1, len(key)):
            ancestor = key[:idx]
            if fields.get(ancestor) == {}:
                fields.pop(ancestor, None)


def _is_legacy_standard_pi_daily(table: object) -> bool:
    """Match an unmodified PR 1/2 standard ``profiles.pi-daily`` table."""
    if not isinstance(table, dict):
        return False
    if (
        table.get("host") != "pi"
        or table.get("shim_name") != "pi-daily"
        or table.get("arg_precedence") != "caller-wins"
    ):
        return False
    if not set(table.keys()).issubset(_LEGACY_PI_DAILY_KEYS):
        return False
    if "pi" in table:
        pi_table = table["pi"]
        if (
            not isinstance(pi_table, dict)
            or not pi_table
            or set(pi_table.keys()) != {"guardrails"}
            or type(pi_table["guardrails"]) is not bool
        ):
            return False
    return True


def _is_standard_pi_daily_current(table: object, starter_daily: Mapping[str, object]) -> bool:
    """Return True when ``table`` matches the current starter Pi Daily defaults."""
    if not isinstance(table, dict):
        return False
    expected_top = {
        key: value for key, value in starter_daily.items() if key not in _PI_DAILY_PRESERVED_KEYS
    }
    actual_top = {key: value for key, value in table.items() if key not in _PI_DAILY_PRESERVED_KEYS}
    if actual_top != expected_top:
        return False
    if not set(table.keys()).issubset(set(starter_daily) | _PI_DAILY_PRESERVED_KEYS):
        return False
    pi_table = table.get("pi")
    starter_pi = starter_daily.get("pi")
    if not isinstance(pi_table, dict) or not isinstance(starter_pi, dict):
        return False
    actual_pi = {
        key: value for key, value in pi_table.items() if key not in _PI_DAILY_PRESERVED_PI_KEYS
    }
    if actual_pi != starter_pi:
        return False
    return set(pi_table.keys()).issubset(set(starter_pi) | _PI_DAILY_PRESERVED_PI_KEYS)


def _missing_pi_daily_leaves(
    table: Mapping[str, object], starter_daily: Mapping[str, object]
) -> dict[tuple[str, ...], object]:
    """Return leaf additions needed to upgrade a legacy standard ``pi-daily`` table."""
    existing = _flatten_leaf_fields(("profiles", PI_DAILY_PROFILE_ID), table)
    desired = _flatten_leaf_fields(("profiles", PI_DAILY_PROFILE_ID), starter_daily)
    return {path: value for path, value in desired.items() if path not in existing}


def _merged_legacy_pi_daily(
    table: Mapping[str, object], starter_daily: Mapping[str, object]
) -> dict[str, object]:
    merged: dict[str, object] = dict(table)
    for key, value in starter_daily.items():
        if key == "pi" and isinstance(value, dict):
            existing_pi = table.get("pi")
            merged_pi = dict(existing_pi) if isinstance(existing_pi, dict) else {}
            for subkey, subval in value.items():
                merged_pi.setdefault(subkey, subval)
            merged["pi"] = merged_pi
        else:
            merged.setdefault(key, value)
    return merged


def _has_native_dir_part(path: Path) -> bool:
    return bool({part.casefold() for part in path.parts} & _NATIVE_DIR_NAMES)


def _native_root(host, settings, cwd, env) -> Path:
    raw = getattr(settings, _ROOT_FIELDS[host], None) or env.get(
        safeio.native_root_env_var(host) or ""
    )
    if not raw:
        return Path(
            os.path.abspath(Path(cwd) / safeio.resolve_home_dir(env) / _HOME_DEFAULTS[host])
        )
    checked = safeio.reject_path_interpolation(raw)
    resolved = _expand_home(checked, env) if host is HostId.PI else checked
    return Path(os.path.abspath(Path(cwd) / resolved))


def _native_root_variants(host, settings, cwds, env) -> list[Path]:
    candidates: list[Path] = []
    raws = (
        getattr(settings, _ROOT_FIELDS[host], None) if settings is not None else None,
        env.get(safeio.native_root_env_var(host) or ""),
    )
    for raw in raws:
        if not raw:
            continue
        checked = safeio.reject_path_interpolation(raw)
        for value in dict.fromkeys((checked, _expand_home(checked, env))):
            for base_cwd in cwds:
                candidates.append(Path(os.path.abspath(Path(base_cwd) / value)))
    return candidates


def _version(host, binary, cwd, env, machine, dry_run):
    denied = _denied_machine_instance_roots(machine, authorized_instance=None)
    if host is HostId.PI:
        return read_pi_package_version(binary, denied_roots=denied)
    if host is HostId.CODEX:
        status, version = inspect_codex_package_version(binary, denied_roots=denied)
        return version if status == "present" else None
    if not dry_run:
        return get_adapter(host).inspect_binary_version(binary, cwd, env)
    from sheba.hosts.agy import _PINNED_SHA256, open_digest_pinned_binary

    try:
        with open_digest_pinned_binary(binary, _PINNED_SHA256) as fd:
            if fd is not None:
                return _PINS[host]
    except (OSError, subprocess.TimeoutExpired, safeio.PathError) as exc:
        safeio.reraise_if_io_error(exc)
    return None


def _path_stamp(path: Path):
    try:
        return _stamp(path.lstat())
    except FileNotFoundError:
        return None


def _new_root(plan: SetupPlan, root: Path, occupied: list[Path], env: dict[str, str]) -> None:
    safeio.reject_secret_persisted_paths(root)
    if (
        _path_stamp(root) is not None
        or _has_link(root)
        or _has_native_dir_part(root)
        or any(safeio.directories_overlap(root, existing) for existing in occupied)
        or safeio.paths_overlap_projection_root((root,), env)
    ):
        raise ConflictOrDeniedError(
            "setup directory already exists or overlaps an active root", code="setup_root_conflict"
        )
    ancestor = root.parent
    while not ancestor.exists() and ancestor != ancestor.parent:
        ancestor = ancestor.parent
    with safeio.open_publish_dir(ancestor, check_mode=False):
        pass
    relpath, content = _INITIAL_FILES[plan.host]
    initial = root / relpath
    plan.directories.append(root)
    if initial.parent != root:
        plan.directories.append(initial.parent)
    plan.writes.append(Write("instance", Snapshot(initial, None, None), content))
    occupied.append(root)
    plan.changes.append({"target": "instance", "action": "create", "key": plan.host.value})
    plan.fingerprint.setdefault("roots", []).append(str(root))


def _public_model(loaded, starter, model_id, host, fields):
    if loaded and model_id in loaded.models:
        model = loaded.models[model_id]
        route = loaded.providers[model.provider]
    elif model_id in starter.catalog.models:
        model = starter.catalog.models[model_id]
        route = starter.catalog.providers[model.provider]
        for section, label in (("models", model_id), ("providers", route.id)):
            existing = getattr(loaded, section).get(label) if loaded else None
            if existing is not None:
                if (
                    section == "providers"
                    and replace(existing, source_layer=route.source_layer) == route
                ):
                    continue
                raise ConflictOrDeniedError(
                    "starter binding ID already exists", code="setup_field_conflict"
                )
            values = tomllib.loads(starter.catalog_bytes.decode())[section][label]
            fields.update({(section, label, key): value for key, value in values.items()})
    else:
        raise MissingBindingError("unknown bootstrap model", code="missing_model")
    if (
        model.visibility is not Visibility.PUBLIC
        or route.visibility is not Visibility.PUBLIC
        or (model.hosts and host not in model.hosts)
        or (route.hosts and host not in route.hosts)
    ):
        raise ConflictOrDeniedError(
            "model is not public for this host", code="bootstrap_model_denied"
        )


def _bootstrap_profile(loaded: LoadedConfig | None, host: HostId, requested: str | None) -> str:
    if requested is not None:
        return f"{host}-{requested}"
    chosen = merge_preferences(loaded, host, validate_references=False).profile_name
    return chosen or f"{host}-daily"


def choose_bootstrap_options(
    cwd: str, env: dict[str, str], options: BootstrapOptions, ask: Callable[[str], str]
) -> BootstrapOptions:
    """Offer defaults when an operator has requested an interactive setup."""
    loaded, _, _ = _load_layers(env, cwd=cwd)
    default_host = merge_preferences(loaded, validate_references=False).host
    if default_host not in SUPPORTED_HOSTS:
        default_host = HostId.PI
    host = options.host
    if host is None:
        pins = ", ".join(f"{name} {version}" for name, version in _PINS.items())
        value = ask(f"Host ({pins}) [{default_host}]: ")
        if value and value not in SUPPORTED_HOSTS:
            raise InvalidInputError("unsupported bootstrap host", code="invalid_arguments")
        host = HostId(value) if value else default_host
    machine = loaded.machine_config if loaded else None
    settings = machine.hosts.get(host) if machine else None
    root = _native_root(host, settings, cwd, env)
    default_profile = _bootstrap_profile(loaded, host, options.profile)
    existing = loaded.profiles.get(default_profile) if loaded else None
    instance = options.instance
    if instance is None:
        default_instance = (
            "managed"
            if options.instance_name or (existing and existing.instance_id) or not root.exists()
            else "native"
        )
        instance = (
            ask(f"Instance (native at {redact_path(str(root))}, managed) [{default_instance}]: ")
            or default_instance
        )
        if instance not in ("native", "managed"):
            raise InvalidInputError("unsupported bootstrap instance", code="invalid_arguments")
    profile = options.profile
    if profile is None:
        display_default = (
            default_profile.removeprefix(f"{host}-")
            if default_profile in {f"{host}-clean", f"{host}-daily"}
            else redact_identifier(default_profile)
        )
        profile = ask(f"Profile (clean, daily) [{display_default}]: ") or None
    if profile not in (None, "clean", "daily"):
        raise InvalidInputError("unsupported bootstrap profile", code="invalid_arguments")
    model = (
        options.model
        if options.model is not None
        else ask("Model ID [keep current selection]: ") or None
    )
    guardrails = options.guardrails or (
        host is HostId.PI
        and _bootstrap_profile(loaded, host, profile) in ("daily", "pi-daily")
        and ask("Record Guardrails intent? [y/N] ").lower() in {"y", "yes"}
    )
    return replace(
        options, host=host, instance=instance, profile=profile, model=model, guardrails=guardrails
    )


def build_bootstrap_plan(cwd: str, env: dict[str, str], options: BootstrapOptions) -> SetupPlan:
    loaded, global_snapshot, machine_snapshot = _load_layers(env, cwd=cwd)
    machine = loaded.machine_config if loaded else None
    host = options.host or merge_preferences(loaded, validate_references=False).host
    if host not in SUPPORTED_HOSTS:
        host = HostId.PI
    selected = _bootstrap_profile(loaded, host, options.profile)
    if options.guardrails and (host is not HostId.PI or selected not in ("daily", "pi-daily")):
        raise InvalidInputError(
            "guardrails requires the Pi daily profile", code="invalid_arguments"
        )

    if any(
        redact_identifier(value) != value
        for value in (options.model, options.instance_name)
        if value
    ):
        raise InvalidInputError("unsafe bootstrap identifier", code="invalid_arguments")
    adapter = get_adapter(host)
    binary = resolve_trusted_host_binary(host, adapter.binary_name, cwd, env, machine)
    safeio.reject_secret_persisted_paths(binary)
    version = _version(host, binary, cwd, env, machine, options.dry_run)
    if version != _PINS[host] or version not in adapter.capability().accepted_launch_versions:
        raise HostUnavailableError(
            "bootstrap requires the pinned host version", code="host_version_unverified"
        )
    plan = SetupPlan("bootstrap", host, (global_snapshot, machine_snapshot))
    plan.fingerprint.update(
        binary=[binary, version, _path_stamp(Path(binary))],
        cwd=cwd,
        options={
            "profile": options.profile,
            "instance": options.instance,
            "instance_name": options.instance_name,
            "model": options.model,
            "guardrails": options.guardrails,
        },
    )
    starter = load_standard_starter()
    starter_data = tomllib.loads(starter.global_bytes.decode())
    plan.fingerprint["starter"] = [
        hashlib.sha256(raw).hexdigest()
        for raw in (starter.global_bytes, starter.catalog_bytes, starter.private_gateway_bytes)
    ]
    global_data = tomllib.loads(decode_host_toml_bytes(global_snapshot.raw or b""))
    machine_data = tomllib.loads(decode_host_toml_bytes(machine_snapshot.raw or b""))
    global_profiles = global_data.get("profiles", {})
    machine_profiles = machine_data.get("profiles", {})
    starter_pi_daily = starter_data["profiles"][PI_DAILY_PROFILE_ID]
    migrated_global_pi_daily: dict[str, object] | None = None
    migrated_machine_pi_daily: dict[str, object] | None = None

    def materialize_profile(profile_id):
        if profile_id == PI_DAILY_PROFILE_ID and host is HostId.PI:
            if migrated_machine_pi_daily is not None:
                fields = migrated_machine_pi_daily
            elif profile_id in machine_profiles:
                fields = machine_profiles[profile_id]
            elif migrated_global_pi_daily is not None:
                fields = migrated_global_pi_daily
            elif profile_id in global_profiles:
                fields = global_profiles[profile_id]
            else:
                fields = starter_data["profiles"][profile_id]
        else:
            fields = (
                machine_profiles.get(profile_id)
                or global_profiles.get(profile_id)
                or starter_data["profiles"][profile_id]
            )
        machine_fields.update(_flatten_leaf_fields(("profiles", profile_id), fields))

    global_fields: dict[tuple[str, ...], object] = {("schema_version",): 1}
    for section in ("profiles", "model_templates"):
        for name, item in starter_data[section].items():
            if section == "profiles" and name in global_profiles:
                continue
            global_fields.update(_flatten_leaf_fields((section, name), item))
    machine_fields: dict[tuple[str, ...], object] = {
        ("schema_version",): 1,
        ("defaults", "profiles", host.value): selected,
        ("hosts", host.value, "binary"): binary,
    }
    if host is HostId.PI:
        global_daily_customized = False
        if PI_DAILY_PROFILE_ID in global_profiles:
            existing_global_daily = global_profiles[PI_DAILY_PROFILE_ID]
            if _is_legacy_standard_pi_daily(existing_global_daily):
                global_fields.update(
                    _missing_pi_daily_leaves(existing_global_daily, starter_pi_daily)
                )
                migrated_global_pi_daily = _merged_legacy_pi_daily(
                    existing_global_daily, starter_pi_daily
                )
            elif not _is_standard_pi_daily_current(existing_global_daily, starter_pi_daily):
                global_daily_customized = True
                plan.skipped.append(
                    {
                        "target": "global",
                        "key": f"profiles.{PI_DAILY_PROFILE_ID}",
                        "reason": "custom_profile_preserved",
                    }
                )
        if PI_DAILY_PROFILE_ID in machine_profiles:
            existing_machine_daily = machine_profiles[PI_DAILY_PROFILE_ID]
            if not global_daily_customized and _is_legacy_standard_pi_daily(existing_machine_daily):
                machine_fields.update(
                    _missing_pi_daily_leaves(existing_machine_daily, starter_pi_daily)
                )
                migrated_machine_pi_daily = _merged_legacy_pi_daily(
                    existing_machine_daily, starter_pi_daily
                )
            elif not _is_standard_pi_daily_current(existing_machine_daily, starter_pi_daily):
                plan.skipped.append(
                    {
                        "target": "machine",
                        "key": f"profiles.{PI_DAILY_PROFILE_ID}",
                        "reason": "custom_profile_preserved",
                    }
                )
    settings = machine.hosts.get(host) if machine else None
    native_root = _native_root(host, settings, cwd, env)
    bound = loaded.profiles.get(selected) if loaded else None
    bound_instance = bound.instance_id if bound else None
    instance = options.instance or (
        "managed"
        if bound_instance or _path_stamp(native_root) is None or options.instance_name
        else "native"
    )
    if options.instance_name and (
        instance == "native" or not ID_RE.fullmatch(options.instance_name)
    ):
        raise InvalidInputError("invalid managed instance name", code="invalid_arguments")
    if instance == "native" and bound_instance is not None:
        raise ConflictOrDeniedError(
            "selected profile is already bound to an instance", code="setup_field_conflict"
        )
    home = Path(safeio.resolve_home_dir(env))
    data = Path(env.get("XDG_DATA_HOME") or home / ".local/share").absolute()
    instances = data / "sheba" / "instances" / host.value
    settings_by_host = machine.hosts if machine else {}
    process_cwd = os.getcwd()
    cwds = (cwd,) if os.path.abspath(cwd) == os.path.abspath(process_cwd) else (cwd, process_cwd)
    ambient_and_primary = [
        *(
            path
            for other in HostId
            for path in _native_root_variants(other, settings_by_host.get(other), cwds, env)
        ),
        *(
            Path(os.path.abspath(Path(base_cwd) / home / rel))
            for base_cwd in cwds
            for rel in (".pi", *_HOME_DEFAULTS.values())
        ),
        *_project_native_roots(cwds),
    ]
    configured_instances = [
        item for settings in settings_by_host.values() for item in settings.instances.values()
    ]
    public_roots = [
        (other_host, Path(root))
        for other_host, item in settings_by_host.items()
        for root in (item.public_codex_home, item.public_root_dir)
        if root
    ]
    config_roots = [
        global_snapshot.path,
        machine_snapshot.path,
        safeio.resolve_state_dir(env),
        resolve_bin_dir(env, loaded)[0],
    ]
    occupied = [
        *ambient_and_primary,
        *config_roots,
        *(path for _, path in public_roots),
        *(item.root_dir for item in configured_instances),
    ]
    root = native_root
    plan.fingerprint["instance"] = [instance, str(root), _path_stamp(root)]
    if instance == "managed":
        name = options.instance_name or bound_instance or "default"
        registered = settings.instances.get(name) if settings else None
        root = instances / name
        if registered is None:
            _new_root(plan, root, occupied, env)
            machine_fields[("hosts", host.value, "instances", name, "root_dir")] = str(root)
            machine_fields[("hosts", host.value, "instances", name, "visibility")] = "public"
        else:
            root = Path(registered.root_dir)
            if registered.visibility is not Visibility.PUBLIC:
                raise ConflictOrDeniedError(
                    "managed instance is private", code="bootstrap_instance_denied"
                )
            other_roots = [
                *ambient_and_primary,
                *config_roots,
                *(path for _, path in public_roots),
                *(item.root_dir for item in configured_instances if item is not registered),
            ]
            if _has_native_dir_part(root) or any(
                safeio.directories_overlap(root, other) for other in other_roots
            ):
                raise ConflictOrDeniedError(
                    "managed instance overlaps an active root", code="setup_root_conflict"
                )
            with safeio.open_publish_dir(root, check_mode=False):
                pass
        plan.fingerprint["instance"] = [instance, name, str(root), _path_stamp(root)]
        for profile_id in dict.fromkeys((f"{host}-clean", f"{host}-daily", selected)):
            materialize_profile(profile_id)
            key = ("profiles", profile_id, "instance_id")
            if profile_id == selected and bound_instance not in (None, name):
                raise ConflictOrDeniedError(
                    "selected profile is already bound to another instance",
                    code="setup_field_conflict",
                )
            machine_fields.setdefault(key, name)
    else:
        safeio.reject_secret_persisted_paths(native_root)
        if safeio.paths_overlap_projection_root((native_root,), env):
            raise InvalidInputError("native root overlaps a projection", code="unsafe_setup_target")
        if any(
            safeio.directories_overlap(native_root, item.root_dir) for item in configured_instances
        ):
            raise ConflictOrDeniedError(
                "native root overlaps a managed instance", code="setup_root_conflict"
            )
        with safeio.open_publish_dir(native_root, check_mode=False):
            pass

    if host is not HostId.PI:
        public_key = "codex_home" if host is HostId.CODEX else "root_dir"
        public_root = getattr(settings, f"public_{public_key}", None)
        if public_root is None:
            public_root = instances.parent / f"{host}-public"
            _new_root(plan, public_root, occupied, env)
            machine_fields[("hosts", host.value, "public", public_key)] = str(public_root)
        else:
            comparable = [
                *ambient_and_primary,
                *config_roots,
                *(
                    item.root_dir
                    for item in configured_instances
                    if (item.host, item.id) != (host, "public")
                ),
                *(path for other_host, path in public_roots if other_host != host),
            ]
            if instance == "managed":
                comparable.append(root)
            if _has_native_dir_part(Path(public_root)) or any(
                safeio.directories_overlap(public_root, other) for other in comparable
            ):
                raise ConflictOrDeniedError(
                    "existing public root overlaps an active root", code="setup_root_conflict"
                )
            with safeio.open_publish_dir(public_root, check_mode=False):
                pass
        plan.fingerprint["public_root"] = [str(public_root), _path_stamp(Path(public_root))]

    if options.model or options.guardrails:
        materialize_profile(selected)
        if instance == "managed":
            machine_fields.setdefault(("profiles", selected, "instance_id"), name)
    if options.model:
        _public_model(loaded, starter, options.model, host, machine_fields)
        key = ("profiles", selected, "default_model")
        if machine_fields.setdefault(key, options.model) != options.model:
            raise ConflictOrDeniedError(
                "profile already selects a model", code="setup_field_conflict"
            )
    if options.guardrails:
        key = ("profiles", selected, "pi", "guardrails")
        existing_pi_dict = machine_fields.get(key[:-1])
        explicit_false = machine_fields.get(key) is False or (
            isinstance(existing_pi_dict, dict) and existing_pi_dict.get("guardrails") is False
        )
        if explicit_false:
            raise ConflictOrDeniedError("profile disables Guardrails", code="setup_field_conflict")
        if selected == PI_DAILY_PROFILE_ID and existing_pi_dict == {}:
            _set_leaf_field(
                machine_fields,
                ("profiles", selected, "pi", "resource_loading"),
                "additive",
            )
        _set_leaf_field(machine_fields, key, True)

    _prune_empty_ancestors(global_fields)
    _prune_empty_ancestors(machine_fields)
    merged = plan.configure(global_fields, machine_fields)
    state_dir = Path(os.path.abspath(safeio.resolve_state_dir(env)))
    bin_dir = Path(resolve_bin_dir(env, merged)[0])
    active_roots = [
        *ambient_and_primary,
        *(item.root_dir for item in configured_instances),
        *(path for _, path in public_roots),
        root,
    ]
    if host is not HostId.PI:
        active_roots.append(Path(public_root))
    if _has_native_dir_part(state_dir) or any(
        safeio.directories_overlap(state_dir, other) for other in active_roots
    ):
        raise ConflictOrDeniedError(
            "state directory overlaps an active root", code="setup_root_conflict"
        )
    if _has_native_dir_part(bin_dir) or any(
        safeio.directories_overlap(bin_dir, other)
        for other in (*active_roots, state_dir, global_snapshot.path, machine_snapshot.path)
    ):
        raise ConflictOrDeniedError(
            "launcher export directory overlaps an active root", code="setup_root_conflict"
        )
    shim_fingerprint = {}
    shims = _export_configured_shims(merged, env, dry_run=True, fingerprint=shim_fingerprint)
    plan.fingerprint["shims"] = shim_fingerprint
    plan.writes.sort(key=lambda write: {"global": 0, "machine": 1, "instance": 2}[write.target])
    for entry in shims.entries:
        if entry["action"] != "unchanged":
            plan.changes.append(
                {
                    "target": "shim",
                    "action": entry["action"],
                    "key": redact_launcher_label(entry["name"]),
                }
            )
    if shim_fingerprint["manifest"] != shim_fingerprint["planned_manifest"] or any(
        entry["action"] != "unchanged" for entry in shims.entries
    ):
        plan.publish = lambda residuals: _export_configured_shims(
            merged, env, state_locked=True, expected=shim_fingerprint, residuals=residuals
        )
        if not plan.changes:
            plan.changes.append({"target": "shim", "action": "update", "key": "manifest"})
    selected_profile = merged.profiles[selected]
    guardrails = selected_profile.pi and selected_profile.pi.guardrails
    selection = merge_preferences(merged, host, cli_profile=selected)
    model = merged.models.get(selection.model_id)
    route = merged.providers[model.provider] if model else None
    missing_binding = route is not None and route.auth_kind == "api-key" and route.env_var is None
    missing_credential = None
    if (
        route
        and route.env_var
        and not safeio.is_host_env_value_usable(host, env.get(route.env_var))
    ):
        missing_credential = safeio.redact_env_var_name(route.env_var)
    standalone_blocker = acp_blocker = None
    if host is HostId.AGY:
        resolution = resolve_effective(
            merged,
            effective_cwd=cwd,
            env=env,
            host=host,
            cli_profile=selected,
            raise_on_denied=False,
        )
        try:
            _validate_standalone_plugins(merged, resolution)
        except ConflictOrDeniedError as exc:
            standalone_blocker = exc.code
        if standalone_blocker is None and (
            root != Path(os.path.abspath(Path(cwd) / home / ".gemini"))
            or any(item and item.visibility is not Visibility.PUBLIC for item in (model, route))
        ):
            standalone_blocker = "agy_standalone_isolation_unverified"
        acp = resolve_effective(
            merged,
            effective_cwd=cwd,
            env=env,
            host=host,
            cli_profile=selected,
            subcommand="acp",
            reused_daemon_public_only=True,
            raise_on_denied=False,
        )
        try:
            _validate_acp_plugin_projection(acp)
        except ConflictOrDeniedError as exc:
            acp_blocker = exc.code
    daemon_candidate = not (missing_binding or missing_credential) and (
        host is not HostId.AGY
        or (standalone_blocker is None and acp_blocker is None and selection.model_id is None)
    )
    plan.details.update(
        pin=version,
        profile=redact_identifier(selected),
        instance=instance,
        instance_root=redact_path(str(root)),
        instance_visibility="public" if instance == "managed" else None,
        guardrails_status="unverified" if guardrails else "disabled",
        entry_readiness={
            "standalone": "unverified" if standalone_blocker or missing_binding else "configured",
            "standalone_blocker": standalone_blocker
            or ("missing_env_var_binding" if missing_binding else None),
            "t3": "unverified",
            "t3_blocker": acp_blocker or ("missing_env_var_binding" if missing_binding else None),
        },
        entries=[
            {
                **entry,
                "name": redact_launcher_label(entry["name"]),
                "profile": redact_identifier(entry["profile"]) if entry["profile"] else None,
                "path": redact_path(entry["path"]),
            }
            for entry in shims.entries
            if entry["host"] == host
        ],
        credential_required=missing_credential,
        check_command=join(["sheba", "check", "--host", host, "--json"]),
        t3_candidate=next(
            (redact_path(entry["path"]) for entry in shims.entries if entry["profile"] == selected),
            None,
        )
        if daemon_candidate
        else None,
    )
    if host is HostId.PI and selected_profile.name == PI_DAILY_PROFILE_ID:
        pi_cfg = selected_profile.pi
        plan.details["pi_daily"] = {
            "resource_loading": (
                pi_cfg.resource_loading.value if pi_cfg is not None else "additive"
            ),
            "tools_add": list(pi_cfg.tools_add) if pi_cfg is not None else [],
            "skills": [
                skill_id
                for skill_id in selected_profile.skills
                if skill_id in PI_DAILY_SKILL_IDS_SET
            ],
            "prompt_templates": list(pi_cfg.prompt_templates) if pi_cfg is not None else [],
            "engineering_rules": bool(pi_cfg and pi_cfg.engineering_rules),
            "footer": bool(pi_cfg and pi_cfg.footer),
            "footer_nerd_font": bool(pi_cfg and pi_cfg.footer_nerd_font),
            "guardrails_requested": bool(pi_cfg and pi_cfg.guardrails),
            "guardrails_materialization": "not_checked",
            "guardrails_qualification": CapabilityState.UNVERIFIED.value,
        }
    if missing_binding:
        plan.next_action = "Bind the provider's env_var in Machine config before launching."
    elif missing_credential:
        plan.next_action = f"Set {missing_credential} before launching."
    else:
        plan.next_action = f"Run `{join(['sheba', 'check', '--host', host, '--json'])}`."
    return plan
