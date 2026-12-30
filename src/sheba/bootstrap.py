"""Build the Day-0 setup plan without touching native credentials or project files."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tomllib
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from shlex import join

from sheba import safeio
from sheba.config import _has_link, merge_preferences
from sheba.hosts import get_adapter
from sheba.hosts.agy import _validate_acp_plugin_projection, _validate_standalone_plugins
from sheba.hosts.import_config import _HOME_DEFAULTS, _ROOT_FIELDS, _expand_home
from sheba.pi_daily import PI_DAILY_PROFILE_ID, PI_DAILY_SKILL_IDS_SET
from sheba.pi_daily_store import guard_store_destination
from sheba.pi_guardrails import (
    PI_GUARDRAILS_IMPORT_KEY,
    PI_GUARDRAILS_MANIFEST_ID,
    PI_GUARDRAILS_SOURCE_TREE_SHA256,
    PI_GUARDRAILS_TREE_SHA256,
    GuardrailsError,
    check_guardrails_policy_overrides,
    check_guardrails_shadow_node_modules,
    default_guardrails_source_dir,
    guardrails_evidence_state,
    guardrails_sealed_root,
    publish_guardrails_tree_locked,
    read_and_verify_guardrails_source,
    rollback_guardrails_preparation,
    validate_guardrails_source_arg,
    verify_guardrails_host_target,
    verify_sealed_guardrails_tree,
)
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
    ExitCode,
    HostId,
    HostUnavailableError,
    InvalidInputError,
    LoadedConfig,
    MissingBindingError,
    Surface,
    SurfaceContext,
    Visibility,
)

_PINS = {HostId.PI: "1.10.0", HostId.CODEX: "0.179.0", HostId.AGY: "1.6.2"}
_INITIAL_FILES = {
    HostId.PI: ("settings.json", b"{}\n"),
    HostId.CODEX: ("config.toml", b""),
    HostId.AGY: ("antigravity-cli/settings.json", b"{}\n"),
}
_PI_THEME_IDS = {
    "lytmode": "sheba-lytmode",
    "mocha": "catppuccin-mocha",
    "tide": "sheba-tide",
    "system": None,
}


@dataclass(frozen=True)
class BootstrapOptions:
    host: HostId | None = None
    profile: str | None = None
    instance: str | None = None
    instance_name: str | None = None
    model: str | None = None
    guardrails: bool = False
    guardrails_source: str | None = None
    dry_run: bool = False
    theme: str | None = None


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


def _managed_instances_dir(host: HostId, home: Path, env: dict[str, str]) -> Path:
    data = Path(env.get("XDG_DATA_HOME") or home / ".local/share").absolute()
    return data / "sheba" / "instances" / host.value


def _new_root(
    plan: SetupPlan,
    root: Path,
    occupied: list[Path],
    env: dict[str, str],
    *,
    pi_daily_startup: bool = False,
    pi_theme_id: str | None = None,
) -> None:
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
    plan.directories.append(root)
    if pi_daily_startup:
        settings = {"quietStartup": "header"}
        if pi_theme_id is not None:
            from sheba.pi_themes import load_pi_theme_files

            files = load_pi_theme_files(pi_theme_id)
            theme_files = []
            plan.directories.append(root / "themes")
            for name in sorted(files, key=lambda name: (name != f"{pi_theme_id}.json", name)):
                path = Path("themes") / name
                raw = files[name]
                plan.writes.append(Write("instance", Snapshot(root / path, None, None), raw))
                theme_files.append(
                    {"path": path.as_posix(), "sha256": hashlib.sha256(raw).hexdigest()}
                )
            initial_theme = {"name": pi_theme_id, "files": theme_files}
            plan.details["initial_theme"] = initial_theme
            plan.fingerprint["initial_theme"] = initial_theme
            settings["theme"] = f"system/{pi_theme_id}"
        content = (json.dumps(settings, indent=2) + "\n").encode()
        initial_settings = {
            "scope": "new_managed_instance",
            "path": relpath,
            "values": settings,
        }
        plan.details["initial_settings"] = initial_settings
        plan.fingerprint["initial_settings"] = initial_settings
    initial = root / relpath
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


def _standard_pi_daily_layers(snapshots: tuple[Snapshot, Snapshot]) -> bool:
    starter = load_standard_starter()
    starter_daily = tomllib.loads(starter.global_bytes.decode())["profiles"][PI_DAILY_PROFILE_ID]
    for snapshot in snapshots:
        table = tomllib.loads(decode_host_toml_bytes(snapshot.raw or b"")).get("profiles", {})
        if PI_DAILY_PROFILE_ID in table:
            daily = table[PI_DAILY_PROFILE_ID]
            if not (
                _is_legacy_standard_pi_daily(daily)
                or _is_standard_pi_daily_current(daily, starter_daily)
            ):
                return False
    return True


def choose_bootstrap_options(
    cwd: str, env: dict[str, str], options: BootstrapOptions, ask: Callable[[str], str]
) -> BootstrapOptions:
    """Offer defaults when an operator has requested an interactive setup."""
    loaded, global_snapshot, machine_snapshot = _load_layers(env, cwd=cwd)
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
    selected = (
        default_profile if profile == options.profile else _bootstrap_profile(loaded, host, profile)
    )
    guardrails = options.guardrails or (
        host is HostId.PI
        and selected in ("daily", PI_DAILY_PROFILE_ID)
        and ask(
            "Enable offline Guardrails 0.24.2 for Pi Daily terminal-tui launches? "
            "(Adds startup overhead; excluded on RPC/headless) [y/N] "
        ).lower()
        in {"y", "yes"}
    )
    if options.guardrails_source is not None and (
        not guardrails or host is not HostId.PI or selected not in ("daily", PI_DAILY_PROFILE_ID)
    ):
        raise InvalidInputError(
            "--guardrails-source requires --with-guardrails on the Pi daily profile",
            code="invalid_arguments",
        )
    theme = options.theme
    if (
        theme is None
        and host is HostId.PI
        and selected == PI_DAILY_PROFILE_ID
        and instance == "managed"
    ):
        bound = loaded.profiles.get(selected) if loaded else None
        bound_instance = bound.instance_id if bound else None
        name = options.instance_name or bound_instance or "default"
        home = Path(safeio.resolve_home_dir(env))
        candidate = _managed_instances_dir(host, home, env) / name
        if (
            bound_instance in (None, name)
            and (settings is None or name not in settings.instances)
            and _path_stamp(candidate) is None
            and (bound is None or _standard_pi_daily_layers((global_snapshot, machine_snapshot)))
        ):
            theme = (
                ask("Dark terminal theme (lytmode recommended, mocha, tide, system) [system]: ")
                or None
            )
    return replace(
        options,
        host=host,
        instance=instance,
        profile=profile,
        model=model,
        guardrails=guardrails,
        theme=theme,
    )


def build_bootstrap_plan(cwd: str, env: dict[str, str], options: BootstrapOptions) -> SetupPlan:
    loaded, global_snapshot, machine_snapshot = _load_layers(env, cwd=cwd)
    machine = loaded.machine_config if loaded else None
    host = options.host or merge_preferences(loaded, validate_references=False).host
    if host not in SUPPORTED_HOSTS:
        host = HostId.PI
    selected = _bootstrap_profile(loaded, host, options.profile)
    bound = loaded.profiles.get(selected) if loaded else None
    settings = machine.hosts.get(host) if machine else None
    native_root = _native_root(host, settings, cwd, env)
    bound_instance = bound.instance_id if bound else None
    instance = options.instance or (
        "managed"
        if bound_instance or _path_stamp(native_root) is None or options.instance_name
        else "native"
    )
    theme = options.theme
    if theme is not None and (
        theme not in _PI_THEME_IDS
        or host is not HostId.PI
        or selected != PI_DAILY_PROFILE_ID
        or instance != "managed"
    ):
        raise InvalidInputError(
            "--theme requires a supported theme and the managed Pi daily profile",
            code="invalid_arguments",
        )
    if options.guardrails and (host is not HostId.PI or selected not in ("daily", "pi-daily")):
        raise InvalidInputError(
            "guardrails requires the Pi daily profile", code="invalid_arguments"
        )
    explicit_guardrails_source: Path | None = None
    if options.guardrails_source is not None:
        if not options.guardrails or host is not HostId.PI or selected not in ("daily", "pi-daily"):
            raise InvalidInputError(
                "--guardrails-source requires --with-guardrails on the Pi daily profile",
                code="invalid_arguments",
            )
        explicit_guardrails_source = validate_guardrails_source_arg(options.guardrails_source)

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
    if theme is not None:
        plan.fingerprint["theme_choice"] = theme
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
    guardrails_reimport = (
        host is HostId.PI
        and selected == PI_DAILY_PROFILE_ID
        and options.guardrails
        and bound is not None
        and bound.pi is not None
        and bound.pi.guardrails
    )
    managed_guardrails_reimport = guardrails_reimport and instance == "managed"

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
            if section == "profiles" and (
                name in global_profiles or (managed_guardrails_reimport and name != selected)
            ):
                continue
            global_fields.update(_flatten_leaf_fields((section, name), item))
    machine_fields: dict[tuple[str, ...], object] = {
        ("schema_version",): 1,
        ("hosts", host.value, "binary"): binary,
    }
    preserve_default = guardrails_reimport and _bootstrap_profile(loaded, host, None) != selected
    if preserve_default:
        plan.skipped.append(
            {
                "target": "machine",
                "key": "defaults.profiles.pi",
                "reason": "existing_default_preserved",
            }
        )
    else:
        machine_fields[("defaults", "profiles", host.value)] = selected
    pi_daily_customized = False
    if host is HostId.PI:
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
                pi_daily_customized = True
                plan.skipped.append(
                    {
                        "target": "global",
                        "key": f"profiles.{PI_DAILY_PROFILE_ID}",
                        "reason": "custom_profile_preserved",
                    }
                )
        if PI_DAILY_PROFILE_ID in machine_profiles:
            existing_machine_daily = machine_profiles[PI_DAILY_PROFILE_ID]
            if not pi_daily_customized and _is_legacy_standard_pi_daily(existing_machine_daily):
                machine_fields.update(
                    _missing_pi_daily_leaves(existing_machine_daily, starter_pi_daily)
                )
                migrated_machine_pi_daily = _merged_legacy_pi_daily(
                    existing_machine_daily, starter_pi_daily
                )
            elif not _is_standard_pi_daily_current(existing_machine_daily, starter_pi_daily):
                pi_daily_customized = True
                plan.skipped.append(
                    {
                        "target": "machine",
                        "key": f"profiles.{PI_DAILY_PROFILE_ID}",
                        "reason": "custom_profile_preserved",
                    }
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
    instances = _managed_instances_dir(host, home, env)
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
        theme_id = None
        if theme is not None:
            if registered is not None or pi_daily_customized:
                plan.skipped.append(
                    {
                        "target": "instance",
                        "key": "theme",
                        "reason": (
                            "existing_instance_preserved"
                            if registered is not None
                            else "custom_profile_preserved"
                        ),
                    }
                )
            else:
                theme_id = _PI_THEME_IDS[theme]
        root = instances / name
        if registered is None:
            _new_root(
                plan,
                root,
                occupied,
                env,
                pi_daily_startup=(
                    host is HostId.PI
                    and selected == PI_DAILY_PROFILE_ID
                    and not pi_daily_customized
                ),
                pi_theme_id=theme_id,
            )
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
        profile_ids = (
            (selected,)
            if managed_guardrails_reimport
            else (f"{host}-clean", f"{host}-daily", selected)
        )
        for profile_id in dict.fromkeys(profile_ids):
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
    guardrails_materialization = "not_checked"
    guardrails_qualification = CapabilityState.UNVERIFIED.value
    guardrails_status = "disabled"
    guardrails_next_action: str | None = None
    guardrails_blocked_code: str | None = None
    guardrails_blocked_exit = ExitCode.CONFLICT_OR_DENIED
    if host is HostId.PI and selected_profile.name == PI_DAILY_PROFILE_ID:
        if options.guardrails:
            from sheba.hosts.pi import (
                _check_pi_endpoint_lock,
                _native_model_catalogs,
                _native_model_selections,
                _native_route_bindings,
                _observe_binary,
                _plan_pi_assistant,
                _possible_external_pi_auth,
            )
            from sheba.pi_daily import PI_DAILY_LAUNCHER_POLICY_REVISION

            denied_for_guardrails = _denied_machine_instance_roots(
                merged.machine_config, authorized_instance=None
            )
            cache_state: str = "missing"
            cache_target = guardrails_sealed_root(state_dir)
            try:
                guard_store_destination(
                    state_dir,
                    config=merged,
                    env=env,
                    denied_roots=denied_for_guardrails,
                    shim_dir=bin_dir,
                )
                cache_state = verify_sealed_guardrails_tree(state_dir)
            except ConflictOrDeniedError as exc:
                cache_state = "invalid"
                guardrails_materialization = "invalid"
                guardrails_blocked_code = "tree_invalid"
                guardrails_next_action = (
                    "Check the Daily store location for overlap with a protected directory."
                    if exc.code == "pi_daily_store_overlap"
                    else "Check the Guardrails store path, permissions and sealed files before "
                    "retrying with the restored original Guardrails 0.24.2 source directory."
                )
            source_to_import: Path | None = None
            source_identity: tuple[int, ...] | None = None
            if guardrails_blocked_code is None and (
                explicit_guardrails_source is not None or cache_state == "missing"
            ):
                candidate_source = explicit_guardrails_source or default_guardrails_source_dir(env)
                if candidate_source is None or (
                    explicit_guardrails_source is None and not candidate_source.exists()
                ):
                    guardrails_materialization = "missing"
                    guardrails_blocked_code = "source_missing"
                    guardrails_next_action = (
                        "Run `sheba bootstrap pi --profile daily --with-guardrails "
                        "--guardrails-source <DIR>` "
                        "with the restored original Guardrails 0.24.2 source directory."
                    )
                else:
                    try:
                        read_and_verify_guardrails_source(
                            candidate_source,
                            excluded=(state_dir,),
                            denied_roots=denied_for_guardrails,
                        )
                        source_identity = _path_stamp(candidate_source)
                    except GuardrailsError as exc:
                        guardrails_materialization = (
                            "verified" if cache_state == "verified" else "invalid"
                        )
                        guardrails_blocked_code = exc.detail
                        guardrails_next_action = exc.hint or (
                            "Supply the restored original Guardrails 0.24.2 source directory."
                        )
                    else:
                        if cache_state == "missing":
                            source_to_import = candidate_source
            if guardrails_blocked_code is None:
                guardrails_materialization = cache_state
                try:
                    check_guardrails_shadow_node_modules(state_dir)
                except GuardrailsError as exc:
                    if cache_state == "verified":
                        guardrails_materialization = "invalid"
                    guardrails_blocked_code = exc.detail
                    guardrails_next_action = exc.hint
            if guardrails_blocked_code is None:
                try:
                    verify_guardrails_host_target(binary, denied_roots=denied_for_guardrails)
                except GuardrailsError as exc:
                    guardrails_blocked_code = exc.detail
                    guardrails_next_action = (
                        "Install the pinned standalone Pi 1.10.0 distribution before enabling "
                        "Guardrails."
                    )
            if guardrails_blocked_code is None:
                try:
                    check_guardrails_policy_overrides(cwd, root)
                except GuardrailsError as exc:
                    guardrails_blocked_code = exc.detail
                    guardrails_next_action = (
                        "Remove guardrails.json override files or omit --with-guardrails."
                    )
            tui_context = SurfaceContext(
                HostId.PI, Surface.TERMINAL_TUI, "standalone", False, True, True
            )
            tui_parsed = adapter.parse_args([], cwd)
            try:
                tui_resolution = resolve_effective(
                    merged,
                    effective_cwd=cwd,
                    env=env,
                    host=HostId.PI,
                    cli_profile=selected,
                    surface_context=tui_context,
                    enforce_required_env_vars=False,
                    raise_on_denied=True,
                )
                # Guardrails enables extensions, which invalidate an endpoint lock.
                _check_pi_endpoint_lock(tui_resolution, (), env, has_active_extensions=True)
                home_dir = env.get("HOME") or os.path.expanduser("~")
                tui_plan = _plan_pi_assistant(
                    tui_parsed,
                    tui_resolution,
                    merged,
                    str(root),
                    home_dir,
                    env,
                    denied_roots=denied_for_guardrails,
                    for_readiness=True,
                    public_only=False,
                    real_binary=binary,
                )
                _, _, _, gen_at = _observe_binary(cwd, env, merged.machine_config)
                catalogs = _native_model_catalogs(cwd, str(root), generated_at=gen_at)
                defaults, selections = _native_model_selections(
                    merged,
                    tui_plan.endpoint_candidates,
                    catalogs,
                    env,
                    groups=tui_plan.groups,
                    inherit_defaults=tui_resolution.model is None,
                    possible_external_auth=_possible_external_pi_auth(env, cwd, home_dir),
                    static_registry_verified=False,
                    builtin_auth_verified=False,
                    has_active_extensions=True,
                )
                tui_bindings = list(
                    _native_route_bindings(merged, tui_resolution, defaults, selections)
                )
                for eff, model_ids in tui_bindings:
                    _check_pi_endpoint_lock(
                        eff,
                        catalogs,
                        env,
                        inherited_model=model_ids is None,
                        scoped_models=model_ids or (),
                        has_active_extensions=True,
                    )
                if guardrails_blocked_code is None:
                    # Re-evaluate extension conflict & codemode selection on the merged plan.
                    merged_gs = tui_plan.pi_plan.guardrails_state if tui_plan.pi_plan else None
                    if (
                        tui_plan.guardrails_error is not None
                        and tui_plan.guardrails_error.detail
                        not in ("source_missing", "evidence_missing")
                    ):
                        guardrails_blocked_code = tui_plan.guardrails_error.detail
                        guardrails_next_action = (
                            tui_plan.guardrails_error.hint
                            or "Resolve the Pi Guardrails conflict and re-run bootstrap."
                        )
                    else:
                        merged_codemode = tui_plan.guardrails_codemode_enabled
                        merged_footer = bool(
                            tui_plan.pi_plan is not None and tui_plan.pi_plan.footer_planned
                        )
                        ev_state = (
                            CapabilityState.UNVERIFIED
                            if merged_codemode is None
                            else guardrails_evidence_state(
                                footer_enabled=merged_footer,
                                codemode_enabled=merged_codemode,
                                surface=Surface.TERMINAL_TUI,
                            )
                        )
                        if ev_state is not CapabilityState.PASSED:
                            guardrails_blocked_code = "evidence_missing"
                            guardrails_qualification = ev_state.value
                            guardrails_next_action = (
                                "No passing L2 evidence matches this Pi Guardrails launch "
                                "combination."
                            )
                        else:
                            guardrails_qualification = CapabilityState.PASSED.value
                            if merged_gs is not None and merged_gs.materialization == "missing":
                                guardrails_materialization = "missing"
                            elif cache_state == "verified":
                                guardrails_materialization = "verified"
            except InvalidInputError as exc:
                if exc.code == "endpoint_lock_violation":
                    guardrails_blocked_code = "endpoint_lock_violation"
                    guardrails_blocked_exit = ExitCode.INVALID_INPUT_OR_SECURITY
                    guardrails_next_action = (
                        "Endpoint lock conflicts with Guardrails. Use `--profile clean` "
                        "with `--no-extensions` or omit --with-guardrails."
                    )
                elif guardrails_blocked_code is None:
                    guardrails_blocked_code = "extension_conflict"
                    guardrails_next_action = "Resolve the Pi configuration conflict first."
            except (ConflictOrDeniedError, MissingBindingError, HostUnavailableError) as exc:
                if guardrails_blocked_code is None:
                    guardrails_blocked_code = (
                        exc.detail if isinstance(exc, GuardrailsError) else "extension_conflict"
                    )
                    guardrails_next_action = "Resolve the Pi Guardrails conflict and retry."

            plan.fingerprint["guardrails"] = {
                "manifest_id": PI_GUARDRAILS_MANIFEST_ID,
                "source_tree_digest": PI_GUARDRAILS_SOURCE_TREE_SHA256,
                "tree_digest": PI_GUARDRAILS_TREE_SHA256,
                "policy_revision": PI_DAILY_LAUNCHER_POLICY_REVISION,
                "source_identity": source_identity,
                "target_exists": cache_state != "missing",
                "target_identity": None if cache_state == "invalid" else _path_stamp(cache_target),
            }
            if guardrails_blocked_code is not None:
                plan.blockers.append(guardrails_blocked_code)
                plan.exit_code = guardrails_blocked_exit
                plan.writes.clear()
                plan.directories.clear()
                plan.changes.clear()
                for detail in ("initial_settings", "initial_theme"):
                    plan.details.pop(detail, None)
                    plan.fingerprint.pop(detail, None)
                plan.publish = None
                plan.prepare_locked = None
                standalone_blocker = guardrails_blocked_code
                daemon_candidate = False
                guardrails_status = "unverified"
            elif source_to_import is not None:
                guardrails_materialization = "missing"
                guardrails_status = "unverified"
                plan.changes.append(
                    {"target": "pi_daily", "action": "import", "key": PI_GUARDRAILS_IMPORT_KEY}
                )
                import_source = source_to_import

                def _record_guardrails_preparation(
                    target: Path, parent_identity: tuple[int, int], stage_identity: tuple[int, int]
                ) -> None:
                    plan.record_preparation(
                        partial(
                            rollback_guardrails_preparation, target, parent_identity, stage_identity
                        )
                    )

                def _import_guardrails_locked() -> None:
                    publish_guardrails_tree_locked(
                        state_dir,
                        source=import_source,
                        config=merged,
                        env=env,
                        denied_roots=denied_for_guardrails,
                        shim_dir=bin_dir,
                        on_staged=_record_guardrails_preparation,
                    )
                    if verify_sealed_guardrails_tree(state_dir) != "verified":
                        raise GuardrailsError(
                            "Guardrails sealed cache verification failed after import",
                            detail="tree_invalid",
                        )
                    plan.details["guardrails_status"] = "qualified"
                    pi_daily_details = plan.details.get("pi_daily")
                    if isinstance(pi_daily_details, dict):
                        pi_daily_details["guardrails_materialization"] = "verified"
                        pi_daily_details["guardrails_qualification"] = CapabilityState.PASSED.value

                plan.prepare_locked = _import_guardrails_locked
            else:
                guardrails_materialization = "verified"
                guardrails_status = "qualified"
        elif guardrails:
            guardrails_status = "unverified"
            guardrails_next_action = (
                "Run `sheba check --host pi --profile daily --surface terminal-tui` "
                "to verify Guardrails for this launch."
            )
        else:
            guardrails_status = "disabled"
    else:
        guardrails_status = "unverified" if guardrails else "disabled"

    check_args = ["sheba", "check", "--host", host]
    if preserve_default:
        check_args.extend(("--profile", "daily", "--surface", "terminal-tui"))
    check_command = join([*check_args, "--json"])
    plan.details.update(
        pin=version,
        profile=redact_identifier(selected),
        instance=instance,
        instance_root=redact_path(str(root)),
        instance_visibility="public" if instance == "managed" else None,
        guardrails_status=guardrails_status,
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
            and (guardrails_blocked_code is None or entry["action"] == "unchanged")
        ],
        credential_required=missing_credential,
        check_command=check_command,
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
            "guardrails_materialization": guardrails_materialization,
            "guardrails_qualification": guardrails_qualification,
        }
    if guardrails_next_action is not None:
        plan.next_action = guardrails_next_action
    elif missing_binding:
        plan.next_action = "Bind the provider's env_var in Machine config before launching."
    elif missing_credential:
        plan.next_action = f"Set {missing_credential} before launching."
    else:
        plan.next_action = f"Run `{check_command}`."
    return plan
