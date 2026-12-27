"""Load the first-party standard starter assets from the installed distribution."""

from __future__ import annotations

import stat
import tomllib
from dataclasses import dataclass, replace
from pathlib import Path

from sheba.config import _assemble_loaded_config, _parse_global, _parse_machine
from sheba.hosts._pi_catalog import bundled_model_details
from sheba.pi_daily import (
    PI_DAILY_PROMPT_TEMPLATES_ORDER,
    PI_DAILY_SKILL_IDS,
    PI_DAILY_TOOLS_ORDER,
)
from sheba.resources import _is_editable_sheba_checkout
from sheba.safeio import safe_read_bytes
from sheba.types import (
    GlobalConfig,
    HostId,
    MachineConfig,
    PiResourceLoading,
    ShebaError,
    StateIOError,
    Visibility,
)

STANDARD_RECOMMENDATIONS = {"main": "pi-sonnet", "fast": "pi-haiku", "deep": "pi-opus"}

_STANDARD_PROFILES = {
    f"{host}-{flavor}": host
    for host in (HostId.PI, HostId.CODEX, HostId.AGY)
    for flavor in ("clean", "daily")
}
_STANDARD_PROVIDERS = {
    "pi-sonnet": "anthropic",
    "pi-haiku": "anthropic",
    "pi-opus": "anthropic",
    "pi-deepseek-pro": "deepseek",
    "pi-deepseek-flash": "deepseek",
}


@dataclass(frozen=True)
class StarterKit:
    global_bytes: bytes
    catalog_bytes: bytes
    private_gateway_bytes: bytes
    global_config: GlobalConfig
    catalog: MachineConfig


def _starter_root() -> Path:
    package = Path(__file__).resolve().parent
    installed = package / "_bundled_starters"
    try:
        installed.lstat()
    except FileNotFoundError:
        if package.parts[-2:] == ("src", "sheba"):
            checkout = package.parents[1]
            try:
                if stat.S_ISREG(
                    (checkout / "pyproject.toml").lstat().st_mode
                ) and _is_editable_sheba_checkout(checkout):
                    return checkout / "starters" / "standard-v1"
            except FileNotFoundError:
                pass
    return installed / "standard-v1"


def load_standard_starter() -> StarterKit:
    try:
        root = _starter_root()
        global_bytes, _ = safe_read_bytes(root, "global/config.toml")
        catalog_bytes, _ = safe_read_bytes(root, "catalog.toml")
        example_bytes, _ = safe_read_bytes(root, "examples/private-gateway.toml")
        global_data = tomllib.loads(global_bytes.decode())
        catalog_data = tomllib.loads(catalog_bytes.decode())
        config = _parse_global(global_data)
        catalog = _parse_machine(catalog_data)
        example = _parse_machine(tomllib.loads(example_bytes.decode()))
        if (
            {name: profile.host for name, profile in config.profiles.items()} != _STANDARD_PROFILES
            or config.model_templates.keys() != _STANDARD_PROVIDERS.keys()
            or catalog.providers.keys() != set(_STANDARD_PROVIDERS.values())
            or catalog.models.keys() != _STANDARD_PROVIDERS.keys()
            or example.providers.keys() != {"example-gateway"}
            or example.models.keys() != {"example-private"}
        ):
            raise StateIOError("invalid starter catalog structure")
        pi_clean = config.profiles["pi-clean"]
        pi_daily = config.profiles["pi-daily"]
        if pi_clean.skills or pi_clean.pi is not None:
            raise StateIOError("invalid starter pi-clean profile")
        if (
            pi_daily.skills != PI_DAILY_SKILL_IDS
            or pi_daily.pi is None
            or pi_daily.pi.resource_loading is not PiResourceLoading.ADDITIVE
            or pi_daily.pi.tools_add != PI_DAILY_TOOLS_ORDER
            or pi_daily.pi.engineering_rules is not True
            or pi_daily.pi.prompt_templates != PI_DAILY_PROMPT_TEMPLATES_ORDER
            or pi_daily.pi.footer is not True
            or pi_daily.pi.footer_nerd_font is not False
            or pi_daily.pi.guardrails is not False
        ):
            raise StateIOError("invalid starter pi-daily profile")
        if any(
            route.visibility is not Visibility.PUBLIC
            or route.auth_kind != "api-key"
            or not route.env_var
            or not route.base_url
            or route.hosts != (HostId.PI,)
            for route in catalog.providers.values()
        ):
            raise StateIOError("invalid starter provider")
        merged = _assemble_loaded_config(
            global_config=config,
            machine=catalog,
            project=None,
            global_data=global_data,
            machine_data=catalog_data,
            global_path=None,
            machine_path=None,
            project_path=None,
            validate_references=True,
        )
        assert merged is not None
        catalog = replace(catalog, models={name: merged.models[name] for name in catalog.models})
        for name, provider_id in _STANDARD_PROVIDERS.items():
            model = catalog.models[name]
            if (
                model.provider != provider_id
                or model.template != name
                or model.remote_id not in {row[0] for row in bundled_model_details(provider_id)}
                or model.visibility is not Visibility.PUBLIC
                or model.hosts != (HostId.PI,)
            ):
                raise StateIOError("invalid starter model reference")
        gateway = example.providers["example-gateway"]
        private = example.models["example-private"]
        if (
            private.provider != gateway.id
            or not private.remote_id
            or private.visibility is not Visibility.GRANTED_PROJECTS
            or private.hosts != (HostId.PI,)
            or gateway.visibility is not Visibility.GRANTED_PROJECTS
            or gateway.hosts != (HostId.PI,)
            or gateway.protocol != "openai-compatible"
            or gateway.auth_kind != "api-key"
            or not gateway.env_var
            or not gateway.allowed_origins
        ):
            raise StateIOError("invalid private gateway example")
    except (OSError, ValueError, ShebaError, RecursionError):
        raise StateIOError(
            "standard starter assets could not be loaded", code="starter_unverified"
        ) from None
    return StarterKit(global_bytes, catalog_bytes, example_bytes, config, catalog)
