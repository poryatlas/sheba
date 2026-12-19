"""Inert launch decisions shared by preview, commit and the last check before exec."""

import os
from dataclasses import replace

from sheba.hosts import get_adapter
from sheba.shims import _plan_launch, _verify_launch_environment
from sheba.types import (
    HostId,
    InvalidInputError,
    LoadedConfig,
    MissingBindingError,
    ProfileConfig,
    SourceLayer,
)


def with_profile(
    config: LoadedConfig | None, host: HostId, name: str | None, instance: str
) -> LoadedConfig:
    if config is None or (host, instance) not in config.instances:
        raise MissingBindingError("missing preset instance", code="missing_instance")
    if (
        not name
        or name in config.profiles
        or any(p.shim_name == name for p in config.profiles.values())
    ):
        raise InvalidInputError("preset name is already configured", code="shim_name_collision")
    profile = ProfileConfig(
        name, host, name, instance_id=instance, source_layer=SourceLayer.MACHINE
    )
    return replace(config, profiles=config.profiles | {name: profile})


def resolve_launch(name: str, instance: str, args: list[str], env: dict[str, str], cwd: str):
    """Resolve only the dedicated Pi terminal. No projections, probes or writes."""
    if name != "pi-lite":
        raise InvalidInputError("unsupported preset terminal")
    adapter = get_adapter(HostId.PI)
    parsed = adapter.parse_args(args, cwd)
    if (
        parsed.subcommand
        or parsed.cli_profile
        or parsed.cli_model
        or parsed.cli_provider
        or any(
            flag.startswith(("-", "@")) and flag not in ("--thinking", "--no-session")
            for flag, _, _ in parsed.parsed_groups
        )
    ):
        raise InvalidInputError("unsupported preset arguments", code="invalid_arguments")
    flags = ["--no-approve", "--no-extensions", "--no-skills", "--no-mcp"]
    plan = _plan_launch(
        adapter,
        name,
        [*flags, *args],
        env,
        cwd,
        shim_dir=None,
        effective_uid_fn=os.geteuid,
        preset_instance=instance,
    )
    _verify_launch_environment(plan)
    providers = (
        plan.resolution.provider,
        plan.native.effective_provider,
        *plan.native.effective_providers,
    )
    if any(route and route.allowed_origins for route in providers):
        raise InvalidInputError(
            "Pi extensions conflict with endpoint policy", code="endpoint_lock_violation"
        )
    return plan
