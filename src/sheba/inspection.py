"""Shared read-only configuration and host observation for diagnostics."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from inspect import Parameter, signature

from sheba import config, git_identity, policy
from sheba.hosts.base import HostAdapter, NativeObservation
from sheba.safeio import native_root_env_var
from sheba.types import EffectiveResolution, HostId, LoadedConfig, WorktreeIdentity


def resolve_inspection(
    cwd: str,
    env: dict[str, str],
    *,
    host: HostId | str | None = None,
    profile: str | None = None,
    model: str | None = None,
    raise_on_denied: bool = True,
    validate_config: Callable[[LoadedConfig | None, Mapping[str, str]], None] | None = None,
) -> tuple[LoadedConfig | None, EffectiveResolution, tuple[WorktreeIdentity, str] | None]:
    worktree = git_identity.resolve_worktree_details(cwd)
    worktree_root = worktree[0].worktree_root if worktree is not None else None
    loaded_config = config.load_config(cwd, env, worktree_root=worktree_root)
    if validate_config is not None:
        validate_config(loaded_config, env)
    resolution = policy.resolve_effective(
        loaded_config,
        effective_cwd=cwd,
        env=env,
        host=host,
        cli_profile=profile,
        cli_model=model,
        enforce_required_env_vars=False,
        raise_on_denied=raise_on_denied,
        strict_missing_when_unconfigured=True,
    )
    return loaded_config, resolution, worktree


def observe_host(
    adapter: HostAdapter,
    cwd: str,
    env: dict[str, str],
    loaded_config: LoadedConfig | None,
    resolution: EffectiveResolution,
) -> NativeObservation:
    observe = adapter.observe_readonly
    authorized_instance = resolution.instance
    host = resolution.host
    parameters = signature(observe).parameters
    accepts_kwargs = any(p.kind is Parameter.VAR_KEYWORD for p in parameters.values())
    if "authorized_instance" in parameters or accepts_kwargs:
        observe_kwargs: dict[str, object] = {"authorized_instance": authorized_instance}
        if "scrubbed_vars" in parameters or accepts_kwargs:
            observe_kwargs["scrubbed_vars"] = resolution.env_vars_to_scrub
        observation = observe(cwd, env, loaded_config, **observe_kwargs)
    else:
        observation_env = env
        instance_var = native_root_env_var(host)
        if authorized_instance is not None and instance_var is not None:
            observation_env = env | {instance_var: authorized_instance.root_dir}
        observation = observe(cwd, observation_env, loaded_config)
    return observation
