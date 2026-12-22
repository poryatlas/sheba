"""Inert launch decisions shared by preview, commit and the last check before exec."""

import os
import sys
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

from sheba import shim_state
from sheba.config import load_trusted_catalogs, preset_instance
from sheba.hosts import get_adapter
from sheba.safeio import redact_secret_component as _visible_model
from sheba.shims import _plan_launch, _verify_launch_environment
from sheba.types import (
    ConflictOrDeniedError,
    HostId,
    HostUnavailableError,
    InvalidInputError,
    LoadedConfig,
    MissingBindingError,
    ProfileConfig,
    ShebaError,
    SourceLayer,
    Visibility,
)

from . import inventory, store
from .publication import Target, conflict

_GUARDRAILS_DISCLOSURE = (
    "Ordinary coding edits run without per-write approval. Risky shell commands may prompt, "
    "and you can allow a command for the session. "
    "An identical command may reuse a session allowance. Reloading configuration may clear it. "
    "Protection may be lost after /reload."
)
_GUARDRAILS_DEFAULTS = "node_modules/@aliou/pi-guardrails/src/shared/config/defaults.ts"
_GUARDRAILS_DEFAULTS_DIGEST = "8a89cb1f3de418a90f1ea46d4d1b77f7b9d4f8ce080e35d5787e819a45bc290c"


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
    if any(
        k in ("PI_CODING_AGENT_SESSION_DIR", "PI_IS_SUBAGENT")
        or k.startswith(("PI_AGENT_ROUTER_", "PI_SUBAGENT_"))
        for k in env
    ):
        raise ConflictOrDeniedError(
            "unexpected Pi session or approval forwarding", code="preset_pi_environment"
        )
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
    # Evaluate the same sanitized provider bindings for preflight and handoff.
    final = {
        k: v
        for k, v in plan.final_env.items()
        if k not in {"PI_CODING_AGENT_SESSION_DIR", "PI_PACKAGE_DIR", "NODE_OPTIONS", "NODE_PATH"}
        and not k.startswith(("JITI_", "BUN_", "BUNFIG_"))
    }
    fixed = {"PI_OFFLINE": "1", "JITI_FS_CACHE": "0"}
    plan = replace(
        plan, final_env=final | fixed, injected_env_vars=plan.injected_env_vars.union(fixed)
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


def unqualified() -> HostUnavailableError:
    return HostUnavailableError(
        "no matching qualified preset release", code="preset_manifest_unqualified"
    )


def release(name: str, revision: str, mode: str):
    if name == "dsh-lite":
        raise HostUnavailableError(
            "DSH needs an independently verified stable terminal",
            code=get_adapter(HostId.DSH).preset_blocker(),
        )
    if name != "pi-lite":
        raise InvalidInputError("unknown preset name", code="invalid_preset")
    catalog = inventory.load_catalog(name)
    recipe = catalog.recipe(name, revision)
    if mode not in recipe.allowed_modes:
        raise ConflictOrDeniedError(
            "unsupported approval mode for this revision", code="preset_approval_unqualified"
        )
    pins = {
        p.manifest: p
        for p in catalog.qualifications
        if (p.revision, p.name, p.mode) == (revision, name, mode)
    }
    matches = [
        m
        for m in catalog.manifests
        if m.id in pins
        and m.target.platform == sys.platform
        and m.target.architecture == os.uname().machine
    ]
    if not matches:
        raise unqualified()
    return recipe, [(m, pins[m.id].evidence_ids) for m in matches]


type PinBinary = Callable[[int, Callable[[int], None]], None]


def host_identity(
    binary: str, target: inventory.HostTarget, *, pin: PinBinary | None = None
) -> dict | None:
    """Verify one release-owned target without running the binary."""
    if (target.platform, target.architecture) != (sys.platform, os.uname().machine):
        return None
    with shim_state.open_digest_pinned_artifact(binary, target.artifact_digest) as artifact:
        if artifact is None:
            return None
        fd, hashed = artifact
        # Embedded loader bytes are covered by the artifact hash. A package tree
        # with an external loader needs a separate verifier before it can qualify.
        if target.loader.digest != target.artifact_digest:
            return None
        identity = store.file_identity(Path(binary), hashed, target.artifact_digest)
        header = os.pread(fd, 256, 0)
        if header.startswith(b"#!"):
            if target.distribution is not None:
                return None
            interpreter = os.fsdecode(header.split(b"\n", 1)[0][2:].strip())
            if not store.safe_path(interpreter) or any(c.isspace() for c in interpreter):
                return None
            runtime = os.path.realpath(interpreter, strict=True)
            if not store.safe_path(runtime):
                return None
            with shim_state.open_digest_pinned_binary(runtime, target.runtime.digest) as runtime_fd:
                if runtime_fd is None:
                    return None
        elif target.runtime.digest != target.artifact_digest or not target.distribution:
            return None
        else:
            root = store.directory(Path(binary).parent)

            def recheck(pinned_fd: int) -> None:
                # An open descriptor pins the inode but does not freeze its contents.
                inventory.verify_distribution(target, Path(binary), pinned_fd, hashed)
                if store.directory(Path(binary).parent) != root:
                    raise conflict()

            recheck(fd)
            identity["distribution"] = dict(
                root=root,
                archive_digest=target.distribution.archive_digest,
                tree_digest=target.distribution.tree_digest,
            )
            if pin:
                pin(fd, recheck)
        return identity


def artifact(binary: str, candidates, *, pin=None):
    """Only the release catalog decides which verified inputs may launch."""
    mismatch = None
    for manifest, ids in candidates:
        try:
            identity = host_identity(binary, manifest.target, pin=pin)
        except HostUnavailableError as exc:
            if exc.code != "preset_host_mismatch":
                raise
            mismatch = exc
            continue
        if identity is not None:
            if manifest.target.distribution and os.execve not in os.supports_fd:
                raise unqualified()
            return manifest, ids, identity
    if mismatch is not None:
        raise mismatch
    raise unqualified()


@dataclass(frozen=True)
class Setup:
    target: Target
    cwd: dict
    sheba: str
    value: dict
    instance_policy: dict | None
    policy_path: Path
    manifest: inventory.ComponentManifest
    cached: bool
    source: Path | None
    destination: Path
    extensions: tuple[Path, ...]
    evidence: tuple[str, ...]
    launch: object | None
    blocker: str | None
    dependent: bool
    excluded: tuple[Path, ...]

    @property
    def key(self):
        return store.fingerprint(self.value)

    @property
    def context(self):
        # Reproducible after immutable import and publication in the original directory.
        launch = self.launch
        return store.fingerprint(
            dict(
                cwd=self.cwd,
                executable=self.sheba,
                binding=self.key,
                target=str(self.target.path),
                extensions=[str(x) for x in self.extensions],
                evidence=self.evidence,
                manifest=self.manifest.id,
                dependent=self.dependent,
                inputs=launch.input_digests if launch else None,
                denial=self.blocker,
            )
        )

    def summary(self):
        m = self.manifest
        result = []
        object_bytes = sum(member.byte_count for member in m.object.members)
        packages = {dep.path: dep for dep in m.dependency_tree}
        for index, (entry, path) in enumerate(zip(m.entry_points, self.extensions, strict=False)):
            result.append(
                dict(
                    role=entry.role,
                    version=packages[entry.package].version,
                    bytes=object_bytes if index == 0 else 0,
                    source=str(self.source or self.destination),
                    path=str(path),
                    verification="verified",
                )
            )
        result.append(
            dict(
                role="display",
                version=self.value["revision"],
                source="wheel",
                path=str(self.extensions[-1]),
                bytes=self.extensions[-1].stat().st_size,
                verification="verified",
            )
        )
        resolution = self.launch.resolution if self.launch else None
        return dict(
            components=result,
            instance=self.value["instance_id"],
            revision=self.value["revision"],
            host_version=m.target.host_version,
            host_tree=m.target.distribution.tree_digest if m.target.distribution else None,
            platform=f"{m.target.platform}/{m.target.architecture}",
            model=resolution.model.id if resolution and resolution.model else None,
            remote_model=(
                _visible_model(resolution.remote_model_id)
                if resolution and resolution.remote_model_id
                else None
            ),
            provider=resolution.provider.id if resolution and resolution.provider else None,
            policy=dict(
                requirement="assistance-ok" if self.instance_policy else None,
                source=str(self.policy_path),
                valid=bool(self.instance_policy),
            ),
            login="Dedicated instance. Separate native login may be needed.",
            discovery="Explicit extensions only. Native project instructions remain available.",
            coverage=(
                _GUARDRAILS_DISCLOSURE
                if m.permissions_provider.name == "@aliou/pi-guardrails"
                else "Interactive prompts only. Stop and restart after loss of a handler."
            ),
        )


def prepare(
    target: Target,
    env: dict,
    cwd: str,
    revision: str,
    instance: str | None,
    *,
    source: str | None = None,
    args: list[str] | None = None,
    mode="manual",
    activating=False,
    pin: PinBinary | None = None,
) -> Setup:
    name = target.path.name
    recipe, candidates = release(name, revision, mode)
    config, _ = load_trusted_catalogs(env)
    inst = preset_instance(config, HostId.PI, instance)
    with_profile(config, HostId.PI, name, inst.id)
    dependent = inst.visibility != Visibility.PUBLIC
    try:
        launch = resolve_launch(name, inst.id, args or [], env, cwd)
        if launch.resolution.instance != inst:
            raise conflict()
        dependent |= launch.grant_dependent
        blocker = None
        binary = launch.argv[0]
        cwd = launch.native.effective_cwd
    except ShebaError as exc:
        if activating or dependent or exc.exit_code not in (3, 4) or exc.code == "preset_resources":
            raise
        # A public recipe is installable even if the local coding model requires a grant.
        from sheba.shims import _resolve_native_binary

        binary = _resolve_native_binary(
            HostId.PI,
            "pi",
            cwd,
            env,
            config.machine_config,
            shim_dir=str(target.path.parent),
            preset=True,
        )
        launch = None
        blocker = exc.code.partition(":")[0]
    manifest, ids, binary_id = artifact(binary, candidates, pin=pin)
    root = store.directory(inst.root_dir)
    path = Path(root["path"])
    if path != Path(inst.root_dir):
        raise conflict()
    destination = target.path.parent.parent / "presets" / "objects" / manifest.object.tree_digest
    manifest_state = shim_state.load_shim_manifest_readonly(target.state)
    other_roots = tuple(
        Path(other.root_dir)
        for other in config.instances.values()
        if other != inst and other.root_dir
    ) + tuple(
        Path(d)
        for d in (manifest_state.directories if manifest_state else ())
        if Path(d) != target.path.parent
    )
    excluded = (target.path.parent, target.state, path, *other_roots)
    store.guard_roots([target.path.parent, target.state, path, destination.parent], other_roots)
    if manifest.target.distribution:
        host_dir = Path(binary).parent
        store.guard_roots([host_dir], (*excluded, destination.parent))
        excluded = (*excluded, host_dir)
    from sheba.hosts.pi import verify_preset_instance

    verify_preset_instance(
        path,
        cwd,
        manifest.rule_digest,
        provider=manifest.permissions_provider.name,
        host_version=manifest.target.host_version,
    )
    policy_path, policy = store.operator_policy(target.state, inst.id, root)
    old_key = target.entry.get("binding")
    if policy is None and (
        activating
        or old_key
        and store.binding(target.state, name, old_key)["instance_id"] == inst.id
    ):
        raise ConflictOrDeniedError("instance policy is missing", code="preset_policy_missing")
    display = inventory.display_path(recipe)
    src = None
    if source is not None:
        src = Path(os.path.abspath(source))
        inventory.verify_object(manifest.object, src, excluded=(*excluded, destination.parent))
    try:
        destination.lstat()
    except FileNotFoundError:
        if src is None:
            raise MissingBindingError(
                "supply the offline component tree", code="preset_source_required"
            ) from None
        cached = False
    else:
        inventory.verify_object(manifest.object, destination, private=True, excluded=excluded)
        cached = True
    if manifest.permissions_provider.name == "@aliou/pi-guardrails" and (
        manifest.rule_digest != _GUARDRAILS_DEFAULTS_DIGEST
        or not any(
            member.path == _GUARDRAILS_DEFAULTS
            and member.type == "file"
            and member.digest == _GUARDRAILS_DEFAULTS_DIGEST
            for member in manifest.object.members
        )
    ):
        raise ConflictOrDeniedError(
            "the verified component tree must contain the pinned Guardrails defaults",
            code="preset_guardrails_defaults",
        )
    extensions = (*(destination / e.path for e in manifest.entry_points), display)
    # Keep the machine default separate from any per-project selection.
    model = next(
        (
            layer.default_model
            for layer in (config.machine_config, config.global_config)
            if layer and layer.default_model
        ),
        None,
    )
    default = config.models.get(model)
    value = dict(
        schema_version=1,
        host="pi",
        instance_id=inst.id,
        root=root,
        binary=binary_id,
        revision=revision,
        model=model if default and default.visibility == Visibility.PUBLIC else None,
        provenance=store.fingerprint(
            [manifest.id, ids, default.source_layer if default else None, model]
        ),
        roles={
            "permissions": manifest.object.tree_digest,
            "display": recipe.ui_policy.display.digest,
        },
        rule_fingerprints={"permissions": manifest.rule_digest},
        modes=["manual"],
    )
    store.check_record(value, store.BINDING)
    return Setup(
        target,
        store.directory(cwd),
        shim_state.resolve_sheba_bin(env),
        value,
        policy,
        policy_path,
        manifest,
        cached,
        src,
        destination,
        extensions,
        ids,
        launch,
        blocker,
        dependent,
        excluded,
    )


def candidate_details(name: str, revision: str) -> dict:
    """Describe the blocked combination without suggesting its components are installed."""
    if name != "pi-lite":
        return {}
    catalog = inventory.load_catalog(name)
    matching = [c for c in catalog.candidates if (c.name, c.revision) == (name, revision)]
    return dict(
        candidates=[
            dict(
                mode=c.mode,
                host_version=c.host_version,
                reason=c.reason,
                dependencies=[f"{n}@{v}" for n, v in c.components],
            )
            for c in matching
        ]
    )


def compare_entries(name: str) -> dict:
    """Clean describes the preset contribution only. Other discovery stays independent."""
    return dict(
        clean=dict(
            added=[],
            native_discovery="unknown",
            project="unknown",
            orchestrator="unknown",
            permission_change=False,
        ),
        lite=dict(entry="terminal", host=name.split("-")[0], requires_qualification=True),
        orchestrated=dict(available=False, reason="separate_entry_evidence_required"),
        full=dict(available=False, reason="feedback_unverified", permission_change=False),
    )
