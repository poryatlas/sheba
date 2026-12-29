"""Guardrails preparation participates in catchable setup failure compensation."""

from __future__ import annotations

import errno
import os

import pytest

from conftest import HermeticEnv
from sheba import bootstrap, pi_guardrails, safeio
from sheba.hosts import pi
from sheba.provenance import redact_path
from sheba.setup_plan import apply_setup_plan
from sheba.types import CapabilityState, HostId, StateIOError
from test_pi_daily_guardrails import _fake_pi, _mini_source, _unlock_tree


@pytest.fixture
def guardrails_bootstrap(v02_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch):
    manifest, source, files = _mini_source(v02_env.root)
    digest = manifest.object.tree_digest
    state = v02_env.sheba_state_dir
    sealed_root = pi_guardrails.guardrails_sealed_root
    entry_paths = pi_guardrails.guardrails_entry_paths
    target = sealed_root(state, digest)
    monkeypatch.setattr(pi_guardrails, "load_guardrails_manifest", lambda: manifest)
    # This miniature inventory exercises setup compensation without the upstream UI modules.
    monkeypatch.setattr(pi_guardrails, "load_guardrails_source_manifest", lambda: manifest)
    monkeypatch.setattr(pi_guardrails, "derive_guardrails_contents", dict)
    monkeypatch.setattr(
        pi_guardrails,
        "PI_GUARDRAILS_DEFAULTS_SHA256",
        safeio.sha256_bytes(files[pi_guardrails.PI_GUARDRAILS_DEFAULTS_RELPATH]),
    )
    for module in (bootstrap, pi):
        monkeypatch.setattr(module, "verify_guardrails_host_target", lambda *_a, **_kw: None)
        monkeypatch.setattr(
            module, "guardrails_evidence_state", lambda **_kw: CapabilityState.PASSED
        )
        monkeypatch.setattr(
            module, "guardrails_sealed_root", lambda state: sealed_root(state, digest)
        )
    monkeypatch.setattr(pi, "guardrails_entry_paths", lambda state: entry_paths(state, digest))
    _, env = _fake_pi(v02_env)
    options = bootstrap.BootstrapOptions(
        host=HostId.PI, instance="managed", guardrails=True, guardrails_source=str(source)
    )

    def rebuild():
        return bootstrap.build_bootstrap_plan(str(v02_env.root), env, options)

    try:
        yield target, source, env, rebuild
    finally:
        _unlock_tree(target.parent)
        _unlock_tree(target.parent.with_name("relocated-store"))


@pytest.mark.parametrize(
    "cache", ["fresh", "existing", "replaced", "edited", "relocated-parent", "cleanup-error"]
)
def test_guardrails_bootstrap_compensates_after_shim_failure(
    v02_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch, guardrails_bootstrap, cache: str
) -> None:
    target, source, env, rebuild = guardrails_bootstrap
    if cache == "existing":
        with safeio.acquire_state_lock(v02_env.sheba_state_dir):
            pi_guardrails.publish_guardrails_tree_locked(v02_env.sheba_state_dir, source)
        existing = target.stat()

    machine = v02_env.sheba_config_dir / "host.toml"
    global_config = v02_env.sheba_global_dir / "config.toml"
    shim_error = StateIOError("injected shim publication failure")
    export_shims = bootstrap._export_configured_shims
    altered = target / pi_guardrails.PI_GUARDRAILS_DEFAULTS_RELPATH
    moved = target.with_name("relocated-tree")
    relocated_parent = target.parent.with_name("relocated-store")
    remove_dir = os.rmdir

    if cache == "cleanup-error":

        def fail_rmdir(name, *, dir_fd=None):
            if dir_fd is not None and os.path.samestat(os.fstat(dir_fd), target.parent.stat()):
                raise OSError(errno.EIO, "injected rollback removal failure")
            remove_dir(name, dir_fd=dir_fd)

        monkeypatch.setattr(os, "rmdir", fail_rmdir)

    def fail_export(*args, dry_run: bool = False, **kwargs):
        if dry_run:
            return export_shims(*args, dry_run=True, **kwargs)
        assert machine.exists() and global_config.exists()
        assert pi_guardrails.verify_sealed_guardrails_tree(v02_env.sheba_state_dir) == "verified"
        if cache == "replaced":
            target.rename(moved)
            target.mkdir(mode=0o700)
            (target / "foreign").write_bytes(b"external replacement")
        elif cache == "edited":
            altered.chmod(0o600)
            altered.write_bytes(b"manual edit")
            altered.chmod(0o400)
        elif cache == "relocated-parent":
            target.parent.rename(relocated_parent)
            target.parent.mkdir(mode=0o700)
            relocated = relocated_parent / target.name
            relocated.chmod(0o700)
            relocated.rename(target)
            target.chmod(0o500)
        raise shim_error

    monkeypatch.setattr(bootstrap, "_export_configured_shims", fail_export)
    preview = rebuild()
    assert not preview.blockers
    if cache in {"replaced", "edited", "relocated-parent", "cleanup-error"}:
        with pytest.raises(StateIOError) as caught:
            apply_setup_plan(preview, rebuild=rebuild, env=env)
        assert caught.value.code == "setup_compensation_incomplete"
        if cache == "cleanup-error":
            (remainder,) = target.parent.iterdir()
            assert not target.exists() and remainder.is_dir()
            assert redact_path(str(remainder)) in str(caught.value)
        else:
            assert redact_path(str(target)) in str(caught.value)
        assert target.name not in str(caught.value)
        assert str(source) not in str(caught.value)
    else:
        with pytest.raises(StateIOError) as caught:
            apply_setup_plan(preview, rebuild=rebuild, env=env)
        assert caught.value is shim_error

    assert not machine.exists() and not global_config.exists()
    if cache != "cleanup-error":
        assert not tuple(target.parent.glob(".rollback-*"))
    if cache == "fresh":
        assert not target.exists()
        assert pi_guardrails.verify_sealed_guardrails_tree(v02_env.sheba_state_dir) == "missing"
    elif cache == "existing":
        assert os.path.samestat(existing, target.stat())
        assert pi_guardrails.verify_sealed_guardrails_tree(v02_env.sheba_state_dir) == "verified"
    elif cache == "replaced":
        assert (target / "foreign").read_bytes() == b"external replacement"
        assert moved.is_dir()
    elif cache == "edited":
        assert altered.read_bytes() == b"manual edit"
    elif cache == "relocated-parent":
        assert relocated_parent.exists() and target.is_dir()
        assert pi_guardrails.verify_sealed_guardrails_tree(v02_env.sheba_state_dir) == "verified"


def test_guardrails_bootstrap_compensates_publication_fsync_failure(
    v02_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch, guardrails_bootstrap
) -> None:
    target, _, env, rebuild = guardrails_bootstrap
    fsync_directory = pi_guardrails._fsync_directory
    failed = False

    def fail_fsync(fd: int) -> None:
        nonlocal failed
        if not failed and target.exists() and os.path.samestat(os.fstat(fd), target.parent.stat()):
            failed = True
            raise OSError(errno.EIO, "injected post-rename fsync failure")
        fsync_directory(fd)

    monkeypatch.setattr(pi_guardrails, "_fsync_directory", fail_fsync)
    preview = rebuild()
    assert not preview.blockers
    with pytest.raises(StateIOError) as caught:
        apply_setup_plan(preview, rebuild=rebuild, env=env)
    assert caught.value.code == "pi_daily_asset_io_error"
    assert failed
    assert not tuple(target.parent.iterdir())
    assert not (v02_env.sheba_config_dir / "host.toml").exists()
    assert not (v02_env.sheba_global_dir / "config.toml").exists()


def test_guardrails_bootstrap_requires_atomic_no_replace_rename(
    v02_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch, guardrails_bootstrap
) -> None:
    target, _, env, rebuild = guardrails_bootstrap
    monkeypatch.setattr(pi_guardrails, "_rename_noreplace_at", lambda *_a, **_kw: False)
    preview = rebuild()
    assert not preview.blockers

    with pytest.raises(pi_guardrails.GuardrailsError, match="requires atomic no-replace rename"):
        apply_setup_plan(preview, rebuild=rebuild, env=env)

    assert not tuple(target.parent.iterdir())
    assert not (v02_env.sheba_config_dir / "host.toml").exists()
    assert not (v02_env.sheba_global_dir / "config.toml").exists()
