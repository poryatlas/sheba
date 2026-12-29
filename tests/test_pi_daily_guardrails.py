"""L0/L1 tests for Pi Daily offline Guardrails 0.24.2 qualification, store, and enforcement."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
from dataclasses import asdict, replace
from pathlib import Path
from unittest.mock import Mock, call

import pytest

from conftest import HermeticEnv, run_cli_with_dual_audit, run_sheba_subprocess
from sheba import bootstrap, cli, pi_daily_store, pi_guardrails, shim_state, shims, surfaces
from sheba.completion import completion_script
from sheba.hosts import get_adapter
from sheba.hosts import pi as pi_host
from sheba.hosts.pi import verify_pi_daily_pre_handoff
from sheba.presets import inventory
from sheba.presets.inventory import (
    ComponentManifest,
    ComponentObject,
    HostDistribution,
    InventoryMember,
)
from sheba.presets.store import fingerprint as inventory_fingerprint
from sheba.setup_plan import SetupPlan, apply_setup_plan
from sheba.types import (
    CapabilityState,
    ConflictOrDeniedError,
    ExitCode,
    HostId,
    InvalidInputError,
    MissingBindingError,
    Surface,
    SurfaceContext,
)

_EXPECTED_GUARDRAILS_LOADER_ENV = {
    "BUN_RUNTIME_TRANSPILER_CACHE_PATH": "0",
    "JITI_FS_CACHE": "0",
    "JITI_NATIVE_MODULES": (
        '["@aliou/pi-guardrails/src/core","@aliou/pi-guardrails/src/shared/config/migration"]'
    ),
}


def _mini_manifest(base_files: dict[str, bytes]) -> ComponentManifest:
    """Build a minimal closed ComponentManifest backed by real in-memory bytes."""
    real = pi_guardrails.load_guardrails_manifest()
    members_list: list[InventoryMember] = []
    dirs: set[str] = set()
    for relpath, raw in sorted(base_files.items()):
        parent, _, _ = relpath.rpartition("/")
        while parent:
            dirs.add(parent)
            parent, _, _ = parent.rpartition("/")
        members_list.append(
            InventoryMember(
                path=relpath,
                type="file",
                byte_count=len(raw),
                executable=False,
                digest=hashlib.sha256(raw).hexdigest(),
            )
        )
    for d in sorted(dirs):
        members_list.append(
            InventoryMember(path=d, type="directory", byte_count=0, executable=False, digest=None)
        )
    members_tuple = tuple(sorted(members_list, key=lambda m: m.path))
    tree_digest = inventory_fingerprint(
        [
            {
                "path": m.path,
                "type": m.type,
                "byte_count": m.byte_count,
                "executable": m.executable,
                "digest": m.digest,
            }
            for m in members_tuple
        ]
    )
    obj = ComponentObject(members=members_tuple, tree_digest=tree_digest)
    return ComponentManifest(
        id=real.id,
        target=real.target,
        entry_points=real.entry_points,
        dependency_tree=real.dependency_tree,
        allowed_modes=real.allowed_modes,
        notices=real.notices,
        rule_digest=real.rule_digest,
        object=obj,
        review=None,
    )


def _mini_source(root: Path) -> tuple[ComponentManifest, Path, dict[str, bytes]]:
    defaults_bytes = b"// synthetic defaults fixture\n"
    stub_ext = b"export default () => {}\n"
    files = {
        "node_modules/@aliou/pi-guardrails/package.json": b'{"name":"@aliou/pi-guardrails"}\n',
        "node_modules/@aliou/pi-guardrails/extensions/guardrails/index.ts": stub_ext,
        "node_modules/@aliou/pi-guardrails/extensions/permission-gate/index.ts": stub_ext,
        pi_guardrails.PI_GUARDRAILS_DEFAULTS_RELPATH: defaults_bytes,
    }
    manifest = _mini_manifest(files)
    src = root / "guardrails-src"
    for relpath, raw in files.items():
        target = src / relpath
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
    return manifest, src, files


def _pin_mini_guardrails(monkeypatch: pytest.MonkeyPatch, manifest: ComponentManifest) -> None:
    monkeypatch.setattr(
        pi_guardrails,
        "PI_GUARDRAILS_DEFAULTS_SHA256",
        pi_guardrails.guardrails_defaults_digest(manifest),
    )
    monkeypatch.setattr(pi_guardrails, "load_guardrails_source_manifest", lambda: manifest)
    monkeypatch.setattr(pi_guardrails, "load_guardrails_manifest", lambda: manifest)
    monkeypatch.setattr(
        pi_guardrails, "derive_guardrails_contents", lambda contents: dict(contents)
    )


def _fake_pi(henv: HermeticEnv, version: str = "1.10.0") -> tuple[Path, dict[str, str]]:
    binary = henv.root / "pi-dist" / "pi"
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
    binary.chmod(0o700)
    (binary.parent / "package.json").write_text(
        json.dumps(
            {
                "name": "@earendil-works/pi-coding-agent",
                "version": version,
                "bin": {"pi": "pi"},
            }
        ),
        encoding="utf-8",
    )
    return binary, henv.env | {"PATH": f"{binary.parent}:{henv.env['PATH']}"}


def _unlock_tree(path: Path) -> None:
    if not path.exists():
        return
    for root, dirs, files in os.walk(path, topdown=True):
        os.chmod(root, 0o700)
        for name in dirs:
            p = os.path.join(root, name)
            if not os.path.islink(p):
                os.chmod(p, 0o700)
        for name in files:
            p = os.path.join(root, name)
            if not os.path.islink(p):
                os.chmod(p, 0o600)


def test_load_guardrails_source_manifest_pins_exact_id_and_inventory() -> None:
    manifest = pi_guardrails.load_guardrails_source_manifest()
    assert manifest.id == "pi-lite-r1-linux-x86_64-1.10.0-guardrails-0.24.2"
    assert manifest.target.artifact_digest == (
        "751cbf0ae60a3783a90c9490798cfdd79fa2e49fda1125ea8a87658af6a1b4f2"
    )
    assert manifest.target.distribution is not None
    assert len(manifest.target.distribution.members) == 234
    assert sum(1 for m in manifest.target.distribution.members if m.type == "file") == 209
    assert manifest.target.distribution.tree_digest == (
        "166feba72473c362821dabd11b56db4e8a7d1deaad372feba6991d9c621bfabd"
    )
    assert (manifest.target.runtime.name, manifest.target.runtime.version) == ("bun", "1.4.4")
    assert (manifest.target.loader.name, manifest.target.loader.version) == ("jiti", "2.7.0")
    assert manifest.target.peers == (
        ("@earendil-works/pi-coding-agent", "1.10.0"),
        ("@earendil-works/pi-tui", "1.10.0"),
    )
    assert manifest.object.tree_digest == (
        "1f7c494a52cbf30d2138cc4d628af5249ee2fdbecc3f3fff5e92c726c6215b68"
    )
    assert len(manifest.object.members) == 334
    files = [m for m in manifest.object.members if m.type == "file"]
    assert len(files) == 283
    assert sum(m.byte_count for m in files) == 1_147_370
    assert pi_guardrails.guardrails_defaults_digest(manifest) == (
        "8a89cb1f3de418a90f1ea46d4d1b77f7b9d4f8ce080e35d5787e819a45bc290c"
    )
    assert tuple(sorted((d.name, d.version) for d in manifest.dependency_tree)) == (
        ("@aliou/pi-guardrails", "0.24.2"),
        ("@aliou/pi-utils-settings", "0.24.3"),
        ("@aliou/pi-utils-ui", "0.6.1"),
        ("@aliou/sh", "0.4.1"),
    )


@pytest.mark.parametrize(
    "ref",
    [
        "@aliou/pi-guardrails",
        "@aliou/pi-guardrails@0.24.2",
        "npm:@aliou/pi-guardrails@0.24.2",
        "/opt/x/node_modules/@aliou/pi-guardrails",
        "/opt/x/node_modules/@aliou/pi-guardrails/",
        "file:///opt/x/node_modules/@aliou/pi-guardrails/extensions/guardrails/index.ts",
        "/opt/x/node_modules/@aliou/pi-guardrails/extensions/permission-gate/index.js",
        "/opt/x/node_modules/@aliou/pi-guardrails/extensions/path-access",
        "/opt/x/node_modules/@aliou/pi-guardrails/extensions/path-access/index.ts",
        "/opt/x/node_modules/@aliou/pi-guardrails/extensions/herdr",
        "/opt/x/node_modules/@aliou/pi-guardrails/extensions/herdr/index.ts",
        "@aliou/pi-guardrails/extensions/herdr",
    ],
)
def test_guardrails_reference_covers_all_four_entrypoints(ref: str) -> None:
    assert surfaces.guardrails_reference(ref) is True


def test_guardrails_reference_keeps_ordinary_sibling_and_global_unverified() -> None:
    assert (
        surfaces.guardrails_reference(
            "/opt/x/node_modules/@aliou/pi-guardrails/extensions/ordinary.ts"
        )
        is False
    )
    assert surfaces.PI_GUARDRAILS.qualification is CapabilityState.UNVERIFIED
    tui_ctx = SurfaceContext(HostId.PI, Surface.TERMINAL_TUI, "standalone", False, True, True)
    rpc_ctx = SurfaceContext(HostId.PI, Surface.T3_RPC, "rpc", False, False, False)
    assert (
        surfaces.decide_component(tui_ctx, None, surfaces.PI_GUARDRAILS).reason
        == "pi_guardrails_unverified"
    )
    assert surfaces.decide_daily_guardrails_intent(tui_ctx).action == "pending"
    assert surfaces.decide_daily_guardrails_intent(rpc_ctx).action == "excluded"
    assert surfaces.decide_daily_guardrails_intent(rpc_ctx).reason == "terminal_ui_only"


def test_sealed_tree_publish_verify_tamper_and_corrupt_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest, src, files = _mini_source(tmp_path)
    _pin_mini_guardrails(monkeypatch, manifest)
    state_dir = tmp_path / "state"
    state_dir.mkdir(mode=0o700)

    assert pi_guardrails.verify_sealed_guardrails_tree(state_dir, manifest=manifest) == "missing"

    sealed = pi_guardrails.publish_guardrails_tree_locked(state_dir, source=src, manifest=manifest)
    try:
        assert sealed == state_dir / "pi-daily" / "v1" / "guardrails" / manifest.object.tree_digest
        # Verify strict permissions: 0700 parents, 0500 tree dirs, 0400 files.
        for parent in (state_dir / "pi-daily", state_dir / "pi-daily" / "v1", sealed.parent):
            assert stat.S_IMODE(parent.lstat().st_mode) == 0o700
        for root, dirs, fnames in os.walk(sealed):
            assert stat.S_IMODE(os.lstat(root).st_mode) == 0o500
            for d in dirs:
                assert stat.S_IMODE(os.lstat(os.path.join(root, d)).st_mode) == 0o500
            for f in fnames:
                info = os.lstat(os.path.join(root, f))
                assert stat.S_IMODE(info.st_mode) == 0o400
                assert info.st_nlink == 1
        with monkeypatch.context() as patch:
            walk = Mock(wraps=pi_guardrails._walk_verified_tree)
            read = Mock(wraps=pi_guardrails._read_file_verified_at)
            patch.setattr(pi_guardrails, "_walk_verified_tree", walk)
            patch.setattr(pi_guardrails, "_read_file_verified_at", read)
            assert (
                pi_guardrails.verify_sealed_guardrails_tree(state_dir, manifest=manifest)
                == "verified"
            )
            defaults = pi_guardrails.PI_GUARDRAILS_DEFAULTS_RELPATH
            assert walk.call_args_list[0].kwargs["contents"] == {defaults: files[defaults]}
            assert sorted(entry.args[2].path for entry in read.call_args_list) == sorted(files)
        # Idempotent re-publish succeeds.
        assert (
            pi_guardrails.publish_guardrails_tree_locked(state_dir, source=src, manifest=manifest)
            == sealed
        )

        # Extra file fails verification and publish refuses to overwrite corrupt target.
        os.chmod(sealed, 0o700)
        extra = sealed / "extra.txt"
        extra.write_bytes(b"unexpected")
        extra.chmod(0o400)
        os.chmod(sealed, 0o500)
        with pytest.raises(pi_guardrails.GuardrailsError) as exc:
            pi_guardrails.verify_sealed_guardrails_tree(state_dir, manifest=manifest)
        assert exc.value.detail == "tree_invalid"
        with pytest.raises(pi_guardrails.GuardrailsError) as pub_exc:
            pi_guardrails.publish_guardrails_tree_locked(state_dir, source=src, manifest=manifest)
        assert pub_exc.value.detail == "tree_invalid"
        os.chmod(sealed, 0o700)
        extra.unlink()
        os.chmod(sealed, 0o500)

        # Relaxed file mode fails strict sealed-tree verifier.
        sample_file = sealed / "node_modules/@aliou/pi-guardrails/package.json"
        os.chmod(sample_file.parent, 0o700)
        os.chmod(sample_file, 0o600)
        os.chmod(sample_file.parent, 0o500)
        with pytest.raises(pi_guardrails.GuardrailsError) as mode_exc:
            pi_guardrails.verify_sealed_guardrails_tree(state_dir, manifest=manifest)
        assert mode_exc.value.detail == "tree_invalid"
        os.chmod(sample_file.parent, 0o700)
        os.chmod(sample_file, 0o400)
        os.chmod(sample_file.parent, 0o500)

        # Tampered content fails verification.
        os.chmod(sample_file.parent, 0o700)
        os.chmod(sample_file, 0o600)
        sample_file.write_bytes(b'{"name":"@aliou/pi-guardrails"}\n'[:30] + b"X\n")
        os.chmod(sample_file, 0o400)
        os.chmod(sample_file.parent, 0o500)
        with pytest.raises(pi_guardrails.GuardrailsError) as digest_exc:
            pi_guardrails.verify_sealed_guardrails_tree(state_dir, manifest=manifest)
        assert digest_exc.value.detail == "tree_invalid"
    finally:
        _unlock_tree(sealed)


def test_sealed_tree_strips_exec_bit_on_executable_member(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    defaults_bytes = b"// synthetic defaults fixture\n"
    stub_ext = b"export default () => {}\n"
    bin_rel = "node_modules/@aliou/pi-utils-settings/bin/pi-settings-schema.mjs"
    bin_bytes = b"#!/usr/bin/env node\nconsole.log('ok')\n"
    files = {
        "node_modules/@aliou/pi-guardrails/package.json": b'{"name":"@aliou/pi-guardrails"}\n',
        "node_modules/@aliou/pi-guardrails/extensions/guardrails/index.ts": stub_ext,
        "node_modules/@aliou/pi-guardrails/extensions/permission-gate/index.ts": stub_ext,
        pi_guardrails.PI_GUARDRAILS_DEFAULTS_RELPATH: defaults_bytes,
        bin_rel: bin_bytes,
    }
    base_manifest = _mini_manifest(files)
    members = tuple(
        InventoryMember(
            path=m.path,
            type=m.type,
            byte_count=m.byte_count,
            executable=True if m.path == bin_rel else m.executable,
            digest=m.digest,
        )
        for m in base_manifest.object.members
    )
    tree_digest = inventory_fingerprint(
        [
            {
                "path": m.path,
                "type": m.type,
                "byte_count": m.byte_count,
                "executable": m.executable,
                "digest": m.digest,
            }
            for m in members
        ]
    )
    manifest = ComponentManifest(
        id=base_manifest.id,
        target=base_manifest.target,
        entry_points=base_manifest.entry_points,
        dependency_tree=base_manifest.dependency_tree,
        allowed_modes=base_manifest.allowed_modes,
        notices=base_manifest.notices,
        rule_digest=base_manifest.rule_digest,
        object=ComponentObject(members=members, tree_digest=tree_digest),
        review=None,
    )
    src = tmp_path / "guardrails-exec-src"
    for relpath, raw in files.items():
        target = src / relpath
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        target.chmod(0o700 if relpath == bin_rel else 0o600)
    _pin_mini_guardrails(monkeypatch, manifest)
    state_dir = tmp_path / "state"
    state_dir.mkdir(mode=0o700)
    sealed = pi_guardrails.publish_guardrails_tree_locked(state_dir, source=src, manifest=manifest)
    try:
        sealed_bin = sealed / bin_rel
        assert stat.S_IMODE(sealed_bin.lstat().st_mode) == 0o400
        assert (
            pi_guardrails.verify_sealed_guardrails_tree(state_dir, manifest=manifest) == "verified"
        )
        # Re-adding execute bit inside the sealed tree must fail verification.
        os.chmod(sealed_bin.parent, 0o700)
        os.chmod(sealed_bin, 0o500)
        os.chmod(sealed_bin.parent, 0o500)
        with pytest.raises(pi_guardrails.GuardrailsError) as exc:
            pi_guardrails.verify_sealed_guardrails_tree(state_dir, manifest=manifest)
        assert exc.value.detail == "tree_invalid"
    finally:
        _unlock_tree(sealed)


def test_shadow_node_modules_and_root_uid_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_dir = tmp_path / "state"
    state_dir.mkdir(mode=0o700)
    sealed = state_dir / "pi-daily" / "v1" / "guardrails" / pi_guardrails.PI_GUARDRAILS_TREE_SHA256
    sealed.mkdir(parents=True, mode=0o700)
    pi_guardrails.check_guardrails_shadow_node_modules(state_dir, sealed_root=sealed)

    # Shadow node_modules inside state_dir rejected even if read-only.
    shadow_inside = state_dir / "node_modules"
    shadow_inside.mkdir(mode=0o500)
    with pytest.raises(pi_guardrails.GuardrailsError) as exc:
        pi_guardrails.check_guardrails_shadow_node_modules(state_dir, sealed_root=sealed)
    assert exc.value.detail == "tree_invalid"
    shadow_inside.chmod(0o700)
    shadow_inside.rmdir()

    # Writable shadow node_modules above state_dir rejected.
    shadow_above = tmp_path / "node_modules"
    shadow_above.mkdir(mode=0o755)
    with pytest.raises(pi_guardrails.GuardrailsError) as exc2:
        pi_guardrails.check_guardrails_shadow_node_modules(state_dir, sealed_root=sealed)
    assert exc2.value.detail == "tree_invalid"
    shadow_above.chmod(0o555)
    (shadow_above).chmod(0o755)
    scoped = shadow_above / "@aliou"
    scoped.mkdir(mode=0o555)
    shadow_above.chmod(0o555)
    with pytest.raises(pi_guardrails.GuardrailsError) as exc3:
        pi_guardrails.check_guardrails_shadow_node_modules(state_dir, sealed_root=sealed)
    assert exc3.value.detail == "tree_invalid"
    shadow_above.chmod(0o755)
    scoped.chmod(0o755)
    scoped.rmdir()
    shadow_above.rmdir()

    # Root UID refused for publishing.
    with pytest.raises(ConflictOrDeniedError) as root_exc:
        pi_guardrails.publish_guardrails_tree_locked(
            state_dir,
            source=tmp_path,
            effective_uid_fn=lambda: 0,
        )
    assert root_exc.value.code == "root_execution_unsupported_for_writable_projection"


@pytest.mark.parametrize("subpath", ["core", "shared/config/migration"])
def test_guardrails_rejects_native_module_substrings_in_store_ancestors(
    tmp_path: Path, subpath: str
) -> None:
    # No directory named exactly node_modules is present for the shadow check.
    state = tmp_path / f"prefix_node_modules/@aliou/pi-guardrails/src/{subpath}/state"
    state.mkdir(parents=True, mode=0o700)
    with pytest.raises(
        pi_guardrails.GuardrailsError, match="overlaps a native loader module"
    ) as exc:
        pi_guardrails.check_guardrails_shadow_node_modules(state)
    assert exc.value.detail == "tree_invalid"

    near_match = tmp_path / f"prefix_node_modules/@aliou/pi-guardrails/src/{subpath}-extra/state"
    near_match.mkdir(parents=True, mode=0o700)
    pi_guardrails.check_guardrails_shadow_node_modules(near_match)


def test_policy_override_lstat_only_and_pre_handoff_drift(tmp_path: Path) -> None:
    agent = tmp_path / "agent"
    repo = tmp_path / "parent" / "repo"
    agent.mkdir(parents=True)
    repo.mkdir(parents=True)
    opened_files: list[str] = []

    def audit(event: str, args: tuple[object, ...]) -> None:
        if event == "open" and args and isinstance(args[0], (str, os.PathLike)):
            path_str = os.fspath(args[0])
            if "guardrails.json" in str(path_str):
                opened_files.append(str(path_str))

    sys.addaudithook(audit)
    obs = pi_guardrails.check_guardrails_policy_overrides(repo, agent)
    assert pi_guardrails.verify_guardrails_policy_observations(obs) is True

    # Creating guardrails.json in agent/extensions/ trips pre-handoff drift and fails closed
    # without opening the file.
    override = agent / "extensions" / "guardrails.json"
    override.parent.mkdir(parents=True)
    override.write_text('{"enabled": false}\n', encoding="utf-8")
    opened_files.clear()
    assert pi_guardrails.verify_guardrails_policy_observations(obs) is False
    with pytest.raises(pi_guardrails.GuardrailsError) as exc:
        pi_guardrails.check_guardrails_policy_overrides(repo, agent)
    assert exc.value.detail == "policy_override"
    override.unlink()

    # Parent .pi/extensions/guardrails.json also rejected without opening.
    parent_override = repo.parent / ".pi" / "extensions" / "guardrails.json"
    parent_override.parent.mkdir(parents=True)
    parent_override.write_text('{"enabled": false}\n', encoding="utf-8")
    opened_files.clear()
    with pytest.raises(pi_guardrails.GuardrailsError) as pexc:
        pi_guardrails.check_guardrails_policy_overrides(repo, agent)
    assert pexc.value.detail == "policy_override"
    parent_override.unlink()

    # Symlinked .pi dir rejected as policy_override.
    proj_pi = repo / ".pi"
    target = tmp_path / "other-dir"
    target.mkdir()
    proj_pi.symlink_to(target)
    with pytest.raises(pi_guardrails.GuardrailsError) as sexc:
        pi_guardrails.check_guardrails_policy_overrides(repo, agent)
    assert sexc.value.detail == "policy_override"
    assert opened_files == []


def test_bootstrap_cli_flags_aliases_and_source_rejections(v02_env: HermeticEnv) -> None:
    _, env = _fake_pi(v02_env)
    valid_src = v02_env.root / "restored"
    (valid_src / "node_modules").mkdir(parents=True)
    tarball = v02_env.root / "pkg.tgz"
    tarball.write_bytes(b"not a tarball")
    symlink_src = v02_env.root / "restored-link"
    symlink_src.symlink_to(valid_src)
    no_nm = v02_env.root / "empty-dir"
    no_nm.mkdir()

    bad_cases = [
        ["bootstrap", "pi", "--with-guardrails", "--with-guardrails"],
        ["bootstrap", "pi", "--guardrails", "--guardrails"],
        ["bootstrap", "pi", "--with-guardrails", "--guardrails"],
        ["bootstrap", "pi", "--guardrails-source", str(valid_src)],
        ["bootstrap", "pi", "--with-guardrails", "--guardrails-source", "relative/dir"],
        [
            "bootstrap",
            "pi",
            "--with-guardrails",
            "--guardrails-source",
            "https://example.invalid/x",
        ],
        ["bootstrap", "pi", "--with-guardrails", "--guardrails-source", "npm:@aliou/pi-guardrails"],
        ["bootstrap", "pi", "--with-guardrails", "--guardrails-source", str(tarball)],
        ["bootstrap", "pi", "--with-guardrails", "--guardrails-source", str(symlink_src)],
        ["bootstrap", "pi", "--with-guardrails", "--guardrails-source", str(no_nm)],
        ["bootstrap", "pi", "--profile", "clean", "--with-guardrails"],
        ["bootstrap", "codex", "--with-guardrails"],
        ["bootstrap", "agy", "--with-guardrails"],
        [
            "bootstrap",
            "pi",
            "--profile",
            "clean",
            "--with-guardrails",
            "--guardrails-source",
            str(valid_src),
        ],
    ]
    for argv in bad_cases:
        res = run_sheba_subprocess([*argv, "--dry-run", "--json"], env, cwd=v02_env.root)
        assert res.returncode == 2, (argv, res.returncode, res.stdout, res.stderr)

    # Missing source returns blocked with source_missing and writes nothing.
    res = run_sheba_subprocess(
        ["bootstrap", "pi", "--profile", "daily", "--with-guardrails", "--dry-run", "--json"],
        env,
        cwd=v02_env.root,
    )
    assert res.returncode == 4, (res.stdout, res.stderr)
    report = json.loads(res.stdout)
    assert report["status"] == "blocked"
    assert report["can_apply"] is False
    assert "source_missing" in report["blockers"]
    assert report["guardrails_status"] == "unverified"
    assert not (v02_env.sheba_config_dir / "host.toml").exists()
    assert not v02_env.sheba_state_dir.exists()

    # Invalid source tree returns blocked with tree_invalid and never leaks source path.
    bad_res = run_sheba_subprocess(
        [
            "bootstrap",
            "pi",
            "--profile",
            "daily",
            "--with-guardrails",
            "--guardrails-source",
            str(valid_src),
            "--dry-run",
            "--json",
        ],
        env,
        cwd=v02_env.root,
    )
    assert bad_res.returncode == 4, (bad_res.stdout, bad_res.stderr)
    bad_report = json.loads(bad_res.stdout)
    assert bad_report["status"] == "blocked"
    assert "tree_invalid" in bad_report["blockers"]
    assert str(valid_src) not in bad_res.stdout


@pytest.mark.parametrize("source_case", ["explicit", "default", "alias", "ancestor"])
def test_bootstrap_denies_private_guardrails_source_without_opening(
    v02_env: HermeticEnv, source_case: str
) -> None:
    _, env = _fake_pi(v02_env)
    _, source, _ = _mini_source(v02_env.root)
    denied_root = source.parent / "restricted"
    denied_root.mkdir()
    if source_case == "ancestor":
        denied_root = source / "node_modules"
    else:
        source = source.rename(denied_root / source.name)

    source_args = ["--guardrails-source", str(source)]
    if source_case in {"default", "alias"}:
        default_source = pi_guardrails.default_guardrails_source_dir(env)
        assert default_source is not None
        default_source.parent.mkdir()
        if source_case == "default":
            source = source.rename(default_source)
            denied_root = source
        else:
            default_source.symlink_to(source, target_is_directory=True)
        source_args = []

    machine = v02_env.write_host_toml(
        f'[hosts.codex.instances.restricted]\nroot_dir = "{denied_root}"\n'
        'visibility = "granted-projects"\n'
    )
    before = machine.read_bytes()
    result = run_cli_with_dual_audit(
        ["bootstrap", "pi", "--with-guardrails", *source_args, "--dry-run", "--json"],
        env,
        cwd=v02_env.root,
        log_dir=v02_env.root,
    )
    assert result.returncode == 4, (result.stdout, result.stderr)
    report = json.loads(result.stdout)
    assert report["blockers"] == ["tree_invalid"]
    assert "outside private instances" in report["next_action"]
    assert str(denied_root) not in result.stdout
    assert result.audit_events
    assert not any(
        event.resolved_path and Path(event.resolved_path).is_relative_to(source)
        for event in (*result.audit_events, *result.strace_events)
    )
    assert machine.read_bytes() == before
    assert not v02_env.sheba_state_dir.exists()


def test_locked_import_denies_private_guardrails_source_without_opening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    private = tmp_path / "restricted"
    _, source, _ = _mini_source(private)
    alias = tmp_path / "restricted-alias"
    alias.symlink_to(private, target_is_directory=True)
    state = tmp_path / "state"
    real_open = os.open

    def guarded_open(path, *args, **kwargs):
        assert not Path(path).is_relative_to(private)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", guarded_open)
    with pytest.raises(pi_guardrails.GuardrailsError, match="unauthorized private instance"):
        pi_guardrails.publish_guardrails_tree_locked(state, source, denied_roots=(str(alias),))
    assert not state.exists()


def test_first_guardrails_import_denies_shadow_during_preview_and_locked_publish(
    v02_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, env = _fake_pi(v02_env)
    manifest, source, _ = _mini_source(v02_env.root)
    _pin_mini_guardrails(monkeypatch, manifest)
    monkeypatch.setattr(bootstrap, "verify_guardrails_host_target", lambda *_a, **_kw: manifest)
    monkeypatch.setattr(
        bootstrap, "guardrails_evidence_state", lambda **_kw: CapabilityState.PASSED
    )
    options = bootstrap.BootstrapOptions(
        host=HostId.PI, profile="daily", guardrails=True, guardrails_source=str(source)
    )

    def build() -> SetupPlan:
        return bootstrap.build_bootstrap_plan(str(v02_env.root), env, options)

    shadow = v02_env.xdg_state / "node_modules"
    shadow.mkdir(mode=0o700)
    blocked = build()
    assert blocked.exit_code == ExitCode.CONFLICT_OR_DENIED
    assert blocked.blockers == ["tree_invalid"]
    assert blocked.next_action is not None and "Remove writable or shadowing" in blocked.next_action
    assert blocked.details["pi_daily"]["guardrails_materialization"] == "missing"
    assert not blocked.changes and blocked.prepare_locked is None
    assert not v02_env.sheba_state_dir.exists()
    shadow.rmdir()

    preview = build()
    assert not preview.blockers and preview.prepare_locked is not None
    assert not v02_env.sheba_state_dir.exists()

    def rebuild() -> SetupPlan:
        fresh = build()
        shadow.mkdir(mode=0o700)
        return fresh

    with pytest.raises(pi_guardrails.GuardrailsError, match="writable shadow node_modules") as exc:
        apply_setup_plan(preview, rebuild=rebuild, env=env)
    assert exc.value.hint == blocked.next_action
    assert not (v02_env.sheba_config_dir / "host.toml").exists()
    assert not (v02_env.sheba_global_dir / "config.toml").exists()
    store = pi_guardrails.guardrails_store_parent(v02_env.sheba_state_dir)
    assert not store.exists()

    shadow.rmdir()
    stage = pi_guardrails._stage_sealed_tree

    def stage_and_create_shadow(*args, **kwargs):
        stage(*args, **kwargs)
        shadow.mkdir(mode=0o700, exist_ok=True)

    monkeypatch.setattr(pi_guardrails, "_stage_sealed_tree", stage_and_create_shadow)
    with pytest.raises(pi_guardrails.GuardrailsError, match="writable shadow node_modules"):
        apply_setup_plan(build(), rebuild=build, env=env)
    assert not (v02_env.sheba_config_dir / "host.toml").exists()
    assert not (v02_env.sheba_global_dir / "config.toml").exists()
    assert list(store.iterdir()) == []


def test_bootstrap_non_directory_guardrails_cache_ancestor_keeps_tree_invalid(
    v02_env: HermeticEnv,
) -> None:
    _, env = _fake_pi(v02_env)
    v02_env.sheba_state_dir.mkdir(mode=0o700)
    invalid = v02_env.sheba_state_dir / "pi-daily"
    invalid.write_text("synthetic invalid cache ancestor", encoding="utf-8")
    result = run_sheba_subprocess(
        ["bootstrap", "pi", "--with-guardrails", "--dry-run", "--json"],
        env,
        cwd=v02_env.root,
    )
    assert result.returncode == 4, (result.stdout, result.stderr)
    assert json.loads(result.stdout)["blockers"] == ["tree_invalid"]
    assert not (v02_env.sheba_config_dir / "host.toml").exists()


def test_bootstrap_prepare_locked_runs_without_toml_changes(tmp_path: Path, v02_env: HermeticEnv):
    called: list[str] = []
    state_dir = v02_env.sheba_state_dir
    machine_cfg = v02_env.sheba_config_dir / "host.toml"
    global_cfg = v02_env.sheba_config_dir / "global" / "config.toml"
    from sheba.setup_plan import Snapshot

    def make_plan() -> SetupPlan:
        plan = SetupPlan(
            "bootstrap",
            HostId.PI,
            (Snapshot(global_cfg, None, None), Snapshot(machine_cfg, None, None)),
        )
        plan.changes.append({"target": "pi_daily", "action": "import", "key": "guardrails-0.24.2"})
        plan.details["guardrails_status"] = "unverified"

        def prep() -> None:
            called.append("prepare_locked")
            plan.details["guardrails_status"] = "qualified"

        plan.prepare_locked = prep
        return plan

    preview = make_plan()
    result = apply_setup_plan(preview, rebuild=make_plan, env=v02_env.env)
    assert called == ["prepare_locked"]
    assert result["status"] == "applied"
    assert result["guardrails_status"] == "qualified"
    assert state_dir.exists()


def test_bootstrap_interactive_guardrails_prompt_defaults_no(v02_env: HermeticEnv) -> None:
    _, env = _fake_pi(v02_env)
    prompts: list[str] = []

    def ask(prompt: str) -> str:
        prompts.append(prompt)
        return ""

    chosen = bootstrap.choose_bootstrap_options(
        str(v02_env.root),
        env,
        bootstrap.BootstrapOptions(host=HostId.PI, instance="native", profile="daily"),
        ask,
    )
    assert chosen.guardrails is False
    gr_prompts = [p for p in prompts if "Guardrails" in p]
    assert len(gr_prompts) == 1
    assert "overhead" in gr_prompts[0].lower()
    assert "rpc" in gr_prompts[0].lower()
    assert "[y/N]" in gr_prompts[0]


@pytest.mark.parametrize(
    "profile", [None, "pi-daily"], ids=["plain-pi", "daily-without-guardrails"]
)
def test_pi_tui_keeps_caller_loader_env_without_guardrails(
    v02_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch, profile: str | None
) -> None:
    _, env = _fake_pi(v02_env)
    if profile is not None:
        v02_env.write_global_config(
            'schema_version = 1\n[profiles.pi-daily]\nhost = "pi"\n'
            "[profiles.pi-daily.pi]\nguardrails = false\n"
        )
    inherited_loader_env = dict.fromkeys(_EXPECTED_GUARDRAILS_LOADER_ENV, "caller-value")
    inherited_loader_env.update({"BUN_OPTIONS": "caller-option", "JITI_DEBUG": "1"})
    monkeypatch.setattr(shims, "_launch_tty", lambda _: True)

    plan = shims._plan_launch(
        get_adapter(HostId.PI),
        profile,
        [],
        env | inherited_loader_env,
        str(v02_env.root),
        public_selectors=True,
        shim_dir=None,
        effective_uid_fn=os.geteuid,
    )
    assert inherited_loader_env.items() <= plan.final_env.items()
    assert inherited_loader_env.keys().isdisjoint(plan.injected_env_vars)
    shims._verify_launch_environment(plan)


def test_rpc_and_headless_immune_to_missing_or_corrupt_guardrails_cache(
    v02_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, env = _fake_pi(v02_env)
    inherited_loader_env = dict.fromkeys(_EXPECTED_GUARDRAILS_LOADER_ENV, "caller-value")
    env |= inherited_loader_env
    v02_env.write_global_config(
        "schema_version = 1\n"
        "[profiles.pi-daily]\n"
        'host = "pi"\n'
        'shim_name = "pi-daily"\n'
        'arg_precedence = "caller-wins"\n'
        "[profiles.pi-daily.pi]\n"
        'resource_loading = "additive"\n'
        'tools_add = ["+grep", "+find", "+ls", "+codemode"]\n'
        "engineering_rules = true\n"
        'prompt_templates = ["sheba-do", "sheba-review"]\n'
        "footer = true\n"
        "guardrails = true\n"
    )
    # Deliberately create a corrupted sealed Guardrails target!
    for d in (
        v02_env.sheba_state_dir,
        v02_env.sheba_state_dir / "pi-daily",
        v02_env.sheba_state_dir / "pi-daily" / "v1",
        v02_env.sheba_state_dir / "pi-daily" / "v1" / "guardrails",
        v02_env.sheba_state_dir
        / "pi-daily"
        / "v1"
        / "guardrails"
        / pi_guardrails.PI_GUARDRAILS_TREE_SHA256,
    ):
        d.mkdir(parents=True, exist_ok=True)
        d.chmod(0o700)
    corrupt = (
        v02_env.sheba_state_dir
        / "pi-daily"
        / "v1"
        / "guardrails"
        / pi_guardrails.PI_GUARDRAILS_TREE_SHA256
    )
    (corrupt / "corrupt.txt").write_text("bad", encoding="utf-8")

    monkeypatch.setattr(shims, "_launch_tty", lambda fd: False)

    def forbidden_probe(*args, **kwargs):
        pytest.fail("non-TUI Pi launch probed the sealed Guardrails cache")

    monkeypatch.setattr("sheba.hosts.pi.verify_sealed_guardrails_tree", forbidden_probe)
    for args in (["--mode", "rpc"], ["--print"], ["--mode", "json"]):
        plan = shims._plan_launch(
            get_adapter(HostId.PI),
            "pi-daily",
            args,
            env,
            str(v02_env.root),
            public_selectors=True,
            shim_dir=None,
            effective_uid_fn=os.geteuid,
        )
        assert "--no-extensions" not in plan.argv
        assert inherited_loader_env.items() <= plan.final_env.items()
        assert not any(Path(arg).is_relative_to(corrupt) for arg in plan.argv)
        pi_plan = plan.native.pi_daily
        assert pi_plan is not None
        assert pi_plan.guardrails == ()
        assert pi_plan.guardrails_state is not None
        assert pi_plan.guardrails_state.materialization == "not_checked"
        assert ("pi.guardrails", "excluded", "terminal_ui_only") in [
            (d.scope, d.action, d.reason) for d in pi_plan.decisions
        ]
        assert not any(d.action == "pending" for d in pi_plan.decisions)


def test_tui_endpoint_lock_beats_guardrails_and_check_json_never_leaks_pending(
    v02_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, env = _fake_pi(v02_env)
    origin = "http://127.0.0.1:9"
    v02_env.write_global_config(
        "schema_version = 1\n"
        "[profiles.pi-daily]\n"
        'host = "pi"\n'
        'shim_name = "pi-daily"\n'
        'default_model = "locked"\n'
        "[profiles.pi-daily.pi]\n"
        'tools_add = ["+codemode"]\n'
        "guardrails = true\n"
    )
    v02_env.write_host_toml(
        "schema_version = 1\n"
        "[providers.locked-p]\n"
        'protocol = "openai-compatible"\n'
        'auth_kind = "api-key"\n'
        'env_var = "LOCKED_KEY"\n'
        f'base_url = "{origin}/v1"\n'
        f'allowed_origins = ["{origin}"]\n'
        'visibility = "public"\n'
        "[models.locked]\n"
        'provider = "locked-p"\n'
        'remote_id = "m"\n'
        'visibility = "public"\n'
    )
    env_locked = env | {"LOCKED_KEY": "synthetic-key"}
    monkeypatch.setattr(shims, "_launch_tty", lambda fd: True)
    with pytest.raises(InvalidInputError) as exc:
        shims._plan_launch(
            get_adapter(HostId.PI),
            "pi-daily",
            [],
            env_locked,
            str(v02_env.root),
            public_selectors=True,
            shim_dir=None,
            effective_uid_fn=os.geteuid,
        )
    assert exc.value.exit_code == ExitCode.INVALID_INPUT_OR_SECURITY
    assert exc.value.code == "endpoint_lock_violation"

    chk = run_sheba_subprocess(
        ["check", "--host", "pi", "--profile", "daily", "--surface", "terminal-tui", "--json"],
        env_locked,
        cwd=v02_env.root,
    )
    assert chk.returncode == 0, (chk.stdout, chk.stderr)
    data = json.loads(chk.stdout)
    assert "endpoint_lock_violation" in data["blockers"]
    gr = data["readiness"]["launch"]["pi"]["guardrails"]
    assert gr["requested"] is True
    assert gr["planned"] is False
    assert gr["detail"] == "endpoint_lock_violation"
    assert not any(c["action"] == "pending" for c in data["readiness"]["launch"]["components"])
    assert data["readiness"]["launch"]["approval_verified"] is False
    assert data["runtime_observed"]["surface_verified"] is False

    for surface in ("t3-rpc", "headless-print"):
        non_tui = run_sheba_subprocess(
            ["check", "--host", "pi", "--profile", "daily", "--surface", surface, "--json"],
            env_locked,
            cwd=v02_env.root,
        )
        assert non_tui.returncode == 0, (non_tui.stdout, non_tui.stderr)
        report = json.loads(non_tui.stdout)
        assert "endpoint_lock_violation" in report["blockers"]
        launch = report["readiness"]["launch"]
        assert {"scope": "pi.guardrails", "action": "excluded", "reason": "terminal_ui_only"} in (
            launch["components"]
        )
        assert launch["pi"]["guardrails"] == {
            "requested": True,
            "planned": False,
            "version": "0.24.2",
            "materialization": "not_checked",
            "qualification": "unverified",
            "detail": None,
        }

    # Text diagnostics stay concise and include guardrails state.
    txt = run_sheba_subprocess(
        ["check", "--host", "pi", "--profile", "daily", "--surface", "terminal-tui"],
        env_locked,
        cwd=v02_env.root,
    )
    assert "guardrails=off/" in txt.stdout
    assert "endpoint_lock_violation" in txt.stdout

    invalid_source = v02_env.root / "invalid-guardrails-source"
    (invalid_source / "node_modules").mkdir(parents=True)
    for source_args in ([], ["--guardrails-source", str(invalid_source)]):
        result = run_sheba_subprocess(
            ["bootstrap", "pi", "--with-guardrails", *source_args, "--dry-run", "--json"],
            env_locked,
            cwd=v02_env.root,
        )
        assert result.returncode == 2, (result.stdout, result.stderr)
        report = json.loads(result.stdout)
        assert report["blockers"] == ["endpoint_lock_violation"]
        assert report["changes"] == []
        assert not v02_env.sheba_state_dir.exists()


def test_bootstrap_does_not_probe_existing_guardrails_intent(
    v02_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, env = _fake_pi(v02_env)
    v02_env.write_global_config(
        'schema_version = 1\n[profiles.pi-daily]\nhost = "pi"\n'
        'shim_name = "pi-daily"\n[profiles.pi-daily.pi]\nguardrails = true\n'
    )

    def forbidden_probe(*args, **kwargs):
        pytest.fail("ordinary bootstrap probed Guardrails materialization")

    for name in (
        "guardrails_sealed_root",
        "verify_sealed_guardrails_tree",
        "default_guardrails_source_dir",
        "read_and_verify_guardrails_source",
    ):
        monkeypatch.setattr(bootstrap, name, forbidden_probe)

    plan = bootstrap.build_bootstrap_plan(
        str(v02_env.root),
        env,
        bootstrap.BootstrapOptions(host=HostId.PI, profile="daily"),
    )
    assert not plan.blockers
    assert plan.details["guardrails_status"] == "unverified"
    assert plan.details["pi_daily"]["guardrails_requested"] is True
    assert plan.details["pi_daily"]["guardrails_materialization"] == "not_checked"
    assert plan.details["pi_daily"]["guardrails_qualification"] == "unverified"
    assert plan.next_action is not None and "--surface terminal-tui" in plan.next_action
    assert not v02_env.sheba_state_dir.exists()


@pytest.mark.parametrize("env_var", _EXPECTED_GUARDRAILS_LOADER_ENV)
def test_guardrails_loader_env_scrub_conflict_blocks_check_and_doctor(
    v02_env: HermeticEnv,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    env_var: str,
) -> None:
    _, env = _fake_pi(v02_env)
    env |= {env_var: "synthetic-private-value"}
    v02_env.write_global_config(
        'schema_version = 1\n[profiles.pi-daily]\nhost = "pi"\n'
        'shim_name = "pi-daily"\n[profiles.pi-daily.pi]\nguardrails = true\n'
    )
    v02_env.write_host_toml(
        f'schema_version = 1\n[mcp_env.private]\nenv_var = "{env_var}"\n'
        'visibility = "granted-projects"\n'
    )
    monkeypatch.setattr("sheba.hosts.pi.verify_sealed_guardrails_tree", lambda *_: "verified")
    monkeypatch.setattr("sheba.hosts.pi.verify_guardrails_host_target", lambda *_a, **_kw: None)
    monkeypatch.setattr(shims, "_launch_tty", lambda _: True)
    monkeypatch.setattr(cli, "_environment", lambda: env.copy())
    args = ["--host", "pi", "--profile", "daily", "--cwd", str(v02_env.root), "--json"]

    plan = shims._plan_launch(
        get_adapter(HostId.PI),
        "pi-daily",
        [],
        env,
        str(v02_env.root),
        public_selectors=True,
        shim_dir=None,
        effective_uid_fn=os.geteuid,
    )
    assert plan.native.env_updates[env_var] == _EXPECTED_GUARDRAILS_LOADER_ENV[env_var]
    assert env_var not in plan.final_env
    with pytest.raises(ConflictOrDeniedError) as exc:
        shims._verify_launch_environment(plan)
    assert exc.value.code == "env_scrub_violation"
    assert exc.value.exit_code == ExitCode.CONFLICT_OR_DENIED

    for command in ("check", "doctor"):
        assert cli.main([command, *args, "--surface", "terminal-tui"]) == 0
        output = capsys.readouterr().out
        report = json.loads(output)
        assert "env_scrub_violation" in report["blockers"]
        launch = report["readiness"]["launch"]
        assert {
            "scope": "pi.guardrails",
            "action": "blocked",
            "reason": "env_scrub_violation",
        } in launch["components"]
        assert launch["pi"]["guardrails"]["planned"] is False
        assert launch["pi"]["guardrails"]["detail"] == "env_scrub_violation"
        assert "synthetic-private-value" not in output

        assert cli.main([command, *args, "--surface", "headless-print"]) == 0
        assert "env_scrub_violation" not in json.loads(capsys.readouterr().out)["blockers"]


def _seal_mini_guardrails(
    v02_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch
) -> tuple[ComponentManifest, Path]:
    manifest, src, _ = _mini_source(v02_env.root)
    _pin_mini_guardrails(monkeypatch, manifest)
    monkeypatch.setattr(pi_guardrails, "PI_GUARDRAILS_TREE_SHA256", manifest.object.tree_digest)
    monkeypatch.setattr("sheba.hosts.pi.PI_GUARDRAILS_TREE_SHA256", manifest.object.tree_digest)
    monkeypatch.setattr(
        "sheba.hosts.pi.guardrails_sealed_root",
        lambda state_dir, tree_sha256=manifest.object.tree_digest: (
            pi_guardrails.guardrails_store_parent(state_dir) / tree_sha256
        ),
    )
    monkeypatch.setattr(
        "sheba.hosts.pi.guardrails_entry_paths",
        lambda state_dir, tree_sha256=manifest.object.tree_digest: tuple(
            str(pi_guardrails.guardrails_store_parent(state_dir) / tree_sha256 / entry)
            for entry in pi_guardrails.PI_GUARDRAILS_ORDERED_ENTRIES
        ),
    )
    monkeypatch.setattr(
        "sheba.hosts.pi.guardrails_evidence_state",
        lambda **_kw: CapabilityState.PASSED,
    )
    sealed = pi_guardrails.publish_guardrails_tree_locked(
        v02_env.sheba_state_dir, source=src, manifest=manifest
    )
    return manifest, sealed


@pytest.mark.parametrize("conflict", ["store", "shadow"])
def test_blocked_bootstrap_preserves_a_verified_cache(
    v02_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch, conflict: str
) -> None:
    _, env = _fake_pi(v02_env)
    manifest, sealed = _seal_mini_guardrails(v02_env, monkeypatch)
    before = sealed.stat().st_ino
    if conflict == "store":

        def deny_store(*args, **kwargs):
            raise ConflictOrDeniedError("synthetic overlap", code="pi_daily_store_overlap")

        monkeypatch.setattr(bootstrap, "guard_store_destination", deny_store)
    else:
        (v02_env.xdg_state / "node_modules").mkdir(mode=0o700)
    plan = bootstrap.build_bootstrap_plan(
        str(v02_env.root), env, bootstrap.BootstrapOptions(host=HostId.PI, guardrails=True)
    )
    assert plan.blockers == ["tree_invalid"]
    assert plan.next_action is not None
    assert "corrupt" not in plan.next_action.lower()
    assert "remove the" not in plan.next_action.lower()
    assert ("store" if conflict == "store" else "node_modules") in plan.next_action
    assert sealed.stat().st_ino == before
    assert (
        pi_guardrails.verify_sealed_guardrails_tree(v02_env.sheba_state_dir, manifest=manifest)
        == "verified"
    )


@pytest.mark.skipif(os.execve not in os.supports_fd, reason="requires descriptor execution")
@pytest.mark.parametrize(
    ("args", "requested", "mismatch", "host_checks", "version_reads", "hashes"),
    [
        pytest.param([], True, None, 2, 0, 3, id="qualified-tui"),
        pytest.param(["--mode", "rpc"], True, None, 0, 2, 5, id="rpc"),
        pytest.param([], False, None, 0, 2, 5, id="disabled"),
        pytest.param([], True, "release", 2, 2, 5, id="different-release-target"),
        pytest.param([], True, "roots", 2, 2, 5, id="different-denied-roots"),
    ],
)
def test_guardrails_standalone_launch_verification_count(
    v02_env: HermeticEnv,
    monkeypatch: pytest.MonkeyPatch,
    args: list[str],
    requested: bool,
    mismatch: str | None,
    host_checks: int,
    version_reads: int,
    hashes: int,
) -> None:
    binary, env = _fake_pi(v02_env)
    inherited_loader_env = dict.fromkeys(_EXPECTED_GUARDRAILS_LOADER_ENV, "caller-value")
    env |= inherited_loader_env
    # A synthetic ELF header suffices because the test intercepts exec. Use real
    # hashing and inventory checks for the executable and its package metadata.
    elf = b"\x7fELFsynthetic Pi standalone binary"
    binary.write_bytes(elf)
    package = binary.with_name("package.json").read_bytes()
    digest = hashlib.sha256(elf).hexdigest()
    members = (
        InventoryMember(
            "package.json", "file", len(package), False, hashlib.sha256(package).hexdigest()
        ),
        InventoryMember("pi", "file", len(elf), True, digest),
    )
    distribution = HostDistribution(
        archive_digest="0" * 64,
        tree_digest=inventory_fingerprint([asdict(member) for member in members]),
        members=members,
    )
    manifest, sealed = _seal_mini_guardrails(v02_env, monkeypatch)
    try:
        target = replace(
            manifest.target,
            artifact_digest=digest,
            runtime=replace(manifest.target.runtime, digest=digest),
            loader=replace(manifest.target.loader, digest=digest),
            distribution=distribution,
            platform=sys.platform,
            architecture=os.uname().machine,
        )
        standalone_target = (
            target
            if mismatch != "release"
            else replace(target, distribution=replace(distribution, archive_digest="1" * 64))
        )
        monkeypatch.setattr(inventory, "pi_standalone_target", lambda: standalone_target)
        monkeypatch.setattr(inventory, "PI_STANDALONE_DIGEST", digest)
        monkeypatch.setattr(
            pi_guardrails, "load_guardrails_manifest", lambda: replace(manifest, target=target)
        )
        v02_env.write_global_config(
            "schema_version = 1\n"
            "[profiles.pi-daily]\n"
            'host = "pi"\n'
            "[profiles.pi-daily.pi]\n"
            'tools_add = ["+grep"]\n'
            f"guardrails = {str(requested).lower()}\n"
        )
        denied_root = v02_env.root / "restricted-codex"
        denied_root.mkdir(mode=0o700)
        version_roots = (str(denied_root),)
        if mismatch == "roots":
            version_roots += (str(v02_env.root / "other-restricted"),)
            monkeypatch.setattr(
                shim_state, "_denied_machine_instance_roots", lambda *a, **kw: version_roots
            )
        v02_env.write_host_toml(
            "schema_version = 1\n"
            "[hosts.codex.instances.restricted]\n"
            f"root_dir = {json.dumps(str(denied_root))}\n"
            'visibility = "granted-projects"\n'
        )
        monkeypatch.setattr(shims, "_launch_tty", lambda fd: True)
        verify_target = Mock(wraps=pi_host.verify_guardrails_host_target)
        verify_tree = Mock(wraps=pi_host.verify_sealed_guardrails_tree)
        verify_distribution = Mock(wraps=inventory.verify_distribution)
        read_version = Mock(wraps=shim_state.read_host_package_version)
        open_artifact = Mock(wraps=shim_state.open_digest_pinned_artifact)
        monkeypatch.setattr(pi_host, "verify_guardrails_host_target", verify_target)
        monkeypatch.setattr(pi_host, "verify_sealed_guardrails_tree", verify_tree)
        monkeypatch.setattr(inventory, "verify_distribution", verify_distribution)
        monkeypatch.setattr(shim_state, "read_host_package_version", read_version)
        monkeypatch.setattr(shim_state, "open_digest_pinned_artifact", open_artifact)

        def capture_exec(argv, env, cwd, *, binary_fd):
            assert argv[0] == str(binary)
            assert os.path.samestat(os.fstat(binary_fd), binary.stat())
            assert verify_distribution.call_args.args[:3] == (standalone_target, binary, binary_fd)
            assert any(Path(arg).is_relative_to(sealed) for arg in argv) == bool(host_checks)
            expected_loader_env = (
                _EXPECTED_GUARDRAILS_LOADER_ENV if host_checks else inherited_loader_env
            )
            assert expected_loader_env.items() <= env.items()
            raise SystemExit(0)

        monkeypatch.setattr(shims, "_exec_host", capture_exec)
        with pytest.raises(SystemExit) as stopped:
            shims.launch_host(HostId.PI, "pi-daily", args, env, v02_env.root)
        assert stopped.value.code == 0
        assert open_artifact.call_args_list == [call(str(binary), digest)] * hashes
        denied_roots = (str(denied_root),)
        expected_target_check = call(str(binary), denied_roots=denied_roots)
        assert verify_target.call_args_list == [expected_target_check] * host_checks
        assert verify_tree.call_count == (host_checks + 1 if host_checks else 0)
        assert (
            read_version.call_args_list
            == [call(HostId.PI, str(binary), denied_roots=version_roots)] * version_reads
        )
    finally:
        _unlock_tree(v02_env.sheba_state_dir / "pi-daily")


def test_tui_qualified_launch_env_scrub_argv_order_and_conflicts(
    v02_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary, env = _fake_pi(v02_env)
    manifest, sealed = _seal_mini_guardrails(v02_env, monkeypatch)
    monkeypatch.setattr(pi_host, "verify_guardrails_host_target", lambda *_a, **_kw: manifest)
    read_version = Mock(wraps=shim_state.read_host_package_version)
    monkeypatch.setattr(shim_state, "read_host_package_version", read_version)
    try:
        v02_env.write_global_config(
            "schema_version = 1\n"
            "[profiles.pi-daily]\n"
            'host = "pi"\n'
            'shim_name = "pi-daily"\n'
            "[profiles.pi-daily.pi]\n"
            'resource_loading = "additive"\n'
            'tools_add = ["+grep", "+find", "+ls", "+codemode"]\n'
            "footer = true\n"
            "guardrails = true\n"
        )
        dirty_env = (
            env
            | dict.fromkeys(_EXPECTED_GUARDRAILS_LOADER_ENV, "caller-value")
            | {
                "NODE_OPTIONS": "--require=/evil.js",
                "NODE_PATH": "/evil",
                "BUN_OPTIONS": "--preload=/evil.js",
                "JITI_CACHE": "1",
                "JITI_UNLISTED_SETTING": "1",
                "BUN_UNLISTED_SETTING": "1",
            }
        )
        monkeypatch.setattr(shims, "_launch_tty", lambda fd: True)
        plan = shims._plan_launch(
            get_adapter(HostId.PI),
            "pi-daily",
            [],
            dirty_env,
            str(v02_env.root),
            public_selectors=True,
            shim_dir=None,
            effective_uid_fn=os.geteuid,
        )
        read_version.assert_called_once_with(HostId.PI, str(binary), denied_roots=())
        assert "--no-extensions" in plan.argv
        e_vals = [plan.argv[i + 1] for i, tok in enumerate(plan.argv) if tok == "-e"]
        assert e_vals == [
            "builtin:codemode",
            str(sealed / "node_modules/@aliou/pi-guardrails/extensions/guardrails/index.ts"),
            str(sealed / "node_modules/@aliou/pi-guardrails/extensions/permission-gate/index.ts"),
            str(
                pi_daily_store.planned_asset_path(
                    v02_env.sheba_state_dir, "extensions/sheba-pi-footer.ts"
                )
            ),
        ]
        assert _EXPECTED_GUARDRAILS_LOADER_ENV.items() <= plan.final_env.items()
        assert set(_EXPECTED_GUARDRAILS_LOADER_ENV) <= plan.injected_env_vars
        for scrubbed in (
            "NODE_OPTIONS",
            "NODE_PATH",
            "BUN_OPTIONS",
            "JITI_CACHE",
            "JITI_UNLISTED_SETTING",
            "BUN_UNLISTED_SETTING",
        ):
            assert scrubbed not in plan.final_env
        shims._verify_launch_environment(plan)
        for env_var in (*_EXPECTED_GUARDRAILS_LOADER_ENV, "JITI_UNEXPECTED"):
            polluted = replace(plan, final_env=plan.final_env | {env_var: "drifted"})
            with pytest.raises(ConflictOrDeniedError, match="loader environment binding mismatch"):
                shims._verify_launch_environment(polluted)
        pi_daily_store.publish_public_assets_locked(
            v02_env.sheba_state_dir, ["extensions/sheba-pi-footer.ts"]
        )
        assert verify_pi_daily_pre_handoff(plan.native.pi_daily, state_dir=v02_env.sheba_state_dir)

        # Missing evidence blocks planning before the resource version check.
        read_version.reset_mock()
        with monkeypatch.context() as unqualified:
            unqualified.setattr(
                pi_host, "guardrails_evidence_state", lambda **_kw: CapabilityState.UNVERIFIED
            )
            with pytest.raises(ConflictOrDeniedError) as unverified:
                shims._plan_launch(
                    get_adapter(HostId.PI),
                    "pi-daily",
                    [],
                    dirty_env,
                    str(v02_env.root),
                    public_selectors=True,
                    shim_dir=None,
                    effective_uid_fn=os.geteuid,
                )
        assert unverified.value.code == "pi_guardrails_unverified"
        assert unverified.value.detail == "evidence_missing"
        read_version.assert_not_called()

        # Caller disabling codemode keeps codemode out of -e replay!
        no_cm = shims._plan_launch(
            get_adapter(HostId.PI),
            "pi-daily",
            ["--exclude-tools", "codemode"],
            dirty_env,
            str(v02_env.root),
            public_selectors=True,
            shim_dir=None,
            effective_uid_fn=os.geteuid,
        )
        no_cm_e = [no_cm.argv[i + 1] for i, tok in enumerate(no_cm.argv) if tok == "-e"]
        assert "builtin:codemode" not in no_cm_e
        assert no_cm_e[0].endswith("extensions/guardrails/index.ts")

        # Caller -ne rejected as extension_conflict.
        with pytest.raises(ConflictOrDeniedError) as ne_exc:
            shims._plan_launch(
                get_adapter(HostId.PI),
                "pi-daily",
                ["--no-extensions"],
                dirty_env,
                str(v02_env.root),
                public_selectors=True,
                shim_dir=None,
                effective_uid_fn=os.geteuid,
            )
        assert ne_exc.value.code == "pi_guardrails_unverified"
        assert ne_exc.value.detail == "extension_conflict"

        # Unknown resume workspace rejected as workspace_unknown.
        with pytest.raises(ConflictOrDeniedError) as ws_exc:
            shims._plan_launch(
                get_adapter(HostId.PI),
                "pi-daily",
                ["--continue"],
                dirty_env,
                str(v02_env.root),
                public_selectors=True,
                shim_dir=None,
                effective_uid_fn=os.geteuid,
            )
        assert ws_exc.value.code == "pi_guardrails_unverified"
        assert ws_exc.value.detail == "workspace_unknown"

        # Auto-discovered third-party extension rejected as extension_conflict.
        third_party = v02_env.pi_agent_dir / "extensions" / "delegate.ts"
        third_party.parent.mkdir(parents=True, exist_ok=True)
        third_party.write_text("export default () => {}\n", encoding="utf-8")
        with pytest.raises(ConflictOrDeniedError) as ext_exc:
            shims._plan_launch(
                get_adapter(HostId.PI),
                "pi-daily",
                [],
                dirty_env,
                str(v02_env.root),
                public_selectors=True,
                shim_dir=None,
                effective_uid_fn=os.geteuid,
            )
        assert ext_exc.value.code == "pi_guardrails_unverified"
        assert ext_exc.value.detail == "extension_conflict"
        third_party.unlink()

        # Provider binding stripped by loader env scrub fails closed (never faked as present).
        v02_env.write_host_toml(
            "schema_version = 1\n"
            "[providers.bad-env]\n"
            'protocol = "openai-compatible"\n'
            'auth_kind = "api-key"\n'
            'env_var = "BUN_API_KEY"\n'
            'base_url = "https://example.invalid/v1"\n'
            'visibility = "public"\n'
            "[models.m]\n"
            'provider = "bad-env"\n'
            'remote_id = "m"\n'
            'visibility = "public"\n'
        )
        v02_env.write_global_config(
            "schema_version = 1\n"
            "[profiles.pi-daily]\n"
            'host = "pi"\n'
            'default_model = "m"\n'
            "[profiles.pi-daily.pi]\n"
            "guardrails = true\n"
        )
        scrub_plan = shims._plan_launch(
            get_adapter(HostId.PI),
            "pi-daily",
            [],
            dirty_env | {"BUN_API_KEY": "synthetic-secret"},
            str(v02_env.root),
            public_selectors=True,
            shim_dir=None,
            effective_uid_fn=os.geteuid,
        )
        assert "BUN_API_KEY" not in scrub_plan.final_env
        with pytest.raises(MissingBindingError) as env_exc:
            shims._verify_launch_environment(scrub_plan)
        assert env_exc.value.code == "missing_env_var"
    finally:
        _unlock_tree(v02_env.sheba_state_dir / "pi-daily")


def test_completions_include_guardrails_flags_and_dir_context() -> None:
    for shell in ("bash", "zsh"):
        script = completion_script(shell)
        assert "--with-guardrails" in script
        assert "--guardrails" in script
        assert "--guardrails-source" in script
    fish = completion_script("fish")
    assert "-l with-guardrails" in fish
    assert "-l guardrails" in fish
    assert "-l guardrails-source" in fish
    assert "compgen -d" in completion_script("bash")
    assert "_files -/" in completion_script("zsh")
    assert "__fish_complete_directories" in fish
    with subprocess.Popen(
        ["bash", "-n"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as proc:
        _, err = proc.communicate(completion_script("bash"))
        assert proc.returncode == 0, err
