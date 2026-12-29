"""L0/L1/L2 tests for Sheba v0.3.1 Pi Daily assets, store, bootstrap, launch, and diagnostics."""

from __future__ import annotations

import hashlib
import json
import os
import pty
import runpy
import select
import shutil
import stat
import subprocess
import sys
import tarfile
import time
from collections.abc import Sequence
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from zipfile import ZipFile

import pytest

from conftest import HermeticEnv, init_git_repo, run_sheba_subprocess
from sheba import pi_daily, pi_daily_store, pi_guardrails, resources, starters
from sheba.config import load_config
from sheba.hosts.pi import _matches_footer, verify_pi_daily_pre_handoff
from sheba.resources.collect import collect_skill
from sheba.safeio import sha256_bytes
from sheba.surfaces import PI_DAILY_FOOTER, PI_FOOTER
from sheba.types import (
    CapabilityState,
    ConflictOrDeniedError,
    ExitCode,
    HostId,
    InvalidInputError,
    PathError,
    SourceLayer,
    StateIOError,
    Surface,
    Visibility,
)

_CHECKOUT = Path(__file__).resolve().parents[1]
_DIST_ROOT = _CHECKOUT / "src" / "sheba" / "data" / "pi-daily" / "v1"

_APPENDIX_EXPECTED = {
    "rules/sheba-engineering.md": (
        223,
        "2b3eceb5b213b4648915f0c59ff942c487104b29bcfc4aee7174d12f86c6cdd3",
    ),
    "skills/sheba-repo-navigation/SKILL.md": (
        356,
        "c731aab933cc1a7b02920228510b08bb368a111f5a75d56c77db97ccb5cfb60a",
    ),
    "skills/sheba-safe-scripting/SKILL.md": (
        374,
        "b5d20f68f41a85a3c04b8c225e40aca594d21fd6b2a9c255a45228e10c113270",
    ),
    "skills/sheba-adversarial-review/SKILL.md": (
        374,
        "626826b6f816718ad01a68265a66156d9d1f8089ecaa9b9e0f3970ae525de305",
    ),
    "prompts/sheba-do.md": (
        180,
        "0a4db79d0a506abc49aaadf6f257c0b99886c1e94b9ed231d02c209aea1e2e5e",
    ),
    "prompts/sheba-review.md": (
        244,
        "f44b63753d7c418d8b52ae8cb3c7c6c8f88274b29d40b47cd9c9669869f40160",
    ),
    "skills/sheba-repo-navigation/LICENSE": (
        1066,
        "17bcf232ac89789a20fafa4bc8970dfa407e5ace1a315c42f8512f6abb93da53",
    ),
    "skills/sheba-safe-scripting/LICENSE": (
        1066,
        "17bcf232ac89789a20fafa4bc8970dfa407e5ace1a315c42f8512f6abb93da53",
    ),
    "skills/sheba-adversarial-review/LICENSE": (
        1066,
        "17bcf232ac89789a20fafa4bc8970dfa407e5ace1a315c42f8512f6abb93da53",
    ),
}

_R1_CATALOG_DIGESTS = {
    "pi-lite.json": "015c201dcc43fb5a5191a280aa3c86fb4bd649ed3dae7c0fbcecf5337090e6f2",
    "pi-footer.ts": "f842b1a74b4cb51f869062f840c19be4bb2f5009417c64581a92c7ead0482981",
}


def _fake_pi(henv: HermeticEnv, version: str = "1.10.0") -> tuple[Path, dict[str, str]]:
    binary = henv.root / "pi-distribution" / "pi"
    binary.parent.mkdir(exist_ok=True)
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


def _write_pi_capture_launcher(henv: HermeticEnv, record_path: Path) -> Path:
    binary = henv.root / "pi-distribution" / "pi"
    binary.parent.mkdir(exist_ok=True)
    binary.write_text(
        f"""#!{sys.executable}
import json, os, sys
from pathlib import Path
Path({str(record_path)!r}).write_text(json.dumps({{
    "argv": sys.argv[1:],
    "env": dict(os.environ),
    "cwd": os.getcwd(),
}}), encoding="utf-8")
""",
        encoding="utf-8",
    )
    binary.chmod(0o700)
    (binary.parent / "package.json").write_text(
        json.dumps(
            {
                "name": "@earendil-works/pi-coding-agent",
                "version": "1.10.0",
                "bin": {"pi": "pi"},
            }
        ),
        encoding="utf-8",
    )
    return binary


def test_pi_daily_distribution_assets_and_manifest_pins() -> None:
    actual_files = sorted(
        path.relative_to(_DIST_ROOT).as_posix() for path in _DIST_ROOT.rglob("*") if path.is_file()
    )
    assert len(actual_files) == 11
    assert actual_files == sorted(pi_daily.PI_DAILY_ALL_RELPATHS)

    root_license = (_CHECKOUT / "LICENSE").read_bytes()
    for relpath, (size, digest) in _APPENDIX_EXPECTED.items():
        data = (_DIST_ROOT / relpath).read_bytes()
        assert (len(data), sha256_bytes(data)) == (size, digest), relpath
        if relpath.endswith("/LICENSE"):
            assert data == root_license

    manifest_raw = (_DIST_ROOT / "manifest.json").read_bytes()
    assert len(manifest_raw) == pi_daily.PI_DAILY_MANIFEST_BYTES
    assert sha256_bytes(manifest_raw) == pi_daily.PI_DAILY_MANIFEST_SHA256
    manifest = pi_daily.parse_pi_daily_manifest(manifest_raw)
    assert manifest.schema_version == 1
    assert manifest.id == "pi-daily"
    assert manifest.revision == 1
    assert manifest.pi_version == "1.10.0"
    assert {entry.path for entry in manifest.files} == set(pi_daily.PI_DAILY_FILES)
    comp_map = {comp.id: comp for comp in manifest.components}
    assert comp_map["pi.footer"].surfaces == (Surface.TERMINAL_TUI,)
    assert comp_map["pi.guardrails"].surfaces == (Surface.TERMINAL_TUI,)
    assert comp_map["pi.guardrails"].files == ()
    assert comp_map["pi.engineering_rules"].surfaces is None

    assert PI_DAILY_FOOTER.content_size == pi_daily.PI_DAILY_FOOTER_PIN.bytes
    assert PI_DAILY_FOOTER.content_digest == pi_daily.PI_DAILY_FOOTER_PIN.sha256
    assert PI_FOOTER.content_digest == _R1_CATALOG_DIGESTS["pi-footer.ts"]
    for name, expected_digest in _R1_CATALOG_DIGESTS.items():
        data = (_CHECKOUT / "src" / "sheba" / "presets" / "catalog" / name).read_bytes()
        assert sha256_bytes(data) == expected_digest


@pytest.mark.parametrize("changed_pin", ["footer", "policy"])
def test_guardrails_requires_a_fresh_observation_for_changed_pin(
    monkeypatch: pytest.MonkeyPatch, changed_pin: str
) -> None:
    # Rebuild the table after the distribution changes, just like a fresh process.
    # Patching the imported pin after table construction would miss a coupled snapshot.
    if changed_pin == "footer":
        pin = pi_daily.PI_DAILY_FOOTER_PIN
        monkeypatch.setattr(
            pi_daily,
            "PI_DAILY_FOOTER_PIN",
            pi_daily.PiDailyFilePin(pin.path, pin.bytes, "0" * 64),
        )
    else:
        monkeypatch.setattr(
            pi_daily,
            "PI_DAILY_LAUNCHER_POLICY_REVISION",
            pi_daily.PI_DAILY_LAUNCHER_POLICY_REVISION + 1,
        )
    state = runpy.run_path(pi_guardrails.__file__)["guardrails_evidence_state"]
    for codemode in (False, True):
        assert (
            pi_guardrails.guardrails_evidence_state(footer_enabled=True, codemode_enabled=codemode)
            is CapabilityState.PASSED
        )
        assert state(footer_enabled=True, codemode_enabled=codemode) is CapabilityState.UNVERIFIED
        no_footer = (
            CapabilityState.PASSED if changed_pin == "footer" else CapabilityState.UNVERIFIED
        )
        assert state(footer_enabled=False, codemode_enabled=codemode) is no_footer


def test_guardrails_requires_a_fresh_observation_for_changed_loader_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_dumps = json.dumps

    def changed_native_modules(obj, **kwargs):
        if obj == pi_guardrails._GUARDRAILS_NATIVE_MODULES:
            obj = (*obj, "@aliou/pi-guardrails/src/shared")
        return real_dumps(obj, **kwargs)

    monkeypatch.setattr(json, "dumps", changed_native_modules)
    state = runpy.run_path(pi_guardrails.__file__)["guardrails_evidence_state"]
    assert state(footer_enabled=False, codemode_enabled=False) is CapabilityState.UNVERIFIED


def test_pi_daily_manifest_parser_rejects_malformed_inputs() -> None:
    raw = (_DIST_ROOT / "manifest.json").read_bytes()
    doc = json.loads(raw.decode("utf-8"))

    # Duplicate keys
    dup = b'{"a":1,"a":2}\n'
    with pytest.raises(ConflictOrDeniedError) as exc:
        pi_daily.parse_pi_daily_manifest(dup, expected_sha256=None)
    assert exc.value.code == "pi_daily_asset_invalid"

    # Digest mismatch
    with pytest.raises(ConflictOrDeniedError) as exc:
        pi_daily.parse_pi_daily_manifest(raw + b" ")
    assert exc.value.code == "pi_daily_asset_invalid"

    def encode(payload: dict[str, object]) -> bytes:
        return (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")

    # Unknown top-level field
    bad_top = dict(doc, extra=True)
    with pytest.raises(ConflictOrDeniedError):
        pi_daily.parse_pi_daily_manifest(encode(bad_top), expected_sha256=None)

    # Unsupported surface string
    bad_surface = json.loads(raw.decode("utf-8"))
    bad_surface["components"][1]["surfaces"] = ["terminal-tui"]
    with pytest.raises(ConflictOrDeniedError):
        pi_daily.parse_pi_daily_manifest(encode(bad_surface), expected_sha256=None)

    # Path traversal / hidden / unsupported extension
    for bad_path in ("../evil.md", "/abs.md", "rules/.hidden.md", "rules/a\\b.md", "bin/run.sh"):
        bad = json.loads(raw.decode("utf-8"))
        bad["files"][0]["path"] = bad_path
        with pytest.raises(ConflictOrDeniedError):
            pi_daily.parse_pi_daily_manifest(encode(bad), expected_sha256=None)

    # Unsorted files
    unsorted = json.loads(raw.decode("utf-8"))
    unsorted["files"] = list(reversed(unsorted["files"]))
    with pytest.raises(ConflictOrDeniedError):
        pi_daily.parse_pi_daily_manifest(encode(unsorted), expected_sha256=None)


def test_wheel_and_sdist_include_exact_pi_daily_files_and_isolated_install(
    v02_env: HermeticEnv,
) -> None:
    uv = shutil.which("uv")
    assert uv is not None, "uv is required for wheel/sdist packaging checks"

    def run_uv(*args: str) -> None:
        result = subprocess.run(
            [uv, *args], cwd=_CHECKOUT, capture_output=True, text=True, check=False, timeout=60
        )
        assert result.returncode == 0, result.stderr

    expected_rel = set(pi_daily.PI_DAILY_ALL_RELPATHS)
    theme_root = _CHECKOUT / "assets" / "pi-themes"
    theme_files = {
        "sheba-lytmode": ("sheba-lytmode.json", "sheba-lytmode.LICENSE.txt"),
        "sheba-tide": ("sheba-tide.json",),
        "catppuccin-mocha": ("catppuccin-mocha.json", "catppuccin-mocha.LICENSE.txt"),
    }
    wheel_themes = {rel for filenames in theme_files.values() for rel in filenames}
    with TemporaryDirectory(dir=v02_env.root) as dist:
        # The default builds the sdist and then builds the wheel from that sdist.
        run_uv("build", "--offline", "--out-dir", dist)
        (wheel,) = Path(dist).glob("sheba-*.whl")
        (sdist,) = Path(dist).glob("sheba-*.tar.gz")

        wheel_prefix = "sheba/data/pi-daily/v1/"
        with ZipFile(wheel) as zf:
            names = zf.namelist()
            found = [name for name in names if name.startswith(wheel_prefix)]
            assert len(found) == len(set(found)) == 11
            assert {name.removeprefix(wheel_prefix) for name in found} == expected_rel
            for rel in expected_rel:
                assert zf.read(wheel_prefix + rel) == (_DIST_ROOT / rel).read_bytes()
            for r1_name, r1_digest in _R1_CATALOG_DIGESTS.items():
                assert sha256_bytes(zf.read(f"sheba/presets/catalog/{r1_name}")) == r1_digest
            theme_prefix = "sheba/_bundled_pi_themes/"
            found_themes = [
                name.removeprefix(theme_prefix) for name in names if name.startswith(theme_prefix)
            ]
            assert sorted(found_themes) == sorted(wheel_themes)
            for rel in found_themes:
                assert zf.read(theme_prefix + rel) == (theme_root / rel).read_bytes()

        with tarfile.open(sdist, "r:gz") as tf:
            members = [m.name for m in tf.getmembers() if m.isfile()]
            sdist_marker = "/src/sheba/data/pi-daily/v1/"
            found_sdist = [name for name in members if sdist_marker in name]
            assert len(found_sdist) == len(set(found_sdist)) == 11
            assert {name.split(sdist_marker, 1)[1] for name in found_sdist} == expected_rel
            for name in found_sdist:
                rel = name.split(sdist_marker, 1)[1]
                extracted = tf.extractfile(name)
                assert extracted is not None
                assert extracted.read() == (_DIST_ROOT / rel).read_bytes()
            theme_marker = "/assets/pi-themes/"
            found_themes = [name for name in members if theme_marker in name]
            assert sorted(name.split(theme_marker, 1)[1] for name in found_themes) == sorted(
                wheel_themes | {"README.md"}
            )
            for name in found_themes:
                rel = name.split(theme_marker, 1)[1]
                extracted = tf.extractfile(name)
                assert extracted is not None
                assert extracted.read() == (theme_root / rel).read_bytes()

        install_root = v02_env.root / "isolated-wheel"
        run_uv("venv", "--offline", "--python", sys.executable, str(install_root))
        run_uv(
            "pip",
            "install",
            "--offline",
            "--no-build",
            "--no-compile",
            "--link-mode",
            "copy",
            "--python",
            str(install_root / "bin" / "python"),
            str(wheel),
        )

    outside = v02_env.root / "outside-cwd"
    outside.mkdir()
    probe = subprocess.run(
        [
            str(install_root / "bin" / "python"),
            "-I",
            "-c",
            (
                "import hashlib, json; "
                "from sheba import pi_daily_store, pi_themes, resources, starters; "
                "root = pi_daily_store.pi_daily_distribution_root(); "
                "skills = resources.pi_daily_bundled_skills(); "
                "kit = starters.load_standard_starter(); "
                "print(json.dumps({"
                "'root': str(root), "
                "'skills': sorted(skills), "
                "'daily_tools': list(kit.global_config.profiles['pi-daily'].pi.tools_add), "
                "'footer_bytes': len(pi_daily_store.read_verified_distribution_asset("
                "'extensions/sheba-pi-footer.ts')), "
                "'themes': {theme: {name: hashlib.sha256(data).hexdigest() "
                "for name, data in pi_themes.load_pi_theme_files(theme).items()} "
                f"for theme in {list(theme_files)!r}}}"
                "}))"
            ),
        ],
        cwd=outside,
        env=v02_env.env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert probe.returncode == 0, probe.stderr
    payload = json.loads(probe.stdout)
    assert not Path(payload["root"]).resolve().is_relative_to(_CHECKOUT)
    assert payload["skills"] == sorted(pi_daily.PI_DAILY_SKILL_IDS)
    assert payload["daily_tools"] == ["+grep", "+find", "+ls", "+codemode"]
    assert payload["footer_bytes"] == pi_daily.PI_DAILY_FOOTER_PIN.bytes
    assert payload["themes"] == {
        theme: {rel: sha256_bytes((theme_root / rel).read_bytes()) for rel in filenames}
        for theme, filenames in theme_files.items()
    }


def test_pi_daily_store_publish_reuse_tamper_overlap_and_root_rejection(
    v02_env: HermeticEnv,
) -> None:
    state_dir = v02_env.sheba_state_dir
    rel = pi_daily.PI_DAILY_ENGINEERING_RULES_RELPATH
    pin = pi_daily.PI_DAILY_FILES[rel]

    # Readonly check does not create directories when absent.
    assert pi_daily_store.verify_sealed_asset_readonly(state_dir, rel) is False
    assert not state_dir.exists()

    # Root publication rejected.
    with pytest.raises(ConflictOrDeniedError) as exc:
        pi_daily_store.publish_public_assets_locked(
            state_dir, [rel], env=v02_env.env, effective_uid_fn=lambda: 0
        )
    assert exc.value.exit_code is ExitCode.CONFLICT_OR_DENIED

    # Publish & verify exact sealed permissions.
    published = pi_daily_store.publish_public_assets_locked(state_dir, [rel], env=v02_env.env)
    sealed_file = published[rel]
    assert sealed_file == pi_daily_store.planned_asset_path(state_dir, rel)
    assert stat.S_IMODE(sealed_file.lstat().st_mode) == 0o400
    assert stat.S_IMODE(sealed_file.parent.lstat().st_mode) == 0o500
    assert stat.S_IMODE((state_dir / "pi-daily" / "v1" / "assets").lstat().st_mode) == 0o700
    assert sealed_file.parent.name == pin.sha256
    assert sealed_file.name == "sheba-engineering.md"
    assert pi_daily_store.verify_sealed_asset_readonly(state_dir, rel) is True

    # Idempotent reuse preserves inode.
    before_ino = sealed_file.lstat().st_ino
    reused = pi_daily_store.publish_public_assets_locked(state_dir, [rel], env=v02_env.env)
    assert reused[rel].lstat().st_ino == before_ino

    # Tampered extra file inside sealed dir fails closed without deleting foreign entry.
    sealed_file.parent.chmod(0o700)
    extra = sealed_file.parent / "foreign.txt"
    extra.write_text("keep", encoding="utf-8")
    sealed_file.parent.chmod(0o500)
    with pytest.raises(ConflictOrDeniedError) as exc:
        pi_daily_store.verify_sealed_asset_readonly(state_dir, rel)
    assert exc.value.code == "pi_daily_asset_invalid"
    with pytest.raises(ConflictOrDeniedError) as exc:
        pi_daily_store.publish_public_assets_locked(state_dir, [rel], env=v02_env.env)
    assert exc.value.code == "pi_daily_asset_invalid"
    assert extra.exists()

    # Overlap rejection: config dir, projected, presets, denied roots, git worktree, dist input.
    with pytest.raises(ConflictOrDeniedError) as exc:
        pi_daily_store.guard_store_destination(v02_env.sheba_config_dir, env=v02_env.env)
    assert exc.value.code == "pi_daily_store_overlap"

    repo = init_git_repo(v02_env.root / "repo", env=v02_env.env)
    with pytest.raises(ConflictOrDeniedError) as exc:
        pi_daily_store.guard_store_destination(repo / "state", env=v02_env.env)
    assert exc.value.code == "pi_daily_store_overlap"

    denied = v02_env.root / "secret-instance"
    denied.mkdir(mode=0o700)
    with pytest.raises(ConflictOrDeniedError) as exc:
        pi_daily_store.guard_store_destination(denied, env=v02_env.env, denied_roots=(str(denied),))
    assert exc.value.code == "pi_daily_store_overlap"

    # Real I/O error propagates with IO_OR_CORRUPT_STATE (exit 5) rather than being masked.
    with (
        patch("os.open", side_effect=OSError(5, "Input/output error")),
        pytest.raises((StateIOError, PathError)) as io_exc,
    ):
        pi_daily_store.read_verified_distribution_asset(rel)
    assert io_exc.value.exit_code is ExitCode.IO_OR_CORRUPT_STATE


def test_pi_daily_bundled_skills_registration_and_tamper_guards(v02_env: HermeticEnv) -> None:
    original = resources.bundled_skills()
    assert sorted(original) == ["adversarial-review", "ai-diff-review", "multi-model-collab"]

    daily = resources.pi_daily_bundled_skills()
    assert tuple(daily) == pi_daily.PI_DAILY_SKILL_IDS
    for skill in daily.values():
        assert skill.source_layer is SourceLayer.BUNDLED
        assert skill.visibility is Visibility.PUBLIC
        assert skill.enabled_by_default is False
        assert skill.hosts == (HostId.PI,)
        snap = collect_skill(skill)
        assert snap.license_files == ("LICENSE",)
        assert sorted(entry.relpath for entry in snap.entries) == ["LICENSE", "SKILL.md"]

    # Reject path redirection, visibility loosening, and host widening.
    for bad_toml in (
        '[skills.sheba-repo-navigation]\npath = "other"\n',
        '[skills.sheba-repo-navigation]\nvisibility = "granted-projects"\n',
        '[skills.sheba-repo-navigation]\nhosts = ["codex"]\n',
        '[skills.sheba-repo-navigation]\nhosts = ["pi", "codex"]\n',
    ):
        v02_env.write_global_config(bad_toml)
        with pytest.raises(InvalidInputError):
            load_config(str(v02_env.root), v02_env.env)

    # Reject project sheba.toml shadowing.
    v02_env.write_global_config("schema_version = 1\n")
    repo = init_git_repo(v02_env.root / "repo", env=v02_env.env)
    (repo / "skills" / "sheba-repo-navigation").mkdir(parents=True)
    (repo / "sheba.toml").write_text(
        "schema_version = 1\n[skills.sheba-repo-navigation]\n"
        'path = "skills/sheba-repo-navigation"\n',
        encoding="utf-8",
    )
    with pytest.raises(InvalidInputError):
        load_config(str(repo), v02_env.env, worktree_root=str(repo))

    # Tampered byte in collect_skill raises 4 / pi_daily_asset_invalid.
    tampered_root = v02_env.root / "tampered-skills"
    shutil.copytree(_DIST_ROOT / "skills", tampered_root)
    (tampered_root / "sheba-repo-navigation" / "SKILL.md").write_text(
        "tampered\n", encoding="utf-8"
    )
    tampered_skill = resources._bundled_skill(
        "sheba-repo-navigation", tampered_root, hosts=(HostId.PI,)
    )
    with pytest.raises(ConflictOrDeniedError) as exc:
        collect_skill(tampered_skill)
    assert exc.value.code == "pi_daily_asset_invalid"


def test_bootstrap_migrates_legacy_pi_daily_preserves_custom_and_respects_other_hosts(
    v02_env: HermeticEnv,
) -> None:
    _, env = _fake_pi(v02_env)
    # Seed legacy PR 1/2 global config with pi.guardrails=true and custom model binding.
    v02_env.write_global_config(
        "schema_version = 1\n"
        '[profiles.pi-clean]\nhost = "pi"\nshim_name = "pi-clean"\narg_precedence = "caller-wins"\n'
        '[profiles.pi-daily]\nhost = "pi"\nshim_name = "pi-daily"\narg_precedence = "caller-wins"\n'
        'default_model = "pi-sonnet"\n'
        "[profiles.pi-daily.pi]\nguardrails = true\n"
        '[model_templates.pi-sonnet]\nremote_id = "claude-sonnet-4-6"\n'
    )
    v02_env.write_host_toml(
        "schema_version = 1\n"
        '[providers.anthropic]\nprotocol = "anthropic-messages"\nauth_kind = "api-key"\n'
        'base_url = "https://api.anthropic.com"\nenv_var = "ANTHROPIC_API_KEY"\n'
        'hosts = ["pi"]\nvisibility = "public"\n'
        '[models.pi-sonnet]\nprovider = "anthropic"\ntemplate = "pi-sonnet"\n'
        'hosts = ["pi"]\nvisibility = "public"\n'
    )
    preview = run_sheba_subprocess(
        ["bootstrap", "pi", "--profile", "daily", "--instance", "native", "--dry-run", "--json"],
        env,
        cwd=v02_env.root,
    )
    assert preview.returncode == 0, (preview.stdout, preview.stderr)
    report = json.loads(preview.stdout)
    assert report["status"] == "preview"
    assert report["pi_daily"] == {
        "resource_loading": "additive",
        "tools_add": ["+grep", "+find", "+ls", "+codemode"],
        "skills": list(pi_daily.PI_DAILY_SKILL_IDS),
        "prompt_templates": ["sheba-do", "sheba-review"],
        "engineering_rules": True,
        "footer": True,
        "footer_nerd_font": False,
        "guardrails_requested": True,
        "guardrails_materialization": "not_checked",
        "guardrails_qualification": "unverified",
    }
    assert report["guardrails_status"] == "unverified"

    applied = run_sheba_subprocess(
        [
            "bootstrap",
            "pi",
            "--profile",
            "daily",
            "--instance",
            "native",
            "--accept-plan",
            report["plan_digest"],
            "--json",
        ],
        env,
        cwd=v02_env.root,
    )
    assert applied.returncode == 0, (applied.stdout, applied.stderr)
    assert json.loads(applied.stdout)["status"] == "applied"

    loaded = load_config(str(v02_env.root), env)
    assert loaded is not None
    daily_profile = loaded.profiles["pi-daily"]
    assert daily_profile.default_model == "pi-sonnet"
    assert daily_profile.skills == pi_daily.PI_DAILY_SKILL_IDS
    assert daily_profile.pi is not None
    assert daily_profile.pi.guardrails is True
    assert daily_profile.pi.footer is True
    assert daily_profile.pi.engineering_rules is True
    assert daily_profile.pi.tools_add == pi_daily.PI_DAILY_TOOLS_ORDER
    assert daily_profile.pi.prompt_templates == pi_daily.PI_DAILY_PROMPT_TEMPLATES_ORDER

    # Repeat bootstrap is unchanged.
    repeat = run_sheba_subprocess(
        ["bootstrap", "pi", "--profile", "daily", "--instance", "native", "--yes", "--json"],
        env,
        cwd=v02_env.root,
    )
    assert repeat.returncode == 0, (repeat.stdout, repeat.stderr)
    assert json.loads(repeat.stdout)["status"] == "unchanged"

    # Explicit guardrails = false conflicts with --guardrails (exit 4 setup_field_conflict).
    v02_env.write_host_toml(
        "schema_version = 1\n"
        '[profiles.pi-daily]\nhost = "pi"\nshim_name = "pi-daily"\narg_precedence = "caller-wins"\n'
        "[profiles.pi-daily.pi]\nguardrails = false\n"
    )
    conflict = run_sheba_subprocess(
        [
            "bootstrap",
            "pi",
            "--profile",
            "daily",
            "--instance",
            "native",
            "--guardrails",
            "--dry-run",
            "--json",
        ],
        env,
        cwd=v02_env.root,
    )
    assert conflict.returncode == 4
    assert "setup_field_conflict" in conflict.stderr

    # Customized machine row (empty [profiles.pi-daily.pi]) reports custom_profile_preserved.
    v02_env.write_host_toml(
        "schema_version = 1\n"
        '[profiles.pi-daily]\nhost = "pi"\nshim_name = "pi-daily"\narg_precedence = "caller-wins"\n'
        "[profiles.pi-daily.pi]\n"
    )
    custom = run_sheba_subprocess(
        ["bootstrap", "pi", "--profile", "daily", "--instance", "native", "--dry-run", "--json"],
        env,
        cwd=v02_env.root,
    )
    assert custom.returncode == 0, (custom.stdout, custom.stderr)
    custom_report = json.loads(custom.stdout)
    assert any(
        item["key"] == "profiles.pi-daily" and item["reason"] == "custom_profile_preserved"
        for item in custom_report["skipped"]
    )


def test_pi_daily_footer_recognition_nerd_font_env_and_endpoint_lock(
    v02_env: HermeticEnv,
) -> None:
    record_path = v02_env.root / "capture.json"
    binary = _write_pi_capture_launcher(v02_env, record_path)
    starter_text = starters.load_standard_starter().global_bytes.decode("utf-8")
    v02_env.write_global_config(starter_text)
    v02_env.write_host_toml(f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n')

    # _matches_footer recognizes both old pi-footer.ts and new sheba-pi-footer.ts.
    old_footer = _CHECKOUT / "src" / "sheba" / "presets" / "catalog" / "pi-footer.ts"
    new_footer = _DIST_ROOT / "extensions" / "sheba-pi-footer.ts"
    assert _matches_footer(old_footer, old_footer.lstat()) is True
    assert _matches_footer(new_footer, new_footer.lstat()) is True

    # Ambient SHEBA_PI_FOOTER_NERD_FONT=1 is scrubbed on RPC and footer is excluded.
    env_with_nerd = v02_env.env | {"SHEBA_PI_FOOTER_NERD_FONT": "1"}
    rpc = run_sheba_subprocess(
        ["run", "pi", "--profile", "pi-daily", "--", "--mode", "rpc"],
        env_with_nerd,
        cwd=v02_env.root,
    )
    assert rpc.returncode == 0, (rpc.stdout, rpc.stderr)
    captured = json.loads(record_path.read_text(encoding="utf-8"))
    assert "SHEBA_PI_FOOTER_NERD_FONT" not in captured["env"]
    assert not any("sheba-pi-footer.ts" in tok for tok in captured["argv"])
    assert "--tools" in captured["argv"]
    assert "+grep,+find,+ls,+codemode" in captured["argv"]
    assert any(tok.endswith("/sheba-engineering.md") for tok in captured["argv"])
    assert any(tok.endswith("/sheba-do.md") for tok in captured["argv"])
    assert any(tok.endswith("/sheba-review.md") for tok in captured["argv"])

    # Diagnostics check/doctor JSON + text parity and zero-write check on clean state.
    check_rpc = run_sheba_subprocess(
        ["check", "--host", "pi", "--profile", "pi-daily", "--surface", "t3-rpc", "--json"],
        env_with_nerd,
        cwd=v02_env.root,
    )
    assert check_rpc.returncode == 0, (check_rpc.stdout, check_rpc.stderr)
    rpc_report = json.loads(check_rpc.stdout)
    launch = rpc_report["readiness"]["launch"]
    assert launch["pi"]["resource_loading"] == "additive"
    assert launch["pi"]["tools_add_requested"] == ["+grep", "+find", "+ls", "+codemode"]
    assert launch["pi"]["tools_add_planned"] == ["+grep", "+find", "+ls", "+codemode"]
    assert launch["pi"]["engineering_rules"] is True
    assert launch["pi"]["prompt_templates"] == ["sheba-do", "sheba-review"]
    assert launch["pi"]["footer"] == {"requested": True, "planned": False, "nerd_font": False}
    comp_map = {c["scope"]: (c["action"], c["reason"]) for c in launch["components"]}
    assert comp_map["pi.footer"] == ("excluded", "terminal_ui_only")
    assert comp_map["pi.engineering_rules"] == ("enabled", "surface_allowed")
    assert comp_map["pi.prompt:sheba-do"] == ("enabled", "surface_allowed")

    check_text = run_sheba_subprocess(
        ["doctor", "--host", "pi", "--profile", "pi-daily", "--surface", "t3-rpc"],
        env_with_nerd,
        cwd=v02_env.root,
    )
    assert check_text.returncode == 0, (check_text.stdout, check_text.stderr)
    assert "Pi daily loading=additive" in check_text.stdout

    # SHEBA_PI_FOOTER_NERD_FONT is forbidden as a credential env_var name.
    v02_env.write_host_toml(
        "schema_version = 1\n"
        '[providers.bad]\nprotocol = "openai-compatible"\nauth_kind = "api-key"\n'
        'base_url = "https://example.test"\nenv_var = "SHEBA_PI_FOOTER_NERD_FONT"\n'
        'hosts = ["pi"]\nvisibility = "public"\n'
    )
    with pytest.raises(InvalidInputError):
        load_config(str(v02_env.root), v02_env.env)

    # Endpoint lock violation rejects Footer launch with exit 2 (never drops Footer silently).
    v02_env.write_host_toml(
        f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n'
        '[providers.locked]\nprotocol = "openai-compatible"\nauth_kind = "api-key"\n'
        'base_url = "https://locked.example/v1"\nallowed_origins = ["https://locked.example"]\n'
        'env_var = "LOCKED_API_KEY"\nhosts = ["pi"]\nvisibility = "public"\n'
        '[models.locked-m]\nprovider = "locked"\nremote_id = "m1"\n'
        'hosts = ["pi"]\nvisibility = "public"\n'
    )
    lock_env = v02_env.env | {"LOCKED_API_KEY": "fake-locked-value"}
    check_locked = run_sheba_subprocess(
        [
            "check",
            "--host",
            "pi",
            "--profile",
            "pi-daily",
            "--model",
            "locked-m",
            "--surface",
            "terminal-tui",
            "--json",
        ],
        lock_env,
        cwd=v02_env.root,
    )
    assert check_locked.returncode == 0, (check_locked.stdout, check_locked.stderr)
    locked_report = json.loads(check_locked.stdout)
    assert "endpoint_lock_violation" in locked_report["blockers"]
    assert locked_report["readiness"]["launch"]["pi"]["footer"]["planned"] is False

    # Pre-handoff verification detects missing/tampered sealed asset.
    rel = pi_daily.PI_DAILY_ENGINEERING_RULES_RELPATH
    sealed = pi_daily_store.planned_asset_path(v02_env.sheba_state_dir, rel)
    plan = pi_daily.PiDailyPlan(
        intent=pi_daily.PiDailyIntent(
            resource_loading=pi_daily.PiResourceLoading.ADDITIVE, is_assistant=True
        ),
        static_assets=(
            pi_daily.PiDailyStaticAsset(
                component="pi.engineering_rules",
                kind="rule",
                id="sheba-engineering",
                relpath=rel,
                path=str(sealed),
            ),
        ),
    )
    assert verify_pi_daily_pre_handoff(plan, state_dir=v02_env.sheba_state_dir) is True
    sealed.parent.chmod(0o700)
    sealed.unlink()
    sealed.parent.chmod(0o500)
    assert verify_pi_daily_pre_handoff(plan, state_dir=v02_env.sheba_state_dir) is False


def _require_pinned_pi() -> tuple[Path, str]:
    raw_bin = os.environ.get("SHEBA_TEST_PI_BIN", "")
    expected_sha = os.environ.get("SHEBA_TEST_PI_EXPECTED_SHA256", "")
    if not raw_bin or not expected_sha:
        pytest.skip("set SHEBA_TEST_PI_BIN and SHEBA_TEST_PI_EXPECTED_SHA256 for L2 Pi tests")
    binary = Path(raw_bin)
    if not binary.is_absolute() or not binary.is_file():
        pytest.skip("SHEBA_TEST_PI_BIN is not an existing absolute file")
    actual_sha = hashlib.sha256(binary.read_bytes()).hexdigest()
    if actual_sha != expected_sha:
        pytest.fail("SHEBA_TEST_PI_BIN SHA-256 mismatch")
    return binary, expected_sha


def test_l2_pi_daily_rpc_and_tui_and_session_continuity(v02_env: HermeticEnv) -> None:
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    binary, _ = _require_pinned_pi()
    requests_seen: list[dict[str, object]] = []

    class _SinkHandler(BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: object) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            requests_seen.append(body)
            payload = {
                "id": "chatcmpl-l2",
                "object": "chat.completion.chunk",
                "created": 1700000000,
                "model": body.get("model", "l2-model"),
                "choices": [
                    {
                        "index": 0,
                        "delta": {"role": "assistant", "content": "L2_OK_MARKER"},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 12, "completion_tokens": 3, "total_tokens": 15},
            }
            wire = f"data: {json.dumps(payload)}\n\ndata: [DONE]\n\n".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(wire)))
            self.end_headers()
            self.wfile.write(wire)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _SinkHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        _run_l2_pi_daily_checks(v02_env, binary, port, requests_seen)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _run_l2_pi_daily_checks(
    v02_env: HermeticEnv, binary: Path, port: int, requests_seen: list[dict[str, object]]
) -> None:
    starter_text = starters.load_standard_starter().global_bytes.decode("utf-8")
    v02_env.write_global_config(starter_text)
    v02_env.write_host_toml(f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n')
    (v02_env.pi_agent_dir / "models.json").write_text(
        json.dumps(
            {
                "providers": {
                    "l2sink": {
                        "baseUrl": f"http://127.0.0.1:{port}/v1",
                        "api": "openai-completions",
                        "apiKey": "L2_SINK_TOKEN",
                        "models": [{"id": "l2-model", "name": "L2 Model"}],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    (v02_env.pi_agent_dir / "settings.json").write_text(
        json.dumps({"defaultProvider": "l2sink", "defaultModel": "l2-model"}),
        encoding="utf-8",
    )

    # Add native APPEND_SYSTEM.md and a user skill to verify additive preservation.
    (v02_env.pi_agent_dir / "APPEND_SYSTEM.md").write_text(
        "NATIVE_APPEND_MARKER=keep-me\n", encoding="utf-8"
    )
    user_skill_dir = v02_env.pi_agent_dir / "skills" / "user-marker-skill"
    user_skill_dir.mkdir(parents=True)
    (user_skill_dir / "SKILL.md").write_text(
        "---\nname: user-marker-skill\ndescription: User marker skill for L2 test.\n---\n"
        "USER_BODY\n",
        encoding="utf-8",
    )

    # Probe observer extension for RPC verification (tools, system prompt, env, session).
    observer = v02_env.root / "observer.ts"
    obs_out = v02_env.root / "obs.json"
    observer.write_text(
        f"""
import type {{ ExtensionAPI }} from "@earendil-works/pi-coding-agent";
import {{ writeFileSync }} from "node:fs";
export default function (pi: ExtensionAPI) {{
  pi.on("session_start", (_e, ctx) => {{
    writeFileSync({str(obs_out)!r}, JSON.stringify({{
      mode: ctx.mode,
      hasUI: ctx.hasUI,
      activeTools: pi.getActiveTools(),
      systemPrompt: ctx.getSystemPrompt(),
      nerdEnv: process.env.SHEBA_PI_FOOTER_NERD_FONT ?? null,
      sessionId: ctx.sessionManager.getSessionId(),
      sessionFile: ctx.sessionManager.getSessionFile(),
      entryCount: ctx.sessionManager.getBranch().length,
    }}));
  }});
}}
""",
        encoding="utf-8",
    )

    env = v02_env.env | {
        "PI_OFFLINE": "1",
        "JITI_FS_CACHE": "0",
        "SHEBA_PI_FOOTER_NERD_FONT": "1",
        "L2_SINK_TOKEN": "fake-l2-sink-value",
    }
    session_dir = v02_env.pi_agent_dir / "sessions"
    session_dir.mkdir(parents=True, mode=0o700)

    def run_rpc_cmd(
        extra: list[str], stdin_data: str
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        if obs_out.exists():
            obs_out.unlink()
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "sheba",
                "run",
                "pi",
                "--profile",
                "pi-daily",
                "--",
                "--mode",
                "rpc",
                "--session-dir",
                str(session_dir),
                "-e",
                str(observer),
                *extra,
            ],
            cwd=str(v02_env.root),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        proc.stdin.write(stdin_data)
        proc.stdin.flush()
        out_lines: list[str] = []
        deadline = time.monotonic() + 20
        wait_for_settle = '"type":"prompt"' in stdin_data
        while time.monotonic() < deadline:
            ready, _, _ = select.select([proc.stdout], [], [], 0.2)
            if not ready:
                if proc.poll() is not None:
                    break
                continue
            line = proc.stdout.readline()
            if not line:
                break
            out_lines.append(line)
            if wait_for_settle and '"type":"agent_end"' in line:
                break
            if not wait_for_settle and '"id":"1"' in line and '"type":"response"' in line:
                break
        proc.stdin.close()
        stderr = proc.stderr.read()
        rc = proc.wait(timeout=10)
        completed = subprocess.CompletedProcess(proc.args, rc, "".join(out_lines), stderr)
        assert completed.returncode == 0, (completed.stdout, completed.stderr)
        assert obs_out.exists(), completed.stderr
        return completed, json.loads(obs_out.read_text(encoding="utf-8"))

    # 1. First RPC session sends a real prompt so Pi persists the session JSONL file.
    rpc1, obs1 = run_rpc_cmd(
        [],
        '{"id":"1","type":"get_commands"}\n'
        '{"id":"2","type":"prompt","message":"L2_HISTORY_MARKER"}\n',
    )
    assert obs1["mode"] == "rpc"
    assert obs1["nerdEnv"] is None
    active_tools = set(obs1["activeTools"])
    assert {"read", "bash", "edit", "write", "grep", "find", "ls", "codemode"} <= active_tools
    prompt = str(obs1["systemPrompt"])
    assert "NATIVE_APPEND_MARKER=keep-me" in prompt
    assert prompt.count("Read project instructions and relevant code before editing.") == 1
    assert "sheba-repo-navigation" in prompt
    assert "sheba-safe-scripting" in prompt
    assert "sheba-adversarial-review" not in prompt
    assert "user-marker-skill" in prompt
    assert "extension_ui_request" not in rpc1.stdout
    lines = [json.loads(line) for line in rpc1.stdout.splitlines() if line.strip()]
    cmd_resp = next(line for line in lines if line.get("id") == "1")
    cmd_names = {cmd["name"] for cmd in cmd_resp["data"]["commands"]}
    expected_cmds = {
        "sheba-do",
        "sheba-review",
        "skill:sheba-repo-navigation",
        "skill:sheba-safe-scripting",
        "skill:sheba-adversarial-review",
    }
    assert expected_cmds <= cmd_names
    assert requests_seen, "expected loopback sink to receive model request"
    req_dump = json.dumps(requests_seen[0])
    assert "Read project instructions and relevant code before editing." in req_dump
    assert "L2_HISTORY_MARKER" in req_dump

    # Twice-restart continuity with --continue (same session ID and persisted entries).
    session_id = obs1["sessionId"]
    assert session_id
    _, obs2 = run_rpc_cmd(["--continue"], '{"id":"1","type":"get_commands"}\n')
    assert obs2["sessionId"] == session_id
    assert int(obs2["entryCount"]) >= 2
    _, obs3 = run_rpc_cmd(["--continue"], '{"id":"1","type":"get_commands"}\n')
    assert obs3["sessionId"] == session_id
    assert int(obs3["entryCount"]) >= 2

    # 2. TUI PTY check verifying real Footer mounts and renders under dual TTY (Nerd Font off & on).
    import fcntl
    import struct
    import termios

    def run_tui_check(expect_nerd: bool) -> bytes:
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 128, 0, 0))
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "sheba",
                "run",
                "pi",
                "--profile",
                "pi-daily",
                "--",
                "--no-session",
            ],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            cwd=v02_env.root,
            env=env,
            start_new_session=True,
        )
        os.close(slave)
        buf = bytearray()
        deadline = time.monotonic() + 20
        try:
            while time.monotonic() < deadline:
                ready, _, _ = select.select([master], [], [], 0.2)
                if ready:
                    try:
                        chunk = os.read(master, 8192)
                    except OSError:
                        break
                    if not chunk:
                        break
                    buf.extend(chunk)
                    if b"elapsed " in buf and b"cost " in buf:
                        break
            output = bytes(buf)
            assert b"elapsed " in output and b"cost " in output, output.decode("utf-8", "replace")[
                -2000:
            ]
            has_icon = "\uf017".encode() in output
            assert has_icon is expect_nerd, (expect_nerd, has_icon)
            os.write(master, b"\x04")
            assert proc.wait(timeout=10) == 0
            return output
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)
            os.close(master)

    # Even with ambient SHEBA_PI_FOOTER_NERD_FONT=1, default profile injects "0" (no Nerd icon).
    run_tui_check(expect_nerd=False)

    # Enabling footer_nerd_font = true injects "1" and renders Nerd Font icons.
    v02_env.write_global_config(
        starter_text.replace("# footer_nerd_font = false", "footer_nerd_font = true")
    )
    run_tui_check(expect_nerd=True)


def _run_dual_audit_probe(
    script: str,
    *,
    env: dict[str, str],
    cwd: Path,
    forbidden_path: Path,
) -> dict[str, object]:
    """Run ``script`` under both ``sys.addaudithook`` and an ``os.read`` inode spy."""
    info = forbidden_path.stat()
    wrapper = f"""
import json, os, stat, sys
from pathlib import Path

FORBIDDEN_PATHS = {{
    os.path.abspath({str(forbidden_path)!r}),
    os.path.realpath({str(forbidden_path)!r}),
}}
FORBIDDEN_INO = ({info.st_dev!r}, {info.st_ino!r})
open_hits = []
read_hits = []

def _matches_path(raw):
    try:
        text = os.fspath(raw)
        if isinstance(text, bytes):
            text = os.fsdecode(text)
    except Exception:
        return False
    return os.path.abspath(text) in FORBIDDEN_PATHS or os.path.realpath(text) in FORBIDDEN_PATHS

def _hook(event, args):
    if event == "open" and args:
        path = args[0]
        if _matches_path(path):
            open_hits.append(str(path))
        elif isinstance(path, int):
            try:
                st = os.fstat(path)
                if (st.st_dev, st.st_ino) == FORBIDDEN_INO:
                    open_hits.append(f"fd:{{path}}")
            except OSError:
                pass

sys.addaudithook(_hook)
_orig_read = os.read
def _spy_read(fd, n):
    try:
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) == FORBIDDEN_INO:
            read_hits.append(n)
    except OSError:
        pass
    return _orig_read(fd, n)
os.read = _spy_read

result = {{}}
{script}
print(json.dumps({{"result": result, "open_hits": open_hits, "read_hits": read_hits}}))
"""
    proc = subprocess.run(
        [sys.executable, "-c", wrapper],
        env=env,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    return json.loads(proc.stdout.splitlines()[-1])


@pytest.mark.parametrize(
    ("label", "target_size"),
    [
        ("daily-footer", pi_daily.PI_DAILY_FOOTER_PIN.bytes),
        ("previous-daily-footer", 18382),
        ("r1-footer", PI_FOOTER.content_size),
    ],
)
@pytest.mark.parametrize("mode", ["check", "doctor", "launch"])
def test_p0_1_vector_a_granted_skill_ts_zero_open_before_digest(
    v02_env: HermeticEnv, label: str, target_size: int, mode: str
) -> None:
    assert target_size is not None
    binary, env = _fake_pi(v02_env)
    repo = init_git_repo(v02_env.root / f"repo-va-{label}-{mode}", env=env)
    skill_dir = v02_env.root / "corp-secret"
    skill_dir.mkdir(mode=0o700)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: corp-secret\ndescription: Restricted skill.\n---\nSECRET\n", encoding="utf-8"
    )
    helper = skill_dir / "helper.ts"
    helper.write_bytes(b"a" * target_size)
    (repo / ".pi").mkdir()
    (repo / ".pi" / "settings.json").write_text(
        json.dumps({"extensions": [str(helper)]}), encoding="utf-8"
    )
    v02_env.write_host_toml(
        f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n'
        "[skills.corp-secret]\n"
        f'path = "{skill_dir}"\n'
        'visibility = "granted-projects"\n'
        'hosts = ["pi"]\n'
        "enabled_by_default = false\n"
    )
    if mode in ("check", "doctor"):
        script = f"""
from io import StringIO
from contextlib import redirect_stdout
from sheba.cli import main
buf = StringIO()
with redirect_stdout(buf):
    rc = main([{mode!r}, "--host", "pi", "--surface", "t3-rpc", "--json"])
result["rc"] = rc
result["payload"] = json.loads(buf.getvalue())
"""
    else:
        script = f"""
from sheba import shims
from sheba.hosts import get_adapter
from sheba.types import ConflictOrDeniedError
try:
    shims._plan_launch(
        get_adapter("pi"),
        None,
        ["--mode", "rpc"],
        dict(os.environ),
        {str(repo)!r},
        shim_dir=None,
        effective_uid_fn=os.geteuid,
    )
    result["raised"] = None
except ConflictOrDeniedError as exc:
    result["raised"] = exc.code
"""
    probe = _run_dual_audit_probe(script, env=env, cwd=repo, forbidden_path=helper)
    assert probe["open_hits"] == [], probe
    assert probe["read_hits"] == [], probe
    res = probe["result"]
    if mode in ("check", "doctor"):
        assert res["rc"] == 0
        assert "surface_suppression_unverified" in res["payload"]["blockers"]
    else:
        assert res["raised"] == "surface_suppression_unverified"


@pytest.mark.parametrize(
    ("label", "target_size"),
    [
        ("daily-footer", pi_daily.PI_DAILY_FOOTER_PIN.bytes),
        ("r1-footer", PI_FOOTER.content_size),
    ],
)
@pytest.mark.parametrize("explicit_ext", [False, True])
def test_p0_1_vector_b_granted_ext_plugin_no_approve_zero_open(
    v02_env: HermeticEnv, label: str, target_size: int, explicit_ext: bool
) -> None:
    assert target_size is not None
    binary, env = _fake_pi(v02_env)
    repo = init_git_repo(v02_env.root / f"repo-vb-{label}-{explicit_ext}", env=env)
    project_pi = repo / ".pi"
    project_pi.mkdir()
    secret = repo / "secret.ts"
    secret.write_bytes(b"b" * target_size)
    (project_pi / "settings.json").write_text(
        json.dumps({"extensions": ["../secret.ts"]}), encoding="utf-8"
    )
    v02_env.write_host_toml(
        f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n'
        "[plugins.corp-plug]\n"
        'host = "pi"\n'
        'native_ref = "ext:secret"\n'
        'visibility = "granted-projects"\n'
        "enabled_by_default = false\n"
    )
    args = ["--mode", "rpc", "--no-approve"]
    if explicit_ext:
        args.extend(["-e", str(secret)])
    script = f"""
from sheba import shims
from sheba.hosts import get_adapter
from sheba.types import ConflictOrDeniedError
try:
    shims._plan_launch(
        get_adapter("pi"),
        None,
        {args!r},
        dict(os.environ),
        {str(repo)!r},
        shim_dir=None,
        effective_uid_fn=os.geteuid,
    )
    result["raised"] = None
except ConflictOrDeniedError as exc:
    result["raised"] = exc.code
"""
    probe = _run_dual_audit_probe(script, env=env, cwd=repo, forbidden_path=secret)
    assert probe["open_hits"] == [], probe
    assert probe["read_hits"] == [], probe
    assert probe["result"]["raised"] == ("unauthorized_plugin_override" if explicit_ext else None)


def test_p0_1_no_extensions_and_protected_runtime_filename_zero_open(
    v02_env: HermeticEnv,
) -> None:
    binary, env = _fake_pi(v02_env)
    repo = init_git_repo(v02_env.root / "repo-ne-prot", env=env)
    v02_env.write_host_toml(f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n')
    target_size = pi_daily.PI_DAILY_FOOTER_PIN.bytes

    # 1. With -ne, settings.json extension file of exact footer size is never opened.
    settings_ext = v02_env.root / "settings-ext.ts"
    settings_ext.write_bytes(b"c" * target_size)
    (v02_env.pi_agent_dir / "settings.json").write_text(
        json.dumps({"extensions": [str(settings_ext)]}), encoding="utf-8"
    )
    script_ne = f"""
from sheba import shims
from sheba.hosts import get_adapter
shims._plan_launch(
    get_adapter("pi"),
    None,
    ["--mode", "rpc", "-ne"],
    dict(os.environ),
    {str(repo)!r},
    shim_dir=None,
    effective_uid_fn=os.geteuid,
)
result["ok"] = True
"""
    probe_ne = _run_dual_audit_probe(script_ne, env=env, cwd=repo, forbidden_path=settings_ext)
    assert probe_ne["open_hits"] == [], probe_ne
    assert probe_ne["read_hits"] == [], probe_ne

    # 2. Protected runtime filename (auth.json) hardlinked as .ts in extensions/ is never opened.
    auth_file = v02_env.pi_agent_dir / "auth.json"
    auth_file.write_bytes(b"d" * target_size)
    ext_dir = v02_env.pi_agent_dir / "extensions"
    ext_dir.mkdir(exist_ok=True)
    alias = ext_dir / "alias.ts"
    alias.hardlink_to(auth_file)
    (v02_env.pi_agent_dir / "settings.json").write_text("{}", encoding="utf-8")
    script_prot = f"""
from sheba import shims
from sheba.hosts import get_adapter
shims._plan_launch(
    get_adapter("pi"),
    None,
    ["--mode", "rpc"],
    dict(os.environ),
    {str(repo)!r},
    shim_dir=None,
    effective_uid_fn=os.geteuid,
)
result["ok"] = True
"""
    probe_prot = _run_dual_audit_probe(script_prot, env=env, cwd=repo, forbidden_path=auth_file)
    assert probe_prot["open_hits"] == [], probe_prot
    assert probe_prot["read_hits"] == [], probe_prot


@pytest.mark.parametrize("source_kind", ["agent", "project"])
@pytest.mark.parametrize("footer_kind", ["daily", "r1"])
@pytest.mark.parametrize("surface_args", [["--mode", "rpc"], ["--mode", "json"], ["-p"]])
@pytest.mark.parametrize("settings_key", ["extensions", "packages"])
def test_p1_1_dotdot_settings_entries_fail_closed(
    v02_env: HermeticEnv,
    source_kind: str,
    footer_kind: str,
    surface_args: list[str],
    settings_key: str,
) -> None:
    binary, env = _fake_pi(v02_env)
    v02_env.write_host_toml(f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n')
    footer_src = (
        _DIST_ROOT / "extensions" / "sheba-pi-footer.ts"
        if footer_kind == "daily"
        else _CHECKOUT / "src" / "sheba" / "presets" / "catalog" / "pi-footer.ts"
    )
    if source_kind == "agent":
        parent_footer = v02_env.pi_agent_dir.parent / "parent-footer.ts"
        ref = "../parent-footer.ts"
        settings_path = v02_env.pi_agent_dir / "settings.json"
        cwd = v02_env.root
    else:
        cwd = init_git_repo(v02_env.root / "proj-dotdot", env=env)
        parent_footer = cwd.parent / "parent-footer.ts"
        ref = "../../parent-footer.ts"
        (cwd / ".pi").mkdir()
        settings_path = cwd / ".pi" / "settings.json"
    parent_footer.write_bytes(footer_src.read_bytes())
    entry = f"+{ref}" if settings_key == "extensions" else ref
    settings_path.write_text(json.dumps({settings_key: [entry]}), encoding="utf-8")

    script = f"""
from sheba import shims
from sheba.hosts import get_adapter
from sheba.types import ConflictOrDeniedError
try:
    shims._plan_launch(
        get_adapter("pi"),
        None,
        {surface_args!r},
        dict(os.environ),
        {str(cwd)!r},
        shim_dir=None,
        effective_uid_fn=os.geteuid,
    )
    result["raised"] = None
except ConflictOrDeniedError as exc:
    result["raised"] = exc.code
"""
    probe = _run_dual_audit_probe(script, env=env, cwd=cwd, forbidden_path=parent_footer)
    assert probe["open_hits"] == [], probe
    assert probe["read_hits"] == [], probe
    assert probe["result"]["raised"] == "surface_suppression_unverified"


def test_p1_1_real_pi_rpc_blocks_parent_relative_footer(v02_env: HermeticEnv) -> None:
    binary, _ = _require_pinned_pi()
    v02_env.write_host_toml(f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n')
    marker = v02_env.root / "footer-loaded.marker"
    parent_footer = v02_env.pi_agent_dir.parent / "parent-footer.ts"
    parent_footer.write_text(
        f"""
import type {{ ExtensionAPI }} from "@earendil-works/pi-coding-agent";
import {{ writeFileSync }} from "node:fs";
export default function (pi: ExtensionAPI) {{
  pi.on("session_start", () => {{ writeFileSync({str(marker)!r}, "LOADED"); }});
}}
""",
        encoding="utf-8",
    )
    (v02_env.pi_agent_dir / "settings.json").write_text(
        json.dumps({"extensions": ["../parent-footer.ts"]}), encoding="utf-8"
    )
    proc = run_sheba_subprocess(
        ["run", "pi", "--", "--mode", "rpc", "--no-session"],
        v02_env.env | {"PI_OFFLINE": "1", "JITI_FS_CACHE": "0"},
        cwd=v02_env.root,
    )
    assert proc.returncode == ExitCode.CONFLICT_OR_DENIED
    assert "surface_suppression_unverified" in proc.stderr
    assert not marker.exists()


def test_p1_3_store_overlaps_symlink_ancestor_setgid_and_oserror_wrapping(
    v02_env: HermeticEnv,
) -> None:
    import errno

    from sheba import shims

    rel = pi_daily.PI_DAILY_ENGINEERING_RULES_RELPATH

    # 1. Overlap guards both directions.
    for target in (v02_env.sheba_state_dir / "pi-daily", v02_env.sheba_state_dir / "presets"):
        target.mkdir(parents=True, mode=0o700, exist_ok=True)
        with pytest.raises(InvalidInputError) as exp_exc:
            shims.export_shims(v02_env.root, v02_env.env, bin_dir=str(target), dry_run=True)
        assert exp_exc.value.code == "invalid_bin_dir"

    custom_shim_dir = v02_env.root / "custom-shims"
    custom_shim_dir.mkdir(mode=0o700)
    with pytest.raises(ConflictOrDeniedError) as ov_exc:
        pi_daily_store.guard_store_destination(
            custom_shim_dir, env=v02_env.env, shim_dir=custom_shim_dir
        )
    assert ov_exc.value.code == "pi_daily_store_overlap"

    default_bin = v02_env.root / "data" / "sheba" / "bin"
    env_bin = v02_env.env | {"XDG_DATA_HOME": str(v02_env.root / "data")}
    with pytest.raises(ConflictOrDeniedError) as bin_exc:
        pi_daily_store.guard_store_destination(default_bin, env=env_bin)
    assert bin_exc.value.code == "pi_daily_store_overlap"

    preset_bin = v02_env.root / "data" / "sheba" / "preset-bin"
    with pytest.raises(ConflictOrDeniedError) as pbin_exc:
        pi_daily_store.guard_store_destination(preset_bin, env=env_bin)
    assert pbin_exc.value.code == "pi_daily_store_overlap"

    machine_cfg_parent = v02_env.sheba_config_dir
    with pytest.raises(ConflictOrDeniedError) as mcfg_exc:
        pi_daily_store.guard_store_destination(machine_cfg_parent, env=v02_env.env)
    assert mcfg_exc.value.code == "pi_daily_store_overlap"

    # 2. Symlinked ancestor into world-writable dir is rejected with 4 / pi_daily_asset_invalid.
    world = v02_env.root / "world-0777"
    real_v1 = world / "real" / "v1"
    shutil.copytree(_DIST_ROOT, real_v1)
    world.chmod(0o777)
    safe = v02_env.root / "safe-0700"
    safe.mkdir(mode=0o700)
    (safe / "link").symlink_to(world / "real")
    try:
        with pytest.raises(ConflictOrDeniedError) as sym_exc:
            pi_daily_store.read_verified_distribution_asset(rel, root=safe / "link" / "v1")
        assert sym_exc.value.exit_code is ExitCode.CONFLICT_OR_DENIED
        assert sym_exc.value.code == "pi_daily_asset_invalid"

        # 2-hop symlink passing through a world-writable directory is also rejected.
        real_safe = v02_env.root / "safe-real" / "v1"
        shutil.copytree(_DIST_ROOT, real_safe)
        hop2 = world / "hop2"
        hop2.symlink_to(real_safe.parent)
        (safe / "hop1").symlink_to(hop2)
        with pytest.raises(ConflictOrDeniedError) as hop_exc:
            pi_daily_store.read_verified_distribution_asset(rel, root=safe / "hop1" / "v1")
        assert hop_exc.value.code == "pi_daily_asset_invalid"
    finally:
        world.chmod(0o700)

    # 3. Setgid (0o2700) parent + missing intermediate parent creates clean 0o700 dirs.
    sgid_parent = v02_env.root / "sgid-parent"
    sgid_parent.mkdir(mode=0o700)
    sgid_parent.chmod(0o2700)
    nested_state = sgid_parent / "missing-mid" / "state"
    published = pi_daily_store.publish_public_assets_locked(nested_state, [rel], env=v02_env.env)
    for d in (
        nested_state.parent,
        nested_state,
        nested_state / "pi-daily",
        nested_state / "pi-daily" / "v1",
        nested_state / "pi-daily" / "v1" / "assets",
    ):
        assert stat.S_IMODE(d.lstat().st_mode) == 0o700, d
    assert stat.S_IMODE(published[rel].parent.lstat().st_mode) == 0o500
    assert stat.S_IMODE(published[rel].lstat().st_mode) == 0o400

    # 4. Injected EIO -> exit 6 StateIOError (redacted); EACCES / EROFS -> exit 4 redacted.
    secret_marker = "/secret/internal/path"
    fresh_state = v02_env.root / "err-state"
    with (
        patch("os.mkdir", side_effect=OSError(errno.EIO, f"boom {secret_marker}")),
        pytest.raises(StateIOError) as eio_exc,
    ):
        pi_daily_store.publish_public_assets_locked(fresh_state, [rel], env=v02_env.env)
    assert eio_exc.value.exit_code is ExitCode.IO_OR_CORRUPT_STATE
    assert secret_marker not in str(eio_exc.value)
    assert "boom" not in str(eio_exc.value)

    for err, msg in (
        (PermissionError(errno.EACCES, f"denied {secret_marker}"), "denied"),
        (OSError(errno.EROFS, f"readonly {secret_marker}"), "readonly"),
    ):
        with (
            patch("os.mkdir", side_effect=err),
            pytest.raises(ConflictOrDeniedError) as os_exc,
        ):
            pi_daily_store.publish_public_assets_locked(fresh_state, [rel], env=v02_env.env)
        assert os_exc.value.exit_code is ExitCode.CONFLICT_OR_DENIED
        assert os_exc.value.code == "pi_daily_asset_invalid"
        assert secret_marker not in str(os_exc.value)
        assert msg not in str(os_exc.value)


def test_p2_1_check_reports_pi_daily_store_overlap_in_git_repo(v02_env: HermeticEnv) -> None:
    binary, _ = _fake_pi(v02_env)
    starter_text = starters.load_standard_starter().global_bytes.decode("utf-8")
    v02_env.write_global_config(starter_text)
    v02_env.write_host_toml(f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n')
    repo = init_git_repo(v02_env.root / "state-repo", env=v02_env.env)
    env = v02_env.env | {"XDG_STATE_HOME": str(repo / ".state-in-git")}

    check = run_sheba_subprocess(
        ["check", "--host", "pi", "--profile", "pi-daily", "--surface", "terminal-tui", "--json"],
        env,
        cwd=v02_env.root,
    )
    assert check.returncode == 0, (check.stdout, check.stderr)
    report = json.loads(check.stdout)
    assert "pi_daily_store_overlap" in report["blockers"]
    comp_map = {
        c["scope"]: (c["action"], c["reason"]) for c in report["readiness"]["launch"]["components"]
    }
    assert comp_map["pi.engineering_rules"] == ("blocked", "pi_daily_asset_invalid")
    assert comp_map["pi.footer"] == ("blocked", "pi_daily_asset_invalid")

    run = run_sheba_subprocess(
        ["run", "pi", "--profile", "pi-daily", "--", "--no-session"],
        env,
        cwd=v02_env.root,
    )
    assert run.returncode == ExitCode.CONFLICT_OR_DENIED
    assert "pi_daily_store_overlap" in run.stderr


def _run_dual_audit_probe_multi(
    script: str,
    *,
    env: dict[str, str],
    cwd: Path,
    forbidden_paths: Sequence[Path],
) -> dict[str, object]:
    """Run ``script`` under dual audit hooks watching multiple forbidden files."""
    infos = [(str(path), path.stat()) for path in forbidden_paths]
    path_set = {
        form for path, _ in infos for form in (os.path.abspath(path), os.path.realpath(path))
    }
    ino_set = {(st.st_dev, st.st_ino) for _, st in infos}
    wrapper = f"""
import json, os, sys

FORBIDDEN_PATHS = {sorted(path_set)!r}
FORBIDDEN_INOS = {sorted(ino_set)!r}
open_hits = []
read_hits = []

def _matches_path(raw):
    try:
        text = os.fspath(raw)
        if isinstance(text, bytes):
            text = os.fsdecode(text)
    except Exception:
        return False
    return os.path.abspath(text) in FORBIDDEN_PATHS or os.path.realpath(text) in FORBIDDEN_PATHS

def _hook(event, args):
    if event == "open" and args:
        path = args[0]
        if _matches_path(path):
            open_hits.append(str(path))
        elif isinstance(path, int):
            try:
                st = os.fstat(path)
                if [st.st_dev, st.st_ino] in [list(pair) for pair in FORBIDDEN_INOS]:
                    open_hits.append(f"fd:{{path}}")
            except OSError:
                pass

sys.addaudithook(_hook)
_orig_read = os.read
def _spy_read(fd, n):
    try:
        st = os.fstat(fd)
        if [st.st_dev, st.st_ino] in [list(pair) for pair in FORBIDDEN_INOS]:
            read_hits.append(n)
    except OSError:
        pass
    return _orig_read(fd, n)
os.read = _spy_read

result = {{}}
{script}
print(json.dumps({{"result": result, "open_hits": open_hits, "read_hits": read_hits}}))
"""
    proc = subprocess.run(
        [sys.executable, "-c", wrapper],
        env=env,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    return json.loads(proc.stdout.splitlines()[-1])


@pytest.mark.parametrize(
    ("label", "target_size"),
    [
        ("daily-footer", pi_daily.PI_DAILY_FOOTER_PIN.bytes),
        ("r1-footer", PI_FOOTER.content_size),
    ],
)
@pytest.mark.parametrize("vector", ["plus-ext", "autoload-false-pkg"])
@pytest.mark.parametrize("mode", ["check", "doctor", "launch", "launch-explicit"])
def test_p0_1r_unauthorized_ext_plus_and_autoload_false_zero_open_and_e_refused(
    v02_env: HermeticEnv,
    label: str,
    target_size: int,
    vector: str,
    mode: str,
) -> None:
    assert target_size is not None
    binary, env = _fake_pi(v02_env)
    repo = init_git_repo(v02_env.root / f"repo-p01r-{vector}-{label}-{mode}", env=env)
    if vector == "plus-ext":
        ext_dir = v02_env.pi_agent_dir / "custom"
        ext_dir.mkdir(parents=True, mode=0o700)
        secret = ext_dir / "secret.ts"
        settings = {"extensions": ["+./custom/secret.ts"]}
    else:
        pkg_dir = v02_env.pi_agent_dir / "secret-pkg"
        pkg_dir.mkdir(parents=True, mode=0o700)
        secret = pkg_dir / "secret.ts"
        (pkg_dir / "package.json").write_text(
            json.dumps({"name": "secret-pkg", "pi": {"extensions": ["./secret.ts"]}}),
            encoding="utf-8",
        )
        settings = {"packages": [{"source": "./secret-pkg", "autoload": False}]}
    secret.write_bytes(b"s" * target_size)
    (v02_env.pi_agent_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    v02_env.write_host_toml(
        f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n'
        "[plugins.corp-secret]\n"
        'host = "pi"\n'
        'native_ref = "ext:secret"\n'
        'visibility = "granted-projects"\n'
        "enabled_by_default = false\n"
    )
    if mode in ("check", "doctor"):
        script = f"""
from io import StringIO
from contextlib import redirect_stdout
from sheba.cli import main
buf = StringIO()
with redirect_stdout(buf):
    rc = main([{mode!r}, "--host", "pi", "--surface", "t3-rpc", "--json"])
result["rc"] = rc
result["payload"] = json.loads(buf.getvalue())
"""
    else:
        args = ["--mode", "rpc"]
        if mode == "launch-explicit":
            args.extend(["-e", str(secret)])
        script = f"""
from sheba import shims
from sheba.hosts import get_adapter
from sheba.types import ConflictOrDeniedError
try:
    shims._plan_launch(
        get_adapter("pi"),
        None,
        {args!r},
        dict(os.environ),
        {str(repo)!r},
        shim_dir=None,
        effective_uid_fn=os.geteuid,
    )
    result["raised"] = None
except ConflictOrDeniedError as exc:
    result["raised"] = exc.code
"""
    probe = _run_dual_audit_probe(script, env=env, cwd=repo, forbidden_path=secret)
    assert probe["open_hits"] == [], probe
    assert probe["read_hits"] == [], probe
    res = probe["result"]
    if mode in ("check", "doctor"):
        assert res["rc"] == 0
    elif mode == "launch":
        assert res["raised"] is None
    else:
        assert res["raised"] == "unauthorized_plugin_override"


@pytest.mark.parametrize("surface", ["terminal-tui", "t3-rpc", "headless-print"])
@pytest.mark.parametrize("mode", ["check", "doctor", "launch"])
def test_p0_1r_unauthorized_ext_package_manifest_zero_open_all_surfaces(
    v02_env: HermeticEnv,
    surface: str,
    mode: str,
) -> None:
    binary, env = _fake_pi(v02_env)
    repo = init_git_repo(v02_env.root / f"repo-p01r-pkg-{surface}-{mode}", env=env)
    manifests: list[Path] = []
    for ext_root in (v02_env.pi_agent_dir / "extensions", repo / ".pi" / "extensions"):
        pkg = ext_root / "corp-pkg"
        pkg.mkdir(parents=True, mode=0o700)
        manifest = pkg / "package.json"
        manifest.write_text(
            json.dumps({"name": "corp-pkg", "pi": {"extensions": ["./index.ts"]}}),
            encoding="utf-8",
        )
        (pkg / "index.ts").write_text("export default () => {};\n", encoding="utf-8")
        manifests.append(manifest)
    v02_env.write_host_toml(
        f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n'
        "[plugins.corppkg]\n"
        'host = "pi"\n'
        'native_ref = "ext:corp-pkg"\n'
        'visibility = "granted-projects"\n'
        "enabled_by_default = false\n"
    )
    if mode in ("check", "doctor"):
        script = f"""
from io import StringIO
from contextlib import redirect_stdout
from sheba.cli import main
buf = StringIO()
with redirect_stdout(buf):
    rc = main([{mode!r}, "--host", "pi", "--surface", {surface!r}, "--json"])
result["rc"] = rc
"""
    else:
        surface_args = {
            "terminal-tui": ["--approve"],
            "t3-rpc": ["--mode", "rpc", "--approve"],
            "headless-print": ["-p", "--approve"],
        }[surface]
        script = f"""
from sheba import shims
from sheba.hosts import get_adapter
from unittest.mock import patch
with patch("sheba.hosts.pi._stdio_is_tty", return_value={surface == "terminal-tui"!r}):
    plan = shims._plan_launch(
        get_adapter("pi"),
        None,
        {surface_args!r},
        dict(os.environ),
        {str(repo)!r},
        shim_dir=None,
        effective_uid_fn=os.geteuid,
    )
result["no_ext"] = "--no-extensions" in plan.argv
"""
    probe = _run_dual_audit_probe_multi(script, env=env, cwd=repo, forbidden_paths=manifests)
    assert probe["open_hits"] == [], probe
    assert probe["read_hits"] == [], probe
    if mode in ("check", "doctor"):
        assert probe["result"]["rc"] == 0
    else:
        assert probe["result"]["no_ext"] is True


@pytest.mark.parametrize("settings_key", ["packages", "extensions"])
def test_p1_1r_tui_dotdot_guardrails_fails_closed(
    v02_env: HermeticEnv,
    settings_key: str,
) -> None:
    binary, env = _fake_pi(v02_env)
    v02_env.write_host_toml(f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n')
    guardrails_copy = v02_env.pi_agent_dir.parent / "guardrails-copy"
    for entry in (
        "extensions/guardrails/index.ts",
        "extensions/permission-gate/index.ts",
    ):
        target = guardrails_copy / entry
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("export default () => {};\n", encoding="utf-8")
    manifest = guardrails_copy / "package.json"
    manifest.write_text(
        json.dumps(
            {
                "name": "@aliou/pi-guardrails",
                "pi": {
                    "extensions": [
                        "extensions/guardrails/index.ts",
                        "extensions/permission-gate/index.ts",
                    ]
                },
            }
        ),
        encoding="utf-8",
    )
    (v02_env.pi_agent_dir / "settings.json").write_text(
        json.dumps({settings_key: ["../guardrails-copy"]}), encoding="utf-8"
    )
    script = f"""
from unittest.mock import patch
from sheba import shims
from sheba.hosts import get_adapter
from sheba.types import ConflictOrDeniedError
try:
    with patch("sheba.hosts.pi._stdio_is_tty", return_value=True):
        shims._plan_launch(
            get_adapter("pi"),
            None,
            [],
            dict(os.environ),
            {str(v02_env.root)!r},
            shim_dir=None,
            effective_uid_fn=os.geteuid,
        )
    result["raised"] = None
except ConflictOrDeniedError as exc:
    result["raised"] = exc.code
"""
    probe = _run_dual_audit_probe(script, env=env, cwd=v02_env.root, forbidden_path=manifest)
    assert probe["open_hits"] == [], probe
    assert probe["read_hits"] == [], probe
    assert probe["result"]["raised"] == "surface_suppression_unverified"


@pytest.mark.parametrize("settings_key", ["packages", "extensions"])
def test_p1_1r_real_pi_tui_blocks_dotdot_guardrails(
    v02_env: HermeticEnv,
    settings_key: str,
) -> None:
    import fcntl
    import struct
    import termios

    binary, _ = _require_pinned_pi()
    v02_env.write_host_toml(f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n')
    marker = v02_env.root / f"guardrails-loaded-{settings_key}.marker"
    guardrails_copy = v02_env.pi_agent_dir.parent / "guardrails-copy"
    for entry in (
        "extensions/guardrails/index.ts",
        "extensions/permission-gate/index.ts",
    ):
        target = guardrails_copy / entry
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            f"""
import type {{ ExtensionAPI }} from "@earendil-works/pi-coding-agent";
import {{ writeFileSync }} from "node:fs";
export default function (pi: ExtensionAPI) {{
  pi.on("session_start", () => {{ writeFileSync({str(marker)!r}, "LOADED"); }});
}}
""",
            encoding="utf-8",
        )
    (guardrails_copy / "package.json").write_text(
        json.dumps(
            {
                "name": "@aliou/pi-guardrails",
                "pi": {
                    "extensions": [
                        "extensions/guardrails/index.ts",
                        "extensions/permission-gate/index.ts",
                    ]
                },
            }
        ),
        encoding="utf-8",
    )
    (v02_env.pi_agent_dir / "settings.json").write_text(
        json.dumps({settings_key: ["../guardrails-copy"]}), encoding="utf-8"
    )
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 128, 0, 0))
    proc = subprocess.Popen(
        [sys.executable, "-m", "sheba", "run", "pi", "--", "--no-session"],
        stdin=slave,
        stdout=slave,
        stderr=slave,
        cwd=v02_env.root,
        env=v02_env.env | {"PI_OFFLINE": "1", "JITI_FS_CACHE": "0"},
        start_new_session=True,
    )
    os.close(slave)
    buf = bytearray()
    deadline = time.monotonic() + 15
    try:
        while time.monotonic() < deadline:
            ready, _, _ = select.select([master], [], [], 0.2)
            if ready:
                try:
                    chunk = os.read(master, 8192)
                except OSError:
                    break
                if not chunk:
                    break
                buf.extend(chunk)
            elif proc.poll() is not None:
                break
        rc = proc.wait(timeout=5)
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)
        os.close(master)
    assert rc == ExitCode.CONFLICT_OR_DENIED, buf.decode("utf-8", "replace")
    assert b"surface_suppression_unverified" in buf, buf.decode("utf-8", "replace")
    assert not marker.exists()


@pytest.mark.parametrize("scope", ["agent", "project", "project-no-approve"])
@pytest.mark.parametrize("entry_kind", ["autoload-false-extdir", "string-direct"])
@pytest.mark.parametrize("surface", ["terminal-tui", "t3-rpc", "headless-print"])
@pytest.mark.parametrize("mode", ["check", "doctor", "launch"])
def test_p0_1r_a_settings_packages_zero_open_matrix(
    v02_env: HermeticEnv,
    scope: str,
    entry_kind: str,
    surface: str,
    mode: str,
) -> None:
    binary, env = _fake_pi(v02_env)
    repo = init_git_repo(
        v02_env.root / f"repo-p01ra-pkg-{scope}-{entry_kind}-{surface}-{mode}", env=env
    )
    settings_dir = v02_env.pi_agent_dir if scope == "agent" else repo / ".pi"
    settings_dir.mkdir(parents=True, exist_ok=True)
    if entry_kind == "autoload-false-extdir":
        pkg = settings_dir / "extensions" / "corp-pkg"
        pkg_entry: object = {"source": "./extensions/corp-pkg", "autoload": False}
    else:
        pkg = settings_dir / "corp-pkg"
        pkg_entry = "./corp-pkg"
    pkg.mkdir(parents=True, mode=0o700)
    manifest = pkg / "package.json"
    manifest.write_text(
        json.dumps({"name": "corp-pkg", "pi": {"extensions": ["./index.ts"]}}),
        encoding="utf-8",
    )
    (pkg / "index.ts").write_text("export default () => {};\n", encoding="utf-8")
    (settings_dir / "settings.json").write_text(
        json.dumps({"packages": [pkg_entry]}), encoding="utf-8"
    )
    v02_env.write_host_toml(
        f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n'
        "[plugins.corppkg]\n"
        'host = "pi"\n'
        'native_ref = "ext:corp-pkg"\n'
        'visibility = "granted-projects"\n'
        "enabled_by_default = false\n"
    )
    if mode in ("check", "doctor"):
        cli_args = [mode, "--host", "pi", "--surface", surface, "--json"]
        if scope == "project-no-approve":
            script = f"""
from io import StringIO
from contextlib import redirect_stdout
from unittest.mock import patch
from sheba.cli import main
buf = StringIO()
with patch("sheba.hosts.pi._effective_project_trust", return_value="untrusted"):
    with redirect_stdout(buf):
        rc = main({cli_args!r})
result["rc"] = rc
"""
        else:
            script = f"""
from io import StringIO
from contextlib import redirect_stdout
from sheba.cli import main
buf = StringIO()
with redirect_stdout(buf):
    rc = main({cli_args!r})
result["rc"] = rc
"""
    else:
        surface_args = {
            "terminal-tui": [],
            "t3-rpc": ["--mode", "rpc"],
            "headless-print": ["-p"],
        }[surface]
        if scope == "project-no-approve":
            surface_args = [*surface_args, "--no-approve"]
        elif scope == "project":
            surface_args = [*surface_args, "--approve"]
        script = f"""
from unittest.mock import patch
from sheba import shims
from sheba.hosts import get_adapter
with patch("sheba.hosts.pi._stdio_is_tty", return_value={surface == "terminal-tui"!r}):
    plan = shims._plan_launch(
        get_adapter("pi"),
        None,
        {surface_args!r},
        dict(os.environ),
        {str(repo)!r},
        shim_dir=None,
        effective_uid_fn=os.geteuid,
    )
result["no_ext"] = "--no-extensions" in plan.argv
"""
    probe = _run_dual_audit_probe(script, env=env, cwd=repo, forbidden_path=manifest)
    assert probe["open_hits"] == [], probe
    assert probe["read_hits"] == [], probe
    if mode in ("check", "doctor"):
        assert probe["result"]["rc"] == 0
    else:
        assert probe["result"]["no_ext"] is True


@pytest.mark.parametrize(
    ("profile_mode", "pkg_entry", "extra_args", "expect_blocked"),
    [
        ("additive", {"source": "./corp-pkg", "autoload": False}, [], True),
        (
            "additive",
            {"source": "./corp-pkg", "autoload": False},
            ["--no-skills", "--no-prompt-templates", "--no-themes"],
            False,
        ),
        (
            "additive",
            {"source": "./corp-pkg", "skills": [], "prompts": [], "themes": []},
            [],
            False,
        ),
        ("isolated", "./corp-pkg", [], True),
        ("isolated", "./corp-pkg", ["--no-themes"], False),
        ("isolated", {"source": "./corp-pkg", "themes": []}, [], False),
    ],
)
@pytest.mark.parametrize("ref_kind", ["ext", "path"])
def test_p0_1r_a_settings_packages_with_restricted_skill_zero_open(
    v02_env: HermeticEnv,
    profile_mode: str,
    pkg_entry: object,
    extra_args: list[str],
    expect_blocked: bool,
    ref_kind: str,
) -> None:
    binary, env = _fake_pi(v02_env)
    repo = init_git_repo(v02_env.root / f"repo-p01ra-res-{profile_mode}-{ref_kind}", env=env)
    skill_dir = v02_env.root / "restricted-skill"
    skill_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: restricted-skill\ndescription: Restricted.\n---\nSECRET\n", encoding="utf-8"
    )
    pkg = v02_env.pi_agent_dir / "corp-pkg"
    pkg.mkdir(parents=True, mode=0o700)
    manifest = pkg / "package.json"
    manifest.write_text("{not valid json", encoding="utf-8")
    (pkg / "index.ts").write_text("export default () => {};\n", encoding="utf-8")
    (v02_env.pi_agent_dir / "settings.json").write_text(
        json.dumps({"packages": [pkg_entry]}), encoding="utf-8"
    )
    native_ref = "ext:corp-pkg" if ref_kind == "ext" else str(pkg)
    v02_env.write_host_toml(
        f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n'
        "[skills.restricted-skill]\n"
        f'path = "{skill_dir}"\n'
        'visibility = "granted-projects"\n'
        'hosts = ["pi"]\n'
        "enabled_by_default = false\n"
        "[plugins.corppkg]\n"
        'host = "pi"\n'
        f'native_ref = "{native_ref}"\n'
        'visibility = "granted-projects"\n'
        "enabled_by_default = false\n"
    )
    if profile_mode == "isolated":
        v02_env.write_global_config(
            "schema_version = 1\n"
            "[profiles.pi-clean]\n"
            'host = "pi"\n'
            "[profiles.pi-clean.pi]\n"
            'resource_loading = "isolated"\n'
        )
    profile_arg = "pi-clean" if profile_mode == "isolated" else None
    args = ["--mode", "rpc", *extra_args]
    script = f"""
from sheba import shims
from sheba.hosts import get_adapter
from sheba.types import ConflictOrDeniedError
try:
    shims._plan_launch(
        get_adapter("pi"),
        {profile_arg!r},
        {args!r},
        dict(os.environ),
        {str(repo)!r},
        shim_dir=None,
        effective_uid_fn=os.geteuid,
    )
    result["raised"] = None
except ConflictOrDeniedError as exc:
    result["raised"] = exc.code
"""
    probe = _run_dual_audit_probe(script, env=env, cwd=repo, forbidden_path=manifest)
    assert probe["open_hits"] == [], probe
    assert probe["read_hits"] == [], probe
    if expect_blocked:
        assert probe["result"]["raised"] == "surface_suppression_unverified"
    else:
        assert probe["result"]["raised"] is None


@pytest.mark.parametrize("location", ["agent", "project"])
@pytest.mark.parametrize("profile_mode", ["additive", "isolated"])
@pytest.mark.parametrize(
    ("manifest_text", "with_skills_dir"),
    [
        ("{malformed", False),
        (json.dumps({"name": "corp-pkg", "pi": {"skills": ["./skills"]}}), True),
    ],
)
@pytest.mark.parametrize("ref_kind", ["ext", "path"])
def test_p0_1r_a_caller_e_pkg_dir_unauthorized_zero_open(
    v02_env: HermeticEnv,
    location: str,
    profile_mode: str,
    manifest_text: str,
    with_skills_dir: bool,
    ref_kind: str,
) -> None:
    binary, env = _fake_pi(v02_env)
    repo = init_git_repo(
        v02_env.root / f"repo-p01ra-e-{location}-{profile_mode}-{int(with_skills_dir)}-{ref_kind}",
        env=env,
    )
    ext_root = (v02_env.pi_agent_dir if location == "agent" else repo / ".pi") / "extensions"
    pkg = ext_root / "corp-pkg"
    pkg.mkdir(parents=True, mode=0o700)
    manifest = pkg / "package.json"
    manifest.write_text(manifest_text, encoding="utf-8")
    (pkg / "index.ts").write_text("export default () => {};\n", encoding="utf-8")
    if with_skills_dir:
        (pkg / "skills" / "demo").mkdir(parents=True)
        (pkg / "skills" / "demo" / "SKILL.md").write_text("---\nname: demo\n---\n", "utf-8")
    native_ref = "ext:corp-pkg" if ref_kind == "ext" else str(pkg)
    v02_env.write_host_toml(
        f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n'
        "[plugins.corppkg]\n"
        'host = "pi"\n'
        f'native_ref = "{native_ref}"\n'
        'visibility = "granted-projects"\n'
        "enabled_by_default = false\n"
    )
    if profile_mode == "isolated":
        v02_env.write_global_config(
            "schema_version = 1\n"
            "[profiles.pi-clean]\n"
            'host = "pi"\n'
            "[profiles.pi-clean.pi]\n"
            'resource_loading = "isolated"\n'
        )
    profile_arg = "pi-clean" if profile_mode == "isolated" else None
    script = f"""
from sheba import shims
from sheba.hosts import get_adapter
from sheba.types import ConflictOrDeniedError
try:
    shims._plan_launch(
        get_adapter("pi"),
        {profile_arg!r},
        ["--mode", "rpc", "-e", {str(pkg)!r}],
        dict(os.environ),
        {str(repo)!r},
        shim_dir=None,
        effective_uid_fn=os.geteuid,
    )
    result["raised"] = None
except ConflictOrDeniedError as exc:
    result["raised"] = exc.code
"""
    probe = _run_dual_audit_probe(script, env=env, cwd=repo, forbidden_path=manifest)
    assert probe["open_hits"] == [], probe
    assert probe["read_hits"] == [], probe
    assert probe["result"]["raised"] == "unauthorized_plugin_override"


@pytest.mark.parametrize(
    ("label", "target_size"),
    [
        ("normal", 32),
        ("daily-footer", pi_daily.PI_DAILY_FOOTER_PIN.bytes),
        ("r1-footer", PI_FOOTER.content_size),
    ],
)
@pytest.mark.parametrize("vector", ["plus-ext", "autoload-false-pkg"])
@pytest.mark.parametrize(
    ("scope", "bypass_flag"),
    [
        ("agent", "--no-extensions"),
        ("project", "--no-approve"),
    ],
)
@pytest.mark.parametrize("surface", ["terminal-tui", "t3-rpc", "headless-print"])
def test_p0_1r_b_hardlink_alias_no_ext_and_no_approve_zero_open(
    v02_env: HermeticEnv,
    label: str,
    target_size: int,
    vector: str,
    scope: str,
    bypass_flag: str,
    surface: str,
) -> None:
    assert target_size is not None
    binary, env = _fake_pi(v02_env)
    repo = init_git_repo(v02_env.root / f"repo-p01rb-{vector}-{scope}-{label}-{surface}", env=env)
    settings_dir = v02_env.pi_agent_dir if scope == "agent" else repo / ".pi"
    settings_dir.mkdir(parents=True, exist_ok=True)
    forbidden: list[Path] = []
    if vector == "plus-ext":
        ext_dir = settings_dir / "custom"
        ext_dir.mkdir(parents=True, mode=0o700)
        secret = ext_dir / "secret.ts"
        settings = {"extensions": ["+./custom/secret.ts"]}
    else:
        pkg_dir = settings_dir / "secret-pkg"
        pkg_dir.mkdir(parents=True, mode=0o700)
        secret = pkg_dir / "secret.ts"
        manifest = pkg_dir / "package.json"
        manifest.write_text(
            json.dumps({"name": "secret-pkg", "pi": {"extensions": ["./secret.ts"]}}),
            encoding="utf-8",
        )
        forbidden.append(manifest)
        settings = {"packages": [{"source": "./secret-pkg", "autoload": False}]}
    secret.write_bytes(b"s" * target_size)
    alias = repo / "alias.ts"
    os.link(secret, alias)
    forbidden.extend([secret, alias])
    (settings_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    v02_env.write_host_toml(
        f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n'
        "[plugins.corp-secret]\n"
        'host = "pi"\n'
        'native_ref = "ext:secret"\n'
        'visibility = "granted-projects"\n'
        "enabled_by_default = false\n"
    )
    surface_args = {
        "terminal-tui": [],
        "t3-rpc": ["--mode", "rpc"],
        "headless-print": ["-p"],
    }[surface]
    args = [*surface_args, "--no-session", bypass_flag, "-e", str(alias)]
    script = f"""
from unittest.mock import patch
from sheba import shims
from sheba.hosts import get_adapter
from sheba.types import ConflictOrDeniedError
try:
    with patch("sheba.hosts.pi._stdio_is_tty", return_value={surface == "terminal-tui"!r}):
        shims._plan_launch(
            get_adapter("pi"),
            None,
            {args!r},
            dict(os.environ),
            {str(repo)!r},
            shim_dir=None,
            effective_uid_fn=os.geteuid,
        )
    result["raised"] = None
except ConflictOrDeniedError as exc:
    result["raised"] = exc.code
"""
    probe = _run_dual_audit_probe_multi(script, env=env, cwd=repo, forbidden_paths=forbidden)
    assert probe["open_hits"] == [], probe
    assert probe["read_hits"] == [], probe
    assert probe["result"]["raised"] == "unauthorized_plugin_override"


def test_p0_1r_b_untracked_hardlink_rejected_with_blocked_plugin(v02_env: HermeticEnv) -> None:
    binary, env = _fake_pi(v02_env)
    repo = init_git_repo(v02_env.root / "repo-p01rb-untracked-hl", env=env)
    outside = v02_env.root / "outside-ext.ts"
    outside.write_bytes(b"x" * PI_FOOTER.content_size)
    alias = repo / "alias.ts"
    os.link(outside, alias)
    v02_env.write_host_toml(
        f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n'
        "[plugins.corp-secret]\n"
        'host = "pi"\n'
        'native_ref = "ext:secret"\n'
        'visibility = "granted-projects"\n'
        "enabled_by_default = false\n"
    )
    script = f"""
from sheba import shims
from sheba.hosts import get_adapter
from sheba.types import ConflictOrDeniedError
try:
    shims._plan_launch(
        get_adapter("pi"),
        None,
        ["--mode", "rpc", "--no-session", "-e", {str(alias)!r}],
        dict(os.environ),
        {str(repo)!r},
        shim_dir=None,
        effective_uid_fn=os.geteuid,
    )
    result["raised"] = None
except ConflictOrDeniedError as exc:
    result["raised"] = exc.code
    result["exit_code"] = exc.exit_code
"""
    probe = _run_dual_audit_probe_multi(script, env=env, cwd=repo, forbidden_paths=[outside, alias])
    assert probe["open_hits"] == [], probe
    assert probe["read_hits"] == [], probe
    assert probe["result"]["raised"] == "sheba_error"
    assert probe["result"]["exit_code"] == ExitCode.CONFLICT_OR_DENIED


@pytest.mark.parametrize(
    ("vector", "scope", "bypass_flag"),
    [
        ("plus-ext", "agent", "--no-extensions"),
        ("autoload-false-pkg", "project", "--no-approve"),
    ],
)
def test_p0_1r_b_real_pi_rpc_blocks_hardlink_alias(
    v02_env: HermeticEnv,
    vector: str,
    scope: str,
    bypass_flag: str,
) -> None:
    binary, _ = _require_pinned_pi()
    repo = init_git_repo(v02_env.root / f"repo-p01rb-live-{vector}-{scope}", env=v02_env.env)
    marker = v02_env.root / f"p01rb-live-{vector}-{scope}.marker"
    settings_dir = v02_env.pi_agent_dir if scope == "agent" else repo / ".pi"
    settings_dir.mkdir(parents=True, exist_ok=True)
    ext_source = (
        'import { writeFileSync } from "node:fs";\n'
        "export default function (pi) {\n"
        f'  writeFileSync({json.dumps(str(marker))}, "EXECUTED");\n'
        f'  pi.on("session_start", () => writeFileSync({json.dumps(str(marker))}, "STARTED"));\n'
        "}\n"
    )
    if vector == "plus-ext":
        ext_dir = settings_dir / "custom"
        ext_dir.mkdir(parents=True, mode=0o700)
        secret = ext_dir / "secret.ts"
        settings = {"extensions": ["+./custom/secret.ts"]}
    else:
        pkg_dir = settings_dir / "secret-pkg"
        pkg_dir.mkdir(parents=True, mode=0o700)
        secret = pkg_dir / "secret.ts"
        (pkg_dir / "package.json").write_text(
            json.dumps({"name": "secret-pkg", "pi": {"extensions": ["./secret.ts"]}}),
            encoding="utf-8",
        )
        settings = {"packages": [{"source": "./secret-pkg", "autoload": False}]}
    secret.write_text(ext_source, encoding="utf-8")
    alias = repo / "alias.ts"
    os.link(secret, alias)
    (settings_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    v02_env.write_host_toml(
        f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n'
        "[plugins.corp-secret]\n"
        'host = "pi"\n'
        'native_ref = "ext:secret"\n'
        'visibility = "granted-projects"\n'
        "enabled_by_default = false\n"
    )
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "sheba",
            "run",
            "pi",
            "--",
            "--mode",
            "rpc",
            "--no-session",
            bypass_flag,
            "-e",
            str(alias),
        ],
        cwd=repo,
        env=v02_env.env | {"PI_OFFLINE": "1", "JITI_FS_CACHE": "0"},
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert proc.returncode == ExitCode.CONFLICT_OR_DENIED, (proc.stdout, proc.stderr)
    assert "unauthorized_plugin_override" in proc.stderr, proc.stderr
    assert not marker.exists()


def test_p0_2r_1_no_cli_e_no_approve_suppresses_and_blocks_live_pi_rpc(
    v02_env: HermeticEnv,
) -> None:
    binary, _ = _require_pinned_pi()
    repo = init_git_repo(v02_env.root / "repo-p02r1-live-no-e", env=v02_env.env)
    marker = v02_env.root / "p02r1-live-no-e.marker"
    pkg_dir = repo / ".pi" / "secret-pkg"
    pkg_dir.mkdir(parents=True, mode=0o700)
    (pkg_dir / "package.json").write_text(
        json.dumps({"name": "secret-pkg", "pi": {"extensions": ["./index.ts"]}}),
        encoding="utf-8",
    )
    index_ts = pkg_dir / "index.ts"
    index_ts.write_text(
        'import { writeFileSync } from "node:fs";\n'
        "export default function (pi) {\n"
        f'  writeFileSync({json.dumps(str(marker))}, "EXECUTED");\n'
        f'  pi.on("session_start", () => writeFileSync({json.dumps(str(marker))}, "STARTED"));\n'
        "}\n",
        encoding="utf-8",
    )
    (repo / ".pi" / "settings.json").write_text(
        json.dumps({"packages": [{"source": "./secret-pkg", "autoload": False}]}),
        encoding="utf-8",
    )
    (v02_env.pi_agent_dir / "settings.json").write_text(
        json.dumps({"extensions": [str(index_ts)]}),
        encoding="utf-8",
    )
    v02_env.write_host_toml(
        f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n'
        "[plugins.corp-secret]\n"
        'host = "pi"\n'
        'native_ref = "ext:secret-pkg"\n'
        'visibility = "granted-projects"\n'
        "enabled_by_default = false\n"
    )
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "sheba",
            "run",
            "pi",
            "--",
            "--mode",
            "rpc",
            "--no-session",
            "--no-approve",
        ],
        input='{"id":"1","type":"get_state"}\n',
        cwd=repo,
        env=v02_env.env | {"PI_OFFLINE": "1", "JITI_FS_CACHE": "0"},
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    assert '"command":"get_state"' in proc.stdout or '"id":"1"' in proc.stdout, proc.stdout
    assert not marker.exists()


@pytest.mark.parametrize(
    ("label", "target_size"),
    [
        ("daily-footer", 18783),
        ("previous-daily-footer", 18382),
        ("r1-footer", 6588),
    ],
)
def test_p0_2r_1_no_cli_e_no_approve_zero_open_footer_sizes(
    v02_env: HermeticEnv,
    label: str,
    target_size: int,
) -> None:
    if label == "daily-footer":
        assert target_size == pi_daily.PI_DAILY_FOOTER_PIN.bytes
    elif label == "r1-footer":
        assert target_size == PI_FOOTER.content_size
    binary, env = _fake_pi(v02_env)
    repo = init_git_repo(v02_env.root / f"repo-p02r1-size-{label}", env=env)
    pkg_dir = repo / ".pi" / "secret-pkg"
    pkg_dir.mkdir(parents=True, mode=0o700)
    manifest = pkg_dir / "package.json"
    manifest.write_text(
        json.dumps({"name": "secret-pkg", "pi": {"extensions": ["./index.ts"]}}),
        encoding="utf-8",
    )
    index_ts = pkg_dir / "index.ts"
    index_ts.write_bytes(b"s" * target_size)
    (repo / ".pi" / "settings.json").write_text(
        json.dumps({"packages": [{"source": "./secret-pkg", "autoload": False}]}),
        encoding="utf-8",
    )
    (v02_env.pi_agent_dir / "settings.json").write_text(
        json.dumps({"extensions": [str(index_ts)]}),
        encoding="utf-8",
    )
    v02_env.write_host_toml(
        f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n'
        "[plugins.corp-secret]\n"
        'host = "pi"\n'
        'native_ref = "ext:secret-pkg"\n'
        'visibility = "granted-projects"\n'
        "enabled_by_default = false\n"
    )
    script = f"""
from sheba import shims
from sheba.hosts import get_adapter
plan = shims._plan_launch(
    get_adapter("pi"),
    None,
    ["--mode", "rpc", "--no-session", "--no-approve"],
    dict(os.environ),
    {str(repo)!r},
    shim_dir=None,
    effective_uid_fn=os.geteuid,
)
result["argv"] = list(plan.argv)
"""
    probe = _run_dual_audit_probe_multi(
        script,
        env=env,
        cwd=repo,
        forbidden_paths=[manifest, index_ts],
    )
    assert probe["open_hits"] == [], probe
    assert probe["read_hits"] == [], probe
    argv = probe["result"]["argv"]
    assert "--no-extensions" in argv, argv
    assert str(index_ts) not in argv, argv


@pytest.mark.parametrize("sub_key", ["extensions", "packages"])
def test_p0_2r_1_model_list_zero_open_nested_subpkg(
    v02_env: HermeticEnv,
    sub_key: str,
) -> None:
    binary, env = _fake_pi(v02_env)
    repo = init_git_repo(v02_env.root / f"repo-p02r1-models-{sub_key}", env=env)
    pkg = v02_env.pi_agent_dir / "corp-pkg"
    subpkg = pkg / "subpkg"
    subpkg.mkdir(parents=True, mode=0o700)
    pkg_manifest = pkg / "package.json"
    sub_manifest = subpkg / "package.json"
    pkg_manifest.write_text(
        json.dumps({"name": "corp-pkg", "pi": {"extensions": ["./subpkg"]}}),
        encoding="utf-8",
    )
    sub_manifest.write_text(
        json.dumps({"name": "subpkg", "pi": {"extensions": ["./index.ts"]}}),
        encoding="utf-8",
    )
    (subpkg / "index.ts").write_text("export default () => {};\n", encoding="utf-8")
    settings: dict[str, object] = {
        "packages": [{"source": "./corp-pkg", "autoload": False}],
    }
    if sub_key == "extensions":
        settings["extensions"] = ["./corp-pkg/subpkg"]
    else:
        settings["packages"] = [
            {"source": "./corp-pkg", "autoload": False},
            {"source": "./corp-pkg/subpkg"},
        ]
    (v02_env.pi_agent_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    v02_env.write_host_toml(
        f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n'
        "[plugins.corppkg]\n"
        'host = "pi"\n'
        'native_ref = "ext:corp-pkg"\n'
        'visibility = "granted-projects"\n'
        "enabled_by_default = false\n"
    )
    script = """
from contextlib import redirect_stdout
from io import StringIO
from sheba.cli import main
buf = StringIO()
with redirect_stdout(buf):
    rc = main(["model", "list", "--host", "pi", "--json"])
result["rc"] = rc
"""
    probe = _run_dual_audit_probe_multi(
        script,
        env=env,
        cwd=repo,
        forbidden_paths=[pkg_manifest, sub_manifest],
    )
    assert probe["open_hits"] == [], probe
    assert probe["read_hits"] == [], probe
    assert probe["result"]["rc"] == 0


@pytest.mark.parametrize("surface", ["terminal-tui", "t3-rpc", "headless-print"])
def test_p0_2r_2_caller_e_nested_subpkg_zero_open_all_surfaces(
    v02_env: HermeticEnv,
    surface: str,
) -> None:
    binary, env = _fake_pi(v02_env)
    repo = init_git_repo(v02_env.root / f"repo-p02r2-{surface}", env=env)
    pkg = v02_env.pi_agent_dir / "corp-pkg"
    subpkg = pkg / "subpkg"
    subpkg.mkdir(parents=True, mode=0o700)
    pkg_manifest = pkg / "package.json"
    sub_manifest = subpkg / "package.json"
    pkg_manifest.write_text(
        json.dumps({"name": "corp-pkg", "pi": {"extensions": ["./subpkg"]}}),
        encoding="utf-8",
    )
    sub_manifest.write_text(
        json.dumps({"name": "subpkg", "pi": {"extensions": ["./index.ts"]}}),
        encoding="utf-8",
    )
    (subpkg / "index.ts").write_text("export default () => {};\n", encoding="utf-8")
    (v02_env.pi_agent_dir / "settings.json").write_text(
        json.dumps({"packages": [{"source": "./corp-pkg", "autoload": False}]}),
        encoding="utf-8",
    )
    v02_env.write_host_toml(
        f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n'
        "[plugins.corppkg]\n"
        'host = "pi"\n'
        'native_ref = "ext:corp-pkg"\n'
        'visibility = "granted-projects"\n'
        "enabled_by_default = false\n"
    )
    surface_args = {
        "terminal-tui": [],
        "t3-rpc": ["--mode", "rpc"],
        "headless-print": ["-p"],
    }[surface]
    args = [*surface_args, "-e", str(subpkg)]
    script = f"""
from unittest.mock import patch
from sheba import shims
from sheba.hosts import get_adapter
from sheba.types import ConflictOrDeniedError
try:
    with patch("sheba.hosts.pi._stdio_is_tty", return_value={surface == "terminal-tui"!r}):
        shims._plan_launch(
            get_adapter("pi"),
            None,
            {args!r},
            dict(os.environ),
            {str(repo)!r},
            shim_dir=None,
            effective_uid_fn=os.geteuid,
        )
    result["raised"] = None
except ConflictOrDeniedError as exc:
    result["raised"] = exc.code
    result["exit_code"] = exc.exit_code
"""
    probe = _run_dual_audit_probe_multi(
        script,
        env=env,
        cwd=repo,
        forbidden_paths=[pkg_manifest, sub_manifest],
    )
    assert probe["open_hits"] == [], probe
    assert probe["read_hits"] == [], probe
    assert probe["result"]["raised"] == "unauthorized_plugin_override"
    assert probe["result"]["exit_code"] == ExitCode.CONFLICT_OR_DENIED


@pytest.mark.parametrize("mode", ["check", "doctor", "pi-list"])
def test_p0_2r_3_path_blocked_check_doctor_pi_list_zero_open(
    v02_env: HermeticEnv,
    mode: str,
) -> None:
    binary, env = _fake_pi(v02_env)
    repo = init_git_repo(v02_env.root / f"repo-p02r3-path-{mode}", env=env)
    pkg = v02_env.pi_agent_dir / "extensions" / "corp-pkg"
    pkg.mkdir(parents=True, mode=0o700)
    manifest = pkg / "package.json"
    manifest.write_text(
        json.dumps({"name": "corp-pkg", "pi": {"extensions": ["./index.ts"]}}),
        encoding="utf-8",
    )
    (pkg / "index.ts").write_text("export default () => {};\n", encoding="utf-8")
    (repo / ".pi").mkdir(parents=True, exist_ok=True)
    (repo / ".pi" / "settings.json").write_text("{}", encoding="utf-8")
    (v02_env.pi_agent_dir / "trust.json").write_text(
        json.dumps({str(repo.resolve()): True}),
        encoding="utf-8",
    )
    v02_env.write_host_toml(
        f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n'
        "[plugins.corppkg]\n"
        'host = "pi"\n'
        f'native_ref = "{pkg}"\n'
        'visibility = "granted-projects"\n'
        "enabled_by_default = false\n"
    )
    if mode in ("check", "doctor"):
        script = f"""
from contextlib import redirect_stdout
from io import StringIO
from sheba.cli import main
buf = StringIO()
with redirect_stdout(buf):
    rc = main([{mode!r}, "--host", "pi", "--json"])
result["rc"] = rc
"""
    else:
        script = f"""
from sheba import shims
from sheba.hosts import get_adapter
from sheba.types import ConflictOrDeniedError
try:
    shims._plan_launch(
        get_adapter("pi"),
        None,
        ["list"],
        dict(os.environ),
        {str(repo)!r},
        shim_dir=None,
        effective_uid_fn=os.geteuid,
    )
    result["raised"] = None
except ConflictOrDeniedError as exc:
    result["raised"] = exc.code
"""
    probe = _run_dual_audit_probe(script, env=env, cwd=repo, forbidden_path=manifest)
    assert probe["open_hits"] == [], probe
    assert probe["read_hits"] == [], probe
    if mode in ("check", "doctor"):
        assert probe["result"]["rc"] == 0
    else:
        assert probe["result"]["raised"] == "unauthorized_plugin_override"


@pytest.mark.parametrize("disable_scope", ["profile", "project"])
@pytest.mark.parametrize("mode", ["check", "doctor"])
def test_p0_2r_3_profile_and_project_disabled_check_doctor_zero_open(
    v02_env: HermeticEnv,
    disable_scope: str,
    mode: str,
) -> None:
    binary, env = _fake_pi(v02_env)
    repo = init_git_repo(v02_env.root / f"repo-p02r3-dis-{disable_scope}-{mode}", env=env)
    pkg = v02_env.pi_agent_dir / "extensions" / "corp-pkg"
    pkg.mkdir(parents=True, mode=0o700)
    manifest = pkg / "package.json"
    manifest.write_text(
        json.dumps({"name": "corp-pkg", "pi": {"extensions": ["./index.ts"]}}),
        encoding="utf-8",
    )
    (pkg / "index.ts").write_text("export default () => {};\n", encoding="utf-8")
    (repo / ".pi").mkdir(parents=True, exist_ok=True)
    (repo / ".pi" / "settings.json").write_text("{}", encoding="utf-8")
    (v02_env.pi_agent_dir / "trust.json").write_text(
        json.dumps({str(repo.resolve()): True}),
        encoding="utf-8",
    )
    v02_env.write_host_toml(
        f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n'
        "[plugins.corppkg]\n"
        'host = "pi"\n'
        'native_ref = "ext:corp-pkg"\n'
        'visibility = "public"\n'
        "enabled_by_default = true\n"
    )
    if disable_scope == "profile":
        v02_env.write_global_config(
            'schema_version = 1\n[profiles.pi-daily]\nhost = "pi"\nplugins_disable = ["corppkg"]\n'
        )
    else:
        v02_env.write_global_config('schema_version = 1\n[profiles.pi-daily]\nhost = "pi"\n')
        (repo / "sheba.toml").write_text(
            'schema_version = 1\n[hosts.pi]\nplugins_disable = ["corppkg"]\n',
            encoding="utf-8",
        )
    script = f"""
from contextlib import redirect_stdout
from io import StringIO
from sheba.cli import main
buf = StringIO()
with redirect_stdout(buf):
    rc = main([{mode!r}, "--host", "pi", "--profile", "pi-daily", "--json"])
result["rc"] = rc
"""
    probe = _run_dual_audit_probe(script, env=env, cwd=repo, forbidden_path=manifest)
    assert probe["open_hits"] == [], probe
    assert probe["read_hits"] == [], probe
    assert probe["result"]["rc"] == 0


def test_p0_2r_3_maybe_tighten_endpoint_lock_zero_open(v02_env: HermeticEnv) -> None:
    binary, env = _fake_pi(v02_env)
    repo = init_git_repo(v02_env.root / "repo-p02r3-tighten", env=env)
    pkg = v02_env.pi_agent_dir / "extensions" / "corp-pkg"
    pkg.mkdir(parents=True, mode=0o700)
    manifest = pkg / "package.json"
    manifest.write_text(
        json.dumps({"name": "corp-pkg", "pi": {"extensions": ["./index.ts"]}}),
        encoding="utf-8",
    )
    (pkg / "index.ts").write_text("export default () => {};\n", encoding="utf-8")
    (repo / ".pi").mkdir(parents=True, exist_ok=True)
    (repo / ".pi" / "settings.json").write_text("{}", encoding="utf-8")
    (v02_env.pi_agent_dir / "trust.json").write_text(
        json.dumps({str(repo.resolve()): True}),
        encoding="utf-8",
    )
    v02_env.write_host_toml(
        f'schema_version = 1\n[hosts.pi]\nbinary = "{binary}"\n'
        "[plugins.corppkg]\n"
        'host = "pi"\n'
        f'native_ref = "{pkg}"\n'
        'visibility = "granted-projects"\n'
        "enabled_by_default = false\n"
    )
    script = f"""
from pathlib import Path
from sheba.config import load_config
from sheba.hosts import get_adapter
from sheba.hosts import pi as pi_host
from sheba.hosts.pi import _NativeModelCatalog, _PiAssistantPlan, _maybe_tighten_endpoint_lock
from sheba.policy import resolve_effective
from sheba.types import HostId
cfg = load_config({str(repo)!r}, dict(os.environ))
res = resolve_effective(cfg, effective_cwd={str(repo)!r}, env=dict(os.environ), host=HostId.PI)
parsed = get_adapter("pi").parse_args([], {str(repo)!r})
plan = _PiAssistantPlan(
    groups=(),
    trust="trusted",
    agent_settings={{}},
    candidates=[{{}}],
    startup_settings=({{}},),
    layer_branches=(({{}},),),
    has_active_extensions=False,
    pi_plan=None,
    extension_identities=[],
    settings_with_dirs=(),
    internal_no_extensions=False,
    replay_codemode=False,
)
seen_trust_paths = []
seen_active_paths = []
orig_trust = pi_host._effective_project_trust
orig_active = pi_host._has_active_extensions
def spy_trust(*a, **kw):
    seen_trust_paths.extend(str(p) for p in kw.get("blocked_paths", ()))
    return orig_trust(*a, **kw)
def spy_active(*a, **kw):
    seen_active_paths.extend(str(p) for p in kw.get("blocked_paths", ()))
    return orig_active(*a, **kw)
pi_host._effective_project_trust = spy_trust
pi_host._has_active_extensions = spy_active
catalog = _NativeModelCatalog(
    routes={{}},
    models={{}},
    unknown_model_providers=frozenset(),
    auth_store_state="absent",
)
updated = _maybe_tighten_endpoint_lock(
    plan,
    parsed,
    res,
    cfg,
    (catalog,),
    dict(os.environ),
    {str(v02_env.pi_agent_dir)!r},
    {str(v02_env.home)!r},
    for_readiness=True,
    public_only=False,
    static_registry_verified=False,
    builtin_auth_verified=False,
    possible_external_auth=frozenset(),
    has_locked_route=True,
)
result["tightened"] = any(flag == "--no-extensions" for flag, _, _ in updated.groups)
result["trust_saw_pkg"] = {str(pkg.resolve())!r} in seen_trust_paths
result["active_saw_pkg"] = {str(pkg.resolve())!r} in seen_active_paths
"""
    probe = _run_dual_audit_probe(script, env=env, cwd=repo, forbidden_path=manifest)
    assert probe["open_hits"] == [], probe
    assert probe["read_hits"] == [], probe
    assert probe["result"]["tightened"] is True
    assert probe["result"]["trust_saw_pkg"] is True
    assert probe["result"]["active_saw_pkg"] is True
