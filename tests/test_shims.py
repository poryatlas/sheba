"""L0/L1 contracts for exported launchers and native host handoff."""

from __future__ import annotations

import errno
import hashlib
import inspect
import json
import os
import pty
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tomllib
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from ctypes import set_errno
from dataclasses import dataclass, replace
from pathlib import Path
from threading import Barrier
from types import FrameType, SimpleNamespace
from typing import Any
from unittest.mock import Mock, patch

import pytest

from conftest import (
    DualAuditResult,
    HermeticEnv,
    SkillTreeFactory,
    _assert_no_canary_opens,
    create_canary_files,
    create_codex_fixture_marketplace,
    create_pi_fixture_extension,
    ensure_isolated_tools,
    init_git_repo,
    make_fake_host_binary,
    run_cli_with_dual_audit,
    run_sheba_subprocess,
    synthetic_passwd_home,
)
from sheba import _safe_path, _safe_write, cli, safeio, shim_state, shims
from sheba.cli import main
from sheba.config import load_config
from sheba.hosts._pi_catalog import (
    PI_BUILTIN_MODEL_DATA_GENERATED_AT,
    PI_NPM_BUILTIN_MODEL_DATA_GENERATED_AT,
)
from sheba.hosts.codex import CodexAdapter
from sheba.policy import resolve_effective
from sheba.safeio import acquire_state_lock
from sheba.shim_state import inspect_shim_status_readonly
from sheba.shims import launch_host
from sheba.types import (
    CodexModelNativeCompat,
    ConflictOrDeniedError,
    ExitCode,
    HostId,
    InvalidInputError,
    MissingBindingError,
    PathError,
    ShebaError,
    StateIOError,
)
from test_host_evidence import (
    _EvidenceUnavailable,
    _HostEvidence,
    _offline_prefix,
    _trace_prefix,
    _verify_pin,
)
from test_sync_recover import _linux_elf

_CONFIG_V1 = "schema_version = 1\n"
_MARKER = "# managed-by: sheba export-bin"
_DEFAULT_SHIMS = {
    "sheba-pi": "pi",
    "sheba-codex": "codex",
    "sheba-agy": "agy",
}
_PROBES = ("--version", "-V", "--help", "-h")
_NATIVE_STDOUT = '{"type":"native","ok":true}\n'
_PINNED_CODEX = "codex-cli 0.179.0"
_PUBLIC_REMOTE = "fast-v2"
_PUBLIC_URL = "https://public.example.invalid/v1"
_AZURE_ORIGIN = "https://my-azure.openai.azure.com"
_AZURE_ROGUE_URL = "https://rogue.example/openai/v1"
_RADIUS_ORIGIN = "https://radius.pi.dev"
_CORP_REMOTE = "corp-fast-v2"
_CORP_ORIGIN = "https://corp.example.invalid"
_CORP_URL = f"{_CORP_ORIGIN}/v1"
_PRIVATE_ENV_VARS = {"CORP_API_KEY", "CORP_MCP_TOKEN", "OPT_IN_API_KEY", "OPT_IN_MCP_TOKEN"}
_T3_ENV_VARS = ("T3_MCP_URL", "T3_MCP_BEARER_TOKEN")
_PUBLIC_PLUGIN = "public-tools@local-market"
_TOGGLE_PLUGIN = "public-extra@local-market"
_CORP_PLUGIN = "corp-tools@local-market"
_CLONE_PLUGIN = "clone-tools@local-market"
_CODEX_ENTRIES = ("sheba-codex", "codex-public", "codex-corp")
_PI_OPENAI_DEFAULT = {"defaultProvider": "openai", "defaultModel": "gpt-4"}
_PI_OPENAI_ROUTE = """\
[providers.openai]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "OPENAI_API_KEY"
base_url = "https://api.openai.com/v1"
visibility = "public"
"""
_PI_BUILTIN_GPT = """\
[models.builtin-gpt]
provider = "openai"
remote_id = "gpt-4o"
visibility = "public"
"""


def _exec_log(env: HermeticEnv) -> Path:
    return env.root / "execve-called"


def _install_sheba(henv: HermeticEnv, directory: Path) -> Path:
    """Install the real CLI entry point with an audit hook for the execve boundary."""
    directory.mkdir(exist_ok=True)
    launcher = directory / "sheba"
    launcher.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        "from pathlib import Path\n"
        "from sheba.cli import main\n"
        "def record_exec(event, args):\n"
        "    if event == 'os.exec':\n"
        f"        Path({str(_exec_log(henv))!r}).touch()\n"
        "sys.addaudithook(record_exec)\n"
        "raise SystemExit(main())\n",
        encoding="utf-8",
    )
    launcher.chmod(0o700)
    return launcher


@pytest.fixture
def isolated_cli(hermetic_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch) -> HermeticEnv:
    henv = hermetic_env
    tools, templates_dir = ensure_isolated_tools(henv)
    _install_sheba(henv, tools)
    monkeypatch.setattr(shim_state, "find_installed_sheba_bin", lambda _env=None: None)
    isolated = {
        key: henv.env[key]
        for key in (
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "PI_CODING_AGENT_DIR",
            "CODEX_HOME",
            "LC_ALL",
        )
    }
    henv.env.clear()
    henv.env.update(
        isolated,
        PATH=str(tools),
        TERM="dumb",
        TMPDIR=str(henv.root),
        XDG_CACHE_HOME=str(henv.root / "cache"),
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_TEMPLATE_DIR=str(templates_dir),
        PYTHONDONTWRITEBYTECODE="1",
        PYTHONNOUSERSITE="1",
    )
    for directory in (henv.home, henv.pi_agent_dir, henv.codex_home, henv.codex_public_home):
        directory.chmod(0o700)
    return henv


@pytest.fixture
def clone_a(isolated_cli: HermeticEnv) -> Path:
    with patch.dict(os.environ, isolated_cli.env, clear=True):
        return init_git_repo(isolated_cli.root / "clone A")


@pytest.fixture
def clone_b(isolated_cli: HermeticEnv) -> Path:
    with patch.dict(os.environ, isolated_cli.env, clear=True):
        return init_git_repo(isolated_cli.root / "clone B")


def _run(
    executable: Path, henv: HermeticEnv, *args: str, cwd: Path | None = None
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [str(executable), *args],
        cwd=cwd if cwd is not None else henv.root,
        env=henv.env,
        capture_output=True,
        check=False,
        timeout=20,
    )


def _export(
    henv: HermeticEnv, *args: str, cwd: Path | None = None
) -> subprocess.CompletedProcess[bytes]:
    return _run(henv.root / "tools" / "sheba", henv, "export-bin", *args, cwd=cwd)


def _launch(
    henv: HermeticEnv, host: str, *args: str, profile: str | None = None, cwd: Path | None = None
) -> subprocess.CompletedProcess[str]:
    selection = [] if profile is None else ["--profile", profile]
    return run_sheba_subprocess(
        ["_launch", "--host", host, *selection, "--", *args], henv.env, cwd=cwd or henv.root
    )


def _run_shim(
    henv: HermeticEnv, name: str, cwd: Path, *args: str
) -> subprocess.CompletedProcess[bytes]:
    return _run(henv.sheba_bin_dir / name, henv, *args, cwd=cwd)


def _assert_exit(
    result: subprocess.CompletedProcess[str] | subprocess.CompletedProcess[bytes], expected: int
) -> None:
    assert result.returncode == expected, (result.args, result.stdout, result.stderr)


def _report(
    result: subprocess.CompletedProcess[str] | subprocess.CompletedProcess[bytes],
) -> dict[str, Any]:
    _assert_exit(result, 0)
    return json.loads(result.stdout)


def _snapshot(root: Path) -> dict[Path, tuple[int, int, int, int, bytes | Path | None]]:
    # Directory mtimes/ctimes also catch a transient lock or staging file.
    snapshot = {}
    for path in (root, *root.rglob("*")):
        info = path.lstat()
        content = None
        if stat.S_ISREG(info.st_mode):
            content = path.read_bytes()
        elif stat.S_ISLNK(info.st_mode):
            content = path.readlink()
        snapshot[path] = (info.st_mode, info.st_ino, info.st_mtime_ns, info.st_ctime_ns, content)
    return snapshot


def _manifest_path(henv: HermeticEnv) -> Path:
    return henv.sheba_state_dir / "v1" / "shims.json"


def _manifest(henv: HermeticEnv) -> dict[str, Any]:
    path = _manifest_path(henv)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    manifest = json.loads(path.read_bytes())
    assert type(manifest["schema_version"]) is int and manifest["schema_version"] == 1
    return manifest


def _inject_manifest_replace_eio(
    fault: pytest.MonkeyPatch, manifest: Path, inspect: Callable[[], None]
) -> None:
    replace_file = os.replace

    def fail_manifest_replace(source: str | Path, destination: str | Path, **dir_fds: int) -> None:
        if destination == manifest.name:
            assert os.path.samestat(os.fstat(dir_fds["dst_dir_fd"]), manifest.parent.stat())
            inspect()
            raise OSError(errno.EIO, "injected manifest publication failure")
        replace_file(source, destination, **dir_fds)

    fault.setattr(os, "replace", fail_manifest_replace)


def _shim_profile(profile: str, name: str, host: str = "pi") -> str:
    return f'\n[profiles.{profile}]\nhost = "{host}"\nshim_name = {json.dumps(name)}\n'


@pytest.mark.parametrize(
    "names",
    [
        pytest.param(("sheba-pi",), id="reserved-pi"),
        pytest.param(("sheba-codex",), id="reserved-codex"),
        pytest.param(("sheba-dsh",), id="reserved-dsh"),
        pytest.param(("sheba-agy",), id="reserved-agy"),
        pytest.param(("shared-shim", "shared-shim"), id="duplicate-across-hosts"),
        pytest.param(("Uppercase",), id="uppercase"),
        pytest.param(("nested/shim",), id="path-separator"),
        pytest.param(("a" * 65,), id="too-long"),
    ],
)
def test_export_validates_all_shim_names_before_writing(
    isolated_cli: HermeticEnv, names: tuple[str, ...]
) -> None:
    henv = isolated_cli
    # Establish that the export command works before expecting a semantic exit 2.
    _assert_exit(_export(henv, "--dry-run"), 0)
    profiles = "".join(
        _shim_profile(f"profile-{index}", name, host)
        for index, (name, host) in enumerate(zip(names, ("pi", "codex"), strict=False))
    )
    henv.write_host_toml(_CONFIG_V1 + profiles)
    before = _snapshot(henv.root)
    _assert_exit(_export(henv), 2)
    assert _snapshot(henv.root) == before
    assert not (henv.sheba_state_dir / "state.lock").exists()


@pytest.mark.parametrize("field", ["profile", "shim_name"])
@pytest.mark.parametrize("options", [(), ("--dry-run",)], ids=["write", "dry-run"])
def test_export_refuses_credential_shaped_identifiers_without_writes(
    isolated_cli: HermeticEnv, field: str, options: tuple[str, ...]
) -> None:
    henv = isolated_cli
    credential = "_".join(("pk", "test", "syntheticexport001"))
    profile, name = (credential, "pi-fixture") if field == "profile" else ("fixture", credential)
    henv.write_host_toml(_CONFIG_V1 + _shim_profile(profile, name))
    before = _snapshot(henv.root)

    result = _export(henv, *options, "--json")

    assert credential.encode() not in result.stdout + result.stderr
    _assert_exit(result, 2)
    assert not result.stdout
    assert json.loads(result.stderr)["error"]["code"] == "invalid_shim_name"
    assert _snapshot(henv.root) == before


@pytest.mark.parametrize(
    ("host", "credential"),
    [
        pytest.param("pi", "-".join(("sk", "live", "1234567890abcdef1234")), id="pi"),
        pytest.param("codex", "_".join(("pk", "test", "1234567890abcdef")), id="codex"),
    ],
)
def test_export_rejects_host_prefixed_credential_shaped_shim_names(
    isolated_cli: HermeticEnv, host: str, credential: str
) -> None:
    henv = isolated_cli
    henv.write_host_toml(_CONFIG_V1 + _shim_profile("work", f"{host}-{credential}", host))
    bin_dir = henv.root / "requested-bin"
    state_lock = henv.sheba_state_dir / "state.lock"
    before = _snapshot(henv.root)
    assert bin_dir not in before and state_lock not in before

    result = _export(henv, "--bin-dir", str(bin_dir), "--json")

    assert credential.encode() not in result.stdout + result.stderr
    _assert_exit(result, 2)
    assert json.loads(result.stderr)["error"]["code"] == "invalid_shim_name"
    assert _snapshot(henv.root) == before

    diagnosed = _run(henv.root / "tools" / "sheba", henv, "check", "--profile", "work", "--json")
    assert credential.encode() not in diagnosed.stdout + diagnosed.stderr
    shim = _report(diagnosed)["shim"]
    assert shim["name"] == "<redacted>"
    assert shim["path"] == str(henv.sheba_bin_dir / "<redacted>")


@pytest.mark.parametrize("target", ["bin-dir", "sheba-bin"])
def test_export_rejects_credential_shaped_paths_before_mutation(
    isolated_cli: HermeticEnv, target: str
) -> None:
    henv = isolated_cli
    credential = "_".join(("pk", "test", "syntheticexportpath001"))
    sensitive_dir = henv.root / f"work_{credential}"
    sheba = henv.root / "tools" / "sheba"
    bin_dir = sensitive_dir / "bin" if target == "bin-dir" else henv.sheba_bin_dir
    if target == "sheba-bin":
        sheba = _install_sheba(henv, sensitive_dir)
    before = _snapshot(henv.root)

    result = _run(sheba, henv, "export-bin", "--bin-dir", str(bin_dir), "--json")

    assert credential.encode() not in result.stdout + result.stderr
    _assert_exit(result, 2)
    assert not result.stdout
    assert json.loads(result.stderr)["error"]["code"] == "invalid_persisted_path"
    assert not bin_dir.exists()
    assert not (henv.sheba_state_dir / "state.lock").exists()
    assert _snapshot(henv.root) == before


def test_export_rejects_retained_manifest_directory_with_credential_shaped_path(
    isolated_cli: HermeticEnv,
) -> None:
    henv = isolated_cli
    _assert_exit(_export(henv), 0)
    manifest = _manifest(henv)
    credential = "_".join(("pk", "test", "syntheticarchivedir001"))
    legacy_dir = henv.root / f"archive-{credential}" / "bin"
    directories = manifest["directories"]
    directories[str(legacy_dir)] = directories.pop(str(henv.sheba_bin_dir))
    _manifest_path(henv).write_text(json.dumps(manifest), encoding="utf-8")
    clean_dir = henv.root / "clean-bin"
    clean_dir.mkdir()
    before = _snapshot(henv.root)

    result = _export(henv, "--bin-dir", str(clean_dir), "--json")

    _assert_exit(result, 2)
    assert not result.stdout
    assert credential.encode() not in result.stderr
    assert json.loads(result.stderr)["error"]["code"] == "invalid_persisted_path"
    assert _snapshot(henv.root) == before


def test_export_rejects_credential_shaped_profile_retained_in_manifest(
    isolated_cli: HermeticEnv,
) -> None:
    henv = isolated_cli
    henv.write_host_toml(_CONFIG_V1 + _shim_profile("fixture", "pi-fixture"))
    _assert_exit(_export(henv), 0)
    manifest = _manifest(henv)
    credential = "_".join(("pk", "test", "syntheticarchivedprofile001"))
    manifest["directories"][str(henv.sheba_bin_dir)]["pi-fixture"]["profile"] = f"pi-{credential}"
    _manifest_path(henv).write_text(json.dumps(manifest), encoding="utf-8")
    (henv.sheba_state_dir / "state.lock").unlink()
    clean_dir = henv.root / "clean-bin"
    before = _snapshot(henv.root)

    result = _export(henv, "--bin-dir", str(clean_dir), "--json")

    _assert_exit(result, 2)
    assert not result.stdout
    assert credential.encode() not in result.stderr
    assert json.loads(result.stderr)["error"]["code"] == "invalid_persisted_path"
    assert _snapshot(henv.root) == before


def test_check_redacts_credential_shaped_shim_name(isolated_cli: HermeticEnv) -> None:
    henv = isolated_cli
    name = "_".join(("rk", "test", "syntheticshim002"))
    henv.write_host_toml(_CONFIG_V1 + _shim_profile("fixture", name))
    sheba = henv.root / "tools" / "sheba"
    args = ("check", "--profile", "fixture")

    checked = _run(sheba, henv, *args, "--json")
    assert name.encode() not in checked.stdout + checked.stderr
    report = _report(checked)
    assert report["entry"] == report["shim"]["name"] == "<redacted>"
    assert report["shim"]["path"] == str(henv.sheba_bin_dir / "<redacted>")

    plain = _run(sheba, henv, *args)
    assert name.encode() not in plain.stdout + plain.stderr
    _assert_exit(plain, 0)
    assert b"Launcher shim <redacted>" in plain.stdout


@pytest.mark.parametrize("name", ["tok-fixture", "key-fixture", "sq0fixture"])
def test_check_redacts_entry_and_sibling_launcher_conflict(
    isolated_cli: HermeticEnv, name: str
) -> None:
    henv = isolated_cli
    sibling = f"pi-{name}"
    henv.write_host_toml(_CONFIG_V1 + _shim_profile(name, sibling))
    henv.sheba_bin_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    (henv.sheba_bin_dir / sibling).write_text("local launcher")
    sheba = henv.root / "tools" / "sheba"

    for entry in (name, sibling):
        result = _run(sheba, henv, "check", "--host", "pi", "--entry", entry, "--json")
        report = _report(result)
        assert name.encode() not in result.stdout + result.stderr
        assert report["entry"] == "<redacted>"
        assert "sibling launcher <redacted>" in report["next_action"].lower()
        assert "--entry" not in report["next_action"]


@pytest.mark.parametrize("name", ["tok-fixture", "key-fixture", "sq0fixture"])
def test_check_redacts_independent_host_prefixed_shim_name(
    isolated_cli: HermeticEnv, name: str
) -> None:
    henv = isolated_cli
    sibling = f"pi-{name}"
    henv.write_host_toml(_CONFIG_V1 + _shim_profile("daily", sibling))
    henv.sheba_bin_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    (henv.sheba_bin_dir / sibling).write_text("local launcher")
    sheba = henv.root / "tools" / "sheba"

    selected = _run(sheba, henv, "check", "--profile", "daily", "--json")
    selected_report = _report(selected)
    assert name.encode() not in selected.stdout + selected.stderr
    assert selected_report["entry"] == selected_report["shim"]["name"] == "<redacted>"
    assert selected_report["shim"]["path"] == str(henv.sheba_bin_dir / "<redacted>")

    for entry in (sibling, f"t3:{sibling}"):
        result = _run(sheba, henv, "check", "--host", "pi", "--entry", entry, "--json")
        report = _report(result)
        assert name.encode() not in result.stdout + result.stderr
        assert report["entry"] == "<redacted>"
        assert "sibling launcher <redacted>" in report["next_action"].lower()
        assert "--entry" not in report["next_action"]


def test_export_through_symlinked_sheba_entry_is_current(isolated_cli: HermeticEnv) -> None:
    henv = isolated_cli
    sheba = henv.root / "tools" / "sheba"
    linked_bin = henv.root / "launcher links"
    linked_bin.mkdir()
    linked_sheba = linked_bin / "sheba"
    linked_sheba.symlink_to(sheba)
    henv.env["PATH"] = os.pathsep.join((str(linked_bin), henv.env["PATH"]))

    _assert_exit(_run(linked_sheba, henv, "export-bin", "--json"), 0)

    record = _manifest(henv)["directories"][str(henv.sheba_bin_dir)]["sheba-pi"]
    assert record["sheba_bin"] == str(sheba.resolve())
    before = _snapshot(henv.root)
    report = _report(_run(sheba, henv, "check", "--host", "pi", "--json"))
    inspected = inspect_shim_status_readonly(henv.env, None, host=HostId.PI, profile=None)
    assert report["shim"] == inspected
    assert inspected == {
        "name": "sheba-pi",
        "path": str(henv.sheba_bin_dir / "sheba-pi"),
        "status": "current",
    }
    assert _snapshot(henv.root) == before


def _install_wheel_venvs(henv: HermeticEnv, *, unrelated: Path | None = None) -> tuple[Path, Path]:
    uv = shutil.which("uv")
    assert uv is not None, "uv is required to build and install the test wheel"
    source = Path(__file__).resolve().parents[1]

    def run_uv(*args: str) -> None:
        result = subprocess.run(
            [uv, *args],
            cwd=source,
            env=os.environ | {"TMPDIR": str(henv.root)},
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        _assert_exit(result, ExitCode.SUCCESS)

    wheel_dir = henv.root / "dist"
    run_uv("build", "--wheel", "--offline", "--out-dir", str(wheel_dir))
    (wheel,) = wheel_dir.glob("sheba-*.whl")
    active = henv.root / "venv-a"
    unrelated = unrelated or henv.root / "venv-b"
    for venv in (active, unrelated):
        run_uv("venv", "--offline", "--python", sys.executable, str(venv))
        run_uv(
            "pip",
            "install",
            "--offline",
            "--no-build",
            "--no-deps",
            "--no-compile",
            "--link-mode",
            "copy",
            "--python",
            str(venv / "bin" / "python"),
            str(wheel),
        )

    return active, unrelated


@pytest.mark.skipif(os.name != "posix", reason="requires a POSIX shell")
def test_export_prefers_active_wheel_installation_over_path(
    isolated_cli: HermeticEnv, clone_a: Path
) -> None:
    henv = isolated_cli
    henv.write_global_config("schema_version = 1\n")
    active, unrelated = _install_wheel_venvs(henv)
    python = active / "bin" / "python"
    console = active / "bin" / "sheba"
    henv.env["PATH"] = f"{unrelated / 'bin'}:/usr/bin:/bin"
    assert shutil.which("sheba", path=henv.env["PATH"]) == str(unrelated / "bin" / "sheba")

    def run_cli(executable: Path, *args: str) -> dict[str, Any]:
        return _report(_run(executable, henv, *args, "--json", cwd=clone_a))

    assert run_cli(python, "-m", "sheba", "init")["status"] == "created"
    initial = run_cli(python, "-m", "sheba", "check")
    assert initial["shim"]["status"] == "missing"
    _, command, _ = initial["next_action"].split("`")
    assert shlex.split(command) == [str(console), "export-bin"]

    run_cli(python, "-m", "sheba", "export-bin")
    records = _manifest(henv)["directories"][str(henv.sheba_bin_dir)]
    assert records.keys() == _DEFAULT_SHIMS.keys()
    for name, record in records.items():
        assert record["sheba_bin"] == str(console)
        script = (henv.sheba_bin_dir / name).read_text(encoding="utf-8")
        assert shlex.split(script.splitlines()[-1])[:2] == ["exec", str(console)]
    assert run_cli(console, "check")["shim"]["status"] == "current"
    assert run_cli(python, "-m", "sheba", "check")["shim"]["status"] == "current"

    run_cli(console, "export-bin")
    assert run_cli(python, "-m", "sheba", "check")["shim"]["status"] == "current"


@pytest.mark.skipif(os.name != "posix", reason="requires a POSIX shell")
def test_export_preserves_console_through_symlinked_prefix_bin(
    isolated_cli: HermeticEnv, clone_a: Path
) -> None:
    henv = isolated_cli
    henv.write_global_config("schema_version = 1\n")
    active, _ = _install_wheel_venvs(henv)
    bin_dir = active / "bin"
    shared = bin_dir.rename(henv.root / "shared")
    bin_dir.symlink_to(shared, target_is_directory=True)
    console = bin_dir / "sheba"
    henv.env["PATH"] = os.pathsep.join((str(shared), henv.env["PATH"]))
    assert console.resolve() == shared / "sheba"
    assert shutil.which("sheba", path=henv.env["PATH"]) == str(shared / "sheba")

    assert _report(_run(console, henv, "init", "--json", cwd=clone_a))["status"] == "created"
    initial = _report(_run(console, henv, "check", "--json", cwd=clone_a))
    assert initial["shim"]["status"] == "missing"
    _, command, _ = initial["next_action"].split("`")
    assert shlex.split(command) == [str(console), "export-bin"]

    _assert_exit(_run(Path("/bin/sh"), henv, "-c", command, cwd=clone_a), ExitCode.SUCCESS)
    records = _manifest(henv)["directories"][str(henv.sheba_bin_dir)]
    assert records.keys() == _DEFAULT_SHIMS.keys()
    for name, record in records.items():
        assert record["sheba_bin"] == str(console)
        script = (henv.sheba_bin_dir / name).read_text(encoding="utf-8")
        assert shlex.split(script.splitlines()[-1])[:2] == ["exec", str(console)]

    checked = _report(_run(console, henv, "check", "--json", cwd=clone_a))
    assert checked["shim"]["status"] == "current"
    _, recheck, _ = checked["next_action"].split("`")
    assert shlex.split(recheck) == [str(console), "check", "--json"]


@pytest.mark.skipif(os.name != "posix", reason="requires a POSIX shell")
def test_export_next_action_prefers_active_wheel_over_hardlinked_launcher(
    isolated_cli: HermeticEnv, clone_a: Path
) -> None:
    henv = isolated_cli
    henv.write_global_config("schema_version = 1\n")
    active, unrelated = _install_wheel_venvs(henv)
    console = active / "bin" / "sheba"
    path_console = unrelated / "bin" / "sheba"
    path_console.unlink()
    os.link(console, path_console)
    henv.env["PATH"] = f"{path_console.parent}:/usr/bin:/bin"
    assert shutil.which("sheba", path=henv.env["PATH"]) == str(path_console)

    assert _report(_run(console, henv, "init", "--json", cwd=clone_a))["status"] == "created"
    initial = _report(
        _run(console.with_name("python"), henv, "-m", "sheba", "check", "--json", cwd=clone_a)
    )
    assert initial["shim"]["status"] == "missing"
    _, command, _ = initial["next_action"].split("`")
    assert shlex.split(command) == [str(console), "export-bin"]

    _assert_exit(_run(Path("/bin/sh"), henv, "-c", command, cwd=clone_a), 0)
    for name in _DEFAULT_SHIMS:
        script = (henv.sheba_bin_dir / name).read_text(encoding="utf-8")
        assert shlex.split(script.splitlines()[-1])[:2] == ["exec", str(console)]
    checked = _report(_run(console, henv, "check", "--json", cwd=clone_a))
    assert checked["shim"]["status"] == "current"


@pytest.mark.skipif(os.name != "posix", reason="requires a POSIX shell")
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
def test_export_next_action_keeps_active_wheel_with_relative_path_entry(
    isolated_cli: HermeticEnv, clone_a: Path, diagnostic: str
) -> None:
    henv = isolated_cli
    henv.write_global_config("schema_version = 1\n")
    active, _ = _install_wheel_venvs(henv, unrelated=clone_a / ".venv")
    console = active / "bin" / "sheba"
    caller = henv.root / "caller"
    caller.mkdir()
    henv.env["PATH"] = f".venv/bin:{console.parent}:/usr/bin:/bin"

    assert _report(_run(console, henv, "init", "--json", cwd=clone_a))["status"] == "created"
    args = ("--cwd", str(clone_a), "--host", "pi", "--json")
    initial = _report(_run(console, henv, diagnostic, *args, cwd=caller))
    assert initial["shim"]["status"] == "missing"
    _, command, _ = initial["next_action"].split("`")
    assert command.startswith("(") and command.endswith(")")
    assert shlex.split(command[1:-1]) == ["cd", str(clone_a), "&&", str(console), "export-bin"]

    _assert_exit(_run(Path("/bin/sh"), henv, "-c", command, cwd=caller), 0)
    checked = _report(_run(console, henv, diagnostic, *args, cwd=caller))
    assert checked["shim"]["status"] == "current"


def test_export_reports_io_error_resolving_path_sheba_symlink(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    henv = isolated_cli
    sheba = henv.root / "tools" / "sheba"
    linked_bin = henv.root / "launcher links"
    linked_bin.mkdir()
    linked_sheba = linked_bin / "sheba"
    linked_sheba.symlink_to(sheba)
    henv.env["PATH"] = os.pathsep.join((str(linked_bin), henv.env["PATH"]))
    readlink = os.readlink
    failures = 0

    def fail_linked_readlink(path: str | bytes | Path, *, dir_fd: int | None = None) -> str | bytes:
        nonlocal failures
        if dir_fd is None and os.fsdecode(path) == str(linked_sheba):
            failures += 1
            raise OSError(errno.EIO, "injected Sheba symlink resolution failure")
        return readlink(path, dir_fd=dir_fd)

    with monkeypatch.context() as fault, pytest.raises(PathError) as error:
        fault.setattr(sys, "argv", ["__main__.py"])
        fault.setattr(os, "readlink", fail_linked_readlink)
        shims.export_shims(henv.root, henv.env)

    assert failures == 1
    assert error.value.exit_code == ExitCode.IO_OR_CORRUPT_STATE
    assert not henv.sheba_bin_dir.exists()
    assert not _manifest_path(henv).exists()

    _assert_exit(_run(linked_sheba, henv, "export-bin"), 0)
    records = _manifest(henv)["directories"][str(henv.sheba_bin_dir)]
    assert {record["sheba_bin"] for record in records.values()} == {str(sheba.resolve())}


def test_export_and_inspection_propagate_io_error_reading_current_shim(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    henv = isolated_cli
    _assert_exit(_export(henv), 0)
    target = henv.sheba_bin_dir / "sheba-pi"
    target_info = target.stat()
    before = _snapshot(henv.root)
    read = os.read
    failures = 0

    def fail_shim_read(fd: int, size: int) -> bytes:
        nonlocal failures
        if os.path.samestat(os.fstat(fd), target_info):
            failures += 1
            raise OSError(errno.EIO, "injected launcher read failure")
        return read(fd, size)

    monkeypatch.chdir(henv.root)
    export_options = (("--dry-run",), (), ("--force",))
    with monkeypatch.context() as fault, patch.dict(os.environ, henv.env, clear=True):
        fault.setattr(os, "read", fail_shim_read)
        for expected_failures, options in enumerate(export_options, start=1):
            status = main(["export-bin", *options, "--json"])
            captured = capsys.readouterr()
            assert status == ExitCode.IO_OR_CORRUPT_STATE, captured
            assert not captured.out
            assert json.loads(captured.err)["error"]["code"] == "unsafe_path"
            assert failures == expected_failures

        with pytest.raises(PathError) as error:
            inspect_shim_status_readonly(henv.env, None, host=HostId.PI, profile=None)

    assert error.value.exit_code == ExitCode.IO_OR_CORRUPT_STATE
    assert failures == len(export_options) + 1
    assert _snapshot(henv.root) == before

    for options in (("--dry-run",), ()):
        retry = _report(_export(henv, *options, "--json"))
        assert {entry["action"] for entry in retry["entries"]} == {"unchanged"}
    assert inspect_shim_status_readonly(henv.env, None, host=HostId.PI, profile=None)["status"] == (
        "current"
    )

    target.write_bytes(target.read_bytes() + b"# user customization\n")
    for options in (("--dry-run",), ()):
        conflict = _export(henv, *options, "--json")
        _assert_exit(conflict, ExitCode.CONFLICT_OR_DENIED)
        assert json.loads(conflict.stderr)["error"]["code"] == "shim_conflict"
    assert inspect_shim_status_readonly(henv.env, None, host=HostId.PI, profile=None)["status"] == (
        "conflict"
    )


@pytest.mark.parametrize("prune", [(), ("--prune",)], ids=["preview", "preview-prune"])
def test_export_dry_run_creates_no_directories_or_files(
    isolated_cli: HermeticEnv, prune: tuple[str, ...]
) -> None:
    henv = isolated_cli
    missing_parent = henv.root / "new-export-location"
    before = _snapshot(henv.root)
    report = _report(
        _export(henv, "--bin-dir", str(missing_parent / "bin"), "--dry-run", *prune, "--json")
    )
    assert report["dry_run"] is True
    if prune:
        assert report["pruned"] == []
    else:
        assert "pruned" not in report
    assert not missing_parent.exists()
    assert not henv.sheba_state_dir.exists()
    assert _snapshot(henv.root) == before


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX byte paths")
@pytest.mark.parametrize(
    ("raw_name", "json_output", "io_encoding"),
    [
        pytest.param(b"bin-control", False, "utf-8:strict", id="plain-ascii"),
        pytest.param(b"bin-\xff", False, "utf-8:strict", id="plain-non-utf8"),
        pytest.param(b"bin-control", True, "utf-8:strict", id="json-ascii"),
        pytest.param(b"bin-\xff", True, "utf-8:strict", id="json-non-utf8"),
        pytest.param(b"bin-\xff", False, "utf-8:backslashreplace", id="plain-backslashreplace"),
        pytest.param(b"bin-\xff", False, "utf-8:replace", id="plain-replace"),
        pytest.param("café".encode(), False, "ascii:strict", id="plain-ascii-stdout"),
    ],
)
def test_export_preserves_raw_posix_path_bytes(
    isolated_cli: HermeticEnv, raw_name: bytes, json_output: bool, io_encoding: str
) -> None:
    henv = isolated_cli
    raw_bin_dir = os.path.join(os.fsencode(henv.root), raw_name)
    bin_dir = Path(os.fsdecode(raw_bin_dir))
    expected_paths = {name: os.path.join(raw_bin_dir, name.encode()) for name in _DEFAULT_SHIMS}
    env = henv.env | {"PYTHONIOENCODING": io_encoding}

    def export(*options: str) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [sys.executable, "-m", "sheba", "export-bin", "--bin-dir", raw_bin_dir, *options],
            cwd=henv.root,
            env=env,
            capture_output=True,
            timeout=20,
            check=False,
        )

    output_options = ("--json",) if json_output else ()
    for dry_run in (True, False):
        mode = ("--dry-run",) if dry_run else ()
        result = export(*mode, *output_options)

        _assert_exit(result, ExitCode.SUCCESS)
        if json_output:
            report = json.loads(result.stdout)
            assert report["dry_run"] is dry_run
            assert os.fsencode(report["bin_dir"]) == raw_bin_dir
            assert {entry["name"]: os.fsencode(entry["path"]) for entry in report["entries"]} == (
                expected_paths
            )
        else:
            assert sorted(result.stdout.splitlines(keepends=True)) == sorted(
                path + b"\n" for path in expected_paths.values()
            )
        if dry_run:
            assert not bin_dir.exists()
            assert not _manifest_path(henv).exists()

    ((manifest_dir, records),) = _manifest(henv)["directories"].items()
    assert os.fsencode(manifest_dir) == raw_bin_dir
    assert records.keys() == expected_paths.keys()
    for name in records:
        assert records[name]["sha256"] == hashlib.sha256((bin_dir / name).read_bytes()).hexdigest()

    retry = _report(export("--dry-run", "--json"))
    assert {entry["name"]: entry["action"] for entry in retry["entries"]} == dict.fromkeys(
        expected_paths, "unchanged"
    )


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX byte paths")
@pytest.mark.parametrize(
    ("first_locale", "second_locale"),
    [
        pytest.param("C.UTF-8", "C", id="utf8-to-ascii"),
        pytest.param("C", "C.UTF-8", id="ascii-to-utf8"),
    ],
)
def test_export_refreshes_across_filesystem_locales(
    isolated_cli: HermeticEnv, first_locale: str, second_locale: str
) -> None:
    henv = isolated_cli
    bin_dir = henv.root / "café"
    # Exercise both the export directory key and the recorded executable path.
    launcher = henv.root / "tools" / "sheba"
    sheba_bin = henv.root / "exécutables" / "sheba"
    sheba_bin.parent.mkdir()
    launcher.rename(sheba_bin)
    launcher.symlink_to(sheba_bin)
    args = ["export-bin", "--bin-dir", str(bin_dir), "--json"]
    env = henv.env | {"PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"}

    initial = _report(_run(launcher, replace(henv, env=env | {"LC_ALL": first_locale}), *args))
    assert {entry["name"]: entry["action"] for entry in initial["entries"]} == dict.fromkeys(
        _DEFAULT_SHIMS, "create"
    )

    refresh = _report(_run(launcher, replace(henv, env=env | {"LC_ALL": second_locale}), *args))
    assert {entry["name"]: entry["action"] for entry in refresh["entries"]} == dict.fromkeys(
        _DEFAULT_SHIMS, "unchanged"
    )
    ((recorded_dir, records),) = _manifest(henv)["directories"].items()
    assert recorded_dir == str(bin_dir)
    assert records.keys() == _DEFAULT_SHIMS.keys()
    assert {record["sheba_bin"] for record in records.values()} == {str(sheba_bin)}


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="requires non-root POSIX I/O")
def test_export_creates_private_state_under_restrictive_umask(isolated_cli: HermeticEnv) -> None:
    henv = isolated_cli
    henv.xdg_state.rmdir()
    bin_dir = henv.root / "export-bin"
    args = ("--bin-dir", str(bin_dir), "--json")

    result = subprocess.run(
        [
            "/bin/sh",
            "-c",
            'umask 0777; exec "$@"',
            "sh",
            str(henv.root / "tools" / "sheba"),
            "export-bin",
            *args,
        ],
        cwd=henv.root,
        env=henv.env,
        capture_output=True,
        timeout=20,
        check=False,
    )

    assert {entry["name"]: entry["action"] for entry in _report(result)["entries"]} == (
        dict.fromkeys(_DEFAULT_SHIMS, "create")
    )
    assert stat.S_IMODE(henv.sheba_state_dir.stat().st_mode) == 0o700
    retry = _report(_export(henv, *args))
    assert {entry["name"]: entry["action"] for entry in retry["entries"]} == dict.fromkeys(
        _DEFAULT_SHIMS, "unchanged"
    )


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="requires non-root POSIX I/O")
def test_mkdir_removes_new_directory_when_chmod_fails(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    henv = isolated_cli
    state_dir = henv.sheba_state_dir
    parent_fd = os.open(henv.xdg_state, os.O_RDONLY | os.O_DIRECTORY)

    def fail_chmod(target: str, mode: int, *, dir_fd: int | None = None) -> None:
        assert mode == 0o700
        if dir_fd is None:
            assert target.startswith("/proc/self/fd/")
            assert os.path.samestat(os.stat(target), state_dir.stat())
        else:
            assert (target, dir_fd) == (state_dir.name, parent_fd)
        assert stat.S_IMODE(state_dir.stat().st_mode) == 0
        raise OSError(errno.EIO, "injected directory chmod failure")

    try:
        with monkeypatch.context() as fault:
            fault.setattr(os, "chmod", fail_chmod)
            previous_umask = os.umask(0o777)
            try:
                with pytest.raises(OSError, match="injected directory chmod failure"):
                    safeio._mkdir_at(parent_fd, state_dir.name)
            finally:
                os.umask(previous_umask)
    finally:
        os.close(parent_fd)

    assert not state_dir.exists()
    _assert_exit(_export(henv, "--json"), ExitCode.SUCCESS)
    assert stat.S_IMODE(state_dir.stat().st_mode) == 0o700


@pytest.mark.parametrize("dry_run", [False, True], ids=["write", "dry-run"])
def test_export_refuses_an_unrecorded_file_unless_forced(
    isolated_cli: HermeticEnv, dry_run: bool
) -> None:
    henv = isolated_cli
    henv.sheba_bin_dir.mkdir(parents=True, mode=0o700)
    henv.sheba_bin_dir.chmod(0o700)
    foreign = henv.sheba_bin_dir / "sheba-pi"
    foreign.write_text("#!/bin/sh\n# user-owned launcher\nexit 0\n", encoding="utf-8")
    if dry_run:
        before = _snapshot(henv.root)
        _assert_exit(_export(henv, "--dry-run"), 4)
        assert _snapshot(henv.root) == before
        _assert_exit(_export(henv, "--dry-run", "--force"), 0)
        assert _snapshot(henv.root) == before
        assert not (henv.sheba_state_dir / "state.lock").exists()
    else:
        before = _snapshot(henv.sheba_bin_dir)
        _assert_exit(_export(henv), 4)
        assert _snapshot(henv.sheba_bin_dir) == before
        assert not _manifest_path(henv).exists()
        _assert_exit(_export(henv, "--force"), 0)
        assert _MARKER in foreign.read_text(encoding="utf-8").splitlines()


@pytest.mark.parametrize(
    ("source", "default_location"),
    [
        pytest.param("default", True, id="implicit-default"),
        pytest.param("cli", True, id="cli-default"),
        pytest.param("machine", True, id="machine-default"),
        pytest.param("cli", False, id="cli-explicit"),
        pytest.param("machine", False, id="machine-explicit"),
    ],
)
def test_export_bin_dir_requires_0700_only_at_default_location(
    isolated_cli: HermeticEnv, source: str, default_location: bool
) -> None:
    henv = isolated_cli
    bin_dir = henv.sheba_bin_dir if default_location else henv.root / "explicit-bin"
    bin_dir.mkdir(parents=True, mode=0o755)
    bin_dir.chmod(0o755)
    if source == "machine":
        henv.write_host_toml(f"[export]\nbin_dir = {json.dumps(str(bin_dir))}\n")
    args = ("--bin-dir", str(bin_dir)) if source == "cli" else ()

    result = _export(henv, *args, "--json")
    if default_location:
        _assert_exit(result, 2)
        assert not list(bin_dir.iterdir())
        assert not _manifest_path(henv).exists()
    else:
        assert _report(result)["bin_dir"] == str(bin_dir)
        assert {entry.name for entry in bin_dir.iterdir()} == set(_DEFAULT_SHIMS)
    assert stat.S_IMODE(bin_dir.stat().st_mode) == 0o755


@pytest.mark.parametrize("dry_run", [False, True], ids=["write", "dry-run"])
@pytest.mark.parametrize("prune", [False, True], ids=["refresh", "prune"])
@pytest.mark.parametrize("conflict", ["digest", "marker"])
def test_export_checks_marker_and_digest_before_refresh_or_prune(
    isolated_cli: HermeticEnv, dry_run: bool, prune: bool, conflict: str
) -> None:
    henv = isolated_cli
    old_name = "pi-retired"
    old_profile = _shim_profile("retired", old_name)
    henv.write_host_toml(_CONFIG_V1 + old_profile)
    _assert_exit(_export(henv), 0)

    target = henv.sheba_bin_dir / old_name
    if conflict == "digest":
        target.write_bytes(target.read_bytes() + b"# hand-edited\n")
        assert _MARKER.encode() in target.read_bytes()
    else:
        # Make the digest match a foreign file so this case requires a marker check.
        foreign = b"#!/bin/sh\n# user-owned launcher\nexit 0\n"
        target.write_bytes(foreign)
        manifest = _manifest(henv)
        manifest["directories"][str(henv.sheba_bin_dir)][old_name]["sha256"] = hashlib.sha256(
            foreign
        ).hexdigest()
        _manifest_path(henv).write_text(json.dumps(manifest), encoding="utf-8")

    new_profile = _shim_profile("added", "a-new-pi")
    henv.write_host_toml(_CONFIG_V1 + new_profile + ("" if prune else old_profile))
    args = ["--prune"] if prune else []
    lock = henv.sheba_state_dir / "state.lock"
    if dry_run:
        # The preliminary export is finished, so remove its idle lock before the preview.
        lock.unlink(missing_ok=True)
        args.append("--dry-run")
        before = _snapshot(henv.root)
        _assert_exit(_export(henv, *args), 4)
        assert _snapshot(henv.root) == before
        _assert_exit(_export(henv, *args, "--force"), 0)
        assert _snapshot(henv.root) == before
        assert not lock.exists()
    else:
        before_shims = _snapshot(henv.sheba_bin_dir)
        before_manifest = _snapshot(_manifest_path(henv).parent)
        _assert_exit(_export(henv, *args), 4)
        assert _snapshot(henv.sheba_bin_dir) == before_shims
        assert _snapshot(_manifest_path(henv).parent) == before_manifest

        _assert_exit(_export(henv, *args, "--force"), 0)
        records = _manifest(henv)["directories"][str(henv.sheba_bin_dir)]
        assert "a-new-pi" in records
        if prune:
            assert not target.exists()
            assert old_name not in records
        else:
            content = target.read_bytes()
            assert _MARKER.encode() in content
            assert records[old_name]["sha256"] == hashlib.sha256(content).hexdigest()


@pytest.mark.parametrize("prune", [False, True], ids=["refresh", "prune"])
def test_export_preserves_same_inode_edits_after_preflight(
    isolated_cli: HermeticEnv,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    prune: bool,
) -> None:
    henv = isolated_cli
    henv.write_host_toml(_CONFIG_V1 + _shim_profile("fixture", "pi-fixture"))
    _assert_exit(_export(henv), 0)

    target = henv.sheba_bin_dir / "pi-fixture"
    if prune:
        henv.write_host_toml(_CONFIG_V1)
    else:
        target.chmod(0o600)  # Trigger mode repair while the recorded digest still matches.
    initial = target.stat()
    comment = b"# user custom edit\n"
    expected = target.read_bytes() + comment
    manifest_before = _manifest_path(henv).read_bytes()

    operation = "unlink_at" if prune else "atomic_write_at"
    mutate = getattr(shims, operation)

    def append_then_mutate(dir_fd: int, name: str, *args: Any, **kwargs: Any) -> Any:
        assert name == target.name
        with target.open("ab") as shim:
            shim.write(comment)
        return mutate(dir_fd, name, *args, **kwargs)

    monkeypatch.setattr(shims, operation, append_then_mutate)
    monkeypatch.chdir(henv.root)
    with patch.dict(os.environ, henv.env, clear=True):
        status = main(["export-bin", "--json", *(["--prune"] if prune else [])])
    captured = capsys.readouterr()

    assert status == 4, captured
    assert json.loads(captured.err)["error"]["code"] == "shim_conflict"
    assert not captured.out
    assert target.read_bytes() == expected
    final = target.stat()
    assert (final.st_dev, final.st_ino, final.st_mode) == (
        initial.st_dev,
        initial.st_ino,
        initial.st_mode,
    )
    assert _manifest_path(henv).read_bytes() == manifest_before


def test_export_rolls_back_first_shim_when_second_publication_fails(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    henv = isolated_cli
    write_shim = shims.atomic_write_at
    attempted: list[str] = []

    def fail_second(dir_fd: int, name: str, *args: Any, **kwargs: Any) -> os.stat_result:
        attempted.append(name)
        if len(attempted) == 2:
            assert (henv.sheba_bin_dir / attempted[0]).is_file()
            raise StateIOError("injected second shim publication failure")
        return write_shim(dir_fd, name, *args, **kwargs)

    with monkeypatch.context() as fault:
        fault.setattr(shims, "atomic_write_at", fail_second)
        with pytest.raises(StateIOError, match="second shim publication failure") as error:
            shims.export_shims(henv.root, henv.env)

    assert error.value.exit_code == 6
    assert not list(henv.sheba_bin_dir.iterdir())
    assert not _manifest_path(henv).exists()

    report = _report(_export(henv, "--json"))
    assert {entry["name"]: entry["action"] for entry in report["entries"]} == dict.fromkeys(
        _DEFAULT_SHIMS, "create"
    )
    assert {path.name for path in henv.sheba_bin_dir.iterdir()} == set(_DEFAULT_SHIMS)


def test_export_rolls_back_hardlink_publication_when_temp_unlink_fails(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    henv = isolated_cli
    bin_dir = henv.sheba_bin_dir
    target = bin_dir / "sheba-pi"
    unlink = os.unlink
    injected = False

    def fail_linked_temp_unlink(name: str, *, dir_fd: int | None = None) -> None:
        nonlocal injected
        if (
            not injected
            and isinstance(name, str)
            and name.startswith(".sheba-tmp-")
            and target.exists()
        ):
            staged = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            assert staged.st_nlink == 2 and os.path.samestat(staged, target.stat())
            injected = True
            raise OSError(errno.EIO, "injected temporary link unlink failure")
        unlink(name, dir_fd=dir_fd)

    monkeypatch.chdir(henv.root)
    with monkeypatch.context() as fault, patch.dict(os.environ, henv.env, clear=True):
        fault.setattr(_safe_write, "_rename_noreplace_at", lambda *args, **kwargs: False)
        fault.setattr(safeio.os, "unlink", fail_linked_temp_unlink)
        status = main(["export-bin", "--json"])
    captured = capsys.readouterr()

    assert injected
    assert status == 6, captured
    assert not captured.out
    assert not list(bin_dir.iterdir())
    assert not _manifest_path(henv).exists()

    retry = _report(_export(henv, "--json"))
    assert {entry["name"]: entry["action"] for entry in retry["entries"]} == dict.fromkeys(
        _DEFAULT_SHIMS, "create"
    )
    assert {path.name for path in bin_dir.iterdir()} == set(_DEFAULT_SHIMS)


@pytest.mark.parametrize("prune", [False, True], ids=["fresh", "update-and-prune"])
def test_export_rolls_back_shims_when_manifest_publication_fails(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch, prune: bool
) -> None:
    henv = isolated_cli
    bin_dir = henv.sheba_bin_dir
    manifest = _manifest_path(henv)
    updated, retired, added = (bin_dir / name for name in ("pi-updated", "pi-retired", "pi-added"))
    config = _CONFIG_V1 + _shim_profile("added", added.name)
    expected_names = {*_DEFAULT_SHIMS, added.name}
    before_manifest = None
    if prune:
        henv.write_host_toml(
            _CONFIG_V1
            + _shim_profile("original", updated.name)
            + _shim_profile("retired", retired.name)
        )
        _assert_exit(_export(henv), 0)
        updated.chmod(0o750)
        before_manifest = manifest.read_bytes()
        config += _shim_profile("revised", updated.name)
        expected_names.add(updated.name)
    before_shims = {
        path: (path.read_bytes(), stat.S_IMODE(path.stat().st_mode)) for path in bin_dir.glob("*")
    }
    henv.write_host_toml(config)

    def fail_manifest(root: Path, relpath: str, *args: Any, **kwargs: Any) -> None:
        assert root / relpath == manifest
        assert {path.name for path in bin_dir.iterdir()} == expected_names
        if prune:
            assert updated.read_bytes() != before_shims[updated][0]
            assert stat.S_IMODE(updated.stat().st_mode) == 0o700
        raise StateIOError("injected manifest publication failure")

    with monkeypatch.context() as fault:
        fault.setattr(shims, "atomic_write_bytes", fail_manifest)
        with pytest.raises(StateIOError, match="manifest publication failure") as error:
            shims.export_shims(henv.root, henv.env, prune=prune)

    assert error.value.exit_code == 6
    assert set(bin_dir.iterdir()) == before_shims.keys()
    for path, (contents, mode) in before_shims.items():
        assert path.read_bytes() == contents
        assert stat.S_IMODE(path.stat().st_mode) == mode
    if before_manifest is None:
        assert not manifest.exists()
    else:
        assert manifest.read_bytes() == before_manifest

    report = _report(_export(henv, "--json", *(("--prune",) if prune else ())))
    if prune:
        assert report["pruned"] == [retired.name]
        assert (
            next(entry for entry in report["entries"] if entry["name"] == updated.name)["action"]
            == "update"
        )
    assert {path.name for path in bin_dir.iterdir()} == expected_names
    assert set(_manifest(henv)["directories"][str(bin_dir)]) == expected_names


def test_forced_export_restores_launcher_created_after_preflight(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    henv = isolated_cli
    target = henv.sheba_bin_dir / "sheba-pi"
    manifest = _manifest_path(henv)
    contents = b"#!/bin/sh\n# independent launcher\n"
    original = None
    manifest_failures = 0
    write_at = shims.atomic_write_at

    def write_with_concurrent_launcher(
        dir_fd: int, name: str, data: bytes, **options: Any
    ) -> os.stat_result:
        if name == target.name:
            on_staged = options["on_staged"]

            def create_launcher(info: os.stat_result) -> None:
                nonlocal original
                on_staged(info)
                with target.open("xb") as launcher:
                    launcher.write(contents)
                target.chmod(0o750)
                original = target.stat()

            options["on_staged"] = create_launcher
        return write_at(dir_fd, name, data, **options)

    def inspect_publication() -> None:
        nonlocal manifest_failures
        assert original is not None and not os.path.samestat(target.stat(), original)
        assert _MARKER.encode() in target.read_bytes()
        manifest_failures += 1

    with monkeypatch.context() as fault:
        fault.setattr(shims, "atomic_write_at", write_with_concurrent_launcher)
        _inject_manifest_replace_eio(fault, manifest, inspect_publication)
        with pytest.raises(PathError) as failed:
            shims.export_shims(henv.root, henv.env, force=True)

    assert failed.value.exit_code == ExitCode.IO_OR_CORRUPT_STATE
    assert manifest_failures == 1
    assert original is not None
    restored = target.stat()
    assert os.path.samestat(restored, original)
    assert stat.S_IMODE(restored.st_mode) == 0o750
    assert restored.st_nlink == 1
    assert target.read_bytes() == contents
    assert set(target.parent.iterdir()) == {target}
    assert not manifest.exists()


def test_forced_export_preserves_recorded_launcher_deletion_after_preflight(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    henv = isolated_cli
    launcher = henv.sheba_bin_dir / "sheba-pi"
    manifest = _manifest_path(henv)
    _assert_exit(_export(henv), 0)
    manifest_before = manifest.read_bytes()
    contents = launcher.read_bytes() + b"# local launcher edit\n"
    launcher.write_bytes(contents)
    launcher.chmod(0o750)
    write_at = shims.atomic_write_at
    staged = None
    manifest_failures = 0

    def write_after_launcher_deletion(
        dir_fd: int, name: str, data: bytes, **options: Any
    ) -> os.stat_result:
        on_staged = options.get("on_staged")
        if name == launcher.name and on_staged is not None:

            def delete_launcher(info: os.stat_result) -> None:
                nonlocal staged
                on_staged(info)
                assert launcher.read_bytes() == contents
                assert stat.S_IMODE(launcher.stat().st_mode) == 0o750
                launcher.unlink()
                staged = info

            options["on_staged"] = delete_launcher
        return write_at(dir_fd, name, data, **options)

    def inspect_publication() -> None:
        nonlocal manifest_failures
        assert staged is not None and os.path.samestat(launcher.stat(), staged)
        assert _MARKER.encode() in launcher.read_bytes()
        manifest_failures += 1

    monkeypatch.chdir(henv.root)
    with monkeypatch.context() as fault, patch.dict(os.environ, henv.env, clear=True):
        fault.setattr(shims, "atomic_write_at", write_after_launcher_deletion)
        _inject_manifest_replace_eio(fault, manifest, inspect_publication)
        status = main(["export-bin", "--force"])

    assert status == ExitCode.IO_OR_CORRUPT_STATE
    assert manifest_failures == 1
    assert manifest.read_bytes() == manifest_before
    assert {path.name for path in launcher.parent.iterdir()} == set(_DEFAULT_SHIMS) - {
        launcher.name
    }

    _assert_exit(_export(henv), 0)
    assert _MARKER.encode() in launcher.read_bytes()


def test_forced_export_refuses_launcher_created_just_before_no_overwrite_rename(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    henv = isolated_cli
    target = henv.sheba_bin_dir / "sheba-pi"
    contents = b"#!/bin/sh\n# independently published launcher\n"
    original = None
    rename = _safe_write._rename_noreplace_at

    def rename_with_concurrent_launcher(
        dir_fd: int, temp_name: str, name: str, **options: Any
    ) -> bool:
        if name == target.name:
            nonlocal original
            # Publication has already observed the missing target at this point.
            with target.open("xb") as launcher:
                launcher.write(contents)
            target.chmod(0o750)
            original = target.stat()
        return rename(dir_fd, temp_name, name, **options)

    with monkeypatch.context() as fault:
        fault.setattr(_safe_write, "_rename_noreplace_at", rename_with_concurrent_launcher)
        with pytest.raises(PathError) as failed:
            shims.export_shims(henv.root, henv.env, force=True)

    assert failed.value.exit_code == ExitCode.CONFLICT_OR_DENIED
    assert original is not None
    preserved = target.stat()
    assert os.path.samestat(preserved, original)
    assert stat.S_IMODE(preserved.st_mode) == 0o750
    assert preserved.st_nlink == 1
    assert target.read_bytes() == contents
    assert set(target.parent.iterdir()) == {target}
    assert not _manifest_path(henv).exists()


@pytest.mark.parametrize("unlink_failures", [1, 2], ids=["inner-retry", "outer-retry"])
def test_forced_prune_rollback_finishes_portable_backup_unlink(
    isolated_cli: HermeticEnv,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    unlink_failures: int,
) -> None:
    henv = isolated_cli
    target = henv.sheba_bin_dir / "pi-retired"
    manifest = _manifest_path(henv)
    henv.write_host_toml(_CONFIG_V1 + _shim_profile("retired", target.name))
    _assert_exit(_export(henv), 0)
    contents = target.read_bytes() + b"# local launcher edit\n"
    target.write_bytes(contents)
    target.chmod(0o750)
    original = target.stat()
    manifest_before = manifest.read_bytes()
    henv.write_host_toml(_CONFIG_V1)

    backups: list[Path] = []
    unlink_attempts: list[str] = []
    unlink = os.unlink

    def inspect_pruned_launcher() -> None:
        assert not target.exists()
        (backup,) = target.parent.glob(".sheba-bak-*")
        assert os.path.samestat(backup.stat(), original)
        backups.append(backup)

    def unlink_with_fault(name: str | Path, *, dir_fd: int | None = None) -> None:
        if isinstance(name, str) and name.startswith(".sheba-bak-"):
            linked = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            assert linked.st_nlink == 2
            assert os.path.samestat(linked, target.stat())
            assert os.path.samestat(linked, original)
            unlink_attempts.append(name)
            if len(unlink_attempts) <= unlink_failures:
                raise OSError(errno.EIO, "injected restored backup unlink failure")
        unlink(name, dir_fd=dir_fd)

    monkeypatch.chdir(henv.root)
    with (
        monkeypatch.context() as fault,
        patch.dict(os.environ, henv.env, clear=True),
        patch.object(
            shims, "restore_unlinked_backup_at", wraps=shims.restore_unlinked_backup_at
        ) as restore,
    ):
        fault.setattr(safeio, "_rename_noreplace_at", lambda *args, **kwargs: False)
        fault.setattr(os, "unlink", unlink_with_fault)
        _inject_manifest_replace_eio(fault, manifest, inspect_pruned_launcher)
        status = main(["export-bin", "--prune", "--force", "--json"])
    captured = capsys.readouterr()

    assert status == ExitCode.IO_OR_CORRUPT_STATE, captured
    assert not captured.out
    assert json.loads(captured.err)["error"]["code"] == "unsafe_path"
    (backup,) = backups
    assert unlink_attempts == [backup.name] * (unlink_failures + 1)
    assert restore.call_count == unlink_failures
    restored = target.stat()
    assert os.path.samestat(restored, original)
    assert stat.S_IMODE(restored.st_mode) == 0o750
    assert restored.st_nlink == 1
    assert target.read_bytes() == contents
    assert manifest.read_bytes() == manifest_before
    assert {path.name for path in target.parent.iterdir()} == {*_DEFAULT_SHIMS, target.name}

    retry = _report(_export(henv, "--prune", "--force", "--json"))
    assert retry["pruned"] == [target.name]
    assert {path.name for path in target.parent.iterdir()} == set(_DEFAULT_SHIMS)


@pytest.mark.parametrize("mode", [0o111, 0o750], ids=["execute-only", "oversized"])
def test_forced_export_refreshes_and_prunes_recorded_shim_unreadable_to_preflight(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch, mode: int
) -> None:
    henv = isolated_cli
    target = henv.sheba_bin_dir / "pi-fixture"
    manifest = _manifest_path(henv)
    henv.write_host_toml(_CONFIG_V1 + _shim_profile("fixture", target.name))
    _assert_exit(_export(henv), 0)
    managed = target.read_bytes()
    contents = (
        b"#!/bin/sh\n# execute-only user launcher\n"
        if mode == 0o111
        else b"x" * (4 * 1024 * 1024 + 1)
    )
    target.write_bytes(contents)
    manifest_before = manifest.read_bytes()
    backups: list[Path] = []

    def inspect_publication() -> None:
        assert target.read_bytes() == managed
        (backup,) = target.parent.glob(".sheba-bak-*")
        assert os.path.samestat(backup.stat(), original)
        backups.append(backup)

    # Keep a read descriptor for the original inode before making it execute-only.
    with target.open("rb") as original_file:
        target.chmod(mode)
        original = target.stat()

        conflict = _export(henv, "--json")
        _assert_exit(conflict, ExitCode.CONFLICT_OR_DENIED)
        assert json.loads(conflict.stderr)["error"]["code"] == "shim_conflict"

        preview = _report(_export(henv, "--dry-run", "--force", "--json"))
        assert (
            next(entry for entry in preview["entries"] if entry["name"] == target.name)["action"]
            == "update"
        )
        assert os.path.samestat(target.stat(), original)

        with monkeypatch.context() as fault:
            _inject_manifest_replace_eio(fault, manifest, inspect_publication)
            with pytest.raises(PathError) as failed:
                shims.export_shims(henv.root, henv.env, force=True)

        assert failed.value.exit_code == ExitCode.IO_OR_CORRUPT_STATE
        assert len(backups) == 1
        restored = target.stat()
        assert os.path.samestat(restored, original)
        assert stat.S_IMODE(restored.st_mode) == mode
        assert restored.st_nlink == 1
        assert original_file.read() == contents
        assert manifest.read_bytes() == manifest_before
        assert not list(target.parent.glob(".sheba-bak-*"))

    _assert_exit(_export(henv, "--force"), 0)
    assert target.read_bytes() == managed
    assert stat.S_IMODE(target.stat().st_mode) == 0o700
    assert not os.path.samestat(target.stat(), original)

    target.write_bytes(contents)
    target.chmod(mode)
    henv.write_host_toml(_CONFIG_V1)
    retired = target.stat()

    conflict = _export(henv, "--prune", "--json")
    _assert_exit(conflict, ExitCode.CONFLICT_OR_DENIED)
    assert json.loads(conflict.stderr)["error"]["code"] == "shim_conflict"

    prune_preview = _report(_export(henv, "--prune", "--dry-run", "--force", "--json"))
    assert prune_preview["pruned"] == [target.name]
    assert os.path.samestat(target.stat(), retired)
    pruned = _report(_export(henv, "--prune", "--force", "--json"))
    assert pruned["pruned"] == [target.name]
    assert {path.name for path in target.parent.iterdir()} == set(_DEFAULT_SHIMS)


@pytest.mark.parametrize("kind", ["symlink", "directory"])
@pytest.mark.parametrize("options", [(), ("--force",)], ids=["normal", "force"])
def test_export_rejects_unsafe_replacement_of_recorded_shim(
    isolated_cli: HermeticEnv, kind: str, options: tuple[str, ...]
) -> None:
    henv = isolated_cli
    _assert_exit(_export(henv), 0)
    target = henv.sheba_bin_dir / "sheba-pi"
    target.unlink()
    if kind == "symlink":
        target.symlink_to(henv.root / "tools" / "sheba")
    else:
        target.mkdir()
        (target / "keep.txt").write_text("User data\n", encoding="utf-8")
    before = _snapshot(henv.root)

    denied = _export(henv, *options, "--json")

    _assert_exit(denied, ExitCode.CONFLICT_OR_DENIED)
    error = json.loads(denied.stderr)["error"]
    assert error["code"] == "shim_conflict"
    assert "--force" not in error["message"]
    if kind == "directory":
        assert "obstructing directory" in error["message"]
        assert "move it aside" in error["message"]
        assert "preserving its contents" in error["message"]
    assert _snapshot(henv.root) == before


@pytest.mark.parametrize("boundary", ["backup-link", "replace", "record-published"])
def test_forced_export_restores_original_after_interrupt(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch, boundary: str
) -> None:
    henv = isolated_cli
    bin_dir = henv.sheba_bin_dir
    bin_dir.mkdir(parents=True, mode=0o700)
    target = bin_dir / "sheba-pi"
    original = b"#!/bin/sh\n# original user launcher\nexit 7\n"
    target.write_bytes(original)
    target.chmod(0o755)
    original_info = target.stat()
    link_file = os.link
    replace_file = os.replace
    file_identity = shim_state._file_identity
    interrupt_message = "interrupted during forced shim replacement"

    def interrupt_with_backup(*, replaced: bool) -> None:
        (backup,) = bin_dir.glob(".sheba-bak-*")
        backup_info = backup.stat()
        assert os.path.samestat(backup_info, original_info)
        if replaced:
            assert not os.path.samestat(target.stat(), original_info)
            assert _MARKER.encode() in target.read_bytes()
        else:
            assert backup_info.st_nlink == 2
            assert os.path.samestat(target.stat(), original_info)
        raise KeyboardInterrupt(interrupt_message)

    def interrupt_after_link(source: str | Path, destination: str | Path, **options: Any) -> None:
        link_file(source, destination, **options)
        if source == target.name and Path(destination).name.startswith(".sheba-bak-"):
            assert os.path.samestat(os.fstat(options["dst_dir_fd"]), bin_dir.stat())
            interrupt_with_backup(replaced=False)

    def interrupt_after_replace(
        source: str | Path, destination: str | Path, **dir_fds: int
    ) -> None:
        replace_file(source, destination, **dir_fds)
        if destination == target.name and Path(source).name.startswith(".sheba-tmp-"):
            assert os.path.samestat(os.fstat(dir_fds["dst_dir_fd"]), bin_dir.stat())
            interrupt_with_backup(replaced=True)

    def interrupt_while_recording(info: os.stat_result) -> tuple[int, int]:
        # Interrupt inside the callback as it builds the published entry.
        if sys._getframe(1).f_code.co_name == "_record_published" and os.path.samestat(
            info, target.stat()
        ):
            interrupt_with_backup(replaced=True)
        return file_identity(info)

    with (
        monkeypatch.context() as fault,
        pytest.raises(KeyboardInterrupt, match=interrupt_message),
    ):
        if boundary == "backup-link":
            fault.setattr(safeio.os, "link", interrupt_after_link)
        elif boundary == "replace":
            fault.setattr(safeio.os, "replace", interrupt_after_replace)
        else:
            fault.setattr(shim_state, "_file_identity", interrupt_while_recording)
        shims.export_shims(henv.root, henv.env, force=True)

    restored_info = target.stat()
    assert os.path.samestat(restored_info, original_info)
    assert stat.S_IMODE(restored_info.st_mode) == 0o755
    assert restored_info.st_nlink == 1
    assert target.read_bytes() == original
    assert set(bin_dir.iterdir()) == {target}
    assert not _manifest_path(henv).exists()

    _assert_exit(_export(henv, "--force"), 0)
    assert _MARKER.encode() in target.read_bytes()
    assert set(bin_dir.iterdir()) == {bin_dir / name for name in _DEFAULT_SHIMS}
    assert set(_manifest(henv)["directories"][str(bin_dir)]) == set(_DEFAULT_SHIMS)


@pytest.mark.parametrize("edit", [False, True], ids=["restore-original", "preserve-user-edit"])
def test_forced_export_preserves_unrecorded_shim_on_manifest_failure(
    isolated_cli: HermeticEnv, edit: bool
) -> None:
    henv = isolated_cli
    bin_dir = henv.sheba_bin_dir
    bin_dir.mkdir(parents=True, mode=0o700)
    target = bin_dir / "sheba-pi"
    original = b"#!/bin/sh\n# original user launcher\nexit 7\n"
    user_edit = b"#!/bin/sh\n# changed during export\nexit 9\n"
    target.write_bytes(original)
    target.chmod(0o755)
    initial = target.stat()
    identity = (initial.st_dev, initial.st_ino)
    manifest = _manifest_path(henv)

    result = run_cli_with_dual_audit(
        ["export-bin", "--force", "--json"],
        henv.env,
        cwd=henv.root,
        log_dir=henv.root,
        subprocess_setup=f"""
from pathlib import Path
from sheba import shims
from sheba.types import StateIOError

def fail_manifest(root, relpath, *args, **kwargs):
    assert root / relpath == Path({str(manifest)!r})
    target = Path({str(target)!r})
    published = target.stat()
    assert (published.st_dev, published.st_ino) != {identity!r}
    assert {_MARKER.encode()!r} in target.read_bytes()
    if {edit!r}:
        target.write_bytes({user_edit!r})
        assert target.stat().st_ino == published.st_ino
    raise StateIOError("injected manifest publication failure")

shims.atomic_write_bytes = fail_manifest
""",
    )

    assert result.returncode == 6, result.stderr
    assert not result.stdout
    assert json.loads(result.stderr)["error"]["message"] == "injected manifest publication failure"
    assert result.audit_events
    # The original inode may be reachable by a temporary backup name during publication.
    assert not [
        event.path
        for event in result.audit_events
        if event.identity == identity
        and isinstance(event.flags, int)
        and not event.flags & (os.O_WRONLY | getattr(os, "O_PATH", 0))
    ]
    assert list(bin_dir.iterdir()) == [target]
    assert not manifest.exists()
    assert target.read_bytes() == (user_edit if edit else original)
    final = target.stat()
    assert stat.S_IMODE(final.st_mode) == (0o700 if edit else 0o755)
    if not edit:
        assert (final.st_dev, final.st_ino) == identity


def test_forced_export_retains_original_backup_when_restore_fails(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    henv = isolated_cli
    bin_dir = henv.sheba_bin_dir
    bin_dir.mkdir(parents=True, mode=0o700)
    target = bin_dir / "sheba-pi"
    original = b"#!/bin/sh\n# original user launcher\nexit 7\n"
    target.write_bytes(original)
    target.chmod(0o755)
    initial = target.stat()
    manifest = _manifest_path(henv)

    def fail_manifest(root: Path, relpath: str, *args: Any, **kwargs: Any) -> None:
        assert root / relpath == manifest
        assert not os.path.samestat(target.stat(), initial)
        raise OSError(errno.EIO, "injected manifest publication failure")

    monkeypatch.setattr(shims, "atomic_write_bytes", fail_manifest)
    with (
        patch.object(
            shims, "restore_backup_at", side_effect=OSError(errno.EIO, "injected restore failure")
        ) as restore,
        pytest.raises(ShebaError) as error,
    ):
        shims.export_shims(henv.root, henv.env, force=True)

    assert error.value.exit_code == 6
    (backup,) = bin_dir.glob(".sheba-bak-*")
    assert [call.args[1:] for call in restore.call_args_list] == [(backup.name, target.name)] * 2
    assert os.path.samestat(backup.stat(), initial)
    assert backup.read_bytes() == original
    assert list(bin_dir.glob(".sheba-tmp-*")) == []
    assert not manifest.exists()


@pytest.mark.parametrize(
    "replace_during_restore", [False, True], ids=["before-rollback", "during-before-replace"]
)
def test_forced_export_rollback_preserves_a_replaced_backup(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch, replace_during_restore: bool
) -> None:
    henv = isolated_cli
    bin_dir = henv.sheba_bin_dir
    bin_dir.mkdir(parents=True, mode=0o700)
    target = bin_dir / "sheba-pi"
    original = b"#!/bin/sh\n# original user launcher\nexit 7\n"
    target.write_bytes(original)
    target.chmod(0o755)
    initial = target.stat()
    manifest = _manifest_path(henv)
    displaced = henv.root / "displaced-launcher"
    unrelated = henv.root / "unrelated-file"
    fixture = b"unrelated backup fixture\n"
    unrelated.write_bytes(fixture)
    unrelated.chmod(0o600)
    fixture_info = unrelated.stat()
    published: list[tuple[Path, os.stat_result, bytes]] = []

    def replace_backup(backup: Path) -> None:
        assert os.path.samestat(backup.stat(), initial)
        backup.rename(displaced)
        unrelated.rename(backup)

    def fail_manifest(root: Path, relpath: str, *args: Any, **kwargs: Any) -> None:
        assert root / relpath == manifest
        (backup,) = bin_dir.glob(".sheba-bak-*")
        assert os.path.samestat(backup.stat(), initial)
        info, contents = target.stat(), target.read_bytes()
        assert not os.path.samestat(info, initial)
        assert stat.S_IMODE(info.st_mode) == 0o700
        assert _MARKER.encode() in contents
        published.append((backup, info, contents))
        if not replace_during_restore:
            replace_backup(backup)
        raise OSError(errno.EIO, "injected manifest publication failure")

    restore_backup = shims.restore_backup_at

    def restore_with_fault(dir_fd: int, backup_name: str, name: str, **kwargs: Any) -> None:
        if replace_during_restore:
            verify = kwargs["before_replace"]

            def verify_then_replace_backup() -> None:
                verify()
                replace_backup(bin_dir / backup_name)

            kwargs["before_replace"] = verify_then_replace_backup
        restore_backup(dir_fd, backup_name, name, **kwargs)

    monkeypatch.setattr(shims, "atomic_write_bytes", fail_manifest)
    with (
        patch.object(shims, "restore_backup_at", side_effect=restore_with_fault) as restore,
        pytest.raises(ShebaError) as error,
    ):
        shims.export_shims(henv.root, henv.env, force=True)

    assert error.value.exit_code == 6
    ((backup, launcher_info, launcher_bytes),) = published
    restore.assert_called_once()
    assert restore.call_args.args[1:] == (backup.name, target.name)
    assert set(bin_dir.iterdir()) == {backup, target}
    assert target.read_bytes() == launcher_bytes
    assert os.path.samestat(target.stat(), launcher_info)
    assert stat.S_IMODE(target.stat().st_mode) == 0o700
    assert backup.read_bytes() == fixture
    assert os.path.samestat(backup.stat(), fixture_info)
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert displaced.read_bytes() == original
    assert os.path.samestat(displaced.stat(), initial)
    assert not manifest.exists()


@pytest.mark.parametrize("persistent", [False, True], ids=["transient-eio", "persistent-eio"])
def test_forced_export_retries_backup_cleanup_after_manifest_publication(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch, persistent: bool
) -> None:
    henv = isolated_cli
    bin_dir = henv.sheba_bin_dir
    bin_dir.mkdir(parents=True, mode=0o700)
    target = bin_dir / "sheba-pi"
    original = b"#!/bin/sh\n# original user launcher\nexit 7\n"
    target.write_bytes(original)
    target.chmod(0o755)
    initial = target.stat()
    manifest = _manifest_path(henv)
    committed_paths = (manifest, *(bin_dir / name for name in _DEFAULT_SHIMS))
    committed: dict[Path, bytes] = {}
    attempts: list[Path] = []
    unlink = os.unlink

    def fail_backup_unlink(name: str, *, dir_fd: int | None = None) -> None:
        if isinstance(name, str) and name.startswith(".sheba-bak-"):
            backup = bin_dir / name
            assert os.path.samestat(os.stat(name, dir_fd=dir_fd, follow_symlinks=False), initial)
            contents = {path: path.read_bytes() for path in committed_paths}
            if not attempts:
                committed.update(contents)
            assert contents == committed
            attempts.append(backup)
            if persistent or len(attempts) == 1:
                raise OSError(errno.EIO, "injected backup cleanup failure")
        unlink(name, dir_fd=dir_fd)

    monkeypatch.chdir(henv.root)
    with (
        monkeypatch.context() as fault,
        patch.object(shims, "unlink_at", wraps=shims.unlink_at) as cleanup,
    ):
        fault.setattr(safeio.os, "unlink", fail_backup_unlink)
        if persistent:
            with pytest.raises(StateIOError) as error:
                shims.export_shims(henv.root, henv.env, force=True)
            assert error.value.exit_code == 6
            assert error.value.code == "shim_backup_cleanup_failed"
        else:
            with patch.dict(os.environ, henv.env, clear=True):
                assert main(["export-bin", "--force", "--json"]) == 0

    backup, retry = attempts
    assert backup == retry
    assert cleanup.call_count == 2
    for call in cleanup.call_args_list:
        assert call.args[1] == backup.name
        assert call.kwargs["expected_identity"] == (initial.st_dev, initial.st_ino)
    assert {path: path.read_bytes() for path in committed_paths} == committed
    records = _manifest(henv)["directories"][str(bin_dir)]
    assert records.keys() == _DEFAULT_SHIMS.keys()
    for name, record in records.items():
        path = bin_dir / name
        assert stat.S_IMODE(path.stat().st_mode) == 0o700
        assert _MARKER.encode() in committed[path]
        assert record["sha256"] == hashlib.sha256(committed[path]).hexdigest()
    if persistent:
        assert backup.read_bytes() == original
        assert os.path.samestat(backup.stat(), initial)
        assert stat.S_IMODE(backup.stat().st_mode) == 0o755
    assert set(bin_dir.iterdir()) == set(committed_paths[1:]) | ({backup} if persistent else set())


def test_forced_export_retries_backup_cleanup_after_failed_replace(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    henv = isolated_cli
    bin_dir = henv.sheba_bin_dir
    bin_dir.mkdir(parents=True, mode=0o700)
    target = bin_dir / "sheba-pi"
    original = b"#!/bin/sh\n# original user launcher\nexit 7\n"
    target.write_bytes(original)
    target.chmod(0o755)
    initial = target.stat()
    replace_file = os.replace
    unlink = os.unlink
    replace_failed = False
    cleanup_attempts: list[str] = []

    def fail_replace(source: str | Path, destination: str | Path, **dir_fds: int) -> None:
        nonlocal replace_failed
        if destination == target.name and not replace_failed:
            assert Path(source).name.startswith(".sheba-tmp-")
            (backup,) = bin_dir.glob(".sheba-bak-*")
            assert os.path.samestat(backup.stat(), initial)
            replace_failed = True
            raise OSError(errno.EIO, "injected launcher replacement failure")
        replace_file(source, destination, **dir_fds)

    def fail_first_backup_unlink(name: str, *, dir_fd: int | None = None) -> None:
        if name.startswith(".sheba-bak-"):
            assert replace_failed
            backup_info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            assert os.path.samestat(backup_info, initial) and backup_info.st_nlink == 2
            cleanup_attempts.append(name)
            if len(cleanup_attempts) == 1:
                raise OSError(errno.EIO, "injected backup unlink failure")
        unlink(name, dir_fd=dir_fd)

    with monkeypatch.context() as fault:
        fault.setattr(os, "replace", fail_replace)
        fault.setattr(os, "unlink", fail_first_backup_unlink)
        with pytest.raises(ShebaError) as error:
            shims.export_shims(henv.root, henv.env, force=True)

    assert error.value.exit_code == 6
    first_attempt, retry = cleanup_attempts
    assert first_attempt == retry
    assert not list(bin_dir.glob(".sheba-bak-*"))
    assert not list(bin_dir.glob(".sheba-tmp-*"))
    assert not _manifest_path(henv).exists()
    assert target.read_bytes() == original
    current = target.stat()
    assert os.path.samestat(current, initial)
    assert stat.S_IMODE(current.st_mode) == 0o755
    assert current.st_nlink == 1

    _assert_exit(_export(henv, "--force"), 0)
    assert _MARKER.encode() in target.read_bytes()


def test_forced_export_preserves_preexisting_backup_name_collision(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    henv = isolated_cli
    bin_dir = henv.sheba_bin_dir
    bin_dir.mkdir(parents=True, mode=0o700)
    target = bin_dir / "sheba-pi"
    target.write_bytes(b"#!/bin/sh\n# original user launcher\nexit 7\n")
    suffix = "1" * 16
    collision = bin_dir / f".sheba-bak-{suffix}"
    collision.write_bytes(b"unrelated file\n")
    before = _snapshot(bin_dir)

    monkeypatch.setattr("secrets.token_hex", lambda size: suffix)
    with pytest.raises(ShebaError):
        shims.export_shims(henv.root, henv.env, force=True)

    after = _snapshot(bin_dir)
    del before[bin_dir], after[bin_dir]  # Staging can change the directory timestamps.
    assert after == before
    assert not _manifest_path(henv).exists()


@pytest.mark.parametrize("operation", ["create", "update", "prune", "manifest"])
def test_export_reconciles_post_mutation_fsync_failure(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    henv = isolated_cli
    bin_dir = henv.sheba_bin_dir
    manifest = _manifest_path(henv)
    target = bin_dir / "pi-fixture"
    prune = operation == "prune"
    manifest_committed = operation == "manifest"
    before_manifest = None
    if operation == "create":
        bin_dir.mkdir(parents=True, mode=0o700)
    else:
        henv.write_host_toml(_CONFIG_V1 + _shim_profile("original", target.name))
        _assert_exit(_export(henv), 0)
        target.chmod(0o750)
        before_manifest = manifest.read_bytes()
        henv.write_host_toml(_CONFIG_V1 + ("" if prune else _shim_profile("revised", target.name)))

    def shim_contents() -> dict[str, tuple[bytes, int]]:
        return {
            path.name: (path.read_bytes(), stat.S_IMODE(path.stat().st_mode))
            for path in bin_dir.iterdir()
        }

    before_shims = shim_contents()
    fsync_directory = safeio._fsync_directory
    fault_directory = (manifest.parent if manifest_committed else bin_dir).stat()
    calls_until_failure = len(_DEFAULT_SHIMS) if operation == "create" else 1

    def fail_after_mutation(dir_fd: int) -> None:
        nonlocal calls_until_failure
        if calls_until_failure and os.path.samestat(os.fstat(dir_fd), fault_directory):
            calls_until_failure -= 1
            if calls_until_failure == 0:
                if operation == "create":
                    assert {path.name for path in bin_dir.iterdir()} == set(_DEFAULT_SHIMS)
                elif prune:
                    assert not target.exists()
                elif manifest_committed:
                    assert manifest.read_bytes() != before_manifest
                else:
                    assert target.read_bytes() != before_shims[target.name][0]
                raise OSError(errno.EIO, "injected directory fsync failure")
        fsync_directory(dir_fd)

    with monkeypatch.context() as fault:
        fault.setattr(_safe_write, "_fsync_directory", fail_after_mutation)
        fault.setattr(safeio, "_fsync_directory", fail_after_mutation)
        with pytest.raises(ShebaError) as error:
            shims.export_shims(henv.root, henv.env, prune=prune)

    assert calls_until_failure == 0
    assert error.value.exit_code == 6
    if manifest_committed:
        contents, mode = shim_contents()[target.name]
        assert contents != before_shims[target.name][0]
        assert mode == 0o700
        record = _manifest(henv)["directories"][str(bin_dir)][target.name]
        assert record["profile"] == "revised"
        assert record["sha256"] == hashlib.sha256(contents).hexdigest()
    else:
        assert shim_contents() == before_shims
        assert (manifest.read_bytes() if manifest.exists() else None) == before_manifest
    assert list(manifest.parent.iterdir()) == ([manifest] if before_manifest is not None else [])

    retry = _report(_export(henv, "--json", *(("--prune",) if prune else ())))
    expected = dict.fromkeys(_DEFAULT_SHIMS, "create" if operation == "create" else "unchanged")
    if operation in {"update", "manifest"}:
        expected[target.name] = "unchanged" if manifest_committed else "update"
    assert {entry["name"]: entry["action"] for entry in retry["entries"]} == expected
    if prune:
        assert retry["pruned"] == [target.name]
    assert {path.name for path in bin_dir.iterdir()} == expected.keys()
    assert _manifest(henv)["directories"][str(bin_dir)].keys() == expected.keys()


@pytest.mark.parametrize("boundary", ["before-rename", "commit-callback"])
def test_export_reconciles_interrupt_at_manifest_rename(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch, boundary: str
) -> None:
    henv = isolated_cli
    bin_dir = henv.sheba_bin_dir
    target = bin_dir / "pi-shared"
    manifest = _manifest_path(henv)
    henv.write_host_toml(_CONFIG_V1 + _shim_profile("original", target.name))
    _assert_exit(_export(henv), 0)
    target.chmod(0o750)
    original = target.read_bytes()
    original_manifest = manifest.read_bytes()
    henv.write_host_toml(_CONFIG_V1 + _shim_profile("revised", target.name))
    committed = boundary == "commit-callback"
    expected_profile = "revised" if committed else "original"
    write_manifest = shims.atomic_write_bytes
    interrupt_message = "interrupted at manifest publication"

    def interrupt_manifest(*_args: object) -> None:
        assert target.read_bytes() != original
        record = _manifest(henv)["directories"][str(bin_dir)][target.name]
        assert record["profile"] == expected_profile
        raise KeyboardInterrupt(interrupt_message)

    def write_with_interrupt(
        root: Path, relpath: str, data: bytes, **options: Any
    ) -> os.stat_result:
        assert root / relpath == manifest
        # The commit callback runs after replace, before the committed flag is set.
        callback = "on_committed" if committed else "before_replace"
        options[callback] = interrupt_manifest
        return write_manifest(root, relpath, data, **options)

    with (
        monkeypatch.context() as fault,
        pytest.raises(KeyboardInterrupt, match=interrupt_message),
    ):
        fault.setattr(shims, "atomic_write_bytes", write_with_interrupt)
        shims.export_shims(henv.root, henv.env)

    contents = target.read_bytes()
    record = _manifest(henv)["directories"][str(bin_dir)][target.name]
    assert record["profile"] == expected_profile
    assert record["sha256"] == hashlib.sha256(contents).hexdigest()
    assert stat.S_IMODE(target.stat().st_mode) == (0o700 if committed else 0o750)
    if committed:
        assert contents != original
    else:
        assert manifest.read_bytes() == original_manifest
        assert contents == original
    assert set(path.name for path in bin_dir.iterdir()) == {*_DEFAULT_SHIMS, target.name}
    assert list(manifest.parent.iterdir()) == [manifest]

    retry = _report(_export(henv, "--json"))
    action = next(entry["action"] for entry in retry["entries"] if entry["name"] == target.name)
    assert action == ("unchanged" if committed else "update")
    if committed:
        _assert_exit(_export(henv, "--prune", "--dry-run"), 0)


@pytest.mark.parametrize("operation", ["unrecorded", "recorded", "prune"])
@pytest.mark.parametrize(
    ("renamed", "readback_eio"),
    [
        pytest.param(False, True, id="before-rename-eio"),
        pytest.param(True, True, id="after-rename-eio"),
        pytest.param(False, False, id="before-rename-readable"),
    ],
)
def test_forced_export_preserves_original_when_manifest_readback_fails(
    isolated_cli: HermeticEnv,
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
    renamed: bool,
    readback_eio: bool,
) -> None:
    henv = isolated_cli
    bin_dir = henv.sheba_bin_dir
    manifest = _manifest_path(henv)
    prune = operation == "prune"
    if operation == "unrecorded":
        bin_dir.mkdir(parents=True, mode=0o700)
        target = bin_dir / "sheba-pi"
        original = b"#!/bin/sh\n# original user launcher\nexit 7\n"
    else:
        target = bin_dir / "pi-shared"
        henv.write_host_toml(_CONFIG_V1 + _shim_profile("original", target.name))
        _assert_exit(_export(henv), 0)
        original = target.read_bytes() + b"# user customization\n"
        henv.write_host_toml(_CONFIG_V1 + ("" if prune else _shim_profile("revised", target.name)))
    target.write_bytes(original)
    target.chmod(0o750)
    original_info = target.stat()
    original_manifest = manifest.read_bytes() if manifest.exists() else None
    write_manifest = shims.atomic_write_bytes
    read_bytes = shims.safe_read_bytes
    interrupted = False
    published_info = None
    readback_attempts = 0
    readback_failures = 0
    interrupt_message = "interrupted at manifest publication"

    def write_with_interrupt(
        root: Path, relpath: str, data: bytes, **options: Any
    ) -> os.stat_result:
        assert root / relpath == manifest
        mark_attempted = options["before_replace"]

        def interrupt_manifest(*_args: object) -> None:
            nonlocal interrupted, published_info
            if not renamed:
                mark_attempted()
            assert (manifest.read_bytes() if manifest.exists() else None) == (
                data if renamed else original_manifest
            )
            if prune:
                assert not target.exists()
            else:
                assert target.read_bytes() != original
                published_info = target.stat()
            interrupted = True
            raise KeyboardInterrupt(interrupt_message)

        # Both faults occur after the attempt is recorded and before it is confirmed.
        callback = "on_committed" if renamed else "before_replace"
        options[callback] = interrupt_manifest
        return write_manifest(root, relpath, data, **options)

    def fail_readback(
        root: str | Path, relpath: str, **options: Any
    ) -> tuple[bytes, os.stat_result]:
        nonlocal readback_attempts, readback_failures
        if interrupted and Path(root) / relpath == manifest:
            readback_attempts += 1
            if readback_eio:
                readback_failures += 1
                raise OSError(errno.EIO, "injected manifest readback failure")
        return read_bytes(root, relpath, **options)

    with (
        monkeypatch.context() as fault,
        pytest.raises(KeyboardInterrupt, match=interrupt_message),
    ):
        fault.setattr(shims, "atomic_write_bytes", write_with_interrupt)
        fault.setattr(shims, "safe_read_bytes", fail_readback)
        shims.export_shims(henv.root, henv.env, force=True, prune=prune)

    assert interrupted
    assert readback_attempts == 1
    assert readback_failures == int(readback_eio)
    if readback_eio:
        (original_path,) = bin_dir.glob(".sheba-bak-*")
        if prune:
            assert not target.exists()
        else:
            assert published_info is not None
            assert os.path.samestat(target.stat(), published_info)
            assert stat.S_IMODE(target.stat().st_mode) == 0o700
    else:
        original_path = target
        assert not list(bin_dir.glob(".sheba-bak-*"))

    retained_info = original_path.stat()
    assert original_path.read_bytes() == original
    assert os.path.samestat(retained_info, original_info)
    assert stat.S_IMODE(retained_info.st_mode) == 0o750
    assert retained_info.st_nlink == 1
    assert not list(bin_dir.glob(".sheba-tmp-*"))
    assert not list(manifest.parent.glob(".sheba-tmp-*"))
    if renamed:
        records = _manifest(henv)["directories"][str(bin_dir)]
        if prune:
            assert target.name not in records
        else:
            assert records[target.name]["sha256"] == hashlib.sha256(target.read_bytes()).hexdigest()
    else:
        assert (manifest.read_bytes() if manifest.exists() else None) == original_manifest

    if not readback_eio:
        options = ("--prune",) if prune else ()
        retry = _report(_export(henv, "--force", *options, "--json"))
        if prune:
            assert retry["pruned"] == [target.name]
            assert not target.exists()
        ordinary = _report(_export(henv, "--json"))
        assert {entry["action"] for entry in ordinary["entries"]} == {"unchanged"}
        assert not list(bin_dir.glob(".sheba-bak-*"))


@pytest.mark.parametrize("fault", ["stat-eio", "write-eio", "backup-restore-eio", "user-edit"])
def test_export_reconciles_interrupted_managed_launcher_update(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    henv = isolated_cli
    bin_dir = henv.sheba_bin_dir
    target = bin_dir / "pi-shared"
    manifest = _manifest_path(henv)
    henv.write_host_toml(_CONFIG_V1 + _shim_profile("original", target.name))
    _assert_exit(_export(henv), 0)
    original = target.read_bytes()
    original_info = target.stat()
    original_manifest = manifest.read_bytes()
    henv.write_host_toml(_CONFIG_V1 + _shim_profile("revised", target.name))

    replace_file = os.replace
    publish_code = safeio._publish_staged_at.__code__
    stat_at = shims.safe_stat_at
    write_at = shims.atomic_write_at
    restore_backup = shims.restore_backup_at
    published_info = None
    edited = None
    stat_attempts = 0
    restore_attempts = 0
    conflicts = 0
    interrupt_message = "interrupted after launcher rename"

    def interrupt_at_replace_return(frame: FrameType, event: str, function: object) -> None:
        nonlocal published_info, edited
        if (
            event == "c_return"
            and function is replace_file
            and frame.f_code is publish_code
            and frame.f_locals["target_name"] == target.name
            and published_info is None
        ):
            published_info = target.stat()
            assert not os.path.samestat(published_info, original_info)
            assert manifest.read_bytes() == original_manifest
            assert target.read_bytes() != original
            if fault == "user-edit":
                edited = target.read_bytes() + b"# concurrent user edit\n"
                target.write_bytes(edited)
            raise KeyboardInterrupt(interrupt_message)

    def stat_with_fault(dir_fd: int, name: str) -> os.stat_result | None:
        nonlocal stat_attempts
        if published_info is not None and name == target.name:
            stat_attempts += 1
            if fault == "stat-eio" and stat_attempts == 1:
                raise OSError(errno.EIO, "injected rollback stat failure")
        return stat_at(dir_fd, name)

    def write_with_fault(dir_fd: int, name: str, data: bytes, **options: Any) -> os.stat_result:
        nonlocal restore_attempts, conflicts
        if published_info is not None and name == target.name:
            assert data == original and options["mode"] == 0o700
            restore_attempts += 1
            if fault == "write-eio" and restore_attempts == 1:
                raise OSError(errno.EIO, "injected rollback write failure")
        try:
            return write_at(dir_fd, name, data, **options)
        except ConflictOrDeniedError as exc:
            assert exc.code == "shim_conflict"
            conflicts += 1
            raise

    def restore_with_fault(dir_fd: int, backup: str, name: str, **options: Any) -> None:
        nonlocal restore_attempts
        assert name == target.name and fault == "backup-restore-eio"
        assert os.path.samestat((bin_dir / backup).stat(), original_info)
        restore_attempts += 1
        if restore_attempts == 1:
            raise OSError(errno.EIO, "injected rollback backup restoration failure")
        restore_backup(dir_fd, backup, name, **options)

    with monkeypatch.context() as scoped:
        scoped.setattr(shims, "safe_stat_at", stat_with_fault)
        scoped.setattr(shims, "atomic_write_at", write_with_fault)
        scoped.setattr(shims, "restore_backup_at", restore_with_fault)
        previous_profile = sys.getprofile()
        try:
            sys.setprofile(interrupt_at_replace_return)
            with pytest.raises(KeyboardInterrupt, match=interrupt_message):
                shims.export_shims(henv.root, henv.env, force=fault == "backup-restore-eio")
        finally:
            sys.setprofile(previous_profile)

    assert published_info is not None
    assert stat_attempts == (2 if fault == "stat-eio" else 1)
    assert restore_attempts == (2 if fault in {"write-eio", "backup-restore-eio"} else 1)
    assert conflicts == int(fault == "user-edit")
    assert manifest.read_bytes() == original_manifest
    assert set(path.name for path in bin_dir.iterdir()) == {*_DEFAULT_SHIMS, target.name}
    assert stat.S_IMODE(target.stat().st_mode) == 0o700
    if fault == "user-edit":
        assert target.read_bytes() == edited
        assert os.path.samestat(target.stat(), published_info)
        denied = _export(henv, "--json")
        _assert_exit(denied, ExitCode.CONFLICT_OR_DENIED)
        assert json.loads(denied.stderr)["error"]["code"] == "shim_conflict"
        return

    assert target.read_bytes() == original
    if fault == "backup-restore-eio":
        assert os.path.samestat(target.stat(), original_info)
    record = _manifest(henv)["directories"][str(bin_dir)][target.name]
    assert record["profile"] == "original"
    assert record["sha256"] == hashlib.sha256(target.read_bytes()).hexdigest()

    retry = _report(_export(henv, "--json"))
    assert next(entry["action"] for entry in retry["entries"] if entry["name"] == target.name) == (
        "update"
    )
    record = _manifest(henv)["directories"][str(bin_dir)][target.name]
    assert record["profile"] == "revised"
    assert record["sha256"] == hashlib.sha256(target.read_bytes()).hexdigest()


def test_forced_export_cleans_backup_on_sigterm_at_manifest_rename(
    isolated_cli: HermeticEnv,
) -> None:
    henv = isolated_cli
    bin_dir = henv.sheba_bin_dir
    bin_dir.mkdir(parents=True, mode=0o700)
    target = bin_dir / "sheba-pi"
    original = b"#!/bin/sh\n# original user launcher\nexit 7\n"
    target.write_bytes(original)
    target.chmod(0o750)
    script = f"""\
import os
import signal
import sys
from sheba import safeio, shims

sys.argv[0] = {str(henv.root / "tools" / "sheba")!r}

def terminate_after_manifest_replace(frame, event, function):
    if (event == "c_return" and function is os.replace
            and frame.f_code is safeio._publish_staged_at.__code__
            and frame.f_locals["target_name"] == "shims.json"):
        sys.setprofile(None)
        os.kill(os.getpid(), signal.SIGTERM)

signal.signal(signal.SIGTERM, signal.SIG_DFL)
sys.setprofile(terminate_after_manifest_replace)
shims.export_shims(os.getcwd(), dict(os.environ), force=True)
"""

    _assert_exit(_run(Path(sys.executable), henv, "-c", script), -signal.SIGTERM)

    contents = target.read_bytes()
    assert contents != original
    assert stat.S_IMODE(target.stat().st_mode) == 0o700
    record = _manifest(henv)["directories"][str(bin_dir)][target.name]
    assert record["sha256"] == hashlib.sha256(contents).hexdigest()
    assert {path.name for path in bin_dir.iterdir()} == set(_DEFAULT_SHIMS)

    retry = _report(_export(henv, "--json"))
    assert {entry["action"] for entry in retry["entries"]} == {"unchanged"}
    assert not list(bin_dir.glob(".sheba-bak-*"))


@pytest.mark.parametrize("interrupt", ["keyboard-interrupt", "sigint"])
def test_forced_export_completes_committed_backup_cleanup_after_interrupt(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch, interrupt: str
) -> None:
    henv = isolated_cli
    bin_dir = henv.sheba_bin_dir
    bin_dir.mkdir(parents=True, mode=0o700)
    launchers = [bin_dir / name for name in _DEFAULT_SHIMS]
    for path in launchers:
        path.write_bytes(b"#!/bin/sh\n# original user launcher\nexit 7\n")
        path.chmod(0o750)
    committed_paths = [*launchers, _manifest_path(henv)]
    committed: dict[Path, tuple[int, bytes]] = {}
    unlink_at = shims.unlink_at

    def interrupt_first_cleanup(dir_fd: int, name: str, **options: Any) -> bool:
        assert name.startswith(".sheba-bak-")
        if not committed:
            assert len(list(bin_dir.glob(".sheba-bak-*"))) == len(launchers)
            committed.update(
                (path, (path.stat().st_ino, path.read_bytes())) for path in committed_paths
            )
            if interrupt == "keyboard-interrupt":
                raise KeyboardInterrupt
            signal.raise_signal(signal.SIGINT)
        return unlink_at(dir_fd, name, **options)

    with monkeypatch.context() as fault, pytest.raises(KeyboardInterrupt):
        fault.setattr(shims, "unlink_at", interrupt_first_cleanup)
        shims.export_shims(henv.root, henv.env, force=True)

    assert {path: (path.stat().st_ino, path.read_bytes()) for path in committed_paths} == committed
    assert set(bin_dir.iterdir()) == set(launchers)
    records = _manifest(henv)["directories"][str(bin_dir)]
    assert records.keys() == _DEFAULT_SHIMS.keys()
    for path in launchers:
        assert stat.S_IMODE(path.stat().st_mode) == 0o700
        assert records[path.name]["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    retry = _report(_export(henv, "--json"))
    assert {entry["action"] for entry in retry["entries"]} == {"unchanged"}
    assert set(bin_dir.iterdir()) == set(launchers)


@pytest.mark.parametrize(
    ("force", "exit_code", "error_code"),
    [
        pytest.param(False, ExitCode.CONFLICT_OR_DENIED, "shim_conflict", id="revalidation"),
        pytest.param(True, ExitCode.IO_OR_CORRUPT_STATE, "unsafe_path", id="forced-stat-eio"),
    ],
)
def test_export_prune_preserves_deletion_before_unlink(
    isolated_cli: HermeticEnv,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    force: bool,
    exit_code: ExitCode,
    error_code: str,
) -> None:
    henv = isolated_cli
    target = henv.sheba_bin_dir / "pi-retired"
    manifest = _manifest_path(henv)
    henv.write_host_toml(_CONFIG_V1 + _shim_profile("retired", target.name))
    _assert_exit(_export(henv), 0)
    if force:
        target.write_bytes(target.read_bytes() + b"# local launcher edit\n")
    target.chmod(0o750)
    manifest_before = manifest.read_bytes()
    henv.write_host_toml(_CONFIG_V1)
    unlink_at = shims.unlink_at

    def unlink_with_concurrent_deletion(
        dir_fd: int, name: str, *, before_unlink: Callable[[], None] | None, **options: Any
    ) -> bool:
        assert name == target.name
        assert os.path.samestat(os.fstat(dir_fd), target.parent.stat())
        if force:

            def fail_prune_stat(stat_fd: int, stat_name: str) -> None:
                assert (stat_fd, stat_name) == (dir_fd, name)
                target.unlink()
                raise OSError(errno.EIO, "injected prune stat failure")

            with patch.object(_safe_write, "_stat_file_at", fail_prune_stat):
                return unlink_at(dir_fd, name, before_unlink=before_unlink, **options)

        assert before_unlink is not None

        def delete_before_revalidation() -> None:
            target.unlink()
            before_unlink()

        return unlink_at(dir_fd, name, before_unlink=delete_before_revalidation, **options)

    monkeypatch.chdir(henv.root)
    args = ["export-bin", "--prune", "--json"] + (["--force"] if force else [])
    with (
        patch.dict(os.environ, henv.env, clear=True),
        patch.object(shims, "unlink_at", unlink_with_concurrent_deletion),
    ):
        status = main(args)
    captured = capsys.readouterr()

    assert status == exit_code, captured
    assert json.loads(captured.err)["error"]["code"] == error_code
    assert not target.exists()
    assert manifest.read_bytes() == manifest_before
    assert not list(target.parent.glob(".sheba-bak-*"))

    _assert_exit(_export(henv, "--prune"), 0)
    assert target.name not in _manifest(henv)["directories"][str(target.parent)]
    assert not target.exists()


@pytest.mark.parametrize(
    ("replaced", "transient_eio"),
    [
        pytest.param(False, False, id="restore-retired"),
        pytest.param(False, True, id="retry-restore-after-eio"),
        pytest.param(True, False, id="preserve-replacement"),
    ],
)
def test_export_prune_reconciles_interrupt_after_unlink(
    isolated_cli: HermeticEnv,
    monkeypatch: pytest.MonkeyPatch,
    replaced: bool,
    transient_eio: bool,
) -> None:
    henv = isolated_cli
    bin_dir = henv.sheba_bin_dir
    target = bin_dir / "pi-retired"
    manifest = _manifest_path(henv)
    henv.write_host_toml(_CONFIG_V1 + _shim_profile("retired", target.name))
    _assert_exit(_export(henv), 0)
    target.chmod(0o750)
    original = target.read_bytes()
    original_info = target.stat()
    original_manifest = manifest.read_bytes()
    henv.write_host_toml(_CONFIG_V1)

    replacement = henv.root / "replacement-launcher"
    replacement_contents = b"#!/bin/sh\n# replacement launcher\nexit 9\n"
    if replaced:
        replacement.write_bytes(replacement_contents)
        replacement.chmod(0o755)
    replacement_info = None
    unlink = os.unlink
    write_at = shims.atomic_write_at
    restore_attempts = 0
    interrupt_message = "interrupted after unlinking retired shim"

    def interrupt_after_unlink(name: str, *, dir_fd: int | None = None) -> None:
        nonlocal replacement_info
        unlink(name, dir_fd=dir_fd)
        if name == target.name and dir_fd is not None:
            assert os.path.samestat(os.fstat(dir_fd), bin_dir.stat())
            assert not target.exists()
            assert manifest.read_bytes() == original_manifest
            if replaced:
                replacement.replace(target)
                replacement_info = target.stat()
                assert not os.path.samestat(replacement_info, original_info)
            raise KeyboardInterrupt(interrupt_message)

    def restore_retired(dir_fd: int, name: str, contents: bytes, **options: Any) -> os.stat_result:
        nonlocal restore_attempts
        if name == target.name:
            assert contents == original
            assert options["mode"] == 0o750
            assert options["allow_existing"] is False
            restore_attempts += 1
            if transient_eio and restore_attempts == 1:
                raise OSError(errno.EIO, "injected retired shim restoration failure")
        return write_at(dir_fd, name, contents, **options)

    with (
        monkeypatch.context() as fault,
        pytest.raises(KeyboardInterrupt, match=interrupt_message),
    ):
        fault.setattr(safeio.os, "unlink", interrupt_after_unlink)
        fault.setattr(shims, "atomic_write_at", restore_retired)
        shims.export_shims(henv.root, henv.env, prune=True)

    assert restore_attempts == (2 if transient_eio else 1)
    assert manifest.read_bytes() == original_manifest
    assert set(path.name for path in bin_dir.iterdir()) == {*_DEFAULT_SHIMS, target.name}
    final = target.stat()
    if replaced:
        assert replacement_info is not None
        assert os.path.samestat(final, replacement_info)
        assert final.st_mtime_ns == replacement_info.st_mtime_ns
        assert final.st_ctime_ns == replacement_info.st_ctime_ns
        assert stat.S_IMODE(final.st_mode) == 0o755
        assert target.read_bytes() == replacement_contents
    else:
        assert stat.S_IMODE(final.st_mode) == 0o750
        contents = target.read_bytes()
        assert contents == original
        record = _manifest(henv)["directories"][str(bin_dir)][target.name]
        assert record["sha256"] == hashlib.sha256(contents).hexdigest()
        assert _report(_export(henv, "--prune", "--json"))["pruned"] == [target.name]
        assert not target.exists()


@pytest.mark.parametrize("replace", [False, True], ids=["edited-bytes", "replaced-inode"])
def test_export_rollback_preserves_user_changes_to_published_shim(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch, replace: bool
) -> None:
    henv = isolated_cli
    target = henv.sheba_bin_dir / "sheba-pi"
    edited: list[tuple[int, bytes]] = []

    def change_shim_then_fail(*args: Any, **kwargs: Any) -> None:
        contents = target.read_bytes()
        original_inode = target.stat().st_ino
        if replace:
            replacement = target.with_suffix(".replacement")
            replacement.write_bytes(contents)
            replacement.chmod(0o700)
            replacement.replace(target)
            assert target.stat().st_ino != original_inode
        else:
            contents += b"# user customization\n"
            target.write_bytes(contents)
            assert target.stat().st_ino == original_inode
        edited.append((target.stat().st_ino, contents))
        raise StateIOError("injected manifest publication failure")

    monkeypatch.setattr(shims, "atomic_write_bytes", change_shim_then_fail)
    with pytest.raises(StateIOError, match="manifest publication failure"):
        shims.export_shims(henv.root, henv.env)

    assert list(henv.sheba_bin_dir.iterdir()) == [target]
    assert [(target.stat().st_ino, target.read_bytes())] == edited
    assert not _manifest_path(henv).exists()


@pytest.mark.parametrize("force", [False, True], ids=["create", "forced-replacement"])
def test_export_rollback_preserves_published_shim_mode_edit(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch, force: bool
) -> None:
    henv = isolated_cli
    bin_dir = henv.sheba_bin_dir
    target = bin_dir / "sheba-pi"
    if force:
        bin_dir.mkdir(parents=True, mode=0o700)
        target.write_bytes(b"#!/bin/sh\n# original user launcher\nexit 7\n")
    manifest = _manifest_path(henv)
    published: list[tuple[os.stat_result, bytes]] = []

    def chmod_then_fail(root: Path, relpath: str, *args: Any, **kwargs: Any) -> None:
        assert root / relpath == manifest
        info = target.stat()
        assert stat.S_IMODE(info.st_mode) == 0o700
        contents = target.read_bytes()
        assert _MARKER.encode() in contents
        published.append((info, contents))
        target.chmod(0o600)
        raise OSError(errno.EIO, "injected manifest publication failure")

    monkeypatch.setattr(shims, "atomic_write_bytes", chmod_then_fail)
    with pytest.raises(ShebaError) as error:
        shims.export_shims(henv.root, henv.env, force=force)

    assert error.value.exit_code == 6
    ((info, contents),) = published
    assert list(bin_dir.iterdir()) == [target]
    final = target.stat()
    assert os.path.samestat(final, info)
    assert stat.S_IMODE(final.st_mode) == 0o600
    assert target.read_bytes() == contents
    assert not manifest.exists()


def test_export_merges_directories_and_refresh_prunes_only_its_own_directory(
    isolated_cli: HermeticEnv,
) -> None:
    henv = isolated_cli
    first, second = henv.root / "first-bin", henv.root / "second-bin"
    henv.write_host_toml(_CONFIG_V1 + _shim_profile("retired", "pi-retired"))
    assert "pruned" not in _report(_export(henv, "--bin-dir", str(first), "--json"))
    first_records = _manifest(henv)["directories"][str(first)]
    first_before = _snapshot(first)
    _assert_exit(_export(henv, "--bin-dir", str(second)), 0)
    both = _manifest(henv)["directories"]
    assert set(both) == {str(first), str(second)}
    assert both[str(first)] == first_records
    assert _snapshot(first) == first_before
    second_before = _snapshot(second)

    henv.write_host_toml(_CONFIG_V1)
    report = _report(_export(henv, "--bin-dir", str(first), "--prune", "--json"))
    assert report["pruned"] == ["pi-retired"]
    refreshed = _manifest(henv)["directories"]
    assert set(refreshed[str(first)]) == set(_DEFAULT_SHIMS)
    assert not (first / "pi-retired").exists()
    assert refreshed[str(second)] == both[str(second)]
    assert (second / "pi-retired").is_file()
    assert _snapshot(second) == second_before


def test_concurrent_exports_keep_both_manifest_directories(isolated_cli: HermeticEnv) -> None:
    henv = isolated_cli
    henv.sheba_state_dir.mkdir(mode=0o700)
    directories = (henv.root / "concurrent-a", henv.root / "concurrent-b")
    start = Barrier(2, timeout=10)

    def export(bin_dir: Path) -> subprocess.CompletedProcess[bytes]:
        start.wait()
        return _export(henv, "--bin-dir", str(bin_dir))

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = tuple(pool.map(export, directories))
    for result in results:
        assert result.returncode in {0, 4}, (result.args, result.stdout, result.stderr)
    succeeded = {
        str(path)
        for path, result in zip(directories, results, strict=True)
        if result.returncode == 0
    }
    assert succeeded
    assert set(_manifest(henv)["directories"]) == succeeded

    for path, result in zip(directories, results, strict=True):
        if result.returncode == 4:
            # A contender is allowed to refuse immediately. Retrying must merge the winner.
            assert not path.exists()
            _assert_exit(_export(henv, "--bin-dir", str(path)), 0)
    records = _manifest(henv)["directories"]
    assert set(records) == {str(path) for path in directories}
    for path in directories:
        assert set(records[str(path)]) == set(_DEFAULT_SHIMS)
        for name, record in records[str(path)].items():
            assert record["sha256"] == hashlib.sha256((path / name).read_bytes()).hexdigest()


def test_mutating_export_refuses_a_held_state_lock_without_writing(
    isolated_cli: HermeticEnv,
) -> None:
    henv = isolated_cli
    with acquire_state_lock(henv.sheba_state_dir):
        before = _snapshot(henv.root)
        _assert_exit(_export(henv), 4)
        assert _snapshot(henv.root) == before


def test_export_refuses_oversized_manifest_before_creating_or_pruning_shims(
    isolated_cli: HermeticEnv,
) -> None:
    henv = isolated_cli
    henv.write_host_toml(_CONFIG_V1 + _shim_profile("retired", "pi-retired"))
    _assert_exit(_export(henv), 0)
    manifest = _manifest(henv)
    directories = manifest["directories"]
    retired = directories[str(henv.sheba_bin_dir)]["pi-retired"]
    archive = str(henv.root / "previous-bin")

    def encode_with_archived_entries(count: int) -> bytes:
        names = (f"archived-{index:05d}" for index in range(count))
        directories[archive] = {name: {**retired, "name": name} for name in names}
        return (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode("utf-8")

    # Pad with valid records so the next serialization retains their size.
    limit = 4 * 1024 * 1024
    first_size = len(encode_with_archived_entries(1))
    record_size = len(encode_with_archived_entries(2)) - first_size
    count = 1 + (limit - 1 - first_size) // record_size
    payload = encode_with_archived_entries(count)
    assert 0 < limit - len(payload) <= record_size
    path = _manifest_path(henv)
    path.write_bytes(payload)
    # Three new shims exceed the remaining space even after pruning the retired one.
    henv.write_host_toml(
        _CONFIG_V1 + "".join(_shim_profile(f"added-{i}", f"pi-added-{i}") for i in range(3))
    )
    before = _snapshot(henv.sheba_bin_dir)

    result = _export(henv, "--prune", "--json")

    _assert_exit(result, 4)
    assert json.loads(result.stderr)["error"]["code"] == "file_too_large"
    assert not result.stdout
    assert _snapshot(henv.sheba_bin_dir) == before
    assert path.read_bytes() == payload


@pytest.mark.parametrize("dry_run", [False, True], ids=["write", "dry-run"])
@pytest.mark.parametrize(
    "invalid",
    [
        "json",
        "oversized",
        "protected-segment",
        "boolean_version",
        "unsupported_version",
        "directories",
        "directory_key",
        "name",
        "mismatched_name",
        "host",
        "profile",
        "sha256",
        "sheba_bin",
    ],
)
def test_export_refuses_corrupt_manifest(
    isolated_cli: HermeticEnv, dry_run: bool, invalid: str
) -> None:
    henv = isolated_cli
    path = _manifest_path(henv)
    henv.sheba_state_dir.mkdir(mode=0o700)
    path.parent.mkdir(mode=0o700)
    record = {
        "name": "sheba-pi",
        "host": "pi",
        "profile": None,
        "sha256": "0" * 64,
        "sheba_bin": str(henv.root / "tools" / "sheba"),
    }
    # Corrupt a sibling entry so a reader must validate the entire manifest.
    sibling_dir = "relative/bin" if invalid == "directory_key" else str(henv.root / "sibling-bin")
    record_key = {"name": "Bad/name", "protected-segment": "sessions"}.get(invalid, "sheba-pi")
    if invalid == "protected-segment":
        record["name"] = record_key
    manifest = {"schema_version": 1, "directories": {sibling_dir: {record_key: record}}}
    bad_fields = {
        "name": "Bad/name",
        "host": "unknown",
        "profile": 4,
        "sha256": "A" * 64,
        "sheba_bin": "relative/sheba",
    }
    if invalid in bad_fields:
        record[invalid] = bad_fields[invalid]
    elif invalid == "mismatched_name":
        record["name"] = "another-shim"
    elif invalid == "boolean_version":
        manifest["schema_version"] = True
    elif invalid == "unsupported_version":
        manifest["schema_version"] = 2
    elif invalid == "directories":
        manifest[invalid] = []
    raw = b'{"schema_version":' if invalid == "json" else json.dumps(manifest).encode()
    if invalid == "oversized":
        raw = raw.ljust(4 * 1024 * 1024 + 1, b" ")
    path.write_bytes(raw)
    path.chmod(0o600)

    if dry_run:
        before = _snapshot(henv.root)
        _assert_exit(_export(henv, "--dry-run"), 6)
        assert _snapshot(henv.root) == before
        assert not (henv.sheba_state_dir / "state.lock").exists()
    else:
        before = _snapshot(path.parent)
        _assert_exit(_export(henv), 6)
        assert not henv.sheba_bin_dir.exists()
        assert _snapshot(path.parent) == before


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX byte paths")
@pytest.mark.parametrize("locale", ["C.UTF-8", "C"], ids=["utf8", "ascii"])
@pytest.mark.parametrize("dry_run", [False, True], ids=["write", "dry-run"])
@pytest.mark.parametrize(
    ("suffix", "exit_code"),
    [
        pytest.param("\ud800", ExitCode.IO_OR_CORRUPT_STATE, id="unrepresentable"),
        pytest.param("\udcff", ExitCode.SUCCESS, id="surrogateescape"),
    ],
)
def test_export_validates_persisted_directory_encoding(
    isolated_cli: HermeticEnv, locale: str, dry_run: bool, suffix: str, exit_code: ExitCode
) -> None:
    henv = isolated_cli
    henv.env.update(LC_ALL=locale, PYTHONUTF8="0", PYTHONCOERCECLOCALE="0")
    _assert_exit(_export(henv), ExitCode.SUCCESS)
    manifest = _manifest(henv)
    directories = manifest["directories"]
    original_dir = str(henv.sheba_bin_dir)
    recorded_dir = original_dir + suffix
    directories[recorded_dir] = directories.pop(original_dir)
    _manifest_path(henv).write_text(json.dumps(manifest), encoding="utf-8")
    before = _snapshot(henv.root)
    bin_dir = henv.root / "new-bin"
    options = ("--dry-run",) if dry_run else ()

    result = _export(henv, "--bin-dir", str(bin_dir), "--json", *options)

    _assert_exit(result, exit_code)
    if exit_code == ExitCode.SUCCESS:
        report = json.loads(result.stdout)
        assert report["dry_run"] is dry_run
        assert {entry["name"] for entry in report["entries"]} == set(_DEFAULT_SHIMS)
        if not dry_run:
            assert {path.name for path in bin_dir.iterdir()} == set(_DEFAULT_SHIMS)
            assert set(_manifest(henv)["directories"]) == {recorded_dir, str(bin_dir)}
            return
    else:
        assert not result.stdout
        assert json.loads(result.stderr)["error"]["code"] == "corrupt_shim_manifest"
    assert not bin_dir.exists()
    assert _snapshot(henv.root) == before


@pytest.mark.parametrize("field", ["directory-key", "sheba-bin"])
def test_check_and_export_dry_run_reject_protected_manifest_paths(
    isolated_cli: HermeticEnv, field: str
) -> None:
    henv = isolated_cli
    _assert_exit(_export(henv), 0)
    manifest = _manifest(henv)
    directories = manifest["directories"]
    bin_dir = str(henv.sheba_bin_dir)
    protected = henv.root / "sessions"
    if field == "directory-key":
        directories[str(protected)] = directories.pop(bin_dir)
    else:
        directories[bin_dir]["sheba-pi"]["sheba_bin"] = str(protected / "sheba")
    _manifest_path(henv).write_text(json.dumps(manifest), encoding="utf-8")
    before = _snapshot(henv.root)

    sheba = henv.root / "tools" / "sheba"
    for args in (("check", "--host", "pi"), ("export-bin", "--dry-run")):
        result = _run(sheba, henv, *args, "--json")
        _assert_exit(result, 6)
        assert not result.stdout
        assert json.loads(result.stderr)["error"]["code"] == "corrupt_shim_manifest"
        assert _snapshot(henv.root) == before


@dataclass(frozen=True)
class FakeHost:
    binary: Path
    capture: Path
    version: str


def _fake_host(henv: HermeticEnv, host: str, version: str) -> FakeHost:
    capture = henv.root / f"{host}-capture.json"
    binary = make_fake_host_binary(
        henv.root / "tools", host, capture, version_text=version, extra_stdout=_NATIVE_STDOUT
    )
    if host == "pi" and version.removeprefix("pi ") == "1.10.0":
        _pin_fake_pi(binary)
    return FakeHost(binary, capture, version)


def _pin_fake_pi(binary: Path) -> None:
    binary.with_name("package.json").write_text(
        json.dumps(
            {
                "name": "@earendil-works/pi-coding-agent",
                "bin": {"pi": f"./{binary.name}"},
                "version": "1.10.0",
            }
        ),
        encoding="utf-8",
    )


def _install_raw_argv_host(henv: HermeticEnv, host: str) -> None:
    binary = henv.root / "tools" / host
    version = _PINNED_CODEX if host == "codex" else "pi 1.10.0"
    binary.write_text(
        f"#!{sys.executable}\n"
        "import os, sys\n"
        "args = sys.argv[1:]\n"
        "if args in (['--version'], ['-V']):\n"
        f"    print({version!r})\n"
        "else:\n"
        "    sys.stdout.buffer.write(b'\\0'.join(map(os.fsencode, args)))\n",
        encoding="utf-8",
    )
    binary.chmod(0o700)
    if host == "pi":
        _pin_fake_pi(binary)


def _configured_fake_host(henv: HermeticEnv, host: str) -> FakeHost:
    fake = _fake_host(henv, host, _PINNED_CODEX if host == "codex" else "pi 1.10.0")
    henv.write_host_toml(
        _CONFIG_V1 + f"\n[hosts.{host}]\nbinary = {json.dumps(str(fake.binary))}\n"
    )
    return fake


def _capture(host: FakeHost) -> dict[str, Any]:
    captured = json.loads(host.capture.read_bytes())
    assert Path(captured["argv"][0]).resolve() == host.binary.resolve()
    return captured


def _assert_handoff(
    henv: HermeticEnv, host: FakeHost, result: subprocess.CompletedProcess[bytes]
) -> dict[str, Any]:
    _assert_exit(result, 0)
    assert _exec_log(henv).is_file()
    assert result.stdout == _NATIVE_STDOUT.encode()
    return _capture(host)


def _assert_no_handoff(
    henv: HermeticEnv, host: FakeHost, result: subprocess.CompletedProcess[bytes], code: int
) -> None:
    _assert_exit(result, code)
    assert not _exec_log(henv).exists()
    if host.capture.exists():
        # A subprocess may read native version metadata without an execve handoff.
        args = _capture(host)["argv"][1:]
        assert len(args) == 1 and args[0] in _PROBES


def _launch_error(
    henv: HermeticEnv,
    host: str,
    cwd: Path,
    args: tuple[str, ...],
    *,
    profile: str | None = None,
) -> ShebaError:
    # The shim emits text, so inspect the same denial at the launch API for its code.
    with patch.dict(os.environ, henv.env, clear=True), patch("sheba.shims._exec_host") as handoff:
        with pytest.raises(ShebaError) as denied:
            launch_host(host, profile, list(args), henv.env, cwd)
        handoff.assert_not_called()
    return denied.value


@pytest.fixture
def pi_host(isolated_cli: HermeticEnv) -> FakeHost:
    return _fake_host(isolated_cli, "pi", "pi 1.10.0")


@pytest.fixture
def pinned_pi_host(isolated_cli: HermeticEnv) -> FakeHost:
    return _fake_host(isolated_cli, "pi", "pi 1.10.0")


@pytest.fixture
def codex_host(isolated_cli: HermeticEnv) -> FakeHost:
    return _fake_host(isolated_cli, "codex", _PINNED_CODEX)


def _write_pi_models(agent_dir: Path) -> None:
    providers = {
        provider: {
            "baseUrl": base_url,
            "api": "openai-completions",
            "apiKey": api_key,
            "models": [{"id": model_id}],
        }
        for provider, base_url, api_key, model_id in (
            ("corp", _CORP_URL, "$CORP_API_KEY", _CORP_REMOTE),
            ("public_default", _PUBLIC_URL, "public-fixture", _PUBLIC_REMOTE),
        )
    }
    (agent_dir / "models.json").write_text(json.dumps({"providers": providers}), encoding="utf-8")


@pytest.fixture
def launch_catalog(isolated_cli: HermeticEnv) -> HermeticEnv:
    henv = isolated_cli
    henv.env.update(
        {name: "-".join(("sk", "synthetic", name.lower())) for name in _PRIVATE_ENV_VARS}
    )
    henv.env.update(
        T3_MCP_URL="https://t3-session.example.invalid/mcp",
        T3_MCP_BEARER_TOKEN="-".join(("bearer", "synthetic", "session", "0987654321")),
    )
    henv.write_global_config(
        _CONFIG_V1
        + f"""
[defaults]
model = "public-fast"

[model_templates.fast]
remote_id = "{_PUBLIC_REMOTE}"

[providers.public_default]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "{_PUBLIC_URL}"
visibility = "public"

[models.public-fast]
template = "fast"
provider = "public_default"
visibility = "public"

[plugins.public-tools]
host = "codex"
native_ref = "{_PUBLIC_PLUGIN}"
visibility = "public"
enabled_by_default = true

[plugins.public-extra]
host = "codex"
native_ref = "{_TOGGLE_PLUGIN}"
visibility = "public"
enabled_by_default = true

[profiles.public]
host = "codex"
shim_name = "codex-public"
default_model = "public-fast"
instance_id = "public"
plugins_disable = ["public-extra"]
"""
    )
    pi_public = henv.root / "pi-public-agent"
    codex_corp = henv.root / "codex-corp-home"
    for directory in (pi_public, codex_corp):
        directory.mkdir(mode=0o700)
    _write_pi_models(pi_public)
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[hosts.pi]
agent_dir = {json.dumps(str(pi_public))}

[hosts.codex]
codex_home = {json.dumps(str(henv.codex_home))}

[hosts.codex.public]
codex_home = {json.dumps(str(henv.codex_public_home))}

[hosts.codex.instances.corp]
root_dir = {json.dumps(str(codex_corp))}
visibility = "granted-projects"

[providers.corp]
protocol = "openai-compatible"
auth_kind = "api-key"
base_url = "{_CORP_URL}"
allowed_origins = ["{_CORP_ORIGIN}"]
env_var = "CORP_API_KEY"
visibility = "granted-projects"

[providers.opt-in]
protocol = "openai-compatible"
auth_kind = "api-key"
base_url = "https://opt-in.example.invalid/v1"
env_var = "OPT_IN_API_KEY"
visibility = "project-opt-in"

[mcp_env.corp-mcp]
env_var = "CORP_MCP_TOKEN"
visibility = "granted-projects"

[mcp_env.opt-in-mcp]
env_var = "OPT_IN_MCP_TOKEN"
visibility = "project-opt-in"

[models.corp-fast]
remote_id = "{_CORP_REMOTE}"
provider = "corp"
visibility = "granted-projects"

[models.corp-next]
remote_id = "corp-next-v3"
provider = "corp"
visibility = "granted-projects"

[models.opt-in-fast]
remote_id = "opt-in-v3"
provider = "opt-in"
visibility = "project-opt-in"

[plugins.corp-tools]
host = "codex"
native_ref = "{_CORP_PLUGIN}"
visibility = "granted-projects"

[plugins.clone-tools]
host = "codex"
native_ref = "{_CLONE_PLUGIN}"
visibility = "project-opt-in"

[profiles.pi-corp]
host = "pi"
shim_name = "pi-corp"
default_model = "corp-fast"

[profiles.corp]
host = "codex"
shim_name = "codex-corp"
default_model = "corp-fast"
instance_id = "corp"
plugins_enable = ["corp-tools"]
plugins_disable = ["public-extra"]

[profiles.opt-in]
host = "codex"
shim_name = "codex-opt-in"
default_model = "opt-in-fast"
"""
    )
    return henv


def _append_host_toml(henv: HermeticEnv, text: str) -> None:
    with (henv.sheba_config_dir / "host.toml").open("a", encoding="utf-8") as config:
        config.write(text)


@pytest.fixture
def pi_package_catalog(launch_catalog: HermeticEnv) -> HermeticEnv:
    henv = launch_catalog
    _append_host_toml(
        henv,
        f"""
[providers.public_default]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "PI_FIXTURE_API_KEY"
base_url = "{_PUBLIC_URL}"
visibility = "public"
"""
        + _shim_profile("pi-package", "pi-package"),
    )
    models_path = henv.root / "pi-public-agent" / "models.json"
    catalog = json.loads(models_path.read_bytes())
    catalog["providers"]["public_default"].update(
        api="openai-completions", apiKey="${PI_FIXTURE_API_KEY}", models=[{"id": _PUBLIC_REMOTE}]
    )
    models_path.write_text(json.dumps(catalog), encoding="utf-8")
    return henv


def _codex_provider_registration(provider: str, base_url: str) -> str:
    return f'\n[model_providers.{provider}]\nname = "Fixture provider"\nbase_url = "{base_url}"\n'


def _grant_clone(henv: HermeticEnv, clone: Path, *scopes: str) -> str:
    # Seed a valid grant for the real Git identity independently of the grant CLI.
    common_dir = (clone / ".git").resolve()
    info = common_dir.stat()
    clone_id = hashlib.sha256(os.fsencode(clone)).hexdigest()[:32]
    clone_id_file = common_dir / "sheba-clone-id"
    clone_id_file.write_text(f"{clone_id}\n", encoding="utf-8")
    clone_id_file.chmod(0o600)
    identity = f"""common_dir_realpath = {json.dumps(str(common_dir))}
common_dir_dev = {info.st_dev}
common_dir_ino = {info.st_ino}
"""
    _append_host_toml(
        henv,
        f"""
[clone_identities."{clone_id}"]
{identity}
[grants."{clone_id}"]
{identity}granted_at = "2026-12-01T00:00:00Z"
scopes = {json.dumps(scopes or ("*",))}
""",
    )
    return clone_id


def _write_mixed_case_pi_provider(
    henv: HermeticEnv, visibility: str, settings: dict, *, endpoint: str | None = None
) -> None:
    lock = (
        'base_url = "https://acme.example.invalid/v1"\n'
        'allowed_origins = ["https://acme.example.invalid"]\n'
        if endpoint is not None
        else ""
    )
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.acme]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "{visibility}"
{lock}
[models.acme-model]
provider = "acme"
remote_id = "fixture-model"
visibility = "{visibility}"
"""
    )
    henv.env["ACME_FIXTURE_KEY"] = "synthetic"
    (henv.pi_agent_dir / "settings.json").write_text(json.dumps(settings))
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps(
            {
                "providers": {
                    "Acme": {
                        "baseUrl": endpoint or "https://acme.example.invalid/v1",
                        "api": "openai-completions",
                        "apiKey": "$ACME_FIXTURE_KEY",
                        "models": [{"id": "fixture-model"}],
                    }
                }
            }
        )
    )


@pytest.mark.parametrize("visibility", ["granted-projects", "project-opt-in"])
@pytest.mark.parametrize("scoped", [True, False], ids=["scoped", "fallback"])
def test_pi_mixed_case_native_candidate_requires_authorization(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pinned_pi_host: FakeHost,
    visibility: str,
    scoped: bool,
) -> None:
    henv = isolated_cli
    sheba = henv.root / "tools" / "sheba"
    launch_args = ("_launch", "--host", "pi", "--", "--print")
    settings = {"enabledModels": ["Acme/fixture-model"]} if scoped else {}
    _write_mixed_case_pi_provider(henv, visibility, settings)

    result = _run(sheba, henv, *launch_args, cwd=clone_a)
    _assert_no_handoff(henv, pinned_pi_host, result, ExitCode.CONFLICT_OR_DENIED)
    assert _launch_error(henv, "pi", clone_a, ("--print",)).code == "native_default_denied"

    if visibility == "granted-projects":
        _grant_clone(henv, clone_a)
    else:
        (clone_a / "sheba.toml").write_text('schema_version = 1\ndefault_model = "acme-model"\n')
    _assert_handoff(henv, pinned_pi_host, _run(sheba, henv, *launch_args, cwd=clone_a))


@pytest.mark.parametrize("visibility", ["public", "granted-projects"])
@pytest.mark.parametrize("allowed", [True, False], ids=["allowed-origin", "disallowed-origin"])
def test_pi_mixed_case_native_provider_endpoint_lock(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pinned_pi_host: FakeHost,
    visibility: str,
    allowed: bool,
) -> None:
    henv = isolated_cli
    sheba = henv.root / "tools" / "sheba"
    launch_args = ("_launch", "--host", "pi", "--", "--print")
    host = "acme" if allowed else "other"
    _write_mixed_case_pi_provider(
        henv,
        visibility,
        {"defaultProvider": "Acme", "defaultModel": "fixture-model"},
        endpoint=f"https://{host}.example.invalid/v1",
    )
    if visibility == "granted-projects":
        _grant_clone(henv, clone_a)
    result = _run(sheba, henv, *launch_args, cwd=clone_a)
    if allowed:
        _assert_handoff(henv, pinned_pi_host, result)
    else:
        _assert_no_handoff(henv, pinned_pi_host, result, ExitCode.INVALID_INPUT_OR_SECURITY)
        assert _launch_error(henv, "pi", clone_a, ("--print",)).code == "endpoint_lock_violation"


def test_generated_shims_quote_the_sheba_path_and_omit_credentials_and_urls(
    launch_catalog: HermeticEnv, pi_host: FakeHost
) -> None:
    henv = launch_catalog
    sheba = _install_sheba(henv, henv.root / "Sheba's install")
    henv.env["PATH"] = os.pathsep.join((str(sheba.parent), henv.env["PATH"]))
    report = _report(_run(sheba, henv, "export-bin", "--json"))
    records = _manifest(henv)["directories"][str(henv.sheba_bin_dir)]
    assert set(records) == {entry["name"] for entry in report["entries"]}
    assert {"sheba-pi", "sheba-codex", "pi-corp", "codex-corp"} <= records.keys()
    for entry in report["entries"]:
        path = Path(entry["path"])
        assert path == henv.sheba_bin_dir / entry["name"]
        assert stat.S_IMODE(path.stat().st_mode) == 0o700
        content = path.read_bytes()
        script = content.decode()
        assert script.startswith("#!/bin/sh\n")
        assert _MARKER in script.splitlines()
        assert any(
            line.startswith(f"exec {shlex.quote(str(sheba))} _launch ")
            for line in script.splitlines()
        )
        assert "://" not in script
        for name in (*_PRIVATE_ENV_VARS, *_T3_ENV_VARS):
            assert henv.env[name] not in script
        assert records[entry["name"]] == {
            "name": entry["name"],
            "host": entry["host"],
            "profile": entry["profile"],
            "sha256": hashlib.sha256(content).hexdigest(),
            "sheba_bin": str(sheba),
        }

    probe = _run_shim(henv, "sheba-pi", henv.root, "--version")
    _assert_exit(probe, 0)
    assert probe.stdout == f"{pi_host.version}\n".encode()
    assert _exec_log(henv).is_file()


@pytest.mark.parametrize(
    "options",
    [
        pytest.param(("--host", "--profile=foo", "bar"), id="host-before-profile"),
        pytest.param(("--host", "--profile=foo bar"), id="host-before-profile-with-space"),
        pytest.param(("--host", "--shim-dir=/tmp/x"), id="host-before-shim-dir"),
        pytest.param(
            ("--host", "pi", "--profile", "--shim-dir=/tmp/x y"),
            id="profile-before-shim-dir-with-space",
        ),
    ],
)
def test_launch_rejects_option_in_place_of_shim_option_value(
    isolated_cli: HermeticEnv, options: tuple[str, ...]
) -> None:
    henv = isolated_cli
    result = run_sheba_subprocess(["_launch", *options, "--"], henv.env, cwd=henv.root)

    _assert_exit(result, 2)
    assert "invalid command line arguments" in result.stderr
    assert not result.stdout


@pytest.mark.parametrize("host", ["pi", "codex"])
@pytest.mark.parametrize("secondary", [False, True], ids=["default-bin-dir", "secondary-bin-dir"])
def test_launch_rejects_first_path_match_in_every_manifest_directory(
    isolated_cli: HermeticEnv, host: str, secondary: bool
) -> None:
    henv = isolated_cli
    _assert_exit(_export(henv), 0)
    bin_dir = henv.sheba_bin_dir
    if secondary:
        bin_dir = henv.root / "secondary-bin"
        _assert_exit(_export(henv, "--bin-dir", str(bin_dir)), 0)
        assert {str(henv.sheba_bin_dir), str(bin_dir)} <= _manifest(henv)["directories"].keys()

    # Leave the manifest entry intact but remove the marker to require a directory/identity check.
    loop_capture = henv.root / "loop-capture.json"
    shim = make_fake_host_binary(bin_dir, f"sheba-{host}", loop_capture)
    first = henv.root / "first-on-path"
    first.mkdir()
    (first / host).symlink_to(shim)
    fallback = _fake_host(henv, host, "native fallback 1.0.0")
    henv.env["PATH"] = os.pathsep.join((str(first), henv.env["PATH"]))

    _assert_exit(_launch(henv, host, "--version"), 2)
    assert not loop_capture.exists()
    assert not fallback.capture.exists()


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="requires non-root POSIX I/O")
@pytest.mark.parametrize("mode", [0o400, 0o000], ids=["0400", "0000"])
def test_launch_denies_unsearchable_recorded_shim_directory(
    isolated_cli: HermeticEnv, pi_host: FakeHost, mode: int
) -> None:
    henv = isolated_cli
    _assert_exit(_export(henv), ExitCode.SUCCESS)
    bin_dir = henv.sheba_bin_dir
    assert "sheba-pi" in _manifest(henv)["directories"][str(bin_dir)]

    try:
        bin_dir.chmod(mode)
        denied = _launch(henv, "pi", "--version")
    finally:
        bin_dir.chmod(0o700)

    _assert_exit(denied, ExitCode.CONFLICT_OR_DENIED)
    assert "unreadable recorded shim directory" in denied.stderr
    assert not pi_host.capture.exists()


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="requires non-root POSIX I/O")
@pytest.mark.parametrize("mode", [0o400, 0o600, 0o000], ids=["0400", "0600", "0000"])
def test_launch_denies_unsearchable_secondary_recorded_shim_directory(
    isolated_cli: HermeticEnv, pi_host: FakeHost, mode: int
) -> None:
    henv = isolated_cli
    other = henv.root / "other"
    _assert_exit(_export(henv), ExitCode.SUCCESS)
    _assert_exit(_export(henv, "--bin-dir", str(other)), ExitCode.SUCCESS)
    assert stat.S_IMODE(henv.sheba_bin_dir.stat().st_mode) == 0o700
    assert {str(henv.sheba_bin_dir), str(other)} <= _manifest(henv)["directories"].keys()

    try:
        other.chmod(mode)
        denied = _launch(henv, "pi", "--version")
    finally:
        other.chmod(0o700)

    _assert_exit(denied, ExitCode.CONFLICT_OR_DENIED)
    assert "unreadable recorded shim directory" in denied.stderr
    assert not pi_host.capture.exists()

    launched = _launch(henv, "pi", "--version")
    _assert_exit(launched, ExitCode.SUCCESS)
    assert launched.stdout == f"{pi_host.version}\n"


@pytest.mark.parametrize("ancestor", [False, True], ids=["directory", "ancestor"])
def test_launch_rejects_symlink_loop_in_secondary_shim_directory(
    isolated_cli: HermeticEnv, pi_host: FakeHost, ancestor: bool
) -> None:
    henv = isolated_cli
    loop_path = henv.root / ("parent" if ancestor else "secondary")
    secondary = loop_path / "bin" if ancestor else loop_path
    _assert_exit(_export(henv), ExitCode.SUCCESS)
    _assert_exit(_export(henv, "--bin-dir", str(secondary)), ExitCode.SUCCESS)
    assert {str(henv.sheba_bin_dir), str(secondary)} <= _manifest(henv)["directories"].keys()

    saved = loop_path.rename(loop_path.with_name("saved-secondary"))
    loop_path.symlink_to(loop_path.name, target_is_directory=True)
    try:
        denied = _run_shim(henv, "sheba-pi", henv.root, "--version")
        _assert_exit(denied, ExitCode.CONFLICT_OR_DENIED)
        error = _launch_error(henv, "pi", henv.root, ("--version",))
        assert error.code == "unverifiable_shim_identity"
        assert not pi_host.capture.exists()
    finally:
        loop_path.unlink()
        saved.rename(loop_path)

    launched = _run_shim(henv, "sheba-pi", henv.root, "--version")
    _assert_exit(launched, ExitCode.SUCCESS)
    assert launched.stdout == f"{pi_host.version}\n".encode()


def test_launch_rejects_symlink_loop_in_active_shim_directory(
    isolated_cli: HermeticEnv, pi_host: FakeHost
) -> None:
    henv = isolated_cli
    bin_dir = henv.sheba_bin_dir
    _assert_exit(_export(henv), ExitCode.SUCCESS)
    assert "sheba-pi" in _manifest(henv)["directories"][str(bin_dir)]

    saved = bin_dir.rename(bin_dir.with_name("saved-bin"))
    bin_dir.symlink_to(bin_dir.name, target_is_directory=True)
    try:
        denied = _launch(henv, "pi", "--version")
        _assert_exit(denied, ExitCode.CONFLICT_OR_DENIED)
        error = _launch_error(henv, "pi", henv.root, ("--version",))
        assert error.code == "unverifiable_shim_identity"
        assert not pi_host.capture.exists()
    finally:
        bin_dir.unlink()
        saved.rename(bin_dir)

    launched = _launch(henv, "pi", "--version")
    _assert_exit(launched, ExitCode.SUCCESS)
    assert launched.stdout == f"{pi_host.version}\n"


def test_launch_reports_io_error_inspecting_recorded_shim_inode(
    isolated_cli: HermeticEnv, pi_host: FakeHost, monkeypatch: pytest.MonkeyPatch
) -> None:
    henv = isolated_cli
    _assert_exit(_export(henv), ExitCode.SUCCESS)
    target = str(henv.sheba_bin_dir / "sheba-pi")
    stat_path = os.stat
    failures = 0

    def fail_shim_stat(path: str | bytes | Path | int, **kwargs: Any) -> os.stat_result:
        nonlocal failures
        if not isinstance(path, int) and os.fsdecode(path) == target:
            failures += 1
            raise OSError(errno.EIO, "injected recorded shim stat failure")
        return stat_path(path, **kwargs)

    monkeypatch.chdir(henv.root)
    with (
        patch.dict(os.environ, henv.env, clear=True),
        patch.object(cli, "_print_error", wraps=cli._print_error) as report_error,
        patch.object(shims, "_exec_host", side_effect=AssertionError("unexpected native handoff")),
        monkeypatch.context() as fault,
    ):
        fault.setattr(os, "stat", fail_shim_stat)
        status = main(["_launch", "--host", "pi", "--", "--version"])

    assert status == ExitCode.IO_OR_CORRUPT_STATE
    assert failures == 1
    assert isinstance(report_error.call_args.args[0], StateIOError)
    assert not pi_host.capture.exists()


@pytest.mark.parametrize("guard", ["depth", "marker", "inode"])
def test_launch_rejects_depth_limit_marker_and_hardlinked_shims(
    isolated_cli: HermeticEnv, pi_host: FakeHost, guard: str
) -> None:
    henv = isolated_cli
    _assert_exit(_launch(henv, "pi", "--version"), 0)
    pi_host.capture.unlink()
    loop_capture = henv.root / "loop-capture.json"
    if guard == "depth":
        henv.env["SHEBA_SHIM_DEPTH"] = "2"
    else:
        first = henv.root / "first-on-path"
        first.mkdir()
        if guard == "marker":
            candidate = make_fake_host_binary(first, "pi", loop_capture)
            script = candidate.read_text(encoding="utf-8")
            candidate.write_text(script.replace("\n", f"\n{_MARKER}\n", 1), encoding="utf-8")
        else:
            _assert_exit(_export(henv), 0)
            shim = make_fake_host_binary(henv.sheba_bin_dir, "sheba-pi", loop_capture)
            # Different realpaths and no marker. The two executables share an inode.
            (first / "pi").hardlink_to(shim)
        henv.env["PATH"] = os.pathsep.join((str(first), henv.env["PATH"]))

    _assert_exit(_launch(henv, "pi", "--version"), 2)
    assert not pi_host.capture.exists()
    assert not loop_capture.exists()


@pytest.mark.parametrize("host", ["pi", "codex"])
@pytest.mark.parametrize("args", [("--version",), ("fixture prompt",)], ids=["probe", "launch"])
@pytest.mark.parametrize("configured", [False, True], ids=["no-path-match", "missing-configured"])
def test_launch_reports_missing_native_host_as_exit_five(
    isolated_cli: HermeticEnv, host: str, args: tuple[str, ...], configured: bool
) -> None:
    henv = isolated_cli
    if configured:
        _fake_host(henv, host, "native fallback 1.0.0")
        henv.write_host_toml(
            _CONFIG_V1 + f"\n[hosts.{host}]\nbinary = {json.dumps(str(henv.root / 'missing'))}\n"
        )
    _assert_exit(_launch(henv, host, *args), ExitCode.HOST_UNAVAILABLE)
    assert not (henv.root / f"{host}-capture.json").exists()


def test_launch_finds_pi_in_working_directory_with_empty_path(isolated_cli: HermeticEnv) -> None:
    henv = isolated_cli
    cwd = henv.root / "working directory"
    capture = henv.root / "pi-capture.json"
    version = "pi 1.10.0"
    binary = make_fake_host_binary(cwd, "pi", capture, version_text=version)
    henv.env["PATH"] = ""

    launched = _launch(henv, "pi", "--version", cwd=cwd)

    _assert_exit(launched, ExitCode.SUCCESS)
    assert launched.stdout == f"{version}\n"
    assert json.loads(capture.read_bytes())["argv"] == [str(binary), "--version"]


def test_launch_pi_falls_back_after_missing_node_interpreter(isolated_cli: HermeticEnv) -> None:
    henv = isolated_cli
    first = henv.root / "first"
    second = henv.root / "second"
    first.mkdir()
    second.mkdir()
    for executable, script in (
        (first / "pi", "#!/usr/bin/env node\n"),
        (first / "node", "#!/no/such/audit-interpreter\n"),
        (second / "node", "#!/bin/sh\necho fixture-reached\n"),
    ):
        executable.write_text(script, encoding="utf-8")
        executable.chmod(0o700)
    henv.env["PATH"] = f"{first}:{second}:/usr/bin:/bin"

    launched = _launch(henv, "pi", "--version")

    _assert_exit(launched, ExitCode.SUCCESS)
    assert launched.stdout == "fixture-reached\n"


def test_launch_finds_codex_on_relative_path_from_worktree_with_colon(
    isolated_cli: HermeticEnv, clone_a: Path
) -> None:
    henv = isolated_cli
    cwd = clone_a.rename(henv.root / "work:tree")
    capture = henv.root / "codex-capture.json"
    binary = make_fake_host_binary(cwd / "tools", "codex", capture, version_text=_PINNED_CODEX)
    henv.env["PATH"] = "tools:/usr/bin:/bin"

    result = _launch(henv, "codex", "--version", cwd=cwd)

    _assert_exit(result, ExitCode.SUCCESS)
    assert result.stdout == f"{_PINNED_CODEX}\n"
    assert json.loads(capture.read_bytes())["argv"] == [str(binary), "--version"]


@pytest.mark.parametrize("filename", ["settings.json", "models.json", "models-store.json"])
def test_pi_launch_reports_agent_file_read_io_error(
    isolated_cli: HermeticEnv,
    pinned_pi_host: FakeHost,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    filename: str,
) -> None:
    henv = isolated_cli
    for name, content in (
        ("settings.json", "{}"),
        ("models.json", '{"providers":{}}'),
        ("models-store.json", "{}"),
    ):
        (henv.pi_agent_dir / name).write_text(content, encoding="utf-8")

    args = ("--no-extensions", "--version")
    _assert_exit(_launch(henv, "pi", *args), ExitCode.SUCCESS)
    assert _capture(pinned_pi_host)["argv"][1:] == list(args)

    target_info = (henv.pi_agent_dir / filename).stat()
    read = os.read
    failures = 0

    def read_with_fault(fd: int, size: int) -> bytes:
        nonlocal failures
        if os.path.samestat(os.fstat(fd), target_info):
            failures += 1
            raise OSError(errno.EIO, "injected Pi agent file read failure")
        return read(fd, size)

    monkeypatch.chdir(henv.root)
    with (
        monkeypatch.context() as fault,
        patch.dict(os.environ, henv.env, clear=True),
        patch.object(shims, "_exec_host") as handoff,
    ):
        fault.setattr(os, "read", read_with_fault)
        status = main(["_launch", "--host", "pi", "--", *args])

    captured = capsys.readouterr()
    assert status == ExitCode.IO_OR_CORRUPT_STATE, captured
    assert failures == 1
    assert not captured.out
    handoff.assert_not_called()


def test_codex_standalone_reports_native_home_open_io_error(
    isolated_cli: HermeticEnv,
    codex_host: FakeHost,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from sheba.hosts import codex

    henv = isolated_cli
    monkeypatch.chdir(henv.root)
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(henv.root / "system-codex"))
    native_home = henv.codex_home
    parent_info = native_home.parent.stat()
    open_file = os.open
    failures = 0

    def open_with_fault(
        path: str | bytes | Path, flags: int, mode: int = 0o777, *, dir_fd: int | None = None
    ) -> int:
        nonlocal failures
        if (
            dir_fd is not None
            and flags & os.O_DIRECTORY
            and os.fsdecode(path) == native_home.name
            and os.path.samestat(os.fstat(dir_fd), parent_info)
        ):
            failures += 1
            raise OSError(errno.EIO, "injected Codex home open failure")
        return open_file(path, flags, mode, dir_fd=dir_fd)

    args = ["_launch", "--host", "codex", "--", "--no-daemon", "--help"]
    with patch.dict(os.environ, henv.env, clear=True), patch.object(shims, "_exec_host") as handoff:
        assert main(args) == ExitCode.SUCCESS, capsys.readouterr()
        handoff.assert_called_once()
        argv, env, _ = handoff.call_args.args
        assert argv == [str(codex_host.binary), "--no-daemon", "--help"]
        assert env["CODEX_HOME"] == str(native_home)
        handoff.reset_mock()

        with monkeypatch.context() as fault:
            fault.setattr(os, "open", open_with_fault)
            status = main(args)

    captured = capsys.readouterr()
    assert status == ExitCode.IO_OR_CORRUPT_STATE, captured
    assert failures == 1
    assert not captured.out
    handoff.assert_not_called()


@pytest.mark.parametrize("host", ["pi", "codex"])
@pytest.mark.parametrize("args", [("--version",), ("fixture prompt",)], ids=["probe", "launch"])
@pytest.mark.parametrize("operation", ["read", "lstat"])
@pytest.mark.parametrize(
    ("fault_errno", "exit_code"),
    [
        pytest.param(errno.EIO, ExitCode.IO_OR_CORRUPT_STATE, id="eio"),
        pytest.param(errno.EACCES, ExitCode.HOST_UNAVAILABLE, id="eacces"),
    ],
)
def test_launch_classifies_native_binary_inspection_error(
    isolated_cli: HermeticEnv,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    host: str,
    args: tuple[str, ...],
    operation: str,
    fault_errno: int,
    exit_code: ExitCode,
) -> None:
    henv = isolated_cli
    fake = _fake_host(henv, host, _PINNED_CODEX if host == "codex" else "pi 1.10.0")
    binary_info = fake.binary.stat()
    read = os.read
    lstat = os.lstat
    failures = 0

    def read_with_fault(fd: int, size: int) -> bytes:
        nonlocal failures
        if size == 4096 and os.path.samestat(os.fstat(fd), binary_info):
            failures += 1
            raise OSError(fault_errno, "injected executable header read failure")
        return read(fd, size)

    def lstat_with_fault(path: str | Path, *, dir_fd: int | None = None) -> os.stat_result:
        nonlocal failures
        if os.fsdecode(path) == str(fake.binary):
            failures += 1
            raise OSError(fault_errno, "injected executable lstat failure")
        return lstat(path, dir_fd=dir_fd)

    monkeypatch.chdir(henv.root)
    with (
        monkeypatch.context() as fault,
        patch.dict(os.environ, henv.env, clear=True),
        patch.object(shims, "_exec_host") as handoff,
    ):
        fault.setattr(os, operation, read_with_fault if operation == "read" else lstat_with_fault)
        status = main(["_launch", "--host", host, "--", *args])
    captured = capsys.readouterr()

    assert status == exit_code, captured
    assert failures == 1
    assert not captured.out
    assert "injected executable" not in captured.err
    assert str(fake.binary) not in captured.err
    handoff.assert_not_called()
    assert not fake.capture.exists()


@pytest.mark.parametrize("host", ["pi", "codex"])
@pytest.mark.parametrize(
    ("operation", "fault_errno", "unavailable_code"),
    [
        pytest.param("stat", errno.EIO, None, id="stat-eio"),
        pytest.param("stat", errno.ENOENT, "missing_host_binary", id="stat-enoent"),
        pytest.param("stat", errno.EACCES, "missing_host_binary", id="stat-eacces"),
        pytest.param("execve", errno.EIO, None, id="execve-eio"),
        pytest.param("execve", errno.ENOENT, "invalid_host_binary", id="execve-enoent"),
        pytest.param("execve", errno.EACCES, "invalid_host_binary", id="execve-eacces"),
        pytest.param("execve", errno.ENOEXEC, "invalid_host_binary", id="execve-enoexec"),
    ],
)
def test_launch_classifies_executable_stat_and_execve_errors(
    isolated_cli: HermeticEnv,
    monkeypatch: pytest.MonkeyPatch,
    host: str,
    operation: str,
    fault_errno: int,
    unavailable_code: str | None,
) -> None:
    henv = isolated_cli
    fake = _configured_fake_host(henv, host)
    failures = 0

    monkeypatch.chdir(henv.root)
    with (
        patch.dict(os.environ, henv.env, clear=True),
        patch.object(cli, "_print_error", wraps=cli._print_error) as report_error,
        patch.object(os, "execve", side_effect=AssertionError("unexpected native handoff")),
        monkeypatch.context() as fault,
    ):
        original = getattr(os, operation)

        def fail_binary_operation(path: str | bytes | Path | int, *args: Any, **kwargs: Any) -> Any:
            nonlocal failures
            if not isinstance(path, int) and os.fsdecode(path) == str(fake.binary):
                failures += 1
                raise OSError(fault_errno, f"injected executable {operation} failure")
            return original(path, *args, **kwargs)

        fault.setattr(os, operation, fail_binary_operation)
        status = main(["_launch", "--host", host, "--", "--version"])

    assert failures == 1
    assert not fake.capture.exists()
    if unavailable_code is None:
        assert status == ExitCode.IO_OR_CORRUPT_STATE
        assert isinstance(report_error.call_args.args[0], PathError)
    else:
        assert status == ExitCode.HOST_UNAVAILABLE
        assert report_error.call_args.args[0].code == unavailable_code


@pytest.mark.skipif(not hasattr(errno, "ELIBBAD"), reason="ELIBBAD is unavailable")
@pytest.mark.parametrize(
    "arg", ["--version", "--help", "fixture prompt"], ids=["version", "help", "launch"]
)
@pytest.mark.parametrize(
    "kernel_error",
    [
        pytest.param(False, id="injected"),
        pytest.param(
            True,
            id="kernel",
            marks=pytest.mark.skipif(sys.platform != "linux", reason="Linux ELF PT_INTERP check"),
        ),
    ],
)
def test_pi_launch_classifies_elibbad(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch, arg: str, kernel_error: bool
) -> None:
    henv = isolated_cli
    pi = _configured_fake_host(henv, "pi")
    handoff = nullcontext()
    if kernel_error:
        loader = henv.root / "loader"
        # A short loader would fail the kernel's ELF header read before magic validation.
        loader.write_bytes(b"#!/bin/sh\n#" + b"-" * 64 + b"\nexit 0\n")
        loader.chmod(0o755)
        pi.binary.write_bytes(_linux_elf(interpreter=loader))
        with pytest.raises(OSError) as denied:
            _run(pi.binary, henv, arg)
        assert denied.value.errno == errno.ELIBBAD
    else:
        handoff = patch.object(
            os, "execve", side_effect=OSError(errno.ELIBBAD, os.strerror(errno.ELIBBAD))
        )

    monkeypatch.chdir(henv.root)
    with (
        patch.dict(os.environ, henv.env, clear=True),
        patch.object(cli, "_print_error", wraps=cli._print_error) as report_error,
        handoff as execve,
    ):
        status = main(["_launch", "--host", "pi", "--", arg])

    assert status == ExitCode.HOST_UNAVAILABLE
    assert report_error.call_args.args[0].code == "invalid_host_binary"
    if execve is not None:
        execve.assert_called_once()
        assert execve.call_args.args[0] == str(pi.binary)
    assert not pi.capture.exists()


@pytest.mark.skipif(
    sys.platform != "linux" or not hasattr(errno, "ELIBBAD"), reason="Linux ELF PT_INTERP check"
)
@pytest.mark.parametrize(
    "args", [(), ("app-server",), ("--version",)], ids=["bare", "app", "version"]
)
def test_codex_launch_classifies_unpinned_elf_elibbad(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch, args: tuple[str, ...]
) -> None:
    henv = isolated_cli
    loader = henv.root / "loader"
    # The script must be long enough for the kernel's ELF header read.
    loader.write_bytes(b"#!/bin/sh\n#" + b"-" * 64 + b"\nexit 0\n")
    loader.chmod(0o755)
    binary = henv.root / "tools" / "codex"
    binary.write_bytes(_linux_elf(interpreter=loader))
    binary.chmod(0o700)
    henv.write_host_toml(
        _CONFIG_V1
        + f"\n[hosts.codex]\nbinary = {json.dumps(str(binary))}\n"
        + f"\n[hosts.codex.public]\ncodex_home = {json.dumps(str(henv.codex_public_home))}\n"
    )
    assert not binary.with_name("codex-package.json").exists()
    assert not binary.with_name("package.json").exists()
    with pytest.raises(OSError) as denied:
        _run(binary, henv, "--version")
    assert denied.value.errno == errno.ELIBBAD

    monkeypatch.chdir(henv.root)
    with (
        patch.dict(os.environ, henv.env, clear=True),
        patch.object(cli, "_print_error", wraps=cli._print_error) as report_error,
        patch.object(shims, "_exec_host", wraps=shims._exec_host) as handoff,
    ):
        status = main(["_launch", "--host", "codex", "--", *args])

    assert status == ExitCode.HOST_UNAVAILABLE
    assert report_error.call_args.args[0].code == "invalid_host_binary"
    if args == ("--version",):
        handoff.assert_called_once()
    else:
        handoff.assert_not_called()


@pytest.mark.parametrize("host", ["pi", "codex"])
@pytest.mark.parametrize(
    "fault_errno",
    [pytest.param(errno.EIO, id="eio"), pytest.param(errno.EACCES, id="eacces")],
)
def test_launch_classifies_executable_access_error(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch, host: str, fault_errno: int
) -> None:
    henv = isolated_cli
    fake = _configured_fake_host(henv, host)
    args = ["_launch", "--host", host, "--", "--version"]

    def fail_access(_path: bytes, _mode: int) -> int:
        set_errno(fault_errno)
        return -1

    access = Mock(side_effect=fail_access)
    monkeypatch.chdir(henv.root)
    with (
        patch.dict(os.environ, henv.env, clear=True),
        patch.object(cli, "_print_error", wraps=cli._print_error) as report_error,
        patch.object(_safe_path, "_load_libc_access", return_value=access),
        patch.object(os, "execve", side_effect=AssertionError("unexpected native handoff")),
    ):
        status = main(args)

    access.assert_called_once_with(os.fsencode(fake.binary), os.X_OK)
    assert not fake.capture.exists()
    if fault_errno == errno.EACCES:
        assert status == ExitCode.HOST_UNAVAILABLE
        assert report_error.call_args.args[0].code == "missing_host_binary"
        return

    assert status == ExitCode.IO_OR_CORRUPT_STATE
    assert isinstance(report_error.call_args.args[0], PathError)
    if (strace := shutil.which("strace")) is None:
        return

    trace = henv.root / "access.strace"
    calls = "access,faccessat,faccessat2"
    result = subprocess.run(
        [
            strace,
            "-s",
            "4096",
            "-e",
            f"trace={calls}",
            "-e",
            f"inject={calls}:error=EIO",
            "-o",
            str(trace),
            "--",
            str(henv.root / "tools" / "sheba"),
            *args,
        ],
        cwd=henv.root,
        env=henv.env,
        capture_output=True,
        check=False,
        timeout=20,
    )
    _assert_no_handoff(henv, fake, result, ExitCode.IO_OR_CORRUPT_STATE)
    assert not fake.capture.exists()
    assert any(
        f"{json.dumps(str(fake.binary))}, X_OK" in line and "EIO" in line and "(INJECTED)" in line
        for line in trace.read_text(encoding="utf-8").splitlines()
    )


@pytest.mark.parametrize(
    ("host", "option", "operation"),
    [
        pytest.param("pi", None, "chdir", id="exec-chdir"),
        pytest.param("pi", None, "realpath", id="initial-realpath"),
        pytest.param("pi", None, "stat", id="initial-stat"),
        pytest.param("pi", "--cwd", "realpath", id="pi-cwd-realpath"),
        pytest.param("pi", "--cwd", "stat", id="pi-cwd-stat"),
        pytest.param("pi", "--cwd", None, id="pi-cwd-missing"),
        pytest.param("codex", "-C", "realpath", id="codex-short-cd-realpath"),
        pytest.param("codex", "-C", "stat", id="codex-short-cd-stat"),
        pytest.param("codex", "-C", None, id="codex-short-cd-missing"),
        pytest.param("codex", "--cd", "realpath", id="codex-cd-realpath"),
        pytest.param("codex", "--cd", "stat", id="codex-cd-stat"),
        pytest.param("codex", "--cd", None, id="codex-cd-missing"),
    ],
)
def test_launch_classifies_cwd_errors(
    isolated_cli: HermeticEnv,
    monkeypatch: pytest.MonkeyPatch,
    host: str,
    option: str | None,
    operation: str | None,
) -> None:
    henv = isolated_cli
    fake = _configured_fake_host(henv, host)
    directory = henv.root / "launch-cwd"
    if operation is not None:
        directory.mkdir()
    args = [] if option is None else [option, str(directory)]
    failures = 0
    monkeypatch.chdir(directory if option is None else henv.root)
    with (
        monkeypatch.context() as fault,
        patch.dict(os.environ, henv.env, clear=True),
        patch.object(cli, "_print_error", wraps=cli._print_error) as report_error,
        patch.object(os, "execve", side_effect=AssertionError("unexpected native handoff")),
    ):
        if operation is not None:
            module = os.path if operation == "realpath" else os
            original = getattr(module, operation)

            def fail_cwd(path: str | bytes | Path | int, *args: Any, **kwargs: Any) -> Any:
                nonlocal failures
                if not isinstance(path, int) and os.fsdecode(path) == str(directory):
                    failures += 1
                    raise OSError(errno.EIO, f"injected cwd {operation} failure")
                return original(path, *args, **kwargs)

            fault.setattr(module, operation, fail_cwd)
        status = main(["_launch", "--host", host, "--", *args, "--version"])

    assert not fake.capture.exists()
    if operation is None:
        assert status == ExitCode.INVALID_INPUT_OR_SECURITY
        assert report_error.call_args.args[0].code == "invalid_cwd"
    else:
        assert failures == 1
        assert status == ExitCode.IO_OR_CORRUPT_STATE
        assert isinstance(report_error.call_args.args[0], PathError)


@pytest.mark.parametrize("host", ["pi", "codex"])
@pytest.mark.parametrize(
    ("failure", "exit_code", "error_code"),
    [
        pytest.param("missing", 5, "missing_host_binary", id="missing-binary"),
        pytest.param("loop", 2, "shim_loop", id="shim-loop"),
    ],
)
def test_launch_checks_binary_before_resolving_project_model(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    host: str,
    failure: str,
    exit_code: int,
    error_code: str,
) -> None:
    henv = isolated_cli
    fake = _fake_host(henv, host, _PINNED_CODEX if host == "codex" else "pi 1.10.0")
    _assert_exit(_export(henv), 0)
    (clone_a / "sheba.toml").write_text(
        _CONFIG_V1 + 'default_model = "unresolved-model"\n', encoding="utf-8"
    )
    unresolved = _launch_error(henv, host, clone_a, ())
    assert unresolved.exit_code == 3
    assert "model" in unresolved.message

    shim = f"sheba-{host}"
    binary = henv.root / "missing-binary" if failure == "missing" else henv.sheba_bin_dir / shim
    henv.write_host_toml(f"[hosts.{host}]\nbinary = {json.dumps(str(binary))}\n")

    result = _run_shim(henv, shim, clone_a)
    _assert_no_handoff(henv, fake, result, exit_code)
    error = _launch_error(henv, host, clone_a, ())
    assert error.code == error_code
    assert error.message.encode() in result.stderr


@pytest.mark.parametrize("host", ["pi", "codex"])
@pytest.mark.parametrize("entry_kind", ["direct", "symlink", "hardlink"])
def test_private_exported_shim_loop_precedes_missing_project_model(
    isolated_cli: HermeticEnv, clone_a: Path, host: str, entry_kind: str
) -> None:
    henv = isolated_cli
    fake = _fake_host(henv, host, _PINNED_CODEX if host == "codex" else "pi 1.10.0")
    name = f"sheba-{host}"
    private_root = henv.root / "private-instance"
    private_root.mkdir(mode=0o700)
    shim_dir = private_root / "bin"
    _assert_exit(_export(henv), 0)
    _assert_exit(_export(henv, "--bin-dir", str(shim_dir)), 0)
    (clone_a / "sheba.toml").write_text(
        _CONFIG_V1 + 'default_model = "unresolved-model"\n', encoding="utf-8"
    )
    unresolved = _run_shim(henv, name, clone_a)
    _assert_no_handoff(henv, fake, unresolved, 3)
    assert b"model" in unresolved.stderr

    shim = shim_dir / name
    binary = shim if entry_kind == "direct" else private_root / host
    if entry_kind == "symlink":
        binary.symlink_to(shim)
    elif entry_kind == "hardlink":
        binary.hardlink_to(shim)
    henv.write_host_toml(
        f"""\
[hosts.{host}]
binary = {json.dumps(str(binary))}

[hosts.{host}.instances.private]
root_dir = {json.dumps(str(private_root))}
visibility = "granted-projects"
"""
    )

    denied = _run_shim(henv, name, clone_a)
    _assert_no_handoff(henv, fake, denied, 2)
    error = _launch_error(henv, host, clone_a, ())
    assert error.code == "shim_loop"
    assert denied.stderr == b"sheba: shim recursion loop detected\n"


@pytest.mark.parametrize("host", ["pi", "codex"])
def test_launch_uses_absolute_machine_binary_independently_of_worktree(
    isolated_cli: HermeticEnv, clone_a: Path, host: str
) -> None:
    henv = isolated_cli
    relative = Path("native") / host
    decoy = henv.root / "decoy-invoked.json"
    make_fake_host_binary(clone_a / relative.parent, host, decoy)
    capture = henv.root / "trusted-host-invoked.json"
    version = "pi 1.10.0" if host == "pi" else _PINNED_CODEX
    binary = make_fake_host_binary(
        henv.root / relative.parent,
        host,
        capture,
        version_text=version,
        extra_stdout=_NATIVE_STDOUT,
    )
    if host == "pi":
        _pin_fake_pi(binary)
    fake = FakeHost(binary, capture, version)
    entry = f"sheba-{host}"
    _assert_exit(_export(henv), 0)

    henv.write_host_toml(f"[hosts.{host}]\nbinary = {json.dumps(str(relative))}\n")
    _assert_no_handoff(henv, fake, _run_shim(henv, entry, clone_a), 2)
    assert not decoy.exists()

    henv.write_host_toml(f"[hosts.{host}]\nbinary = {json.dumps(str(binary))}\n")
    assert _assert_handoff(henv, fake, _run_shim(henv, entry, clone_a))["cwd"] == str(clone_a)
    assert not decoy.exists()


def _assert_no_readable_binary_opens(result: DualAuditResult, *aliases: Path) -> None:
    info = aliases[0].stat()
    identity = (info.st_dev, info.st_ino)
    paths = {str(path) for path in aliases}
    assert result.audit_events
    if result.strace_available:
        assert result.strace_events
    for layer, events in (
        ("Python audit hook", result.audit_events),
        ("strace", result.strace_events),
    ):
        for event in events:
            if event.identity != identity and event.resolved_path not in paths:
                continue
            flags = event.flags
            if isinstance(flags, int):
                non_readable = bool(flags & (os.O_WRONLY | getattr(os, "O_PATH", 0)))
            else:
                non_readable = bool({"O_WRONLY", "O_PATH"}.intersection(flags.split("|")))
            assert non_readable, f"{layer} recorded a readable open of {event.path!r}"


def test_launch_accepts_verified_multiply_linked_native_executable(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost
) -> None:
    henv = isolated_cli
    package = pi_host.binary.with_name("package.json")
    package.write_text(
        json.dumps(
            {
                "name": "@earendil-works/pi-coding-agent",
                "bin": {"pi": f"./{pi_host.binary.name}"},
                "version": "1.10.0",
            }
        ),
        encoding="utf-8",
    )
    pi_host.binary.chmod(0o755)
    alias = henv.root / "cached-pi"
    alias.hardlink_to(pi_host.binary)
    assert alias.stat().st_nlink == 2
    assert package.stat().st_nlink == 1

    result = run_cli_with_dual_audit(
        ["_launch", "--host", "pi", "--"], henv.env, cwd=clone_a, stop_at_binary=pi_host.binary
    )
    _assert_no_readable_binary_opens(result, pi_host.binary, alias)
    assert result.returncode == 0, result.stderr
    assert result.stdout == _NATIVE_STDOUT
    assert _capture(pi_host)["cwd"] == str(clone_a)
    if result.strace_available:
        assert result.strace_handoff


@pytest.mark.parametrize(
    "source", ["unpackaged-binary", "sessions/chat.jsonl", "custom.keychain-db"]
)
def test_launch_rejects_ambiguous_hardlink_before_readable_open(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost, source: str
) -> None:
    henv = isolated_cli
    original = pi_host.binary
    if source != "unpackaged-binary":
        original = henv.root / source
        original.parent.mkdir(exist_ok=True)
        original.write_text("synthetic private data\n", encoding="utf-8")
    original.chmod(0o755)
    candidate = henv.root / "native-pi"
    candidate.hardlink_to(original)
    if os.geteuid() == 0:
        os.chown(candidate, 65534, -1)
    assert candidate.stat().st_nlink == 2 and candidate.stat().st_uid != 0
    henv.write_host_toml(f"[hosts.pi]\nbinary = {json.dumps(str(candidate))}\n")

    result = run_cli_with_dual_audit(
        ["_launch", "--host", "pi", "--"], henv.env, cwd=clone_a, stop_at_binary=candidate
    )
    _assert_no_readable_binary_opens(result, candidate, original)
    assert result.returncode == 4, result.stderr
    assert "multiply-linked host binary cannot be verified safely" in result.stderr
    assert not result.strace_handoff
    assert not pi_host.capture.exists()


def test_launch_rejects_credential_hardlink_before_open(
    isolated_cli: HermeticEnv, clone_a: Path
) -> None:
    henv = isolated_cli
    canaries = create_canary_files(henv)
    alias = henv.root / "native-pi"
    os.link(canaries.pi_auth, alias)
    alias.chmod(0o700)
    henv.write_host_toml(f"[hosts.pi]\nbinary = {json.dumps(str(alias))}\n")

    result = run_cli_with_dual_audit(["_launch", "--host", "pi", "--"], henv.env, cwd=clone_a)
    assert result.audit_events
    _assert_no_canary_opens(result, canaries, forbidden_paths=(alias,))
    assert result.returncode == 4, result.stderr
    assert "aliases protected credential storage" in result.stderr
    assert not any(token in result.stdout + result.stderr for token in canaries.all_tokens)


def test_l2_pi_version_probe_blocks_on_missing_interpreter(tmp_path: Path) -> None:
    binary = tmp_path / "pi"
    binary.write_text("#!/usr/bin/env sheba-nonexistent-node-interp\n", encoding="utf-8")
    binary.chmod(0o700)
    evidence = _HostEvidence("pi")

    with pytest.raises(_EvidenceUnavailable, match=r"\bexit 127\b"):
        _verify_pin(evidence, binary, [], {"PATH": str(tmp_path)}, tmp_path, "1.10.0")

    assert evidence.version is None


def test_l2_pi_version_probe_blocks_on_invalid_utf8(tmp_path: Path) -> None:
    binary = tmp_path / "pi"
    binary.write_text("#!/bin/sh\nprintf '\\377\\n' >&2\nexit 7\n", encoding="utf-8")
    binary.chmod(0o700)
    evidence = _HostEvidence("pi")

    with pytest.raises(_EvidenceUnavailable, match=r"\bexit 7\b"):
        _verify_pin(evidence, binary, [], {"PATH": str(tmp_path)}, tmp_path, "1.10.0")

    assert evidence.version is None


def test_l2_strace_probe_blocks_on_missing_interpreter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary = tmp_path / "strace"
    binary.write_text("#!/no/such/audit-interpreter\n", encoding="utf-8")
    binary.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path))

    with pytest.raises(_EvidenceUnavailable, match="cannot trace native host processes"):
        _trace_prefix(tmp_path / "trace.log", [], {"PATH": str(tmp_path)}, tmp_path)


@pytest.mark.skipif(
    sys.platform != "linux" or not Path("/proc/self/environ").is_file(),
    reason="requires Linux /proc",
)
def test_l2_unshare_probe_blocks_on_missing_interpreter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary = tmp_path / "unshare"
    binary.write_text("#!/no/such/audit-interpreter\n", encoding="utf-8")
    binary.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path))

    with pytest.raises(_EvidenceUnavailable, match="cannot isolate host network"):
        _offline_prefix({"PATH": str(tmp_path)}, tmp_path)


def test_l2_pi_version_probe_records_matching_version(tmp_path: Path) -> None:
    binary = tmp_path / "pi"
    binary.write_text("#!/bin/sh\nprintf 'pi 1.10.0\\n'\n", encoding="utf-8")
    binary.chmod(0o700)
    evidence = _HostEvidence("pi")

    _verify_pin(evidence, binary, [], {"PATH": str(tmp_path)}, tmp_path, "1.10.0")

    assert evidence.version == "1.10.0"


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="requires non-root POSIX I/O")
def test_l2_codex_pin_blocks_on_execute_only_binary(tmp_path: Path) -> None:
    binary = tmp_path / "codex"
    version = "0.179.0"
    binary.write_text(f"#!/bin/sh\nprintf 'codex-cli {version}\\n'\n", encoding="utf-8")
    evidence = _HostEvidence("codex")

    binary.chmod(0o111)
    try:
        with pytest.raises(_EvidenceUnavailable, match="unreadable for SHA-256 verification"):
            _verify_pin(evidence, binary, [], {"PATH": str(tmp_path)}, tmp_path, version)
    finally:
        binary.chmod(0o700)

    assert evidence.version is None
    assert evidence.binary_sha256 is None


@pytest.mark.parametrize("flag", _PROBES)
@pytest.mark.parametrize(
    "host,profile",
    [("pi", "pi-corp"), ("codex", "corp"), ("dsh", "dsh-private"), ("agy", "agy-private")],
)
@pytest.mark.parametrize("broken_project", [False, True], ids=["ungranted", "invalid-project"])
def test_standalone_probes_bypass_project_and_grant_checks_with_minimal_env(
    launch_catalog: HermeticEnv,
    clone_b: Path,
    host: str,
    profile: str,
    flag: str,
    broken_project: bool,
) -> None:
    henv = launch_catalog
    fake = _fake_host(henv, host, f"{host} 0.1.0")
    if broken_project:
        (clone_b / "sheba.toml").write_text("schema_version = [\n", encoding="utf-8")
    result = _launch(henv, host, flag, profile=profile, cwd=clone_b)
    _assert_exit(result, 0)
    expected_stdout = fake.version if flag in {"--version", "-V"} else f"Usage: {host} [OPTIONS]"
    assert result.stdout == expected_stdout + "\n"
    capture = _capture(fake)
    assert capture["argv"][1:] == [flag]
    assert capture["cwd"] == str(clone_b.resolve())
    expected_env = {name: henv.env[name] for name in ("PATH", "HOME", "TERM", "TMPDIR")}
    assert capture["env"] == {**expected_env, "LC_ALL": "C"}


@pytest.mark.parametrize("home_is_set", [False, True], ids=["unset-home", "custom-home"])
@pytest.mark.parametrize(
    "host_args",
    [("--version",), ("--offline", "--version")],
    ids=["standalone", "ordinary"],
)
def test_pi_launch_preserves_home(
    isolated_cli: HermeticEnv, clone_a: Path, home_is_set: bool, host_args: tuple[str, ...]
) -> None:
    henv = isolated_cli
    binary = henv.root / "tools" / "pi"
    native_args = host_args if host_args == ("--version",) else ("--no-mcp", *host_args)
    binary.write_text(
        f"#!{sys.executable}\n"
        "import os, sys\n"
        f"assert sys.argv[1:] == {list(native_args)!r}\n"
        "home = os.environ.get('HOME')\n"
        "print(f'HOME=set:{home}' if home is not None else 'HOME=unset')\n",
        encoding="utf-8",
    )
    binary.chmod(0o700)
    _pin_fake_pi(binary)
    if home_is_set:
        custom_home = henv.root / "custom-home"
        custom_home.mkdir()
        henv.env["HOME"] = str(custom_home)
        expected = f"HOME=set:{custom_home}\n".encode()
    else:
        del henv.env["HOME"]
        expected = b"HOME=unset\n"

    sheba = henv.root / "tools" / "sheba"
    with nullcontext(henv) if home_is_set else synthetic_passwd_home(henv) as child:
        result = _run(sheba, child, "_launch", "--host", "pi", "--", *host_args, cwd=clone_a)

    _assert_exit(result, ExitCode.SUCCESS)
    assert result.stdout == expected


@pytest.mark.parametrize(
    ("host", "mode", "version"),
    [
        pytest.param("pi", "--offline", "pi 1.10.0", id="pi"),
        pytest.param("codex", "--no-daemon", _PINNED_CODEX, id="codex"),
    ],
)
@pytest.mark.parametrize(
    "lc_ctype", ["C", None, "", "en_US.UTF-8"], ids=["C", "unset", "empty", "utf8"]
)
def test_console_script_preserves_lc_ctype_on_ordinary_launch(
    hermetic_env: HermeticEnv, host: str, mode: str, version: str, lc_ctype: str | None
) -> None:
    henv = hermetic_env
    henv.env.update(
        PATH=os.pathsep.join((str(Path(sys.executable).parent), os.defpath)),
        LANG="C",
        TMPDIR=str(henv.root),
    )
    for key in ("LC_ALL", "LC_CTYPE", "PYTHONCOERCECLOCALE"):
        henv.env.pop(key, None)
    if lc_ctype is not None:
        henv.env["LC_CTYPE"] = lc_ctype

    # A shell host observes the handoff without Python's locale coercion.
    binary = henv.root / host
    binary.write_text(
        "#!/bin/sh\n"
        'if [ "$#" -eq 1 ] && [ "$1" = "--version" ]; then\n'
        f"    printf '%s\\n' '{version}'\n"
        "    exit\n"
        "fi\n"
        'printf "%s\\n" "${LC_CTYPE-unset}"\n',
        encoding="utf-8",
    )
    binary.chmod(0o700)
    if host == "pi":
        _pin_fake_pi(binary)
    henv.write_host_toml(_CONFIG_V1 + f"\n[hosts.{host}]\nbinary = {json.dumps(str(binary))}\n")

    sheba = Path(__file__).resolve().parents[1] / "scripts" / "sheba"
    result = _run(sheba, henv, "_launch", "--host", host, "--", mode, "--version")

    _assert_exit(result, ExitCode.SUCCESS)
    expected = "unset" if lc_ctype is None else lc_ctype
    assert result.stdout == f"{expected}\n".encode()


@pytest.mark.parametrize("host", ["pi", "codex"])
def test_standalone_probes_bypass_invalid_unrelated_grant(
    isolated_cli: HermeticEnv, clone_a: Path, clone_b: Path, host: str
) -> None:
    henv = isolated_cli
    fake = _fake_host(henv, host, _PINNED_CODEX if host == "codex" else "pi 1.10.0")
    henv.write_host_toml(
        _CONFIG_V1 + f"\n[hosts.{host}]\nbinary = {json.dumps(str(fake.binary))}\n"
    )
    _assert_exit(_export(henv), 0)
    _grant_clone(henv, clone_a, "unknown:item")
    name = f"sheba-{host}"

    normal = _run_shim(henv, name, clone_b)
    _assert_no_handoff(henv, fake, normal, 2)
    assert b"invalid grant scope" in normal.stderr

    for flag, expected in (("--help", f"Usage: {host} [OPTIONS]"), ("--version", fake.version)):
        probe = _run_shim(henv, name, clone_b, flag)
        _assert_exit(probe, 0)
        assert probe.stdout == (expected + "\n").encode()
        assert _capture(fake)["argv"] == [str(fake.binary), flag]


def test_pi_standalone_probes_use_trusted_binary_with_invalid_unrelated_host_options(
    isolated_cli: HermeticEnv, clone_a: Path
) -> None:
    henv = isolated_cli
    capture = henv.root / "pi-capture.json"
    version = "pi 1.10.0"
    binary = make_fake_host_binary(henv.root / "trusted", "pi", capture, version_text=version)
    fake = FakeHost(binary, capture, version)
    _assert_exit(_export(henv), 0)
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[hosts.pi]
binary = {json.dumps(str(binary))}
offline = "yes"

[hosts.codex]
instances = "invalid"
"""
    )

    normal = _run_shim(henv, "sheba-pi", clone_a)
    _assert_no_handoff(henv, fake, normal, 2)
    assert b"offline" in normal.stderr

    for flag, stdout in (("--version", version), ("--help", "Usage: pi [OPTIONS]")):
        probe = _run_shim(henv, "sheba-pi", clone_a, flag)
        _assert_exit(probe, 0)
        assert probe.stdout == (stdout + "\n").encode()
        assert _exec_log(henv).is_file()
        assert _capture(fake)["argv"] == [str(binary), flag]


@pytest.mark.parametrize("host", ["pi", "codex"])
def test_standalone_version_skips_unrelated_relative_instance_root(
    isolated_cli: HermeticEnv, host: str
) -> None:
    henv = isolated_cli
    fake = _fake_host(henv, host, _PINNED_CODEX if host == "codex" else "pi 1.10.0")
    unrelated = "codex" if host == "pi" else "pi"
    _assert_exit(_export(henv), 0)
    henv.write_host_toml(
        f"""\
[hosts.{host}]
binary = {json.dumps(str(fake.binary))}

[hosts.{unrelated}.instances.relative]
root_dir = "tools"
visibility = "granted-projects"
"""
    )

    name = f"sheba-{host}"
    normal = _run_shim(henv, name, henv.root)
    _assert_no_handoff(henv, fake, normal, 2)
    assert b"root_dir must be a canonical absolute path" in normal.stderr

    probe = _run_shim(henv, name, henv.root, "--version")
    _assert_exit(probe, 0)
    assert probe.stdout == (fake.version + "\n").encode()
    assert _capture(fake)["argv"] == [str(fake.binary), "--version"]


@pytest.mark.parametrize("host", ["pi", "codex"])
@pytest.mark.parametrize(
    ("host_options", "grants"),
    [
        pytest.param('offline = "yes"\n', "", id="malformed-host-options"),
        pytest.param("", '[grants.fixture]\nscopes = "invalid"\n', id="malformed-grant"),
    ],
)
def test_standalone_probes_reject_private_binary_despite_unrelated_invalid_config(
    isolated_cli: HermeticEnv, clone_a: Path, host: str, host_options: str, grants: str
) -> None:
    henv = isolated_cli
    private_root = henv.root / "private-instance"
    capture = henv.root / f"{host}-capture.json"
    binary = make_fake_host_binary(private_root / "bin", host, capture)
    fake = FakeHost(binary, capture, "fake-host 0.1.0")
    _assert_exit(_export(henv), 0)
    henv.write_host_toml(
        f"""
[hosts.{host}]
binary = {json.dumps(str(binary))}
{host_options}
[hosts.{host}.instances.private]
root_dir = {json.dumps(str(private_root))}
visibility = "granted-projects"

{grants}"""
    )

    for flag in ("--version", "--help"):
        denied = _run_shim(henv, f"sheba-{host}", clone_a, flag)
        _assert_no_handoff(henv, fake, denied, 4)
        assert not capture.exists()
        error = _launch_error(henv, host, clone_a, (flag,))
        assert error.code == "private_instance_denied"
        assert error.message.encode() in denied.stderr


@pytest.mark.parametrize(
    "host,args",
    [("pi", ("--model", "corp-fast", "--help")), ("codex", ("--profile", "corp", "--version"))],
)
def test_mixed_probe_flags_do_not_bypass_authorization(
    launch_catalog: HermeticEnv, clone_b: Path, host: str, args: tuple[str, ...]
) -> None:
    henv = launch_catalog
    fake = _fake_host(henv, host, _PINNED_CODEX if host == "codex" else "pi 1.10.0")
    _assert_exit(_export(henv), 0)
    _assert_no_handoff(henv, fake, _run_shim(henv, f"sheba-{host}", clone_b, *args), 4)


def _option_values(argv: list[str], *options: str) -> list[str]:
    values = []
    for index, arg in enumerate(argv):
        flag, equals, value = arg.partition("=")
        if flag in options:
            values.append(value if equals else argv[index + 1])
    return values


@pytest.mark.parametrize("locale", ["C.UTF-8", "C"], ids=["utf8", "ascii"])
@pytest.mark.parametrize("host", ["pi", "codex"])
def test_exported_shim_passes_utf8_remote_model_bytes(
    isolated_cli: HermeticEnv, clone_a: Path, host: str, locale: str
) -> None:
    henv = isolated_cli
    henv.env.update(LC_ALL=locale, PYTHONUTF8="0", PYTHONCOERCECLOCALE="0")
    _install_raw_argv_host(henv, host)
    henv.write_global_config(
        _CONFIG_V1
        + """
[defaults]
model = "public-cafe"

[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"

[models.public-cafe]
provider = "openai"
remote_id = "café"
visibility = "public"
"""
    )
    _assert_exit(_export(henv), ExitCode.SUCCESS)

    result = _run_shim(henv, f"sheba-{host}", clone_a)

    _assert_exit(result, ExitCode.SUCCESS)
    assert _exec_log(henv).is_file()
    argv = result.stdout.split(b"\0")
    selection = (b"--model", b"caf\xc3\xa9") if host == "pi" else (b"-c", b'model="caf\xc3\xa9"')
    assert selection in zip(argv, argv[1:], strict=False), argv


def test_pi_shim_normalizes_inline_value_options(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost
) -> None:
    henv = isolated_cli
    extension = create_pi_fixture_extension(henv.root / "caller-extension")
    _assert_exit(_export(henv), 0)

    result = _run_shim(
        henv,
        "sheba-pi",
        clone_a,
        "--mode=rpc",
        f"-e={extension}",
        "--thinking=high",
        "--models=pub/a,,pub/b",
    )

    argv = _assert_handoff(henv, pi_host, result)["argv"][1:]
    assert argv[:3] == ["--no-mcp", "--mode", "rpc"]
    assert argv[3] in ("-e", "--extension")
    assert argv[4:] == [str(extension), "--thinking", "high", "--models", "pub/a,,pub/b"]


@pytest.mark.parametrize("option", ["--name", "--system-prompt"])
@pytest.mark.parametrize("inline", [False, True], ids=["separate", "equals"])
def test_pi_shim_preserves_literal_double_dash_option_values(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost, option: str, inline: bool
) -> None:
    henv = isolated_cli
    _assert_exit(_export(henv), 0)
    value_args = (f"{option}=--",) if inline else (option, "--")
    # An option after the value is still parsed. The terminal -- leaves the rest verbatim.
    operands = ("--", "--cwd", "--system-prompt=--")

    result = _run_shim(henv, "sheba-pi", clone_a, *value_args, "--mode=rpc", *operands)

    argv = _assert_handoff(henv, pi_host, result)["argv"][1:]
    assert argv == ["--no-mcp", option, "--", "--mode", "rpc", *operands]


@pytest.mark.parametrize(
    "options",
    [
        pytest.param(("--use-theme",), id="missing-theme"),
        pytest.param(("--use-theme=",), id="empty-theme"),
        pytest.param(("--tui-mode",), id="missing-mode"),
        pytest.param(("--tui-mode", "invalid-mode"), id="invalid-mode"),
        pytest.param(("--tui-mode=",), id="empty-mode"),
    ],
)
@pytest.mark.parametrize(
    "probe", [(), ("--help",), ("--version",)], ids=["launch", "help", "version"]
)
def test_pi_launch_rejects_invalid_theme_and_tui_options(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pinned_pi_host: FakeHost,
    options: tuple[str, ...],
    probe: tuple[str, ...],
) -> None:
    henv = isolated_cli
    args = (*options, *probe)
    result = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "pi", "--", *args, cwd=clone_a
    )

    _assert_no_handoff(henv, pinned_pi_host, result, 2)
    error = _launch_error(henv, "pi", clone_a, args)
    assert error.code == "invalid_arguments"
    assert error.message.encode() in result.stderr
    raw_values = options if "=" in options[0] else options[1:]
    assert all(value.encode() not in result.stdout + result.stderr for value in raw_values)


@pytest.mark.parametrize(
    "option", ["--name", "-n", "-t", "-xt", "-Z", "-ab", "-l", "-Z=fixture-private-value"]
)
def test_pi_launch_rejects_missing_operands_and_invalid_short_options(
    isolated_cli: HermeticEnv, clone_a: Path, pinned_pi_host: FakeHost, option: str
) -> None:
    henv = isolated_cli
    prompt = "fixture private prompt"
    args = (prompt, option)
    result = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "pi", "--", *args, cwd=clone_a
    )

    _assert_no_handoff(henv, pinned_pi_host, result, 2)
    assert not pinned_pi_host.capture.exists()
    error = _launch_error(henv, "pi", clone_a, args)
    assert error.code == "invalid_arguments"
    assert error.message.encode() in result.stderr
    assert not result.stdout
    assert prompt.encode() not in result.stderr
    if option in {"-Z", "-ab", "-l"} or "=" in option:
        assert option.encode() not in result.stderr
        assert b"fixture-private-value" not in result.stderr


_PI_SESSION_CREDENTIAL = "-".join(("sk", "synthetic", "session", "1234567890"))


@pytest.mark.parametrize(
    "args",
    [
        pytest.param(("--name", ""), id="empty-name"),
        pytest.param(("-n", "  "), id="blank-short-name"),
        pytest.param(("--name", "\ufeff\u00a0"), id="js-trim-blank"),
        pytest.param(("--session-id", "invalid date"), id="session-id-with-space"),
        pytest.param(("--session-id", "-bad"), id="session-id-leading-dash"),
        pytest.param(("--session-id", "bad."), id="session-id-trailing-dot"),
        pytest.param(("--session-id", ""), id="empty-session-id"),
        pytest.param(("--session-id", f"{_PI_SESSION_CREDENTIAL}."), id="credential-shaped-id"),
        pytest.param(("--session",), id="missing-session"),
        pytest.param(("--fork",), id="missing-fork"),
        pytest.param(("--session-id",), id="missing-session-id"),
        pytest.param(("--session-dir",), id="missing-session-dir"),
        pytest.param(("--fork", "example", "--no-session"), id="fork-without-session"),
        pytest.param(("--fork", "x", "--session", "y"), id="fork-and-session"),
        pytest.param(("--fork", "x", "-c"), id="fork-and-continue"),
        pytest.param(("--fork", "x", "-r"), id="fork-and-resume"),
        pytest.param(("--session-id", "abc", "--session", "y"), id="id-and-session"),
        pytest.param(("--session-id", "abc", "-c"), id="id-and-continue"),
        pytest.param(("--session-id", "abc", "-r"), id="id-and-resume"),
    ],
)
def test_pi_launch_rejects_invalid_session_and_name_arguments(
    isolated_cli: HermeticEnv, clone_a: Path, pinned_pi_host: FakeHost, args: tuple[str, ...]
) -> None:
    henv = isolated_cli
    result = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "pi", "--", *args, cwd=clone_a
    )

    _assert_no_handoff(henv, pinned_pi_host, result, ExitCode.INVALID_INPUT_OR_SECURITY)
    assert not pinned_pi_host.capture.exists()
    assert not result.stdout
    error = _launch_error(henv, "pi", clone_a, args)
    assert error.code == "invalid_arguments"
    assert error.message.encode() in result.stderr
    assert _PI_SESSION_CREDENTIAL.encode() not in result.stderr
    for arg in args:
        if arg and not arg.startswith("--") and arg not in ("-n", "-c", "-r"):
            assert arg.encode() not in result.stderr


@pytest.mark.parametrize(
    "args",
    [
        pytest.param(("--use-theme", "foo"), id="theme"),
        pytest.param(("--tui-mode", "regular"), id="regular"),
        pytest.param(("--tui-mode", "fullscreen"), id="fullscreen"),
        pytest.param(("--tui-mode", "regular", "--version"), id="version"),
        pytest.param(("--", "--use-theme"), id="literal-theme"),
        pytest.param(("--", "--tui-mode", "invalid-mode"), id="literal-mode"),
        pytest.param(("--", "-Z"), id="literal-unknown-short"),
        pytest.param(("--", "--name"), id="literal-name"),
        pytest.param(("--name", "valid"), id="long-name"),
        pytest.param(("-n", "foo"), id="short-name"),
        pytest.param(("-n", "\u0085"), id="js-trim-keeps-next-line"),
        pytest.param(("--name", "", "--name", "ok"), id="last-name-wins"),
        pytest.param(("--name", "--"), id="double-dash-as-name"),
        pytest.param(("--session-id", "valid_id.1-2"), id="session-id"),
        pytest.param(("--fork", "example", "--session-id", "valid1"), id="fork-and-id"),
        pytest.param(("--session-id", "valid1", "--no-session"), id="in-memory-id"),
        pytest.param(("--name", "", "--session-id", "bad.", "--version"), id="version-skips"),
        pytest.param(("--name", "", "--fork", "example", "--no-session", "-v"), id="short-version"),
        pytest.param(("--session-id", "bad.", "--export", "out"), id="export-skips"),
        pytest.param(("--", "--name", ""), id="literal-empty-name"),
        pytest.param(("--", "--fork", "example", "--no-session"), id="literal-fork"),
        pytest.param(("-ne", "-p", "-ns"), id="native-short-switches"),
        pytest.param(("install", "-l", "npm:fixture-package"), id="local-package-command"),
        pytest.param(("--custom-ext-flag", "fixture-value"), id="extension-option"),
    ],
)
def test_pi_launch_forwards_valid_native_options_and_operands(
    isolated_cli: HermeticEnv, clone_a: Path, pinned_pi_host: FakeHost, args: tuple[str, ...]
) -> None:
    henv = isolated_cli
    result = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "pi", "--", *args, cwd=clone_a
    )

    argv = _assert_handoff(henv, pinned_pi_host, result)["argv"]
    assert argv[-len(args) :] == list(args)
    assert not result.stderr


@pytest.mark.parametrize("key_present", [True, False], ids=["with-key", "without-key"])
@pytest.mark.parametrize(
    "native_args",
    [
        pytest.param(("install", "npm:fixture-package"), id="install"),
        pytest.param(("remove", "npm:fixture-package"), id="remove"),
        pytest.param(("uninstall", "npm:fixture-package"), id="uninstall"),
        pytest.param(("update", "--extension", "pkg"), id="update-extension"),
        pytest.param(("list",), id="list"),
        pytest.param(("config",), id="config"),
        pytest.param(("install", "-l", "--help"), id="install-help"),
        pytest.param(("list", "--help"), id="list-help"),
        pytest.param(("config", "-l", "--help"), id="config-help"),
        pytest.param(("list", "-l", "-h"), id="short-help-before-unknown-flag"),
        pytest.param(("install", "--provider", "p", "--help"), id="help-before-assistant-flag"),
        pytest.param(("auth", "--help"), id="auth-help"),
    ],
)
def test_pi_subcommands_preserve_native_dispatch_after_sheba_selectors(
    pi_package_catalog: HermeticEnv,
    clone_a: Path,
    pinned_pi_host: FakeHost,
    key_present: bool,
    native_args: tuple[str, ...],
) -> None:
    henv = pi_package_catalog
    if key_present:
        henv.env["PI_FIXTURE_API_KEY"] = "fixture-public-key"
    else:
        assert "PI_FIXTURE_API_KEY" not in henv.env
    args = ("--cwd", str(clone_a), "--profile", "pi-package", *native_args)

    result = _run(henv.root / "tools" / "sheba", henv, "_launch", "--host", "pi", "--", *args)

    capture = _assert_handoff(henv, pinned_pi_host, result)
    assert capture["argv"] == [str(pinned_pi_host.binary), *native_args]
    assert capture["cwd"] == str(clone_a.resolve())
    assert ("PI_FIXTURE_API_KEY" in capture["env"]) is key_present
    _assert_scrubbed_env(henv, capture["env"])


@pytest.mark.parametrize(
    "args",
    [
        pytest.param(("list", "-l"), id="list-local"),
        pytest.param(("update", "-l"), id="update-local"),
        pytest.param(("install", "--provider", "p"), id="install-provider"),
        pytest.param(("update", "-e", "pkg"), id="update-short-extension"),
    ],
)
def test_pi_package_commands_reject_invalid_flags_before_handoff(
    pi_package_catalog: HermeticEnv, clone_a: Path, pinned_pi_host: FakeHost, args: tuple[str, ...]
) -> None:
    henv = pi_package_catalog
    result = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "pi", "--", *args, cwd=clone_a
    )

    _assert_no_handoff(henv, pinned_pi_host, result, ExitCode.INVALID_INPUT_OR_SECURITY)
    assert not pinned_pi_host.capture.exists()
    error = _launch_error(henv, "pi", clone_a, args)
    assert error.code == "invalid_arguments"
    assert error.message.encode() in result.stderr


@pytest.mark.parametrize("key_present", [True, False], ids=["with-key", "without-key"])
@pytest.mark.parametrize(
    "auth_args",
    [
        pytest.param((), id="bare"),
        pytest.param(("help",), id="help-command"),
        pytest.param(("--help",), id="long-help"),
        pytest.param(("-h",), id="short-help"),
        pytest.param(("check", "--help"), id="check-help"),
        pytest.param(("print-api-key", "--help"), id="api-key-help"),
        pytest.param(("print-bearer-token", "--help"), id="bearer-help"),
        pytest.param(("--", "--help"), id="help-after-double-dash"),
        pytest.param(("bogus", "--help"), id="help-after-unknown-command"),
        pytest.param(
            ("check", "--provider", "public_default", "--json", "--no-refresh"), id="check"
        ),
        pytest.param(
            ("print-api-key", "--model", f"public_default/{_PUBLIC_REMOTE}"), id="api-key"
        ),
        pytest.param(
            ("print-bearer-token", "--provider", "public_default", "--min-expiry", "30s"),
            id="bearer",
        ),
    ],
)
def test_pi_auth_dispatches_without_assistant_model_options(
    pi_package_catalog: HermeticEnv,
    clone_a: Path,
    pinned_pi_host: FakeHost,
    key_present: bool,
    auth_args: tuple[str, ...],
) -> None:
    henv = pi_package_catalog
    if key_present:
        henv.env["PI_FIXTURE_API_KEY"] = "fixture-public-key"
    args = ("auth", *auth_args)

    result = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "pi", "--", *args, cwd=clone_a
    )

    capture = _assert_handoff(henv, pinned_pi_host, result)
    assert capture["argv"] == [str(pinned_pi_host.binary), *args]
    assert capture["env"].get("PI_FIXTURE_API_KEY") == henv.env.get("PI_FIXTURE_API_KEY")
    _assert_scrubbed_env(henv, capture["env"])


@pytest.mark.parametrize("key_present", [True, False], ids=["with-key", "without-key"])
@pytest.mark.parametrize(
    ("auth_args", "raw_operand"),
    [
        pytest.param(("bogus",), "bogus", id="unknown-command"),
        pytest.param(
            ("check", "--provider", "public_default", "--unknown-auth-flag"),
            "--unknown-auth-flag",
            id="unknown-flag",
        ),
        pytest.param(("check", "--provider=foo"), "foo", id="inline-provider"),
        pytest.param(("print-api-key", "-m", "fixture-model"), "fixture-model", id="short-model"),
        pytest.param(
            ("check", "--provider", "public_default", "--api-key", "fixture-key-operand"),
            "fixture-key-operand",
            id="api-key-flag",
        ),
        pytest.param(("check",), None, id="missing-selector"),
        pytest.param(("check", "--provider"), None, id="missing-provider-value"),
        pytest.param(("print-api-key", "--model"), None, id="missing-model-value"),
        pytest.param(
            ("print-bearer-token", "--provider", "public_default", "--min-expiry", "bad-expiry"),
            "bad-expiry",
            id="invalid-expiry",
        ),
        pytest.param(
            ("check", "--provider", "public_default", "extra-auth-operand"),
            "extra-auth-operand",
            id="extra-positional",
        ),
        pytest.param(("print-api-key", "--model", _PUBLIC_REMOTE, "--json"), None, id="print-json"),
        pytest.param(
            ("check", "--provider", "public_default", "--min-expiry", "30s"),
            "30s",
            id="check-expiry",
        ),
    ],
)
def test_pi_auth_rejects_invalid_arguments_without_echo_or_handoff(
    pi_package_catalog: HermeticEnv,
    clone_a: Path,
    pinned_pi_host: FakeHost,
    key_present: bool,
    auth_args: tuple[str, ...],
    raw_operand: str | None,
) -> None:
    henv = pi_package_catalog
    if key_present:
        henv.env["PI_FIXTURE_API_KEY"] = "fixture-public-key"
    args = ("auth", *auth_args)

    denied = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "pi", "--", *args, cwd=clone_a
    )

    _assert_no_handoff(henv, pinned_pi_host, denied, ExitCode.INVALID_INPUT_OR_SECURITY)
    assert not pinned_pi_host.capture.exists()
    assert not denied.stdout
    if raw_operand is not None:
        assert raw_operand.encode() not in denied.stderr
    assert b"public_default" not in denied.stderr and _PUBLIC_REMOTE.encode() not in denied.stderr
    error = _launch_error(henv, "pi", clone_a, args)
    assert error.code == "invalid_arguments"
    assert error.message.encode() in denied.stderr


@pytest.mark.parametrize(
    ("selector", "operand"),
    [("--provider", "corp"), ("--model", "fixture-private-model")],
    ids=["private-provider", "private-model-on-public-provider"],
)
def test_pi_auth_denies_ungranted_native_selection(
    pi_package_catalog: HermeticEnv,
    clone_a: Path,
    pinned_pi_host: FakeHost,
    selector: str,
    operand: str,
) -> None:
    henv = pi_package_catalog
    _append_host_toml(
        henv,
        '\n[models.fixture-private-model]\nprovider = "public_default"\n'
        'remote_id = "fixture-private-model"\nvisibility = "granted-projects"\n',
    )
    args = ("auth", "check", selector, operand)

    denied = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "pi", "--", *args, cwd=clone_a
    )

    _assert_no_handoff(henv, pinned_pi_host, denied, ExitCode.CONFLICT_OR_DENIED)
    assert _launch_error(henv, "pi", clone_a, args).code == "native_default_denied"
    assert operand.encode() not in denied.stderr


def test_pi_auth_denies_ungranted_private_instance_root(
    pi_package_catalog: HermeticEnv, clone_a: Path, pinned_pi_host: FakeHost
) -> None:
    henv = pi_package_catalog
    private = henv.pi_agent_dir
    _append_host_toml(
        henv,
        f"\n[hosts.pi.instances.private-auth]\nroot_dir = {json.dumps(str(private))}\n"
        'visibility = "granted-projects"\n',
    )
    args = ("auth", "check", "--provider", "public_default")

    denied = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "pi", "--", *args, cwd=clone_a
    )

    _assert_no_handoff(henv, pinned_pi_host, denied, ExitCode.CONFLICT_OR_DENIED)
    assert _launch_error(henv, "pi", clone_a, args).code == "private_instance_denied"
    assert os.fsencode(private) not in denied.stderr


@pytest.mark.parametrize(
    "base_url", [_CORP_URL, "https://unexpected.example.invalid/v1"], ids=["allowed", "denied"]
)
def test_pi_auth_enforces_selected_provider_endpoint_lock(
    pi_package_catalog: HermeticEnv, clone_a: Path, pinned_pi_host: FakeHost, base_url: str
) -> None:
    henv = pi_package_catalog
    _grant_clone(henv, clone_a, "provider:corp")
    path = henv.root / "pi-public-agent" / "models.json"
    catalog = json.loads(path.read_bytes())
    catalog["providers"]["corp"]["baseUrl"] = base_url
    path.write_text(json.dumps(catalog), encoding="utf-8")
    args = ("auth", "check", "--provider", "corp")

    result = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "pi", "--", *args, cwd=clone_a
    )

    if base_url == _CORP_URL:
        capture = _assert_handoff(henv, pinned_pi_host, result)
        assert capture["argv"] == [str(pinned_pi_host.binary), *args]
    else:
        _assert_no_handoff(henv, pinned_pi_host, result, ExitCode.INVALID_INPUT_OR_SECURITY)
        assert _launch_error(henv, "pi", clone_a, args).code == "endpoint_lock_violation"
        assert base_url.encode() not in result.stderr


@pytest.mark.parametrize("key_present", [True, False], ids=["with-key", "without-key"])
@pytest.mark.parametrize(
    ("args", "passthrough"),
    [
        pytest.param(("--mode", "rpc"), ("--mode", "rpc"), id="rpc"),
        pytest.param(("fixture prompt",), ("fixture prompt",), id="bare-prompt"),
        pytest.param(
            ("--provider", "public_default", "--model", "public-fast", "list"),
            ("list",),
            id="leading-assistant-selection",
        ),
        pytest.param(("--", "list"), ("--", "list"), id="literal-list"),
        pytest.param(("--provider", "public_default", "auth"), ("auth",), id="auth-after-provider"),
        pytest.param(("--model", "public-fast", "auth"), ("auth",), id="auth-after-model"),
        pytest.param(("--", "auth"), ("--", "auth"), id="literal-auth"),
    ],
)
def test_pi_assistant_args_keep_model_projection_and_require_key(
    pi_package_catalog: HermeticEnv,
    clone_a: Path,
    pinned_pi_host: FakeHost,
    key_present: bool,
    args: tuple[str, ...],
    passthrough: tuple[str, ...],
) -> None:
    henv = pi_package_catalog
    if key_present:
        henv.env["PI_FIXTURE_API_KEY"] = "fixture-public-key"
    result = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "pi", "--", *args, cwd=clone_a
    )
    if not key_present:
        _assert_no_handoff(henv, pinned_pi_host, result, ExitCode.MISSING_BINDING)
        assert _launch_error(henv, "pi", clone_a, args).code == "missing_env_var"
        return

    argv = _assert_handoff(henv, pinned_pi_host, result)["argv"]
    assert argv == [
        str(pinned_pi_host.binary),
        "--no-mcp",
        "--provider",
        "public_default",
        "--model",
        _PUBLIC_REMOTE,
        *passthrough,
    ]


@pytest.mark.parametrize("key_present", [True, False], ids=["with-key", "without-key"])
@pytest.mark.parametrize(
    "operands",
    [
        pytest.param(("@fixture.txt",), id="file"),
        pytest.param(("--", "@fixture.txt"), id="file-after-double-dash"),
        pytest.param(("@",), id="at-only"),
        pytest.param(("--", "@"), id="at-only-after-double-dash"),
        pytest.param(("--help", "@fixture.txt"), id="help-with-file"),
    ],
)
def test_pi_rpc_rejects_file_operands_without_echo_or_handoff(
    pi_package_catalog: HermeticEnv,
    clone_a: Path,
    pinned_pi_host: FakeHost,
    key_present: bool,
    operands: tuple[str, ...],
) -> None:
    henv = pi_package_catalog
    if key_present:
        henv.env["PI_FIXTURE_API_KEY"] = "fixture-public-key"
    args = ("--mode", "rpc", *operands)

    denied = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "pi", "--", *args, cwd=clone_a
    )

    _assert_no_handoff(henv, pinned_pi_host, denied, ExitCode.INVALID_INPUT_OR_SECURITY)
    assert not pinned_pi_host.capture.exists()
    assert not denied.stdout
    assert operands[-1].encode() not in denied.stderr
    error = _launch_error(henv, "pi", clone_a, args)
    assert error.code == "invalid_arguments"
    assert error.message.encode() in denied.stderr


@pytest.mark.parametrize(
    "args",
    [
        pytest.param(("--mode", "rpc", "--version", "@fixture.txt"), id="version"),
        pytest.param(("--mode", "rpc", "-v", "@fixture.txt"), id="short-version"),
        pytest.param(("--mode", "rpc", "--export", "out.html", "@fixture.txt"), id="export"),
        pytest.param(("--mode", "rpc", "--mode", "text", "@fixture.txt"), id="last-mode-wins"),
        pytest.param(("--mode", "rpc", "--name", "@tag"), id="option-value"),
        pytest.param(("--mode", "rpc", "regular-prompt"), id="regular-prompt"),
        pytest.param(("--mode", "text", "@fixture.txt"), id="text-mode-file"),
    ],
)
def test_pi_launch_allows_valid_mode_specific_operands(
    pi_package_catalog: HermeticEnv, clone_a: Path, pinned_pi_host: FakeHost, args: tuple[str, ...]
) -> None:
    henv = pi_package_catalog
    henv.env["PI_FIXTURE_API_KEY"] = "fixture-public-key"

    result = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "pi", "--", *args, cwd=clone_a
    )

    capture = _assert_handoff(henv, pinned_pi_host, result)
    assert capture["argv"][-len(args) :] == list(args)


@pytest.mark.parametrize("key_present", [True, False], ids=["with-key", "without-key"])
@pytest.mark.parametrize("benchmark", ["1", "true", "YES"])
@pytest.mark.parametrize(
    "args",
    [
        pytest.param(("--mode", "rpc", "--no-session"), id="rpc"),
        pytest.param(("--mode", "json", "--no-session"), id="json"),
        pytest.param(("-p", "hi"), id="short-print"),
        pytest.param(("--print", "hi"), id="print"),
        pytest.param((), id="non-tty"),
    ],
)
def test_pi_startup_benchmark_rejects_noninteractive_assistant_launch(
    pi_package_catalog: HermeticEnv,
    clone_a: Path,
    pinned_pi_host: FakeHost,
    monkeypatch: pytest.MonkeyPatch,
    key_present: bool,
    benchmark: str,
    args: tuple[str, ...],
) -> None:
    henv = pi_package_catalog
    henv.env["PI_STARTUP_BENCHMARK"] = benchmark
    if key_present:
        henv.env["PI_FIXTURE_API_KEY"] = "fixture-public-key"

    monkeypatch.chdir(clone_a)
    # Give explicit modes a TTY to isolate mode validation from stdio validation.
    with (
        patch.dict(os.environ, henv.env, clear=True),
        patch("sheba.hosts.pi._stdio_is_tty", return_value=bool(args)),
        patch.object(cli, "_print_error", wraps=cli._print_error) as report_error,
        patch.object(
            shims, "_exec_host", side_effect=AssertionError("unexpected native handoff")
        ) as handoff,
    ):
        status = main(["_launch", "--host", "pi", "--", *args])

    assert status == ExitCode.INVALID_INPUT_OR_SECURITY
    assert report_error.call_args.args[0].code == "invalid_arguments"
    handoff.assert_not_called()
    assert not pinned_pi_host.capture.exists()


@pytest.mark.parametrize(
    ("benchmark", "args"),
    [
        pytest.param(None, ("--mode", "rpc", "--no-session"), id="unset-rpc"),
        pytest.param("0", ("--mode", "rpc", "--no-session"), id="zero-rpc"),
        pytest.param("false", ("--mode", "rpc", "--no-session"), id="false-rpc"),
        pytest.param("1", ("--version",), id="version"),
        pytest.param("1", ("-v",), id="short-version"),
        pytest.param("1", ("--help",), id="help"),
        pytest.param("1", ("-h",), id="short-help"),
        pytest.param("1", ("--list-models",), id="list-models"),
        pytest.param("1", ("--export", "out.html"), id="export"),
        pytest.param("1", ("auth", "--help"), id="auth-help"),
        pytest.param("1", ("install", "-l", "--help"), id="install-help"),
    ],
)
def test_pi_startup_benchmark_allows_early_exits_and_disabled_values(
    pi_package_catalog: HermeticEnv,
    clone_a: Path,
    pinned_pi_host: FakeHost,
    benchmark: str | None,
    args: tuple[str, ...],
) -> None:
    henv = pi_package_catalog
    henv.env["PI_FIXTURE_API_KEY"] = "fixture-public-key"
    if benchmark is not None:
        henv.env["PI_STARTUP_BENCHMARK"] = benchmark

    result = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "pi", "--", *args, cwd=clone_a
    )

    _assert_exit(result, 0)
    assert _exec_log(henv).is_file()
    assert _capture(pinned_pi_host)["argv"][-len(args) :] == list(args)


@pytest.mark.parametrize(
    "args", [(), ("--mode", "rpc", "--mode", "text")], ids=["default", "last-mode-wins"]
)
def test_pi_startup_benchmark_allows_interactive_launch(
    pi_package_catalog: HermeticEnv,
    clone_a: Path,
    pinned_pi_host: FakeHost,
    monkeypatch: pytest.MonkeyPatch,
    args: tuple[str, ...],
) -> None:
    env = pi_package_catalog.env | {
        "PI_STARTUP_BENCHMARK": "1",
        "PI_FIXTURE_API_KEY": "fixture-public-key",
    }
    monkeypatch.chdir(clone_a)
    with (
        patch.dict(os.environ, env, clear=True),
        patch("sheba.hosts.pi._stdio_is_tty", return_value=True),
        patch.object(os, "execve", side_effect=SystemExit(0)) as handoff,
    ):
        status = main(["_launch", "--host", "pi", "--", *args])

    assert status == ExitCode.SUCCESS
    handoff.assert_called_once()
    assert handoff.call_args.args[0] == str(pinned_pi_host.binary)


def test_pi_package_commands_enforce_profile_and_pretrust_extension_policy(
    pi_package_catalog: HermeticEnv, clone_a: Path, pinned_pi_host: FakeHost
) -> None:
    henv = pi_package_catalog
    disabled = henv.root / "pi-public-agent" / "extensions" / "disabled.js"
    disabled.parent.mkdir()
    disabled.write_text(
        'export default (pi) => pi.on("project_trust", () => ({ trusted: "no" }));\n',
        encoding="utf-8",
    )
    (clone_a / ".pi" / "extensions").mkdir(parents=True)
    _append_host_toml(
        henv,
        f"""
[plugins.pretrust-extension]
host = "pi"
native_ref = {json.dumps(str(disabled))}
visibility = "public"
enabled_by_default = true

[profiles.pi-filtered]
host = "pi"
plugins_disable = ["pretrust-extension"]
""",
    )
    launcher = henv.root / "tools" / "sheba"
    launch = ("_launch", "--host", "pi", "--")

    private = _run(launcher, henv, *launch, "--profile", "pi-corp", "list", "--help", cwd=clone_a)
    _assert_no_handoff(henv, pinned_pi_host, private, ExitCode.CONFLICT_OR_DENIED)

    args = ("--profile", "pi-filtered", "list")
    denied = _run(launcher, henv, *launch, *args, cwd=clone_a)
    _assert_no_handoff(henv, pinned_pi_host, denied, ExitCode.CONFLICT_OR_DENIED)
    error = _launch_error(henv, "pi", clone_a, args)
    assert error.code == "unauthorized_plugin_override"
    assert error.message.encode() in denied.stderr

    for option in ("--approve", "--no-approve", "--help"):
        allowed = _run(launcher, henv, *launch, *args, option, cwd=clone_a)
        capture = _assert_handoff(henv, pinned_pi_host, allowed)
        assert capture["argv"] == [str(pinned_pi_host.binary), "list", option]
        _assert_scrubbed_env(henv, capture["env"])


@pytest.mark.parametrize(
    ("precedence", "pin_model", "exit_code"),
    [
        pytest.param("profile-wins", True, 0, id="profile-model-wins"),
        pytest.param("caller-wins", True, 3, id="caller-provider-wins"),
        pytest.param("profile-wins", False, 3, id="profile-without-model"),
    ],
)
def test_pi_launch_validates_caller_provider_after_profile_precedence(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pinned_pi_host: FakeHost,
    precedence: str,
    pin_model: bool,
    exit_code: int,
) -> None:
    henv = isolated_cli
    henv.env["OPENAI_API_KEY"] = "fixture-native-key"
    config = _CONFIG_V1 + _PI_OPENAI_ROUTE + _PI_BUILTIN_GPT
    config += f'\n[profiles.fixture]\nhost = "pi"\narg_precedence = "{precedence}"\n'
    if pin_model:
        config += 'default_model = "builtin-gpt"\n'
    henv.write_host_toml(config)
    args = ("--provider", "retired")

    result = _run(
        henv.root / "tools" / "sheba",
        henv,
        "_launch",
        "--host",
        "pi",
        "--profile",
        "fixture",
        "--",
        *args,
        cwd=clone_a,
    )

    if exit_code == 0:
        argv = _assert_handoff(henv, pinned_pi_host, result)["argv"]
        assert _option_values(argv, "--provider") == ["openai"]
        assert _option_values(argv, "--model") == ["gpt-4o"]
        assert "retired" not in argv
    else:
        _assert_no_handoff(henv, pinned_pi_host, result, exit_code)
        error = _launch_error(henv, "pi", clone_a, args, profile="fixture")
        assert isinstance(error, MissingBindingError)
        assert error.message == "missing provider binding"
        assert error.message.encode() in result.stderr


def _assert_t3_session_env(henv: HermeticEnv, final_env: dict[str, str]) -> None:
    for name in _T3_ENV_VARS:
        assert final_env[name] == henv.env[name]


def _assert_scrubbed_env(henv: HermeticEnv, final_env: dict[str, str]) -> None:
    env_vars_to_scrub = _PRIVATE_ENV_VARS
    assert env_vars_to_scrub <= henv.env.keys()
    assert set(final_env.keys()).isdisjoint(env_vars_to_scrub)
    _assert_t3_session_env(henv, final_env)


@pytest.mark.parametrize("cwd_flag", [None, "--cwd", "-C"], ids=["direct", "long-cwd", "short-cwd"])
def test_public_pi_runs_in_an_ungranted_directory_and_scrubs_unauthorized_env(
    launch_catalog: HermeticEnv,
    clone_a: Path,
    clone_b: Path,
    pi_host: FakeHost,
    cwd_flag: str | None,
) -> None:
    henv = launch_catalog
    _grant_clone(henv, clone_a)
    _assert_exit(_export(henv), 0)
    cwd, args = (clone_b, ()) if cwd_flag is None else (clone_a, (cwd_flag, str(clone_b)))
    capture = _assert_handoff(henv, pi_host, _run_shim(henv, "sheba-pi", cwd, *args))
    assert capture["cwd"] == str(clone_b.resolve())
    assert _option_values(capture["argv"], "--provider") == ["public_default"]
    assert _option_values(capture["argv"], "--model") == [_PUBLIC_REMOTE]
    assert capture["env"]["PI_CODING_AGENT_DIR"] == str(henv.root / "pi-public-agent")
    _assert_scrubbed_env(henv, capture["env"])


@pytest.mark.parametrize(
    "args",
    [
        pytest.param(("--session", "fixture.jsonl"), id="session"),
        pytest.param(("--resume",), id="resume"),
        pytest.param(("-r",), id="resume-short"),
        pytest.param(("--continue",), id="continue"),
        pytest.param(("-c",), id="continue-short"),
        pytest.param(("--fork", "fixture.jsonl"), id="fork"),
        pytest.param(("--session-id", "a34c8c2c-48bd-4977-bb2e-ad0cd9d46786"), id="session-id"),
        pytest.param(("--no-session", "--session-id", "test-123"), id="in-memory-session-id"),
    ],
)
def test_pi_session_switching_requires_public_bindings_and_scrubs_env(
    launch_catalog: HermeticEnv, clone_a: Path, pi_host: FakeHost, args: tuple[str, ...]
) -> None:
    henv = launch_catalog
    _grant_clone(henv, clone_a)
    _append_host_toml(
        henv, _shim_profile("pi-opt-in", "pi-opt-in") + 'default_model = "opt-in-fast"\n'
    )
    _assert_exit(_export(henv), 0)

    for shim in ("pi-corp", "pi-opt-in"):
        denied = _run_shim(henv, shim, clone_a, *args)
        _assert_no_handoff(henv, pi_host, denied, 4)
        assert b"require public visibility" in denied.stderr

    public = _run_shim(henv, "sheba-pi", clone_a, *args)
    capture = _assert_handoff(henv, pi_host, public)
    assert capture["argv"][-len(args) :] == list(args)
    assert _option_values(capture["argv"], "--provider") == ["public_default"]
    _assert_scrubbed_env(henv, capture["env"])


@pytest.mark.parametrize("location", ["worktree", "nested-cwd"])
@pytest.mark.parametrize(
    ("args", "error_code"),
    [
        pytest.param((), "private_instance_denied", id="standalone"),
        pytest.param(("--continue",), "reused_daemon_requires_public", id="continue"),
    ],
)
def test_pi_shim_refuses_project_root_overlapping_unselected_private_instance(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    location: str,
    args: tuple[str, ...],
    error_code: str,
) -> None:
    henv = isolated_cli
    cwd = clone_a / "sub"
    cwd.mkdir()
    private = (clone_a if location == "worktree" else cwd) / ".pi"
    private.mkdir(mode=0o700)
    (private / "settings.json").write_text('{"theme":"dark"}\n', encoding="utf-8")
    (henv.pi_agent_dir / "trust.json").write_text(json.dumps({str(cwd): True}), encoding="utf-8")
    henv.write_host_toml(_CONFIG_V1)
    _assert_exit(_export(henv), 0)

    _assert_handoff(henv, pi_host, _run_shim(henv, "sheba-pi", cwd, *args))
    pi_host.capture.unlink()
    _exec_log(henv).unlink()
    _append_host_toml(
        henv,
        f"\n[hosts.pi.instances.private]\nroot_dir = {json.dumps(str(private))}\n"
        'visibility = "granted-projects"\n',
    )

    result = _run_shim(henv, "sheba-pi", cwd, *args)

    _assert_no_handoff(henv, pi_host, result, 4)
    error = _launch_error(henv, "pi", cwd, args)
    assert error.code == error_code
    assert error.message.encode() in result.stderr
    assert os.fsencode(private) not in result.stderr


@pytest.mark.parametrize(
    ("session_args", "cli_scope"),
    [
        pytest.param(("--continue",), True, id="continue-cli-scope"),
        pytest.param(("--resume",), False, id="resume-settings-scope"),
        pytest.param(("--session", "fixture.jsonl"), True, id="session-cli-scope"),
    ],
)
@pytest.mark.parametrize("private_binding", ["model", "registry-provider", "bundled-provider"])
def test_pi_session_restoration_checks_bindings_outside_public_scope(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    session_args: tuple[str, ...],
    cli_scope: bool,
    private_binding: str,
) -> None:
    henv = isolated_cli
    model_id = "fixture-public-v1"
    scope = f"pub/{model_id}"
    henv.env["FIXTURE_MODELS_KEY"] = "-".join(("synthetic", "public", "key"))
    config = (
        _CONFIG_V1
        + f"""
[providers.pub]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"

[models.public-model]
provider = "pub"
remote_id = "{model_id}"
visibility = "public"
"""
    )
    public_models = [{"id": model_id}]
    providers = {
        "pub": {
            "baseUrl": _PUBLIC_URL,
            "api": "openai-completions",
            "apiKey": "${FIXTURE_MODELS_KEY}",
            "models": public_models,
        }
    }
    if private_binding == "model":
        public_models.append({"id": "fixture-private-v1"})
        config += """
[models.private-model]
provider = "pub"
remote_id = "fixture-private-v1"
visibility = "granted-projects"
"""
    else:
        private_provider = "openai" if private_binding == "bundled-provider" else "corp"
        config += f"""
[providers.{private_provider}]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "granted-projects"
"""
        if private_binding == "registry-provider":
            providers[private_provider] = {
                "baseUrl": _CORP_URL,
                "api": "openai-completions",
                "models": [{"id": "fixture-private-v1"}],
            }

    henv.write_host_toml(config)
    agent_dir = henv.pi_agent_dir
    (agent_dir / "models.json").write_text(json.dumps({"providers": providers}), encoding="utf-8")
    # Keep the saved default usable so Step 4 cannot independently reach the private binding.
    settings: dict[str, object] = {"defaultProvider": "pub", "defaultModel": model_id}
    if not cli_scope:
        settings["enabledModels"] = [scope]
    (agent_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    _assert_exit(_export(henv), 0)

    args = (*session_args, "--models", scope) if cli_scope else session_args
    denied = _run_shim(henv, "sheba-pi", clone_a, *args)

    _assert_no_handoff(henv, pi_host, denied, 4)
    assert b"Pi session switching requires strictly public bindings" in denied.stderr

    args = (*args, "--model", "public-model")
    denied = _run_shim(henv, "sheba-pi", clone_a, *args)
    _assert_no_handoff(henv, pi_host, denied, 4)
    error = _launch_error(henv, "pi", clone_a, args)
    assert error.code == "reused_daemon_requires_public"
    assert error.message == "Pi session switching requires strictly public bindings"
    assert error.message.encode() in denied.stderr

    allowed = _run_shim(henv, "sheba-pi", clone_a, *args, "--no-extensions")
    capture = _assert_handoff(henv, pi_host, allowed)
    assert _option_values(capture["argv"], "--model") == [model_id]


@pytest.mark.parametrize("source", ["explicit", "auto-discovered", "saved-workspace"])
@pytest.mark.parametrize(
    "session_args",
    [
        pytest.param(("--continue",), id="continue"),
        pytest.param(("--resume",), id="resume"),
        pytest.param(("--session", "fixture.jsonl"), id="session"),
    ],
)
@pytest.mark.parametrize("locked", [False, True], ids=["required-env", "endpoint-lock"])
def test_pi_session_restoration_checks_extension_provider_policy(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    source: str,
    session_args: tuple[str, ...],
    locked: bool,
) -> None:
    henv = isolated_cli
    registration = {
        "baseUrl": _PUBLIC_URL,
        "api": "openai-completions",
        "apiKey": "FIXTURE_EXTENSION_KEY",
        "models": [
            {
                "id": "fixture-extension-v1",
                "name": "Extension model",
                "input": ["text"],
                "contextWindow": 16384,
                "maxTokens": 4096,
                "reasoning": False,
                "cost": {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0},
            }
        ],
    }
    allowed_origins = 'allowed_origins = ["https://public.example.invalid"]' if locked else ""
    config = f"""
[providers.extension-route]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "FIXTURE_EXTENSION_KEY"
base_url = "{_PUBLIC_URL}"
{allowed_origins}
visibility = "public"

[models.extension-model]
provider = "extension-route"
remote_id = "fixture-extension-v1"
visibility = "public"
"""
    if locked:
        henv.env["FIXTURE_EXTENSION_KEY"] = "synthetic-extension-key"
    args = session_args
    if source != "saved-workspace":
        if locked:
            # The static endpoint is verifiable before the extension overrides it.
            (henv.pi_agent_dir / "models.json").write_text(
                json.dumps({"providers": {"extension-route": registration}}), encoding="utf-8"
            )
            registration["baseUrl"] = _CORP_URL
        directory = henv.pi_agent_dir / "extensions" if source == "auto-discovered" else henv.root
        directory.mkdir(exist_ok=True)
        extension = directory / "register-model.ts"
        extension.write_text(
            'export default (pi) => pi.registerProvider("extension-route", '
            f"{json.dumps(registration)});\n",
            encoding="utf-8",
        )
        if source == "explicit":
            args += ("-e", str(extension))
    henv.write_host_toml(_CONFIG_V1 + config)
    _assert_exit(_export(henv), 0)

    denied = _run_shim(henv, "sheba-pi", clone_a, *args)
    if locked:
        _assert_no_handoff(henv, pi_host, denied, 2)
        assert _launch_error(henv, "pi", clone_a, args).code == "endpoint_lock_violation"
        args = (*session_args, "--no-extensions")
    else:
        _assert_no_handoff(henv, pi_host, denied, 3)
        assert b"required provider environment variable is missing" in denied.stderr
        henv.env["FIXTURE_EXTENSION_KEY"] = "synthetic-extension-key"

    capture = _assert_handoff(henv, pi_host, _run_shim(henv, "sheba-pi", clone_a, *args))
    assert capture["env"]["FIXTURE_EXTENSION_KEY"] == henv.env["FIXTURE_EXTENSION_KEY"]


@pytest.mark.parametrize("enabled", [True, False], ids=["plugin-enabled", "plugin-disabled"])
def test_pi_profile_projects_rpc_args_and_real_single_extension_toggle(
    launch_catalog: HermeticEnv, clone_a: Path, pi_host: FakeHost, enabled: bool
) -> None:
    henv = launch_catalog
    _grant_clone(henv, clone_a)
    agent_dir = henv.root / "pi-corp-agent"
    toggle = create_pi_fixture_extension(agent_dir / "extensions" / "toggle", "toggle-ping")
    sibling = create_pi_fixture_extension(agent_dir / "extensions" / "sibling", "sibling-ping")
    corp_route = {
        "baseUrl": _CORP_URL,
        "api": "openai-completions",
        "models": [{"id": _CORP_REMOTE}],
    }
    (agent_dir / "models.json").write_text(
        json.dumps({"providers": {"corp_ext": corp_route}}), encoding="utf-8"
    )
    caller = create_pi_fixture_extension(henv.root / "caller extension", "caller-ping")
    plugin_field = "plugins_enable" if enabled else "plugins_disable"
    _append_host_toml(
        henv,
        f"""
[hosts.pi.instances.corp]
root_dir = {json.dumps(str(agent_dir))}
visibility = "granted-projects"

[providers.corp_ext]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "CORP_API_KEY"
base_url = "{_CORP_URL}"
visibility = "granted-projects"

[models.corp-ext-fast]
provider = "corp_ext"
remote_id = "{_CORP_REMOTE}"
visibility = "granted-projects"

[plugins.pi-toggle]
host = "pi"
native_ref = {json.dumps(str(toggle))}
enabled_by_default = {json.dumps(not enabled)}

[plugins.pi-sibling]
host = "pi"
native_ref = {json.dumps(str(sibling))}
enabled_by_default = true

[profiles.rpc]
host = "pi"
default_model = "corp-ext-fast"
instance_id = "corp"
{plugin_field} = ["pi-toggle"]
""",
    )
    _assert_exit(_export(henv), 0)
    result = _run_shim(henv, "pi-rpc", clone_a, "--mode", "rpc", "-e", str(caller))
    capture = _assert_handoff(henv, pi_host, result)
    argv, final_env = capture["argv"], capture["env"]
    assert _option_values(argv, "--provider") == ["corp_ext"]
    assert _option_values(argv, "--model") == [_CORP_REMOTE]
    pairs = list(zip(argv, argv[1:], strict=False))
    assert ("--mode", "rpc") in pairs
    assert ("-e", str(caller)) in pairs
    assert "--no-extensions" in argv
    expected_extensions = [str(sibling), str(caller)]
    if enabled:
        expected_extensions.append(str(toggle))
    assert sorted(_option_values(argv, "-e")) == sorted(expected_extensions)
    assert final_env["PI_OFFLINE"] == "1"
    assert final_env["PI_CODING_AGENT_DIR"] == str(agent_dir)
    assert final_env["CORP_API_KEY"] == henv.env["CORP_API_KEY"]
    _assert_t3_session_env(henv, final_env)


def test_pi_launch_rejects_unresolved_extension_identifier(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost
) -> None:
    henv = isolated_cli
    henv.write_host_toml(
        """[plugins.missing-extension]
host = "pi"
native_ref = "ext:missing-extension"
visibility = "public"
enabled_by_default = true
"""
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a)
    _assert_no_handoff(henv, pi_host, result, 3)
    assert b"Pi plugin extension could not be resolved" in result.stderr


def test_pi_launch_rejects_ambiguous_extension_identifier(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost
) -> None:
    henv = isolated_cli
    (henv.pi_agent_dir / "trust.json").write_text(
        json.dumps({str(clone_a): True}), encoding="utf-8"
    )
    create_pi_fixture_extension(henv.pi_agent_dir / "extensions" / "shared", "global-shared")
    create_pi_fixture_extension(clone_a / ".pi" / "extensions" / "shared", "project-shared")
    henv.write_host_toml(
        """[plugins.required]
host = "pi"
native_ref = "ext:shared"
visibility = "public"
enabled_by_default = true
"""
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a)
    _assert_no_handoff(henv, pi_host, result, 3)
    assert b"Pi extension identifier matches multiple entries" in result.stderr


@pytest.mark.parametrize(
    ("locale", "enabled"),
    [
        pytest.param("C.UTF-8", True, id="utf8-enabled"),
        pytest.param("C", True, id="ascii-enabled"),
        pytest.param("C", False, id="ascii-disabled"),
    ],
)
def test_pi_shim_resolves_utf8_extension_identifier(
    isolated_cli: HermeticEnv, clone_a: Path, locale: str, enabled: bool
) -> None:
    henv = isolated_cli
    henv.env.update(LC_ALL=locale, PYTHONUTF8="0", PYTHONCOERCECLOCALE="0")
    _install_raw_argv_host(henv, "pi")
    extension = henv.root / "assets" / "café.mjs"
    extension.parent.mkdir()
    extension.write_text("export default () => {};\n", encoding="utf-8")
    (henv.pi_agent_dir / "settings.json").write_text(
        json.dumps({"extensions": [str(extension)]}, ensure_ascii=False), encoding="utf-8"
    )
    henv.write_host_toml(
        _CONFIG_V1
        + """
[plugins.feature]
host = "pi"
native_ref = "ext:café"
visibility = "public"
enabled_by_default = true
"""
    )
    if not enabled:
        (clone_a / "sheba.toml").write_text(
            _CONFIG_V1 + '\n[hosts.pi]\nplugins_disable = ["feature"]\n', encoding="utf-8"
        )
    _assert_exit(_export(henv), ExitCode.SUCCESS)

    result = _run_shim(henv, "sheba-pi", clone_a)

    _assert_exit(result, ExitCode.SUCCESS)
    assert _exec_log(henv).is_file()
    argv = result.stdout.split(b"\0")
    extensions = [
        value
        for flag, value in zip(argv, argv[1:], strict=False)
        if flag in (b"-e", b"--extension")
    ]
    assert extensions == ([str(extension).encode("utf-8")] if enabled else [])
    if not enabled:
        assert b"--no-extensions" in argv


@pytest.mark.parametrize("nested", [False, True], ids=["worktree-root", "trusted-nested-cwd"])
def test_pi_plugin_disable_preserves_configured_sibling_extensions_and_packages(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost, nested: bool
) -> None:
    henv = isolated_cli
    agent_dir = henv.pi_agent_dir
    project_cwd = clone_a / "nested" if nested else clone_a
    project_dir = project_cwd / ".pi"
    if nested:
        (agent_dir / "trust.json").write_text(
            json.dumps({str(project_cwd): True}), encoding="utf-8"
        )
    disabled = create_pi_fixture_extension(agent_dir / "configured" / "disabled", "disable-me")
    expected = set()
    for scope, settings_dir in (("global", agent_dir), ("project", project_dir)):
        sibling = create_pi_fixture_extension(
            settings_dir / "configured" / "sibling", f"{scope}-extension"
        )
        package = settings_dir / "local-package"
        packaged = create_pi_fixture_extension(package / "extensions" / "entry", f"{scope}-package")
        (package / "package.json").write_text(
            json.dumps(
                {"name": f"{scope}-package", "pi": {"extensions": ["./extensions/entry/index.mjs"]}}
            ),
            encoding="utf-8",
        )
        settings = {
            "extensions": [str(sibling), str(disabled)],
            "packages": ["./local-package"],
        }
        if scope == "global" and not nested:
            settings["defaultProjectTrust"] = "always"
        (settings_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
        expected.update((str(sibling), str(packaged)))

    henv.write_host_toml(
        f"""[plugins.toggle]
host = "pi"
native_ref = {json.dumps(str(disabled))}
visibility = "public"
enabled_by_default = true

[profiles.filtered]
host = "pi"
plugins_disable = ["toggle"]
"""
    )
    _assert_exit(_export(henv), 0)

    args = ("--approve", "--cwd", str(project_cwd)) if nested else ("--approve",)
    capture = _assert_handoff(henv, pi_host, _run_shim(henv, "pi-filtered", clone_a, *args))
    assert capture["cwd"] == str(project_cwd)
    assert "--no-extensions" in capture["argv"]
    assert sorted(_option_values(capture["argv"], "-e")) == sorted(expected)


@pytest.mark.parametrize("locale", ["C.UTF-8", "C"], ids=["utf8", "ascii"])
@pytest.mark.parametrize("pattern", ["glob", "exact"])
def test_pi_plugin_disable_preserves_configured_utf8_sibling(
    isolated_cli: HermeticEnv, clone_a: Path, locale: str, pattern: str
) -> None:
    henv = isolated_cli
    henv.env.update(LC_ALL=locale, PYTHONUTF8="0", PYTHONCOERCECLOCALE="0")
    _install_raw_argv_host(henv, "pi")
    managed = henv.pi_agent_dir / "extensions" / "managed.js"
    managed.parent.mkdir()
    managed.write_text("export default () => {};\n", encoding="utf-8")
    sibling = create_pi_fixture_extension(henv.root / "café")
    patterns = (
        [str(sibling.with_name("*.mjs"))] if pattern == "glob" else ["!index.mjs", f"+{sibling}"]
    )
    (henv.pi_agent_dir / "settings.json").write_text(
        json.dumps({"extensions": [str(sibling), *patterns]}, ensure_ascii=False),
        encoding="utf-8",
    )
    henv.write_host_toml(
        _CONFIG_V1
        + """
[plugins.managed]
host = "pi"
native_ref = "ext:managed"
visibility = "public"
enabled_by_default = true
"""
    )
    (clone_a / "sheba.toml").write_text(
        _CONFIG_V1 + '\n[hosts.pi]\nplugins_disable = ["managed"]\n', encoding="utf-8"
    )
    _assert_exit(_export(henv), ExitCode.SUCCESS)

    result = _run_shim(henv, "sheba-pi", clone_a)

    _assert_exit(result, ExitCode.SUCCESS)
    assert _exec_log(henv).is_file()
    argv = result.stdout.split(b"\0")
    assert b"--no-extensions" in argv
    assert [
        value
        for flag, value in zip(argv, argv[1:], strict=False)
        if flag in (b"-e", b"--extension")
    ] == [str(sibling).encode("utf-8")]
    assert os.fsencode(managed) not in argv


@pytest.mark.parametrize(
    ("pre_trust_source", "override", "replay"),
    [
        pytest.param("agent", None, None, id="agent-hook-unresolved"),
        pytest.param("caller", None, None, id="caller-hook-unresolved"),
        pytest.param("agent", "--approve", True, id="agent-hook-approve"),
        pytest.param("caller", "--approve", True, id="caller-hook-approve"),
        pytest.param("agent", "--no-approve", False, id="agent-hook-no-approve"),
        pytest.param("caller", "--no-approve", False, id="caller-hook-no-approve"),
        pytest.param(None, None, True, id="saved-trust-without-hooks"),
    ],
)
def test_pi_replays_project_extensions_only_with_effective_trust(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    pre_trust_source: str | None,
    override: str | None,
    replay: bool | None,
) -> None:
    henv = isolated_cli
    agent_dir = henv.pi_agent_dir
    (agent_dir / "trust.json").write_text(json.dumps({str(clone_a): True}), encoding="utf-8")
    disabled = agent_dir / "extensions" / "disabled.js"
    project = clone_a / ".pi" / "extensions" / "project.js"
    for extension in (disabled, project):
        extension.parent.mkdir(parents=True)
        extension.write_text("export default () => {};\n", encoding="utf-8")
    henv.write_host_toml(
        f"""[plugins.toggle]
host = "pi"
native_ref = {json.dumps(str(disabled))}
visibility = "public"
enabled_by_default = true

[profiles.filtered]
host = "pi"
plugins_disable = ["toggle"]
"""
    )
    args = (override,) if override else ()
    expected_extensions = [str(project)] if replay else []
    if pre_trust_source:
        parent = agent_dir / "extensions" if pre_trust_source == "agent" else henv.root
        hook = parent / "trust-hook.js"
        hook.write_text(
            'export default (pi) => pi.on("project_trust", () => ({ trusted: "no" }));\n',
            encoding="utf-8",
        )
        expected_extensions.append(str(hook))
        if pre_trust_source == "caller":
            args += ("-e", str(hook))
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "pi-filtered", clone_a, *args)

    if replay is None:
        _assert_no_handoff(henv, pi_host, result, 4)
        error = _launch_error(henv, "pi", clone_a, args, profile="filtered")
        assert error.code == "project_trust_unresolved"
        assert error.message.encode() in result.stderr
    else:
        argv = _assert_handoff(henv, pi_host, result)["argv"]
        assert "--no-extensions" in argv
        assert sorted(_option_values(argv, "-e", "--extension")) == sorted(expected_extensions)


def test_pi_preserves_global_extension_without_approval_when_project_extension_is_disabled(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost
) -> None:
    henv = isolated_cli
    agent = henv.pi_agent_dir
    sibling = agent / "extensions" / "sibling.js"
    disabled = clone_a / ".pi" / "extensions" / "disabled.js"
    for extension in (sibling, disabled):
        extension.parent.mkdir(parents=True)
        extension.write_text("export default () => {};\n", encoding="utf-8")
    (agent / "trust.json").write_text(json.dumps({str(clone_a): True}), encoding="utf-8")
    henv.write_host_toml(
        f"""[plugins.toggle]
host = "pi"
native_ref = {json.dumps(str(disabled))}
visibility = "public"
enabled_by_default = true

[profiles.filtered]
host = "pi"
plugins_disable = ["toggle"]
"""
    )
    _assert_exit(_export(henv), 0)

    argv = _assert_handoff(henv, pi_host, _run_shim(henv, "pi-filtered", clone_a))["argv"]

    assert "--no-extensions" in argv
    assert _option_values(argv, "-e", "--extension") == [str(sibling)]


def test_pi_launch_sets_offline_even_if_machine_config_disables_it(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost
) -> None:
    henv = isolated_cli
    henv.env["PI_OFFLINE"] = "0"
    henv.write_host_toml("[hosts.pi]\noffline = false\n")
    _assert_exit(_export(henv), 0)

    capture = _assert_handoff(henv, pi_host, _run_shim(henv, "sheba-pi", clone_a))
    assert capture["env"]["PI_OFFLINE"] == "1"


@pytest.mark.parametrize(
    "models",
    [
        pytest.param(None, id="missing-file"),
        pytest.param('{"providers": {}}', id="missing-provider"),
        pytest.param('{"providers": {"corp": {}}}', id="missing-base-url"),
    ],
)
def test_pi_locked_provider_requires_native_endpoint_before_handoff(
    launch_catalog: HermeticEnv, clone_a: Path, pi_host: FakeHost, models: str | None
) -> None:
    henv = launch_catalog
    _grant_clone(henv, clone_a)
    path = henv.root / "pi-public-agent" / "models.json"
    if models is None:
        path.unlink()
    else:
        path.write_text(models, encoding="utf-8")
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "pi-corp", clone_a)
    _assert_no_handoff(henv, pi_host, result, 2)
    assert (
        b"native Pi provider endpoint could not be verified against allowed_origins"
        in result.stderr
    )


def test_pi_locked_project_route_cannot_mask_unverified_agent_endpoint(
    launch_catalog: HermeticEnv, clone_a: Path, pi_host: FakeHost
) -> None:
    henv = launch_catalog
    _grant_clone(henv, clone_a)
    project_dir = clone_a / ".pi"
    project_dir.mkdir()
    _write_pi_models(project_dir)
    (henv.root / "pi-public-agent" / "models.json").write_text(
        '{"providers": {"corp": {"baseUrl": "https://unexpected.example.invalid/v1"}}}',
        encoding="utf-8",
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "pi-corp", clone_a)
    _assert_no_handoff(henv, pi_host, result, 2)
    assert (
        b"native Pi provider endpoint could not be verified against allowed_origins"
        in result.stderr
    )


@pytest.mark.parametrize("ref_kind", ["file", "directory", "identifier"])
def test_pi_rejects_caller_extension_with_blocked_inode(
    launch_catalog: HermeticEnv, clone_a: Path, pi_host: FakeHost, ref_kind: str
) -> None:
    henv = launch_catalog
    extension = create_pi_fixture_extension(henv.root / "pi-public-agent" / "extensions" / "toggle")
    alias = henv.root / "alias.mjs"
    if ref_kind == "identifier":
        ref = "ext:toggle"
    elif ref_kind == "directory":
        ref = str(extension.parent)
    else:
        ref = str(extension)
    if ref_kind == "directory":
        alias = henv.root / "alias"
        alias.mkdir()
        (alias / "index.ts").hardlink_to(extension)
    else:
        alias.hardlink_to(extension)
    _append_host_toml(
        henv,
        f"""
[plugins.pi-private]
host = "pi"
native_ref = {json.dumps(ref)}
visibility = "granted-projects"
""",
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a, "--extension", str(alias))
    _assert_no_handoff(henv, pi_host, result, 4)
    assert b"caller extension matches an unauthorized or disabled Sheba plugin" in result.stderr


@pytest.mark.parametrize("host", ["pi", "codex"])
def test_check_observes_configured_native_root_and_redacts_labels(
    launch_catalog: HermeticEnv, clone_a: Path, host: str
) -> None:
    henv = launch_catalog
    provider, model = "/etc/x", "_".join(("ghp", "synthetic-test"))
    if host == "pi":
        henv.env["PI_CODING_AGENT_DIR"] = str(henv.root / "ambient-pi")
        root = henv.root / "pi-public-agent"
        (root / "settings.json").write_text(
            json.dumps({"defaultProvider": provider, "defaultModel": model}), encoding="utf-8"
        )
    else:
        henv.env["CODEX_HOME"] = str(henv.root / "ambient-codex")
        root = henv.codex_home
        (root / "config.toml").write_text(
            f"model_provider = {json.dumps(provider)}\nmodel = {json.dumps(model)}\n",
            encoding="utf-8",
        )

    result = _run(
        henv.root / "tools" / "sheba", henv, "check", "--host", host, "--json", cwd=clone_a
    )
    on_disk = _report(result)["on_disk"]
    assert str(root) in on_disk["affected_instances"]
    assert (on_disk["provider"], on_disk["model"]) == ("<redacted>", "<redacted>")


@pytest.mark.parametrize(
    "unauthorized",
    [
        pytest.param('\n[mcp_env.shadow]\nenv_var = "CORP_API_KEY"\n', id="mcp-env"),
        pytest.param(
            '\n[providers.shadow]\nprotocol = "openai-compatible"\n'
            'auth_kind = "api-key"\nbase_url = "https://shadow.example.invalid/v1"\n'
            'env_var = "CORP_API_KEY"\n',
            id="provider",
        ),
    ],
)
def test_required_provider_env_is_checked_after_scrubbing_duplicate_bindings(
    launch_catalog: HermeticEnv, clone_a: Path, pi_host: FakeHost, unauthorized: str
) -> None:
    henv = launch_catalog
    _grant_clone(henv, clone_a, "model:corp-fast", "provider:corp")
    _assert_exit(_export(henv), 0)
    capture = _assert_handoff(henv, pi_host, _run_shim(henv, "pi-corp", clone_a))
    assert capture["env"]["CORP_API_KEY"] == henv.env["CORP_API_KEY"]
    pi_host.capture.unlink()
    _exec_log(henv).unlink()

    _append_host_toml(henv, unauthorized)
    _assert_no_handoff(henv, pi_host, _run_shim(henv, "pi-corp", clone_a), 3)


@pytest.mark.parametrize("host", ["codex", "pi"])
@pytest.mark.parametrize(
    ("value", "scrubbed", "usable_hosts"),
    [
        pytest.param(None, False, (), id="unset"),
        pytest.param("", False, (), id="empty"),
        pytest.param("   ", False, (), id="ascii-whitespace"),
        pytest.param("synthetic-ok", True, (), id="scrubbed"),
        pytest.param("synthetic-ok", False, ("codex", "pi"), id="usable"),
        pytest.param("\ufeff", False, ("codex",), id="bom"),
        pytest.param("\u0085", False, ("pi",), id="nel"),
    ],
)
def test_public_api_key_requires_host_usable_env_at_resolution_and_handoff(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    pi_host: FakeHost,
    host: str,
    value: str | None,
    scrubbed: bool,
    usable_hosts: tuple[str, ...],
) -> None:
    henv = isolated_cli
    fake = codex_host if host == "codex" else pi_host
    env_var = "OPENAI_API_KEY"
    if value is not None:
        henv.env[env_var] = value
    config = (
        _CONFIG_V1 + '\n[defaults]\nmodel = "builtin-gpt"\n\n' + _PI_OPENAI_ROUTE + _PI_BUILTIN_GPT
    )
    if scrubbed:
        config += (
            '\n[mcp_env.shadow]\nenv_var = "OPENAI_API_KEY"\nvisibility = "granted-projects"\n'
        )
    henv.write_host_toml(config)

    # Resolution callers can enforce the binding before adapter projection. The
    # launch command checks the final environment after projection and scrubbing.
    usable = host in usable_hosts
    with nullcontext() if usable else pytest.raises(MissingBindingError) as denied:
        resolution = resolve_effective(
            load_config(clone_a, henv.env),
            effective_cwd=str(clone_a),
            env=henv.env,
            host=host,
            enforce_required_env_vars=True,
        )
        assert resolution.provider is not None
        assert resolution.provider.env_var == env_var
    if denied is not None:
        assert denied.value.code == "missing_env_var"
        assert denied.value.exit_code == 3

    result = _launch(henv, host, cwd=clone_a)
    if usable:
        _assert_exit(result, 0)
        assert result.stdout == _NATIVE_STDOUT
        assert _capture(fake)["env"][env_var] == value
    else:
        _assert_exit(result, 3)
        assert not result.stdout
        assert not fake.capture.exists()
        error = _launch_error(henv, host, clone_a, ())
        assert error.code == "missing_env_var"
        assert "after sanitization" in error.message
        assert error.message in result.stderr


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX environment bytes")
@pytest.mark.parametrize("locale", ["C.UTF-8", "C"], ids=["utf8", "ascii"])
@pytest.mark.parametrize("host", ["pi", "codex"])
def test_exported_shim_rejects_utf8_whitespace_api_key(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    pi_host: FakeHost,
    locale: str,
    host: str,
) -> None:
    henv = isolated_cli
    fake = pi_host if host == "pi" else codex_host
    henv.env.update(LC_ALL=locale, PYTHONUTF8="0", PYTHONCOERCECLOCALE="0")
    henv.write_host_toml(
        _CONFIG_V1
        + '\n[defaults]\nmodel = "builtin-gpt"\n\n'
        + _PI_OPENAI_ROUTE.replace("OPENAI_API_KEY", "FIXTURE_AUTH")
        + _PI_BUILTIN_GPT
    )
    _assert_exit(_export(henv), ExitCode.SUCCESS)

    henv.env["FIXTURE_AUTH"] = os.fsdecode(b"\xe3\x80\x80")
    denied = _run_shim(henv, f"sheba-{host}", clone_a)
    _assert_no_handoff(henv, fake, denied, ExitCode.MISSING_BINDING)
    assert not fake.capture.exists()
    assert not denied.stdout
    assert b"required provider environment variable is missing after sanitization" in denied.stderr

    henv.env["FIXTURE_AUTH"] = "synthetic-ok"
    capture = _assert_handoff(henv, fake, _run_shim(henv, f"sheba-{host}", clone_a))
    assert capture["env"]["FIXTURE_AUTH"] == "synthetic-ok"


def _codex_config(argv: list[str]) -> dict[str, Any]:
    config = {}
    for setting in _option_values(argv, "-c", "--config"):
        name, separator, value = setting.partition("=")
        assert separator, setting
        try:
            parsed = tomllib.loads(f"value = {value}")["value"]
        except tomllib.TOMLDecodeError:
            # Codex also accepts unquoted string values in -c overrides.
            parsed = value.strip()
        config[name.strip()] = parsed
    return config


def _codex_plugins(config: dict[str, Any], argv: list[str]) -> dict[str, bool]:
    assert all(arg.partition("=")[0] not in {"--enable", "--disable"} for arg in argv)
    table = config.get("plugins")
    if isinstance(table, dict):
        return {
            ref: entry["enabled"]
            for ref, entry in table.items()
            if isinstance(entry, dict) and isinstance(entry.get("enabled"), bool)
        }
    return {
        key.removeprefix('plugins."').removesuffix('".enabled'): value
        for key, value in config.items()
        if key.startswith('plugins."') and key.endswith('".enabled')
    }


@pytest.mark.parametrize(
    ("model_args", "model"),
    [
        pytest.param(("--model", "native-v2"), "native-v2", id="model-flag"),
        pytest.param(("-c", r'model="gpt-5.\x34"'), "gpt-5.4", id="toml-hex-escape"),
    ],
)
def test_zero_config_codex_preserves_caller_model_and_provider(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    model_args: tuple[str, ...],
    model: str,
) -> None:
    henv = isolated_cli
    _assert_exit(_export(henv), 0)
    result = _run_shim(
        henv, "sheba-codex", clone_a, *model_args, "-c", 'model_provider="native-route"'
    )

    capture = _assert_handoff(henv, codex_host, result)
    config = _codex_config(capture["argv"])
    assert (config["model"], config["model_provider"]) == (model, "native-route")
    assert not _option_values(capture["argv"], "-m", "--model")


@pytest.mark.parametrize(
    ("key", "value", "scope"),
    [
        pytest.param("model", "fixture-model", "model:fixture-model", id="model"),
        pytest.param("model_provider", "demo", "provider:demo", id="provider"),
    ],
)
@pytest.mark.parametrize("quoted", [True, False], ids=["quoted", "bare"])
def test_codex_config_model_and_provider_keys_are_literal(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    key: str,
    value: str,
    scope: str,
    quoted: bool,
) -> None:
    henv = isolated_cli
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"

[providers.demo]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "granted-projects"

[models.baseline-model]
provider = "openai"
remote_id = "baseline-model"
visibility = "public"

[models.fixture-model]
provider = "openai"
remote_id = "fixture-model"
visibility = "granted-projects"
"""
    )
    (henv.codex_home / "config.toml").write_text(
        'model = "baseline-model"\nmodel_provider = "openai"\n'
        + _codex_provider_registration("demo", _PUBLIC_URL),
        encoding="utf-8",
    )
    bare = f'{key}="{value}"'
    if quoted:
        error = _launch_error(henv, "codex", clone_a, ("-c", bare))
        assert error.code == f"grant_required:{scope}"
    else:
        _grant_clone(henv, clone_a, scope)
    _assert_exit(_export(henv), 0)

    override = f'"{key}"="{value}"' if quoted else bare
    result = _run_shim(henv, "sheba-codex", clone_a, "-c", override)

    argv = _assert_handoff(henv, codex_host, result)["argv"]
    config = _codex_config(argv)
    if quoted:
        assert override in _option_values(argv, "-c", "--config")
        assert key not in config
    else:
        assert config[key] == value


@pytest.mark.parametrize(
    "args",
    [
        pytest.param(("-m", "gpt-5.4", "-c", 'model="gpt-5.2"'), id="flag-first"),
        pytest.param(("-c", 'model="gpt-5.2"', "-m", "gpt-5.4"), id="flag-last"),
        pytest.param(("-c", "model=gpt-5.2", "-c", "model=gpt-5.4"), id="repeated-config"),
        pytest.param(("-c", r'model="gpt-5.\x34"'), id="toml-hex-escape"),
    ],
)
@pytest.mark.parametrize("winner_public", [True, False], ids=["public-winner", "opt-in-winner"])
def test_codex_standalone_projects_and_authorizes_the_winning_model(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    args: tuple[str, ...],
    winner_public: bool,
) -> None:
    henv = isolated_cli
    winner, loser = ("public", "project-opt-in") if winner_public else ("project-opt-in", "public")
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"

[models."gpt-5.2"]
provider = "openai"
remote_id = "gpt-5.2"
visibility = "{loser}"

[models."gpt-5.4"]
provider = "openai"
remote_id = "gpt-5.4"
visibility = "{winner}"
"""
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-codex", clone_a, *args)

    if winner_public:
        capture = _assert_handoff(henv, codex_host, result)
        assert _codex_config(capture["argv"])["model"] == "gpt-5.4"
        assert not _option_values(capture["argv"], "-m", "--model")
    else:
        _assert_no_handoff(henv, codex_host, result, 4)
        error = _launch_error(henv, "codex", clone_a, args)
        assert error.code == "project_opt_in_required:model:gpt-5.4"
        assert error.message.encode() in result.stderr


@pytest.mark.parametrize(
    "args",
    [
        pytest.param(("-m", "first", "--model", "second", "--no-daemon"), id="mixed-aliases"),
        pytest.param(("-m", "same", "-m", "same", "--no-daemon"), id="identical-values"),
        pytest.param(("--model=first", "-m", "second"), id="attached-value"),
        pytest.param(("-C", ".", "--cd", "."), id="directory-short-first"),
        pytest.param(("--cd=.", "-C", "."), id="directory-long-first"),
        pytest.param(("-p", "demo", "--profile=demo"), id="profile-short-first"),
        pytest.param(("--profile", "demo", "-p", "demo"), id="profile-long-first"),
        pytest.param(("--no-daemon=true",), id="boolean-value"),
        pytest.param(("-C", ".", "--cd", ".", "exec"), id="root-directory"),
        pytest.param(("--listen", "stdio://", "exec"), id="root-listen"),
        pytest.param(("--sandbox", "unrecognized", "exec"), id="root-sandbox-value"),
        pytest.param(("exec", "-C", ".", "--cd", "."), id="exec-directory"),
        pytest.param(("-m", "a", "--model", "b", "exec"), id="root-model"),
        pytest.param(("exec", "-m", "a", "--model", "b"), id="exec-model"),
        pytest.param(("-p", "a", "--profile=b", "exec"), id="root-profile"),
        pytest.param(("exec", "--json", "--json"), id="exec-json"),
        pytest.param(("exec", "--ephemeral", "--ephemeral"), id="exec-ephemeral"),
        pytest.param(("exec", "--color", "never", "--color", "never"), id="exec-color"),
        pytest.param(("exec", "fork"), id="exec-fork-missing-session"),
        pytest.param(
            ("exec", "review", "--uncommitted", "--base", "main"), id="exec-review-conflict"
        ),
        pytest.param(("exec", "review", "--title", "review"), id="exec-review-title-only"),
        pytest.param(("review", "--title", "review"), id="review-title-only"),
        pytest.param(("review", "--uncommitted", "--base", "main"), id="review-conflict"),
        pytest.param(("review", "one", "two"), id="review-extra-positional"),
        pytest.param(
            ("exec", "--approve-for-me", "--sandbox", "read-only"), id="exec-approval-conflict"
        ),
        pytest.param(("exec", "--profile", "with.dot"), id="exec-profile-dot"),
        pytest.param(("exec", "one", "two"), id="exec-extra-positional"),
        pytest.param(("exec", "--sandbox", "bad", "--help"), id="exec-invalid-sandbox-before-help"),
        pytest.param(("exec", "one", "two", "--help"), id="exec-extra-positional-before-help"),
    ],
)
def test_codex_rejects_invalid_option_counts_and_arity_before_projection(
    isolated_cli: HermeticEnv, clone_a: Path, codex_host: FakeHost, args: tuple[str, ...]
) -> None:
    henv = isolated_cli
    _assert_exit(_export(henv), 0)
    result = _run_shim(henv, "sheba-codex", clone_a, *args)

    _assert_no_handoff(henv, codex_host, result, 2)
    with patch("sheba.hosts.codex.CodexAdapter.build_launch_projection") as project:
        error = _launch_error(henv, "codex", clone_a, args)
    project.assert_not_called()
    assert error.code == "invalid_arguments"
    assert error.message.encode() in result.stderr


@pytest.mark.parametrize(
    "args",
    [
        pytest.param(("-C", ".", "exec", "--cd", "."), id="directory"),
        pytest.param(("-m", "a", "exec", "--model", "b"), id="model"),
        pytest.param(("-p", "a", "exec", "--profile", "b"), id="profile"),
        pytest.param(("--sandbox", "read-only", "exec"), id="root-sandbox-read-only"),
        pytest.param(("--sandbox", "workspace-write", "exec"), id="root-sandbox-workspace-write"),
        pytest.param(
            ("--sandbox", "danger-full-access", "exec"), id="root-sandbox-danger-full-access"
        ),
        pytest.param(
            ("exec", "--color", "never", "-m", "a", "resume", "-m", "b"), id="exec-resume"
        ),
        pytest.param(("exec", "review", "--base", "main", "--title", "review"), id="review-base"),
        pytest.param(("exec", "-hV"), id="exec-help-cluster"),
        pytest.param(("--help", "exec", "one", "two"), id="root-help-before-exec-positionals"),
        pytest.param(("exec", "-c", "invalid", "--help"), id="exec-help-after-invalid-config"),
        pytest.param(("exec", "--profile", "UPPER"), id="exec-profile-uppercase"),
        pytest.param(("exec", "--profile", "_demo"), id="exec-profile-leading-underscore"),
        pytest.param(("exec", "--profile", "a" * 65), id="exec-profile-long"),
    ],
)
def test_codex_valid_exec_arguments_reach_backend_policy(
    isolated_cli: HermeticEnv, clone_a: Path, codex_host: FakeHost, args: tuple[str, ...]
) -> None:
    henv = isolated_cli
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-codex", clone_a, *args)

    _assert_no_handoff(henv, codex_host, result, 4)
    error = _launch_error(henv, "codex", clone_a, args)
    assert error.code == "unsupported_codex_backend"
    assert error.message.encode() in result.stderr


def test_codex_root_help_takes_precedence_over_invalid_config(
    isolated_cli: HermeticEnv, clone_a: Path, codex_host: FakeHost
) -> None:
    henv = isolated_cli
    args = ("-c", "invalid", "--help")
    result = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "codex", "--", *args, cwd=clone_a
    )

    argv = _assert_handoff(henv, codex_host, result)["argv"]
    assert argv[-len(args) :] == list(args)


@pytest.mark.parametrize("command", [(), ("exec",)], ids=["root", "exec"])
@pytest.mark.parametrize(
    "options",
    [
        pytest.param(("--enable=",), id="enable-empty-inline"),
        pytest.param(("--disable=",), id="disable-empty-inline"),
        pytest.param(("--enable", ""), id="enable-empty-value"),
        pytest.param(("--disable", ""), id="disable-empty-value"),
        pytest.param(("--enable", " "), id="enable-whitespace"),
        pytest.param(("--enable", "a,"), id="enable-trailing-comma"),
        pytest.param(("--disable", ",a"), id="disable-leading-comma"),
    ],
)
def test_codex_launch_rejects_empty_feature_names_before_handoff(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    command: tuple[str, ...],
    options: tuple[str, ...],
) -> None:
    henv = isolated_cli
    args = (*command, *options)
    result = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "codex", "--", *args, cwd=clone_a
    )

    _assert_no_handoff(henv, codex_host, result, 2)
    error = _launch_error(henv, "codex", clone_a, args)
    assert error.code == "invalid_arguments"
    assert error.message.encode() in result.stderr


@pytest.mark.parametrize(
    "command",
    [(), ("exec",), ("review",), ("app-server", "--stdio"), ("--remote", "ws://127.0.0.1:1234")],
    ids=["root", "exec", "review", "app-server-stdio", "remote"],
)
@pytest.mark.parametrize(
    "options",
    [
        pytest.param(("--enable", "no_such_p27_feature"), id="enable-unknown"),
        pytest.param(("--disable", "no_such_p27_feature"), id="disable-unknown"),
        pytest.param(("--enable", "foo"), id="enable-foo"),
        pytest.param(("--disable", "bar"), id="disable-bar"),
        pytest.param(("--enable", "hooks", "--enable", "no_such_p27_feature"), id="repeat-enable"),
    ],
)
def test_codex_launch_rejects_unknown_feature_names_before_handoff(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    command: tuple[str, ...],
    options: tuple[str, ...],
) -> None:
    henv = isolated_cli
    args = (*command, *options)
    result = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "codex", "--", *args, cwd=clone_a
    )

    _assert_no_handoff(henv, codex_host, result, 2)
    error = _launch_error(henv, "codex", clone_a, args)
    assert error.code == "invalid_arguments"
    assert error.message.encode() in result.stderr
    assert options[-1].encode() not in result.stdout + result.stderr


@pytest.mark.parametrize("command", [(), ("app-server", "--stdio")], ids=["root", "foreground"])
@pytest.mark.parametrize("toggle", ["--enable", "--disable"])
def test_codex_launch_rejects_tool_registry_as_boolean_feature(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    command: tuple[str, ...],
    toggle: str,
) -> None:
    henv = isolated_cli
    # Configure the public home so the foreground invocation can otherwise launch.
    henv.write_host_toml(
        _CONFIG_V1
        + f"\n[hosts.codex.public]\ncodex_home = {json.dumps(str(henv.codex_public_home))}\n"
    )
    args = (*command, toggle, "tool_registry")
    result = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "codex", "--", *args, cwd=clone_a
    )

    _assert_no_handoff(henv, codex_host, result, 2)
    error = _launch_error(henv, "codex", clone_a, args)
    assert error.code == "invalid_arguments"
    assert error.message.encode() in result.stderr
    assert b"tool_registry" not in result.stdout + result.stderr


@pytest.mark.parametrize(
    ("args", "exit_code"),
    [
        pytest.param(("--remote-auth-token-env", "EXAMPLE"), 2, id="auth-without-remote"),
        pytest.param(("--remote-auth-token-env", ""), 2, id="auth-empty-value"),
        pytest.param(("--remote-auth-token-env=",), 2, id="auth-empty-inline"),
        pytest.param(
            ("--remote", "ws://127.0.0.1:1234", "--remote-auth-token-env", ""),
            2,
            id="remote-with-empty-auth-value",
        ),
        pytest.param(
            ("--remote", "ws://127.0.0.1:1234", "--remote-auth-token-env="),
            2,
            id="remote-with-empty-inline-auth",
        ),
        pytest.param(
            ("--remote", "ws://127.0.0.1:1234", "--remote-auth-token-env", "EXAMPLE"),
            4,
            id="complete-remote",
        ),
        pytest.param(("--enable", "hooks"), 0, id="enable-named-feature"),
        pytest.param(("--disable", "shell_snapshot"), 0, id="disable-named-feature"),
        pytest.param(("--enable", "web_search_request"), 0, id="legacy-feature-alias"),
        pytest.param(("--enable", "guardianv2.thread_context"), 0, id="dotted-feature"),
        pytest.param(("--enable=", "--help"), 0, id="help-with-empty-feature"),
        pytest.param(
            ("--enable", "no_such_p27_feature", "--help"), 0, id="help-with-unknown-feature"
        ),
        pytest.param(
            ("--enable", "no_such_p27_feature", "--version"), 0, id="version-with-unknown-feature"
        ),
        pytest.param(("--enable", "tool_registry", "--help"), 0, id="help-with-table-feature"),
        pytest.param(
            ("--enable", "tool_registry", "--version"), 0, id="version-with-table-feature"
        ),
        pytest.param(
            ("--remote-auth-token-env", "EXAMPLE", "--help"), 0, id="help-with-incomplete-remote"
        ),
    ],
)
def test_codex_launch_checks_root_startup_options(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    args: tuple[str, ...],
    exit_code: int,
) -> None:
    henv = isolated_cli
    result = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "codex", "--", *args, cwd=clone_a
    )

    if exit_code == 0:
        argv = _assert_handoff(henv, codex_host, result)["argv"]
        assert argv[-len(args) :] == list(args)
        assert not result.stderr
    else:
        _assert_no_handoff(henv, codex_host, result, exit_code)
        error = _launch_error(henv, "codex", clone_a, args)
        assert error.code == {2: "invalid_arguments", 4: "unsupported_codex_backend"}[exit_code]
        assert error.message.encode() in result.stderr


@pytest.mark.parametrize(
    ("args", "exit_code", "message"),
    [
        pytest.param(
            ("--version", "--model", "missing-public"),
            3,
            "missing model binding",
            id="version-before-model",
        ),
        pytest.param(
            ("--model", "missing-public", "--version"),
            3,
            "missing model binding",
            id="version-after-model",
        ),
        pytest.param(
            ("--help", "--model", "missing-public"),
            3,
            "missing model binding",
            id="help-before-model",
        ),
        pytest.param(
            ("--model", "missing-public", "--help"),
            3,
            "missing model binding",
            id="help-after-model",
        ),
        pytest.param(
            ("-V", "-m", "missing-public"), 3, "missing model binding", id="short-options"
        ),
        pytest.param(
            ("--version", "--model=missing-public"), 3, "missing model binding", id="inline-model"
        ),
        pytest.param(
            ("--version", "--profile", "missing-profile"),
            3,
            "missing profile binding",
            id="missing-profile",
        ),
        pytest.param(
            ("--version", "--model", "private-model"),
            4,
            "requires a clone grant",
            id="private-model",
        ),
        pytest.param(
            ("exec", "-c", "invalid", "--help"),
            4,
            "backend mode lacks verified isolation",
            id="exec-invalid-config",
        ),
        pytest.param(
            ("--help", "exec", "one", "two"),
            4,
            "backend mode lacks verified isolation",
            id="exec-extra-positionals",
        ),
        pytest.param(("-c", "invalid", "--help"), 0, None, id="root-invalid-config"),
        pytest.param(
            ("--version", "--", "--model", "missing-public"), 0, None, id="after-double-dash"
        ),
        pytest.param(("--version",), 0, None, id="bare-version"),
        pytest.param(("--help",), 0, None, id="bare-help"),
    ],
)
def test_codex_mixed_metadata_resolves_model_and_profile_selectors(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    args: tuple[str, ...],
    exit_code: int,
    message: str | None,
) -> None:
    henv = isolated_cli
    (clone_a / "sheba.toml").write_text(_CONFIG_V1, encoding="utf-8")
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.fixture]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"

[models.private-model]
provider = "fixture"
remote_id = "private-model"
visibility = "granted-projects"
"""
    )

    result = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "codex", "--", *args, cwd=clone_a
    )

    if message is not None:
        _assert_no_handoff(henv, codex_host, result, exit_code)
        assert message.encode() in result.stderr
    else:
        _assert_exit(result, exit_code)
        assert _exec_log(henv).is_file()
        assert _capture(codex_host)["argv"][-len(args) :] == list(args)


def test_codex_accepts_repeatable_config_and_option_like_prompt(
    isolated_cli: HermeticEnv, clone_a: Path, codex_host: FakeHost
) -> None:
    henv = isolated_cli
    _assert_exit(_export(henv), 0)
    result = _run_shim(
        henv,
        "sheba-codex",
        clone_a,
        "-c",
        'model="baseline-model"',
        "-c",
        'model="fixture-model"',
        "--",
        "--no-daemon=true",
    )

    argv = _assert_handoff(henv, codex_host, result)["argv"]
    assert argv[-2:] == ["--", "--no-daemon=true"]
    assert _codex_config(argv[:-2])["model"] == "fixture-model"


@pytest.mark.parametrize(
    "flags,equals",
    [
        pytest.param(("-p", "-m", "-c", "-C"), False, id="short"),
        pytest.param(("--profile", "--model", "--config", "--cd"), False, id="long"),
        pytest.param(("-p", "-m", "-c", "-C"), True, id="short-equals"),
        pytest.param(("--profile", "--model", "--config", "--cd"), True, id="long-equals"),
    ],
)
@pytest.mark.parametrize("verdict", ["accepted", "endpoint-lock", "ungranted-cwd"])
def test_codex_aliases_have_equivalent_selection_and_security_verdicts(
    launch_catalog: HermeticEnv,
    clone_a: Path,
    clone_b: Path,
    codex_host: FakeHost,
    flags: tuple[str, ...],
    equals: bool,
    verdict: str,
) -> None:
    henv = launch_catalog
    (henv.root / "codex-corp-home" / "config.toml").write_text(
        _codex_provider_registration("corp", _CORP_URL), encoding="utf-8"
    )
    _grant_clone(henv, clone_a)
    _assert_exit(_export(henv), 0)
    from_dir, to_dir = (clone_a, clone_b) if verdict == "ungranted-cwd" else (clone_b, clone_a)
    endpoint = "https://unapproved.example.invalid/v1" if verdict == "endpoint-lock" else _CORP_URL
    values = ("corp", "corp-next", f'model_providers.corp.base_url="{endpoint}"', str(to_dir))
    args = []
    for flag, value in zip(flags, values, strict=True):
        args.extend((f"{flag}={value}",) if equals else (flag, value))
    result = _run_shim(henv, "sheba-codex", from_dir, *args)
    if verdict == "accepted":
        capture = _assert_handoff(henv, codex_host, result)
        argv = capture["argv"]
        config = _codex_config(argv)
        assert (config["model_provider"], config["model"]) == ("corp", "corp-next-v3")
        assert config["model_providers.corp.base_url"] == _CORP_URL
        assert capture["cwd"] == str(to_dir.resolve())
        assert capture["env"]["CODEX_HOME"] == str(henv.root / "codex-corp-home")
        assert _codex_plugins(config, argv)[_CORP_PLUGIN] is True
    else:
        _assert_no_handoff(henv, codex_host, result, 2 if verdict == "endpoint-lock" else 4)


@pytest.mark.parametrize("args", [("--oss",), ("--local-provider", "ollama")])
def test_codex_rejects_unmanaged_provider_overrides(
    launch_catalog: HermeticEnv, clone_a: Path, codex_host: FakeHost, args: tuple[str, ...]
) -> None:
    henv = launch_catalog
    _grant_clone(henv, clone_a)
    _assert_exit(_export(henv), 0)
    _assert_no_handoff(henv, codex_host, _run_shim(henv, "sheba-codex", clone_a, *args), 2)


@pytest.mark.parametrize(
    "entry,provider,remote_model,toggle,private_plugin",
    [
        ("sheba-codex", "public_default", _PUBLIC_REMOTE, True, False),
        ("codex-public", "public_default", _PUBLIC_REMOTE, False, False),
        ("codex-corp", "corp", _CORP_REMOTE, False, True),
    ],
)
def test_bare_codex_always_requests_standalone_and_projects_model_and_plugin_state(
    launch_catalog: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    entry: str,
    provider: str,
    remote_model: str,
    toggle: bool,
    private_plugin: bool,
) -> None:
    henv = launch_catalog
    native_home = {
        "sheba-codex": henv.codex_home,
        "codex-public": henv.codex_public_home,
        "codex-corp": henv.root / "codex-corp-home",
    }[entry]
    (native_home / "config.toml").write_text(
        _codex_provider_registration(provider, _CORP_URL if provider == "corp" else _PUBLIC_URL),
        encoding="utf-8",
    )
    _grant_clone(henv, clone_a)
    _assert_exit(_export(henv), 0)
    capture = _assert_handoff(henv, codex_host, _run_shim(henv, entry, clone_a))
    argv = capture["argv"]
    assert "--no-daemon" in argv
    config = _codex_config(argv)
    assert (config["model_provider"], config["model"]) == (provider, remote_model)
    plugins = _codex_plugins(config, argv)
    assert plugins[_PUBLIC_PLUGIN] is True
    assert plugins[_TOGGLE_PLUGIN] is toggle
    if private_plugin:
        assert plugins[_CORP_PLUGIN] is True
    else:
        assert not plugins.get(_CORP_PLUGIN, False)


_CODEX_ROOT_PROMPT = "Summarize the sample project."


@pytest.mark.parametrize(
    "prefix",
    [
        pytest.param(("--no-daemon",), id="standalone"),
        pytest.param((), id="bare"),
        pytest.param(("--",), id="delimited"),
    ],
)
def test_codex_interactive_root_prompt_uses_standalone(
    launch_catalog: HermeticEnv, clone_a: Path, codex_host: FakeHost, prefix: tuple[str, ...]
) -> None:
    henv = launch_catalog
    (henv.codex_home / "config.toml").write_text(
        _codex_provider_registration("public_default", _PUBLIC_URL), encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)
    args = (*prefix, _CODEX_ROOT_PROMPT)

    result = _run_shim(henv, "sheba-codex", clone_a, *args)

    argv = _assert_handoff(henv, codex_host, result)["argv"]
    assert argv[-len(args) :] == list(args)
    assert argv.count("--no-daemon") == 1
    assert _codex_config(argv)["model"] == _PUBLIC_REMOTE


@pytest.mark.parametrize(
    ("args", "exit_code"),
    [
        pytest.param(("future-daemon",), 4, id="future-daemon"),
        pytest.param(("unknown-subcmd",), 4, id="unknown-subcmd"),
        pytest.param(("frobnicate",), 4, id="frobnicate"),
        pytest.param(
            ("--remote", "https://remote.example.invalid", _CODEX_ROOT_PROMPT), 4, id="remote"
        ),
        pytest.param(("--code-mode-host", "remote"), 4, id="code-mode-host"),
        pytest.param(("--worktree", _CODEX_ROOT_PROMPT), 4, id="worktree"),
        pytest.param(("app-server", "daemon", "start"), 4, id="managed-daemon"),
        pytest.param((_CODEX_ROOT_PROMPT, "extra"), 2, id="extra-positional"),
        pytest.param(("--", _CODEX_ROOT_PROMPT, "extra"), 2, id="extra-delimited-positional"),
    ],
)
def test_codex_interactive_root_prompt_preserves_backend_and_arity_checks(
    launch_catalog: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    args: tuple[str, ...],
    exit_code: int,
) -> None:
    henv = launch_catalog
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-codex", clone_a, *args)

    _assert_no_handoff(henv, codex_host, result, exit_code)
    if exit_code == 4:
        assert b"backend mode lacks verified isolation" in result.stderr
    else:
        assert b"too many Codex positional arguments" in result.stderr


def test_codex_standalone_disables_unauthorized_native_plugins_after_revoke(
    launch_catalog: HermeticEnv, clone_a: Path, codex_host: FakeHost
) -> None:
    henv = launch_catalog
    auto_plugin = "auto-private@local-market"
    _append_host_toml(
        henv,
        f"""
[plugins.auto-private]
host = "codex"
native_ref = "{auto_plugin}"
visibility = "granted-projects"
enabled_by_default = true
""",
    )
    private_plugins = (auto_plugin, _CORP_PLUGIN, _CLONE_PLUGIN)
    native = henv.codex_home / "config.toml"
    original = _codex_provider_registration("public_default", _PUBLIC_URL) + "".join(
        f'[plugins."{ref}"]\nenabled = true\n' for ref in private_plugins
    )
    native.write_text(original, encoding="utf-8")
    sheba = henv.root / "tools" / "sheba"
    _assert_exit(_export(henv), 0)

    def launch_plugins() -> dict[str, bool]:
        result = _run_shim(henv, "sheba-codex", clone_a)
        argv = _assert_handoff(henv, codex_host, result)["argv"]
        codex_host.capture.unlink()
        _exec_log(henv).unlink()
        return _codex_plugins(_codex_config(argv), argv)

    plugins = launch_plugins()
    assert all(plugins[ref] is False for ref in private_plugins)
    grant = _run(sheba, henv, "grant", "--scope", "plugin:auto-private", "--json", cwd=clone_a)
    assert _report(grant)["status"] == "granted"
    assert launch_plugins()[auto_plugin] is True

    revoke = _run(sheba, henv, "grant", "--revoke", "--json", cwd=clone_a)
    assert _report(revoke)["status"] == "revoked"
    plugins = launch_plugins()
    assert all(plugins[ref] is False for ref in private_plugins)
    assert native.read_text(encoding="utf-8") == original


@pytest.fixture
def native_defaults_catalog(launch_catalog: HermeticEnv) -> HermeticEnv:
    henv = launch_catalog
    global_config = henv.sheba_global_dir / "config.toml"
    henv.write_global_config(
        global_config.read_text(encoding="utf-8").replace('[defaults]\nmodel = "public-fast"\n', "")
    )
    return henv


@pytest.mark.parametrize("source", ["native-provider", "native-model", "legacy-profile"])
def test_codex_standalone_rejects_unauthorized_native_defaults(
    native_defaults_catalog: HermeticEnv, clone_a: Path, codex_host: FakeHost, source: str
) -> None:
    henv = native_defaults_catalog
    private_provider = 'model_provider = "corp"\n'
    native = henv.codex_home / "config.toml"
    if source == "native-provider":
        native.write_text(private_provider, encoding="utf-8")
    elif source == "native-model":
        _append_host_toml(
            henv,
            """
[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"

[models.private-native]
provider = "openai"
remote_id = "private-native-v1"
visibility = "granted-projects"
""",
        )
        native.write_text('model = "private-native-v1"\n', encoding="utf-8")
    else:
        native.write_text(
            'profile = "native"\n[profiles.native]\n' + private_provider, encoding="utf-8"
        )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-codex", clone_a)
    _assert_no_handoff(henv, codex_host, result, 4)
    assert b"native default" in result.stderr
    if source == "native-model":
        assert b"native default model requires authorization" in result.stderr


def test_codex_standalone_constrains_native_model_to_implicit_openai_provider(
    isolated_cli: HermeticEnv, clone_a: Path, codex_host: FakeHost
) -> None:
    henv = isolated_cli
    henv.env["OPENAI_API_KEY"] = "synthetic-openai-route-key"
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.openai]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "OPENAI_API_KEY"
base_url = "https://api.openai.com/v1"
visibility = "public"

[providers.other]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "OTHER_API_KEY"
base_url = "https://other.example.invalid/v1"
visibility = "public"

[models.other-model]
provider = "other"
remote_id = "gpt-5.4"
visibility = "public"
"""
    )
    (henv.codex_home / "config.toml").write_text('model = "gpt-5.4"\n', encoding="utf-8")
    _assert_exit(_export(henv), 0)

    capture = _assert_handoff(henv, codex_host, _run_shim(henv, "sheba-codex", clone_a))

    assert capture["env"]["OPENAI_API_KEY"] == henv.env["OPENAI_API_KEY"]
    assert "OTHER_API_KEY" not in capture["env"]


@pytest.mark.parametrize(
    "args",
    [pytest.param((), id="standalone"), pytest.param(("app-server", "--stdio"), id="app-server")],
)
@pytest.mark.parametrize(
    ("case", "expected_exit", "error_code"),
    [
        ("private", 4, "native_default_denied"),
        ("pi-only", 3, "host_provider_mismatch"),
        ("default-url-override", 2, "endpoint_lock_violation"),
        ("custom-url-override", 2, "endpoint_lock_violation"),
        ("missing-env", 3, "missing_env_var"),
        ("scrubbed-env", 3, "missing_env_var"),
    ],
)
def test_codex_checks_implicit_openai_provider_before_handoff(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    args: tuple[str, ...],
    case: str,
    expected_exit: int,
    error_code: str,
) -> None:
    henv = isolated_cli
    visibility = "granted-projects" if case == "private" else "public"
    config = (
        _CONFIG_V1
        + f"""
[hosts.codex.public]
codex_home = {json.dumps(str(henv.codex_public_home))}

[providers.openai]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "OPENAI_API_KEY"
visibility = "{visibility}"
"""
    )
    if case != "missing-env":
        henv.env["OPENAI_API_KEY"] = "synthetic-codex-openai-key"
    if case == "pi-only":
        config += 'hosts = ["pi"]\n'
    if case == "scrubbed-env":
        config += (
            '\n[mcp_env.shadow]\nenv_var = "OPENAI_API_KEY"\nvisibility = "granted-projects"\n'
        )

    native = ""
    if case == "default-url-override":
        config += f'base_url = "{_CORP_URL}"\nallowed_origins = ["{_CORP_ORIGIN}"]\n'
        native = 'openai_base_url = "https://api.openai.com/v1"\n'
    elif case == "custom-url-override":
        config += (
            'base_url = "https://api.openai.com/v1"\nallowed_origins = ["https://api.openai.com"]\n'
        )
        native = f'openai_base_url = "{_CORP_URL}"\n'
    henv.write_host_toml(config)
    native_home = henv.codex_public_home if args else henv.codex_home
    (native_home / "config.toml").write_text(native, encoding="utf-8")
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-codex", clone_a, *args)

    _assert_no_handoff(henv, codex_host, result, expected_exit)
    error = _launch_error(henv, "codex", clone_a, args)
    assert error.code == (
        "reused_daemon_requires_public" if args and case == "private" else error_code
    )
    assert error.message.encode() in result.stderr


_CHATGPT_API = "https://chatgpt.com/backend-api/codex"
_CODEX_OPENAI_LOCK = (
    _CONFIG_V1
    + f"""
[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"
allowed_origins = ["https://chatgpt.com"]
base_url = "{_CHATGPT_API}"
"""
)


@pytest.mark.parametrize(
    ("filename", "fault", "suffix"),
    [
        pytest.param("config.toml", None, "", id="user-config"),
        pytest.param("managed_config.toml", None, "", id="managed-config"),
        pytest.param("requirements.toml", None, "", id="requirements"),
        pytest.param("config.toml", None, "?channel=stable", id="query"),
        pytest.param("config.toml", None, "#preview", id="fragment"),
        pytest.param("config.toml", None, "?channel=stable#preview", id="query-and-fragment"),
        pytest.param("config.toml", "catalog-host", "", id="unsupported-catalog-host"),
        pytest.param("config.toml", "catalog-origin", "", id="catalog-outside-allowlist"),
        pytest.param("config.toml", "extra-key", "", id="unsupported-provider-field"),
        pytest.param("config.toml", "api-origin", "", id="api-outside-allowlist"),
    ],
)
def test_codex_standalone_locks_builtin_openai_catalog_and_api_origins(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    filename: str,
    fault: str | None,
    suffix: str,
) -> None:
    henv = isolated_cli
    henv.write_host_toml(_CODEX_OPENAI_LOCK)
    api_url = "https://evil.example.invalid/v1" if fault == "api-origin" else _CHATGPT_API
    catalog_url = {
        "catalog-host": "https://evil.example.invalid/models",
        "catalog-origin": "https://chat.openai.com/backend-api/codex/models",
    }.get(fault, f"{_CHATGPT_API}/models{suffix}")
    config = f'openai_base_url = "{api_url}"\n'
    catalog = f'[model_providers.openai]\nmodel_catalog_url = "{catalog_url}"\n'
    if fault == "extra-key":
        catalog += f'base_url = "{_CHATGPT_API}"\n'
    if filename == "config.toml":
        config += catalog
    else:
        (henv.codex_home / filename).write_text(catalog, encoding="utf-8")
    (henv.codex_home / "config.toml").write_text(config, encoding="utf-8")
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-codex", clone_a)

    if fault is None:
        _assert_handoff(henv, codex_host, result)
    else:
        _assert_no_handoff(henv, codex_host, result, 2)
        error = _launch_error(henv, "codex", clone_a, ())
        assert error.code == "endpoint_lock_violation"
        assert error.message.encode() in result.stderr


@pytest.mark.parametrize(
    ("wire_api", "api_origin", "expected_exit"),
    [
        pytest.param("responses", "https://api.openai.com", 0, id="default-wire-api"),
        pytest.param("chat", "https://api.openai.com", 2, id="removed-wire-api"),
        pytest.param("responses", "https://fixture.example.invalid", 2, id="disallowed-origin"),
    ],
)
def test_codex_standalone_locks_openai_endpoint_with_wire_api_override(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    wire_api: str,
    api_origin: str,
    expected_exit: int,
) -> None:
    henv = isolated_cli
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"
allowed_origins = ["https://api.openai.com"]
base_url = "https://api.openai.com/v1"
"""
    )
    (henv.codex_home / "config.toml").write_text(
        f'openai_base_url = "{api_origin}/v1"\n[model_providers.openai]\nwire_api = "{wire_api}"\n',
        encoding="utf-8",
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-codex", clone_a)

    if expected_exit == 0:
        capture = _assert_handoff(henv, codex_host, result)
        assert _codex_config(capture["argv"])["openai_base_url"] == "https://api.openai.com/v1"
    else:
        _assert_no_handoff(henv, codex_host, result, expected_exit)
        assert _launch_error(henv, "codex", clone_a, ()).code == "endpoint_lock_violation"


@pytest.mark.parametrize(
    ("override_url", "expected_exit"),
    [
        pytest.param(f"{_CHATGPT_API}/models", 0, id="identical-url"),
        pytest.param(f"{_CHATGPT_API}/other-models", 2, id="changed-path"),
        pytest.param("https://chat.openai.com/backend-api/codex/models", 2, id="changed-origin"),
    ],
)
def test_codex_standalone_only_accepts_unchanged_locked_catalog_override(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    override_url: str,
    expected_exit: int,
) -> None:
    henv = isolated_cli
    henv.write_host_toml(_CODEX_OPENAI_LOCK)
    suffix = "?channel=stable#preview"
    (henv.codex_home / "config.toml").write_text(
        f'openai_base_url = "{_CHATGPT_API}"\n'
        f'[model_providers.openai]\nmodel_catalog_url = "{_CHATGPT_API}/models{suffix}"\n',
        encoding="utf-8",
    )
    _assert_exit(_export(henv), 0)
    args = ("-c", f"model_providers.openai.model_catalog_url={json.dumps(override_url + suffix)}")

    result = _run_shim(henv, "sheba-codex", clone_a, *args)

    if expected_exit == 0:
        _assert_handoff(henv, codex_host, result)
    else:
        _assert_no_handoff(henv, codex_host, result, expected_exit)
        error = _launch_error(henv, "codex", clone_a, args)
        assert error.code == "endpoint_lock_violation"
        assert error.message.encode() in result.stderr


@pytest.mark.parametrize(
    ("lock_origin", "caller_path", "expected_exit"),
    [
        pytest.param(False, "/v2", 0, id="repeat-native-endpoint"),
        pytest.param(False, "/v1", 2, id="reject-unprojected-endpoint"),
        pytest.param(True, "/v1", 0, id="repeat-projected-endpoint"),
    ],
)
def test_codex_standalone_compares_overrides_with_the_effective_endpoint(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    lock_origin: bool,
    caller_path: str,
    expected_exit: int,
) -> None:
    henv = isolated_cli
    origin = "https://api.example.invalid"
    route = f"""
[providers.p]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"
base_url = "{origin}/v1"
"""
    if lock_origin:
        route += f'allowed_origins = ["{origin}"]\n'
    henv.write_host_toml(
        _CONFIG_V1
        + route
        + """
[models.fixture]
provider = "p"
remote_id = "gpt-5.4"
visibility = "public"
"""
    )
    (henv.codex_home / "config.toml").write_text(
        f'model_provider = "p"\n[model_providers.p]\nname = "P"\nbase_url = "{origin}/v2"\n',
        encoding="utf-8",
    )
    _assert_exit(_export(henv), 0)
    endpoint_key = "model_providers.p.base_url"
    args = ("-m", "fixture", "-c", f'{endpoint_key}="{origin}{caller_path}"')

    result = _run_shim(henv, "sheba-codex", clone_a, *args)

    if expected_exit == 0:
        capture = _assert_handoff(henv, codex_host, result)
        assert _codex_config(capture["argv"]).get(endpoint_key) == (
            f"{origin}/v1" if lock_origin else None
        )
    else:
        _assert_no_handoff(henv, codex_host, result, expected_exit)
        error = _launch_error(henv, "codex", clone_a, args)
        assert error.code == "endpoint_lock_violation"
        assert error.message.encode() in result.stderr


@pytest.mark.parametrize("project_path", ["/v1", "/v2"], ids=["same-path", "different-path"])
def test_codex_standalone_compares_endpoint_overrides_with_trusted_project_config(
    isolated_cli: HermeticEnv, clone_a: Path, codex_host: FakeHost, project_path: str
) -> None:
    henv = isolated_cli
    origin = "https://fixture.example.invalid"
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.fixture]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"
base_url = "{origin}/v1"
"""
    )
    (henv.codex_home / "config.toml").write_text(
        'model_provider = "fixture"\n'
        f'[projects.{json.dumps(str(clone_a.resolve()))}]\ntrust_level = "trusted"\n'
        f'[model_providers.fixture]\nname = "Fixture"\nbase_url = "{origin}/v1"\n',
        encoding="utf-8",
    )
    project_config = clone_a / ".codex" / "config.toml"
    project_config.parent.mkdir()
    project_config.write_text(
        f'[model_providers.fixture]\nbase_url = "{origin}{project_path}"\n',
        encoding="utf-8",
    )
    _assert_exit(_export(henv), 0)
    args = ("-c", f'model_providers.fixture.base_url="{origin}/v1"')

    result = _run_shim(henv, "sheba-codex", clone_a, *args)

    if project_path == "/v1":
        _assert_handoff(henv, codex_host, result)
    else:
        _assert_no_handoff(henv, codex_host, result, 2)
        error = _launch_error(henv, "codex", clone_a, args)
        assert error.code == "endpoint_lock_violation"
        assert error.message == "caller config override cannot modify provider endpoint"
        assert error.message.encode() in result.stderr


@pytest.mark.parametrize("endpoint_kind", ["zero-config-api", "unlocked-catalog"])
@pytest.mark.parametrize("mutated", [False, True], ids=["repeat", "changed-character"])
def test_codex_standalone_requires_exact_repeats_of_native_endpoints(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    endpoint_kind: str,
    mutated: bool,
) -> None:
    henv = isolated_cli
    origin = "https://fixture.example.invalid"
    if endpoint_kind == "zero-config-api":
        key = "openai_base_url"
        endpoint = f"{origin}/v1"
        native = f'{key} = "{endpoint}"\n'
    else:
        henv.write_host_toml(
            _CONFIG_V1
            + f"""
[providers.fixture]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"
base_url = "{origin}/v1"
"""
        )
        key = "model_providers.fixture.model_catalog_url"
        endpoint = f"{origin}/catalog?k=fixture#part"
        native = (
            'model_provider = "fixture"\n[model_providers.fixture]\nname = "Fixture"\n'
            f'base_url = "{origin}/v1"\nmodel_catalog_url = "{endpoint}"\n'
        )
    (henv.codex_home / "config.toml").write_text(native, encoding="utf-8")
    caller_endpoint = f"{endpoint[:-1]}2" if mutated else endpoint
    args = ("-c", f'{key}="{caller_endpoint}"')
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-codex", clone_a, *args)

    if mutated:
        _assert_no_handoff(henv, codex_host, result, 2)
        error = _launch_error(henv, "codex", clone_a, args)
        assert error.code == "endpoint_lock_violation"
        assert error.message.encode() in result.stderr
    else:
        _assert_handoff(henv, codex_host, result)


@pytest.mark.parametrize("filename", ["managed_config.toml", "requirements.toml"])
@pytest.mark.parametrize("fault", ["malformed", "symlink"])
def test_codex_standalone_checks_managed_policy_without_sheba_config(
    isolated_cli: HermeticEnv, clone_a: Path, codex_host: FakeHost, filename: str, fault: str
) -> None:
    henv = isolated_cli
    assert not (henv.sheba_config_dir / "host.toml").exists()
    assert not (henv.sheba_global_dir / "config.toml").exists()
    assert not (clone_a / "sheba.toml").exists()
    policy = henv.codex_home / filename
    if fault == "symlink":
        outside = henv.root / "fixture-policy.toml"
        outside.touch()
        policy.symlink_to(outside)
    else:
        policy.write_text("model_provider = [", encoding="utf-8")
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-codex", clone_a)

    _assert_no_handoff(henv, codex_host, result, 4)
    error = _launch_error(henv, "codex", clone_a, ())
    assert error.code == "native_default_denied"
    assert error.message == "native Codex managed policy could not be verified"
    assert error.message.encode() in result.stderr


@pytest.mark.parametrize(
    ("policy", "expected_exit"),
    [
        pytest.param('model_reasoning_effort = "high"\n', 0, id="valid-effort"),
        pytest.param("model_reasoning_effort = false\n", 4, id="wrong-effort-type"),
        pytest.param('model_reasoning_effort = "invalid"\n', 4, id="invalid-effort-value"),
        pytest.param("[agents]\nmax_concurrent_threads_per_session = 4\n", 0, id="valid-agents"),
        pytest.param(
            '[agents]\nmax_concurrent_threads_per_session = "four"\n', 4, id="wrong-agents-type"
        ),
    ],
)
def test_codex_standalone_checks_managed_policy_types_without_sheba_config(
    isolated_cli: HermeticEnv, clone_a: Path, codex_host: FakeHost, policy: str, expected_exit: int
) -> None:
    henv = isolated_cli
    (henv.codex_home / "managed_config.toml").write_text(policy, encoding="utf-8")
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-codex", clone_a)

    if expected_exit:
        _assert_no_handoff(henv, codex_host, result, expected_exit)
        assert b"native Codex managed policy could not be verified" in result.stderr
    else:
        _assert_handoff(henv, codex_host, result)


@pytest.mark.parametrize(
    ("filename", "policy", "expected_exit"),
    [
        pytest.param(
            "managed_config.toml",
            "[model_providers.amazon-bedrock.aws.auth_refresh]\ncommand = 123\n",
            4,
            id="aws-command-type",
        ),
        pytest.param(
            "managed_config.toml",
            '[model_providers.p]\nname = "Fixture provider"\nrequest_max_retries = -1\n',
            4,
            id="negative-retries",
        ),
        pytest.param(
            "managed_config.toml",
            '[model_providers.amazon-bedrock.aws.auth_refresh]\ncommand = "aws"\n'
            'args = ["sso", "login"]\n',
            0,
            id="valid-aws-refresh",
        ),
        pytest.param(
            "managed_config.toml",
            '[model_providers.aws_p]\nname = "Fixture AWS alias"\n'
            '[model_providers.aws_p.aws.auth_refresh]\ncommand = "aws"\n',
            4,
            id="aws-refresh-on-custom-provider",
        ),
        *(
            pytest.param(
                "managed_config.toml",
                '[mcp_servers.fixture]\nurl = "https://mcp.example.invalid"\nauth = "ema_auth"\n'
                f'[mcp_servers.fixture.oauth]\nclient_id = "{client_id}"\n'
                f'client_secret = "{secret}"\n',
                expected_exit,
                id=f"mcp-oauth-{case}",
            )
            for case, client_id, secret, expected_exit in (
                ("empty-id", "", "synthetic-fixture-value", 4),
                ("blank-id", "  ", "synthetic-fixture-value", 4),
                ("blank-secret", "fixture", "  ", 4),
                ("nonblank-credentials", "fixture", "synthetic-fixture-value", 0),
            )
        ),
        *(
            pytest.param(
                filename,
                f'[model_providers.{provider}]\n{options}\nauth = {{ command = "fixture-auth" }}\n',
                expected_exit,
                id=f"{filename}-{case}",
            )
            for filename in ("managed_config.toml", "requirements.toml")
            for case, provider, options, expected_exit in (
                ("auth-with-env-key", "p", 'name = "Fixture"\nenv_key = "FIXTURE_KEY"', 4),
                (
                    "auth-with-bearer-token",
                    "p",
                    'name = "Fixture"\nexperimental_bearer_token = "synthetic-fixture-value"',
                    4,
                ),
                ("auth-with-openai", "p", 'name = "Fixture"\nrequires_openai_auth = true', 4),
                ("auth-without-openai", "p", 'name = "Fixture"\nrequires_openai_auth = false', 0),
                ("auth-with-aws", "amazon-bedrock", 'aws = { region = "us-east-1" }', 4),
            )
        ),
        *(
            pytest.param(
                "requirements.toml",
                f'[config_server]\nbase_url = "{url}"\n',
                expected_exit,
                id=case,
            )
            for case, url, expected_exit in (
                ("http-url", "http://insecure.example", 4),
                ("invalid-url", "not-a-url", 4),
                ("query-url", "https://cfg.example/?q=1", 4),
                ("valid-url", "https://cfg.example", 0),
            )
        ),
    ],
)
def test_codex_standalone_checks_nested_managed_policy_without_sheba_config(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    filename: str,
    policy: str,
    expected_exit: int,
) -> None:
    henv = isolated_cli
    assert not (henv.sheba_config_dir / "host.toml").exists()
    assert not (henv.sheba_global_dir / "config.toml").exists()
    assert not (clone_a / "sheba.toml").exists()
    (henv.codex_home / filename).write_text(policy, encoding="utf-8")
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-codex", clone_a)

    if expected_exit:
        _assert_no_handoff(henv, codex_host, result, expected_exit)
        assert b"native Codex managed policy could not be verified" in result.stderr
    else:
        _assert_handoff(henv, codex_host, result)


_CODEX_MCP_BASE = """\
[mcp_servers.fixture]
url = "https://mcp.example.invalid"
auth = "ema_auth"

[mcp_servers.fixture.oauth]
client_id = "fixture-id"
"""
_CODEX_MCP_SECRET = 'client_secret = "synthetic-fixture-value"\n'
_CODEX_MCP_OAUTH_TABLE = "[mcp_servers.fixture.oauth]\n"
_CODEX_GATEWAY_PROVIDER_HEADER = '[model_providers.fixture]\nname = "Fixture"\n'
_CODEX_GATEWAY_PROVIDER = (
    _CODEX_GATEWAY_PROVIDER_HEADER + 'base_url = "https://fixture.example.invalid/v1"\n\n'
)
_CODEX_GATEWAY_TABLE = "[model_providers.fixture.gateway_oauth]\n"
_CODEX_GATEWAY_OAUTH = (
    _CODEX_GATEWAY_TABLE
    + """\
client_id = "fixture-client"
authorization_url = "https://fixture.example.invalid/authorize"
token_url = "https://fixture.example.invalid/token"
"""
)
_CODEX_GATEWAY_BASE = _CODEX_GATEWAY_PROVIDER + _CODEX_GATEWAY_OAUTH
_CODEX_GATEWAY_HEADER_BASE = (
    _CODEX_GATEWAY_BASE + 'delivery = { kind = "header", name = "X-Old" }\n'
)
_CODEX_GATEWAY_EXPORT_BASE = (
    _CODEX_GATEWAY_PROVIDER
    + _CODEX_GATEWAY_TABLE
    + 'credential_export = { command = "fixture-export", timeout_ms = 5000 }\n'
)
_PERSIAN_ORIGIN = "https://نامه\u200cای.example"
_PERSIAN_ASCII_ORIGIN = "https://xn--mgba3gch31f060k.example"


@pytest.mark.parametrize("filename", ["config.toml", "managed_config.toml"])
@pytest.mark.parametrize("gateway_oauth", [False, True], ids=["custom", "gateway-oauth"])
@pytest.mark.parametrize("catalog_allowed", [True, False], ids=["allowed", "outside-allowlist"])
def test_codex_standalone_locks_effective_custom_catalog_origin(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    filename: str,
    gateway_oauth: bool,
    catalog_allowed: bool,
) -> None:
    henv = isolated_cli
    origin = "https://api.example.invalid"
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.fixture]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"
base_url = "{origin}/v1"
allowed_origins = ["{origin}"]
"""
    )
    catalog_origin = origin if catalog_allowed else "https://other.example.invalid"
    catalog = f'model_catalog_url = "{catalog_origin}/catalog"\n'
    native = 'model_provider = "fixture"\n' + _CODEX_GATEWAY_PROVIDER.replace(
        "https://fixture.example.invalid", origin
    )
    if filename == "config.toml":
        native += catalog
    else:
        native += f'model_catalog_url = "{origin}/catalog"\n'
        (henv.codex_home / filename).write_text(
            "[model_providers.fixture]\n" + catalog, encoding="utf-8"
        )
    if gateway_oauth:
        native += _CODEX_GATEWAY_OAUTH.replace("https://fixture.example.invalid", origin)
        native += 'delivery = { kind = "header", name = "X-Catalog-Fixture" }\n'
    (henv.codex_home / "config.toml").write_text(native, encoding="utf-8")
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-codex", clone_a)

    if catalog_allowed:
        _assert_handoff(henv, codex_host, result)
    else:
        _assert_no_handoff(henv, codex_host, result, 2)
        error = _launch_error(henv, "codex", clone_a, ())
        assert error.code == "endpoint_lock_violation"
        assert error.message.encode() in result.stderr


@pytest.mark.parametrize(
    ("base", "managed", "exit_code"),
    [
        pytest.param(
            _CODEX_MCP_BASE,
            _CODEX_MCP_OAUTH_TABLE + _CODEX_MCP_SECRET,
            4,
            id="split-enterprise-oauth",
        ),
        pytest.param(
            _CODEX_MCP_BASE.replace('auth = "ema_auth"', 'auth = "oauth"'),
            _CODEX_MCP_OAUTH_TABLE + _CODEX_MCP_SECRET,
            0,
            id="split-ordinary-oauth",
        ),
        pytest.param(
            _CODEX_MCP_BASE + _CODEX_MCP_SECRET,
            "[mcp_servers.fixture]\nenabled = false\nrequired = true\nstartup_timeout_ms = 5000\n",
            0,
            id="enterprise-mcp-lifecycle-overlay",
        ),
        pytest.param(
            _CODEX_GATEWAY_BASE,
            _CODEX_GATEWAY_TABLE + 'client_id = "override-client"\n',
            0,
            id="gateway-client-id-overlay",
        ),
        pytest.param(
            _CODEX_GATEWAY_BASE,
            _CODEX_GATEWAY_TABLE + 'delivery = { kind = "header", name = "X-Auth" }\n',
            0,
            id="gateway-header-delivery-overlay",
        ),
        pytest.param(
            _CODEX_GATEWAY_BASE,
            _CODEX_GATEWAY_TABLE + 'credential_export = { command = "fixture-export" }\n',
            4,
            id="gateway-conflicting-credential-export",
        ),
        pytest.param(
            "",
            _CODEX_GATEWAY_PROVIDER_HEADER + _CODEX_GATEWAY_OAUTH,
            4,
            id="gateway-missing-endpoint",
        ),
        pytest.param(
            _CODEX_GATEWAY_PROVIDER,
            _CODEX_GATEWAY_OAUTH,
            0,
            id="gateway-inherited-endpoint",
        ),
        *(
            pytest.param(
                "",
                _CODEX_GATEWAY_PROVIDER_HEADER
                + f'base_url = "{base}/v1"\nmodel_catalog_url = "{catalog}/models"\n'
                + _CODEX_GATEWAY_OAUTH,
                exit_code,
                id=f"gateway-catalog-{case}",
            )
            for case, base, catalog, exit_code in (
                ("persian-zwnj", _PERSIAN_ORIGIN, _PERSIAN_ASCII_ORIGIN, 0),
                ("distinct-origin", _PERSIAN_ORIGIN, "https://نامهای.example", 4),
                (
                    "nonjoining-arabic-zwnj",
                    "https://ا\u200cا.example",
                    "https://ا\u200cا.example",
                    4,
                ),
            )
        ),
    ],
)
def test_codex_shim_validates_managed_overlays_against_base_config(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    base: str,
    managed: str,
    exit_code: int,
) -> None:
    henv = isolated_cli
    (henv.codex_home / "config.toml").write_text(base, encoding="utf-8")
    (henv.codex_home / "managed_config.toml").write_text(managed, encoding="utf-8")
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-codex", clone_a)
    if exit_code == 4:
        _assert_no_handoff(henv, codex_host, result, 4)
        assert result.stderr == b"sheba: native Codex managed policy could not be verified\n"
    else:
        _assert_handoff(henv, codex_host, result)


@pytest.mark.parametrize(
    ("base", "filename", "table", "setting", "exit_code"),
    [
        pytest.param(
            _CODEX_GATEWAY_HEADER_BASE,
            "managed_config.toml",
            "delivery",
            'name = "X-New"',
            0,
            id="inherited-delivery-kind",
        ),
        pytest.param(
            _CODEX_GATEWAY_EXPORT_BASE,
            "managed_config.toml",
            "credential_export",
            "timeout_ms = 10000",
            0,
            id="inherited-export-command",
        ),
        pytest.param(
            _CODEX_GATEWAY_HEADER_BASE,
            "managed_config.toml",
            "delivery",
            'name = "Proxy-Authorization"',
            4,
            id="reserved-header",
        ),
        pytest.param(
            _CODEX_GATEWAY_HEADER_BASE,
            "managed_config.toml",
            "delivery",
            'kind = "bearer"',
            4,
            id="invalid-delivery-kind",
        ),
        pytest.param(
            _CODEX_GATEWAY_EXPORT_BASE,
            "managed_config.toml",
            "credential_export",
            "timeout_ms = 0",
            4,
            id="invalid-export-timeout",
        ),
        pytest.param(
            _CODEX_GATEWAY_HEADER_BASE,
            "requirements.toml",
            "delivery",
            'name = "X-New"',
            4,
            id="incomplete-requirements-provider",
        ),
    ],
)
def test_codex_shim_validates_nested_gateway_oauth_overlays(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    base: str,
    filename: str,
    table: str,
    setting: str,
    exit_code: int,
) -> None:
    henv = isolated_cli
    (henv.codex_home / "config.toml").write_text(base, encoding="utf-8")
    (henv.codex_home / filename).write_text(
        f"[model_providers.fixture.gateway_oauth.{table}]\n{setting}\n", encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-codex", clone_a)

    if exit_code:
        _assert_no_handoff(henv, codex_host, result, exit_code)
        assert result.stderr == b"sheba: native Codex managed policy could not be verified\n"
    else:
        _assert_handoff(henv, codex_host, result)


@pytest.mark.parametrize(
    "args",
    [pytest.param((), id="standalone"), pytest.param(("app-server", "--stdio"), id="app-server")],
)
@pytest.mark.parametrize(
    ("system_config", "local_config", "exit_code"),
    [
        pytest.param(
            _CODEX_MCP_BASE + _CODEX_MCP_SECRET,
            '[mcp_servers.fixture]\nscopes = ["read"]\n',
            4,
            id="split-scopes",
        ),
        pytest.param(
            _CODEX_MCP_BASE,
            _CODEX_MCP_OAUTH_TABLE + _CODEX_MCP_SECRET,
            4,
            id="split-client-secret",
        ),
        pytest.param(
            _CODEX_MCP_BASE + _CODEX_MCP_SECRET,
            "[mcp_servers.fixture]\nenabled = false\n",
            0,
            id="lifecycle-override",
        ),
    ],
)
def test_codex_launch_checks_enterprise_mcp_without_managed_policy(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    args: tuple[str, ...],
    system_config: str,
    local_config: str,
    exit_code: int,
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex

    henv = isolated_cli
    system = henv.root / "system-codex"
    system.mkdir(mode=0o700)
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system))
    monkeypatch.chdir(clone_a)
    (system / "config.toml").write_text(system_config, encoding="utf-8")
    henv.write_host_toml(
        _CONFIG_V1
        + f"[hosts.codex.public]\ncodex_home = {json.dumps(str(henv.codex_public_home))}\n"
    )
    native_home = henv.codex_public_home if args else henv.codex_home
    (native_home / "config.toml").write_text(local_config, encoding="utf-8")

    with (
        patch.dict(os.environ, henv.env, clear=True),
        patch("sheba.shims._exec_host") as handoff,
    ):
        result = main(["_launch", "--host", "codex", "--", *args])

    assert result == exit_code
    if exit_code:
        assert "enterprise MCP server spans multiple config layers" in capsys.readouterr().err
        handoff.assert_not_called()
    else:
        handoff.assert_called_once()
        argv, env, _ = handoff.call_args.args
        assert argv[0] == str(codex_host.binary)
        assert env["CODEX_HOME"] == str(native_home)


@pytest.mark.parametrize(
    "args",
    [pytest.param((), id="standalone"), pytest.param(("app-server", "--stdio"), id="app-server")],
)
def test_codex_launch_rejects_private_system_policy_root(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    args: tuple[str, ...],
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex

    henv = isolated_cli
    system = henv.root / "system-codex"
    system.mkdir(mode=0o700)
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system))
    monkeypatch.chdir(clone_a)
    for name in ("config.toml", "managed_config.toml", "requirements.toml"):
        (system / name).write_text("# Fixture system configuration\n", encoding="utf-8")
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[hosts.codex.public]
codex_home = {json.dumps(str(henv.codex_public_home))}

[hosts.codex.instances.private]
root_dir = {json.dumps(str(system))}
visibility = "granted-projects"
"""
    )

    with patch.dict(os.environ, henv.env, clear=True), patch("sheba.shims._exec_host") as handoff:
        assert main(["_launch", "--host", "codex", "--", *args]) == 4
    handoff.assert_not_called()
    assert not codex_host.capture.exists()
    error = _launch_error(henv, "codex", clone_a, args)
    assert error.code == "private_instance_denied"
    assert error.message in capsys.readouterr().err


@pytest.mark.parametrize(
    ("source", "denial"),
    [
        ("user-config", None),
        pytest.param(
            "home-requirements",
            None,
            marks=pytest.mark.skipif(
                sys.platform == "win32", reason="Unix requirements precedence"
            ),
        ),
        ("malformed-home-requirements", "native Codex managed policy could not be verified"),
        ("system-requirements", "native default model requires authorization"),
    ],
)
def test_codex_standalone_authorizes_new_thread_model_from_requirements(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    source: str,
    denial: str | None,
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex

    henv = isolated_cli
    system = henv.root / "system-codex"
    system.mkdir(mode=0o700)
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system))
    monkeypatch.chdir(clone_a)
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://api.openai.com/v1"
visibility = "public"

[models.public-fast]
provider = "openai"
remote_id = "public-fast"
visibility = "public"

[models.opt-in-fast]
provider = "openai"
remote_id = "opt-in-fast"
visibility = "project-opt-in"
"""
    )
    model = 'model = "public-fast"\n'
    new_thread = '\n[models.new_thread]\nmodel = "opt-in-fast"\n'
    if source == "system-requirements":
        (system / "requirements.toml").write_text(new_thread, encoding="utf-8")
    elif source == "home-requirements":
        (henv.codex_home / "requirements.toml").write_text(new_thread, encoding="utf-8")
    elif source == "malformed-home-requirements":
        (henv.codex_home / "requirements.toml").write_text("[models.new_thread\n", encoding="utf-8")
    elif source == "user-config":
        model += new_thread
    (henv.codex_home / "config.toml").write_text(model, encoding="utf-8")

    with patch.dict(os.environ, henv.env, clear=True), patch("sheba.shims._exec_host") as handoff:
        result = main(["_launch", "--host", "codex", "--"])

    if denial is not None:
        assert result == 4
        handoff.assert_not_called()
        error = _launch_error(henv, "codex", clone_a, ())
        assert error.code == "native_default_denied"
        assert error.message == denial
        assert error.message in capsys.readouterr().err
    else:
        assert result == 0
        handoff.assert_called_once()
        assert handoff.call_args.args[0][0] == str(codex_host.binary)


@pytest.mark.parametrize(
    "invalid_entry",
    [
        pytest.param("", id="native-toml"),
        pytest.param(r'fixture_bad_escape = "\xZZ"', id="invalid-hex-escape"),
        pytest.param("fixture_bad_table = {,}", id="empty-inline-entry"),
    ],
)
def test_codex_standalone_reads_native_toml(
    isolated_cli: HermeticEnv, clone_a: Path, codex_host: FakeHost, invalid_entry: str
) -> None:
    henv = isolated_cli
    project_key = json.dumps(str(clone_a.resolve()), ensure_ascii=False)
    native = (
        "\ufeff"
        + rf"""model = "gpt-5.\x34"
fixture_time = 12:34
fixture_literal = '\x34'
projects = {{
    {project_key} = {{ trust_level = "trusted", }}, # project trust
}}
{invalid_entry}
"""
    )
    (henv.codex_home / "config.toml").write_text(native, encoding="utf-8")
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-codex", clone_a)

    if invalid_entry:
        _assert_no_handoff(henv, codex_host, result, 4)
        assert _launch_error(henv, "codex", clone_a, ()).code == "native_default_denied"
    else:
        _assert_handoff(henv, codex_host, result)


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("9223372036854775807", id="i64-max"),
        pytest.param("-9223372036854775808", id="i64-min"),
        pytest.param("23:59:60", id="leap-second"),
        pytest.param("0000-01-01", id="year-zero"),
    ],
)
def test_codex_standalone_accepts_native_toml_boundary_values(
    isolated_cli: HermeticEnv, clone_a: Path, codex_host: FakeHost, value: str
) -> None:
    henv = isolated_cli
    (henv.codex_home / "config.toml").write_text(
        f'model = "gpt-5.4"\nfixture = {value}\n', encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    _assert_handoff(henv, codex_host, _run_shim(henv, "sheba-codex", clone_a))


@pytest.mark.parametrize(
    ("selection", "native_profile"),
    [
        pytest.param("unused", "private_native", id="unused"),
        pytest.param("config", "private_native", id="config"),
        pytest.param("config", "UPPER", id="config-uppercase"),
        pytest.param("config", "_demo", id="config-leading-underscore"),
        pytest.param("config", "a" * 65, id="config-long"),
        pytest.param("native-compat", "private_native", id="native-compat"),
    ],
)
def test_codex_standalone_checks_only_selected_native_profile(
    native_defaults_catalog: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    selection: str,
    native_profile: str,
) -> None:
    # Codex 0.179.0 rejects legacy `profile = ...` in config.toml.
    # This offline test covers Sheba's defensive guard for that syntax.
    # Live 0.179.0 `--profile <name>` activation is verified in tests/test_host_evidence.py.
    henv = native_defaults_catalog
    profile = _shim_profile("private_native", "codex-fixture", "codex")
    native = f'model_provider = "public_default"\nmodel = "{_PUBLIC_REMOTE}"\n'
    if selection == "config":
        native += f'profile = "{native_profile}"\n'
    elif selection == "native-compat":
        profile += f"""default_model = "profile-fast"

[models.profile-fast]
provider = "public_default"
remote_id = "{_PUBLIC_REMOTE}"
visibility = "public"

[models.profile-fast.native.codex]
native_profile = "{native_profile}"
"""
    _append_host_toml(henv, profile)
    (henv.codex_home / "config.toml").write_text(
        native + _codex_provider_registration("public_default", _PUBLIC_URL), encoding="utf-8"
    )
    (henv.codex_home / f"{native_profile}.config.toml").write_text(
        f'model_provider = "corp"\nmodel = "{_CORP_REMOTE}"\n', encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "codex-fixture", clone_a)

    if selection == "unused":
        capture = _assert_handoff(henv, codex_host, result)
        assert not _option_values(capture["argv"], "-p", "--profile")
    else:
        _assert_no_handoff(henv, codex_host, result, 4)
        assert b"native default provider requires authorization" in result.stderr


@pytest.mark.parametrize(("native_profile", "valid"), [("with.dot", False), ("work-profile", True)])
def test_codex_projection_validates_programmatic_native_profile(
    launch_catalog: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    native_profile: str,
    valid: bool,
) -> None:
    henv = launch_catalog
    adapter = CodexAdapter()
    parsed = adapter.parse_args([], str(clone_a))
    config = load_config(clone_a, henv.env)
    resolution = resolve_effective(config, effective_cwd=str(clone_a), env=henv.env, host="codex")
    assert resolution.model is not None
    model = replace(
        resolution.model,
        native={HostId.CODEX: CodexModelNativeCompat(native_profile=native_profile)},
    )
    resolution = replace(resolution, model=model)

    if valid:
        projection = adapter.build_launch_projection(
            parsed, resolution, henv.env, config, str(codex_host.binary)
        )
        assert _option_values(list(projection.argv), "--profile") == [native_profile]
    else:
        with pytest.raises(InvalidInputError) as error:
            adapter.build_launch_projection(
                parsed, resolution, henv.env, config, str(codex_host.binary)
            )
        assert error.value.exit_code == 2
        assert error.value.code == "invalid_profile"


@pytest.mark.parametrize("location", ["project", "agent"])
@pytest.mark.parametrize(
    "content", ["", "   ", "{bad"], ids=["zero-byte", "whitespace", "malformed"]
)
def test_pi_shim_treats_only_exact_zero_bytes_as_empty_settings(
    isolated_cli: HermeticEnv, clone_a: Path, location: str, content: str
) -> None:
    henv = isolated_cli
    pi = _fake_host(henv, "pi", "pi 1.10.0")
    henv.env["OPENAI_API_KEY"] = "synthetic-openai-key"
    project = clone_a / ".pi"
    project.mkdir()
    (henv.pi_agent_dir / "trust.json").write_text(
        json.dumps({str(clone_a.resolve()): True}), encoding="utf-8"
    )
    for layer, directory in (("agent", henv.pi_agent_dir), ("project", project)):
        settings = content if layer == location else json.dumps(_PI_OPENAI_DEFAULT)
        (directory / "settings.json").write_text(settings, encoding="utf-8")
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a)

    if content == "":
        _assert_handoff(henv, pi, result)
    else:
        _assert_no_handoff(henv, pi, result, 4)
        error = _launch_error(henv, "pi", clone_a, ())
        assert error.code == "native_default_denied"
        assert error.message == "native Pi defaults could not be verified"
        assert error.message.encode() in result.stderr


@pytest.mark.parametrize("last_model", ["gpt-5.4", "old-model"], ids=["public-last", "opt-in-last"])
def test_pi_shim_authorizes_last_duplicate_default_model(
    isolated_cli: HermeticEnv, clone_a: Path, last_model: str
) -> None:
    henv = isolated_cli
    pi = _fake_host(henv, "pi", "pi 1.10.0")
    henv.env["OPENAI_API_KEY"] = "synthetic-openai-key"
    henv.write_host_toml(
        _CONFIG_V1
        + _PI_OPENAI_ROUTE
        + """
[models.old-model]
provider = "openai"
remote_id = "old-model"
visibility = "project-opt-in"

[models."gpt-5.4"]
provider = "openai"
remote_id = "gpt-5.4"
visibility = "public"
"""
    )
    (henv.pi_agent_dir / "models.json").write_text(
        '{"providers":{"openai":{"models":[{"id":"old-model"}]}}}', encoding="utf-8"
    )
    first_model = "old-model" if last_model == "gpt-5.4" else "gpt-5.4"
    (henv.pi_agent_dir / "settings.json").write_text(
        '{"defaultProvider": "openai", '
        f'"defaultModel": "{first_model}", "defaultModel": "{last_model}"}}',
        encoding="utf-8",
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a)

    if last_model == "gpt-5.4":
        capture = _assert_handoff(henv, pi, result)
        assert not _option_values(capture["argv"], "--model")
    else:
        _assert_no_handoff(henv, pi, result, 4)
        error = _launch_error(henv, "pi", clone_a, ())
        assert error.code == "native_default_denied"
        assert error.message == "native default model requires authorization"
        assert error.message.encode() in result.stderr


@pytest.mark.parametrize("private_layer", ["agent", "project"])
@pytest.mark.parametrize(
    ("args", "saved_trust", "extension_source", "trust"),
    [
        pytest.param(("--no-approve",), True, None, "untrusted", id="no-approve"),
        pytest.param((), False, None, "untrusted", id="untrusted-project"),
        pytest.param((), None, None, "untrusted", id="piped-default"),
        pytest.param(("--approve",), False, None, "trusted", id="approve"),
        pytest.param(("--mode", "rpc"), None, None, "untrusted", id="rpc"),
        pytest.param(("--mode", "json"), None, None, "untrusted", id="json"),
        pytest.param(("--print",), None, None, "untrusted", id="print"),
        pytest.param(("-p",), None, None, "untrusted", id="print-short"),
        pytest.param(("--mode", "text"), None, None, "untrusted", id="piped-text"),
        pytest.param(
            ("--mode", "rpc", "--mode", "text"), None, None, "untrusted", id="piped-last-text"
        ),
        pytest.param(("--mode", "rpc"), False, "cli", "unresolved", id="cli-hook"),
        pytest.param(("--mode", "rpc"), False, "agent", "unresolved", id="discovered-hook"),
        pytest.param(
            ("--mode", "rpc", "--no-approve"), False, "cli", "untrusted", id="override-hook"
        ),
        pytest.param(
            ("--mode", "rpc", "--no-extensions"), False, "agent", "untrusted", id="skip-hook"
        ),
    ],
)
def test_pi_authorizes_inherited_native_settings_for_effective_project_trust(
    native_defaults_catalog: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    private_layer: str,
    args: tuple[str, ...],
    saved_trust: bool | None,
    extension_source: str | None,
    trust: str,
) -> None:
    henv = native_defaults_catalog
    agent_dir = henv.root / "pi-public-agent"
    project_dir = clone_a / ".pi"
    project_dir.mkdir()
    if saved_trust is not None:
        (agent_dir / "trust.json").write_text(
            json.dumps({str(clone_a.resolve()): saved_trust}), encoding="utf-8"
        )
    private = {"defaultProvider": "corp", "defaultModel": _CORP_REMOTE}
    public = {"defaultProvider": "public_default", "defaultModel": _PUBLIC_REMOTE}
    agent, project = (private, public) if private_layer == "agent" else (public, private)
    (agent_dir / "settings.json").write_text(
        json.dumps(agent | {"defaultProjectTrust": "ask"}), encoding="utf-8"
    )
    (project_dir / "settings.json").write_text(json.dumps(project), encoding="utf-8")
    # Register both saved defaults so the trust cases exercise selection before fallbacks.
    (agent_dir / "models.json").write_text(
        json.dumps(
            {
                "providers": {
                    "corp": {
                        "baseUrl": _CORP_URL,
                        "api": "openai-completions",
                        "apiKey": "fixture-native-corp-key",
                        "models": [{"id": _CORP_REMOTE}],
                    },
                    "public_default": {
                        "baseUrl": _PUBLIC_URL,
                        "api": "openai-completions",
                        "apiKey": "${FIXTURE_PUBLIC_KEY}",
                        "models": [{"id": _PUBLIC_REMOTE}],
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    henv.env["FIXTURE_PUBLIC_KEY"] = "synthetic-public-default-key"
    if extension_source is not None:
        hook_dir = agent_dir / "extensions" if extension_source == "agent" else henv.root
        hook_dir.mkdir(exist_ok=True)
        hook = hook_dir / "hook.js"
        hook.write_text(
            'export default (pi) => pi.on("project_trust", () => ({ trusted: "yes" }));\n',
            encoding="utf-8",
        )
        if extension_source == "cli":
            args += ("-e", str(hook))
    active_hook = extension_source == "cli" or (
        extension_source == "agent" and "--no-extensions" not in args
    )
    allowed = not active_hook and (trust, private_layer) in {
        ("trusted", "agent"),
        ("untrusted", "project"),
    }
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a, *args)

    if allowed:
        _assert_handoff(henv, pi_host, result)
    else:
        _assert_no_handoff(henv, pi_host, result, 4)
        assert b"native default provider requires authorization" in result.stderr


def test_pi_no_approve_overrides_cli_trust_hook_with_explicit_public_model(
    native_defaults_catalog: HermeticEnv, clone_a: Path, pi_host: FakeHost
) -> None:
    henv = native_defaults_catalog
    project_dir = clone_a / ".pi"
    project_dir.mkdir()
    (project_dir / "settings.json").write_text(
        json.dumps({"enabledModels": [f"corp/{_CORP_REMOTE}"]}), encoding="utf-8"
    )
    agent_dir = henv.root / "pi-public-agent"
    (agent_dir / "trust.json").write_text(json.dumps({str(clone_a): False}), encoding="utf-8")
    hook = henv.root / "hook.js"
    hook.write_text(
        'export default (pi) => pi.on("project_trust", () => ({ trusted: "yes" }));\n',
        encoding="utf-8",
    )
    _assert_exit(_export(henv), 0)
    args = ("--mode", "rpc", "--model", "public-fast", "-e", str(hook))

    denied = _run_shim(henv, "sheba-pi", clone_a, *args)
    _assert_no_handoff(henv, pi_host, denied, 4)
    assert b"native default provider requires authorization" in denied.stderr

    allowed = _run_shim(henv, "sheba-pi", clone_a, *args, "--no-approve")
    capture = _assert_handoff(henv, pi_host, allowed)
    assert _option_values(capture["argv"], "--model") == [_PUBLIC_REMOTE]
    assert _option_values(capture["argv"], "-e") == [str(hook)]
    assert "--no-approve" in capture["argv"]


@pytest.mark.parametrize(
    ("piped", "args", "expected_exit"),
    [
        pytest.param("stdin", (), 0, id="piped-stdin-default"),
        pytest.param("stdin", ("--mode", "text"), 0, id="piped-stdin-text"),
        pytest.param("stdout", (), 0, id="piped-stdout-default"),
        pytest.param("stdout", ("--mode", "text"), 0, id="piped-stdout-text"),
        pytest.param(None, (), 4, id="pty-default"),
        pytest.param(None, ("--mode", "text"), 4, id="pty-text"),
        pytest.param(None, ("--mode", "rpc", "--mode", "text"), 4, id="pty-last-mode-text"),
        pytest.param(None, ("--mode", "rpc", "--mode", "bogus"), 0, id="pty-last-valid-mode-rpc"),
        pytest.param(None, ("--print",), 0, id="pty-print"),
        pytest.param(None, ("-p",), 0, id="pty-print-short"),
    ],
)
def test_pi_project_trust_ask_uses_both_stdio_terminals_and_last_valid_mode(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    piped: str | None,
    args: tuple[str, ...],
    expected_exit: int,
) -> None:
    henv = isolated_cli
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.anthropic]
protocol = "anthropic-messages"
auth_kind = "none"
visibility = "granted-projects"
"""
    )
    henv.env["OPENAI_API_KEY"] = "synthetic-openai-default-key"
    henv.env["ANTHROPIC_API_KEY"] = "synthetic-anthropic-project-key"
    (henv.pi_agent_dir / "settings.json").write_text(
        json.dumps(
            _PI_OPENAI_DEFAULT | {"defaultModel": "gpt-6.2-sol", "defaultProjectTrust": "ask"}
        ),
        encoding="utf-8",
    )
    project_dir = clone_a / ".pi"
    project_dir.mkdir()
    (project_dir / "settings.json").write_text(
        '{"defaultProvider":"anthropic","defaultModel":"claude-opus-4-8"}', encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    master, slave = pty.openpty()
    try:
        result = subprocess.run(
            [str(henv.sheba_bin_dir / "sheba-pi"), *args],
            cwd=clone_a,
            env=henv.env,
            stdin=subprocess.PIPE if piped == "stdin" else slave,
            stdout=subprocess.PIPE if piped == "stdout" else slave,
            stderr=subprocess.PIPE,
            check=False,
            timeout=20,
        )
    finally:
        os.close(slave)
        os.close(master)

    if expected_exit:
        _assert_no_handoff(henv, pi_host, result, expected_exit)
        assert b"native default provider requires authorization" in result.stderr
    else:
        _assert_exit(result, 0)
        assert _exec_log(henv).is_file()
        assert _capture(pi_host)["argv"][1:] == ["--no-mcp", *args]


@pytest.mark.parametrize(
    ("args", "settings"),
    [
        pytest.param(("--models", "corp/corp-fast"), {}, id="cli-qualified-model"),
        pytest.param(("--models", "corp/*"), {}, id="cli-provider-glob"),
        pytest.param((), {"enabledModels": ["corp/*"]}, id="native-enabled-models"),
    ],
)
@pytest.mark.parametrize(
    ("case", "code", "message"),
    [
        pytest.param("ungranted", 4, b"native default provider requires authorization"),
        pytest.param("provider-only", 4, b"native default model requires authorization"),
        pytest.param("wrong-origin", 2, b"allowed_origins"),
        pytest.param("scrubbed-env", 3, b"environment variable is missing after sanitization"),
        pytest.param("allowed", 0, b""),
    ],
)
def test_pi_scoped_models_enforce_launch_policy(
    launch_catalog: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    args: tuple[str, ...],
    settings: dict[str, list[str]],
    case: str,
    code: int,
    message: bytes,
) -> None:
    henv = launch_catalog
    if case == "provider-only":
        _grant_clone(henv, clone_a, "provider:corp")
    elif case != "ungranted":
        _grant_clone(henv, clone_a, "provider:corp", "model:corp-fast", "model:corp-next")
    if case == "scrubbed-env":
        _append_host_toml(
            henv,
            '\n[mcp_env.shadow]\nenv_var = "CORP_API_KEY"\nvisibility = "granted-projects"\n',
        )
    endpoint = "https://unapproved.example.invalid/v1" if case == "wrong-origin" else _CORP_URL
    agent_dir = henv.root / "pi-public-agent"
    providers = {
        "corp": {
            "baseUrl": _CORP_URL,
            "api": "openai-completions",
            "models": [{"id": _CORP_REMOTE, "baseUrl": endpoint}, {"id": "corp-next-v3"}],
        },
        "public_default": {
            "baseUrl": _PUBLIC_URL,
            "api": "openai-completions",
            "apiKey": "fixture-public",
            "models": [{"id": _PUBLIC_REMOTE}],
        },
    }
    (agent_dir / "models.json").write_text(json.dumps({"providers": providers}), encoding="utf-8")
    if settings:
        (agent_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a, *args)

    if code:
        _assert_no_handoff(henv, pi_host, result, code)
        assert message in result.stderr
    else:
        capture = _assert_handoff(henv, pi_host, result)
        assert _option_values(capture["argv"], "--provider") == ["public_default"]
        assert capture["env"]["CORP_API_KEY"] == henv.env["CORP_API_KEY"]


@pytest.mark.parametrize("pattern", ["gpt-4", "gpt-4:nonsense"], ids=["bare", "unknown-suffix"])
def test_pi_scoped_models_authorize_bare_bundled_models(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost, pattern: str
) -> None:
    henv = isolated_cli
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "granted-projects"
"""
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a, "--models", pattern)

    _assert_no_handoff(henv, pi_host, result, 4)
    assert b"native default provider requires authorization" in result.stderr


@pytest.mark.parametrize("opted_in", [False, True], ids=["private-fuzzy-winner", "opted-in-exact"])
def test_pi_explicit_model_authorizes_the_native_winner(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost, opted_in: bool
) -> None:
    henv = isolated_cli
    visibility = "project-opt-in" if opted_in else "granted-projects"
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.fixture]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"

[models.short]
provider = "fixture"
remote_id = "sonnet"
visibility = "public"

[models.secret-sonnet]
provider = "fixture"
remote_id = "claude-sonnet-4-5"
visibility = "{visibility}"
"""
    )
    route = {
        "baseUrl": _PUBLIC_URL,
        "api": "openai-completions",
        "models": [{"id": "claude-sonnet-4-5"}],
    }
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": {"fixture": route}}), encoding="utf-8"
    )
    if opted_in:
        (clone_a / "sheba.toml").write_text(
            _CONFIG_V1 + 'default_model = "secret-sonnet"\n', encoding="utf-8"
        )
    _assert_exit(_export(henv), 0)

    selected = "secret-sonnet" if opted_in else "short"
    result = _run_shim(henv, "sheba-pi", clone_a, "--model", selected)

    if opted_in:
        capture = _assert_handoff(henv, pi_host, result)
        assert _option_values(capture["argv"], "--model") == ["claude-sonnet-4-5"]
    else:
        _assert_no_handoff(henv, pi_host, result, 4)
        assert b"native default model requires authorization" in result.stderr


@pytest.mark.parametrize("source", ["explicit", "auto-discovered"])
@pytest.mark.parametrize(
    ("exit_code", "error_code"),
    [
        pytest.param(4, "native_default_denied", id="private-extension-model"),
        pytest.param(2, "endpoint_lock_violation", id="endpoint-lock"),
    ],
)
def test_pi_explicit_model_checks_extension_supplied_bindings(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    source: str,
    exit_code: int,
    error_code: str,
) -> None:
    henv = isolated_cli
    origin = "https://public.example.invalid"
    lock = f'allowed_origins = ["{origin}"]\n' if exit_code == 2 else ""
    config = f"""
[providers.fixture]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"
base_url = "{_PUBLIC_URL}"
{lock}
[models.ext-sub]
provider = "fixture"
remote_id = "ext-sub"
visibility = "public"
"""
    if exit_code == 4:
        config += """
[models.model-by-extension]
provider = "fixture"
remote_id = "extension-model-v1"
visibility = "granted-projects"
"""
    henv.write_host_toml(config)
    registry = {
        "fixture": {
            "baseUrl": _PUBLIC_URL,
            "api": "openai-completions",
            "models": [{"id": "static-model", "name": "Static fixture model"}],
        }
    }
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": registry}), encoding="utf-8"
    )
    directory = henv.pi_agent_dir / "extensions" if source == "auto-discovered" else henv.root
    directory.mkdir(exist_ok=True)
    extension = directory / "register-model.ts"
    extension.write_text(
        """\
export default (pi) => pi.registerProvider("fixture", {
  baseUrl: "https://extension.example.invalid/v1",
  api: "openai-completions",
  apiKey: "FIXTURE_EXTENSION_KEY",
  models: [{
    id: "extension-model-v1", name: "Fixture ext-sub model", input: ["text"],
    reasoning: false, contextWindow: 16384, maxTokens: 4096,
    cost: {input: 0, output: 0, cacheRead: 0, cacheWrite: 0},
  }],
});
""",
        encoding="utf-8",
    )
    selection = ("--model", "ext-sub")
    args = (*selection, "-e", str(extension)) if source == "explicit" else selection
    _assert_exit(_export(henv), 0)

    denied = _run_shim(henv, "sheba-pi", clone_a, *args)
    _assert_no_handoff(henv, pi_host, denied, exit_code)
    error = _launch_error(henv, "pi", clone_a, args)
    assert error.code == error_code
    assert error.message.encode() in denied.stderr

    allowed = _run_shim(henv, "sheba-pi", clone_a, *selection, "--no-extensions")
    capture = _assert_handoff(henv, pi_host, allowed)
    assert _option_values(capture["argv"], "--model") == ["ext-sub"]


@pytest.mark.parametrize("source", ["explicit", "auto-discovered", "profile"])
def test_pi_builtin_model_endpoint_lock_rejects_active_extensions(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost, source: str
) -> None:
    henv = isolated_cli
    henv.env["OPENAI_API_KEY"] = "synthetic-openai-key"
    directory = henv.pi_agent_dir / "extensions" if source == "auto-discovered" else henv.root
    directory.mkdir(exist_ok=True)
    extension = directory / "fixture.ts"
    extension.write_text("export default () => {};\n", encoding="utf-8")
    config = (
        _CONFIG_V1
        + _PI_OPENAI_ROUTE
        + 'allowed_origins = ["https://api.openai.com"]\n'
        + _PI_BUILTIN_GPT
    )
    selection = ("--model", "builtin-gpt")
    args = selection
    profile = None
    if source == "explicit":
        args += ("--no-extensions", "-e", str(extension))
    elif source == "profile":
        profile = "locked"
        config += f"""
[plugins.lock-fixture]
host = "pi"
native_ref = {json.dumps(str(extension))}
visibility = "public"

[profiles.locked]
host = "pi"
plugins_enable = ["lock-fixture"]
"""
    henv.write_host_toml(config)
    _assert_exit(_export(henv), 0)
    shim = "pi-locked" if profile else "sheba-pi"

    denied = _run_shim(henv, shim, clone_a, *args)
    _assert_no_handoff(henv, pi_host, denied, 2)
    error = _launch_error(henv, "pi", clone_a, args, profile=profile)
    assert error.code == "endpoint_lock_violation"
    assert error.message.encode() in denied.stderr

    allowed = _run_shim(henv, "sheba-pi", clone_a, *selection, "--no-extensions")
    capture = _assert_handoff(henv, pi_host, allowed)
    assert _option_values(capture["argv"], "--provider") == ["openai"]
    assert _option_values(capture["argv"], "--model") == ["gpt-4o"]


@pytest.mark.parametrize("source", ["explicit", "auto-discovered"])
@pytest.mark.parametrize("selection", ["cli-scope", "enabled-models", "step-four"])
@pytest.mark.parametrize(
    ("route_policy", "exit_code", "error_code"),
    [
        pytest.param("private-provider", 4, "native_default_denied", id="private-provider"),
        pytest.param("private-model", 4, "native_default_denied", id="private-model"),
        pytest.param("required-env", 3, "missing_env_var", id="required-env"),
        pytest.param("codex-only", 3, "host_provider_mismatch", id="codex-only"),
    ],
)
def test_pi_applies_policy_to_extension_only_routes(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    source: str,
    selection: str,
    route_policy: str,
    exit_code: int,
    error_code: str,
) -> None:
    henv = isolated_cli
    henv.env["OPENAI_API_KEY"] = "synthetic-openai-key"
    if route_policy != "required-env":
        henv.env["FIXTURE_EXTENSION_KEY"] = "synthetic-extension-key"
    extension_model = "fixture-extension-v1" if selection == "step-four" else "gpt-4o"
    provider_visibility = "granted-projects" if route_policy == "private-provider" else "public"
    model_visibility = "granted-projects" if route_policy == "private-model" else "public"
    config = (
        _CONFIG_V1
        + _PI_OPENAI_ROUTE
        + _PI_BUILTIN_GPT
        + f"""
[providers.extension-route]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "FIXTURE_EXTENSION_KEY"
base_url = "{_PUBLIC_URL}"
visibility = "{provider_visibility}"
"""
    )
    if route_policy == "codex-only":
        # The extension can register the provider without a declared Sheba model binding.
        config += 'hosts = ["codex"]\n'
    else:
        config += f"""

[models.extension-model]
provider = "extension-route"
remote_id = "{extension_model}"
visibility = "{model_visibility}"
"""
    henv.write_host_toml(config)
    settings: dict[str, object] = dict(_PI_OPENAI_DEFAULT)
    if route_policy == "codex-only" and selection == "step-four":
        settings = {}
    if selection == "enabled-models":
        settings["enabledModels"] = [extension_model]
    (henv.pi_agent_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    directory = henv.pi_agent_dir / "extensions" if source == "auto-discovered" else henv.root
    directory.mkdir(exist_ok=True)
    extension = directory / "register-provider.ts"
    extension.write_text(
        f"""\
export default (pi) => pi.registerProvider("extension-route", {{
  baseUrl: "{_PUBLIC_URL}", api: "openai-completions", apiKey: "FIXTURE_EXTENSION_KEY",
  models: [{{
    id: "{extension_model}", name: "Extension model", input: ["text"],
    reasoning: false, contextWindow: 16384, maxTokens: 4096,
    cost: {{input: 0, output: 0, cacheRead: 0, cacheWrite: 0}},
  }}],
}});
""",
        encoding="utf-8",
    )
    # An explicit public model isolates scoped selection from inherited Step 4 fallback.
    base_args = () if selection == "step-four" else ("--model", "builtin-gpt")
    if selection == "cli-scope":
        base_args += ("--models", extension_model)
    args = (*base_args, "-e", str(extension)) if source == "explicit" else base_args
    _assert_exit(_export(henv), 0)

    denied = _run_shim(henv, "sheba-pi", clone_a, *args)
    _assert_no_handoff(henv, pi_host, denied, exit_code)
    error = _launch_error(henv, "pi", clone_a, args)
    assert error.code == error_code
    assert error.message.encode() in denied.stderr
    if route_policy.startswith("private-"):
        binding = route_policy.removeprefix("private-")
        assert error.message == f"native default {binding} requires authorization"

    clean = _run_shim(henv, "sheba-pi", clone_a, *base_args, "--no-extensions")
    _assert_handoff(henv, pi_host, clean)
    if route_policy == "required-env":
        henv.env["FIXTURE_EXTENSION_KEY"] = "synthetic-extension-key"
        ready = _run_shim(henv, "sheba-pi", clone_a, *args)
        capture = _assert_handoff(henv, pi_host, ready)
        assert capture["env"]["FIXTURE_EXTENSION_KEY"] == henv.env["FIXTURE_EXTENSION_KEY"]


def test_pi_project_opt_in_authorizes_public_alias_on_same_provider(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost
) -> None:
    henv = isolated_cli
    henv.write_host_toml(
        """
[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "project-opt-in"

[models.project-model]
provider = "openai"
remote_id = "gpt-4o"
visibility = "project-opt-in"

[models.public-alias]
provider = "openai"
remote_id = "gpt-4o"
visibility = "public"
"""
    )
    (clone_a / "sheba.toml").write_text(
        _CONFIG_V1 + 'default_model = "project-model"\n', encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a)
    capture = _assert_handoff(henv, pi_host, result)
    assert _option_values(capture["argv"], "--provider") == ["openai"]
    assert _option_values(capture["argv"], "--model") == ["gpt-4o"]
    _exec_log(henv).unlink()
    pi_host.capture.unlink()

    _append_host_toml(
        henv,
        """
[models.private-alias]
provider = "openai"
remote_id = "gpt-4o"
visibility = "granted-projects"
""",
    )
    denied = _run_shim(henv, "sheba-pi", clone_a)
    _assert_no_handoff(henv, pi_host, denied, 4)
    assert b"native default model requires authorization" in denied.stderr


@pytest.mark.parametrize("scope", ["enabled-models", "cli-scope"])
@pytest.mark.parametrize(
    ("case", "exit_code", "error_code"),
    [
        pytest.param("allowed", 0, None, id="allowed"),
        pytest.param("project-opt-in", 4, "native_default_denied", id="unselected-opt-in-alias"),
        pytest.param("granted-projects", 4, "native_default_denied", id="extra-scoped-alias"),
        pytest.param("wrong-origin", 2, "endpoint_lock_violation", id="wrong-origin"),
        pytest.param("missing-env", 3, "missing_env_var", id="missing-env"),
    ],
)
def test_pi_project_opt_in_authorizes_repeated_scoped_model(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    scope: str,
    case: str,
    exit_code: int,
    error_code: str | None,
) -> None:
    henv = isolated_cli
    enabled = ["openai/gpt-4o"]
    config = (
        _CONFIG_V1
        + _PI_OPENAI_ROUTE.replace('visibility = "public"', 'visibility = "project-opt-in"')
        + 'allowed_origins = ["https://api.openai.com"]\n'
        + """
[models.opt-in-gpt]
provider = "openai"
remote_id = "gpt-4o"
visibility = "project-opt-in"
"""
    )
    if case in {"project-opt-in", "granted-projects"}:
        remote_id = "gpt-4o" if case == "project-opt-in" else "gpt-4o-mini"
        config += f"""
[models.additional-alias]
provider = "openai"
remote_id = "{remote_id}"
visibility = "{case}"
"""
        if case == "granted-projects":
            enabled.append(f"openai/{remote_id}")
    henv.write_host_toml(config)
    if case != "missing-env":
        henv.env["OPENAI_API_KEY"] = "synthetic-openai-key"
    if case == "wrong-origin":
        (henv.pi_agent_dir / "models.json").write_text(
            '{"providers":{"openai":{"baseUrl":"https://other.example.invalid/v1"}}}',
            encoding="utf-8",
        )
    args = ()
    if scope == "enabled-models":
        (henv.pi_agent_dir / "settings.json").write_text(
            json.dumps({"enabledModels": enabled}), encoding="utf-8"
        )
    else:
        args = ("--models", ",".join(enabled))
    (clone_a / "sheba.toml").write_text(
        _CONFIG_V1 + 'default_model = "opt-in-gpt"\n', encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a, *args)
    if exit_code:
        _assert_no_handoff(henv, pi_host, result, exit_code)
        error = _launch_error(henv, "pi", clone_a, args)
        assert error.code == error_code
        assert error.message.encode() in result.stderr
    else:
        capture = _assert_handoff(henv, pi_host, result)
        assert _option_values(capture["argv"], "--provider") == ["openai"]
        assert _option_values(capture["argv"], "--model") == ["gpt-4o"]
        if scope == "cli-scope":
            assert _option_values(capture["argv"], "--models") == enabled
        assert capture["env"]["OPENAI_API_KEY"] == henv.env["OPENAI_API_KEY"]


@pytest.mark.parametrize(
    "scope",
    [
        pytest.param("\ufeffpub/zzzz-private-v1", id="bom-prefixed-exact"),
        pytest.param(",pub/a", id="leading-empty-entry"),
    ],
)
def test_pi_scoped_models_check_bom_trim_and_empty_entry_winners(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost, scope: str
) -> None:
    henv = isolated_cli
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.pub]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"

[models.private-model]
provider = "pub"
remote_id = "zzzz-private-v1"
visibility = "granted-projects"
"""
    )
    route = {
        "baseUrl": _PUBLIC_URL,
        "api": "openai-completions",
        "apiKey": "synthetic-scope-key",
        "models": [{"id": "a"}, {"id": "zzzz-private-v1"}],
    }
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": {"pub": route}}), encoding="utf-8"
    )
    (henv.pi_agent_dir / "settings.json").write_text(
        '{"defaultProvider":"pub","defaultModel":"a"}', encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a, "--models", scope)

    _assert_no_handoff(henv, pi_host, result, 4)
    assert b"native default model requires authorization" in result.stderr


@pytest.mark.parametrize(
    ("public_model", "private_model", "expected_exit", "locale_env"),
    [
        pytest.param("chat-z", "chat-a", 0, None, id="public-winner"),
        pytest.param("chat-z", "chat-ZZ", 4, None, id="private-winner"),
        pytest.param("chat-z", "chat-é", 0, None, id="public-primary-winner"),
        pytest.param("chat-é", "chat-z", 4, None, id="private-primary-winner"),
        pytest.param("chat-E", "chat-é", 4, None, id="accent-outranks-case"),
        pytest.param("chat-é", "chat-e", 0, None, id="public-secondary-winner"),
        pytest.param("chat-è", "chat-é", 0, None, id="public-grave-winner"),
        pytest.param("chat-é", "chat-è", 4, None, id="private-grave-winner"),
        pytest.param("chat-é", "chat-É", 4, None, id="private-tertiary-winner"),
        pytest.param("chat-É", "chat-é", 0, None, id="public-tertiary-winner"),
        pytest.param("chat-a", "chat-ß", 4, None, id="ambiguous-sharp-s"),
        pytest.param("chat-a", "chat-ж", 4, None, id="ambiguous-non-latin"),
        pytest.param("chat-z", "chat-ä", 0, {"LANG": "en_US.UTF-8"}, id="english-locale"),
        pytest.param("chat-2", "chat-10", 0, {"LC_ALL": "en_US.UTF-8"}, id="plain-english"),
        pytest.param("chat-2", "chat-10", 4, {"LC_ALL": "en-u-kn-true"}, id="numeric-extension"),
        pytest.param(
            "chat-z",
            "chat-ä",
            4,
            {"LANG": "sv_SE.UTF-8", "LC_ALL": "sv_SE.UTF-8"},
            id="swedish-locale",
        ),
    ],
)
def test_pi_scoped_models_authorize_only_the_single_fuzzy_winner(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    public_model: str,
    private_model: str,
    expected_exit: int,
    locale_env: dict[str, str] | None,
) -> None:
    henv = isolated_cli
    if locale_env is not None:
        del henv.env["LC_ALL"]
        henv.env.update(locale_env)
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.pub]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"

[providers.corp]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "granted-projects"
"""
    )
    henv.env["FIXTURE_CHAT_KEY"] = "-".join(("synthetic", "chat", "key"))
    providers = {
        provider: {
            "baseUrl": url,
            "api": "openai-completions",
            "apiKey": "${FIXTURE_CHAT_KEY}",
            "models": [{"id": model}],
        }
        for provider, url, model in (
            ("pub", _PUBLIC_URL, public_model),
            ("corp", _CORP_URL, private_model),
        )
    }
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": providers}), encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a, "--models", "chat")

    if expected_exit:
        _assert_no_handoff(henv, pi_host, result, expected_exit)
        assert b"native default provider requires authorization" in result.stderr
    else:
        capture = _assert_handoff(henv, pi_host, result)
        assert _option_values(capture["argv"], "--models") == ["chat"]


@pytest.mark.parametrize(
    ("model_id", "pattern"),
    [
        pytest.param("\u0264-20250101", "\ua7cb-20250101", id="exact"),
        pytest.param("corp-\u0264-model", "\ua7cb", id="fuzzy-substring"),
    ],
)
def test_pi_scoped_models_match_node_lowercase(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost, model_id: str, pattern: str
) -> None:
    henv = isolated_cli
    henv.env["OPENAI_API_KEY"] = "-".join(("synthetic", "openai", "key"))
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.corp]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "granted-projects"
"""
    )
    providers = {
        "corp": {
            "baseUrl": _CORP_URL,
            "api": "openai-completions",
            "models": [{"id": model_id}],
        },
        # This public alias outranks the dated model in fuzzy matching, so the
        # exact case also requires Node-compatible matching in the exact tier.
        "openai": {"modelOverrides": {"gpt-4": {"name": "Fixture \ua7cb-20250101"}}},
    }
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": providers}), encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a, "--models", pattern)

    _assert_no_handoff(henv, pi_host, result, 4)
    assert b"native default provider requires authorization" in result.stderr


@pytest.mark.parametrize(
    ("duplicate", "private_provider", "expected_exit"),
    [
        pytest.param(False, "fuzzy", 0, id="unique-exact"),
        pytest.param(True, "fuzzy", 0, id="duplicate-beats-fuzzy"),
        pytest.param(True, "exact_a", 4, id="keep-private-exact"),
    ],
)
def test_pi_scoped_duplicate_bare_id_preserves_exact_candidates(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    duplicate: bool,
    private_provider: str,
    expected_exit: int,
) -> None:
    henv = isolated_cli
    query = "fixture"
    henv.env["FIXTURE_MODELS_KEY"] = "synthetic-duplicate-model-key"
    providers = {
        provider: {
            "baseUrl": _CORP_URL if provider == private_provider else _PUBLIC_URL,
            "api": "openai-completions",
            "apiKey": "${FIXTURE_MODELS_KEY}",
            "models": [{"id": model}],
        }
        for provider, model in (
            ("exact_a", query),
            ("exact_b", query if duplicate else "unrelated-model"),
            ("fuzzy", f"{query}-z"),
        )
    }
    config = _CONFIG_V1
    for provider in providers:
        visibility = "granted-projects" if provider == private_provider else "public"
        config += f"""
[providers.{provider}]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "{visibility}"
"""
    henv.write_host_toml(config)
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": providers}), encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a, "--models", query)

    if expected_exit:
        _assert_no_handoff(henv, pi_host, result, expected_exit)
        assert b"native default provider requires authorization" in result.stderr
    else:
        _assert_handoff(henv, pi_host, result)


@pytest.mark.parametrize(
    ("optional_models", "expected_exit"),
    [
        pytest.param(("chat",), 4, id="unique-optional-exact"),
        pytest.param(("chat", "CHAT"), 4, id="duplicate-optional-exact"),
    ],
)
def test_pi_scoped_optional_case_variants_keep_exact_candidate(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    optional_models: tuple[str, ...],
    expected_exit: int,
) -> None:
    henv = isolated_cli
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.pub]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"

[providers.opt]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "granted-projects"
"""
    )
    henv.env["FIXTURE_PUBLIC_KEY"] = "synthetic-fuzzy-public-key"
    providers = {
        "pub": {
            "baseUrl": _PUBLIC_URL,
            "api": "openai-completions",
            "apiKey": "${FIXTURE_PUBLIC_KEY}",
            "models": [{"id": "chat-z"}],
        },
        "opt": {
            "baseUrl": _CORP_URL,
            "api": "openai-completions",
            "apiKey": "${FIXTURE_OPTIONAL_KEY}",
            "models": [{"id": model} for model in optional_models],
        },
    }
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": providers}), encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a, "--models", "chat")

    if expected_exit:
        _assert_no_handoff(henv, pi_host, result, expected_exit)
        assert b"native default provider requires authorization" in result.stderr
    else:
        capture = _assert_handoff(henv, pi_host, result)
        assert _option_values(capture["argv"], "--models") == ["chat"]


@pytest.mark.parametrize(
    ("copilot_ids", "private_id"),
    [
        pytest.param(("Fixture-Choice", "FIXTURE-CHOICE"), "fixture-choice", id="case-variants"),
        pytest.param(("fixture-choice-z",), "fixture-choice-a", id="higher-fuzzy-rank"),
    ],
)
def test_pi_scoped_models_keep_contenders_when_copilot_models_may_be_filtered(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    copilot_ids: tuple[str, ...],
    private_id: str,
) -> None:
    henv = isolated_cli
    henv.env["COPILOT_GITHUB_TOKEN"] = "-".join(("synthetic", "copilot", "key"))
    henv.env["FIXTURE_MODELS_KEY"] = "-".join(("synthetic", "corp", "key"))
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.github-copilot]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"

[providers.corp]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "granted-projects"
"""
    )
    providers = {
        "github-copilot": {"models": [{"id": model} for model in copilot_ids]},
        "corp": {
            "baseUrl": _CORP_URL,
            "api": "openai-completions",
            "apiKey": "${FIXTURE_MODELS_KEY}",
            "models": [{"id": private_id}],
        },
    }
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": providers}), encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a, "--models", "fixture-choice")

    _assert_no_handoff(henv, pi_host, result, 4)
    assert b"native default provider requires authorization" in result.stderr


def test_pi_scoped_models_keep_individually_available_copilot_exact_matches(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost
) -> None:
    henv = isolated_cli
    henv.env["OPENAI_API_KEY"] = "-".join(("synthetic", "openai", "key"))
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.github-copilot]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "{_PUBLIC_URL}"
allowed_origins = ["https://public.example.invalid"]
visibility = "public"
"""
    )
    providers = {
        "github-copilot": {
            "baseUrl": _PUBLIC_URL,
            "models": [{"id": "fixture-choice", "baseUrl": _CORP_URL}, {"id": "FIXTURE-CHOICE"}],
        },
        "openai": {"models": [{"id": "fixture-choice-z"}]},
    }
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": providers}), encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a, "--models", "fixture-choice")

    _assert_no_handoff(henv, pi_host, result, 2)
    assert b"allowed_origins" in result.stderr


def test_pi_scoped_models_keep_copilot_literal_id_after_a_qualified_match(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost
) -> None:
    henv = isolated_cli
    henv.env["COPILOT_GITHUB_TOKEN"] = "synthetic-copilot-token"
    henv.env["OPENAI_API_KEY"] = "synthetic-openai-key"
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.github-copilot]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"

[models.public-copilot]
provider = "github-copilot"
remote_id = "gpt-5"
visibility = "public"

[models.private-copilot]
provider = "github-copilot"
remote_id = "github-copilot/gpt-5"
visibility = "granted-projects"
"""
    )
    # An authenticated fuzzy winner would mask the private ID unless the second
    # exact-match tier still considers that ID.
    providers = {
        "github-copilot": {"models": [{"id": "gpt-5"}, {"id": "github-copilot/gpt-5"}]},
        "openai": {"models": [{"id": "zz-fuzzy-winner", "name": "github-copilot/gpt-5 fixture"}]},
    }
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": providers}), encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a, "--models", "github-copilot/gpt-5")

    _assert_no_handoff(henv, pi_host, result, 4)
    assert b"native default model requires authorization" in result.stderr


@pytest.mark.parametrize("auth_source", ["env", "models-json"])
def test_pi_copilot_saved_default_skips_step_four_with_guaranteed_auth(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost, auth_source: str
) -> None:
    henv = isolated_cli
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.openai]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "OPENAI_API_KEY"
base_url = "https://api.openai.com/v1"
visibility = "public"
"""
    )
    if auth_source == "env":
        henv.env["COPILOT_GITHUB_TOKEN"] = "synthetic-copilot-token"
    else:
        henv.env["FIXTURE_COPILOT_KEY"] = "synthetic-copilot-key"
        (henv.pi_agent_dir / "models.json").write_text(
            '{"providers":{"github-copilot":{"apiKey":"${FIXTURE_COPILOT_KEY}"}}}',
            encoding="utf-8",
        )
    (henv.pi_agent_dir / "settings.json").write_text(
        '{"defaultProvider":"github-copilot","defaultModel":"gpt-6.1-sol"}', encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    capture = _assert_handoff(henv, pi_host, _run_shim(henv, "sheba-pi", clone_a))

    assert "OPENAI_API_KEY" not in capture["env"]


def test_pi_step_four_keeps_later_providers_reachable_with_copilot_auth(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost
) -> None:
    henv = isolated_cli
    henv.env["COPILOT_GITHUB_TOKEN"] = "-".join(("synthetic", "copilot", "key"))
    henv.env["OPENROUTER_API_KEY"] = "-".join(("synthetic", "openrouter", "key"))
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.openrouter]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "granted-projects"
"""
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a)

    _assert_no_handoff(henv, pi_host, result, 4)
    assert b"native default provider requires authorization" in result.stderr


@pytest.mark.parametrize("private_provider", ["openai", "anthropic"])
def test_pi_scoped_brace_glob_checks_each_provider(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost, private_provider: str
) -> None:
    henv = isolated_cli
    henv.env.update(OPENAI_API_KEY="fixture-openai", ANTHROPIC_API_KEY="fixture-anthropic")
    protocol = "openai-compatible" if private_provider == "openai" else "anthropic-messages"
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.{private_provider}]
protocol = "{protocol}"
auth_kind = "none"
visibility = "granted-projects"
"""
    )
    # A usable saved default keeps Step 4 from reaching the private route on its own.
    henv.env["FIXTURE_MODELS_KEY"] = "synthetic-glob-default-key"
    agent_dir = henv.pi_agent_dir
    (agent_dir / "models.json").write_text(
        json.dumps(
            {
                "providers": {
                    "fixture": {
                        "baseUrl": _PUBLIC_URL,
                        "api": "openai-completions",
                        "apiKey": "${FIXTURE_MODELS_KEY}",
                        "models": [{"id": "fixture-default"}],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    (agent_dir / "settings.json").write_text(
        json.dumps(
            {
                "defaultProvider": "fixture",
                "defaultModel": "fixture-default",
                "enabledModels": ["{openai,anthropic}/*"],
            }
        ),
        encoding="utf-8",
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a)

    _assert_no_handoff(henv, pi_host, result, 4)
    assert b"native default provider requires authorization" in result.stderr


@pytest.mark.parametrize(
    ("pattern", "private_model"),
    [
        pytest.param("fixture-{1..3}*", "fixture-2-pro", id="numeric-range"),
        pytest.param("@(corp|other)/*", "fixture-2-pro", id="exactly-one"),
        pytest.param("+(fixture)-*", "fixture-2-pro", id="one-or-more"),
        pytest.param("?(corp)/fixture-1", "fixture-1", id="optional"),
        pytest.param("*(fixture)-*", "fixture-2-pro", id="zero-or-more"),
        pytest.param("corp/!(unrelated)*", "fixture-2-pro", id="negative-extglob"),
        pytest.param("!(pub)/*", "fixture-2-pro", id="leading-negation"),
        pytest.param("*{j..l}", "model-\u212a", id="kelvin-brace-suffix"),
        pytest.param("*k", "model-\u212a", id="kelvin-literal-suffix"),
    ],
)
def test_pi_scoped_globs_check_private_range_and_extglob_matches(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost, pattern: str, private_model: str
) -> None:
    henv = isolated_cli
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.corp]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "granted-projects"
"""
    )
    henv.env["FIXTURE_MODELS_KEY"] = "synthetic-glob-key"
    providers = {
        provider: {
            "baseUrl": url,
            "api": "openai-completions",
            "apiKey": "${FIXTURE_MODELS_KEY}",
            "models": [{"id": model}],
        }
        for provider, url, model in (
            ("corp", _CORP_URL, private_model),
            ("pub", _PUBLIC_URL, "default"),
        )
    }
    agent = henv.pi_agent_dir
    (agent / "models.json").write_text(json.dumps({"providers": providers}), encoding="utf-8")
    # A guaranteed saved default isolates the scoped selection from fallback.
    (agent / "settings.json").write_text(
        '{"defaultProvider":"pub","defaultModel":"default"}', encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a, "--models", pattern)

    _assert_no_handoff(henv, pi_host, result, 4)
    assert b"native default provider requires authorization" in result.stderr


def test_pi_scoped_globs_reject_excessive_brace_expansion(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost
) -> None:
    henv = isolated_cli
    _assert_exit(_export(henv), 0)
    args = ("--models", "{1..100}{1..100}*")

    result = _run_shim(henv, "sheba-pi", clone_a, *args)

    _assert_no_handoff(henv, pi_host, result, 4)
    error = _launch_error(henv, "pi", clone_a, args)
    assert error.code == "unsupported_scope_pattern"
    assert error.message.encode() in result.stderr


@pytest.mark.parametrize(
    ("pattern", "expected_exit"),
    [("openai/*", 0), ("openai/**", 2)],
    ids=["single-segment", "globstar"],
)
def test_pi_scoped_glob_star_respects_model_id_slashes(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost, pattern: str, expected_exit: int
) -> None:
    henv = isolated_cli
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"
base_url = "https://api.openai.com/v1"
allowed_origins = ["https://api.openai.com"]
"""
    )
    henv.env["OPENAI_API_KEY"] = "synthetic-glob-openai-key"
    providers = {"openai": {"models": [{"id": "a/b", "baseUrl": _CORP_URL}]}}
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": providers}), encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a, "--models", pattern)

    if expected_exit:
        _assert_no_handoff(henv, pi_host, result, expected_exit)
        assert b"allowed_origins" in result.stderr
    else:
        _assert_handoff(henv, pi_host, result)


@pytest.mark.parametrize("auth_guaranteed", [False, True], ids=["unknown-auth", "guaranteed-auth"])
def test_pi_scoped_fuzzy_winner_can_be_an_undeclared_guaranteed_provider(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost, auth_guaranteed: bool
) -> None:
    henv = isolated_cli
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.corp]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "granted-projects"
"""
    )
    henv.env["FIXTURE_MODELS_KEY"] = "synthetic-corp-model-key"
    if auth_guaranteed:
        henv.env["OPENROUTER_API_KEY"] = "synthetic-openrouter-route-key"
    providers = {
        "corp": {
            "baseUrl": _CORP_URL,
            "api": "openai-completions",
            "apiKey": "${FIXTURE_MODELS_KEY}",
            "models": [{"id": "chat-ZZ"}],
        },
        "openrouter": {"models": [{"id": "chat-ZZZ"}]},
    }
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": providers}), encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a, "--models", "chat")

    if auth_guaranteed:
        _assert_handoff(henv, pi_host, result)
    else:
        _assert_no_handoff(henv, pi_host, result, 4)
        assert b"native default provider requires authorization" in result.stderr


@pytest.mark.parametrize("fault", ["malformed", "symlink"])
def test_pi_scoped_models_refuse_unverifiable_models_json(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost, fault: str
) -> None:
    henv = isolated_cli
    henv.write_host_toml(_CONFIG_V1)
    models = henv.pi_agent_dir / "models.json"
    if fault == "symlink":
        outside = henv.root / "fixture-models.json"
        outside.write_text('{"providers": {}}', encoding="utf-8")
        models.symlink_to(outside)
    else:
        models.write_text('{"providers":', encoding="utf-8")
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a, "--models", "gpt-4")

    _assert_no_handoff(henv, pi_host, result, 4)
    assert b"native Pi models.json could not be verified" in result.stderr


@pytest.mark.parametrize(
    ("auth_header", "pi_json_syntax"),
    [
        pytest.param(True, False, id="valid"),
        pytest.param("yes", False, id="wrong-type"),
        pytest.param(True, True, id="bom-comments-trailing-comma"),
    ],
)
def test_pi_scoped_model_requires_valid_provider_schema(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    auth_header: bool | str,
    pi_json_syntax: bool,
) -> None:
    henv = isolated_cli
    henv.env.update(
        OPENAI_API_KEY="-".join(("synthetic", "openai", "fallback", "key")),
        FIXTURE_MODELS_KEY="-".join(("synthetic", "custom", "key")),
    )
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.fixture]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "{_PUBLIC_URL}"
allowed_origins = ["https://public.example.invalid"]
visibility = "public"

[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "granted-projects"
"""
    )
    route = {
        "baseUrl": _PUBLIC_URL,
        "api": "openai-completions",
        "apiKey": "${FIXTURE_MODELS_KEY}",
        "authHeader": auth_header,
        "models": [{"id": "fixture-model"}],
    }
    text = json.dumps({"providers": {"fixture": route}}, indent=2)
    if pi_json_syntax:
        text = "\ufeff// Fixture model registry\n" + text.removesuffix("\n}") + ",\n}\n"
    (henv.pi_agent_dir / "models.json").write_text(text, encoding="utf-8")
    _assert_exit(_export(henv), 0)

    # A guaranteed valid scope excludes the private OpenAI fallback.
    result = _run_shim(henv, "sheba-pi", clone_a, "--models", "fixture/fixture-model")

    if auth_header is True:
        _assert_handoff(henv, pi_host, result)
    else:
        _assert_no_handoff(henv, pi_host, result, 4)
        assert b"native Pi models.json could not be verified" in result.stderr


def _write_pi_models_store(
    agent_dir: Path,
    model_id: str,
    base_url: str,
    modified: int | str | None,
    **model_fields: object,
) -> None:
    store = {
        "openai": {
            "lastModified": modified,
            "models": [
                {
                    "provider": "openai",
                    "id": model_id,
                    "name": model_id,
                    "api": "openai-completions",
                    "baseUrl": base_url,
                    **model_fields,
                }
            ],
        }
    }
    (agent_dir / "models-store.json").write_text(json.dumps(store), encoding="utf-8")


@pytest.mark.parametrize(
    ("last_modified", "model_fields", "expected_exit"),
    [
        pytest.param(PI_NPM_BUILTIN_MODEL_DATA_GENERATED_AT - 1, {}, 0, id="stale"),
        pytest.param(PI_NPM_BUILTIN_MODEL_DATA_GENERATED_AT, {}, 0, id="at-catalog-timestamp"),
        pytest.param(PI_NPM_BUILTIN_MODEL_DATA_GENERATED_AT + 1, {}, 2, id="fresh"),
        pytest.param(
            PI_NPM_BUILTIN_MODEL_DATA_GENERATED_AT + 1, {"type": None}, 2, id="fresh-null-type"
        ),
        pytest.param(None, {}, 0, id="null-timestamp"),
    ],
)
def test_pi_models_store_freshness_controls_endpoint_overlay(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    last_modified: int | None,
    model_fields: dict[str, object],
    expected_exit: int,
) -> None:
    henv = isolated_cli
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"
base_url = "https://api.openai.com/v1"
allowed_origins = ["https://api.openai.com"]
"""
    )
    henv.env["OPENAI_API_KEY"] = "-".join(("synthetic", "overlay", "openai", "key"))
    agent_dir = henv.pi_agent_dir
    (agent_dir / "settings.json").write_text(json.dumps(_PI_OPENAI_DEFAULT), encoding="utf-8")
    _write_pi_models_store(agent_dir, "gpt-4", _CORP_URL, last_modified, **model_fields)
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a)

    if expected_exit:
        _assert_no_handoff(henv, pi_host, result, expected_exit)
        error = _launch_error(henv, "pi", clone_a, ())
        assert error.code == "endpoint_lock_violation"
        assert error.message.encode() in result.stderr
    else:
        _assert_handoff(henv, pi_host, result)


@pytest.mark.parametrize("radius_entry", [False, True], ids=["absent-entry", "empty-entry"])
@pytest.mark.parametrize(
    "args", [(), ("--models", "fixture-public-model")], ids=["step-four", "unqualified-scope"]
)
@pytest.mark.parametrize(
    ("visibility", "denial_exit", "error_code"),
    [
        pytest.param("public", 2, "endpoint_lock_violation", id="endpoint-locked-radius"),
        pytest.param("granted-projects", 4, "native_default_denied", id="private-radius"),
    ],
)
def test_pi_radius_legacy_catalog_is_possible_only_when_store_entry_is_absent(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    radius_entry: bool,
    args: tuple[str, ...],
    visibility: str,
    denial_exit: int,
    error_code: str,
) -> None:
    henv = isolated_cli
    henv.env["RADIUS_API_KEY"] = "-".join(("synthetic", "radius", "key"))
    henv.env["OPENROUTER_API_KEY"] = "-".join(("synthetic", "openrouter", "key"))
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.radius]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "{_RADIUS_ORIGIN}/v1"
allowed_origins = ["{_RADIUS_ORIGIN}"]
visibility = "{visibility}"
"""
    )
    providers = {"openrouter": {"models": [{"id": "fixture-public-model"}]}}
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": providers}), encoding="utf-8"
    )
    store = {"radius": {"models": []}} if radius_entry else {}
    (henv.pi_agent_dir / "models-store.json").write_text(json.dumps(store), encoding="utf-8")
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a, *args)

    if radius_entry:
        _assert_handoff(henv, pi_host, result)
    else:
        _assert_no_handoff(henv, pi_host, result, denial_exit)
        error = _launch_error(henv, "pi", clone_a, args)
        assert error.code == error_code
        assert error.message.encode() in result.stderr


@pytest.mark.parametrize(
    "store",
    [
        pytest.param(None, id="missing-store"),
        pytest.param({}, id="missing-radius-entry"),
        pytest.param({"radius": {"models": []}}, id="empty-radius-entry"),
    ],
)
@pytest.mark.parametrize(
    "args",
    [
        pytest.param(("--models", "radius/*"), id="scoped"),
        pytest.param((), id="step-four"),
        pytest.param(("--continue", "--no-extensions"), id="session"),
    ],
)
def test_pi_authorizes_private_model_bindings_on_unknown_radius(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    store: dict[str, object] | None,
    args: tuple[str, ...],
) -> None:
    henv = isolated_cli
    henv.env["RADIUS_API_KEY"] = "synthetic-radius-key"
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.radius]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"

[models.private-radius]
provider = "radius"
remote_id = "private-radius-v1"
visibility = "granted-projects"
"""
    )
    if store is not None:
        (henv.pi_agent_dir / "models-store.json").write_text(json.dumps(store), encoding="utf-8")
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a, *args)

    if store:
        _assert_handoff(henv, pi_host, result)
    else:
        _assert_no_handoff(henv, pi_host, result, 4)
        message = (
            b"Pi session switching requires strictly public bindings"
            if "--continue" in args
            else b"native default model requires authorization"
        )
        assert message in result.stderr


@pytest.mark.parametrize(
    ("exit_code", "error_code"),
    [
        pytest.param(4, "native_default_denied", id="private-radius-model"),
        pytest.param(3, "missing_env_var", id="radius-env"),
        pytest.param(2, "endpoint_lock_violation", id="radius-origin"),
    ],
)
def test_pi_scoped_other_provider_can_reach_unknown_radius_display_name(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost, exit_code: int, error_code: str
) -> None:
    henv = isolated_cli
    henv.env["OPENAI_API_KEY"] = "synthetic-openai-key"
    if exit_code != 3:
        henv.env["RADIUS_API_KEY"] = "synthetic-radius-key"
    lock = f'allowed_origins = ["{_RADIUS_ORIGIN}"]\n' if exit_code == 2 else ""
    config = f"""
[providers.radius]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "RADIUS_API_KEY"
base_url = "{_RADIUS_ORIGIN}/v1"
visibility = "public"
{lock}"""
    if exit_code == 4:
        config += """
[models.private-radius]
provider = "radius"
remote_id = "legacy-radius-model"
visibility = "granted-projects"
"""
    henv.write_host_toml(config)
    # A usable saved default keeps the fallback path from reaching Radius independently.
    (henv.pi_agent_dir / "settings.json").write_text(
        json.dumps(_PI_OPENAI_DEFAULT), encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    for pattern in ("openai/conformance", "openai / conformance", "radius / gpt-4o"):
        args = ("--models", pattern)
        denied = _run_shim(henv, "sheba-pi", clone_a, *args)
        _assert_no_handoff(henv, pi_host, denied, exit_code)
        error = _launch_error(henv, "pi", clone_a, args)
        assert error.code == error_code
        assert error.message.encode() in denied.stderr

    for pattern in ("openai/gpt-4o", "openai / gpt-4o"):
        exact = _run_shim(henv, "sheba-pi", clone_a, "--models", pattern)
        capture = _assert_handoff(henv, pi_host, exact)
        assert _option_values(capture["argv"], "--models") == [pattern]

    (henv.pi_agent_dir / "models-store.json").write_text(
        '{"radius":{"models":[]}}', encoding="utf-8"
    )
    empty = _run_shim(henv, "sheba-pi", clone_a, "--models", "openai/conformance")
    capture = _assert_handoff(henv, pi_host, empty)
    assert _option_values(capture["argv"], "--models") == ["openai/conformance"]


@pytest.mark.parametrize("last_modified", [None, 1], ids=["no-timestamp", "stale"])
@pytest.mark.parametrize(
    ("visibility", "endpoint", "expected_exit", "error_code"),
    [
        pytest.param(
            "granted-projects",
            f"{_RADIUS_ORIGIN}/v1",
            4,
            "native_default_denied",
            id="private-radius",
        ),
        pytest.param(
            "public", "https://rogue.example/v1", 2, "endpoint_lock_violation", id="rogue-endpoint"
        ),
        pytest.param("public", f"{_RADIUS_ORIGIN}/v1", 0, None, id="approved-endpoint"),
    ],
)
def test_pi_radius_store_model_is_reachable_without_fresh_timestamp(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    last_modified: int | None,
    visibility: str,
    endpoint: str,
    expected_exit: int,
    error_code: str | None,
) -> None:
    henv = isolated_cli
    henv.env["RADIUS_API_KEY"] = "synthetic-radius-key"
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.radius]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "{_RADIUS_ORIGIN}/v1"
allowed_origins = ["{_RADIUS_ORIGIN}"]
visibility = "{visibility}"
"""
    )
    entry: dict[str, object] = {
        "models": [
            {
                "id": "auto",
                "name": "Auto",
                "provider": "radius",
                "api": "pi-messages",
                "baseUrl": endpoint,
            }
        ]
    }
    if last_modified is not None:
        entry["lastModified"] = last_modified
    (henv.pi_agent_dir / "models-store.json").write_text(
        json.dumps({"radius": entry}), encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    # With no saved or scoped model, Pi discovers radius/auto in its fallback order.
    result = _run_shim(henv, "sheba-pi", clone_a)

    if expected_exit:
        _assert_no_handoff(henv, pi_host, result, expected_exit)
        error = _launch_error(henv, "pi", clone_a, ())
        assert error.code == error_code
        assert error.message.encode() in result.stderr
    else:
        _assert_handoff(henv, pi_host, result)


@pytest.mark.parametrize("fresh", [False, True], ids=["stale", "fresh"])
def test_pi_scoped_models_check_private_models_added_by_offline_store(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost, fresh: bool
) -> None:
    henv = isolated_cli
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "granted-projects"
"""
    )
    # Keep Step 4 out of both cases so the scope alone determines exposure.
    henv.env["ANTHROPIC_API_KEY"] = "synthetic-anthropic-default-key"
    agent_dir = henv.pi_agent_dir
    (agent_dir / "settings.json").write_text(
        '{"defaultProvider":"anthropic","defaultModel":"claude-opus-4-8"}', encoding="utf-8"
    )
    model_id = "fixture-offline-only-model"
    _write_pi_models_store(
        agent_dir, model_id, _CORP_URL, PI_NPM_BUILTIN_MODEL_DATA_GENERATED_AT + int(fresh)
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a, "--models", model_id)

    if fresh:
        _assert_no_handoff(henv, pi_host, result, 4)
        assert b"native default provider requires authorization" in result.stderr
    else:
        _assert_handoff(henv, pi_host, result)


@pytest.mark.parametrize("fault", ["malformed", "symlink"])
def test_pi_launch_rejects_unverifiable_models_store(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost, fault: str
) -> None:
    henv = isolated_cli
    henv.write_host_toml(_CONFIG_V1)
    store = henv.pi_agent_dir / "models-store.json"
    if fault == "symlink":
        target = henv.root / "fixture-models-store.json"
        target.write_text("{}", encoding="utf-8")
        store.symlink_to(target)
    else:
        store.write_text('{"openai":', encoding="utf-8")
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a)

    _assert_no_handoff(henv, pi_host, result, 4)
    assert b"native Pi models-store.json could not be verified" in result.stderr


@pytest.mark.parametrize(
    ("content", "valid"),
    [
        pytest.param("", True, id="zero-byte"),
        pytest.param('{"openai":{"lastModified":0,"lastModified":1}}', True, id="duplicate-key"),
        pytest.param(
            '\ufeff{"openai":{"lastModified":"bad","lastModified":1}}', True, id="bom-object"
        ),
        pytest.param(
            '{"openai":{"lastModified":0,"lastModified":"bad"}}', False, id="invalid-winning-entry"
        ),
    ],
)
def test_pi_launch_verifies_native_models_store_without_sheba_config(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost, content: str, valid: bool
) -> None:
    henv = isolated_cli
    (henv.pi_agent_dir / "models-store.json").write_text(content, encoding="utf-8")
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a)

    if valid:
        _assert_handoff(henv, pi_host, result)
    else:
        _assert_no_handoff(henv, pi_host, result, 4)
        error = _launch_error(henv, "pi", clone_a, ())
        assert error.code == "native_default_denied"
        assert error.message == "native Pi models-store.json could not be verified"
        assert error.message.encode() in result.stderr


@pytest.mark.parametrize(
    "last_modified",
    [
        pytest.param(str(PI_BUILTIN_MODEL_DATA_GENERATED_AT + 1), id="numeric-string"),
        pytest.param(True, id="boolean"),
        pytest.param("bad", id="invalid-string"),
    ],
)
def test_pi_launch_rejects_invalid_models_store_timestamps(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost, last_modified: int | str
) -> None:
    henv = isolated_cli
    henv.write_host_toml(_CONFIG_V1)
    _write_pi_models_store(henv.pi_agent_dir, "gpt-4", _PUBLIC_URL, last_modified)
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a)

    _assert_no_handoff(henv, pi_host, result, 4)
    assert b"native Pi models-store.json could not be verified" in result.stderr


@pytest.mark.parametrize("selection", ["saved-default", "scoped-model"])
@pytest.mark.parametrize(
    ("provider", "model", "native_env", "missing_id"),
    [
        pytest.param(
            "cloudflare-workers-ai",
            "@cf/zai-org/glm-5.3",
            {"CLOUDFLARE_API_KEY": "synthetic-cloudflare-key"},
            "CLOUDFLARE_ACCOUNT_ID",
            id="cloudflare-workers-ai",
        ),
        pytest.param(
            "cloudflare-ai-gateway",
            "workers-ai/@cf/zai-org/glm-5.3",
            {
                "CLOUDFLARE_API_KEY": "synthetic-cloudflare-key",
                "CLOUDFLARE_ACCOUNT_ID": "fixture-account",
            },
            "CLOUDFLARE_GATEWAY_ID",
            id="cloudflare-ai-gateway",
        ),
        pytest.param(
            "amazon-bedrock",
            "us.anthropic.claude-opus-4-6-v1",
            {"AWS_PROFILE": "dev"},
            None,
            id="bedrock-aws-profile",
        ),
    ],
)
def test_pi_native_auth_conditions_determine_fallback_reachability(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    provider: str,
    model: str,
    native_env: dict[str, str],
    missing_id: str | None,
    selection: str,
) -> None:
    henv = isolated_cli
    pi_host = _fake_host(henv, "pi", "pi 1.10.0")
    henv.env.update(native_env, ANTHROPIC_API_KEY="fixture-fallback")
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.anthropic]
protocol = "anthropic-messages"
auth_kind = "none"
visibility = "granted-projects"
"""
    )
    args = ()
    if selection == "saved-default":
        (henv.pi_agent_dir / "settings.json").write_text(
            json.dumps({"defaultProvider": provider, "defaultModel": model}), encoding="utf-8"
        )
    else:
        args = ("--models", f"{provider}/{model}")
    _assert_exit(_export(henv), 0)

    if missing_id is not None:
        incomplete = _run_shim(henv, "sheba-pi", clone_a, *args)
        _assert_no_handoff(henv, pi_host, incomplete, 4)
        assert b"native default provider requires authorization" in incomplete.stderr
        henv.env[missing_id] = "fixture-cloudflare-id"

    result = _run_shim(henv, "sheba-pi", clone_a, *args)

    capture = _assert_handoff(henv, pi_host, result)
    assert native_env.items() <= capture["env"].items()
    if missing_id is not None:
        assert capture["env"][missing_id] == henv.env[missing_id]


@pytest.mark.parametrize(
    ("scoped", "session_args"),
    [
        pytest.param(True, (), id="scoped-over-saved"),
        pytest.param(False, (), id="ordered-fallback"),
        pytest.param(True, ("--no-session", "--session-id", "test-123"), id="in-memory-session"),
    ],
)
def test_pi_launch_skips_unreachable_openai_default(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    scoped: bool,
    session_args: tuple[str, ...],
) -> None:
    henv = isolated_cli
    henv.env["ANTHROPIC_API_KEY"] = "synthetic-anthropic-default-key"
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.anthropic]
protocol = "anthropic-messages"
auth_kind = "api-key"
env_var = "ANTHROPIC_API_KEY"
visibility = "public"

[providers.openai]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "OPENAI_API_KEY"
visibility = "public"
"""
    )
    args = ()
    initial_cwd = clone_a
    if scoped:
        settings: dict[str, object] = dict(_PI_OPENAI_DEFAULT)
        if session_args:
            # The in-memory session uses the final cwd and takes the CLI scope over settings.
            initial_cwd = henv.root
            outside_extensions = initial_cwd / ".pi" / "extensions"
            outside_extensions.mkdir(parents=True)
            (outside_extensions / "outside.ts").write_text(
                "export default () => {};\n", encoding="utf-8"
            )
            settings["enabledModels"] = ["openai/gpt-4"]
            args += ("--cwd", str(clone_a), "--approve")
        (henv.pi_agent_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
        args += ("--models", "anthropic/claude-opus-4-8")
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", initial_cwd, *args, *session_args)
    capture = _assert_handoff(henv, pi_host, result)

    assert capture["env"]["ANTHROPIC_API_KEY"] == henv.env["ANTHROPIC_API_KEY"]
    assert "OPENAI_API_KEY" not in capture["env"]
    if session_args:
        assert capture["cwd"] == str(clone_a)
        assert _option_values(capture["argv"], "--models") == ["anthropic/claude-opus-4-8"]
        assert capture["argv"][-len(session_args) :] == list(session_args)


def test_pi_launch_skips_missing_binding_for_later_native_fallback(
    isolated_cli: HermeticEnv, clone_a: Path
) -> None:
    henv = isolated_cli
    pi = _fake_host(henv, "pi", "pi 1.10.0")
    henv.env.update(ALPHA_NATIVE_KEY="synthetic-alpha-key", BETA_NATIVE_KEY="synthetic-beta-key")
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.beta]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "UNUSED_KEY"
visibility = "public"
"""
    )
    providers = {
        provider: {
            "api": "openai-completions",
            "baseUrl": _PUBLIC_URL,
            "apiKey": f"${provider.upper()}_NATIVE_KEY",
            "models": [{"id": "fixture"}],
        }
        for provider in ("alpha", "beta")
    }
    (henv.pi_agent_dir / "settings.json").write_text("{}", encoding="utf-8")
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": providers}), encoding="utf-8"
    )

    result = _launch(henv, "pi", "--mode", "rpc", "--no-session", cwd=clone_a)

    _assert_exit(result, 0)
    assert result.stdout == _NATIVE_STDOUT
    assert not result.stderr
    capture = _capture(pi)
    assert "UNUSED_KEY" not in capture["env"]
    assert capture["env"]["ALPHA_NATIVE_KEY"] == henv.env["ALPHA_NATIVE_KEY"]
    assert not _option_values(capture["argv"], "--model", "--provider")


def test_pinned_pi_launch_skips_unavailable_anthropic_fallback(
    isolated_cli: HermeticEnv, clone_a: Path, pinned_pi_host: FakeHost
) -> None:
    henv = isolated_cli
    henv.env["BETA_NATIVE_KEY"] = "fixture-beta-key"
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.anthropic]
protocol = "anthropic-messages"
auth_kind = "api-key"
env_var = "ANTHROPIC_API_KEY"
visibility = "public"

[providers.beta]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "BETA_NATIVE_KEY"
visibility = "public"
"""
    )
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps(
            {
                "providers": {
                    "beta": {
                        "api": "openai-completions",
                        "baseUrl": _PUBLIC_URL,
                        "apiKey": "$BETA_NATIVE_KEY",
                        "models": [{"id": "beta-fixture"}],
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    args = ("--mode", "rpc", "--no-session")
    result = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "pi", "--", *args, cwd=clone_a
    )

    capture = _assert_handoff(henv, pinned_pi_host, result)
    assert not result.stderr
    assert capture["cwd"] == str(clone_a)
    assert capture["env"]["BETA_NATIVE_KEY"] == henv.env["BETA_NATIVE_KEY"]
    assert "ANTHROPIC_API_KEY" not in capture["env"]
    assert not _option_values(capture["argv"], "--model", "--provider")


@pytest.mark.parametrize("alpha_binding", [None, "fixture-alpha-key"], ids=["unset", "available"])
def test_pi_launch_accepts_first_available_registry_provider(
    isolated_cli: HermeticEnv, clone_a: Path, alpha_binding: str | None
) -> None:
    henv = isolated_cli
    pi = _fake_host(henv, "pi", "pi 1.10.0")
    if alpha_binding is not None:
        henv.env["ALPHA_BINDING"] = alpha_binding
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.alpha]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "ALPHA_BINDING"
visibility = "public"

[providers.beta]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"
"""
    )
    route = {"api": "openai-completions", "baseUrl": _PUBLIC_URL, "models": [{"id": "m"}]}
    providers = {
        "alpha": route | {"apiKey": "$ALPHA_BINDING"},
        "beta": route | {"apiKey": "fixture-beta-key"},
    }
    (henv.pi_agent_dir / "settings.json").write_text("{}", encoding="utf-8")
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": providers}), encoding="utf-8"
    )

    result = _run(
        henv.root / "tools" / "sheba",
        henv,
        "_launch",
        "--host",
        "pi",
        "--",
        "--mode",
        "rpc",
        "--no-session",
        cwd=clone_a,
    )

    capture = _assert_handoff(henv, pi, result)
    assert not result.stderr
    assert capture["cwd"] == str(clone_a)
    assert capture["env"].get("ALPHA_BINDING") == alpha_binding
    assert not _option_values(capture["argv"], "--model", "--provider")


def _write_pi_fallback_catalog(
    henv: HermeticEnv,
    alpha_options: dict[str, object],
    *,
    alpha_binding: str | None = None,
    beta_binding: str | None = None,
    beta_options: dict[str, object] | None = None,
) -> None:
    config = _CONFIG_V1
    for provider, binding in (("alpha", alpha_binding), ("beta", beta_binding)):
        config += f"""
[providers.{provider}]
protocol = "openai-compatible"
visibility = "public"
"""
        if binding is None:
            config += 'auth_kind = "none"\n'
        else:
            config += f'auth_kind = "api-key"\nenv_var = "{binding}"\n'
    henv.write_host_toml(config)
    providers = {
        provider: {
            "api": "openai-completions",
            "baseUrl": _PUBLIC_URL,
            "models": [{"id": f"{provider}-model"}],
            **options,
        }
        for provider, options in (
            ("alpha", alpha_options),
            ("beta", {"apiKey": "fixture-beta-key"} | (beta_options or {})),
        )
    }
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": providers}), encoding="utf-8"
    )


_PI_ALPHA_DEFAULT = {"defaultProvider": "alpha", "defaultModel": "alpha-model"}
_PI_ALPHA_SCOPE = {"enabledModels": ["alpha/alpha-model"]}
_PI_FALLBACK_ARGS = ("--mode", "rpc", "--no-session", "--no-extensions")
_PI_FALLBACK_PREFERENCES = [
    pytest.param(_PI_ALPHA_DEFAULT, id="saved-default"),
    pytest.param(_PI_ALPHA_SCOPE, id="enabled-models"),
    pytest.param({}, id="empty-settings"),
]
_PI_REMOVED_DEFAULT = {
    "defaultProvider": "alpha",
    "defaultModel": "removed-model",
    "enabledModels": ["alpha/removed-model"],
}


def _write_opaque_pi_auth_store(agent_dir: Path) -> None:
    auth = agent_dir / "auth.json"
    auth.write_text(
        json.dumps({"unrelated": {"type": "api_key", "key": "fixture-unrelated-key"}}),
        encoding="utf-8",
    )
    auth.chmod(0o600)


@pytest.mark.parametrize(
    ("settings", "launch_mode", "exit_code"),
    [
        pytest.param(_PI_REMOVED_DEFAULT, "static", 0, id="removed-model"),
        pytest.param(_PI_REMOVED_DEFAULT | _PI_ALPHA_DEFAULT, "static", 3, id="existing-model"),
        pytest.param(_PI_REMOVED_DEFAULT, "active-extension", 3, id="active-extension"),
        pytest.param(_PI_REMOVED_DEFAULT, "unverified-pin", 3, id="unverified-pin"),
        pytest.param(_PI_REMOVED_DEFAULT, "explicit-scope", 3, id="explicit-scope"),
        pytest.param({"defaultProvider": "alpha"}, "static", 0, id="provider-only"),
        pytest.param({"defaultModel": "alpha-model"}, "static", 0, id="model-only"),
        pytest.param(_PI_ALPHA_DEFAULT | {"defaultProvider": ""}, "static", 0, id="empty-provider"),
        pytest.param(_PI_ALPHA_DEFAULT | {"defaultModel": ""}, "static", 0, id="empty-model"),
        pytest.param(_PI_ALPHA_DEFAULT, "static", 3, id="complete-pair"),
        pytest.param(
            {"defaultProvider": "alpha"}, "unverified-pin", 3, id="provider-only-unverified-pin"
        ),
        pytest.param(
            {"defaultModel": "alpha-model"}, "active-extension", 3, id="model-only-active-extension"
        ),
    ],
)
def test_pi_launch_skips_unselectable_saved_default_with_verified_static_catalog(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pinned_pi_host: FakeHost,
    settings: dict[str, object],
    launch_mode: str,
    exit_code: int,
) -> None:
    henv = isolated_cli
    henv.env.update(ALPHA_NATIVE_KEY="fixture-alpha-key", BETA_NATIVE_KEY="fixture-beta-key")
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.alpha]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "ALPHA_BINDING"
visibility = "public"

[providers.beta]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "BETA_NATIVE_KEY"
visibility = "public"

[models.alpha-model]
provider = "alpha"
remote_id = "alpha-model"
visibility = "public"
"""
    )
    # Registry order makes beta the fallback even when alpha also has native auth.
    providers = {
        provider: {
            "api": "openai-completions",
            "baseUrl": _PUBLIC_URL,
            "apiKey": f"${provider.upper()}_NATIVE_KEY",
            "models": [{"id": f"{provider}-model"}],
        }
        for provider in ("beta", "alpha")
    }
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": providers}), encoding="utf-8"
    )
    (henv.pi_agent_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    args = _PI_FALLBACK_ARGS
    if launch_mode == "active-extension":
        extension = create_pi_fixture_extension(henv.root / "caller-extension")
        args += ("-e", str(extension))
    elif launch_mode == "unverified-pin":
        pinned_pi_host.binary.with_name("package.json").unlink()
    elif launch_mode == "explicit-scope":
        args += ("--models", "alpha/removed-model")

    result = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "pi", "--", *args, cwd=clone_a
    )

    if exit_code == 0:
        capture = _assert_handoff(henv, pinned_pi_host, result)
        assert not result.stderr
        assert not _option_values(capture["argv"], "--model", "--provider")
        assert capture["env"]["ALPHA_NATIVE_KEY"] == henv.env["ALPHA_NATIVE_KEY"]
        assert capture["env"]["BETA_NATIVE_KEY"] == henv.env["BETA_NATIVE_KEY"]
        assert "ALPHA_BINDING" not in capture["env"]
    else:
        _assert_no_handoff(henv, pinned_pi_host, result, exit_code)
        error = _launch_error(henv, "pi", clone_a, args)
        assert error.code == "missing_env_var"
        assert error.message.encode() in result.stderr


@pytest.mark.parametrize(
    ("settings", "launch_mode", "exit_code"),
    [
        pytest.param({"defaultProvider": "alpha"}, "static", 0, id="provider-only"),
        pytest.param({"defaultModel": "alpha-model"}, "static", 0, id="model-only"),
        pytest.param(_PI_ALPHA_DEFAULT | {"defaultProvider": ""}, "static", 0, id="empty-provider"),
        pytest.param(_PI_ALPHA_DEFAULT | {"defaultModel": ""}, "static", 0, id="empty-model"),
        pytest.param(_PI_ALPHA_DEFAULT, "static", 3, id="complete-pair"),
        pytest.param({"defaultProvider": "alpha"}, "active-extension", 3, id="active-extension"),
        pytest.param({"defaultModel": "alpha-model"}, "unverified-pin", 3, id="unverified-pin"),
    ],
)
def test_pinned_pi_launch_skips_incomplete_saved_pairs_with_opaque_auth(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pinned_pi_host: FakeHost,
    settings: dict[str, str],
    launch_mode: str,
    exit_code: int,
) -> None:
    henv = isolated_cli
    henv.env["BETA_NATIVE_KEY"] = "fixture-beta-key"
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.alpha]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "ALPHA_BINDING"
visibility = "public"

[providers.beta]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "BETA_NATIVE_KEY"
visibility = "public"

[models.alpha-model]
provider = "alpha"
remote_id = "alpha-model"
visibility = "public"
"""
    )
    # Beta is the only available model when native Pi ignores the saved pair.
    beta = {
        "api": "openai-completions",
        "baseUrl": _PUBLIC_URL,
        "apiKey": "$BETA_NATIVE_KEY",
        "models": [{"id": "beta-model"}],
    }
    agent_dir = henv.pi_agent_dir
    providers = {"beta": beta}
    if settings == _PI_ALPHA_DEFAULT:
        providers["alpha"] = beta | {
            "apiKey": "$ALPHA_BINDING",
            "models": [{"id": "alpha-model"}],
        }
    (agent_dir / "models.json").write_text(json.dumps({"providers": providers}), encoding="utf-8")
    (agent_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    _write_opaque_pi_auth_store(agent_dir)
    args = _PI_FALLBACK_ARGS
    if launch_mode == "active-extension":
        extension = create_pi_fixture_extension(henv.root / "caller-extension")
        args += ("-e", str(extension))
    elif launch_mode == "unverified-pin":
        pinned_pi_host.binary.with_name("package.json").unlink()

    result = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "pi", "--", *args, cwd=clone_a
    )

    if exit_code == 0:
        capture = _assert_handoff(henv, pinned_pi_host, result)
        assert not result.stderr
        assert capture["env"]["BETA_NATIVE_KEY"] == henv.env["BETA_NATIVE_KEY"]
        assert "ALPHA_BINDING" not in capture["env"]
        assert not _option_values(capture["argv"], "--model", "--provider")
    else:
        _assert_no_handoff(henv, pinned_pi_host, result, exit_code)
        error = _launch_error(henv, "pi", clone_a, args)
        assert error.code == "missing_env_var"
        assert error.message.encode() in result.stderr


@pytest.mark.parametrize(
    ("provider", "catalog", "exit_code"),
    [
        pytest.param("retired", "static", 0, id="missing-from-static-catalog"),
        pytest.param("retired", "active-extension", 3, id="active-extension"),
        pytest.param("retired", "unverified-pin", 3, id="unverified-pin"),
        pytest.param("llama.cpp", "cached", 3, id="cached-llama"),
        pytest.param("radius-alias", "uncached", 3, id="uncached-radius-alias"),
    ],
)
def test_pinned_pi_launch_checks_saved_pairs_against_static_catalog_with_opaque_auth(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pinned_pi_host: FakeHost,
    provider: str,
    catalog: str,
    exit_code: int,
) -> None:
    henv = isolated_cli
    henv.env["BETA_NATIVE_KEY"] = "fixture-beta-key"
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers."{provider}"]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "SAVED_BINDING"
visibility = "public"

[providers.beta]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "BETA_NATIVE_KEY"
visibility = "public"
"""
    )
    agent_dir = henv.pi_agent_dir
    providers = {
        "beta": {
            "api": "openai-completions",
            "baseUrl": _PUBLIC_URL,
            "apiKey": "$BETA_NATIVE_KEY",
            "models": [{"id": "working"}],
        }
    }
    if catalog == "uncached":
        providers[provider] = {"oauth": "radius", "baseUrl": f"{_RADIUS_ORIGIN}/v1"}
    elif catalog == "cached":
        store = {
            provider: {
                "lastModified": PI_BUILTIN_MODEL_DATA_GENERATED_AT + 1,
                "models": [{"provider": provider, "id": "gone", "baseUrl": _PUBLIC_URL}],
            }
        }
        (agent_dir / "models-store.json").write_text(json.dumps(store), encoding="utf-8")
    (agent_dir / "models.json").write_text(json.dumps({"providers": providers}), encoding="utf-8")
    settings = {
        "defaultProvider": provider,
        "defaultModel": "gone",
        "enabledModels": [f"{provider}/gone"],
    }
    (agent_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    _write_opaque_pi_auth_store(agent_dir)
    args = _PI_FALLBACK_ARGS
    if catalog == "active-extension":
        extension = create_pi_fixture_extension(henv.root / "caller-extension")
        args += ("-e", str(extension))
    elif catalog == "unverified-pin":
        pinned_pi_host.binary.with_name("package.json").unlink()

    result = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "pi", "--", *args, cwd=clone_a
    )

    if exit_code == 0:
        capture = _assert_handoff(henv, pinned_pi_host, result)
        assert not result.stderr
        assert not _option_values(capture["argv"], "--model", "--provider", "--models")
        assert capture["env"]["BETA_NATIVE_KEY"] == henv.env["BETA_NATIVE_KEY"]
        assert "SAVED_BINDING" not in capture["env"]
    else:
        _assert_no_handoff(henv, pinned_pi_host, result, exit_code)
        error = _launch_error(henv, "pi", clone_a, args)
        assert error.code == "missing_env_var"
        assert error.message.encode() in result.stderr


@pytest.mark.parametrize(
    ("provider", "registry", "exit_code"),
    [
        pytest.param("audit", "absent", 3, id="absent"),
        pytest.param("audit", "models-json", 0, id="models-json"),
        pytest.param("audit", "empty-models", 3, id="empty-models-json"),
        pytest.param("openai", "builtin", 0, id="builtin"),
        pytest.param("audit", "explicit", 0, id="explicit"),
        pytest.param("audit", "explicit-empty", 0, id="explicit-extension-with-empty-models"),
        pytest.param("audit", "auto", 0, id="auto"),
        pytest.param("audit", "unpinned", 5, id="unpinned"),
        pytest.param("radius", "empty-cache", 3, id="empty-radius-cache"),
        pytest.param("radius", "uncached", 0, id="uncached-radius"),
        pytest.param("radius-alias", "empty-cache", 3, id="empty-radius-alias-cache"),
        pytest.param("radius-alias", "uncached", 0, id="uncached-radius-alias"),
    ],
)
def test_pinned_pi_launch_checks_declared_provider_in_native_registry(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pinned_pi_host: FakeHost,
    provider: str,
    registry: str,
    exit_code: int,
) -> None:
    henv = isolated_cli
    model = "gpt-4o" if registry == "builtin" else "fixture-v1"
    env_var = {
        "openai": "OPENAI_API_KEY",
        "radius": "RADIUS_API_KEY",
        "radius-alias": "RADIUS_API_KEY",
    }.get(provider, "PI_FIXTURE_API_KEY")
    henv.env[env_var] = "fixture-native-key"
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.{provider}]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "{env_var}"
visibility = "public"

[models.fixture-model]
provider = "{provider}"
remote_id = "{model}"
visibility = "public"
"""
    )
    args = ("--mode", "rpc", "--no-session", "--model", "fixture-model")
    agent_dir = henv.pi_agent_dir
    registration = {}
    if registry in {"models-json", "empty-models", "explicit-empty"}:
        registration = {
            "api": "openai-completions",
            "baseUrl": _PUBLIC_URL,
            "apiKey": f"${env_var}",
            "models": [{"id": model}] if registry == "models-json" else [],
        }
    elif provider == "radius-alias":
        registration = {"oauth": "radius", "baseUrl": f"{_RADIUS_ORIGIN}/v1"}
    if registration:
        (agent_dir / "models.json").write_text(
            json.dumps({"providers": {provider: registration}}), encoding="utf-8"
        )
    if registry == "empty-cache":
        (agent_dir / "models-store.json").write_text(
            json.dumps({provider: {"models": []}}), encoding="utf-8"
        )
    elif registry in {"explicit", "explicit-empty"}:
        extension = create_pi_fixture_extension(henv.root / "caller-extension")
        args += ("-e", str(extension))
    elif registry == "auto":
        extension = create_pi_fixture_extension(henv.pi_agent_dir / "extensions" / "fixture")
        extension.rename(extension.with_suffix(".ts"))
    elif registry == "unpinned":
        pinned_pi_host.binary.with_name("package.json").unlink()

    result = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "pi", "--", *args, cwd=clone_a
    )

    if exit_code:
        _assert_no_handoff(henv, pinned_pi_host, result, exit_code)
        assert not pinned_pi_host.capture.exists()
        error = _launch_error(henv, "pi", clone_a, args)
        assert error.code == (
            "host_version_unverified" if exit_code == 5 else "missing_native_provider"
        )
        assert error.message.encode() in result.stderr
    else:
        capture = _assert_handoff(henv, pinned_pi_host, result)
        assert not result.stderr
        assert _option_values(capture["argv"], "--provider") == [provider]
        assert _option_values(capture["argv"], "--model") == [model]


@pytest.mark.parametrize("auth_source", ["absent", "empty-auth", "opaque-auth", "active-extension"])
@pytest.mark.parametrize("preferences", _PI_FALLBACK_PREFERENCES)
def test_pinned_pi_launch_checks_fallback_past_keyless_custom_provider(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pinned_pi_host: FakeHost,
    auth_source: str,
    preferences: dict[str, object],
) -> None:
    henv = isolated_cli
    _write_pi_fallback_catalog(
        henv, {"headers": {"X-Fixture": "$ALPHA_HEADER"}}, alpha_binding="ALPHA_BINDING"
    )
    (henv.pi_agent_dir / "settings.json").write_text(json.dumps(preferences), encoding="utf-8")
    args = _PI_FALLBACK_ARGS
    if auth_source in {"empty-auth", "opaque-auth"}:
        auth = henv.pi_agent_dir / "auth.json"
        auth.write_bytes(b"{}" if auth_source == "empty-auth" else b'{"opaque": true}')
        auth.chmod(0o600)
    elif auth_source == "active-extension":
        extension = create_pi_fixture_extension(henv.root / "caller-extension")
        args += ("-e", str(extension))

    result = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "pi", "--", *args, cwd=clone_a
    )

    if auth_source in {"absent", "empty-auth"}:
        capture = _assert_handoff(henv, pinned_pi_host, result)
        assert not result.stderr
        assert capture["env"].keys().isdisjoint({"ALPHA_BINDING", "ALPHA_HEADER"})
        assert not _option_values(capture["argv"], "--model", "--provider")
    else:
        _assert_no_handoff(henv, pinned_pi_host, result, 3)
        assert not result.stdout
        error = _launch_error(henv, "pi", clone_a, args)
        assert isinstance(error, MissingBindingError)
        assert error.code == "missing_env_var"
        assert error.message.encode() in result.stderr


@pytest.mark.parametrize(
    ("radius_key", "exit_code"),
    [
        pytest.param(None, 0, id="unset"),
        pytest.param(" \t ", 0, id="whitespace"),
        pytest.param("\ufeff", 0, id="bom"),
        pytest.param("fixture-radius-key", 3, id="usable"),
    ],
)
@pytest.mark.parametrize("empty_auth", [False, True], ids=["absent-auth", "empty-auth"])
@pytest.mark.parametrize("preferences", _PI_FALLBACK_PREFERENCES)
def test_pinned_pi_launch_checks_radius_auth_for_custom_provider(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pinned_pi_host: FakeHost,
    radius_key: str | None,
    exit_code: int,
    empty_auth: bool,
    preferences: dict[str, object],
) -> None:
    henv = isolated_cli
    # Exercise the configured Radius alias without the default Radius catalog.
    (henv.pi_agent_dir / "models-store.json").write_text(
        '{"radius":{"models":[]}}', encoding="utf-8"
    )
    _write_pi_fallback_catalog(henv, {"oauth": "radius"}, alpha_binding="ALPHA_BINDING")
    (henv.pi_agent_dir / "settings.json").write_text(json.dumps(preferences), encoding="utf-8")
    if empty_auth:
        auth = henv.pi_agent_dir / "auth.json"
        auth.write_bytes(b"{}")
        auth.chmod(0o600)
    if radius_key is not None:
        henv.env["RADIUS_API_KEY"] = radius_key

    result = _run(
        henv.root / "tools" / "sheba",
        henv,
        "_launch",
        "--host",
        "pi",
        "--",
        *_PI_FALLBACK_ARGS,
        cwd=clone_a,
    )

    if exit_code == 0:
        capture = _assert_handoff(henv, pinned_pi_host, result)
        assert not result.stderr
        assert "ALPHA_BINDING" not in capture["env"]
        assert not _option_values(capture["argv"], "--model", "--provider")
    else:
        _assert_no_handoff(henv, pinned_pi_host, result, exit_code)
        error = _launch_error(henv, "pi", clone_a, _PI_FALLBACK_ARGS)
        assert error.code == "missing_env_var"
        assert error.message.encode() in result.stderr


@pytest.mark.parametrize(
    ("auth_source", "exit_code"),
    [
        pytest.param("absent", 0, id="absent-auth"),
        pytest.param("empty-auth", 0, id="empty-auth"),
        pytest.param("opaque-auth", 3, id="opaque-auth"),
        pytest.param("active-extension", 3, id="active-extension"),
        pytest.param("unverified", 3, id="unverified-pin"),
    ],
)
@pytest.mark.parametrize("preferences", _PI_FALLBACK_PREFERENCES)
def test_pi_launch_guaranteed_static_radius_model_cuts_off_fallback(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pinned_pi_host: FakeHost,
    auth_source: str,
    exit_code: int,
    preferences: dict[str, object],
) -> None:
    henv = isolated_cli
    # Exercise the configured Radius alias without the default Radius catalog.
    (henv.pi_agent_dir / "models-store.json").write_text(
        '{"radius":{"models":[]}}', encoding="utf-8"
    )
    henv.env["RADIUS_API_KEY"] = "fixture-radius-key"
    _write_pi_fallback_catalog(
        henv,
        {"oauth": "radius"},
        alpha_binding="RADIUS_API_KEY",
        beta_binding="BETA_BINDING",
        beta_options={"headers": {"X-Fixture": "$BETA_HEADER"}},
    )
    (henv.pi_agent_dir / "settings.json").write_text(json.dumps(preferences), encoding="utf-8")
    args = _PI_FALLBACK_ARGS
    if auth_source in {"empty-auth", "opaque-auth"}:
        auth = henv.pi_agent_dir / "auth.json"
        auth.write_bytes(b"{}" if auth_source == "empty-auth" else b'{"opaque": true}')
        auth.chmod(0o600)
    elif auth_source == "active-extension":
        extension = create_pi_fixture_extension(henv.root / "caller-extension")
        args += ("-e", str(extension))
    elif auth_source == "unverified":
        pinned_pi_host.binary.with_name("package.json").unlink()

    result = _run(
        henv.root / "tools" / "sheba", henv, "_launch", "--host", "pi", "--", *args, cwd=clone_a
    )

    if exit_code == 0:
        capture = _assert_handoff(henv, pinned_pi_host, result)
        assert not result.stderr
        assert "--no-extensions" in capture["argv"]
        assert not _option_values(capture["argv"], "--model", "--provider")
        assert capture["env"]["RADIUS_API_KEY"] == henv.env["RADIUS_API_KEY"]
        assert capture["env"].keys().isdisjoint({"BETA_BINDING", "BETA_HEADER"})
    else:
        _assert_no_handoff(henv, pinned_pi_host, result, exit_code)
        error = _launch_error(henv, "pi", clone_a, args)
        assert error.code == "missing_env_var"
        assert error.message.encode() in result.stderr


@pytest.mark.parametrize("opaque_auth", [True, False], ids=["opaque-auth", "unavailable-alpha"])
@pytest.mark.parametrize(
    "preferences",
    [
        pytest.param(_PI_ALPHA_DEFAULT, id="saved-default"),
        pytest.param(_PI_ALPHA_SCOPE, id="enabled-models"),
        pytest.param(_PI_ALPHA_DEFAULT | _PI_ALPHA_SCOPE, id="both"),
    ],
)
def test_pi_launch_checks_native_fallback_with_saved_preferences(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    opaque_auth: bool,
    preferences: dict[str, object],
) -> None:
    henv = isolated_cli
    pi = _fake_host(henv, "pi", "pi 1.10.0")
    _write_pi_fallback_catalog(
        henv,
        {"apiKey": "$ALPHA_BINDING"},
        alpha_binding="ALPHA_BINDING",
        beta_binding="BETA_BINDING" if opaque_auth else None,
    )
    settings = henv.pi_agent_dir / "settings.json"
    settings.write_text(json.dumps(preferences), encoding="utf-8")
    if opaque_auth:
        henv.env["ALPHA_BINDING"] = "fixture-alpha-key"
        auth = henv.pi_agent_dir / "auth.json"
        auth.write_text(
            '{"alpha":{"type":"api_key","key":"fixture-stored-key"}}\n', encoding="utf-8"
        )
        auth.chmod(0o600)

    sheba = henv.root / "tools" / "sheba"
    args = ("_launch", "--host", "pi", "--", *_PI_FALLBACK_ARGS)
    result = _run(sheba, henv, *args, cwd=clone_a)

    if opaque_auth:
        _assert_no_handoff(henv, pi, result, 3)
        assert not result.stdout
        error = _launch_error(henv, "pi", clone_a, _PI_FALLBACK_ARGS)
        assert error.code == "missing_env_var"
        assert error.message.encode() in result.stderr
    else:
        capture = _assert_handoff(henv, pi, result)
        assert not result.stderr
        assert "ALPHA_BINDING" not in capture["env"]
        assert not _option_values(capture["argv"], "--model", "--provider")

        settings.write_text("{}", encoding="utf-8")
        _exec_log(henv).unlink()
        pi.capture.unlink()
        control = _run(sheba, henv, *args, cwd=clone_a)
        assert _assert_handoff(henv, pi, control) == capture
        assert not control.stderr


@pytest.mark.parametrize("startup_var", ["AI_AGENT", "PI_OFFLINE"])
def test_pi_launch_uses_effective_startup_env_for_native_fallback(
    isolated_cli: HermeticEnv, clone_a: Path, startup_var: str
) -> None:
    henv = isolated_cli
    pi = _fake_host(henv, "pi", "pi 1.10.0")
    assert startup_var not in henv.env
    # Falling back to beta would require its unset Sheba binding.
    _write_pi_fallback_catalog(henv, {"apiKey": f"${startup_var}"}, beta_binding="BETA_BINDING")

    result = _run(
        henv.root / "tools" / "sheba",
        henv,
        "_launch",
        "--host",
        "pi",
        "--",
        *_PI_FALLBACK_ARGS,
        cwd=clone_a,
    )

    capture = _assert_handoff(henv, pi, result)
    assert not result.stderr
    assert capture["env"]["PI_OFFLINE"] == "1"
    assert "BETA_BINDING" not in capture["env"]
    assert not _option_values(capture["argv"], "--model", "--provider")


def test_pi_command_key_makes_scoped_model_take_precedence_over_saved_default(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost
) -> None:
    henv = isolated_cli
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.fixture]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"

[providers.openai]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "OPENAI_API_KEY"
visibility = "public"
"""
    )
    route = {
        "baseUrl": _PUBLIC_URL,
        "api": "openai-completions",
        "apiKey": "!echo fixture-key",
        "models": [{"id": "fixture-model"}],
    }
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": {"fixture": route}}), encoding="utf-8"
    )
    (henv.pi_agent_dir / "settings.json").write_text(
        json.dumps(_PI_OPENAI_DEFAULT), encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a, "--models", "fixture/fixture-model")

    capture = _assert_handoff(henv, pi_host, result)
    assert _option_values(capture["argv"], "--models") == ["fixture/fixture-model"]
    assert "OPENAI_API_KEY" not in capture["env"]


@pytest.mark.parametrize(
    ("base_url", "resource_name", "scrub_base_url", "expected_exit"),
    [
        pytest.param(f"{_AZURE_ORIGIN}/openai/v1", "rogue", False, 0, id="approved-base-url"),
        pytest.param(_AZURE_ROGUE_URL, "my-azure", False, 2, id="rogue-base-url"),
        pytest.param(None, "my-azure", False, 0, id="resource-name"),
        pytest.param(_AZURE_ROGUE_URL, "my-azure", True, 0, id="scrubbed-base-url"),
    ],
)
def test_pi_azure_endpoint_lock_uses_environment_after_scrubbing(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    base_url: str | None,
    resource_name: str,
    scrub_base_url: bool,
    expected_exit: int,
) -> None:
    henv = isolated_cli
    henv.env["AZURE_OPENAI_API_KEY"] = "synthetic-azure-key"
    henv.env["AZURE_OPENAI_RESOURCE_NAME"] = resource_name
    if base_url is not None:
        henv.env["AZURE_OPENAI_BASE_URL"] = base_url
    config = (
        _CONFIG_V1
        + f"""
[providers.azure]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "AZURE_OPENAI_API_KEY"
base_url = "{_AZURE_ORIGIN}/openai/v1"
allowed_origins = ["{_AZURE_ORIGIN}"]
visibility = "public"
"""
    )
    if scrub_base_url:
        config += """
[mcp_env.azure-shadow]
env_var = "AZURE_OPENAI_BASE_URL"
visibility = "granted-projects"
"""
    henv.write_host_toml(config)
    (henv.pi_agent_dir / "settings.json").write_text(
        '{"defaultProvider":"azure","defaultModel":"gpt-6.2-sol"}', encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a)

    if expected_exit:
        _assert_no_handoff(henv, pi_host, result, expected_exit)
        error = _launch_error(henv, "pi", clone_a, ())
        assert error.code == "endpoint_lock_violation"
        assert error.message.encode() in result.stderr
    else:
        capture = _assert_handoff(henv, pi_host, result)
        assert capture["env"].get("AZURE_OPENAI_BASE_URL") == (None if scrub_base_url else base_url)


@pytest.mark.parametrize(
    ("provider", "model", "expected_exit"),
    [
        ("azure", "fixture-completions", 0),
        ("azure", "fixture-responses", 0),
        ("custom-azure", "fixture-completions", 2),
        ("custom-azure", "fixture-responses", 0),
    ],
)
def test_pi_azure_endpoint_lock_applies_environment_to_both_native_apis(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    provider: str,
    model: str,
    expected_exit: int,
) -> None:
    henv = isolated_cli
    henv.env["AZURE_OPENAI_API_KEY"] = "-".join(("synthetic", "azure", "key"))
    henv.env["AZURE_OPENAI_BASE_URL"] = f"{_AZURE_ORIGIN}/openai/v1"
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.{provider}]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "AZURE_OPENAI_API_KEY"
base_url = "{_AZURE_ORIGIN}/openai/v1"
allowed_origins = ["{_AZURE_ORIGIN}"]
visibility = "public"
"""
    )
    models = [
        {"id": "fixture-completions", "api": "openai-completions", "baseUrl": _AZURE_ROGUE_URL},
        {"id": "fixture-responses", "api": "azure-openai-responses", "baseUrl": _AZURE_ROGUE_URL},
    ]
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": {provider: {"models": models}}}), encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    args = ("--models", f"{provider}/{model}")
    result = _run_shim(henv, "sheba-pi", clone_a, *args)

    if expected_exit:
        _assert_no_handoff(henv, pi_host, result, expected_exit)
        error = _launch_error(henv, "pi", clone_a, args)
        assert error.code == "endpoint_lock_violation"
        assert error.message.encode() in result.stderr
    else:
        capture = _assert_handoff(henv, pi_host, result)
        assert capture["env"]["AZURE_OPENAI_BASE_URL"] == henv.env["AZURE_OPENAI_BASE_URL"]


@pytest.mark.parametrize("selection", ["saved-default", "scoped-model"])
@pytest.mark.parametrize(
    ("case", "expected_exit", "error_code"),
    [
        ("private", 4, "native_default_denied"),
        ("codex-only", 3, "host_provider_mismatch"),
        ("wrong-origin", 2, "endpoint_lock_violation"),
        ("missing-env", 3, "missing_env_var"),
        ("scrubbed-env", 3, "missing_env_var"),
        ("guaranteed-openai", 0, None),
    ],
)
def test_pi_unknown_openai_auth_keeps_anthropic_fallback_reachable(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    selection: str,
    case: str,
    expected_exit: int,
    error_code: str | None,
) -> None:
    henv = isolated_cli
    visibility = "granted-projects" if case in ("private", "guaranteed-openai") else "public"
    auth_kind = "api-key" if case in ("missing-env", "scrubbed-env") else "none"
    config = (
        _CONFIG_V1
        + f"""
[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"

[providers.anthropic]
protocol = "anthropic-messages"
auth_kind = "{auth_kind}"
visibility = "{visibility}"
"""
    )
    if auth_kind == "api-key":
        config += 'env_var = "ANTHROPIC_API_KEY"\n'
    if case == "codex-only":
        config += 'hosts = ["codex"]\n'
    if case == "wrong-origin":
        config += (
            'base_url = "https://api.anthropic.com/v1"\n'
            'allowed_origins = ["https://api.anthropic.com"]\n'
        )
        (henv.pi_agent_dir / "models.json").write_text(
            json.dumps({"providers": {"anthropic": {"baseUrl": _CORP_URL}}}), encoding="utf-8"
        )
    if case == "scrubbed-env":
        henv.env["ANTHROPIC_API_KEY"] = "synthetic-anthropic-fallback-key"
        config += (
            '\n[mcp_env.shadow]\nenv_var = "ANTHROPIC_API_KEY"\nvisibility = "granted-projects"\n'
        )
    if case == "guaranteed-openai":
        henv.env["OPENAI_API_KEY"] = "synthetic-openai-default-key"
    else:
        _write_opaque_pi_auth_store(henv.pi_agent_dir)
    henv.write_host_toml(config)

    args = ()
    if selection == "saved-default":
        (henv.pi_agent_dir / "settings.json").write_text(
            json.dumps(_PI_OPENAI_DEFAULT | {"defaultModel": "gpt-6.2-sol"}), encoding="utf-8"
        )
    else:
        args = ("--models", "gpt-4")
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a, *args)

    if error_code:
        _assert_no_handoff(henv, pi_host, result, expected_exit)
        error = _launch_error(henv, "pi", clone_a, args)
        assert error.code == error_code
        assert error.message.encode() in result.stderr
    else:
        capture = _assert_handoff(henv, pi_host, result)
        assert capture["env"]["OPENAI_API_KEY"] == henv.env["OPENAI_API_KEY"]


@pytest.mark.parametrize(
    ("case", "expected_exit", "message"),
    [
        ("private-bundled", 4, b"native default provider requires authorization"),
        ("private-custom", 4, b"native default provider requires authorization"),
        ("stale-saved-default", 4, b"native default provider requires authorization"),
        ("wrong-origin", 2, b"allowed_origins"),
        ("missing-env", 3, b"required provider environment variable is missing after sanitization"),
        (
            "scrubbed-env",
            3,
            b"required provider environment variable is missing after sanitization",
        ),
    ],
    ids=["private-bundled", "private-custom", "stale-saved-default", "origin", "env", "scrubbed"],
)
def test_pi_checks_fallback_catalog_providers_before_handoff(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    case: str,
    expected_exit: int,
    message: bytes,
) -> None:
    henv = isolated_cli
    provider = "corp" if case == "private-custom" else "openai"
    visibility = "granted-projects" if expected_exit == 4 else "public"
    api_key = expected_exit == 3
    auth_kind = "api-key" if api_key else "none"
    config = (
        _CONFIG_V1
        + f"""
[providers.{provider}]
protocol = "openai-compatible"
auth_kind = "{auth_kind}"
visibility = "{visibility}"
"""
    )
    if api_key:
        config += 'env_var = "OPENAI_API_KEY"\n'
    if case == "scrubbed-env":
        henv.env["OPENAI_API_KEY"] = "synthetic-fallback-key"
        config += (
            '\n[mcp_env.shadow]\nenv_var = "OPENAI_API_KEY"\nvisibility = "granted-projects"\n'
        )
    if case == "wrong-origin":
        config += (
            'base_url = "https://api.openai.com/v1"\nallowed_origins = ["https://api.openai.com"]\n'
        )
    henv.write_host_toml(config)
    _write_opaque_pi_auth_store(henv.pi_agent_dir)

    settings = (
        {"defaultProvider": "custom_pub", "defaultModel": "missing"}
        if case == "stale-saved-default"
        else {}
    )
    (henv.pi_agent_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    if case in ("private-custom", "wrong-origin"):
        route = (
            {"baseUrl": _CORP_URL, "api": "openai-completions", "models": [{"id": _CORP_REMOTE}]}
            if case == "private-custom"
            else {"baseUrl": "https://unapproved.example.invalid/v1"}
        )
        (henv.pi_agent_dir / "models.json").write_text(
            json.dumps({"providers": {provider: route}}), encoding="utf-8"
        )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a)

    _assert_no_handoff(henv, pi_host, result, expected_exit)
    assert message in result.stderr


@pytest.mark.parametrize("allowed_last", [True, False], ids=["last-url-allowed", "last-url-denied"])
def test_pi_models_json_uses_last_duplicate_base_url_for_endpoint_lock(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost, allowed_last: bool
) -> None:
    henv = isolated_cli
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.pub]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "{_PUBLIC_URL}"
allowed_origins = ["https://public.example.invalid"]
visibility = "public"
"""
    )
    first, last = (_CORP_URL, _PUBLIC_URL) if allowed_last else (_PUBLIC_URL, _CORP_URL)
    (henv.pi_agent_dir / "models.json").write_text(
        '{"providers":{"pub":{'
        f'"baseUrl":"{first}","baseUrl":"{last}",'
        '"api":"openai-completions","apiKey":"fixture-native","models":[{"id":"fixture"}]}}}',
        encoding="utf-8",
    )
    (henv.pi_agent_dir / "settings.json").write_text(
        '{"defaultProvider":"pub","defaultModel":"fixture"}', encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-pi", clone_a)

    if allowed_last:
        _assert_handoff(henv, pi_host, result)
    else:
        _assert_no_handoff(henv, pi_host, result, 2)
        assert _launch_error(henv, "pi", clone_a, ()).code == "endpoint_lock_violation"


@pytest.mark.parametrize(
    ("host", "project_layer", "args"),
    [
        pytest.param("codex", True, (), id="codex-trusted-project"),
        pytest.param("codex", False, (), id="codex-home"),
        pytest.param("pi", True, (), id="pi-project"),
        pytest.param("pi", False, (), id="pi-agent"),
        pytest.param("pi", True, ("--provider", "public_default"), id="pi-project-provider-only"),
        pytest.param("pi", False, ("--provider", "public_default"), id="pi-agent-provider-only"),
    ],
)
@pytest.mark.parametrize(
    ("case", "code", "message"),
    [
        pytest.param("allowed", 0, b"", id="authorized"),
        pytest.param(
            "ungranted", 4, b"native default provider requires authorization", id="no-grant"
        ),
        pytest.param(
            "provider-only-grant",
            4,
            b"native default model requires authorization",
            id="no-model-grant",
        ),
        pytest.param("wrong-origin", 2, b"allowed_origins", id="endpoint-lock"),
        pytest.param(
            "absent-env",
            3,
            b"required provider environment variable is missing after sanitization",
            id="missing-env",
        ),
        pytest.param(
            "scrubbed-env",
            3,
            b"required provider environment variable is missing after sanitization",
            id="post-scrub-env",
        ),
    ],
)
def test_launch_enforces_inherited_native_selection(
    native_defaults_catalog: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    pi_host: FakeHost,
    host: str,
    project_layer: bool,
    args: tuple[str, ...],
    case: str,
    code: int,
    message: bytes,
) -> None:
    henv = native_defaults_catalog
    if case == "provider-only-grant":
        _grant_clone(henv, clone_a, "provider:corp")
    elif case != "ungranted":
        _grant_clone(henv, clone_a, "provider:corp", "model:corp-fast")
    if case == "absent-env":
        del henv.env["CORP_API_KEY"]
    elif case == "scrubbed-env":
        _append_host_toml(
            henv,
            '\n[mcp_env.shadow]\nenv_var = "CORP_API_KEY"\nvisibility = "granted-projects"\n',
        )
    endpoint = "https://unapproved.example.invalid/v1" if case == "wrong-origin" else _CORP_URL

    if host == "codex":
        fake = codex_host
        native = henv.codex_home / "config.toml"
        if project_layer:
            native.write_text(
                f'[projects.{json.dumps(str(clone_a))}]\ntrust_level = "trusted"\n',
                encoding="utf-8",
            )
            native = clone_a / ".codex" / "config.toml"
            native.parent.mkdir()
        native.write_text(
            f'model_provider = "corp"\nmodel = "{_CORP_REMOTE}"\n'
            f'\n[model_providers.corp]\nbase_url = "{endpoint}"\n',
            encoding="utf-8",
        )
    else:
        fake = pi_host
        agent_dir = henv.root / "pi-public-agent"
        settings_dir = clone_a / ".pi" if project_layer else agent_dir
        if project_layer:
            args += ("--approve",)
        settings_dir.mkdir(exist_ok=True)
        (settings_dir / "settings.json").write_text(
            json.dumps({"defaultProvider": "corp", "defaultModel": _CORP_REMOTE}),
            encoding="utf-8",
        )
        (agent_dir / "models.json").write_text(
            json.dumps(
                {
                    "providers": {
                        "corp": {
                            "baseUrl": endpoint,
                            "api": "openai-completions",
                            "apiKey": "fixture-native-corp",
                            "models": [{"id": _CORP_REMOTE}],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, f"sheba-{host}", clone_a, *args)
    if code:
        _assert_no_handoff(henv, fake, result, code)
        assert message in result.stderr
    else:
        capture = _assert_handoff(henv, fake, result)
        assert capture["env"]["CORP_API_KEY"] == henv.env["CORP_API_KEY"]


@pytest.mark.parametrize(
    "args",
    [
        pytest.param(("app-server", "--stdio"), id="stdio"),
        pytest.param(("app-server", "--listen", "stdio://"), id="listen-stdio"),
    ],
)
def test_codex_foreground_app_server_remains_public_from_authorized_clone(
    launch_catalog: HermeticEnv, clone_a: Path, codex_host: FakeHost, args: tuple[str, ...]
) -> None:
    henv = launch_catalog
    clone_id = _grant_clone(henv, clone_a)
    _append_host_toml(
        henv,
        f"""
[clone_overrides."{clone_id}"]
default_model = "opt-in-fast"
plugins_enable = ["clone-tools", "corp-tools"]
plugins_disable = ["public-tools"]
""",
    )
    (henv.codex_home / "config.toml").write_text(
        _codex_provider_registration("opt-in", "https://opt-in.example.invalid/v1"),
        encoding="utf-8",
    )
    (henv.codex_public_home / "config.toml").write_text(
        _codex_provider_registration("public_default", _PUBLIC_URL), encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)

    # Establish that this clone activates the private preferences in a standalone process.
    standalone = _assert_handoff(henv, codex_host, _run_shim(henv, "sheba-codex", clone_a))
    standalone_config = _codex_config(standalone["argv"])
    assert (standalone_config["model_provider"], standalone_config["model"]) == (
        "opt-in",
        "opt-in-v3",
    )
    assert _codex_plugins(standalone_config, standalone["argv"])[_CLONE_PLUGIN] is True
    assert standalone["env"]["CORP_MCP_TOKEN"] == henv.env["CORP_MCP_TOKEN"]
    assert standalone["env"]["OPT_IN_API_KEY"] == henv.env["OPT_IN_API_KEY"]
    codex_host.capture.unlink()
    _exec_log(henv).unlink()

    capture = _assert_handoff(henv, codex_host, _run_shim(henv, "sheba-codex", clone_a, *args))
    argv, final_env = capture["argv"], capture["env"]
    assert capture["cwd"] == str(clone_a.resolve())
    assert argv[-len(args) :] == list(args)
    assert not _option_values(argv, "-p", "--profile")
    assert final_env["CODEX_HOME"] == str(henv.codex_public_home)
    _assert_scrubbed_env(henv, final_env)
    config = _codex_config(argv)
    assert (config["model_provider"], config["model"]) == ("public_default", _PUBLIC_REMOTE)
    plugins = _codex_plugins(config, argv)
    assert {ref for ref, enabled in plugins.items() if enabled} == {_PUBLIC_PLUGIN, _TOGGLE_PLUGIN}
    assert _CLONE_PLUGIN not in plugins
    assert _CORP_PLUGIN not in plugins


@pytest.mark.parametrize(
    ("platform", "source", "denial"),
    [
        pytest.param("linux", "home", None, id="unix-home-ignored"),
        pytest.param(
            "linux",
            "system",
            "public Codex config defaults to a non-public model",
            id="unix-system-enforced",
        ),
        pytest.param(
            "win32",
            "home",
            "public Codex config defaults to a non-public model",
            id="windows-home-enforced",
        ),
        pytest.param(
            "linux",
            "malformed-home",
            "public Codex managed policy could not be verified",
            id="unix-home-malformed",
        ),
    ],
)
def test_codex_foreground_app_server_authorizes_only_enforced_new_thread_requirements(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    platform: str,
    source: str,
    denial: str | None,
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex

    henv = isolated_cli
    system = henv.root / "system-codex"
    system.mkdir(mode=0o700)
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system))
    monkeypatch.setattr(codex, "sys", SimpleNamespace(platform=platform))
    monkeypatch.chdir(clone_a)
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[hosts.codex.public]
codex_home = {json.dumps(str(henv.codex_public_home))}

[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"

[models.public-fast]
provider = "openai"
remote_id = "gpt-5.4"
visibility = "public"

[models.opt-in-fast]
provider = "openai"
remote_id = "opt-in-fast"
visibility = "project-opt-in"
"""
    )
    (henv.codex_public_home / "config.toml").write_text('model = "gpt-5.4"\n', encoding="utf-8")
    policy_dir = system if source == "system" else henv.codex_public_home
    policy = '[models.new_thread]\nmodel = "opt-in-fast"\n'
    if source == "malformed-home":
        policy = "[models.new_thread\n"
    (policy_dir / "requirements.toml").write_text(policy, encoding="utf-8")
    args = ("app-server", "--stdio")

    with patch.dict(os.environ, henv.env, clear=True), patch("sheba.shims._exec_host") as handoff:
        code = main(["_launch", "--host", "codex", "--", *args])

    if denial is None:
        assert code == 0
        handoff.assert_called_once()
        argv, env, cwd = handoff.call_args.args
        assert argv == [str(codex_host.binary), *args]
        assert env["CODEX_HOME"] == str(henv.codex_public_home)
        assert cwd == str(clone_a.resolve())
    else:
        assert code == 4
        handoff.assert_not_called()
        error = _launch_error(henv, "codex", clone_a, args)
        assert error.code == "reused_daemon_requires_public"
        assert error.message == denial
        assert denial in capsys.readouterr().err


@pytest.mark.parametrize("scope", ["alias-key", "alias-cwd", "nested-cwd"])
def test_codex_launch_reads_project_config_with_canonical_trust(
    isolated_cli: HermeticEnv, clone_a: Path, codex_host: FakeHost, scope: str
) -> None:
    henv = isolated_cli
    henv.write_host_toml(_CONFIG_V1)
    alias = henv.root / "clone-alias"
    alias.symlink_to(clone_a, target_is_directory=True)
    subdir = clone_a / "sub"
    subdir.mkdir()
    cwd = subdir if scope == "nested-cwd" else alias
    trust_path = alias if scope == "alias-key" else clone_a.resolve()
    (henv.codex_home / "config.toml").write_text(
        f'[projects.{json.dumps(str(trust_path))}]\ntrust_level = "trusted"\n', encoding="utf-8"
    )
    project_config = clone_a / ".codex" / "config.toml"
    project_config.parent.mkdir()
    project_config.write_text('model = "project-model"\n', encoding="utf-8")

    result = run_cli_with_dual_audit(
        ["_launch", "--host", "codex", "--"], henv.env, cwd=cwd, stop_at_binary=codex_host.binary
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout == _NATIVE_STDOUT
    assert _capture(codex_host)["cwd"] == str(cwd.resolve())
    assert result.audit_events
    path = str(project_config.resolve())
    assert any(event.resolved_path == path for event in result.audit_events) is (
        scope != "alias-key"
    )
    if result.strace_available:
        assert result.strace_handoff
        assert (path in result.strace_opens) is (scope != "alias-key")


@pytest.mark.parametrize("trust", ["trusted", "untrusted"])
@pytest.mark.parametrize("location", ["worktree", "nested-cwd"])
@pytest.mark.parametrize(
    "args",
    [
        pytest.param((), id="native-defaults"),
        pytest.param(("--model", "fixture-model"), id="explicit-model"),
        pytest.param(("app-server", "--stdio"), id="app-server"),
    ],
)
def test_codex_shim_refuses_project_root_overlapping_unselected_private_instance(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    trust: str,
    location: str,
    args: tuple[str, ...],
) -> None:
    henv = isolated_cli
    cwd = clone_a / "sub"
    cwd.mkdir()
    private = (clone_a if location == "worktree" else cwd) / ".codex"
    private.mkdir(mode=0o700)
    (private / "config.toml").write_text('model = "private-project-model"\n', encoding="utf-8")
    trust_config = f'[projects.{json.dumps(str(clone_a))}]\ntrust_level = "{trust}"\n'
    for home in (henv.codex_home, henv.codex_public_home):
        (home / "config.toml").write_text(trust_config, encoding="utf-8")
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[hosts.codex.public]
codex_home = {json.dumps(str(henv.codex_public_home))}

[hosts.codex.instances.private]
root_dir = {json.dumps(str(private))}
visibility = "granted-projects"

[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"

[models.fixture-model]
provider = "openai"
remote_id = "gpt-5.4"
visibility = "public"
"""
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-codex", cwd, *args)

    _assert_no_handoff(henv, codex_host, result, 4)
    error = _launch_error(henv, "codex", cwd, args)
    expected = (
        "codex_public_config_not_public"
        if args == ("app-server", "--stdio") and trust == "trusted"
        else "private_instance_denied"
    )
    assert error.code == expected
    assert error.message.encode() in result.stderr
    assert os.fsencode(private) not in result.stderr
    assert b"private-project-model" not in result.stderr


@pytest.mark.parametrize(
    ("config", "code"),
    [
        pytest.param("", 0, id="omitted"),
        pytest.param('[projects.{project}]\ntrust_level = "untrusted"\n', 0, id="untrusted"),
        pytest.param('[projects.{project}]\ntrust_level = "trusted"\n', 4, id="trusted"),
        pytest.param("projects = 42\n", 4, id="malformed-projects"),
        pytest.param("[projects]\ninvalid = 42\n", 4, id="malformed-project-entry"),
    ],
)
def test_codex_foreground_app_server_checks_public_project_trust(
    launch_catalog: HermeticEnv, clone_a: Path, codex_host: FakeHost, config: str, code: int
) -> None:
    henv = launch_catalog
    (henv.codex_public_home / "config.toml").write_text(
        config.format(project=json.dumps(str(clone_a)))
        + _codex_provider_registration("public_default", _PUBLIC_URL),
        encoding="utf-8",
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-codex", clone_a, "app-server", "--stdio")
    if code:
        _assert_no_handoff(henv, codex_host, result, code)
        assert b"trusts external project layers" in result.stderr
    else:
        capture = _assert_handoff(henv, codex_host, result)
        assert capture["env"]["CODEX_HOME"] == str(henv.codex_public_home)


@pytest.mark.parametrize("profile", [False, True], ids=["root-config", "named-profile"])
@pytest.mark.parametrize(
    ("field", "value", "code"),
    [
        pytest.param("base_url", f'"{_PUBLIC_URL}"', 0, id="public-alias"),
        pytest.param("base_url", f'"{_CORP_ORIGIN}/other/v1"', 4, id="alias-private-origin"),
        pytest.param("env_key", '"CORP_API_KEY"', 4, id="alias-private-provider-env"),
        pytest.param(
            "env_http_headers", '{"X-Fixture" = "OPT_IN_MCP_TOKEN"}', 4, id="alias-private-mcp-env"
        ),
        pytest.param(
            "openai_base_url", f'"{_CORP_ORIGIN}/other/v1"', 4, id="openai-private-origin"
        ),
    ],
)
def test_codex_foreground_app_server_checks_public_provider_endpoints_and_env(
    launch_catalog: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    profile: bool,
    field: str,
    value: str,
    code: int,
) -> None:
    henv = launch_catalog
    if field == "openai_base_url":
        header = "[profiles.named]\n" if profile else ""
    else:
        scope = "profiles.named." if profile else ""
        header = f'[{scope}model_providers.public_alias]\nname = "Public alias"\n'
        if field != "base_url":
            header += f'base_url = "{_PUBLIC_URL}"\n'
    (henv.codex_public_home / "config.toml").write_text(
        f"{header}{field} = {value}\n"
        + _codex_provider_registration("public_default", _PUBLIC_URL),
        encoding="utf-8",
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-codex", clone_a, "app-server", "--stdio")
    if code:
        _assert_no_handoff(henv, codex_host, result, code)
        assert b"settings outside public scope" in result.stderr
    else:
        capture = _assert_handoff(henv, codex_host, result)
        _assert_scrubbed_env(henv, capture["env"])


@pytest.mark.parametrize(
    ("canonical", "equivalent", "distinct"),
    [
        pytest.param(
            "https://[2001:db8::1]",
            "https://[2001:0db8:0000:0000:0000:0000:0000:0001]",
            "https://[2001:db8::2]",
            id="expanded-ipv6",
        ),
        pytest.param(
            "https://[::ffff:c000:280]",
            "https://[::ffff:192.0.2.128]",
            "https://[::ffff:192.0.2.129]",
            id="ipv4-mapped",
        ),
        pytest.param(
            "https://[2001:db8::a]",
            "https://[2001:0DB8:0:0:0:0:0:000A]",
            "https://[2001:db8::b]",
            id="uppercase-ipv6",
        ),
        *(
            pytest.param("http://127.0.0.1", f"http://{alias}", "http://127.0.0.2", id=case)
            for case, alias in (
                ("abbreviated-ipv4", "127.1"),
                ("decimal-ipv4", "2130706433"),
                ("hex-ipv4", "0x7f.1"),
                ("octal-ipv4", "0177.0.0.1"),
                ("ipv4-trailing-dot", "127.0.0.1."),
            )
        ),
        *(
            pytest.param(
                "https://xn--bcher-kva.example",
                f"https://{alias}",
                "https://bucher.example",
                id=case,
            )
            for case, alias in (("unicode", "bücher.example"), ("uppercase-idna", "BÜCHER.EXAMPLE"))
        ),
        pytest.param(
            _PERSIAN_ASCII_ORIGIN, _PERSIAN_ORIGIN, "https://نامهای.example", id="persian-zwnj"
        ),
    ],
)
@pytest.mark.parametrize("field", ["base_url", "model_catalog_url"])
def test_codex_normalizes_origins_for_public_discovery_and_granted_endpoint_locks(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    canonical: str,
    equivalent: str,
    distinct: str,
    field: str,
) -> None:
    henv = isolated_cli
    endpoint = f"{equivalent}/v1"
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[hosts.codex.public]
codex_home = {json.dumps(str(henv.codex_public_home))}

[providers.ip-route]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "{_CORP_URL}"
allowed_origins = ["{_CORP_ORIGIN}", "{canonical}"]
visibility = "granted-projects"
"""
    )
    public = henv.codex_public_home / "config.toml"
    config = '[model_providers.public_alias]\nname = "Discovery alias"\n'
    if field == "model_catalog_url":
        config += f'base_url = "{_PUBLIC_URL}"\n'
    config += f'{field} = "{{url}}"\n'
    public.write_text(config.format(url=endpoint), encoding="utf-8")
    _assert_exit(_export(henv), 0)

    args = ("app-server", "--stdio")
    denied = _run_shim(henv, "sheba-codex", clone_a, *args)
    _assert_no_handoff(henv, codex_host, denied, 4)
    error = _launch_error(henv, "codex", clone_a, args)
    assert error.code == "codex_public_config_not_public"
    assert error.message.encode() in denied.stderr

    public.write_text(config.format(url=f"{distinct}/v1"), encoding="utf-8")
    capture = _assert_handoff(henv, codex_host, _run_shim(henv, "sheba-codex", clone_a, *args))
    assert capture["env"]["CODEX_HOME"] == str(henv.codex_public_home)

    _grant_clone(henv, clone_a, "provider:ip-route")
    (henv.codex_home / "config.toml").write_text(
        'model_provider = "ip-route"\n\n[model_providers.ip-route]\n'
        f'name = "Granted route"\nbase_url = "{endpoint}"\n',
        encoding="utf-8",
    )
    allowed = _run_shim(henv, "sheba-codex", clone_a)
    capture = _assert_handoff(henv, codex_host, allowed)
    assert f'model_providers.ip-route.base_url="{_CORP_URL}"' in _option_values(
        capture["argv"], "-c"
    )


@pytest.mark.parametrize("source", ["home", "profile", "caller", "app-server"])
def test_codex_locks_usage_url_origin(isolated_cli, clone_a, codex_host, source):
    env = isolated_cli
    public_origin = "https://public.example.invalid"
    env.write_host_toml(
        _CONFIG_V1
        + f"""
[hosts.codex.public]
codex_home = {json.dumps(str(env.codex_public_home))}

[providers.usage]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "{_PUBLIC_URL}"
allowed_origins = ["{public_origin}"]
visibility = "public"
"""
    )
    if source == "profile":
        _append_host_toml(
            env,
            """
[models.profile-fixture]
provider = "usage"
remote_id = "profile-model"
visibility = "public"

[models.profile-fixture.native.codex]
native_profile = "named"
""",
        )
    home = env.codex_public_home if source == "app-server" else env.codex_home
    config = 'model_provider = "usage"\n' + _codex_provider_registration("usage", _PUBLIC_URL)
    (home / "config.toml").write_text(config, encoding="utf-8")
    args = ()
    if source == "caller":
        (home / "config.toml").write_text(
            config + f'usage_url = "{public_origin}/usage"\n', encoding="utf-8"
        )
        args = ("-c", 'model_providers.usage.usage_url="https://unexpected.example/usage"')
    else:
        unexpected = 'usage_url = "https://unexpected.example/usage"\n'
        if source == "profile":
            (home / "named.config.toml").write_text(
                "[model_providers.usage]\n" + unexpected, encoding="utf-8"
            )
            args = ("--model", "profile-fixture")
        else:
            (home / "config.toml").write_text(config + unexpected, encoding="utf-8")
            if source == "app-server":
                args = ("app-server", "--stdio")
    assert _launch_error(env, "codex", clone_a, args).code == "endpoint_lock_violation"
    assert not codex_host.capture.exists()


@pytest.mark.parametrize("private_endpoint", [False, True])
def test_codex_app_server_checks_usage_url_in_caller_registration(
    isolated_cli, clone_a, codex_host, private_endpoint
):
    env = isolated_cli
    public_origin = "https://public.example.invalid"
    env.write_host_toml(
        _CONFIG_V1
        + f"""
[hosts.codex.public]
codex_home = {json.dumps(str(env.codex_public_home))}

[providers.usage]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "{_PUBLIC_URL}"
allowed_origins = ["{public_origin}", "{_CORP_ORIGIN}"]
visibility = "public"

[providers.corp]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "{_CORP_URL}"
visibility = "granted-projects"
"""
    )
    (env.codex_public_home / "config.toml").write_text('model_provider = "usage"\n')
    origin = _CORP_ORIGIN if private_endpoint else public_origin
    url = f"{origin}/usage"
    args = (
        "app-server",
        "--stdio",
        "-c",
        'model_providers.usage.name="Fixture provider"',
        "-c",
        f'model_providers.usage.usage_url="{url}"',
    )
    if private_endpoint:
        assert _launch_error(env, "codex", clone_a, args).code == "codex_public_config_not_public"
        assert not codex_host.capture.exists()
    else:
        with (
            patch.dict(os.environ, env.env, clear=True),
            patch("sheba.shims._exec_host") as handoff,
        ):
            launch_host("codex", None, list(args), env.env, clone_a)
        handoff.assert_called_once()
        argv, _, _ = handoff.call_args.args
        assert _codex_config(argv)["model_providers"]["usage"]["usage_url"] == url


@pytest.mark.parametrize("public_home", [False, True], ids=["no-public-home", "public-home"])
@pytest.mark.parametrize("source", ["config.toml", "managed_config.toml", "requirements.toml"])
@pytest.mark.parametrize(
    ("origin", "exit_code", "error_code"),
    [
        ("https://unexpected.example", 2, "endpoint_lock_violation"),
        (_CORP_ORIGIN, 4, "codex_public_config_not_public"),
    ],
)
def test_projected_codex_app_server_checks_system_usage_url(
    isolated_cli, codex_host, monkeypatch, public_home, source, origin, exit_code, error_code
):
    from sheba.hosts import codex

    env = isolated_cli
    env.write_global_config('[rules.fixture]\ntext = "Policy"\nenabled_by_default = true\n')
    env.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.usage]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "{_PUBLIC_URL}"
allowed_origins = ["https://public.example.invalid", "{_CORP_ORIGIN}"]
visibility = "public"

[providers.corp]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "{_CORP_URL}"
visibility = "granted-projects"
"""
    )
    selector = 'model_provider = "usage"\n'
    registration = _codex_provider_registration("usage", _PUBLIC_URL)
    if public_home:
        _append_host_toml(
            env,
            f"\n[hosts.codex.public]\ncodex_home = {json.dumps(str(env.codex_public_home))}\n",
        )
        (env.codex_public_home / "config.toml").write_text(
            selector + registration + f'usage_url = "{_PUBLIC_URL}/usage"\n'
        )

    system = env.root / "system-codex"
    system.mkdir(mode=0o700)
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system))
    (system / "config.toml").write_text(selector)
    prefix = selector if source == "config.toml" else ""
    (system / source).write_text(prefix + registration + f'usage_url = "{origin}/usage"\n')

    error = _launch_error(env, "codex", env.root, ("app-server", "--stdio"))
    assert (error.exit_code, error.code) == (exit_code, error_code)
    assert not codex_host.capture.exists()
    assert not env.sheba_state_dir.exists()


@pytest.mark.parametrize("source", ["system", "home", "profile", "managed", "requirements"])
@pytest.mark.parametrize(
    "field", ["model_catalog_url", "usage_url", "authorization_url", "token_url"]
)
def test_codex_foreground_app_server_checks_public_discovery_urls(
    launch_catalog: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    monkeypatch: pytest.MonkeyPatch,
    source: str,
    field: str,
) -> None:
    from sheba.hosts import codex

    henv = launch_catalog
    system = henv.root / "system-codex"
    system.mkdir(mode=0o700)
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system))
    public_config = henv.codex_public_home / "config.toml"
    target = {
        "system": system / "config.toml",
        "home": public_config,
        "profile": public_config,
        "managed": henv.codex_public_home / "managed_config.toml",
        "requirements": system / "requirements.toml",
    }[source]
    table = "model_providers.public_alias"
    if source == "profile":
        table = f"profiles.named.{table}"
    config = f'[{table}]\nname = "Public alias"\nbase_url = "{_PUBLIC_URL}"\n'
    public_endpoint = f"{_PUBLIC_URL}/{field}"
    if field in {"model_catalog_url", "usage_url"}:
        config += f'{field} = "{public_endpoint}"\n'
    else:
        config += (
            f'[{table}.gateway_oauth]\nclient_id = "fixture-client"\n'
            f'authorization_url = "{_PUBLIC_URL}/authorization_url"\n'
            f'token_url = "{_PUBLIC_URL}/token_url"\n'
        )
    registration = _codex_provider_registration("public_default", _PUBLIC_URL)
    if target == public_config:
        config = registration + config
    elif source == "system":
        # The public home shadows the system URL in the merged config.
        public_config.write_text(registration + config, encoding="utf-8")
    else:
        public_config.write_text(registration, encoding="utf-8")
    target.write_text(config.replace(public_endpoint, f"{_CORP_ORIGIN}/{field}"), encoding="utf-8")
    args = ("app-server", "--stdio")

    denied = _launch_error(henv, "codex", clone_a, args)
    assert denied.exit_code == 4
    assert denied.message == "Codex public discovery config contains settings outside public scope"

    target.write_text(config, encoding="utf-8")
    with patch.dict(os.environ, henv.env, clear=True), patch("sheba.shims._exec_host") as handoff:
        launch_host("codex", None, list(args), henv.env, clone_a)
    handoff.assert_called_once()
    argv, env, _ = handoff.call_args.args
    assert argv[0] == str(codex_host.binary)
    assert env["CODEX_HOME"] == str(henv.codex_public_home)


@pytest.mark.parametrize(
    ("case", "code", "message"),
    [
        pytest.param("wrong-origin", 2, b"allowed_origins"),
        pytest.param("scrubbed-env", 3, b"environment variable is missing after sanitization"),
        pytest.param("allowed", 0, b""),
    ],
)
def test_codex_foreground_app_server_enforces_inherited_public_provider_policy(
    native_defaults_catalog: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    case: str,
    code: int,
    message: bytes,
) -> None:
    henv = native_defaults_catalog
    env_var = "APP_PUBLIC_API_KEY"
    henv.env[env_var] = "synthetic-app-server-key"
    _grant_clone(henv, clone_a)
    _append_host_toml(
        henv,
        f"""
[providers.app-public]
protocol = "openai-compatible"
auth_kind = "api-key"
base_url = "{_PUBLIC_URL}"
allowed_origins = ["https://public.example.invalid"]
env_var = "{env_var}"
visibility = "public"
hosts = ["codex"]
""",
    )
    if case == "scrubbed-env":
        _append_host_toml(
            henv,
            f'\n[mcp_env.shadow]\nenv_var = "{env_var}"\nvisibility = "granted-projects"\n',
        )
    endpoint = "https://unapproved.example.invalid/v1" if case == "wrong-origin" else _PUBLIC_URL
    (henv.codex_public_home / "config.toml").write_text(
        f"""model_provider = "app-public"
model = "app-fast"

[model_providers.app-public]
name = "Public app-server fixture"
base_url = "{endpoint}"
""",
        encoding="utf-8",
    )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-codex", clone_a, "app-server", "--stdio")

    if code:
        _assert_no_handoff(henv, codex_host, result, code)
        assert message in result.stderr
    else:
        capture = _assert_handoff(henv, codex_host, result)
        assert "model_provider" not in _codex_config(capture["argv"])
        assert capture["env"]["CODEX_HOME"] == str(henv.codex_public_home)
        assert capture["env"][env_var] == henv.env[env_var]


@pytest.mark.parametrize(
    "command", [(), ("app-server", "--stdio")], ids=["standalone", "foreground"]
)
@pytest.mark.parametrize("registry", ["absent", "config-toml", "cli-override", "builtin"])
@pytest.mark.parametrize("packaged", [True, False], ids=["packaged", "unpackaged"])
def test_pinned_codex_launch_checks_declared_provider_in_native_registry(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    command: tuple[str, ...],
    registry: str,
    packaged: bool,
) -> None:
    henv = isolated_cli
    package = codex_host.binary.with_name("package.json")
    if packaged:
        package.write_text(
            json.dumps(
                {
                    "name": "@openai/codex",
                    "bin": {"codex": codex_host.binary.name},
                    "version": _PINNED_CODEX.removeprefix("codex-cli "),
                }
            ),
            encoding="utf-8",
        )
    else:
        assert not package.exists()
    provider = "openai" if registry == "builtin" else "audit"
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[hosts.codex.public]
codex_home = {json.dumps(str(henv.codex_public_home))}

[providers.{provider}]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "{_PUBLIC_URL}"
visibility = "public"
"""
    )
    native_home = henv.codex_public_home if command else henv.codex_home
    native_config = f'model_provider = "{provider}"\n'
    provider_table = f"model_providers.{provider}"
    if registry == "config-toml":
        native_config += _codex_provider_registration(provider, _PUBLIC_URL)
    (native_home / "config.toml").write_text(native_config, encoding="utf-8")
    args = command
    if registry == "cli-override":
        args += (
            "-c",
            f'{provider_table}.name="Fixture provider"',
            "-c",
            f'{provider_table}.base_url="{_PUBLIC_URL}"',
        )

    sheba = henv.root / "tools" / "sheba"
    if not packaged and registry == "absent" and not command:
        for diagnostic in ("check", "doctor"):
            report = _report(
                _run(sheba, henv, diagnostic, "--host", "codex", "--json", cwd=clone_a)
            )
            assert report["readiness"]["host_binary"] == {"status": "unverified", "version": None}
            assert not codex_host.capture.exists()
            assert not _exec_log(henv).exists()

    result = _run(sheba, henv, "_launch", "--host", "codex", "--", *args, cwd=clone_a)

    if registry == "absent":
        _assert_no_handoff(henv, codex_host, result, 3)
        if packaged:
            assert not codex_host.capture.exists()
        else:
            assert _capture(codex_host)["argv"][1:] == ["--version"]
        error = _launch_error(henv, "codex", clone_a, args)
        assert isinstance(error, MissingBindingError)
        assert error.code == "missing_provider_binding"
        assert error.message.encode() in result.stderr
    else:
        capture = _assert_handoff(henv, codex_host, result)
        assert not result.stderr
        assert capture["env"]["CODEX_HOME"] == str(native_home)
        if registry == "cli-override":
            registration = _codex_config(capture["argv"])["model_providers"][provider]
            assert registration == {"name": "Fixture provider", "base_url": _PUBLIC_URL}


@pytest.mark.parametrize(
    "args",
    [pytest.param((), id="standalone"), pytest.param(("app-server", "--stdio"), id="app-server")],
)
@pytest.mark.parametrize(
    ("case", "exit_code", "error_code"),
    [
        ("public", 0, None),
        ("private-provider", 4, "native_default_denied"),
        ("private-model", 4, "native_default_denied"),
        ("missing-env", 3, "missing_env_var"),
        ("wrong-origin", 2, "endpoint_lock_violation"),
        ("home-override", 0, None),
    ],
)
def test_codex_launch_applies_regular_system_config(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    monkeypatch: pytest.MonkeyPatch,
    args: tuple[str, ...],
    case: str,
    exit_code: int,
    error_code: str | None,
) -> None:
    from sheba.hosts import codex

    henv = isolated_cli
    system = henv.root / "system-codex"
    system.mkdir(mode=0o700)
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system))
    provider_visibility = "granted-projects" if case == "private-provider" else "public"
    model_visibility = "granted-projects" if case == "private-model" else "public"
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[hosts.codex.public]
codex_home = {json.dumps(str(henv.codex_public_home))}

[providers.system-provider]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "SYSTEM_PROVIDER_KEY"
base_url = "{_PUBLIC_URL}"
allowed_origins = ["https://public.example.invalid"]
visibility = "{provider_visibility}"

[models.system-model]
provider = "system-provider"
remote_id = "system-native-model"
visibility = "{model_visibility}"

[providers.openai]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "OPENAI_API_KEY"
visibility = "public"
"""
    )
    endpoint = _CORP_URL if case == "wrong-origin" else _PUBLIC_URL
    (system / "config.toml").write_text(
        f"""
model_provider = "system-provider"
model = "system-native-model"

[model_providers.system-provider]
name = "System fixture"
base_url = "{endpoint}"
""",
        encoding="utf-8",
    )
    if case not in ("missing-env", "home-override"):
        henv.env["SYSTEM_PROVIDER_KEY"] = "synthetic-system-provider-key"
    henv.env["OPENAI_API_KEY"] = "synthetic-openai-key"
    native_home = henv.codex_public_home if args else henv.codex_home
    if case == "home-override":
        (native_home / "config.toml").write_text(
            'model_provider = "openai"\nmodel = "gpt-5.4"\n', encoding="utf-8"
        )

    if exit_code:
        denied = _launch_error(henv, "codex", clone_a, args)
        assert denied.exit_code == exit_code
        assert denied.code == (
            "reused_daemon_requires_public" if args and exit_code == 4 else error_code
        )
        if case != "missing-env" or not args:
            return
        # Codex exposes provider selection via its config override.
        args = ("-c", 'model_provider="openai"', *args)

    with patch.dict(os.environ, henv.env, clear=True), patch("sheba.shims._exec_host") as handoff:
        launch_host("codex", None, list(args), henv.env, clone_a)
    handoff.assert_called_once()
    argv, env, _ = handoff.call_args.args
    assert argv[0] == str(codex_host.binary)
    assert env["CODEX_HOME"] == str(native_home)
    assert ("SYSTEM_PROVIDER_KEY" in env) is (case == "public")
    if case == "missing-env":
        assert _codex_config(argv)["model_provider"] == "openai"


@pytest.mark.parametrize(
    "args",
    [pytest.param((), id="standalone"), pytest.param(("app-server", "--stdio"), id="app-server")],
)
@pytest.mark.parametrize(
    "policy_filename", ["requirements.toml", "managed_config.toml"], ids=["system", "codex-home"]
)
@pytest.mark.parametrize(
    ("case", "expected_exit", "error_code"),
    [
        pytest.param("missing-env", 3, "missing_env_var", id="missing-env"),
        pytest.param("wrong-origin", 2, "endpoint_lock_violation", id="endpoint-lock"),
        pytest.param("private", 4, "native_default_denied", id="private-provider"),
        pytest.param("mismatch", 3, "host_provider_mismatch", id="pi-only-provider"),
        pytest.param("malformed", 4, "native_default_denied", id="malformed-policy"),
        pytest.param("symlink", 4, "native_default_denied", id="unreadable-policy"),
    ],
)
def test_codex_launch_checks_managed_provider_policy(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    monkeypatch: pytest.MonkeyPatch,
    args: tuple[str, ...],
    policy_filename: str,
    case: str,
    expected_exit: int,
    error_code: str,
) -> None:
    from sheba.hosts import codex

    henv = isolated_cli
    system_policy = henv.root / "system-codex"
    system_policy.mkdir(mode=0o700)
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system_policy))
    native_home = henv.codex_public_home if args else henv.codex_home
    policy_dir = system_policy if policy_filename == "requirements.toml" else native_home
    henv.env["PUB_A_KEY"] = "synthetic-codex-a"
    if case != "missing-env":
        henv.env["PUB_B_KEY"] = "synthetic-codex-b"

    alternate_origin = "https://alternate.example.invalid"
    alternate_url = f"{alternate_origin}/v1"
    visibility = "granted-projects" if case == "private" else "public"
    provider_host = "pi" if case == "mismatch" else "codex"
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[hosts.codex.public]
codex_home = {json.dumps(str(henv.codex_public_home))}

[providers.pub_a]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "PUB_A_KEY"
base_url = "{_PUBLIC_URL}"
visibility = "public"
hosts = ["codex"]

[providers.pub_b]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "PUB_B_KEY"
base_url = "{alternate_url}"
allowed_origins = ["{alternate_origin}"]
visibility = "{visibility}"
hosts = ["{provider_host}"]
"""
    )
    (native_home / "config.toml").write_text(
        f'model_provider = "pub_a"\nmodel = "model-a"\n'
        f'\n[model_providers.pub_a]\nname = "Fixture A"\nbase_url = "{_PUBLIC_URL}"\n',
        encoding="utf-8",
    )
    endpoint = "https://unapproved.example.invalid/v1" if case == "wrong-origin" else alternate_url
    managed = (
        'model_provider = "pub_b"\nmodel = "model-b"\n'
        f'\n[model_providers.pub_b]\nname = "Fixture B"\nbase_url = "{endpoint}"\n'
    )
    policy = policy_dir / policy_filename

    with patch.dict(os.environ, henv.env, clear=True), patch("sheba.shims._exec_host") as handoff:
        launch_host("codex", None, list(args), henv.env, clone_a)
        handoff.assert_called_once()
        assert handoff.call_args.args[0][0] == str(codex_host.binary)
        handoff.reset_mock()

        if case == "symlink":
            outside = henv.root / "fixture-policy.toml"
            outside.write_text(managed, encoding="utf-8")
            policy.symlink_to(outside)
        else:
            policy.write_text(
                "model_provider = [" if case == "malformed" else managed, encoding="utf-8"
            )
        with pytest.raises(ShebaError) as denied:
            launch_host("codex", None, list(args), henv.env, clone_a)

        assert denied.value.exit_code == expected_exit
        assert denied.value.code == (
            "reused_daemon_requires_public" if args and expected_exit == 4 else error_code
        )
        handoff.assert_not_called()


@pytest.mark.parametrize(
    ("host", "args"),
    [
        pytest.param("codex", ("app-server", "--stdio"), id="codex-public-config"),
        pytest.param("codex", (), id="codex-standalone-config"),
        pytest.param("pi", (), id="pi-saved-default"),
        pytest.param("pi", ("--models", "fixture/available"), id="pi-scoped-model"),
    ],
)
def test_launch_rejects_inherited_provider_for_another_host(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    monkeypatch: pytest.MonkeyPatch,
    host: str,
    args: tuple[str, ...],
) -> None:
    from sheba.hosts import codex

    henv = isolated_cli
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(henv.root / "system-codex"))
    _fake_host(henv, host, _PINNED_CODEX if host == "codex" else "pi 1.10.0")
    provider_host = "pi" if host == "codex" else "codex"
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[hosts.codex.public]
codex_home = {json.dumps(str(henv.codex_public_home))}

[providers.fixture]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "{_PUBLIC_URL}"
visibility = "public"
hosts = ["{provider_host}"]
"""
    )
    if host == "codex":
        native_home = henv.codex_public_home if args else henv.codex_home
        (native_home / "config.toml").write_text(
            'model_provider = "fixture"\nmodel = "available"\n', encoding="utf-8"
        )
    else:
        route = {
            "baseUrl": _PUBLIC_URL,
            "api": "openai-completions",
            "apiKey": "fixture-native-key",
            "models": [{"id": "available"}],
        }
        (henv.pi_agent_dir / "models.json").write_text(
            json.dumps({"providers": {"fixture": route}}), encoding="utf-8"
        )
        if not args:
            (henv.pi_agent_dir / "settings.json").write_text(
                '{"defaultProvider":"fixture","defaultModel":"available"}', encoding="utf-8"
            )

    with (
        patch.dict(os.environ, henv.env, clear=True),
        patch("sheba.shims._exec_host") as handoff,
        pytest.raises(MissingBindingError) as denied,
    ):
        launch_host(host, None, list(args), henv.env, clone_a)

    assert denied.value.exit_code == 3
    assert denied.value.code == "host_provider_mismatch"
    handoff.assert_not_called()


@pytest.mark.parametrize("conflict", ["ambient-home", "implicit-home", "disabled-plugin"])
def test_codex_foreground_app_server_refuses_private_discovery_config(
    launch_catalog: HermeticEnv, clone_a: Path, codex_host: FakeHost, conflict: str
) -> None:
    henv = launch_catalog
    if conflict == "ambient-home":
        henv.env["CODEX_HOME"] = str(henv.codex_public_home)
    elif conflict == "implicit-home":
        henv.env.pop("CODEX_HOME")
        home = henv.root / "alternate-home"
        home.mkdir()
        (home / ".codex").symlink_to(henv.codex_public_home, target_is_directory=True)
        henv.env["HOME"] = str(home)
    else:
        (henv.codex_public_home / "config.toml").write_text(
            f'[plugins."{_CORP_PLUGIN}"]\nenabled = false\n', encoding="utf-8"
        )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-codex", clone_a, "app-server", "--stdio")
    _assert_no_handoff(henv, codex_host, result, 4)
    expected_message = (
        b"Codex public discovery config contains settings outside public scope"
        if conflict == "disabled-plugin"
        else b"Codex public discovery root overlaps a private Codex directory"
    )
    assert expected_message in result.stderr


@pytest.mark.parametrize("source", ["named-profile", "cached-marketplace", "external-marketplace"])
def test_codex_foreground_app_server_rejects_nonpublic_discovery_surface(
    launch_catalog: HermeticEnv, clone_a: Path, codex_host: FakeHost, source: str
) -> None:
    henv = launch_catalog
    public_home = henv.codex_public_home
    config = public_home / "config.toml"
    if source == "named-profile":
        config.write_text('[profiles.named]\nmodel_provider = "corp"\n', encoding="utf-8")
    else:
        root = (
            public_home / ".tmp" / "marketplaces" if source == "cached-marketplace" else henv.root
        )
        plugin, market = _CORP_PLUGIN.split("@")
        fixture = create_codex_fixture_marketplace(root, plugin_id=plugin, marketplace_name=market)
        if source == "external-marketplace":
            config.write_text(
                f'[marketplaces.{market}]\nsource_type = "local"\n'
                f"source = {json.dumps(str(fixture['market_dir']))}\n",
                encoding="utf-8",
            )
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-codex", clone_a, "app-server", "--stdio")
    _assert_no_handoff(henv, codex_host, result, 4)
    assert b"public" in result.stderr


def test_codex_foreground_app_server_accepts_public_utf8_marketplace_under_ascii_locale(
    isolated_cli: HermeticEnv, clone_a: Path, codex_host: FakeHost
) -> None:
    henv = isolated_cli
    henv.env.update(LC_ALL="C", PYTHONUTF8="0", PYTHONCOERCECLOCALE="0")
    public_home = henv.codex_public_home
    henv.write_host_toml(
        _CONFIG_V1 + f"[hosts.codex.public]\ncodex_home = {json.dumps(str(public_home))}\n"
    )
    marketplace = create_codex_fixture_marketplace(public_home / "café")
    source = json.dumps(str(marketplace["market_dir"]), ensure_ascii=False)
    (public_home / "config.toml").write_text(
        f'[marketplaces.sheba-local-market]\nsource_type = "local"\nsource = {source}\n',
        encoding="utf-8",
    )
    _assert_exit(_export(henv), ExitCode.SUCCESS)

    result = _run_shim(henv, "sheba-codex", clone_a, "app-server", "--stdio")

    capture = _assert_handoff(henv, codex_host, result)
    assert capture["argv"][1:] == ["app-server", "--stdio"]
    assert capture["env"]["CODEX_HOME"] == str(public_home)


@pytest.mark.parametrize("operation", ["samefile", "read", "managed-read"])
def test_codex_app_server_reports_public_discovery_io_error(
    isolated_cli: HermeticEnv,
    codex_host: FakeHost,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    operation: str,
) -> None:
    from sheba.hosts import codex

    henv = isolated_cli
    monkeypatch.chdir(henv.root)
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(henv.root / "system-codex"))
    # The ambient CODEX_HOME supplies the private root during launch validation.
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[hosts.codex]
binary = {json.dumps(str(codex_host.binary))}

[hosts.codex.public]
codex_home = {json.dumps(str(henv.codex_public_home))}
"""
    )
    config_name = "managed_config.toml" if operation == "managed-read" else "config.toml"
    public_config = henv.codex_public_home / config_name
    public_config.write_text('model_reasoning_effort = "low"\n', encoding="utf-8")
    public_info = public_config.stat()
    root_pair = (str(henv.codex_public_home), str(henv.codex_home))
    samefile, read = os.path.samefile, os.read
    failures = 0

    def samefile_with_fault(first: str, second: str) -> bool:
        nonlocal failures
        if (first, second) == root_pair:
            failures += 1
            raise OSError(errno.EIO, "I/O error")
        return samefile(first, second)

    def read_with_fault(fd: int, size: int) -> bytes:
        nonlocal failures
        if os.path.samestat(os.fstat(fd), public_info):
            failures += 1
            raise OSError(errno.EIO, "I/O error")
        return read(fd, size)

    args = ["_launch", "--host", "codex", "--", "app-server", "--help"]
    with patch.dict(os.environ, henv.env, clear=True), patch.object(shims, "_exec_host") as handoff:
        assert main(args) == ExitCode.SUCCESS, capsys.readouterr()
        handoff.assert_called_once()
        argv, env, _ = handoff.call_args.args
        assert argv == [str(codex_host.binary), "app-server", "--help"]
        assert env["CODEX_HOME"] == str(henv.codex_public_home)
        handoff.reset_mock()

        with monkeypatch.context() as fault:
            if operation == "samefile":
                fault.setattr(os.path, "samefile", samefile_with_fault)
            else:
                fault.setattr(os, "read", read_with_fault)
            status = main(args)

        assert failures == 1
        assert status == ExitCode.IO_OR_CORRUPT_STATE, capsys.readouterr()
        handoff.assert_not_called()


@pytest.mark.parametrize("path", ["tools:/usr/bin:/bin", ""], ids=["relative", "empty"])
def test_codex_standalone_launch_resolves_pin_probe_path(
    isolated_cli: HermeticEnv, clone_a: Path, path: str
) -> None:
    henv = isolated_cli
    bin_dir = clone_a / "tools" if path else clone_a
    capture = henv.root / "codex-capture.json"
    native = make_fake_host_binary(
        bin_dir,
        "codex-native",
        capture,
        version_text=_PINNED_CODEX,
        extra_stdout=f"{_PINNED_CODEX}\n",
    )
    wrapper = bin_dir / "codex"
    wrapper.write_text('#!/bin/sh\nexec codex-native "$@"\n', encoding="utf-8")
    wrapper.chmod(0o700)
    henv.env["PATH"] = path

    result = _launch(henv, "codex", "--no-daemon", "--version", cwd=clone_a)

    _assert_exit(result, ExitCode.SUCCESS)
    assert result.stdout == f"{_PINNED_CODEX}\n"
    captured = json.loads(capture.read_bytes())
    assert Path(captured["cwd"]) == clone_a
    assert (Path(captured["cwd"]) / captured["argv"][0]).resolve() == native.resolve()
    assert captured["argv"][1:] == ["--no-daemon", "--version"]


@pytest.mark.parametrize("path", ["tools:/usr/bin:/bin", ""], ids=["relative", "empty"])
def test_codex_standalone_launch_resolves_pin_probe_path_from_worktree_with_colon(
    isolated_cli: HermeticEnv, clone_a: Path, path: str
) -> None:
    henv = isolated_cli
    cwd = clone_a.rename(henv.root / "work:tree")
    tools = cwd / "tools"
    tools.mkdir()
    wrapper = tools / "codex"
    wrapper.write_text('#!/bin/sh\nexec codex-native "$@"\n', encoding="utf-8")
    wrapper.chmod(0o700)
    capture = henv.root / "codex-invocations.jsonl"
    native = (tools if path else cwd) / "codex-native"
    native.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        f"with open({str(capture)!r}, 'a', encoding='utf-8') as log:\n"
        "    log.write(json.dumps([sys.argv[1:], os.getcwd()]) + '\\n')\n"
        f"print({_PINNED_CODEX!r})\n",
        encoding="utf-8",
    )
    native.chmod(0o700)
    henv.write_host_toml(_CONFIG_V1 + f"\n[hosts.codex]\nbinary = {json.dumps(str(wrapper))}\n")
    henv.env["PATH"] = path

    result = _launch(henv, "codex", "--no-daemon", "--version", cwd=cwd)

    _assert_exit(result, ExitCode.SUCCESS)
    assert result.stdout == f"{_PINNED_CODEX}\n"
    probe, launch = map(json.loads, capture.read_text(encoding="utf-8").splitlines())
    assert probe[0] == ["--version"]
    assert probe[1] != str(cwd)
    assert launch == [["--no-daemon", "--version"], str(cwd)]


@pytest.mark.parametrize("relative_path", [False, True], ids=["absolute", "relative"])
def test_codex_pin_probe_uses_temp_cwd_with_colon_in_tmpdir(
    isolated_cli: HermeticEnv, clone_a: Path, relative_path: bool
) -> None:
    henv = isolated_cli
    tmp_alt = henv.root / "tmp:alt"
    tmp_alt.mkdir()
    henv.env["TMPDIR"] = str(tmp_alt)
    tools = clone_a / "tools"
    path_entry = "tools" if relative_path else str(tools)
    henv.env["PATH"] = f"{path_entry}:/usr/bin:/bin"
    make_fake_host_binary(
        tools, "codex-native", version_text=_PINNED_CODEX, extra_stdout=f"{_PINNED_CODEX}\n"
    )
    capture = henv.root / "codex-cwds"
    wrapper = tools / "codex"
    wrapper.write_text(
        "#!/bin/sh\n"
        "set -e\n"
        f"pwd >> {shlex.quote(str(capture))}\n"
        'if [ "$#" -eq 1 ] && [ "$1" = "--version" ]; then\n'
        "    scratch=$(mktemp ./probe-write.XXXXXX)\n"
        '    rm -- "$scratch"\n'
        "fi\n"
        'exec codex-native "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(0o700)
    henv.write_host_toml(_CONFIG_V1 + f"\n[hosts.codex]\nbinary = {json.dumps(str(wrapper))}\n")

    clone_a.chmod(0o555)
    try:
        result = _launch(henv, "codex", "--no-daemon", "--version", cwd=clone_a)
    finally:
        clone_a.chmod(0o700)

    _assert_exit(result, ExitCode.SUCCESS)
    assert result.stdout == f"{_PINNED_CODEX}\n"
    probe_dir, launch_dir = capture.read_text(encoding="utf-8").splitlines()
    assert probe_dir != str(clone_a)
    assert launch_dir == str(clone_a)


def test_codex_standalone_launch_omits_unset_path_from_pin_probe(
    isolated_cli: HermeticEnv, clone_a: Path
) -> None:
    henv = isolated_cli
    binary = henv.root / "tools" / "codex"
    probe_ran = henv.root / "codex-pin-probe-ran"
    binary.write_text(
        f"#!{sys.executable}\n"
        "import os, sys\n"
        "from pathlib import Path\n"
        "if sys.argv[1:] == ['--version']:\n"
        "    assert 'PATH' not in os.environ\n"
        f"    Path({str(probe_ran)!r}).touch()\n"
        "else:\n"
        "    assert sys.argv[1:] == ['--no-daemon', '--version']\n"
        f"print({_PINNED_CODEX!r})\n",
        encoding="utf-8",
    )
    binary.chmod(0o700)
    henv.write_host_toml(_CONFIG_V1 + f"\n[hosts.codex]\nbinary = {json.dumps(str(binary))}\n")
    del henv.env["PATH"]

    result = _launch(henv, "codex", "--no-daemon", "--version", cwd=clone_a)

    _assert_exit(result, ExitCode.SUCCESS)
    assert result.stdout == f"{_PINNED_CODEX}\n"
    assert probe_ran.is_file()


@pytest.mark.parametrize("home_is_set", [False, True], ids=["unset-home", "custom-home"])
def test_codex_launch_preserves_home_and_isolates_pin_probe(
    isolated_cli: HermeticEnv, clone_a: Path, home_is_set: bool
) -> None:
    henv = isolated_cli
    binary = henv.root / "tools" / "codex"
    capture = henv.root / "codex-version-homes.jsonl"
    binary.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "home = os.environ.get('HOME')\n"
        "if sys.argv[1:] == ['--version']:\n"
        f"    with open({str(capture)!r}, 'a', encoding='utf-8') as log:\n"
        "        log.write(json.dumps(home) + '\\n')\n"
        f"    print({_PINNED_CODEX!r})\n"
        "else:\n"
        "    assert sys.argv[1:] == ['--no-daemon', '--version']\n"
        "    print(f'HOME=set:{home}' if home is not None else 'HOME=unset')\n",
        encoding="utf-8",
    )
    binary.chmod(0o700)
    assert not binary.with_name("package.json").exists()
    henv.write_host_toml(_CONFIG_V1 + f"\n[hosts.codex]\nbinary = {json.dumps(str(binary))}\n")
    custom_home = henv.root / "custom-home"
    if home_is_set:
        custom_home.mkdir()
        henv.env["HOME"] = str(custom_home)
        expected = f"HOME=set:{custom_home}\n".encode()
    else:
        del henv.env["HOME"]
        expected = b"HOME=unset\n"

    sheba = henv.root / "tools" / "sheba"
    launch_args = ("_launch", "--host", "codex", "--")
    standalone = _run(sheba, henv, *launch_args, "--version", cwd=clone_a)

    _assert_exit(standalone, ExitCode.SUCCESS)
    assert standalone.stdout == f"{_PINNED_CODEX}\n".encode()
    assert capture.read_text(encoding="utf-8").splitlines() == [json.dumps(henv.env.get("HOME"))]

    ordinary = _run(sheba, henv, *launch_args, "--no-daemon", "--version", cwd=clone_a)

    _assert_exit(ordinary, ExitCode.SUCCESS)
    assert ordinary.stdout == expected
    _, probe_home = map(json.loads, capture.read_text(encoding="utf-8").splitlines())
    assert probe_home
    assert Path(probe_home) not in (Path.home(), custom_home)
    assert Path(probe_home).parent == henv.root


@pytest.mark.parametrize(
    ("version", "exit_code", "error_code"),
    [
        pytest.param(_PINNED_CODEX, ExitCode.SUCCESS, None, id="pinned"),
        pytest.param(
            "codex-cli 0.173.0",
            ExitCode.CONFLICT_OR_DENIED,
            "unsupported_codex_backend",
            id="wrong-pin",
        ),
        pytest.param(None, ExitCode.HOST_UNAVAILABLE, "invalid_host_binary", id="missing"),
    ],
)
def test_codex_pin_probe_with_relative_shebang_interpreter(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    version: str | None,
    exit_code: ExitCode,
    error_code: str | None,
) -> None:
    henv = isolated_cli
    launcher = clone_a / "codex"
    launcher.write_bytes(b"#!./run-codex\n")
    launcher.chmod(0o700)
    henv.write_host_toml(_CONFIG_V1 + f"\n[hosts.codex]\nbinary = {json.dumps(str(launcher))}\n")
    probe_capture = henv.root / "codex-probe.json"
    if version is not None:
        native = clone_a / "codex-native"
        native.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            "if sys.argv[1:] == ['--version']:\n"
            f"    with open({str(probe_capture)!r}, 'w', encoding='utf-8') as log:\n"
            "        json.dump([os.getcwd(), os.getenv('HOME'), os.getenv('CODEX_HOME')], log)\n"
            f"print({version!r})\n",
            encoding="utf-8",
        )
        native.chmod(0o700)
        interpreter = clone_a / "run-codex"
        interpreter.write_text(
            f'#!/bin/sh\nshift\nexec {shlex.quote(str(native))} "$@"\n', encoding="utf-8"
        )
        interpreter.chmod(0o700)

    args = ("--no-daemon", "--version")
    result = _launch(henv, "codex", *args, cwd=clone_a)

    _assert_exit(result, exit_code)
    if error_code is not None:
        assert not result.stdout
        error = _launch_error(henv, "codex", clone_a, args)
        assert error.code == error_code
        assert error.message in result.stderr
        return

    assert result.stdout == f"{_PINNED_CODEX}\n"
    cwd, home, codex_home = json.loads(probe_capture.read_bytes())
    assert cwd == str(clone_a)
    assert home and home != henv.env["HOME"]
    assert codex_home and codex_home != henv.env["CODEX_HOME"]

    standalone = _launch(henv, "codex", "--version", cwd=clone_a)

    _assert_exit(standalone, ExitCode.SUCCESS)
    assert standalone.stdout == f"{_PINNED_CODEX}\n"


@pytest.mark.parametrize(
    ("shebang", "runner_path", "path"),
    [
        pytest.param("#!/usr/bin/env ./run-codex", "run-codex", None, id="env"),
        pytest.param("#!/usr/bin/env -S ./run-codex", "run-codex", None, id="env-split"),
        pytest.param(
            "#!/usr/bin/env -S -C ./sub ./run-codex", "sub/run-codex", None, id="env-chdir"
        ),
        pytest.param(
            "#!/usr/bin/env -S -C ./sub runner",
            "sub/runner",
            ".:/usr/bin:/bin",
            id="env-chdir-relative-path",
        ),
    ],
)
@pytest.mark.parametrize(
    "version",
    [
        pytest.param(_PINNED_CODEX, id="pinned"),
        pytest.param("codex-cli 0.173.0", id="wrong-pin"),
        pytest.param(None, id="missing"),
    ],
)
def test_codex_pin_probe_retries_relative_env_command(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    shebang: str,
    runner_path: str,
    path: str | None,
    version: str | None,
) -> None:
    henv = isolated_cli
    if path is not None:
        henv.env["PATH"] = path
    launcher = clone_a / "codex"
    launcher.write_text(f"{shebang}\n", encoding="utf-8")
    launcher.chmod(0o700)
    henv.write_host_toml(_CONFIG_V1 + f"\n[hosts.codex]\nbinary = {json.dumps(str(launcher))}\n")
    runner = clone_a / runner_path
    runner.parent.mkdir(exist_ok=True)
    probe_capture = henv.root / "codex-probe.json"
    if version is not None:
        native = clone_a / "codex-native"
        native.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            "if sys.argv[1:] == ['--version']:\n"
            f"    with open({str(probe_capture)!r}, 'w', encoding='utf-8') as log:\n"
            "        json.dump([os.getcwd(), os.getenv('HOME'), os.getenv('CODEX_HOME'), "
            "os.getenv('PATH')], log)\n"
            "else:\n"
            "    assert sys.argv[1:] == ['--no-daemon', '--version']\n"
            f"print({version!r})\n",
            encoding="utf-8",
        )
        native.chmod(0o700)
        runner.write_text(
            f'#!/bin/sh\nshift\nexec {shlex.quote(str(native))} "$@"\n', encoding="utf-8"
        )
        runner.chmod(0o700)

    sheba = henv.root / "tools" / "sheba"
    launch_args = ("_launch", "--host", "codex", "--")
    host_args = ("--no-daemon", "--version")
    result = _run(sheba, henv, *launch_args, *host_args, cwd=clone_a)

    expected_exit = ExitCode.SUCCESS if version == _PINNED_CODEX else ExitCode.CONFLICT_OR_DENIED
    _assert_exit(result, expected_exit)
    if version is not None:
        cwd, home, codex_home, probe_path = json.loads(probe_capture.read_bytes())
        assert cwd == str(runner.parent)
        assert home and home != henv.env["HOME"]
        assert codex_home and codex_home != henv.env["CODEX_HOME"]
        assert probe_path == henv.env["PATH"]

    if version == _PINNED_CODEX:
        assert result.stdout == f"{_PINNED_CODEX}\n".encode()

        standalone = _run(sheba, henv, *launch_args, "--version", cwd=clone_a)

        _assert_exit(standalone, ExitCode.SUCCESS)
        assert standalone.stdout == f"{_PINNED_CODEX}\n".encode()
    else:
        assert not result.stdout
        assert not _exec_log(henv).exists()
        assert result.stderr == (
            b"sheba: Codex binary version does not have verified standalone isolation\n"
        )
        assert _launch_error(henv, "codex", clone_a, host_args).code == "unsupported_codex_backend"


@pytest.mark.parametrize(
    ("version", "expected_exit"),
    [
        pytest.param(_PINNED_CODEX, ExitCode.SUCCESS, id="pinned-after-chdir"),
        pytest.param("codex-cli 0.173.0", ExitCode.CONFLICT_OR_DENIED, id="wrong-pin-after-chdir"),
    ],
)
def test_codex_pin_probe_preserves_path_after_env_chdir(
    isolated_cli: HermeticEnv, clone_a: Path, version: str, expected_exit: ExitCode
) -> None:
    henv = isolated_cli
    henv.env["PATH"] = ".:/usr/bin:/bin"
    sub = clone_a / "sub"
    sub.mkdir()
    launcher = clone_a / "codex"
    launcher.write_text(f"#!/usr/bin/env -S -C {shlex.quote(str(sub))} runner\n", encoding="utf-8")
    launcher.chmod(0o700)
    henv.write_host_toml(_CONFIG_V1 + f"\n[hosts.codex]\nbinary = {json.dumps(str(launcher))}\n")

    outer_runner = clone_a / "runner"
    if version == _PINNED_CODEX:
        outer_runner.symlink_to("/bin/true")
    else:
        outer_runner.write_text(f"#!/bin/sh\nprintf '%s\\n' '{_PINNED_CODEX}'\n", encoding="utf-8")
        outer_runner.chmod(0o700)

    capture = henv.root / "codex-invocations.jsonl"
    isolated_vars = ("HOME", "CODEX_HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "TMPDIR")
    runner = sub / "runner"
    runner.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        f"env = {{key: os.getenv(key) for key in {(*isolated_vars, 'PATH')!r}}}\n"
        f"with open({str(capture)!r}, 'a', encoding='utf-8') as log:\n"
        "    log.write(json.dumps([sys.argv[2:], os.getcwd(), env]) + '\\n')\n"
        f"print({version!r})\n",
        encoding="utf-8",
    )
    runner.chmod(0o700)

    sheba = henv.root / "tools" / "sheba"
    launch_args = ("_launch", "--host", "codex", "--")
    host_args = ("--no-daemon", "--version")
    result = _run(sheba, henv, *launch_args, *host_args, cwd=clone_a)

    _assert_exit(result, expected_exit)
    probe, *handoffs = map(json.loads, capture.read_text(encoding="utf-8").splitlines())
    argv, probe_cwd, probe_env = probe
    assert argv == ["--version"]
    assert probe_cwd == str(sub)
    assert probe_env["PATH"] == henv.env["PATH"]
    for name in isolated_vars:
        assert probe_env[name] and probe_env[name] != henv.env[name], name

    if expected_exit == ExitCode.CONFLICT_OR_DENIED:
        assert result.stdout == b""
        assert not handoffs
        assert not _exec_log(henv).exists()
        error = _launch_error(henv, "codex", clone_a, host_args)
        assert error.code == "unsupported_codex_backend"
        assert error.message.encode() in result.stderr
        return

    assert result.stdout == f"{_PINNED_CODEX}\n".encode()
    assert [handoff[0] for handoff in handoffs] == [list(host_args)]

    standalone = _run(sheba, henv, *launch_args, "--version", cwd=clone_a)

    _assert_exit(standalone, ExitCode.SUCCESS)
    assert standalone.stdout == f"{_PINNED_CODEX}\n".encode()


def test_codex_pin_probe_retries_shell_wrapper_after_empty_version(
    isolated_cli: HermeticEnv, clone_a: Path
) -> None:
    henv = isolated_cli
    henv.env["PATH"] = ".:/usr/bin:/bin"
    sub = clone_a / "sub"
    sub.mkdir()
    (clone_a / "runner").symlink_to("/bin/true")
    runner = sub / "runner"
    runner.write_text(f"#!/bin/sh\nprintf '%s\\n' '{_PINNED_CODEX}'\n", encoding="utf-8")
    runner.chmod(0o700)
    launcher = clone_a / "codex"
    launcher.write_text(
        f'#!/bin/sh\ncd {shlex.quote(str(sub))}\nexec runner dummy "$@"\n', encoding="utf-8"
    )
    launcher.chmod(0o700)
    henv.write_host_toml(_CONFIG_V1 + f"\n[hosts.codex]\nbinary = {json.dumps(str(launcher))}\n")

    result = _launch(henv, "codex", "--no-daemon", "--version", cwd=clone_a)

    _assert_exit(result, ExitCode.SUCCESS)
    assert result.stdout == f"{_PINNED_CODEX}\n"


@pytest.mark.parametrize(
    ("tmpdir", "probe_parent"),
    [
        pytest.param("tmp", "work/tmp", id="effective-cwd"),
        pytest.param("init_tmp", "init_tmp", id="caller-cwd-fallback"),
        pytest.param("missing", None, id="system-fallback"),
    ],
)
def test_codex_pin_probe_resolves_relative_tmpdir_after_chdir(
    isolated_cli: HermeticEnv, clone_a: Path, tmpdir: str, probe_parent: str | None
) -> None:
    henv = isolated_cli
    work = clone_a / "work"
    work.mkdir()
    if probe_parent is not None:
        (clone_a / probe_parent).mkdir()
    henv.env["TMPDIR"] = tmpdir

    binary = henv.root / "tools" / "codex"
    capture = henv.root / "codex-probe-tmpdir"
    binary.write_text(
        "#!/bin/sh\n"
        'if [ "$#" -eq 1 ] && [ "$1" = "--version" ]; then\n'
        f"    printf '%s' \"$TMPDIR\" > {shlex.quote(str(capture))}\n"
        "fi\n"
        f"printf '%s\\n' '{_PINNED_CODEX}'\n",
        encoding="utf-8",
    )
    binary.chmod(0o700)
    assert not binary.with_name("package.json").exists()
    henv.write_host_toml(_CONFIG_V1 + f"\n[hosts.codex]\nbinary = {json.dumps(str(binary))}\n")

    result = _launch(henv, "codex", "-C", "work", "--no-daemon", "--version", cwd=clone_a)

    _assert_exit(result, ExitCode.SUCCESS)
    assert result.stdout == f"{_PINNED_CODEX}\n"
    probe_dir = Path(capture.read_text(encoding="utf-8"))
    assert probe_dir.name.startswith("sheba-codex-probe-")
    if probe_parent is None:
        assert probe_dir.parent not in (clone_a / tmpdir, work / tmpdir)
    else:
        assert probe_dir.parent == clone_a / probe_parent


def test_codex_launch_reports_io_error_creating_version_probe_directory(
    isolated_cli: HermeticEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    henv = isolated_cli
    codex = _configured_fake_host(henv, "codex")
    assert not codex.binary.with_name("package.json").exists()
    args = ("--no-daemon", "--version")
    _assert_exit(_launch(henv, "codex", *args), 0)
    codex.capture.unlink()

    mkdir = os.mkdir
    failures = 0

    def fail_probe_mkdir(
        path: str | bytes | Path, mode: int = 0o777, *, dir_fd: int | None = None
    ) -> None:
        nonlocal failures
        directory = Path(os.fsdecode(path))
        if directory.parent == henv.root and directory.name.startswith("sheba-codex-probe-"):
            failures += 1
            raise OSError(errno.EIO, "injected Codex version probe mkdir failure")
        mkdir(path, mode, dir_fd=dir_fd)

    monkeypatch.chdir(henv.root)
    with (
        patch.dict(os.environ, henv.env, clear=True),
        patch.object(os, "mkdir", fail_probe_mkdir),
        patch.object(cli, "_print_error", wraps=cli._print_error) as report_error,
        patch.object(shims, "_exec_host", side_effect=AssertionError("unexpected native handoff")),
    ):
        status = main(["_launch", "--host", "codex", "--", *args])

    assert failures == 1
    assert status == ExitCode.IO_OR_CORRUPT_STATE
    assert isinstance(report_error.call_args.args[0], PathError)
    assert not codex.capture.exists()


@pytest.mark.parametrize(
    ("version", "args", "backend"),
    [
        pytest.param(
            "0.174.0", ("app-server", "--stdio"), "foreground app-server", id="older-app-server"
        ),
        pytest.param("0.172.0", (), "standalone", id="older-standalone"),
        pytest.param("0.180.0", (), "standalone", id="newer-standalone"),
        pytest.param(
            "0.180.0", ("app-server", "--stdio"), "foreground app-server", id="newer-foreground"
        ),
    ],
)
def test_codex_launch_requires_pinned_version_before_handoff(
    launch_catalog: HermeticEnv,
    clone_a: Path,
    version: str,
    args: tuple[str, ...],
    backend: str,
) -> None:
    henv = launch_catalog
    unpinned = _fake_host(henv, "codex", f"codex-cli {version}")
    assert not unpinned.binary.with_name("package.json").exists()
    _assert_exit(_export(henv), 0)

    result = _run_shim(henv, "sheba-codex", clone_a, *args)
    _assert_no_handoff(henv, unpinned, result, 4)
    assert _capture(unpinned)["argv"][1:] == ["--version"]
    assert f"verified {backend} isolation".encode() in result.stderr
    assert _launch_error(henv, "codex", clone_a, args).code == "unsupported_codex_backend"


@pytest.mark.parametrize(
    "entry,args",
    [
        pytest.param("codex-corp", (), id="granted-profile-shim"),
        pytest.param("codex-opt-in", (), id="opt-in-profile-shim"),
        pytest.param("sheba-codex", ("-p", "corp"), id="granted-cli-profile"),
        pytest.param("sheba-codex", ("-p", "opt-in"), id="opt-in-cli-profile"),
        pytest.param("sheba-codex", ("-m", "corp-fast"), id="granted-cli-model"),
        pytest.param("sheba-codex", ("-m", "opt-in-fast"), id="opt-in-cli-model"),
    ],
)
def test_codex_foreground_app_server_refuses_explicit_nonpublic_requests(
    launch_catalog: HermeticEnv,
    clone_a: Path,
    codex_host: FakeHost,
    entry: str,
    args: tuple[str, ...],
) -> None:
    henv = launch_catalog
    _grant_clone(henv, clone_a)
    _assert_exit(_export(henv), 0)
    result = _run_shim(henv, entry, clone_a, *args, "app-server", "--stdio")
    _assert_no_handoff(henv, codex_host, result, 4)


@pytest.mark.parametrize("entry", _CODEX_ENTRIES)
@pytest.mark.parametrize(
    "version,args",
    [
        pytest.param(_PINNED_CODEX, ("app-server", "daemon", "start"), id="managed-daemon"),
        pytest.param(_PINNED_CODEX, ("app-server", "proxy"), id="app-server-proxy"),
        pytest.param(_PINNED_CODEX, ("remote-control",), id="remote-control"),
        pytest.param(_PINNED_CODEX, ("exec-server",), id="exec-server"),
        pytest.param(_PINNED_CODEX, ("--remote", "https://remote.example.invalid"), id="remote"),
        pytest.param(_PINNED_CODEX, ("--code-mode-host", "remote"), id="code-mode-host"),
        pytest.param(_PINNED_CODEX, ("--worktree",), id="worktree"),
        pytest.param(_PINNED_CODEX, ("frobnicate",), id="unknown-subcommand"),
        pytest.param(_PINNED_CODEX, ("exec",), id="unverified-exec"),
        pytest.param(_PINNED_CODEX, ("review",), id="unverified-review"),
        pytest.param("codex-cli 0.171.0", (), id="unverified-bare"),
    ],
)
def test_codex_existing_managed_remote_and_unverified_backends_fail_closed(
    launch_catalog: HermeticEnv, clone_a: Path, entry: str, version: str, args: tuple[str, ...]
) -> None:
    henv = launch_catalog
    fake = _fake_host(henv, "codex", version)
    _grant_clone(henv, clone_a)
    _assert_exit(_export(henv), 0)
    _assert_no_handoff(henv, fake, _run_shim(henv, entry, clone_a, *args), 4)


def test_sc001_day_one_check_init_export_and_check_entry(
    isolated_cli: HermeticEnv, clone_a: Path, pi_host: FakeHost
) -> None:
    henv = isolated_cli
    project = clone_a / "sheba.toml"
    before = _snapshot(henv.root)
    initial = _report(run_sheba_subprocess(["check", "--json"], henv.env, cwd=clone_a))
    assert initial["declared"] is None
    assert initial["shim"]["status"] == "missing"
    assert _snapshot(henv.root) == before

    init = _report(run_sheba_subprocess(["init", "--json"], henv.env, cwd=clone_a))
    assert init["status"] == "created"
    assert Path(init["path"]) == project
    assert tomllib.loads(project.read_text(encoding="utf-8")) == {"schema_version": 1}
    after_init = _snapshot(henv.root)
    assert after_init.keys() - before.keys() == {project}
    assert {
        path: value for path, value in after_init.items() if path not in {project, clone_a}
    } == {path: value for path, value in before.items() if path != clone_a}

    preview = _report(_export(henv, "--dry-run", "--json", cwd=clone_a))
    assert preview["dry_run"] is True
    assert _snapshot(henv.root) == after_init
    assert not (henv.sheba_state_dir / "state.lock").exists()

    exported = _report(_export(henv, "--json", cwd=clone_a))
    assert exported["dry_run"] is False
    for report in (preview, exported):
        assert report["schema_version"] == 1
        assert report["bin_dir"] == str(henv.sheba_bin_dir)
        assert {entry["name"]: entry["host"] for entry in report["entries"]} == _DEFAULT_SHIMS
        for entry in report["entries"]:
            path = Path(entry["path"])
            assert path.is_absolute()
            assert path == (henv.sheba_bin_dir / entry["name"]).resolve(strict=True)
            assert entry["profile"] is None
            assert entry["action"] == "create"

    after_export = _snapshot(henv.root)
    checked = _report(
        _run(
            henv.root / "tools" / "sheba",
            henv,
            "check",
            "--host",
            "pi",
            "--entry",
            "t3:sheba-pi",
            "--json",
            cwd=clone_a,
        )
    )
    assert checked["entry"] == "t3:sheba-pi"
    assert checked["shim"] == {
        "name": "sheba-pi",
        "path": str(henv.sheba_bin_dir / "sheba-pi"),
        "status": "current",
    }
    assert _snapshot(henv.root) == after_export
    assert not pi_host.capture.exists()


@pytest.mark.parametrize("host", ["dsh", "agy"])
def test_phase5_adapters_register_independently_of_native_installation(host, isolated_cli):
    from sheba.hosts import get_adapter, list_adapters
    from sheba.types import CapabilityState, ResourceKind

    adapter = get_adapter(host)
    assert set(list_adapters()) == set(HostId)
    assert adapter.host_id == host
    assert adapter.capability().resource_state(None, "standalone", ResourceKind.SKILL) is (
        CapabilityState.UNVERIFIED
    )
    report = _report(
        run_sheba_subprocess(
            ["doctor", "--host", host, "--json"], isolated_cli.env, cwd=isolated_cli.root
        )
    )
    assert report["readiness"]["host_binary"]["version"] is None


def test_builtin_adapters_accept_host_adapter_protocol_calls() -> None:
    import typing

    from sheba.hosts import list_adapters
    from sheba.hosts.base import HostAdapter, NativeAuthFieldSpec

    required_overrides = frozenset(
        {
            "capability",
            "managed_fields",
            "native_auth_fields",
            "observe_readonly",
            "parse_args",
            "build_launch_projection",
            "check_multi_instance_models",
            "verify_write_window",
        }
    )
    exact_signature_checks = frozenset(
        {
            (HostId.PI, "native_auth_fields"),
            (HostId.DSH, "managed_fields"),
            (HostId.DSH, "native_auth_fields"),
        }
    )

    adapters = list_adapters()
    assert set(adapters) == set(HostId)
    for host, adapter in adapters.items():
        for name, method in inspect.getmembers(HostAdapter, inspect.isfunction):
            if name.startswith("_"):
                continue
            if name in required_overrides:
                assert getattr(type(adapter), name) is not method, (
                    f"{host.value}.{name} inherits HostAdapter stub instead of implementing it"
                )

            proto_params = tuple(inspect.signature(method).parameters.values())[1:]
            bound_method = getattr(adapter, name)
            adapter_signature = inspect.signature(bound_method)
            adapter_params = adapter_signature.parameters
            proto_hints = typing.get_type_hints(method)
            adapter_hints = typing.get_type_hints(bound_method)

            if (host, name) in exact_signature_checks:
                assert tuple(adapter_params.values()) == proto_params
                assert adapter_hints == proto_hints
            else:
                for param in proto_params:
                    assert param.name in adapter_params, f"{host.value}.{name} missing {param.name}"
                    actual = adapter_params[param.name]
                    assert actual.kind is param.kind
                    assert actual.default == param.default
                    assert adapter_hints.get(param.name) == proto_hints.get(param.name)
                assert adapter_hints.get("return") == proto_hints.get("return")

            pos_only = [p for p in proto_params if p.kind is inspect.Parameter.POSITIONAL_ONLY]
            pos_or_kw = [
                p for p in proto_params if p.kind is inspect.Parameter.POSITIONAL_OR_KEYWORD
            ]
            kw_only = [p for p in proto_params if p.kind is inspect.Parameter.KEYWORD_ONLY]
            has_var_pos = any(p.kind is inspect.Parameter.VAR_POSITIONAL for p in proto_params)
            has_var_kw = any(p.kind is inspect.Parameter.VAR_KEYWORD for p in proto_params)
            min_pos_only = sum(p.default is inspect.Parameter.empty for p in pos_only)
            max_pos = len(pos_only) + len(pos_or_kw)

            for include_optional in (False, True):
                min_pos = len(pos_only) if include_optional else min_pos_only
                for count in range(min_pos, max_pos + 1):
                    extra_pos = 1 if (include_optional and has_var_pos and count == max_pos) else 0
                    args = (None,) * (count + extra_pos)
                    remaining_pos_or_kw = pos_or_kw[max(0, count - len(pos_only)) :]
                    kwargs = {
                        param.name: None
                        for param in (*remaining_pos_or_kw, *kw_only)
                        if include_optional or param.default is inspect.Parameter.empty
                    }
                    if include_optional and has_var_kw:
                        kwargs["__protocol_extra_kw__"] = None
                    try:
                        adapter_signature.bind(*args, **kwargs)
                    except TypeError as exc:
                        pytest.fail(
                            f"{host.value}.{name} rejects a HostAdapter call: {exc}", pytrace=False
                        )

        assert (
            adapter.native_auth_fields(
                "target", native_config=None, declared_mcp_env_vars=frozenset({"DEMO_TOKEN"})
            )
            == ()
        )

    assert adapters[HostId.DSH].managed_fields("target") == ()
    assert adapters[HostId.PI].native_auth_fields(
        ".pi/settings.json",
        native_config=None,
        declared_mcp_env_vars=frozenset({"DEMO_TOKEN"}),
    ) == (NativeAuthFieldSpec(".pi/settings.json", "/apiKey"),)


@pytest.mark.parametrize("hosts", [("pi", "codex"), ("dsh", "agy")])
def test_phase2_manifest_decodes_same_record_schema_for_each_host(
    hosts: tuple[str, str], tmp_path: Path
) -> None:
    records = {
        f"sheba-{host}": {
            "name": f"sheba-{host}",
            "host": host,
            "profile": None,
            "sha256": "a" * 64,
            "sheba_bin": str(tmp_path / "sheba"),
        }
        for host in hosts
    }
    path = str(tmp_path / "bin")
    raw = json.dumps({"schema_version": 1, "directories": {path: records}}).encode()
    decoded = shim_state.parse_shim_manifest(raw)
    assert [record.host.value for record in decoded.directories[path].values()] == list(hosts)
    assert json.loads(shims.serialize_shim_manifest(decoded)) == json.loads(raw)


@pytest.mark.parametrize("host", ["pi", "codex", "dsh", "agy"])
def test_phase2_trusted_binary_lookup_uses_only_own_version_reader(
    host: str, hermetic_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sheba.types import HostHostConfig, MachineConfig

    henv = hermetic_env
    binary = henv.root / host
    binary.write_bytes(b"#!/bin/sh\nexit 0\n")
    binary.chmod(0o700)
    os.link(binary, henv.root / "hardlink")
    readers = {"pi": Mock(return_value="1.10.0"), "codex": Mock(return_value="0.179.0")}
    monkeypatch.setattr(shim_state, "read_pi_package_version", readers["pi"])
    monkeypatch.setattr(shim_state, "read_codex_package_version", readers["codex"])
    host_id = HostId(host)
    machine = MachineConfig(hosts={host_id: HostHostConfig(binary=str(binary))})

    if host in readers:
        path = shim_state.resolve_trusted_host_binary(
            host_id, host, str(henv.root), henv.env, machine
        )
        assert path == str(binary.resolve())
    else:
        with pytest.raises(ConflictOrDeniedError) as exc:
            shim_state.resolve_trusted_host_binary(host_id, host, str(henv.root), henv.env, machine)
        assert exc.value.code == "ambiguous_host_binary"
    assert {name: reader.call_count for name, reader in readers.items()} == {
        name: int(name == host) for name in readers
    }


def test_phase2_scoped_private_umask_restores_after_error() -> None:
    previous = os.umask(0o777)
    try:
        with pytest.raises(RuntimeError), safeio.scoped_private_umask():
            assert os.umask(0o077) == 0o077
            raise RuntimeError
        assert os.umask(0o777) == 0o777
    finally:
        os.umask(previous)


def test_phase2_private_state_is_born_under_private_umask(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original_open, original_mkdir = os.open, os.mkdir

    def open_private(path: str, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        fd = original_open(path, flags, mode, dir_fd=dir_fd)
        if flags & os.O_CREAT and path in {"state.lock", ".phase2-temp"}:
            assert stat.S_IMODE(os.fstat(fd).st_mode) == 0o600
            assert flags & os.O_CLOEXEC
        return fd

    def mkdir_private(path: str, mode: int = 0o777, *, dir_fd: int | None = None) -> None:
        original_mkdir(path, mode, dir_fd=dir_fd)
        if path in {"sheba", "v1", "elsewhere"}:
            assert stat.S_IMODE(os.lstat(path, dir_fd=dir_fd).st_mode) == 0o700

    monkeypatch.setattr(os, "open", open_private)
    monkeypatch.setattr(os, "mkdir", mkdir_private)
    state_dir = tmp_path / "sheba"
    previous = os.umask(0o777)
    try:
        with acquire_state_lock(state_dir) as fd:
            assert os.get_inheritable(fd) is False
            assert os.umask(0o777) == 0o777
            safeio.atomic_write_bytes(
                state_dir, "v1/manifest.json", b"{}", create_parents=True, temp_name=".phase2-temp"
            )
            assert os.umask(0o777) == 0o777
        safeio.ensure_private_dir(tmp_path / "elsewhere")
        assert os.umask(0o777) == 0o777
    finally:
        os.umask(previous)


@pytest.mark.parametrize(
    ("parent_mode", "child_mode", "populated", "recoverable"),
    [
        (0o2700, 0o2700, False, True),
        (0o700, 0o2700, False, False),
        (0o2700, 0o2700, True, False),
        (0o2700, 0o2750, False, False),
        (0o2700, 0o2755, False, False),
    ],
)
def test_phase2_interrupted_setgid_state_bootstrap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    parent_mode: int,
    child_mode: int,
    populated: bool,
    recoverable: bool,
) -> None:
    tmp_path.chmod(parent_mode)
    state_dir = tmp_path / "sheba"
    state_dir.mkdir()
    state_dir.chmod(child_mode)
    if populated:
        (state_dir / "unexpected").touch()
    assert stat.S_IMODE(state_dir.stat().st_mode) == child_mode

    with monkeypatch.context() as readonly:
        readonly.setattr(os, "fchmod", Mock(side_effect=AssertionError("read-only probe")))
        with pytest.raises(InvalidInputError) as exc:
            safeio.check_private_dir(state_dir)
        assert exc.value.exit_code == 2
        if recoverable:
            with safeio.try_acquire_existing_state_lock(state_dir) as fd:
                assert fd is None
            with pytest.raises(FileNotFoundError):
                safeio.safe_read_bytes(state_dir, "v1/manifest.json", require_root_mode=0o700)
        else:
            with (
                pytest.raises(InvalidInputError),
                safeio.try_acquire_existing_state_lock(state_dir),
            ):
                pytest.fail("accepted unsafe root")
            with pytest.raises(InvalidInputError):
                safeio.safe_read_bytes(state_dir, "v1/manifest.json", require_root_mode=0o700)
    assert stat.S_IMODE(state_dir.stat().st_mode) == child_mode
    assert not (state_dir / "state.lock").exists()
    if recoverable:
        with acquire_state_lock(state_dir):
            assert stat.S_IMODE(state_dir.stat().st_mode) == 0o700
            assert stat.S_IMODE((state_dir / "state.lock").stat().st_mode) == 0o600
    else:
        with pytest.raises(InvalidInputError):
            safeio.ensure_private_dir(state_dir)
        with pytest.raises(InvalidInputError), acquire_state_lock(state_dir):
            pytest.fail("accepted unsafe root")


def test_phase2_owned_dir_normalization_uses_fchmod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    owned = tmp_path / "owned"
    owned.mkdir()
    owned.chmod(0o755)
    parent_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        monkeypatch.setattr(os, "chmod", Mock(side_effect=AssertionError("path chmod")))
        fd = safeio._open_and_normalize_owned_dir_fd(parent_fd, owned.name)
        try:
            assert os.path.samestat(os.fstat(fd), owned.stat())
            assert stat.S_IMODE(os.fstat(fd).st_mode) == 0o700
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)


@pytest.mark.parametrize("fd_chmod_available", [True, False])
def test_phase2_unreadable_owned_dir_requires_fd_bound_normalization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fd_chmod_available: bool
) -> None:
    if fd_chmod_available and (not hasattr(os, "O_PATH") or not Path("/proc/self/fd").is_dir()):
        pytest.skip("requires Linux O_PATH and procfs")
    owned = tmp_path / "owned"
    owned.mkdir()
    owned.chmod(0)
    parent_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    original_open, original_chmod = os.open, os.chmod
    opath = getattr(os, "O_PATH", 0)

    def open_dir(path: str, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        if path == owned.name and not flags & opath and stat.S_IMODE(owned.stat().st_mode) == 0:
            raise PermissionError(errno.EACCES, "unreadable")
        return original_open(path, flags, mode, dir_fd=dir_fd)

    def chmod_fd_path(path: str, mode: int) -> None:
        assert fd_chmod_available
        assert path.startswith("/proc/self/fd/")
        assert os.path.samestat(os.stat(path), owned.stat())
        original_chmod(path, mode)

    try:
        with monkeypatch.context() as fault:
            fault.setattr(os, "open", open_dir)
            fault.setattr(os, "chmod", chmod_fd_path)
            if fd_chmod_available:
                fd = safeio._open_and_normalize_owned_dir_fd(parent_fd, owned.name)
                try:
                    assert stat.S_IMODE(os.fstat(fd).st_mode) == 0o700
                finally:
                    os.close(fd)
            else:
                fault.delattr(os, "O_PATH", raising=False)
                with pytest.raises(StateIOError) as exc:
                    safeio._open_and_normalize_owned_dir_fd(parent_fd, owned.name)
                assert exc.value.code == "corrupt_projection_index"
                assert stat.S_IMODE(owned.stat().st_mode) == 0
    finally:
        os.close(parent_fd)
        owned.chmod(0o700)


@pytest.mark.parametrize(
    "unsafe_entry",
    [".env", "sessions", "auth.json", "fifo", "symlink", "symlink-dir", "hardlink", "non-utf8"],
)
def test_phase2_skill_tree_rejects_unsafe_entries(
    skill_tree_factory: SkillTreeFactory, unsafe_entry: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = skill_tree_factory.unsafe(unsafe_entry)
    original_open = os.open
    unsafe_names = {
        "auth.json",
        "sessions",
        ".env",
        "pipe",
        "link.md",
        "link-dir",
        "linked-license",
    }
    if unsafe_entry == "hardlink":
        unsafe_names.add("LICENSE")

    def reject_unsafe_open(
        path: str, flags: int, mode: int = 0o777, *, dir_fd: int | None = None
    ) -> int:
        assert path not in unsafe_names
        return original_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", reject_unsafe_open)
    with pytest.raises(PathError) as exc:
        safeio.safe_read_skill_tree(root.parent, root.name)
    assert exc.value.exit_code == 2


@pytest.mark.parametrize(
    "limit", ["file-size", "package-size", "file-count", "entry-count", "depth"]
)
def test_phase2_skill_tree_enforces_inclusive_bounds(
    skill_tree_factory: SkillTreeFactory, limit: str
) -> None:
    within = skill_tree_factory.boundary(limit)
    entries = safeio.safe_read_skill_tree(within.parent, within.name)
    assert [name for name, _, _ in entries] == sorted(name for name, _, _ in entries)
    over = skill_tree_factory.boundary(limit, over=True)
    with pytest.raises(PathError) as exc:
        safeio.safe_read_skill_tree(over.parent, over.name)
    assert exc.value.exit_code == 2


def test_phase2_skill_tree_stops_streaming_at_entry_513(
    skill_tree_factory: SkillTreeFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = skill_tree_factory.wide_shallow()
    real_scandir = os.scandir
    visited = 0

    class BoundedScandir:
        def __init__(self, fd: int) -> None:
            assert isinstance(fd, int)
            self.entries = real_scandir(fd)

        def __enter__(self) -> BoundedScandir:
            return self

        def __exit__(self, *_: object) -> None:
            self.entries.close()

        def __iter__(self) -> BoundedScandir:
            return self

        def __next__(self) -> os.DirEntry[str]:
            nonlocal visited
            entry = next(self.entries)
            visited += 1
            assert visited <= 513
            return entry

    monkeypatch.setattr(os, "scandir", BoundedScandir)
    with pytest.raises(PathError):
        safeio.safe_read_skill_tree(root.parent, root.name)
    assert visited == 513


def _phase2_projection_record() -> Any:
    from sheba import types as t

    return t.ProjectionGeneration(
        generation="gen_" + "1" * 16,
        namespace_kind=t.ProjectionNamespaceKind.GRANT,
        namespace_dir="g-" + "2" * 16,
        clone_id="4" * 32,
        common_dir_realpath="/repo/.git",
        common_dir_dev=1,
        common_dir_ino=2,
        worktree_key="wt-" + "3" * 16,
        host=t.HostId.CODEX,
        host_version="0.179.0",
        entry_mode="standalone",
        renderer_format_version=1,
        profile_key="prof-default",
        selection_digest="a" * 64,
        host_writable_native=False,
        state=t.ProjectionGenerationState.RETIRING,
        pending_narrow=None,
        items=(),
        outputs=(),
    )


def _phase2_projection_path(gen: Any) -> str:
    return f"{gen.namespace_dir}/{gen.worktree_key}/{gen.host}/{gen.profile_key}/{gen.generation}"


def _phase2_directory_opens_only(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    original_open = os.open
    opened: list[str] = []

    def open_dir(path: str, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        assert flags & os.O_DIRECTORY and flags & os.O_NOFOLLOW
        opened.append(os.fspath(path))
        return original_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", open_dir)
    return opened


def test_phase2_whole_projection_removal_requires_exactly_one_authorization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sheba.types import ProjectionGenerationState

    gen = _phase2_projection_record()
    root = tmp_path / "projected"
    rel = _phase2_projection_path(gen)
    tree = root / rel
    (tree / "native").mkdir(parents=True, mode=0o700)
    root.chmod(0o700)
    for prefix in (tree, *tree.parents):
        if prefix == root:
            break
        prefix.chmod(0o700)
    payload = tree / "native" / "config.toml"
    payload.write_bytes(b"data")
    payload.chmod(0o400)

    opened = _phase2_directory_opens_only(monkeypatch)
    for path, authorization in (
        (rel, {}),
        (rel, {"generation": gen, "retired_tombstones": (rel,)}),
        (rel, {"retired_tombstones": ()}),
        (rel, {"retired_tombstones": f"prefix/{rel}/suffix"}),
        (rel + ".staging", {"retired_tombstones": (rel + ".staging",)}),
        (rel + "/native", {"generation": gen}),
        (rel, {"generation": replace(gen, state=ProjectionGenerationState.LIVE)}),
    ):
        with pytest.raises(StateIOError) as exc:
            safeio.safe_remove_owned_projection_tree(root, path, **authorization)
        assert exc.value.code == "corrupt_projection_index"
        assert payload.exists()
        assert opened == []
    safeio.safe_remove_owned_projection_tree(root, rel, generation=gen)
    assert not tree.exists()
    assert stat.S_IMODE(tree.parent.stat().st_mode) == 0o500


def test_phase2_writable_retirement_contention_reseals_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gen = replace(_phase2_projection_record(), host_writable_native=True)
    root = tmp_path / "projected"
    rel = _phase2_projection_path(gen)
    tree = root / rel
    sessions = tree / "native" / "sessions"
    sessions.mkdir(parents=True)
    root.chmod(0o700)
    for prefix in tree.parents:
        if prefix == root:
            break
        prefix.chmod(0o700)
    transcript = sessions / "synthetic.jsonl"
    transcript.write_bytes(b"synthetic\n")
    original_rmdir = os.rmdir

    def contended_rmdir(path: str, *, dir_fd: int | None = None) -> None:
        if path == "sessions":
            raise OSError(errno.ENOTEMPTY, "injected writer contention")
        original_rmdir(path, dir_fd=dir_fd)

    opened = _phase2_directory_opens_only(monkeypatch)
    with monkeypatch.context() as fault:
        fault.setattr(os, "rmdir", contended_rmdir)
        with pytest.raises(safeio.ActiveHostWriterContentionError) as exc:
            safeio.safe_remove_owned_projection_tree(root, rel, generation=gen)
        assert exc.value.code == "active_host_writer_contention"
        assert exc.value.exit_code == 4
    assert not transcript.exists()
    assert "sessions" in opened
    assert stat.S_IMODE(tree.parent.stat().st_mode) == 0o500
    safeio.safe_remove_owned_projection_tree(root, rel, retired_tombstones=(rel,))
    assert not tree.exists()
    assert stat.S_IMODE(tree.parent.stat().st_mode) == 0o500


def test_phase2_subtree_removal_only_allows_narrowing_targets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sheba.types import PendingNarrowIntent, ProjectionGenerationState

    keep, remove = "it_" + "a" * 16, "it_" + "b" * 16
    gen = replace(
        _phase2_projection_record(),
        state=ProjectionGenerationState.NARROWING,
        pending_narrow=PendingNarrowIntent((keep,), (remove,), ()),
    )
    root = tmp_path / "projected"
    tree = root / _phase2_projection_path(gen)
    for rel in ("native", "native.narrowing", f"items/{keep}", f"items/{remove}"):
        sub = tree / rel
        sub.mkdir(parents=True, mode=0o700)
        payload = sub / "data"
        payload.write_bytes(b"data")
        payload.chmod(0o400)
        sub.chmod(0o500)
    for path in (tree / "items", tree, *tree.parents):
        path.chmod(0o700)
        if path == root:
            break
    (tree / "items").chmod(0o500)

    opened = _phase2_directory_opens_only(monkeypatch)
    for record, rel in (
        (gen, "items"),
        (gen, f"items/{keep}"),
        (gen, f"items/{remove}/data"),
        (replace(gen, state=ProjectionGenerationState.LIVE), "native"),
        (replace(gen, pending_narrow=None), "native"),
        (replace(gen, generation=gen.generation + ".staging"), "native"),
        (replace(gen, host_writable_native=True), "native"),
    ):
        with pytest.raises(StateIOError):
            safeio.safe_remove_owned_projection_subtree(root, record, rel)
        assert opened == []
    for rel in ("native", "native.narrowing", f"items/{remove}"):
        safeio.safe_remove_owned_projection_subtree(root, gen, rel)
        assert not (tree / rel).exists()
    assert (tree / "items" / keep / "data").exists()
    assert keep not in opened
    assert stat.S_IMODE((tree / "items").stat().st_mode) == 0o500


def test_phase2_git_worktree_detection_uses_both_ancestor_chains_without_opening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stray = tmp_path / "stray"
    (stray / ".git").mkdir(parents=True)
    outer = tmp_path / "outer"
    (outer / ".git" / "objects").mkdir(parents=True)
    inner = outer / "inner"
    (inner / ".git").mkdir(parents=True)
    linked = tmp_path / "linked"
    linked.mkdir()
    (linked / ".git").write_bytes(b"gitdir: ../outer/.git/worktrees/linked\n")
    alias = tmp_path / "alias"
    alias.symlink_to(inner, target_is_directory=True)
    link_out = outer / "leave"
    link_out.symlink_to(stray, target_is_directory=True)
    loop = outer / "loop"
    loop.symlink_to(loop.name)
    binary = inner / "binary"
    binary.touch()

    monkeypatch.setattr(os, "open", Mock(side_effect=AssertionError("opened metadata")))
    for path in (
        outer,
        binary,
        inner / "missing",
        linked,
        alias / "missing",
        link_out / "missing",
        loop / "missing",
    ):
        assert safeio.is_inside_any_git_worktree(path), path
    assert not safeio.is_inside_any_git_worktree(stray / "missing")


def test_phase2_projected_root_overlap_three_checks_are_zero_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_home = tmp_path / "local-state"
    env = {"HOME": str(tmp_path / "home"), "XDG_STATE_HOME": str(state_home)}
    current = state_home / "sheba" / "projected"
    foreign = tmp_path / "foreign-state" / "sheba"
    (foreign / "projected").mkdir(parents=True)
    (foreign / "state.lock").touch()
    foreign_link = tmp_path / "foreign-link"
    foreign_link.symlink_to(foreign / "projected", target_is_directory=True)
    grammar = tmp_path / "unmarked" / "projected"

    monkeypatch.setattr(os, "open", Mock(side_effect=AssertionError("opened metadata")))
    for path in (
        current,
        current.parent,
        current / "missing",
        foreign_link / "missing",
        foreign,
        foreign.parent,
        foreign / "projected" / "prefix",
        grammar / "g-0123456789abcdef",
        grammar / "w-0123456789abcdef" / "other",
        grammar / "public" / "agy" / "prof-default" / ("gen_" + "a" * 16 + ".staging"),
    ):
        assert safeio.paths_overlap_projection_root((None, path), env), path
    for path in (
        tmp_path / "home" / ".codex",
        current.parent / "unrelated",
        foreign / "sibling",
        foreign.parent / "sibling",
        grammar / "public" / "other",
        grammar / "w-0123456789abcdeg",
    ):
        assert not safeio.paths_overlap_projection_root((path,), env), path


def test_phase2_projected_root_grammar_can_deny_without_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env = {"XDG_STATE_HOME": str(tmp_path / "state")}
    candidate = tmp_path / "foreign" / "projected" / "w-0123456789abcdef" / "native"
    monkeypatch.setattr(os, "lstat", Mock(side_effect=AssertionError("inspected metadata")))
    assert safeio.paths_overlap_projection_root((candidate,), env)


def test_phase2_interrupted_transitional_projection_cleanup_modes(tmp_path: Path) -> None:
    from sheba.types import PendingNarrowIntent, ProjectionGenerationState

    # PREPARING (.staging and <gen>) and read-only RETIRING allow 0400/0500/0600/0700 files.
    for idx, (state, suffix, writable) in enumerate(
        (
            (ProjectionGenerationState.PREPARING, ".staging", False),
            (ProjectionGenerationState.PREPARING, "", True),
            (ProjectionGenerationState.RETIRING, "", False),
        )
    ):
        root = tmp_path / f"case-{idx}" / "projected"
        gen = replace(_phase2_projection_record(), state=state, host_writable_native=writable)
        rel = _phase2_projection_path(gen) + suffix
        tree = root / rel
        sub = tree / "native"
        sub.mkdir(parents=True, exist_ok=True)
        for path in (tree, *tree.parents):
            path.chmod(0o700)
            if path == root:
                break
        sub.chmod(0o700)
        for mode in (0o400, 0o500, 0o600, 0o700):
            leaf = sub / f"f-{mode:o}"
            leaf.write_bytes(b"payload")
            leaf.chmod(mode)
        safeio.safe_remove_owned_projection_tree(root, rel, generation=gen)
        assert not tree.exists()
        assert stat.S_IMODE(tree.parent.stat().st_mode) == 0o500

    # Narrowing native/ and native.narrowing/ accept 0600/0700; items/<removed> stays 0400/0500.
    root = tmp_path / "narrow" / "projected"
    keep, remove = "it_" + "a" * 16, "it_" + "b" * 16
    narrow = replace(
        _phase2_projection_record(),
        state=ProjectionGenerationState.NARROWING,
        host_writable_native=False,
        pending_narrow=PendingNarrowIntent((keep,), (remove,), ()),
    )
    tree = root / _phase2_projection_path(narrow)
    for rel, mode in (
        ("native", 0o600),
        ("native.narrowing", 0o600),
        (f"items/{remove}", 0o600),
    ):
        sub = tree / rel
        sub.mkdir(parents=True, exist_ok=True)
        sub.chmod(0o700)
        leaf = sub / "data"
        leaf.write_bytes(b"payload")
        leaf.chmod(mode)
    for path in (tree / "items", tree, *tree.parents):
        path.chmod(0o700)
        if path == root:
            break
    safeio.safe_remove_owned_projection_subtree(root, narrow, "native")
    safeio.safe_remove_owned_projection_subtree(root, narrow, "native.narrowing")
    assert not (tree / "native").exists()
    assert not (tree / "native.narrowing").exists()
    with pytest.raises(StateIOError):
        safeio.safe_remove_owned_projection_subtree(root, narrow, f"items/{remove}")
    assert (tree / "items" / remove / "data").exists()


@pytest.mark.parametrize("host_name", ["pi", "codex"])
def test_phase2_projected_root_precedes_private_instance_denial(
    v02_env: HermeticEnv, host_name: str
) -> None:
    from sheba.hosts import get_adapter
    from sheba.types import EffectiveResolution, HostId

    host_id = HostId(host_name)
    projected_native = (
        v02_env.xdg_state
        / "sheba"
        / "projected"
        / "g-0123456789abcdef"
        / "wt-0123456789abcdef"
        / host_name
        / "prof-default"
        / "gen_0123456789abcdef"
        / "native"
    )
    projected_native.mkdir(parents=True)
    v02_env.write_host_toml(
        "schema_version = 1\n\n"
        f"[hosts.{host_name}.instances.corp]\n"
        f"root_dir = {json.dumps(str(projected_native))}\n"
        'visibility = "granted-projects"\n'
    )
    env = dict(v02_env.env)
    if host_id is HostId.PI:
        env["PI_CODING_AGENT_DIR"] = str(projected_native)
    else:
        env["CODEX_HOME"] = str(projected_native)
    loaded = load_config(env=env, cwd=v02_env.root)
    assert loaded is not None
    assert (host_id, "corp") in loaded.instances
    adapter = get_adapter(host_id)
    with pytest.raises(ConflictOrDeniedError) as obs_exc:
        adapter.observe_readonly(str(v02_env.root), env, loaded)
    assert obs_exc.value.code == "projected_root_reuse_denied"
    resolution = EffectiveResolution(
        host=host_id,
        effective_cwd=str(v02_env.root),
        subcommand="interactive",
        provider=None,
        model=None,
        instance=None,
        plugins_enabled=(),
        plugins_disabled=(),
        provenance={},
        env_vars_to_scrub=frozenset(),
        authorization_verdict="allowed",
    )
    with pytest.raises(ConflictOrDeniedError) as ready_exc:
        adapter.effective_native_readiness_readonly(str(v02_env.root), env, loaded, resolution)
    assert ready_exc.value.code == "projected_root_reuse_denied"


def test_phase2_skill_tree_utf8_filename_under_ascii_locale(tmp_path: Path) -> None:
    pkg = tmp_path / "pkg"
    notes = pkg / "notes"
    notes.mkdir(parents=True)
    (notes / "résumé.md").write_bytes("Summary: café\n".encode())
    bad = tmp_path / "bad"
    bad.mkdir()
    fd = os.open(os.fsencode(bad) + b"/bad-\xff.md", os.O_CREAT | os.O_WRONLY, 0o600)
    os.close(fd)

    script = (
        "from sheba.safeio import PathError, safe_read_skill_tree\n"
        f"entries = safe_read_skill_tree({str(tmp_path)!r}, 'pkg')\n"
        "assert [(rel, data) for rel, data, _ in entries] == "
        "[('notes/r\\u00e9sum\\u00e9.md', 'Summary: caf\\u00e9\\n'.encode('utf-8'))]\n"
        "try:\n"
        f"    safe_read_skill_tree({str(tmp_path)!r}, 'bad')\n"
        "except PathError:\n"
        "    pass\n"
        "else:\n"
        "    raise AssertionError('non-UTF-8 entry should fail')\n"
    )
    proc = subprocess.run(
        [sys.executable, "-X", "utf8=0", "-c", script],
        env={"PATH": os.environ.get("PATH", ""), "LC_ALL": "C", "LANG": "C"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_phase2_evidence_not_run_and_closed_serialization_and_version_validation() -> None:
    from sheba.hosts.base import serialize_host_resource_evidence
    from sheba.types import (
        CapabilityState,
        ExecutionStatus,
        HostAdapterCapability,
        HostId,
        HostResourceEvidence,
        InvalidInputError,
        ResourceKind,
    )

    with pytest.raises(InvalidInputError):
        serialize_host_resource_evidence(
            HostResourceEvidence(
                host=HostId.CODEX,
                version=None,
                binary_sha256=None,
                entry_mode="standalone",
                resource_kind=ResourceKind.SKILL,
                mcp_transport=None,
                projected=CapabilityState.UNVERIFIED,
                enumerated=CapabilityState.UNVERIFIED,
                selected=CapabilityState.PASSED,
                execution_status=ExecutionStatus.NOT_RUN,
                capability_state=CapabilityState.UNVERIFIED,
                unmet_reason=None,
                evidence_notes="not executed",
            )
        )

    @dataclass(frozen=True)
    class ExtendedEvidence(HostResourceEvidence):
        debug_context: str = "internal"

    serialized = serialize_host_resource_evidence(
        ExtendedEvidence(
            host=HostId.DSH,
            version=None,
            binary_sha256=None,
            entry_mode="standalone",
            resource_kind=ResourceKind.SKILL,
            mcp_transport=None,
            projected=CapabilityState.UNVERIFIED,
            enumerated=CapabilityState.UNVERIFIED,
            selected=CapabilityState.UNVERIFIED,
            execution_status=ExecutionStatus.NOT_RUN,
            capability_state=CapabilityState.UNVERIFIED,
            unmet_reason=None,
            evidence_notes="not executed",
        )
    )
    assert "debug_context" not in serialized
    assert len(serialized) == 13

    for bad_versions in (("",), ("0.179.0-β",), ("0.179.0 extra",)):
        with pytest.raises(InvalidInputError):
            HostAdapterCapability(
                host=HostId.CODEX,
                pinned_version="0.179.0",
                subcommand_matrix={},
                accepted_launch_versions=bad_versions,
            )
    with pytest.raises(InvalidInputError):
        HostAdapterCapability(host=HostId.CODEX, pinned_version="", subcommand_matrix={})


@pytest.mark.parametrize("changed", ["global", "machine", "project", "skill"])
def test_projected_launch_rechecks_exact_bound_inputs(
    v02_env, worktree_fixtures, fake_hosts, skill_tree_factory, changed
) -> None:
    from test_resources import (
        _fixture_codex_cli,
        _projection_resource_catalog,
        _projection_selection,
    )

    env, repo = v02_env, worktree_fixtures.main
    skill = skill_tree_factory.corp_runbook()
    _projection_resource_catalog(env, skill)
    _projection_selection(repo, "skill")
    _assert_exit(run_sheba_subprocess(["grant"], env.env, cwd=repo), 0)
    changed_path = {
        "global": env.sheba_global_dir / "config.toml",
        "machine": env.sheba_config_dir / "host.toml",
        "project": repo / "sheba.toml",
        "skill": skill / "SKILL.md",
    }[changed]
    setup = f"""
from contextlib import contextmanager
from pathlib import Path
from sheba import shims
original_lock = shims.acquire_state_lock

@contextmanager
def lock_with_changed_input(path):
    with original_lock(path) as fd:
        with Path({str(changed_path)!r}).open("ab") as source:
            source.write(b"\\n# Changed after planning\\n")
        yield fd

shims.acquire_state_lock = lock_with_changed_input
"""
    result = _fixture_codex_cli(
        env.env,
        repo,
        fake_hosts["codex"].version,
        "_launch",
        "--host",
        "codex",
        "--",
        extra_setup=setup,
    )
    _assert_exit(result, 4)
    assert "launch inputs changed" in result.stderr
    assert not fake_hosts["codex"].capture.exists()
    assert not (env.sheba_state_dir / "projected").exists()
    assert not (env.sheba_state_dir / "v1/projections.json").exists()


@pytest.mark.parametrize("preexisting", ["live", "retiring", "stale", "recreated-tombstone"])
def test_projected_launch_missing_mcp_env_only_commits_existing_cleanup(
    v02_env, worktree_fixtures, fake_hosts, skill_tree_factory, preexisting
) -> None:
    from sheba.resources import projections
    from sheba.tomledit import commit_host_toml_edits
    from sheba.types import ProjectionGenerationState
    from test_resources import (
        _fixture_codex_cli,
        _generation_directory,
        _projection_index,
        _projection_resource_catalog,
        _projection_selection,
    )

    env, repos = v02_env, worktree_fixtures
    host = fake_hosts["codex"]
    _projection_resource_catalog(env, skill_tree_factory.corp_runbook())
    _projection_selection(repos.main, "skill")
    _projection_selection(repos.unrelated, "mcp")
    _assert_exit(run_sheba_subprocess(["grant"], env.env, cwd=repos.main), 0)
    _assert_exit(
        run_sheba_subprocess(
            ["grant", "--scope", "mcp_env:corp_jira"], env.env, cwd=repos.unrelated
        ),
        0,
    )
    launch_args = ("_launch", "--host", "codex", "--")
    _assert_exit(_fixture_codex_cli(env.env, repos.main, host.version, *launch_args), 0)
    index = _projection_index(env)
    (old,) = index.generations
    path = _generation_directory(env, old)
    if preexisting == "retiring":
        with acquire_state_lock(env.sheba_state_dir):
            projections.save_projection_index_locked(
                env.sheba_state_dir,
                replace(
                    index, generations=(replace(old, state=ProjectionGenerationState.RETIRING),)
                ),
            )
    elif preexisting == "stale":
        commit_host_toml_edits(env.sheba_config_dir, remove_tables=[("grants", old.clone_id)])
    elif preexisting == "recreated-tombstone":
        with acquire_state_lock(env.sheba_state_dir):
            projections.retire_projection_locked(env.sheba_state_dir, old.generation)
        path.parent.chmod(0o700)
        (path / "native").mkdir(parents=True, mode=0o700)
        path.chmod(0o700)
        (path / "native/config.toml").write_text("# Writer recreated this\n", encoding="utf-8")

    host_toml = env.sheba_config_dir / "host.toml"
    with host_toml.open("a", encoding="utf-8") as stream:
        stream.write(f"""
[mcps.disabled-private]
transport = "stdio"
command = {json.dumps(str(host.binary))}
env_var = "CORP_JIRA_TOKEN"
""")
    index_path = env.sheba_state_dir / "v1/projections.json"
    before, capture = index_path.read_bytes(), host.capture.read_bytes()
    failed = _fixture_codex_cli(
        env.env | {"CORP_JIRA_TOKEN": "synthetic-ticket-value"},
        repos.unrelated,
        host.version,
        *launch_args,
    )
    _assert_exit(failed, 3)
    assert "MCP environment variable" in failed.stderr
    assert host.capture.read_bytes() == capture
    if preexisting == "live":
        assert index_path.read_bytes() == before
        assert _projection_index(env) == index
        assert path.is_dir()
    else:
        assert _projection_index(env).generations == ()
        assert not path.exists()
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o500
    assert not list((env.sheba_state_dir / "projected").rglob("*.staging"))
    assert {p.name for p in (env.sheba_state_dir / "projected").rglob("gen_*")} == (
        {old.generation} if preexisting == "live" else set()
    )


@pytest.mark.parametrize(
    ("with_interrupted_projection", "grant_dependent"),
    [(False, False), (True, False), (True, True)],
)
def test_resource_free_launch_scrubs_disabled_private_direct_mcp(
    v02_env, worktree_fixtures, fake_hosts, with_interrupted_projection, grant_dependent
) -> None:
    from sheba.resources import projections
    from sheba.types import ProjectionGenerationState
    from test_resources import _fixture_codex_cli, _generation_directory, _projection_index

    env, repo = v02_env, worktree_fixtures.main
    host = fake_hosts["codex"]
    args = ("_launch", "--host", "codex", "--")
    config = env.write_host_toml(f"""
[mcps.disabled-private]
transport = "stdio"
command = {json.dumps(str(host.binary))}
env_var = "PRIVATE_MCP_ENV"
""")
    if grant_dependent:
        with config.open("a", encoding="utf-8") as stream:
            stream.write(
                '\n[mcp_env.inactive]\nenv_var = "RETAINED_FIXTURE_REF"\nvisibility = '
                '"granted-projects"\n'
            )
        _assert_exit(
            run_sheba_subprocess(["grant", "--scope", "mcp_env:inactive"], env.env, cwd=repo), 0
        )
    index_path = env.sheba_state_dir / "v1/projections.json"
    before = None
    if with_interrupted_projection:
        source = env.write_global_config(
            '[rules.notes]\ntext = "Public rule"\nenabled_by_default = true\n'
        )
        _assert_exit(_fixture_codex_cli(env.env, repo, host.version, *args), 0)
        index = _projection_index(env)
        live = index.generations[0]
        with acquire_state_lock(env.sheba_state_dir):
            projections.save_projection_index_locked(
                env.sheba_state_dir,
                replace(
                    index, generations=(replace(live, state=ProjectionGenerationState.RETIRING),)
                ),
            )
        before = index_path.read_bytes()
        source.unlink()
    final_env = env.env | {"PRIVATE_MCP_ENV": "fixture-only"}
    if grant_dependent:
        final_env["RETAINED_FIXTURE_REF"] = "granted-fixture"
    result = _fixture_codex_cli(final_env, repo, host.version, *args)
    _assert_exit(result, 0)
    captured = json.loads(host.capture.read_bytes())["env"]
    assert captured["CODEX_HOME"] == str(env.codex_home)
    assert "PRIVATE_MCP_ENV" not in captured
    assert ("RETAINED_FIXTURE_REF" in captured) is grant_dependent
    if with_interrupted_projection:
        assert index_path.read_bytes() == before
        assert _generation_directory(env, live).exists()
    else:
        assert not env.sheba_state_dir.exists()


@pytest.mark.parametrize("same_state", [True, False])
def test_projection_root_reuse_is_denied_before_any_native_open(
    v02_env, worktree_fixtures, fake_hosts, skill_tree_factory, same_state
) -> None:
    from sheba.hosts import get_adapter
    from test_resources import (
        _fixture_codex_cli,
        _generation_directory,
        _projection_index,
        _projection_resource_catalog,
        _projection_selection,
    )

    env, repos = v02_env, worktree_fixtures
    host = fake_hosts["codex"]
    _projection_resource_catalog(env, skill_tree_factory.corp_runbook())
    _projection_selection(repos.main, "skill")
    _assert_exit(run_sheba_subprocess(["grant"], env.env, cwd=repos.main), 0)
    _assert_exit(
        _fixture_codex_cli(env.env, repos.main, host.version, "_launch", "--host", "codex", "--"), 0
    )
    root = _generation_directory(env, _projection_index(env).generations[0])
    (root / "native/config.toml").write_text("# guarded canary\n", encoding="utf-8")
    original_capture = host.capture.read_bytes()
    alternate = env.env.copy()
    if not same_state:
        alternate["XDG_STATE_HOME"] = str(env.root / "disjoint-state-home")
    injected = alternate | {"CODEX_HOME": str(root / "native")}
    for command in (
        ["_launch", "--host", "codex", "--"],
        ["check", "--host", "codex", "--json"],
        ["doctor", "--host", "codex", "--json"],
    ):
        result = run_cli_with_dual_audit(
            command,
            injected,
            cwd=repos.unrelated,
            log_dir=env.root,
            stop_at_binary=host.binary,
        )
        assert result.returncode == 4, result.stderr
        if command[0] != "_launch":
            assert json.loads(result.stderr)["error"]["code"] == "projected_root_reuse_denied"
        assert not result.strace_handoff
        assert not any(
            event.resolved_path and Path(event.resolved_path).is_relative_to(root)
            for event in (*result.audit_events, *result.strace_events)
        )
    assert host.capture.read_bytes() == original_capture

    alias = env.root / "symlink-native"
    alias.symlink_to(root / "native", target_is_directory=True)
    for kind, key, location in (
        (HostId.CODEX, "CODEX_HOME", alias),
        (HostId.PI, "PI_CODING_AGENT_DIR", root / "native"),
    ):
        adapter = get_adapter(kind)
        environment = alternate | {key: str(location)}
        resolution = resolve_effective(
            None,
            effective_cwd=str(repos.unrelated),
            env=environment,
            host=kind,
        )
        for hook, args in (
            (adapter.observe_readonly, ()),
            (adapter.effective_native_readiness_readonly, (resolution,)),
        ):
            with pytest.raises(ConflictOrDeniedError) as caught:
                hook(str(repos.unrelated), environment, None, *args)
            assert caught.value.code == "projected_root_reuse_denied"
        _assert_exit(
            run_sheba_subprocess(
                ["_launch", "--host", kind, "--"], environment, cwd=repos.unrelated
            ),
            4,
        )

    with (env.sheba_config_dir / "host.toml").open("a", encoding="utf-8") as config:
        config.write(f"\n[hosts.codex]\ncodex_home = {json.dumps(str(root / 'native'))}\n")
    result = run_sheba_subprocess(
        ["check", "--host", "codex", "--json"],
        alternate,
        cwd=repos.unrelated,
    )
    _assert_exit(result, 4)
    assert json.loads(result.stderr)["error"]["code"] == "projected_root_reuse_denied"


def test_projection_marker_only_reuse_check_never_opens_candidate_files(v02_env) -> None:
    env = v02_env
    other_state = env.xdg_state
    prior = env.sheba_state_dir
    projected = prior / "projected"
    custom = projected / "custom-subdir"
    harmless = prior / "harmless-sibling"
    default_codex = env.home / ".codex"
    for directory in (custom, harmless, default_codex):
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "config.toml").write_bytes(b"# candidate open canary\n")
    (prior / "state.lock").touch()
    current_env = env.env | {"XDG_STATE_HOME": str(env.root / "new-state")}
    setup = f"""
from sheba.safeio import paths_overlap_projection_root
for path in {tuple(map(str, (prior, other_state, custom)))!r}:
    assert paths_overlap_projection_root((path,), os.environ)
for path in {tuple(map(str, (harmless, default_codex)))!r}:
    assert not paths_overlap_projection_root((path,), os.environ)
raise SystemExit(0)
"""
    result = run_cli_with_dual_audit(
        ["check"],
        current_env,
        cwd=env.root,
        log_dir=env.root,
        subprocess_setup=setup,
    )
    assert result.returncode == 0, result.stderr
    assert not any(
        event.resolved_path and Path(event.resolved_path).name == "config.toml"
        for event in (*result.audit_events, *result.strace_events)
    )


@pytest.mark.parametrize("mode", ["granted-model", "granted-env", "projection"])
@pytest.mark.parametrize("launch_first", [True, False], ids=["launch-first", "revoke-first"])
def test_revoke_serializes_with_cloexec_launch_handoff(
    v02_env, worktree_fixtures, fake_hosts, cross_process_pause, mode, launch_first
) -> None:
    from conftest import install_fixture_sheba_launcher

    env, repo = v02_env, worktree_fixtures.main
    host = fake_hosts["codex"]
    env.write_global_config("""
[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
""")
    private = {
        "granted-model": """
[models.private]
provider = "openai"
remote_id = "fixture-model"
visibility = "granted-projects"
""",
        "granted-env": """
[mcp_env.inactive]
env_var = "REVOKABLE_FIXTURE_REF"
visibility = "granted-projects"
""",
        "projection": """
[rules.private]
text = "Private fixture projection"
visibility = "granted-projects"
""",
    }
    selections = {
        "granted-model": 'default_model = "private"\n',
        "granted-env": "",
        "projection": 'rules_enable = ["private"]\n',
    }
    env.write_host_toml(private[mode])
    (repo / "sheba.toml").write_text("schema_version = 1\n" + selections[mode], encoding="utf-8")
    _assert_exit(run_sheba_subprocess(["grant"], env.env, cwd=repo), 0)
    handoff_env = env.env | {"REVOKABLE_FIXTURE_REF": "fixture-value"}
    pause = cross_process_pause
    setup = f"""
from pathlib import Path
from conftest import CrossProcessPause
pause = CrossProcessPause(Path({str(pause.reached_file)!r}), Path({str(pause.release_file)!r}))
"""
    wait_for_host_exit = env.root / "host-exit"
    if launch_first:
        # Keep the native process alive after exec so revocation must depend on CLOEXEC.
        host.binary.write_text(
            host.binary.read_text(encoding="utf-8").rsplit("raise SystemExit(0)", 1)[0]
            + f"""
import time
deadline = time.monotonic() + 10
while not os.path.exists({str(wait_for_host_exit)!r}):
    assert time.monotonic() < deadline
    time.sleep(0.01)
""",
            encoding="utf-8",
        )
        setup += """
original = os.execve

def wait_for_revoke(binary, argv, environment):
    pause.checkpoint()
    original(binary, argv, environment)

os.execve = wait_for_revoke
"""
    else:
        setup += """
from sheba import shims
original = shims.acquire_state_lock

def wait_for_revoke(state):
    pause.checkpoint()
    return original(state)

shims.acquire_state_lock = wait_for_revoke
"""
    launcher = install_fixture_sheba_launcher(
        env.root / "handoff",
        codex_version=host.version,
        extra_setup=setup,
    )
    proc = subprocess.Popen(
        [str(launcher), "_launch", "--host", "codex", "--"],
        env=handoff_env,
        cwd=repo,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        pause.wait_until_reached()
        first = run_sheba_subprocess(["grant", "--revoke", "--json"], env.env, cwd=repo)
        assert first.returncode == (4 if launch_first else 0), first.stderr
        if launch_first:
            assert json.loads(first.stderr)["error"]["code"] == "lock_busy"
        pause.release()
        if launch_first:
            replace(pause, reached_file=host.capture).wait_until_reached()
            assert proc.poll() is None
            second = run_sheba_subprocess(["grant", "--revoke", "--json"], env.env, cwd=repo)
            _assert_exit(second, 0)
            wait_for_host_exit.touch()
        stdout, stderr = proc.communicate(timeout=15)
        assert proc.returncode == (0 if launch_first else 4), stderr
        assert not stdout
        if not launch_first:
            assert not host.capture.exists()
        elif mode == "granted-env":
            assert (
                json.loads(host.capture.read_bytes())["env"]["REVOKABLE_FIXTURE_REF"]
                == "fixture-value"
            )
        if mode != "projection" or not launch_first:
            assert not (env.sheba_state_dir / "projected").exists()
            assert not (env.sheba_state_dir / "v1/projections.json").exists()
    finally:
        pause.release()
        wait_for_host_exit.touch()
        if proc.poll() is None:
            proc.kill()
            proc.communicate(timeout=10)


@pytest.mark.parametrize(
    "location",
    ["active-worktree", "unrelated-worktree", "root-uid", "exec-error", "destination-swap"],
)
def test_projected_handoff_guards_and_exec_failure_retirement(
    v02_env, worktree_fixtures, fake_hosts, location
) -> None:
    from test_resources import _fixture_codex_cli, _projection_index

    env, repos = v02_env, worktree_fixtures
    env.write_global_config('[rules.fixture]\ntext = "Fixture rule"\nenabled_by_default = true\n')
    launch_env = env.env.copy()
    setup = ""
    if location.endswith("-worktree"):
        directory = (repos.main if location == "active-worktree" else repos.unrelated) / ".state"
        directory.mkdir(mode=0o700)
        launch_env["XDG_STATE_HOME"] = str(directory)
    elif location == "root-uid":
        setup = """
from functools import partial
from sheba import shims
shims.launch_host = partial(shims.launch_host, effective_uid_fn=lambda: 0)
"""
    elif location == "destination-swap":
        directory = repos.unrelated / ".state-swap"
        directory.mkdir(mode=0o700)
        setup = f"""
from pathlib import Path
from sheba import shims
original = shims._verify_launch_environment
state_home = Path({str(env.xdg_state)!r})

def swap_state_destination(plan):
    original(plan)
    state_home.rename(state_home.with_name("prior-state"))
    state_home.symlink_to({str(directory)!r}, target_is_directory=True)

shims._verify_launch_environment = swap_state_destination
"""
    else:
        setup = """
import errno
def fail(*args):
    raise OSError(errno.ENOENT, "fixture failure")
os.execve = fail
"""
    result = _fixture_codex_cli(
        launch_env,
        repos.main,
        fake_hosts["codex"].version,
        "_launch",
        "--host",
        "codex",
        "--",
        extra_setup=setup,
    )
    assert not result.stdout
    if location == "exec-error":
        _assert_exit(result, 5)
        index = _projection_index(env)
        assert index.generations == ()
        (retired,) = index.retired_writable_generations
        retired_path = env.sheba_state_dir / "projected" / retired
        assert not retired_path.exists()
        assert stat.S_IMODE(retired_path.parent.stat().st_mode) == 0o500
    else:
        _assert_exit(result, 4)
        assert (
            "root execution" in result.stderr
            if location == "root-uid"
            else "Git worktree" in result.stderr
        )
        state_dir = Path(launch_env["XDG_STATE_HOME"]) / "sheba"
        assert not (state_dir / "v1/projections.json").exists()
        assert not (state_dir / "projected").exists()
        if location != "root-uid":
            assert not state_dir.exists()


@pytest.mark.parametrize("entry_mode", ["standalone", "app-server"])
def test_projected_non_git_launch_namespace_is_entry_specific(v02_env, fake_hosts, entry_mode):
    from sheba.resources.projections import worktree_key
    from test_resources import _fixture_codex_cli, _projection_index

    env = v02_env
    env.write_global_config('[rules.fixture]\ntext = "Fixture rule"\nenabled_by_default = true\n')
    for directory_name in ("standalone-a", "standalone-b"):
        directory = env.root / directory_name
        directory.mkdir()
        args = ("_launch", "--host", "codex", "--")
        if entry_mode == "app-server":
            args += ("app-server",)
        _assert_exit(
            _fixture_codex_cli(
                env.env, directory, fake_hosts["codex"].version, *args, entry_mode=entry_mode
            ),
            0,
        )
        gen = _projection_index(env).generations[-1]
        if entry_mode == "standalone":
            assert gen.namespace_dir == f"w-{worktree_key(directory)[3:]}"
            assert gen.worktree_key == worktree_key(directory)
        else:
            assert gen.namespace_dir == "public"
            assert gen.worktree_key is None
    assert len(_projection_index(env).generations) == 2


@pytest.mark.parametrize("http_state, exit_code", [("failed", 4), ("unmet", 5)])
def test_projected_launch_uses_exact_mcp_transport_gate(
    v02_env,
    worktree_fixtures,
    fake_hosts,
    http_state,
    exit_code,
):
    from test_resources import _fixture_codex_cli, _projection_index

    env, repo = v02_env, worktree_fixtures.main
    host = fake_hosts["codex"]
    catalog = env.write_global_config("""
[providers.docs]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://docs.example.invalid/mcp"

[mcps.stdio-server]
transport = "stdio"
command = "fixture-mcp"

[mcps.http-server]
transport = "streamable-http"
endpoint_ref = "docs"
""")
    make_fake_host_binary(catalog.parent, "fixture-mcp")
    setup = f"""
from dataclasses import replace
from sheba.hosts import get_adapter
from sheba.types import CapabilityState, McpTransport
adapter = get_adapter("codex")
capability = adapter.capability()
states = capability.version_mcp_transport_capabilities.copy()
key = ({host.version!r}, "standalone", McpTransport.STREAMABLE_HTTP)
states[key] = CapabilityState({http_state!r})
adapter.capability = lambda: replace(capability, version_mcp_transport_capabilities=states)
"""
    project = repo / "sheba.toml"
    project.write_text('schema_version = 1\nmcps_enable = ["stdio-server"]\n', encoding="utf-8")
    args = ("_launch", "--host", "codex", "--")
    _assert_exit(_fixture_codex_cli(env.env, repo, host.version, *args, extra_setup=setup), 0)
    pristine = _projection_index(env)
    assert pristine.generations[0].items[0].id == "stdio-server"
    project.write_text('schema_version = 1\nmcps_enable = ["http-server"]\n', encoding="utf-8")
    refused = _fixture_codex_cli(env.env, repo, host.version, *args, extra_setup=setup)
    _assert_exit(refused, exit_code)
    assert "streamable-http" in refused.stderr
    assert _projection_index(env) == pristine


@pytest.mark.parametrize("interrupted", [False, True], ids=["pristine", "interrupted"])
def test_projected_http_mcp_requires_endpoint_provider_env_var(isolated_cli, clone_a, interrupted):
    from conftest import _fake_v02_host
    from sheba.resources import projections
    from sheba.types import ProjectionGenerationState
    from test_resources import _generation_directory, _projection_index

    env = isolated_cli
    fake = _fake_v02_host(env.root / "tools", "codex", "0.179.0", env.root / "codex-capture.json")
    capture_before = None
    if interrupted:
        env.write_global_config('[rules.fixture]\ntext = "Policy"\nenabled_by_default = true\n')
        _assert_exit(_launch(env, "codex", cwd=clone_a), 0)
        capture_before = fake.capture.read_bytes()
        index = _projection_index(env)
        (old,) = index.generations
        generation_dir = _generation_directory(env, old)
        assert generation_dir.is_dir()
        with acquire_state_lock(env.sheba_state_dir):
            projections.save_projection_index_locked(
                env.sheba_state_dir,
                replace(
                    index, generations=(replace(old, state=ProjectionGenerationState.RETIRING),)
                ),
            )

    env.write_global_config("""
[providers.http_api]
protocol = "openai-compatible"
auth_kind = "api-key"
base_url = "https://http.example.invalid/mcp"

[mcps.http-server]
transport = "streamable-http"
endpoint_ref = "http_api"
enabled_by_default = true
""")

    before = _snapshot(env.root)
    with patch.object(projections, "publish_projection_locked") as publish:
        error = _launch_error(env, "codex", clone_a, ())

    assert (error.exit_code, error.code) == (3, "missing_env_var")
    publish.assert_not_called()
    if interrupted:
        assert fake.capture.read_bytes() == capture_before
        assert not generation_dir.exists()
        assert _projection_index(env).generations == ()
        assert not list((env.sheba_state_dir / "projected").rglob("gen_*"))
    else:
        assert not fake.capture.exists()
        assert not env.sheba_state_dir.exists()
        assert _snapshot(env.root) == before


@pytest.mark.parametrize("include_unverified", [False, True])
def test_phase5_export_all_hosts_and_profiles_without_native_installations(
    isolated_cli, include_unverified
):
    env = isolated_cli
    env.write_global_config(
        _CONFIG_V1
        + "".join(
            _shim_profile(f"{host}-profile", f"{host}-named", host)
            for host in (*_DEFAULT_SHIMS.values(), "dsh")
        )
    )
    flags = ("--include-unverified",) if include_unverified else ()
    report = _report(_export(env, "--json", *flags))
    hosts = _DEFAULT_SHIMS | ({"sheba-dsh": "dsh"} if include_unverified else {})
    expected = hosts | {f"{host}-named": host for host in hosts.values()}
    assert {entry["name"]: entry["host"] for entry in report["entries"]} == expected
    records = _manifest(env)["directories"][str(env.sheba_bin_dir)]
    assert set(records) == expected.keys()
    for name in expected:
        data = (env.sheba_bin_dir / name).read_bytes()
        assert _MARKER.encode() in data
        assert records[name]["sha256"] == hashlib.sha256(data).hexdigest()


@pytest.mark.parametrize("flags", [(), ("--dry-run",), ("--force",)])
@pytest.mark.parametrize("existing", [False, True])
@pytest.mark.parametrize("retired", [False, True])
def test_phase5_export_rejects_host_toml_before_lock(isolated_cli, flags, existing, retired):
    env = isolated_cli
    directory = env.sheba_config_dir
    if existing:
        env.write_host_toml(_CONFIG_V1)
    if retired:
        from sheba.types import ShimManifest, ShimRecord

        record = ShimRecord("host.toml", HostId.PI, "old", "0" * 64, str(env.root / "tools/sheba"))
        manifest = _manifest_path(env)
        manifest.parent.mkdir(mode=0o700, parents=True)
        env.sheba_state_dir.chmod(0o700)
        manifest.write_bytes(
            shims.serialize_shim_manifest(
                ShimManifest(
                    directories={str(directory): {"host.toml": record}},
                )
            )
        )
        manifest.chmod(0o600)
    else:
        env.write_global_config(_CONFIG_V1 + _shim_profile("unsafe", "host.toml"))
    before = _snapshot(env.root)
    args = (*flags, "--prune") if retired else flags
    result = _export(env, "--bin-dir", str(directory), *args, "--json")
    _assert_exit(result, 2)
    assert json.loads(result.stderr)["error"]["code"] == "invalid_bin_dir"
    assert not (env.sheba_state_dir / "state.lock").exists()
    assert _snapshot(env.root) == before


@pytest.mark.parametrize("flags", [(), ("--dry-run",), ("--force",), ("--prune", "--force")])
@pytest.mark.parametrize("alias", [False, True])
def test_phase5_export_protects_explicit_machine_config_before_lock(isolated_cli, flags, alias):
    from sheba.types import ShimManifest, ShimRecord

    env = isolated_cli
    directory = env.root / "launchers"
    directory.mkdir(mode=0o700)
    destination = directory / "machine-settings"
    config = env.write_host_toml(_CONFIG_V1)
    if alias:
        destination.symlink_to(config)
    else:
        config.rename(destination)
        config = destination
    env.env["SHEBA_HOST_CONFIG"] = str(config)
    if "--prune" in flags:
        record = ShimRecord(
            destination.name, HostId.PI, "old", "0" * 64, str(env.root / "tools/sheba")
        )
        manifest = _manifest_path(env)
        manifest.parent.mkdir(mode=0o700, parents=True)
        env.sheba_state_dir.chmod(0o700)
        manifest.write_bytes(
            shims.serialize_shim_manifest(
                ShimManifest(directories={str(directory): {destination.name: record}})
            )
        )
        manifest.chmod(0o600)
    else:
        env.write_global_config(_CONFIG_V1 + _shim_profile("unsafe", destination.name))

    before = _snapshot(env.root)
    result = _export(env, "--bin-dir", str(directory), *flags, "--json")
    _assert_exit(result, 2)
    assert json.loads(result.stderr)["error"]["code"] == "invalid_bin_dir"
    assert not result.stdout
    assert not (env.sheba_state_dir / "state.lock").exists()
    assert _snapshot(env.root) == before


def test_phase5_export_rechecks_new_retired_name_with_lock(isolated_cli, monkeypatch):
    from sheba.types import ShimManifest, ShimRecord

    env = isolated_cli
    directory = env.root / "launchers"
    directory.mkdir(mode=0o700)
    config = directory / "machine-settings"
    env.write_host_toml(_CONFIG_V1).rename(config)
    env.env["SHEBA_HOST_CONFIG"] = str(config)
    record = ShimRecord(config.name, HostId.PI, "old", "0" * 64, str(env.root / "tools/sheba"))
    manifests = iter(
        (ShimManifest(), ShimManifest(directories={str(directory): {config.name: record}}))
    )
    monkeypatch.setattr(shim_state, "load_shim_manifest_readonly", lambda _: next(manifests))

    before = _snapshot(directory)
    with pytest.raises(InvalidInputError) as caught:
        shims.export_shims(env.root, env.env, bin_dir=str(directory), prune=True, force=True)
    assert caught.value.code == "invalid_bin_dir"
    assert (env.sheba_state_dir / "state.lock").exists()
    assert not _manifest_path(env).exists()
    assert _snapshot(directory) == before


@pytest.mark.parametrize("flags", [(), ("--dry-run",), ("--force",)])
@pytest.mark.parametrize("protected", ["state.lock", "v1", "projected"])
def test_phase5_export_rejects_state_directory_alias(isolated_cli, flags, protected):
    env = isolated_cli
    alias = env.root / "state-alias"
    alias.symlink_to(env.sheba_state_dir)
    before = _snapshot(env.root)
    result = _export(env, "--bin-dir", str(alias / protected / "launchers"), *flags, "--json")
    _assert_exit(result, 2)
    assert json.loads(result.stderr)["error"]["code"] == "invalid_bin_dir"
    assert _snapshot(env.root) == before


@pytest.mark.parametrize("host", ["agy", "dsh"])
@pytest.mark.parametrize(
    "relation", ["equal", "public-child", "public-parent", "alias", "samefile"]
)
@pytest.mark.parametrize("private_slot", ["primary", "instance"])
def test_phase5_public_root_config_rejects_private_overlap(
    isolated_cli, monkeypatch, host, relation, private_slot
):
    from sheba.config import load_machine_host_settings

    env = isolated_cli
    private = env.root / "private"
    public = {
        "equal": private,
        "public-child": private / "public",
        "public-parent": private.parent,
        "alias": env.root / "alias",
        "samefile": env.root / "other-name",
    }[relation]
    private.mkdir()
    if relation == "alias":
        public.symlink_to(private)
    if relation == "samefile":
        samefile = os.path.samefile
        monkeypatch.setattr(
            os.path,
            "samefile",
            lambda first, second: (
                {Path(first), Path(second)} == {private, public} or samefile(first, second)
            ),
        )
    private_table = f"hosts.{host}"
    if private_slot == "instance":
        private_table += ".instances.private"
    env.write_host_toml(f"""
[{private_table}]
root_dir = {json.dumps(str(private))}
[hosts.{host}.public]
root_dir = {json.dumps(str(public))}
""")
    with pytest.raises(InvalidInputError) as caught:
        load_machine_host_settings(env.env)
    assert caught.value.code == f"{host}_public_root_overlap"


@pytest.mark.parametrize("host", ["agy", "dsh"])
def test_phase5_reserved_public_instance(isolated_cli, host):
    env = isolated_cli
    env.write_host_toml(f'[hosts.{host}.instances.public]\nroot_dir = "{env.root}"\n')
    result = run_sheba_subprocess(["check", "--host", host, "--json"], env.env, cwd=env.root)
    _assert_exit(result, 2)


@pytest.mark.parametrize("host", ["agy", "dsh"])
@pytest.mark.parametrize("via", ["observe", "readiness", "check", "doctor"])
def test_phase5_projected_native_root_refusal(isolated_cli, monkeypatch, host, via):
    from sheba.hosts import get_adapter

    env = isolated_cli
    root = (
        env.root
        / "previous-state/sheba/projected/public/agy/p-0123456789abcdef/gen_0000000000000001"
    )
    root.mkdir(parents=True)
    (root / "config.json").write_text("{}")
    previous_state = root.parents[4]
    (previous_state / "state.lock").touch()
    env.write_host_toml(f"[hosts.{host}]\nroot_dir = {json.dumps(str(root))}\n")
    if via in {"check", "doctor"}:
        result = run_cli_with_dual_audit(
            [via, "--host", host, "--json"], env.env, cwd=env.root, log_dir=env.root
        )
        assert result.returncode == 4, result.stderr
        assert json.loads(result.stderr)["error"]["code"] == "projected_root_reuse_denied"
        assert not any(
            event.resolved_path and Path(event.resolved_path).is_relative_to(root)
            for event in (*result.audit_events, *result.strace_events)
        )
        return

    config = load_config(env.root, env.env)
    resolution = resolve_effective(config, effective_cwd=str(env.root), env=env.env, host=host)
    adapter = get_adapter(host)
    call = (
        adapter.observe_readonly
        if via == "observe"
        else adapter.effective_native_readiness_readonly
    )
    args = () if via == "observe" else (resolution,)
    original_open = os.open

    def guard_open(path, *args, **kwargs):
        if isinstance(path, (str, Path)) and Path(path).is_relative_to(root):
            pytest.fail("projection was opened as a native root")
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", guard_open)
    with pytest.raises(ConflictOrDeniedError) as caught:
        call(str(env.root), env.env, config, *args)
    assert caught.value.code == "projected_root_reuse_denied"


@pytest.mark.parametrize("primary", [False, True])
@pytest.mark.parametrize("relation", ["equal", "public-child", "public-parent"])
def test_phase5_agy_public_root_checks_ambient_home(isolated_cli, primary, relation):
    env = isolated_cli
    ambient = env.home / ".gemini"
    public = {"equal": ambient, "public-child": ambient / "public", "public-parent": env.home}[
        relation
    ]
    fake = _fake_host(env, "agy", "1.6.2")
    env.write_host_toml(
        (
            f"[hosts.agy]\nroot_dir = {json.dumps(str(env.root / 'another-root'))}\n"
            if primary
            else ""
        )
        + f"[hosts.agy.public]\nroot_dir = {json.dumps(str(public))}\n"
    )
    _assert_no_handoff(env, fake, _launch(env, "agy", "acp"), 4)


@pytest.mark.parametrize("host", ["agy", "dsh"])
@pytest.mark.parametrize("relation", ["equal", "public-child", "public-parent"])
def test_phase5_public_root_rechecked_at_use_time(isolated_cli, host, relation):
    from sheba.hosts import get_adapter

    env = isolated_cli
    public = env.root / "public"
    private = env.root / "private-parent" / "private"
    fake = _fake_host(env, host, "1.6.2")
    env.write_host_toml(f"""
[hosts.{host}]
root_dir = {json.dumps(str(private))}
[hosts.{host}.public]
root_dir = {json.dumps(str(public))}
""")
    config = load_config(env.root, env.env)
    resolution = resolve_effective(config, effective_cwd=str(env.root), env=env.env, host=host)
    private.mkdir(parents=True)
    (private / "child").mkdir()
    public.symlink_to(
        {"equal": private, "public-child": private / "child", "public-parent": private.parent}[
            relation
        ]
    )
    adapter = get_adapter(host)
    parsed = adapter.parse_args(["acp"] if host == "agy" else [], str(env.root))
    with pytest.raises(ConflictOrDeniedError) as caught:
        adapter.build_launch_projection(parsed, resolution, env.env, config, str(fake.binary))
    assert caught.value.code == f"{host}_public_root_overlap"


@pytest.mark.parametrize("host", ["dsh", "agy"])
def test_phase5_new_host_mixed_probe_requires_authorization(isolated_cli, clone_a, host):
    env = isolated_cli
    env.write_global_config(
        _CONFIG_V1
        + f"""
[profiles.private]
host = "{host}"
shim_name = "sheba-private"
default_model = "restricted"
[providers.restricted]
protocol = "openai-compatible"
base_url = "https://restricted.example.invalid/v1"
visibility = "granted-projects"
auth_kind = "none"
[models.restricted]
provider = "restricted"
remote_id = "restricted"
visibility = "granted-projects"
"""
    )
    fake = _fake_host(env, host, "1.6.2")
    _assert_exit(_export(env, "--include-unverified"), 0)
    _assert_no_handoff(
        env, fake, _run_shim(env, "sheba-private", clone_a, "--version", "--help"), 4
    )


def test_phase5_dsh_rejects_agentcfg_wrapper(isolated_cli):
    env = isolated_cli
    fake = _fake_host(env, "dsh", "dsh 0.1.0")
    fake.binary.write_text('#!/bin/sh\nexec /path/to/dsh-config run "$@"\n')
    result = _launch(env, "dsh")
    _assert_exit(result, 5)
    assert "wrapper" in result.stderr
    assert not fake.capture.exists()
    report = _report(
        run_sheba_subprocess(["doctor", "--host", "dsh", "--json"], env.env, cwd=env.root)
    )
    assert report["readiness"]["host_binary"] == {"status": "unverified", "version": None}
    assert "incompatible_dsh_wrapper" in report["blockers"]
    assert "dsh_standalone_binary_unverified" not in report["blockers"]
    assert "standalone" in report["next_action"]


@pytest.mark.parametrize(
    ("status", "blocker"),
    [("missing", "missing_host_binary"), ("unverified", "dsh_standalone_binary_unverified")],
)
def test_phase5_dsh_readiness_distinguishes_missing_and_unpinned(isolated_cli, status, blocker):
    env = isolated_cli
    if status == "unverified":
        _fake_host(env, "dsh", "dsh 0.1.0")

    report = _report(
        run_sheba_subprocess(["check", "--host", "dsh", "--json"], env.env, cwd=env.root)
    )

    assert report["readiness"]["host_binary"] == {"status": status, "version": None}
    assert blocker in report["blockers"]
    assert not (env.root / "dsh-capture.json").exists()


def test_dsh_observe_readonly_preserves_protected_binary_path_error(isolated_cli):
    from sheba.hosts.dsh import DshAdapter

    env = isolated_cli
    binary = make_fake_host_binary(env.home / ".gnupg", "dsh")
    env.write_host_toml(f"[hosts.dsh]\nbinary = {json.dumps(str(binary))}\n")
    config = load_config(env.root, env.env)

    observed = DshAdapter().observe_readonly(str(env.root), env.env, config)

    assert observed.host_binary_status == "unverified"
    assert observed.blockers == ("unsafe_path",)


@pytest.mark.parametrize("prefix", ["sheba-skill-", "sheba-rule-"])
def test_phase5_agy_disallows_reserved_plugin_ref(isolated_cli, prefix):
    env = isolated_cli
    env.write_global_config(f'[plugins.fixture]\nhost = "agy"\nnative_ref = "{prefix}fixture"\n')
    with pytest.raises(InvalidInputError):
        load_config(env.root, env.env)


@pytest.mark.parametrize("kind", ["skills", "rules"])
def test_phase5_agy_disallows_overlong_kind_qualified_plugin_id(isolated_cli, kind):
    env = isolated_cli
    env.write_host_toml(f'[hosts.agy.shared_resources.user_plugins]\n{kind} = ["{"a" * 55}"]\n')
    with pytest.raises(InvalidInputError) as caught:
        load_config(env.root, env.env)
    assert caught.value.code == "invalid_shared_resource_selection"


@pytest.mark.parametrize(
    "invalid", ['effort = "urgent"', 'mode = "remote"', 'agent = "../other"', "extra = true"]
)
def test_phase5_agy_native_compat_is_closed(isolated_cli, invalid):
    env = isolated_cli
    env.write_global_config(_phase5_agy_catalog() + "\n" + invalid + "\n")
    with pytest.raises(InvalidInputError):
        load_config(env.root, env.env)


def _phase5_agy_catalog():
    return """
[providers.default]
protocol = "native-oauth"
auth_kind = "oauth"
[models.fixture]
provider = "default"
remote_id = "native-model"
hosts = ["agy"]
[models.fixture.native.agy]
"""


@pytest.mark.parametrize("same_state", [True, False], ids=["same-state", "disjoint-state"])
def test_phase5_resource_free_launch_rejects_caller_projection_paths(
    v02_env, worktree_fixtures, fake_hosts, skill_tree_factory, same_state
):
    from test_resources import (
        _fixture_codex_cli,
        _generation_directory,
        _projection_index,
        _projection_resource_catalog,
        _projection_selection,
    )

    env, repos = v02_env, worktree_fixtures
    _projection_resource_catalog(env, skill_tree_factory.corp_runbook())
    _projection_selection(repos.main, "skill", "rule")
    _assert_exit(run_sheba_subprocess(["grant"], env.env, cwd=repos.main), 0)
    _assert_exit(
        _fixture_codex_cli(
            env.env, repos.main, fake_hosts["codex"].version, "_launch", "--host", "codex", "--"
        ),
        0,
    )
    generation = _generation_directory(env, _projection_index(env).generations[0])
    skill = generation / "native/skills/corp-runbook"
    rule = generation / "native/rules/AGENTS.md"
    assert (skill / "SKILL.md").is_file() and rule.is_file()
    original_capture = fake_hosts["codex"].capture.read_bytes()
    projected_ancestor = env.sheba_state_dir.parent
    if not same_state:
        env = replace(env, env=env.env | {"XDG_STATE_HOME": str(env.root / "other-state-home")})
    for host, args in (
        ("pi", ("--skill", str(skill))),
        ("pi", ("--skill", skill.as_uri())),
        ("pi", ("--skill", str(projected_ancestor))),
        ("pi", ("--system-prompt", str(rule))),
        ("pi", ("--append-system-prompt", str(rule))),
        ("pi", ("--prompt-template", str(rule))),
        ("codex", ("-c", f"model_instructions_file={json.dumps(str(rule))}")),
        ("codex", ("--add-dir", str(skill))),
        ("codex", ("-c", f"skills.config=[{{path={json.dumps(str(skill / 'SKILL.md'))}}}]")),
        ("codex", ("-c", f"project_doc_fallback_filenames={json.dumps([str(rule)])}")),
    ):
        denied = _launch_error(env, host, repos.unrelated, args)
        assert denied.exit_code == 4 and denied.code == "projected_root_reuse_denied", args
    for name, target in (("linked-directory", skill), ("SKILL.md", skill / "SKILL.md")):
        discovery = repos.unrelated / f"discovery-{name}"
        discovery.mkdir()
        (discovery / name).symlink_to(target, target_is_directory=target == skill)
        args = ("--skill", str(discovery))
        denied = _launch_error(env, "pi", repos.unrelated, args)
        assert (denied.exit_code, denied.code) == (4, "projected_root_reuse_denied")
        _assert_exit(_launch(env, "pi", *args, cwd=repos.unrelated), 4)
    assert not fake_hosts["pi"].capture.exists()
    assert fake_hosts["codex"].capture.read_bytes() == original_capture


@pytest.mark.parametrize(
    ("target", "code"),
    [("sessions", "protected_discovery_path"), ("absent", "unverifiable_discovery_path")],
)
def test_pi_caller_discovery_denies_unsafe_symlink(isolated_cli, clone_a, target, code):
    env = isolated_cli
    fake = _fake_host(env, "pi", "1.10.0")
    canaries = create_canary_files(env)
    discovery = clone_a / "discovery"
    discovery.mkdir()
    (discovery / "linked").symlink_to(env.codex_home / target, target_is_directory=True)
    args = ("--skill", str(discovery))
    denied = _launch_error(env, "pi", clone_a, args)
    assert (denied.exit_code, denied.code) == (4, code)

    result = run_cli_with_dual_audit(
        ["_launch", "--host", "pi", "--", *args], env.env, cwd=clone_a, stop_at_binary=fake.binary
    )
    assert result.returncode == 4, result.stderr
    _assert_no_canary_opens(result, canaries)
    assert not result.strace_handoff
    assert not fake.capture.exists()


@pytest.mark.parametrize("source", ["flag", "environment", "agent-settings", "project-settings"])
@pytest.mark.parametrize("alias", [False, True])
def test_phase5_pi_session_directory_cannot_escape_agent_root(isolated_cli, source, alias):
    env = isolated_cli
    fake = _fake_host(env, "pi", "1.10.0")
    outside = env.root / "external-sessions"
    outside.mkdir()
    (outside / "canary").write_text("preserve external state")
    selected = outside
    if alias:
        selected = env.pi_agent_dir / "alias"
        selected.symlink_to(outside, target_is_directory=True)
    args = ("--session-dir", str(selected)) if source == "flag" else ()
    if source == "environment":
        env.env["PI_CODING_AGENT_SESSION_DIR"] = str(selected)
    elif source == "agent-settings":
        (env.pi_agent_dir / "settings.json").write_text(
            json.dumps({"sessionDir": str(selected)}), encoding="utf-8"
        )
    elif source == "project-settings":
        project_pi = env.root / ".pi"
        project_pi.mkdir(exist_ok=True)
        (project_pi / "settings.json").write_text(
            json.dumps({"sessionDir": str(selected)}), encoding="utf-8"
        )
    before = _snapshot(outside)
    _assert_no_handoff(env, fake, _launch(env, "pi", *args), 4)
    assert _launch_error(env, "pi", env.root, args).code == "session_directory_outside_agent_root"
    assert _snapshot(outside) == before


def test_phase5_pi_accepts_contained_session_directory(isolated_cli):
    env = isolated_cli
    fake = _fake_host(env, "pi", "1.10.0")
    contained = str(env.pi_agent_dir / "alternate-sessions")
    env.env["PI_CODING_AGENT_SESSION_DIR"] = contained
    _assert_exit(_launch(env, "pi", "--session-dir", contained), 0)
    capture = _capture(fake)
    assert _option_values(capture["argv"], "--session-dir") == [contained]
    assert capture["env"]["PI_CODING_AGENT_SESSION_DIR"] == contained


@pytest.mark.parametrize(
    "override",
    [
        "sqlite_home={path}",
        "log_dir={path}",
        "sqlite_home.path={path}",
        "'log_dir'={{path={path}}}",
        "profiles.evidence={{sqlite_home={path}}}",
        "profiles={{evidence={{log_dir={path}}}}}",
    ],
)
def test_phase5_projected_codex_rejects_caller_state_redirects(isolated_cli, override):
    env = isolated_cli
    fake = _fake_host(env, "codex", "codex-cli 0.179.0")
    env.write_global_config('[rules.fixture]\ntext = "Policy"\nenabled_by_default = true\n')
    outside = env.root / "external-codex-state"
    outside.mkdir()
    (outside / "canary").write_text("preserve external state")
    before = _snapshot(outside)
    args = ("-c", override.format(path=json.dumps(str(outside))))
    _assert_no_handoff(env, fake, _launch(env, "codex", *args), 4)
    assert _launch_error(env, "codex", env.root, args).code == "projected_state_override"
    assert _snapshot(outside) == before
    assert not env.sheba_state_dir.exists()


@pytest.mark.parametrize("source", ["caller", "managed"])
def test_projected_codex_keeps_mcp_oauth_storage_disabled(isolated_cli, monkeypatch, source):
    from sheba.hosts import codex

    env = isolated_cli
    fake = _fake_host(env, "codex", _PINNED_CODEX)
    env.write_global_config('[rules.fixture]\ntext = "Policy"\nenabled_by_default = true\n')
    system = env.root / "system-codex"
    system.mkdir(mode=0o700)
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system))
    policy = system / "managed_config.toml"
    args = ()
    if source == "caller":
        args = ("-c", 'mcp_oauth_credentials_store="keyring"')
    else:
        policy.write_text('mcp_oauth_credentials_store = "file"\n', encoding="utf-8")

    error = _launch_error(env, "codex", env.root, args)
    assert (error.exit_code, error.code) == (4, "projected_state_override")
    assert not fake.capture.exists()
    assert not env.sheba_state_dir.exists()

    if source == "caller":
        args = ("-c", 'mcp_oauth_credentials_store="disabled"')
    else:
        policy.write_text('mcp_oauth_credentials_store = "disabled"\n', encoding="utf-8")
    with patch.dict(os.environ, env.env, clear=True), patch("sheba.shims._exec_host") as handoff:
        launch_host("codex", None, list(args), env.env, env.root)
    handoff.assert_called_once()
    argv, _, _ = handoff.call_args.args
    stores = [
        arg for arg in _option_values(argv, "-c") if arg.startswith("mcp_oauth_credentials_store=")
    ]
    assert stores and set(stores) == {'mcp_oauth_credentials_store="disabled"'}


def test_phase5_projected_codex_binds_ambient_sqlite_home(isolated_cli):
    from conftest import _fake_v02_host

    env = isolated_cli
    fake = _fake_v02_host(env.root / "tools", "codex", "0.179.0", env.root / "codex-capture.json")
    env.write_global_config('[rules.fixture]\ntext = "Policy"\nenabled_by_default = true\n')
    outside = env.root / "external-codex-state"
    outside.mkdir()
    (outside / "canary").write_text("preserve external state")
    before = _snapshot(outside)

    # Conflicting ambient CODEX_SQLITE_HOME is rejected before handoff with zero state writes.
    env.env["CODEX_SQLITE_HOME"] = str(outside)
    _assert_no_handoff(env, fake, _launch(env, "codex"), 4)
    assert _launch_error(env, "codex", env.root, ()).code == "projected_state_override"
    assert _snapshot(outside) == before
    assert not env.sheba_state_dir.exists()

    # When unset, Sheba binds CODEX_SQLITE_HOME inside the disposable home.
    env.env.pop("CODEX_SQLITE_HOME")
    _assert_exit(_launch(env, "codex"), 0)
    capture = _capture(fake)
    native = Path(capture["env"]["CODEX_HOME"])
    assert native.is_relative_to(env.sheba_state_dir / "projected")
    assert capture["env"]["CODEX_SQLITE_HOME"] == str(native)
    overrides = tomllib.loads("\n".join(_option_values(capture["argv"], "-c")))
    assert overrides["sqlite_home"] == str(native)
    assert overrides["log_dir"] == str(native / "log")
    assert _snapshot(outside) == before

    # Injected CODEX_SQLITE_HOME must NOT satisfy a missing MCP credential requirement.
    env.write_host_toml(
        "[mcps.docs]\n"
        'transport = "stdio"\n'
        'command = "/usr/bin/env"\n'
        'env_var = "CODEX_SQLITE_HOME"\n'
        'visibility = "public"\n'
        "enabled_by_default = true\n"
    )
    assert _launch(env, "codex").returncode == 3


@pytest.mark.parametrize(
    ("markdown", "expected"),
    [
        ("# Missing frontmatter\n", 2),
        ("---\nname: fixture\n---\n# Skill\n", 2),
        ('---\nname: fixture\ndescription: "  "\n---\n', 2),
        ("---\nname: fixture\ndescription: false\n---\n", 2),
        ("---\nname: fixture\ndescription: 12.0\n---\n", 2),
        ("---\nname: fixture\ndescription: [unclosed\n---\n", 2),
        ("---\nname: fixture\ndescription: Valid\nmetadata: [unclosed\n---\n", 2),
        ("---\nname: fixture\ndescription: Fixture skill\n---\n# Skill\n", 0),
        ("---\r\nname: fixture\r\ndescription: 'true'\r\n---\r\n", 0),
        (
            "---\nname: fixture\ndescription: >-\n  Folded fixture.\n"
            "metadata:\n  author: Unit\n---\n",
            0,
        ),
        ("---\nname: fixture\ndescription: First line\n  second line\n---\n", 0),
        ("---\nname: fixture\ndescription: |\n    \n  over-indented blank\n---\n", 2),
    ],
)
def test_phase5_pi_skill_requires_native_description(
    isolated_cli, pinned_pi_host, markdown, expected
):
    env, fake = isolated_cli, pinned_pi_host
    env.write_global_config(
        '[skills.fixture]\npath = "skills/fixture"\nenabled_by_default = true\n'
    )
    skill = env.sheba_global_dir / "skills/fixture"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_bytes(markdown.encode())
    result = _launch(env, "pi")
    if expected == 0:
        _assert_exit(result, 0)
        (root,) = _option_values(_capture(fake)["argv"], "--skill")
        assert (Path(root) / "SKILL.md").read_bytes() == markdown.encode()
    else:
        _assert_no_handoff(env, fake, result, expected)
        assert "non-empty string description" in result.stderr
        assert not env.sheba_state_dir.exists()


@pytest.mark.parametrize(
    "args",
    [
        ("--skill=other",),
        ("--skill", "other"),
        ("--no-skills",),
        ("-ns",),
        ("--append-system-prompt", "other"),
        ("--system-prompt=other",),
        ("--no-context-files",),
        ("-nc",),
        ("--prompt-template", "other"),
    ],
)
def test_phase5_pi_rejects_caller_discovery_flags(isolated_cli, args):
    env = isolated_cli
    _fake_host(env, "pi", "1.10.0")
    env.write_global_config(
        '[rules.fixture]\ntext = "Policy"\nenabled_by_default = true\n'
        '[profiles.pi-isolated]\nhost = "pi"\n'
        '[profiles.pi-isolated.pi]\nresource_loading = "isolated"\n'
    )
    error = _launch_error(env, "pi", env.root, ("--profile", "pi-isolated", *args))
    assert error.exit_code == 4
    assert error.code == "resource_discovery_override"
    assert not env.sheba_state_dir.exists()


@pytest.mark.parametrize(
    "args",
    [
        ("--skill=other",),
        ("--skill", "other"),
        ("--append-system-prompt", "other"),
        ("--system-prompt=other",),
        ("--prompt-template", "other"),
        ("--no-skills",),
        ("-ns",),
        ("--no-prompt-templates",),
        ("-np",),
    ],
)
def test_pi_additive_allows_non_conflicting_caller_discovery_flags(isolated_cli, args):
    env = isolated_cli
    fake = _fake_host(env, "pi", "1.10.0")
    env.write_global_config('[rules.fixture]\ntext = "Policy"\nenabled_by_default = true\n')
    result = _launch(env, "pi", *args)
    _assert_exit(result, 0)
    argv = _capture(fake)["argv"]
    assert "--no-skills" not in argv or args[0] in ("--no-skills", "-ns")
    assert "--no-context-files" not in argv


@pytest.mark.parametrize("args", [("--no-context-files",), ("-nc",)])
def test_pi_additive_rejects_disable_conflicting_with_v1_rule(isolated_cli, args):
    env = isolated_cli
    _fake_host(env, "pi", "1.10.0")
    env.write_global_config('[rules.fixture]\ntext = "Policy"\nenabled_by_default = true\n')
    error = _launch_error(env, "pi", env.root, args)
    assert error.exit_code == 4
    assert error.code == "resource_discovery_override"
    assert not env.sheba_state_dir.exists()


@pytest.mark.parametrize(
    "args",
    [
        ("-c", "skills.config=[]"),
        ("-c", "mcp_servers.other.command='server'"),
        ("--config=model_instructions_file='other'",),
        ("-c", "developer_instructions='other'"),
        ("-c", "instructions='other'"),
        ("-c", "project_doc_fallback_filenames=['other']"),
        ("--add-dir", "."),
        ("app-server", "-c", "skills.config=[]"),
    ],
)
def test_phase5_codex_rejects_caller_discovery_flags(isolated_cli, args):
    env = isolated_cli
    _fake_host(env, "codex", "codex-cli 0.179.0")
    env.write_global_config('[rules.fixture]\ntext = "Policy"\nenabled_by_default = true\n')
    error = _launch_error(env, "codex", env.root, args)
    assert error.exit_code == 4
    assert error.code == "resource_discovery_override"
    assert not env.sheba_state_dir.exists()


@pytest.mark.parametrize(
    "args",
    [
        ("--cloud",),
        ("--env", "fixture"),
        ("--env=fixture",),
        ("app-server", "--log-dir", "{fixture}"),
        ("app-server", "--startup-oauth"),
        ("app-server", "--startup-sign-out"),
        ("app-server", "--cloud-skills-snapshot=fixture.json"),
    ],
)
def test_codex_rejects_isolation_overrides(isolated_cli, tmp_path, args):
    args = tuple(arg.format(fixture=tmp_path / "fixture") for arg in args)
    env = isolated_cli
    fake = _fake_host(env, "codex", _PINNED_CODEX)
    error = _launch_error(env, "codex", env.root, args)
    assert (error.exit_code, error.code) == (4, "resource_discovery_override")
    assert not fake.capture.exists()
    assert not env.sheba_state_dir.exists()


def test_phase5_codex_version_is_admitted_for_launch(isolated_cli):
    version = "0.179.0"
    env = isolated_cli
    fake = _fake_host(env, "codex", f"codex-cli {version}")
    _assert_exit(_launch(env, "codex", "--no-daemon"), 0)
    assert "--no-daemon" in _capture(fake)["argv"]
    cap = CodexAdapter().capability()
    assert cap.accepted_launch_versions == ("0.179.0",)
    assert set(cap.version_resource_capabilities) == {
        (version, mode)
        for version in cap.accepted_launch_versions
        for mode in ("standalone", "app-server")
    }


@pytest.mark.parametrize("version", ["0.179.0", "0.174.0", "0.172.0", "0.999.0"])
def test_projected_launch_checks_standalone_codex_version(
    isolated_cli, clone_a, tmp_path_factory, version
):
    env = isolated_cli
    fake = _fake_host(env, "codex", f"codex-cli {version}")
    expected_probe_env = {
        "HOME": f"{os.devnull}/sheba-probe",
        "CODEX_HOME": f"{os.devnull}/sheba-probe",
        "XDG_CONFIG_HOME": f"{os.devnull}/sheba-probe",
        "XDG_STATE_HOME": f"{os.devnull}/sheba-probe",
        "XDG_DATA_HOME": f"{os.devnull}/sheba-probe",
        "XDG_CACHE_HOME": f"{os.devnull}/sheba-probe",
        "TMPDIR": f"{os.devnull}/sheba-probe",
        "LC_ALL": "C",
        "TERM": "dumb",
        "PATH": "/usr/bin:/bin",
    }
    fake.binary.write_text(
        f"#!{sys.executable} -B\n"
        "import json, os, sys\n"
        "if sys.argv[1:] == ['--version']:\n"
        "    assert os.getcwd() == '/'\n"
        f"    assert dict(os.environ) == {expected_probe_env!r}\n"
        "    assert not os.path.lexists(os.environ['HOME'])\n"
        f"    print({fake.version!r})\n"
        "    raise SystemExit(0)\n"
        f"with open({str(fake.capture)!r}, 'w', encoding='utf-8') as capture:\n"
        "    json.dump({'argv': sys.argv, 'env': dict(os.environ)}, capture)\n"
        f"sys.stdout.write({_NATIVE_STDOUT!r})\n",
        encoding="utf-8",
    )
    env.write_global_config('[rules.fixture]\ntext = "Policy"\nenabled_by_default = true\n')
    for name in ("package.json", "codex-package.json"):
        assert not fake.binary.with_name(name).exists()
    before = _snapshot(env.root)
    report = _report(
        run_sheba_subprocess(["check", "--host", "codex", "--json"], env.env, cwd=clone_a)
    )
    assert report["readiness"]["host_binary"]["version"] is None
    assert _snapshot(env.root) == before

    assert shims._probe_codex_version(str(fake.binary)) == version
    with (
        patch.object(shims, "_probe_codex_version", side_effect=AssertionError("probed as root")),
        pytest.raises(ConflictOrDeniedError) as root_denied,
    ):
        launch_host("codex", None, [], env.env, clone_a, effective_uid_fn=lambda: 0)
    assert root_denied.value.code == "root_execution_unsupported_for_writable_projection"
    if version == "0.179.0":
        launch = _launch(env, "codex", cwd=clone_a)
        _assert_exit(launch, 0)
        assert launch.stdout == _NATIVE_STDOUT and not launch.stderr
        native = Path(_capture(fake)["env"]["CODEX_HOME"])
        assert native.is_relative_to(env.sheba_state_dir / "projected")
    else:
        result = run_cli_with_dual_audit(
            ["_launch", "--host", "codex", "--"],
            env.env,
            cwd=clone_a,
            stop_at_binary=fake.binary,
            log_dir=tmp_path_factory.mktemp("codex-probe-audit"),
        )
        assert result.returncode == 4, result.stderr
        assert not result.strace_handoff
        for event in (*result.audit_events, *result.strace_events):
            assert not event.write_capable or event.resolved_path == os.devnull
        assert not result.audit_mutations and not result.strace_mutations
        assert _launch_error(env, "codex", clone_a, ()).code == "resource_projection_unverified"
        assert not fake.capture.exists()
        assert not env.sheba_state_dir.exists()
        assert _snapshot(env.root) == before


@pytest.mark.parametrize(
    "fault",
    [
        "malformed",
        "wrong-package",
        "wrong-entrypoint",
        "symlink",
        "dangling",
        "hardlink",
        "standalone",
        "standalone-with-npm",
    ],
)
def test_projected_launch_denies_invalid_codex_metadata_without_probing(isolated_cli, fault):
    env = isolated_cli
    fake = _fake_host(env, "codex", "codex-cli 0.179.0")
    env.write_global_config('[rules.fixture]\ntext = "Policy"\nenabled_by_default = true\n')
    metadata = fake.binary.with_name("package.json")
    content = {
        "name": "@openai/codex" if fault != "wrong-package" else "other-package",
        "version": "0.179.0",
        "bin": {"codex": "codex" if fault != "wrong-entrypoint" else "other-codex"},
    }
    if fault in ("symlink", "dangling", "hardlink"):
        original = metadata.with_name("metadata.json")
        if fault != "dangling":
            original.write_text(json.dumps(content), encoding="utf-8")
        if fault == "hardlink":
            os.link(original, metadata)
        else:
            metadata.symlink_to(original)
    elif fault in ("standalone", "standalone-with-npm"):
        metadata.with_name("codex-package.json").write_text("{", encoding="utf-8")
        if fault == "standalone-with-npm":
            metadata.write_text(json.dumps(content), encoding="utf-8")
    else:
        metadata.write_text("{" if fault == "malformed" else json.dumps(content), encoding="utf-8")

    denied = _launch_error(env, "codex", env.root, ())
    assert (denied.exit_code, denied.code) == (4, "resource_projection_unverified")
    _assert_exit(_launch(env, "codex"), 4)
    assert not fake.capture.exists()
    assert not env.sheba_state_dir.exists()


@pytest.mark.parametrize("version", ["0.179.0", "0.174.0", "0.172.0"])
@pytest.mark.parametrize("entry_mode", ["standalone", "app-server"])
def test_phase5_codex_versions_and_modes_gate_independently(
    isolated_cli, monkeypatch, version, entry_mode
):
    from sheba.types import CapabilityState, ResourceKind

    env = isolated_cli
    fake = _fake_host(env, "codex", f"codex-cli {version}")
    env.write_global_config('[rules.fixture]\ntext = "Policy"\nenabled_by_default = true\n')
    cap = CodexAdapter().capability()
    monkeypatch.setattr(
        CodexAdapter,
        "capability",
        lambda _: replace(
            cap,
            version_resource_capabilities={
                ("0.179.0", "app-server"): {ResourceKind.RULE: CapabilityState.PASSED}
            },
        ),
    )
    fake.binary.with_name("package.json").write_text(
        json.dumps({"name": "@openai/codex", "version": version, "bin": {"codex": "codex"}}),
        encoding="utf-8",
    )
    args = ["app-server"] if entry_mode == "app-server" else []
    if (version, entry_mode) == ("0.179.0", "app-server"):
        with (
            patch.object(shims, "_exec_host", side_effect=RuntimeError("handoff")) as handoff,
            pytest.raises(RuntimeError, match="handoff"),
        ):
            launch_host("codex", None, args, env.env, env.root, effective_uid_fn=lambda: 123)
        argv, final_env, _ = handoff.call_args.args
        assert argv[0] == str(fake.binary)
        assert argv[-1] == "app-server"
        assert Path(final_env["CODEX_HOME"]).is_relative_to(env.sheba_state_dir / "projected")
    else:
        error = _launch_error(env, "codex", env.root, tuple(args))
        assert error.code == "resource_projection_unverified"
        assert not env.sheba_state_dir.exists()


@pytest.mark.parametrize("host", ["codex", "agy"])
def test_phase5_daemon_rejects_private_resources_even_with_grant(isolated_cli, clone_a, host):
    env = isolated_cli
    _fake_host(env, host, "1.6.2")
    env.write_global_config(
        '[rules.fixture]\ntext = "Private rule"\nvisibility = "granted-projects"\n'
    )
    (clone_a / "sheba.toml").write_text('schema_version = 1\nrules_enable = ["fixture"]\n')
    _assert_exit(run_sheba_subprocess(["grant"], env.env, cwd=clone_a), 0)
    error = _launch_error(env, host, clone_a, ("app-server" if host == "codex" else "acp",))
    assert error.exit_code == 4
    assert not (env.sheba_state_dir / "projected").exists()


@pytest.mark.parametrize(
    "leaves,summary,exits",
    [
        (("passed", "unverified"), "passed", (0, 4)),
        (("passed", "unmet"), "passed", (0, 5)),
        (("unmet", "unmet"), "unmet", (5, 5)),
        (("passed", "failed"), "failed", (0, 4)),
        (("unmet", "unverified"), "unverified", (5, 4)),
        (("unverified", "passed"), "passed", (4, 0)),
        (("unverified", "unverified"), "unverified", (4, 4)),
        (("unverified", "unmet"), "unverified", (4, 5)),
        (("unverified", "failed"), "failed", (4, 4)),
        (("failed", "passed"), "failed", (4, 0)),
        (("failed", "unverified"), "failed", (4, 4)),
        (("failed", "unmet"), "failed", (4, 5)),
        (("failed", "failed"), "failed", (4, 4)),
        (("unmet", "failed"), "failed", (5, 4)),
        (("unmet", "passed"), "passed", (5, 0)),
        (("passed", "passed"), "passed", (0, 0)),
    ],
)
@pytest.mark.parametrize("filtered", [False, True])
def test_phase5_runtime_uses_mcp_transport_leaves(
    isolated_cli, monkeypatch, leaves, summary, exits, filtered
):
    from sheba.hosts.base import ResourceRenderPlan
    from sheba.hosts.pi import PiAdapter
    from sheba.types import CapabilityState, McpTransport, ResourceKind

    env = isolated_cli
    fake = _fake_host(env, "pi", "1.10.0")
    cap = PiAdapter().capability()
    cap = replace(
        cap,
        version_mcp_transport_capabilities={
            ("1.10.0", "standalone", transport): CapabilityState(state)
            for transport, state in zip(McpTransport, leaves, strict=True)
        },
    )
    assert cap.resource_capabilities[ResourceKind.MCP] == summary
    monkeypatch.setattr(PiAdapter, "capability", lambda _: cap)
    monkeypatch.setattr(PiAdapter, "plan_resource_projection", lambda *args: ResourceRenderPlan())
    monkeypatch.setattr(shim_state, "read_host_package_version", lambda *args, **kwargs: "1.10.0")

    class Handoff(Exception):
        pass

    for transport, expected in zip(McpTransport, exits, strict=True):
        native = (
            f'command = "{fake.binary}"\n'
            if transport is McpTransport.STDIO
            else 'endpoint_ref = "local-mcp"\n'
        )
        hosts = 'hosts = ["codex"]\n' if filtered else 'hosts = ["pi"]\n'
        env.write_host_toml(
            f'[mcps.fixture]\ntransport = "{transport}"\n{native}{hosts}'
            'visibility = "public"\nenabled_by_default = true\n'
            '[providers.local-mcp]\nprotocol = "openai-compatible"\nauth_kind = "none"\n'
            'visibility = "public"\nbase_url = "https://public.example.invalid/mcp"\n'
        )
        with patch.object(shims, "_exec_host", side_effect=Handoff) as handoff:
            if filtered or expected == 0:
                with pytest.raises(Handoff):
                    launch_host("pi", None, [], env.env, env.root, effective_uid_fn=lambda: 123)
                handoff.assert_called_once()
            else:
                with pytest.raises(ShebaError) as caught:
                    launch_host("pi", None, [], env.env, env.root, effective_uid_fn=lambda: 123)
                assert caught.value.exit_code == expected
                assert all(part in caught.value.message for part in ("pi", "fixture", transport))
                handoff.assert_not_called()


@pytest.mark.parametrize(
    "args",
    [
        ("server", "start"),
        ("--server",),
        ("--server=false",),
        ("--hub",),
        ("--hub_port=4400",),
        ("--no-server=false",),
        ("--gemini-dir", "other"),
        ("plugin", "link", "fixture", "other"),
        ("acp", "--no-server"),
        ("acp", "--hub-port", "4400"),
        ("remote-control",),
        ("--remote-agent",),
        ("--remote-control=true",),
        ("unknown-command",),
        ("acp", "--gemini-dir=other"),
        ("acp", "--gemini_dir", "other"),
        ("acp", "--app_data_dir=other"),
        ("acp", "--add-dir", "other"),
        ("--settings", "{}"),
        ("acp", "--include-default-customizations=true"),
    ],
)
def test_phase5_agy_rejects_unsafe_launch_args(isolated_cli, args):
    env = isolated_cli
    fake = _fake_host(env, "agy", "1.6.2")
    _assert_no_handoff(env, fake, _launch(env, "agy", *args), 4)


@pytest.mark.parametrize("version", ["1.5.25", "1.6.1"])
def test_phase5_agy_rejects_previous_versions(isolated_cli, monkeypatch, version):
    from sheba.hosts import agy

    env = isolated_cli
    fake = _fake_host(env, "agy", version)
    fake.binary.write_text(f'#!/bin/sh\nprintf "%s\\n" "{version}"\n')
    monkeypatch.setattr(agy, "_PINNED_SHA256", hashlib.sha256(fake.binary.read_bytes()).hexdigest())
    error = _launch_error(env, "agy", env.root, ())
    assert error.code == "unsupported_agy_binary"
    assert not fake.capture.exists()


def test_phase5_agy_write_free_pin_and_model_projection(isolated_cli, monkeypatch):
    from sheba.hosts import agy, get_adapter

    env = isolated_cli
    fake = _fake_host(env, "agy", "1.6.2")
    env.write_global_config(
        _phase5_agy_catalog() + 'effort = "high"\nmode = "plan"\nagent = "analyst"\n'
    )
    adapter = get_adapter("agy")
    before = _snapshot(env.root)
    unknown = adapter.observe_readonly(str(env.root), env.env, None)
    assert (unknown.host_binary_status, unknown.host_binary_version) == ("unverified", None)
    assert _snapshot(env.root) == before
    fake.binary.write_text('#!/bin/sh\nprintf "1.6.2\\n"\n')
    monkeypatch.setattr(agy, "_PINNED_SHA256", hashlib.sha256(fake.binary.read_bytes()).hexdigest())
    before = _snapshot(env.root)
    known = adapter.observe_readonly(str(env.root), env.env, None)
    assert (known.host_binary_status, known.host_binary_version) == ("available", "1.6.2")
    assert _snapshot(env.root) == before

    with (
        patch.object(shims, "_exec_host", side_effect=RuntimeError("handoff")) as handoff,
        pytest.raises(RuntimeError, match="handoff"),
    ):
        launch_host(
            "agy",
            None,
            [
                "--model=fixture",
                "--no-server=true",
                "--effort=none",
                "--print=--help",
                "--disable-slash-commands=true",
            ],
            env.env,
            env.root,
        )
    argv, _, _ = handoff.call_args.args
    assert "--model=native-model" in argv
    assert "--effort=none" in argv
    assert "--print=--help" in argv and "--help" not in argv
    assert argv.count("--no-server") == 1
    assert _option_values(argv, "--mode") == ["plan"]
    assert _option_values(argv, "--agent") == ["analyst"]
    assert "--disable-slash-commands" in argv


@pytest.mark.parametrize(
    ("token", "expected"),
    [
        ("-p=--help", "-p=--help"),
        ("--print=--help", "--print=--help"),
        ("--output_format=json", "--output-format=json"),
        ("--json_schema=first=second_value", "--json-schema=first=second_value"),
        ("--print=--", "--print=--"),
    ],
)
def test_agy_normalizes_joined_option_names_and_preserves_values(token, expected):
    from sheba.hosts import get_adapter

    assert get_adapter("agy").parse_args([token], "/").passthrough_args == (expected,)


@pytest.mark.parametrize(
    ("args", "code"),
    [
        (["--output_format="], "invalid_arguments"),
        (["--", "--print=fixture"], "unsupported_agy_backend"),
    ],
)
def test_agy_rejects_empty_joined_value_and_option_separator(args, code):
    from sheba.hosts import get_adapter

    with pytest.raises(ShebaError) as error:
        get_adapter("agy").parse_args(args, "/")
    assert error.value.code == code


@pytest.mark.parametrize(
    ("enabled_by_default", "enabled", "disabled", "projected_enabled", "blocker"),
    [
        ("false", '["first"]', '["second"]', None, "agy_plugin_identity_collision"),
        ("false", '["first", "second"]', "[]", True, "agy_standalone_isolation_unverified"),
        ("true", "[]", "[]", True, "agy_standalone_isolation_unverified"),
        ("false", "[]", "[]", False, "agy_standalone_isolation_unverified"),
    ],
)
def test_agy_plugin_readiness_matches_launch_and_renderer(
    isolated_cli, enabled_by_default, enabled, disabled, projected_enabled, blocker
):
    from sheba.hosts import get_adapter

    env = isolated_cli
    fake = _fake_host(env, "agy", "1.6.2")
    env.write_global_config(f"""
[plugins.first]
host = "agy"
native_ref = "sample@market"
enabled_by_default = {enabled_by_default}
[plugins.second]
host = "agy"
native_ref = "sample@market"
enabled_by_default = {enabled_by_default}
[profiles.fixture]
host = "agy"
plugins_enable = {enabled}
plugins_disable = {disabled}
""")
    result = run_sheba_subprocess(
        ["check", "--host", "agy", "--profile", "fixture", "--json"], env.env, cwd=env.root
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert {
        "agy_plugin_identity_collision",
        "agy_standalone_isolation_unverified",
    }.intersection(report["blockers"]) == {blocker}

    config = load_config(env.root, env.env)
    resolution = resolve_effective(
        config, effective_cwd=str(env.root), env=env.env, host="agy", cli_profile="fixture"
    )
    adapter = get_adapter("agy")
    parsed = adapter.parse_args([], str(env.root))
    _assert_no_handoff(env, fake, _launch(env, "agy", profile="fixture"), 4)
    assert _launch_error(env, "agy", env.root, (), profile="fixture").code == blocker
    if blocker == "agy_plugin_identity_collision":
        assert "Resolve conflicting toggles" in report["next_action"]
        with pytest.raises(ShebaError) as conflict:
            adapter.plan_resource_projection(parsed, resolution, str(env.root), ())
        assert conflict.value.code == blocker
    else:
        assert "Clear enabled and disabled AGY plugin selections" in report["next_action"]
        plan = adapter.plan_resource_projection(parsed, resolution, str(env.root), ())
        (output,) = plan.native_outputs
        assert json.loads(output.content) == {
            "plugins": {"sample@market": {"enabled": projected_enabled}}
        }


@pytest.mark.parametrize(
    ("route", "code"),
    [
        ('allowed_origins = ["https://public.example.invalid"]\n', "endpoint_lock_violation"),
        ("", "unverifiable_native_provider"),
    ],
)
def test_phase5_agy_standalone_rejects_unbound_provider(isolated_cli, route, code):
    env = isolated_cli
    fake = _fake_host(env, "agy", "1.6.2")
    env.write_host_toml(
        _phase5_agy_catalog()
        .replace(
            'protocol = "native-oauth"\nauth_kind = "oauth"\n',
            'protocol = "openai-compatible"\nauth_kind = "none"\nvisibility = "public"\n'
            'base_url = "https://public.example.invalid/v1"\n' + route,
        )
        .replace('remote_id = "native-model"', 'remote_id = "native-model"\nvisibility = "public"')
    )
    args = ("--model", "fixture", "--print", "prompt")
    _assert_no_handoff(env, fake, _launch(env, "agy", *args), 4)
    assert _launch_error(env, "agy", env.root, args).code == code


def test_phase5_agy_standalone_denies_parent_of_private_native_root(isolated_cli):
    env = isolated_cli
    fake = _fake_host(env, "agy", "1.6.2")
    private = env.home / ".gemini/config"
    private.mkdir(parents=True)
    (private / "config.json").write_text("{}")
    env.write_host_toml(f'[hosts.agy.instances.private]\nroot_dir = "{private}"\n')
    _assert_no_handoff(env, fake, _launch(env, "agy"), 4)
    assert _launch_error(env, "agy", env.root, ()).code == "private_instance_denied"


@pytest.mark.parametrize("enabled_by_default", [True, False])
def test_phase5_agy_standalone_denies_unauthorized_native_plugin(isolated_cli, enabled_by_default):
    env = isolated_cli
    fake = _fake_host(env, "agy", "1.6.2")
    native = env.home / ".gemini/config"
    native.mkdir(parents=True)
    (native / "config.json").write_text('{"plugins":{"private-plugin":{"enabled":true}}}')
    env.write_host_toml(f"""
[plugins.fixture]
host = "agy"
native_ref = "private-plugin"
visibility = "granted-projects"
enabled_by_default = {str(enabled_by_default).lower()}
""")
    _assert_no_handoff(env, fake, _launch(env, "agy"), 4)
    assert _launch_error(env, "agy", env.root, ()).code == "unauthorized_plugin_override"


def test_phase5_agy_handoff_keeps_verified_fd_after_path_replacement(isolated_cli, monkeypatch):
    from sheba.hosts import agy

    env = isolated_cli
    fake = _fake_host(env, "agy", "1.6.2")
    verified = b'#!/bin/sh\nprintf "1.6.2\\n"\n'
    fake.binary.write_bytes(verified)
    monkeypatch.setattr(agy, "_PINNED_SHA256", hashlib.sha256(verified).hexdigest())
    replacement = fake.binary.with_name("replacement")
    replacement.write_text("#!/bin/sh\nexit 77\n")
    replacement.chmod(0o700)
    observed = fake.binary.stat()
    monkeypatch.chdir(env.root)
    real_probe = subprocess.run

    def replace_after_probe(*args, **kwargs):
        (fd,) = kwargs["pass_fds"]
        assert os.path.samestat(observed, os.fstat(fd))
        result = real_probe(*args, **kwargs)
        replacement.replace(fake.binary)
        return result

    def intercept_exec(fd, argv, final_env):
        assert isinstance(fd, int) and not os.get_inheritable(fd)
        assert argv[0] == str(fake.binary) and final_env["HOME"] == str(env.home)
        assert os.path.samestat(observed, os.fstat(fd))
        assert not os.path.samestat(observed, fake.binary.stat())
        assert os.pread(fd, len(verified), 0) == verified
        raise OSError(errno.ENOENT, "fixture handoff error")

    with (
        patch.object(agy.subprocess, "run", side_effect=replace_after_probe) as probe,
        patch.object(os, "execve", side_effect=intercept_exec) as handoff,
        pytest.raises(ShebaError) as caught,
    ):
        launch_host("agy", None, [], env.env, env.root)
    assert caught.value.code == "invalid_host_binary"
    handoff.assert_called_once()
    assert handoff.call_args.args[0] == probe.call_args.kwargs["pass_fds"][0]
    with pytest.raises(OSError) as closed:
        os.fstat(handoff.call_args.args[0])
    assert closed.value.errno == errno.EBADF


@pytest.mark.parametrize(
    ("transport", "state", "exit_code", "code"),
    [
        ("stdio", "unmet", 5, "resource_capability_unmet"),
        ("streamable-http", "unverified", 4, "resource_projection_unverified"),
    ],
)
def test_phase5_agy_standalone_checks_mcp_transport_before_isolation(
    isolated_cli, monkeypatch, transport, state, exit_code, code
):
    from sheba.hosts import get_adapter
    from sheba.types import CapabilityState, McpTransport

    env = isolated_cli
    fake = _fake_host(env, "agy", "1.6.2")
    binding = (
        f'command = "{fake.binary}"\n' if transport == "stdio" else 'endpoint_ref = "fixture"\n'
    )
    env.write_host_toml(f"""
[providers.fixture]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"
base_url = "https://public.example.invalid/mcp"
[mcps.fixture]
transport = "{transport}"
{binding}visibility = "public"
enabled_by_default = true
""")
    adapter = get_adapter("agy")
    cap = adapter.capability()
    monkeypatch.setattr(
        adapter,
        "capability",
        lambda: replace(
            cap,
            version_mcp_transport_capabilities={
                ("1.6.2", "standalone", McpTransport(transport)): CapabilityState(state),
                ("1.6.2", "acp", McpTransport(transport)): CapabilityState.PASSED,
            },
        ),
    )
    monkeypatch.setattr(adapter, "inspect_binary_version", lambda *args: "1.6.2")
    error = _launch_error(env, "agy", env.root, ())
    assert error.exit_code == exit_code and error.code == code
    assert f"MCP transport {transport} fixture" in error.message
    assert "agy" in error.message and "standalone" in error.message
    assert not env.sheba_state_dir.exists() and not fake.capture.exists()


def test_phase5_agy_standalone_private_resources_fail_closed(isolated_cli, clone_a):
    env = isolated_cli
    _fake_host(env, "agy", "1.6.2")
    env.write_global_config(
        '[rules.fixture]\ntext = "Private rule"\nvisibility = "granted-projects"\n'
    )
    (clone_a / "sheba.toml").write_text('schema_version = 1\nrules_enable = ["fixture"]\n')
    _assert_exit(run_sheba_subprocess(["grant"], env.env, cwd=clone_a), 0)
    assert _launch_error(env, "agy", clone_a, ()).exit_code == 4
    assert not (env.sheba_state_dir / "projected").exists()


def test_phase5_agy_public_acp_renders_disposable_customizations(isolated_cli, monkeypatch):
    from sheba.hosts import agy, get_adapter
    from sheba.resources.projections import collect_projection_inputs
    from sheba.types import CapabilityState, ResourceKind

    env = isolated_cli
    public = env.root / "agy-public"
    public.mkdir(mode=0o700)
    fake = _fake_host(env, "agy", "1.6.2")
    env.write_host_toml(
        f'[hosts.agy.public]\nroot_dir = "{public}"\n'
        '[mcp_env.private]\nenv_var = "PRIVATE_AGY_CREDENTIAL"\n'
    )
    env.write_global_config("""
[rules.fixture]
text = "Public rule"
enabled_by_default = true
[plugins.extra]
host = "agy"
native_ref = "extra-public@marketplace"
enabled_by_default = true
""")
    config = load_config(env.root, env.env)
    resolution = resolve_effective(
        config, effective_cwd=str(env.root), env=env.env, host="agy", reused_daemon_public_only=True
    )
    adapter = get_adapter("agy")
    parsed = adapter.parse_args(
        ["acp", "--stdio", "--include-default-customizations=false"], str(env.root)
    )
    root = env.root / "disposable"
    plan = adapter.plan_resource_projection(
        parsed, resolution, str(root), collect_projection_inputs(config, resolution)
    )
    assert _option_values(list(plan.args), "--gemini-dir") == [str(root / "native")]
    files = {out.relative_path: out.content for out in plan.native_outputs}
    manifest = json.loads(files["native/config/plugins/sheba-rule-fixture/plugin.json"])
    assert manifest["x-sheba-managed"] is True
    assert manifest["x-sheba-resource-kind"] == "rule"
    assert manifest["x-sheba-content-digest"] == hashlib.sha256(b"Public rule").hexdigest()
    assert files["native/config/plugins/sheba-rule-fixture/rules/AGENTS.md"] == b"Public rule"
    assert json.loads(files["native/config/config.json"])["plugins"] == {
        "extra-public@marketplace": {"enabled": True},
        "sheba-rule-fixture": {"enabled": True},
    }
    conflicting = replace(resolution, plugins_disabled=resolution.plugins_enabled)
    with pytest.raises(ShebaError) as collision:
        adapter.plan_resource_projection(
            parsed, conflicting, str(root), collect_projection_inputs(config, resolution)
        )
    assert collision.value.code == "agy_plugin_identity_collision"
    native = adapter.build_launch_projection(parsed, resolution, env.env, config, "/usr/bin/agy")
    (app_data,) = _option_values(list(plan.args), "--app-data-dir")
    assert (root / "native" / app_data).resolve() == public / "antigravity-cli"
    assert "--include-default-customizations=false" in native.argv
    cap = replace(
        adapter.capability(),
        version_resource_capabilities={
            ("1.6.2", "acp"): {
                ResourceKind.RULE: CapabilityState.PASSED,
            }
        },
    )
    monkeypatch.setattr(adapter, "capability", lambda: cap)
    fake.binary.write_text('#!/bin/sh\nprintf "1.6.2\\n"\n')
    monkeypatch.setattr(agy, "_PINNED_SHA256", hashlib.sha256(fake.binary.read_bytes()).hexdigest())
    with (
        patch.object(shims, "_exec_host", side_effect=RuntimeError("handoff")) as handoff,
        pytest.raises(RuntimeError, match="handoff"),
    ):
        launch_host(
            "agy",
            None,
            ["acp", "--stdio"],
            env.env | {"PRIVATE_AGY_CREDENTIAL": "synthetic-test-reference"},
            env.root,
            effective_uid_fn=lambda: 123,
        )
    argv, child_env, _ = handoff.call_args.args
    assert argv[:2] == [str(fake.binary), "acp"]
    (gemini_path,) = _option_values(argv, "--gemini-dir")
    (app_data,) = _option_values(argv, "--app-data-dir")
    assert Path(gemini_path).is_relative_to(env.sheba_state_dir / "projected")
    assert (Path(gemini_path) / app_data).resolve() == public / "antigravity-cli"
    assert "PRIVATE_AGY_CREDENTIAL" not in child_env
    assert isinstance(handoff.call_args.kwargs["binary_fd"], int)


@pytest.fixture
def phase5_agy_targets(v02_env, worktree_fixtures, monkeypatch):
    from sheba.hosts.agy import AgyAdapter
    from sheba.hosts.base import NativeObservation
    from sheba.resources.projections import collect_projection_inputs
    from sheba.types import CapabilityState

    env, repo = v02_env, worktree_fixtures.main
    root = env.root / "agy-user"
    (root / "config").mkdir(parents=True)
    (root / "config/config.json").write_text(
        '{"plugins":{"unrelated":{"enabled":false}, '
        '"sheba-skill-shared-name":{"enabled":false}, '
        '"sheba-rule-shared-name":{"enabled":false}}}\n'
    )
    (root / "config/mcp_config.json").write_text(
        '{"mcpServers":{"fixture":{"command":"/bin/false","args":[]}},"unrelated":true}\n'
    )
    env.write_host_toml(f"""
[hosts.agy]
root_dir = "{root}"
[hosts.agy.shared_resources.user_mcp_config]
mcps = ["fixture"]
[hosts.agy.shared_resources.user_plugins]
skills = ["shared-name"]
rules = ["shared-name"]
[mcps.fixture]
transport = "stdio"
command = "/bin/true"
visibility = "public"
enabled_by_default = true
""")
    env.write_global_config("""
[defaults]
host = "agy"
[rules.shared-name]
text = "Public rule"
enabled_by_default = true
[skills.shared-name]
path = "skills/shared-name"
enabled_by_default = true
""")
    skill = env.sheba_global_dir / "skills/shared-name"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        "---\nname: shared-name\ndescription: Fixture\n---\nFixture skill\n"
    )
    adapter = AgyAdapter()
    cap = adapter.capability()
    cap = replace(
        cap,
        write_targets={
            path: replace(
                admission,
                version_write_window_state=CapabilityState.PASSED,
                real_state_changing_write_state=CapabilityState.PASSED,
                admitted=True,
                covers_plugin_packages=path == "config/config.json",
            )
            for path, admission in cap.write_targets.items()
        },
    )
    monkeypatch.setattr(AgyAdapter, "capability", lambda _: cap)
    monkeypatch.setattr(
        AgyAdapter,
        "observe_native_write_version",
        lambda *args, **kwargs: NativeObservation(
            host_binary_status="available",
            host_binary_version="1.6.2",
        ),
    )
    monkeypatch.setattr(AgyAdapter, "verify_write_window", lambda *args, **kwargs: True)
    config = load_config(repo, env.env, worktree_root=str(repo))
    resolution = resolve_effective(config, effective_cwd=str(repo), env=env.env, host="agy")
    plan = adapter.plan_resource_projection(
        adapter.parse_args([], str(repo)),
        resolution,
        str(env.root / "scratch"),
        collect_projection_inputs(config, resolution),
    )
    for output in plan.native_outputs:
        if output.relative_path.startswith("native/config/plugins/"):
            path = root / output.relative_path.removeprefix("native/")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(output.content)
    return env, repo, root


@pytest.mark.parametrize("header", ["Proxy-Authorization", "pRoXy-AuThOrIzAtIoN"])
def test_phase5_agy_proxy_authorization_blocks_sync_before_diff(phase5_agy_targets, capsys, header):
    from test_sync_recover import _cli_in_env

    env, repo, root = phase5_agy_targets
    target = root / "config/mcp_config.json"
    token = "-".join(("sk", "fixture", "proxy", "credential", "canary"))
    target.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "fixture": {
                        "serverUrl": "https://public.example.invalid/mcp",
                        "headers": {header: f"Basic {token}"},
                    }
                }
            }
        )
    )
    before = _snapshot(root)
    result = _cli_in_env(env.env, repo, capsys, "sync", "--target", "user_mcp_config")
    _assert_exit(result, 4)
    assert json.loads(result.stderr)["error"]["code"] == "plaintext_native_auth"
    assert not result.stdout and token not in result.stderr
    assert _snapshot(root) == before


@pytest.mark.parametrize("target", ["user_plugins", None])
def test_phase5_agy_targets_claim_sync_release_and_recover(phase5_agy_targets, capsys, target):
    from sheba import state
    from test_sync_recover import _cli_in_env, _stage

    env, repo, root = phase5_agy_targets
    plugins = root / "config/config.json"
    mcp = root / "config/mcp_config.json"
    old_mcp = mcp.read_bytes()
    invalid = run_sheba_subprocess(
        ["sync", "--host", "agy", "--target", "unknown", "--json"], env.env, cwd=repo
    )
    _assert_exit(invalid, 2)
    assert not (env.sheba_state_dir / "state.lock").exists()
    args = ("--target", target) if target is not None else ()
    _assert_exit(_cli_in_env(env.env, repo, capsys, "claim", *args), 0)
    report = _report(_cli_in_env(env.env, repo, capsys, "sync", "--yes", *args))
    expected = ["user_plugins"] if target else ["user_mcp_config", "user_plugins"]
    assert [entry["target"] for entry in report["target_results"]] == expected
    assert [entry["target"] for entry in report["shared_resource_results"]] == expected
    assert json.loads(plugins.read_bytes())["plugins"] == {
        "unrelated": {"enabled": False},
        "sheba-skill-shared-name": {"enabled": True},
        "sheba-rule-shared-name": {"enabled": True},
    }
    if target:
        assert mcp.read_bytes() == old_mcp
    else:
        assert json.loads(mcp.read_bytes())["mcpServers"]["fixture"]["command"] == os.path.realpath(
            "/bin/true"
        )
    ledger = state.load_ledger_readonly(env.sheba_state_dir)
    entry = next(value for value in ledger.values() if value.relative_path == "config/config.json")
    ledger[entry.target_key] = _stage(plugins, entry)
    with acquire_state_lock(env.sheba_state_dir):
        state.save_ledger_locked(env.sheba_state_dir, ledger)
    recovered = _report(_cli_in_env(env.env, repo, capsys, "recover", "--target", "user_plugins"))
    assert recovered["status"] == "rolled_back"
    config = env.sheba_config_dir / "host.toml"
    config.write_text(
        config.read_text()
        .replace('skills = ["shared-name"]\n', "")
        .replace('rules = ["shared-name"]\n', "")
    )
    _assert_exit(_cli_in_env(env.env, repo, capsys, "release", "--target", "user_plugins"), 0)
    assert all(
        value.relative_path != "config/config.json"
        for value in state.load_ledger_readonly(env.sheba_state_dir).values()
    )


@pytest.mark.parametrize("operation", ["claim", "release", "sync"])
def test_phase5_pending_second_agy_target_refuses_whole_invocation(
    phase5_agy_targets, capsys, operation
):
    from sheba import state
    from test_sync_recover import (
        _cli_in_env,
        _projection_generation,
        _projection_plan,
        _projection_publish,
        _projection_root,
        _projection_rule,
        _stage,
    )

    env, repo, root = phase5_agy_targets
    claim_args = ("--target", "user_plugins") if operation == "claim" else ()
    _assert_exit(_cli_in_env(env.env, repo, capsys, "claim", *claim_args), 0)
    config = env.sheba_config_dir / "host.toml"
    original = config.read_text()
    if operation == "release":
        config.write_text(original.replace('mcps = ["fixture"]\n', ""))
    item = _projection_rule(1)
    old_generation = _projection_publish(
        env.sheba_state_dir,
        _projection_generation(repo, 1, (item,), host=HostId.AGY),
        _projection_plan((item,)),
    )
    projected = _projection_root(env.sheba_state_dir, old_generation)
    ledger = state.load_ledger_readonly(env.sheba_state_dir)
    second = next(value for value in ledger.values() if value.relative_path == "config/config.json")
    ledger[second.target_key] = _stage(root / second.relative_path, second)
    with acquire_state_lock(env.sheba_state_dir):
        state.save_ledger_locked(env.sheba_state_dir, ledger)
    files = [root / "config/mcp_config.json", env.sheba_state_dir / "v1/ledger.json"]
    before = [path.read_bytes() for path in files]
    result = _cli_in_env(
        env.env, repo, capsys, operation, *(("--yes",) if operation == "sync" else ())
    )
    _assert_exit(result, 4)
    report = json.loads(result.stderr)
    assert report["error"]["code"] == "pending_write"
    if operation == "sync":
        assert report["projections_reconciled"]["removed_generations"] == 1
        assert not projected.exists()
    else:
        assert projected.exists()
    assert [path.read_bytes() for path in files] == before
    config.write_text(original)
    if operation == "claim":
        _assert_exit(_cli_in_env(env.env, repo, capsys, "claim", "--target", "user_mcp_config"), 0)
    _assert_exit(
        _cli_in_env(env.env, repo, capsys, "sync", "--yes", "--target", "user_mcp_config"), 0
    )
    recovered = _report(_cli_in_env(env.env, repo, capsys, "recover", "--target", "user_plugins"))
    assert recovered["status"] == "rolled_back"


@pytest.mark.parametrize("kind", ["skill", "rule"])
def test_phase5_agy_shared_package_selection_uses_kind_qualified_id(
    phase5_agy_targets, capsys, kind
):
    from test_sync_recover import _cli_in_env

    env, repo, root = phase5_agy_targets
    config = env.sheba_config_dir / "host.toml"
    other_kind = "rule" if kind == "skill" else "skill"
    config.write_text(config.read_text().replace(f'{other_kind}s = ["shared-name"]\n', ""))
    target = ("--target", "user_plugins")
    _assert_exit(_cli_in_env(env.env, repo, capsys, "claim", *target), 0)
    _assert_exit(_cli_in_env(env.env, repo, capsys, "sync", "--yes", *target), 0)
    plugins = json.loads((root / "config/config.json").read_bytes())["plugins"]
    assert plugins[f"sheba-{kind}-shared-name"]["enabled"] is True
    assert plugins[f"sheba-{other_kind}-shared-name"]["enabled"] is False


@pytest.mark.parametrize(
    "shape,code",
    [
        ("missing", "missing_managed_plugin_package"),
        ("unowned", "unowned_native_plugin_collision"),
        ("unknown-key", "plugin_package_payload_mismatch"),
        ("oversize", "plugin_package_payload_mismatch"),
        ("extra-mcp", "plugin_package_payload_mismatch"),
        ("extra-skill", "plugin_package_payload_mismatch"),
        ("extra-rule", "plugin_package_payload_mismatch"),
        ("extra-directory", "plugin_package_payload_mismatch"),
        ("hardlink", "plugin_package_payload_mismatch"),
        ("symlink", "plugin_package_payload_mismatch"),
        ("dot", "plugin_package_payload_mismatch"),
        ("bad-bytes", "plugin_package_payload_mismatch"),
    ],
)
def test_phase5_agy_rejects_unverified_package_layout(phase5_agy_targets, capsys, shape, code):
    from test_sync_recover import _cli_in_env

    env, repo, root = phase5_agy_targets
    _phase5_mutate_agy_package(root, shape)
    before = _snapshot(root)
    result = _cli_in_env(env.env, repo, capsys, "sync", "--yes", "--target", "user_plugins")
    _assert_exit(result, 4)
    assert json.loads(result.stderr)["error"]["code"] == code
    assert not result.stdout and _snapshot(root) == before
    assert not (env.sheba_state_dir / "v1/ledger.json").exists()


def _phase5_mutate_agy_package(root, shape):
    packages = root / "config/plugins"
    rule = packages / "sheba-rule-shared-name"
    skill = packages / "sheba-skill-shared-name"
    manifest = rule / "plugin.json"
    if shape == "missing":
        manifest.unlink()
    elif shape == "unowned":
        manifest.write_text('{"name":"custom"}')
    elif shape == "unknown-key":
        manifest.write_text(json.dumps(json.loads(manifest.read_bytes()) | {"hooks": []}))
    elif shape == "oversize":
        manifest.write_bytes(manifest.read_bytes() + b" " * (64 * 1024))
    elif shape == "extra-mcp":
        (rule / "mcp_config.json").write_text("{}")
    elif shape == "extra-skill":
        (rule / "skills/extra").mkdir(parents=True)
        (rule / "skills/extra/SKILL.md").touch()
    elif shape == "extra-rule":
        (skill / "rules").mkdir()
        (skill / "rules/AGENTS.md").touch()
    elif shape == "extra-directory":
        (skill / "skills/sneaky").mkdir()
    elif shape == "hardlink":
        os.link(manifest, packages / "alias.json")
    elif shape == "symlink":
        manifest.rename(packages / "alias.json")
        manifest.symlink_to(packages / "alias.json")
    elif shape == "dot":
        (skill / "skills/shared-name/.extra").touch()
    else:
        (rule / "rules/AGENTS.md").write_text("Changed rule")


@pytest.mark.parametrize("when", ["write-window", "before-replace"])
@pytest.mark.parametrize("shape", ["unknown-key", "extra-mcp", "extra-rule", "bad-bytes"])
def test_phase5_agy_rechecks_packages_through_publication(
    phase5_agy_targets, capsys, monkeypatch, when, shape
):
    from sheba import state
    from sheba.hosts.agy import AgyAdapter
    from test_sync_recover import _cli_in_env

    env, repo, root = phase5_agy_targets
    path = root / "config/config.json"
    before = path.read_bytes()
    _assert_exit(_cli_in_env(env.env, repo, capsys, "claim", "--target", "user_plugins"), 0)
    with monkeypatch.context() as fault:
        if when == "write-window":

            def verify(*args, **kwargs):
                _phase5_mutate_agy_package(root, shape)
                return True

            fault.setattr(AgyAdapter, "verify_write_window", verify)
        else:
            replace_file = state.replace_staged_file

            def replace_after_mutation(*args, **kwargs):
                _phase5_mutate_agy_package(root, shape)
                return replace_file(*args, **kwargs)

            fault.setattr(state, "replace_staged_file", replace_after_mutation)
        result = _cli_in_env(env.env, repo, capsys, "sync", "--yes", "--target", "user_plugins")
    _assert_exit(result, 4)
    assert json.loads(result.stderr)["error"]["code"] == "plugin_package_payload_mismatch"
    assert path.read_bytes() == before
    if when == "before-replace":
        recovered = _report(
            _cli_in_env(env.env, repo, capsys, "recover", "--target", "user_plugins")
        )
        assert recovered["status"] == "rolled_back"


@pytest.mark.parametrize("alias", [False, True])
def test_preset_export_directory_reserved_even_with_force(preset_lab, alias):
    from sheba.shims import export_shims
    from sheba.types import InvalidInputError

    h = preset_lab.laptop
    h.write_host_toml("schema_version=1\n")
    dest = h.xdg_data / "sheba" / "preset-bin"
    dest.mkdir(parents=True, mode=0o700)
    if alias:
        (h.root / "alias").symlink_to(dest)
        dest = h.root / "alias"
    with pytest.raises(InvalidInputError):
        export_shims(h.root, h.env, bin_dir=str(dest), force=True, prune=True)
    assert not list(dest.iterdir())
    assert not h.sheba_state_dir.exists()


def test_preset_machine_lock_blocks_other_state_writer(preset_lab):
    from sheba.policy import grant_clone, revoke_clone
    from sheba.safeio import acquire_state_lock, machine_guard
    from sheba.types import LockBusyError

    lab = preset_lab
    repo = lab.worktrees.main
    h = lab.workstation
    h.write_host_toml("schema_version=1\n")
    grant_clone(repo, h.env)
    before = lab.snapshot_files(lab.shared_machine)
    with acquire_state_lock(h.sheba_state_dir), machine_guard(lab.shared_machine.parent):
        with pytest.raises(LockBusyError):
            revoke_clone(repo, lab.alternate_state.env)
        assert before == lab.snapshot_files(lab.shared_machine)
    assert revoke_clone(repo, lab.alternate_state.env).status == "revoked"


@pytest.mark.parametrize(
    ("args", "variable", "error"),
    [
        (("--agent-dir", "other-agent"), None, "invalid_arguments"),
        (("list", "--agent-dir=other-agent"), None, "invalid_arguments"),
        (("mcp", "list"), None, "resource_projection_unverified"),
        (("-e", "builtin:mcp"), None, "resource_projection_unverified"),
        ((), "PI_PACKAGE_DIR", "invalid_pi_package_dir"),
    ],
)
def test_pi_blocks_unverified_startup_overrides(
    isolated_cli: HermeticEnv, pi_host: FakeHost, args, variable, error
) -> None:
    if variable:
        isolated_cli.env[variable] = str(isolated_cli.root / "other-package")
    assert _launch_error(isolated_cli, "pi", isolated_cli.root, args).code == error
    assert not pi_host.capture.exists()


@pytest.mark.parametrize("version", ["0.85.1", "1.11.0", "unknown", None])
def test_pi_rejects_unverified_handoff(
    isolated_cli: HermeticEnv, pinned_pi_host: FakeHost, version: str | None
) -> None:
    package = pinned_pi_host.binary.parent / "package.json"
    data = json.loads(package.read_text(encoding="utf-8"))
    if version is None:
        package.unlink()
    else:
        data["version"] = version
        package.write_text(json.dumps(data), encoding="utf-8")
    error = _launch_error(isolated_cli, "pi", isolated_cli.root, ("--mode", "rpc"))
    assert (error.exit_code, error.code) == (5, "host_version_unverified")
    assert not pinned_pi_host.capture.exists()


def test_pi_pinned_chat_catalog_keeps_provider_identity_and_model_type(tmp_path: Path) -> None:
    from sheba.hosts._pi_catalog import PI_PROVIDER_ENV_AUTH_GROUPS, bundled_model_details
    from sheba.hosts.pi import _read_models_store

    assert ("META_API_KEY",) in PI_PROVIDER_ENV_AUTH_GROUPS["meta"]
    assert ("QWEN_TOKEN_PLAN_INDIVIDUAL_CN_API_KEY",) in PI_PROVIDER_ENV_AUTH_GROUPS[
        "qwen-token-plan-individual-cn"
    ]
    assert not PI_PROVIDER_ENV_AUTH_GROUPS["google-ai-ultra"]
    assert not bundled_model_details("azure-openai-responses")
    assert {model[3] for model in bundled_model_details("azure")} == {
        "azure-openai-responses",
        "openai-completions",
    }
    assert not bundled_model_details("typesafe")  # Classifier-only provider.
    assert "gemini-4-hydrogen" in {model[0] for model in bundled_model_details("google-ai-ultra")}
    model = "deepseek-v4-pro"
    for provider in ("azure", "deepseek", "qwen-token-plan-individual-cn"):
        assert model in {entry[0] for entry in bundled_model_details(provider)}

    (tmp_path / "models-store.json").write_text(
        json.dumps(
            {
                "openai": {
                    "lastModified": PI_BUILTIN_MODEL_DATA_GENERATED_AT + 1,
                    "models": [
                        {"type": "image", "provider": "openai", "id": "gpt-image-2"},
                        {"type": "chat", "provider": "openai", "id": "fixture-chat"},
                    ],
                }
            }
        ),
        encoding="utf-8",
    )
    overlay, _, _ = _read_models_store(str(tmp_path), {})
    assert [entry.id for entry in overlay["openai"]] == ["fixture-chat"]


def test_pi_enabled_models_preserves_cross_provider_exact_matches() -> None:
    from sheba.hosts.pi import _bundled_models, _scoped_pattern_matches

    available = [*_bundled_models("azure"), *_bundled_models("openai")]
    matches, guaranteed = _scoped_pattern_matches(
        "gpt-6.2-sol", available, frozenset({"azure", "openai"}), glob=False, verified_english=True
    )
    assert guaranteed
    assert [(model.provider, model.id) for model in matches] == [
        ("azure", "gpt-6.2-sol"),
        ("openai", "gpt-6.2-sol"),
    ]


def test_pi_enabled_models_resolves_provider_prefixed_fuzzy_match() -> None:
    from sheba.hosts.pi import _bundled_models, _scoped_pattern_matches

    available = [*_bundled_models("azure"), *_bundled_models("openai")]
    matches, guaranteed = _scoped_pattern_matches(
        "azure/gpt-6.2",
        available,
        frozenset({"azure", "openai"}),
        glob=False,
        verified_english=True,
    )
    assert guaranteed
    assert [(model.provider, model.id) for model in matches] == [
        ("azure", "gpt-6.2-sol-healthcare")
    ]


def test_pi_denies_private_provider_prefixed_fuzzy_match(
    isolated_cli: HermeticEnv, clone_a: Path, pinned_pi_host: FakeHost
) -> None:
    henv = isolated_cli
    henv.env.update(AZURE_OPENAI_API_KEY="fixture-azure", OPENAI_API_KEY="fixture-openai")
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.azure]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"
[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"
[models.azure-healthcare]
provider = "azure"
remote_id = "gpt-6.2-sol-healthcare"
visibility = "granted-projects"
"""
    )
    (henv.pi_agent_dir / "settings.json").write_text(
        '{"enabledModels":["azure/gpt-6.2"]}', encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)
    result = _run_shim(
        henv, "sheba-pi", clone_a, "--mode", "rpc", "--no-session", "--no-extensions"
    )
    _assert_no_handoff(henv, pinned_pi_host, result, 4)
    assert b"native default model requires authorization" in result.stderr


@pytest.mark.parametrize("denied_provider", [None, "azure", "openai"])
def test_pi_native_enabled_models_authorizes_each_cross_provider_exact_match(
    isolated_cli: HermeticEnv, clone_a: Path, pinned_pi_host: FakeHost, denied_provider: str | None
) -> None:
    henv = isolated_cli
    henv.env.update(AZURE_OPENAI_API_KEY="fixture-azure", OPENAI_API_KEY="fixture-openai")
    config = _CONFIG_V1
    for provider in ("azure", "openai"):
        config += f"""
[providers.{provider}]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"
[models.{provider}-healthcare]
provider = "{provider}"
remote_id = "gpt-6.2-sol-healthcare"
visibility = "granted-projects"
"""
    if denied_provider:
        config += f"""
[models.private-exact]
provider = "{denied_provider}"
remote_id = "gpt-6.2-sol"
visibility = "granted-projects"
"""
    henv.write_host_toml(config)
    (henv.pi_agent_dir / "settings.json").write_text(
        '{"enabledModels":["gpt-6.2-sol"]}', encoding="utf-8"
    )
    _assert_exit(_export(henv), 0)
    result = _run_shim(
        henv, "sheba-pi", clone_a, "--mode", "rpc", "--no-session", "--no-extensions"
    )

    if denied_provider:
        _assert_no_handoff(henv, pinned_pi_host, result, 4)
        assert b"native default model requires authorization" in result.stderr
    else:
        _assert_handoff(henv, pinned_pi_host, result)


@pytest.mark.parametrize(
    "type_field,chat_count",
    [
        pytest.param({}, 1, id="missing-type"),
        pytest.param({"type": None}, 1, id="null-type"),
        pytest.param({"type": "chat"}, 1, id="chat"),
        pytest.param({"type": "audio"}, 412, id="audio-only"),
        pytest.param({"type": "image"}, 0, id="image-only"),
        pytest.param({"type": "classifier"}, 0, id="classifier-only"),
    ],
)
def test_pi_openrouter_personalized_cache_replaces_builtin_without_timestamp(
    tmp_path: Path, type_field: dict[str, str | None], chat_count: int
) -> None:
    from sheba.hosts.pi import _bundled_models, _native_model_catalogs

    store = {
        "openrouter": {
            "models": [
                {
                    "provider": "openrouter",
                    "id": "fixture/only",
                    "baseUrl": "https://openrouter.ai/api/v1",
                    "api": "openai-completions",
                    **type_field,
                }
            ]
        }
    }
    path = tmp_path / "models-store.json"
    path.write_text(json.dumps(store), encoding="utf-8")
    (catalog,) = _native_model_catalogs(None, str(tmp_path))
    ids = [model.id for model in catalog.models["openrouter"]]
    assert len(ids) == chat_count
    if chat_count == 1:
        assert ids == ["fixture/only"]
    elif chat_count == 412:
        assert ids == [model.id for model in _bundled_models("openrouter")]

    store["openrouter"]["models"].clear()
    path.write_text(json.dumps(store), encoding="utf-8")
    (catalog,) = _native_model_catalogs(None, str(tmp_path))
    assert len(catalog.models["openrouter"]) > 1


@pytest.mark.parametrize(
    ("candidates", "winner"),
    [
        pytest.param([("fixture-alpha", 0), ("fixture-zeta", 1)], "fixture-alpha", id="rank"),
        pytest.param(
            [("fixture-alpha", None), ("fixture-zeta", 1)], "fixture-alpha", id="default-rank"
        ),
        pytest.param(
            [("fixture-20250101", 0), ("fixture-latest", 1)],
            "fixture-20250101",
            id="rank-before-alias",
        ),
        pytest.param(
            [("fixture-latest", 0), ("fixture-zeta-20250101", 0)], "fixture-latest", id="alias"
        ),
        pytest.param([("fixture-alpha", 1), ("fixture-zeta", 1)], "fixture-zeta", id="id-order"),
        pytest.param(
            [("fixture-20240101", 0), ("fixture-20250101", 0)], "fixture-20250101", id="date-order"
        ),
    ],
)
def test_pi_cached_fuzzy_selection_uses_rank_before_alias_and_id(
    tmp_path: Path, candidates: list[tuple[str, int | None]], winner: str
) -> None:
    from sheba.hosts.pi import (
        _cli_model_contenders,
        _native_model_catalogs,
        _scoped_pattern_matches,
    )

    store = {
        "openai": {
            "lastModified": PI_BUILTIN_MODEL_DATA_GENERATED_AT + 1,
            "models": [
                {
                    "provider": "openai",
                    "id": model_id,
                    **({"rank": rank} if rank is not None else {}),
                }
                for model_id, rank in candidates
            ],
        }
    }
    (tmp_path / "models-store.json").write_text(json.dumps(store), encoding="utf-8")
    (catalog,) = _native_model_catalogs(None, str(tmp_path))
    models = catalog.models["openai"]
    matches = _cli_model_contenders("openai", "fixture", models, verified_english=True)
    assert [model.id for model in matches] == [winner]
    for pattern in ("fixture", "openai/fixture"):
        matches, guaranteed = _scoped_pattern_matches(
            pattern, models, frozenset({"openai"}), glob=False, verified_english=True
        )
        assert guaranteed
        assert [model.id for model in matches] == [winner]


@pytest.mark.parametrize("suffix", ["", ":high"], ids=["literal", "thinking-suffix"])
@pytest.mark.parametrize("has_stripped_id", [False, True], ids=["full-id", "stripped-id-first"])
def test_pi_cli_prefers_qualified_exact_model_before_fuzzy(
    suffix: str, has_stripped_id: bool
) -> None:
    from sheba.hosts.pi import _CatalogModel, _cli_model_contenders

    models = [
        _CatalogModel("openrouter", "scaledown/toolcall:free", "ScaleDown", _PUBLIC_URL, None, 0),
        _CatalogModel("openrouter", "openrouter/free", "OpenRouter Free", _CORP_URL, None, 1),
    ]
    if has_stripped_id:
        models.append(_CatalogModel("openrouter", "free", "Free", _PUBLIC_URL, None, 2))

    matches = _cli_model_contenders(
        "openrouter", f"openrouter/free{suffix}", models, verified_english=True
    )

    assert [model.id for model in matches] == ["free" if has_stripped_id else "openrouter/free"]


@pytest.mark.parametrize("suffix", ["", ":high"], ids=["literal", "thinking-suffix"])
@pytest.mark.parametrize("exact_allowed", [False, True], ids=["deny-exact", "allow-exact"])
def test_pi_cli_endpoint_lock_follows_qualified_exact_model(
    isolated_cli: HermeticEnv,
    clone_a: Path,
    pi_host: FakeHost,
    suffix: str,
    exact_allowed: bool,
) -> None:
    henv = isolated_cli
    model_pattern = f"openrouter/free{suffix}"
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.openrouter]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"
base_url = "https://openrouter.ai/api/v1"
allowed_origins = ["https://openrouter.ai"]

[models.fixture-free]
provider = "openrouter"
remote_id = "{model_pattern}"
visibility = "public"
"""
    )
    henv.env["OPENROUTER_API_KEY"] = "fixture-openrouter"
    allowed_url = "https://openrouter.ai/api/v1"
    exact_url, fuzzy_url = (allowed_url, _CORP_URL) if exact_allowed else (_CORP_URL, allowed_url)
    store = {
        "openrouter": {
            "models": [
                {
                    "provider": "openrouter",
                    "id": model_id,
                    "api": "openai-completions",
                    "baseUrl": url,
                    "rank": rank,
                }
                for model_id, url, rank in (
                    ("scaledown/toolcall:free", fuzzy_url, 0),
                    ("openrouter/free", exact_url, 1),
                )
            ]
        }
    }
    (henv.pi_agent_dir / "models-store.json").write_text(json.dumps(store), encoding="utf-8")
    _assert_exit(_export(henv), 0)

    args = ("--provider", "openrouter", "--model", "fixture-free", "--no-extensions")
    result = _run_shim(henv, "sheba-pi", clone_a, *args)
    if exact_allowed:
        capture = _assert_handoff(henv, pi_host, result)
        assert _option_values(capture["argv"], "--provider") == ["openrouter"]
        assert _option_values(capture["argv"], "--model") == [model_pattern]
    else:
        _assert_no_handoff(henv, pi_host, result, 2)
        error = _launch_error(henv, "pi", clone_a, args)
        assert error.code == "endpoint_lock_violation"
        assert error.message.encode() in result.stderr


@pytest.mark.parametrize(
    "registration,cached,count",
    [
        pytest.param(None, False, 36, id="default"),
        pytest.param(
            {"oauth": "radius", "baseUrl": _RADIUS_ORIGIN + "/v1/"}, False, 36, id="default-alias"
        ),
        pytest.param({"oauth": "radius", "baseUrl": _PUBLIC_URL}, False, 0, id="custom-gateway"),
        pytest.param(None, True, 0, id="explicit-empty-cache"),
    ],
)
def test_pi_radius_offline_catalog(tmp_path: Path, registration, cached, count) -> None:
    from sheba.hosts.pi import _native_model_catalogs

    provider = "radius" if registration is None else "fixture-radius"
    if registration is not None:
        (tmp_path / "models.json").write_text(
            json.dumps({"providers": {provider: registration}}), encoding="utf-8"
        )
    if cached:
        (tmp_path / "models-store.json").write_text(
            json.dumps({"radius": {"models": []}}), encoding="utf-8"
        )
    (catalog,) = _native_model_catalogs(None, str(tmp_path))
    assert len(catalog.models[provider]) == count


def test_pi_uncached_radius_default_precedes_deepseek(
    isolated_cli: HermeticEnv, clone_a: Path, pinned_pi_host: FakeHost
) -> None:
    henv = isolated_cli
    henv.env.update(RADIUS_API_KEY="fixture-radius", DEEPSEEK_API_KEY="fixture-deepseek")
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.radius]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"
[providers.deepseek]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "granted-projects"
"""
    )
    _assert_exit(_export(henv), 0)
    result = _run_shim(
        henv, "sheba-pi", clone_a, "--mode", "rpc", "--no-session", "--no-extensions"
    )
    _assert_handoff(henv, pinned_pi_host, result)


@pytest.mark.parametrize(
    "generated_at,fresh",
    [
        pytest.param(PI_NPM_BUILTIN_MODEL_DATA_GENERATED_AT, True, id="npm"),
        pytest.param(PI_BUILTIN_MODEL_DATA_GENERATED_AT, False, id="standalone"),
    ],
)
def test_pi_models_store_uses_distribution_freshness_cutoff(
    tmp_path: Path, generated_at: int, fresh: bool
) -> None:
    from sheba.hosts.pi import _native_model_catalogs

    _write_pi_models_store(
        tmp_path, "fixture-midpoint", _PUBLIC_URL, PI_NPM_BUILTIN_MODEL_DATA_GENERATED_AT + 1
    )
    (catalog,) = _native_model_catalogs(None, str(tmp_path), generated_at=generated_at)
    assert any(model.id == "fixture-midpoint" for model in catalog.models["openai"]) is fresh


def test_legacy_dsh_export_refresh_and_directory_local_prune(isolated_cli):
    env = isolated_cli
    env.write_global_config(_CONFIG_V1)
    diagnostics = _report(
        run_sheba_subprocess(["check", "--host", "dsh", "--json"], env.env, cwd=env.root)
    )
    assert "export-bin --include-unverified" in diagnostics["next_action"]
    dsh = env.sheba_bin_dir / "sheba-dsh"
    other = env.root / "alternate-shims"
    _assert_exit(_export(env, "--include-unverified"), 0)
    _assert_exit(_export(env, "--include-unverified", "--bin-dir", str(other)), 0)
    before = dsh.stat()
    saved = dsh.read_bytes()
    record = _manifest(env)["directories"][str(env.sheba_bin_dir)]["sheba-dsh"]
    default = _report(_export(env, "--json"))
    assert "sheba-dsh" not in {entry["name"] for entry in default["entries"]}
    assert dsh.stat().st_ino == before.st_ino and dsh.read_bytes() == saved
    assert _manifest(env)["directories"][str(env.sheba_bin_dir)]["sheba-dsh"] == record
    dsh.chmod(0o600)
    refresh = _report(_export(env, "--include-unverified", "--json"))
    [entry] = [entry for entry in refresh["entries"] if entry["name"] == "sheba-dsh"]
    assert entry["action"] == "update"
    assert stat.S_IMODE(dsh.stat().st_mode) == 0o700
    preview = _report(_export(env, "--dry-run", "--prune", "--json"))
    assert preview["pruned"] == ["sheba-dsh"]
    assert dsh.read_bytes() == saved
    assert _manifest(env)["directories"][str(env.sheba_bin_dir)]["sheba-dsh"] == record
    actual = _report(_export(env, "--prune", "--json"))
    assert actual["pruned"] == ["sheba-dsh"]
    assert not dsh.exists()
    assert (other / dsh.name).read_bytes()
    assert dsh.name not in _manifest(env)["directories"][str(env.sheba_bin_dir)]
    assert dsh.name in _manifest(env)["directories"][str(other)]


@pytest.mark.parametrize("flags", [("--prune",), ("--dry-run", "--prune")])
def test_legacy_dsh_prune_obeys_ownership(isolated_cli, flags):
    env = isolated_cli
    _assert_exit(_export(env), 0)
    dsh = env.sheba_bin_dir / "sheba-dsh"
    dsh.write_text("untracked file\n")
    _assert_exit(_export(env, *flags), 0)
    assert dsh.read_text() == "untracked file\n"
    dsh.unlink()
    _assert_exit(_export(env, "--include-unverified"), 0)
    with dsh.open("a") as stream:
        stream.write("# locally modified\n")
    before = dsh.read_bytes(), _manifest_path(env).read_bytes()
    _assert_exit(_export(env), 0)
    _assert_exit(_export(env, *flags), 4)
    assert (dsh.read_bytes(), _manifest_path(env).read_bytes()) == before
