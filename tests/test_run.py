"""Public launch, read-only surface previews, and generated completions."""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

from conftest import make_fake_host_binary, run_sheba_subprocess
from sheba import shims
from sheba.resources.projections import load_projection_index_readonly
from sheba.shim_state import SHIM_MARKER
from sheba.types import ConflictOrDeniedError, ExitCode
from test_shims import _fake_host, _install_raw_argv_host, _install_sheba, _manifest_path
from test_surfaces import _reused_config

_CHECKOUT = Path(__file__).resolve().parents[1]


def _cli(henv, *args):
    return run_sheba_subprocess(list(args), henv.env, cwd=henv.root)


@pytest.mark.parametrize(
    "prefix",
    [
        ("dsh",),
        ("another-host",),
        ("pi", "print"),
        ("pi", "--mode=rpc"),
        ("--profile=",),
        ("--instance", ""),
        ("--profile", "clean", "--profile=daily"),
        ("--instance", "work", "--instance=work"),
        ("--instance", "UPPER"),
        ("--profile", "with\nnewline"),
        ("--host=pi",),
        ("--surface=t3-rpc",),
        ("--cwd=.",),
        ("--preset=pi-lite",),
        ("--shim-dir=.",),
        ("--approval=smart",),
        ("--json", "--secret-shaped-unrecognized"),
        ("--prof=daily",),
        ("--help", "--json"),
    ],
)
def test_v031_surface_run_rejects_invalid_prefix(v02_env, prefix):
    result = _cli(v02_env, "run", *prefix)
    assert result.returncode == 2 and result.stdout == ""
    assert result.stderr == "sheba: invalid_arguments. See sheba run --help.\n"
    assert not v02_env.sheba_state_dir.exists()


def test_v031_surface_run_owns_only_first_separator(v02_env):
    _install_raw_argv_host(v02_env, "pi")
    tail = [
        "--",
        "",
        "white space",
        "new\nline",
        "\"quotes'",
        "世界",
        os.fsdecode(b"\xff"),
        "--json",
    ]
    result = subprocess.run(
        [sys.executable, "-m", "sheba", "run", "pi", "--", *tail],
        cwd=v02_env.root,
        env=v02_env.env,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0 and result.stderr == b""
    native = result.stdout.split(b"\0")
    assert native[-len(tail) :] == [os.fsencode(token) for token in tail]
    without = _cli(v02_env, "run", "pi")
    empty = _cli(v02_env, "run", "pi", "--")
    assert (without.returncode, without.stderr) == (0, "")
    assert (empty.returncode, empty.stdout, empty.stderr) == (0, without.stdout, "")


def test_v031_surface_run_probe_uses_trusted_host_and_keeps_exit_codes(v02_env):
    pi = v02_env.root / "tools" / "pi"
    pi.write_text("#!/bin/sh\nprintf 'pi probe %s\\n' \"$1\"\nexit 19\n")
    pi.chmod(0o700)
    codex = make_fake_host_binary(v02_env.root / "tools", "codex", version_text="fixture codex")
    v02_env.write_global_config('[defaults]\nhost = "codex"\n')
    (v02_env.root / "sheba.toml").write_text("invalid project TOML !!")
    result = _cli(v02_env, "run", "--profile=missing", "--instance=missing", "--", "-V")
    assert (result.returncode, result.stdout, result.stderr) == (0, "fixture codex\n", "")
    assert codex.is_file()
    v02_env.write_host_toml('[defaults]\nhost = "pi"\n')
    result = _cli(v02_env, "run", "--", "-V")
    assert (result.returncode, result.stdout, result.stderr) == (19, "pi probe -V\n", "")
    assert "usage: sheba run" in _cli(v02_env, "run", "-h").stdout
    result = _cli(v02_env, "run", "pi", "--", "--help")
    assert (result.returncode, result.stdout, result.stderr) == (19, "pi probe --help\n", "")
    mixed = _cli(v02_env, "run", "pi", "--", "--help", "--json")
    assert mixed.returncode == 2 and mixed.stdout == "" and mixed.stderr.count("\n") == 1


def test_v031_surface_run_default_dsh_is_rejected(v02_env):
    v02_env.write_global_config('[defaults]\nhost = "dsh"\n')
    for tail in ((), ("--", "--version")):
        result = _cli(v02_env, "run", *tail)
        assert result.returncode == 2 and not result.stdout
        assert "unsupported_run_host" in result.stderr


@pytest.mark.parametrize("host", ["pi", "codex"])
def test_v031_surface_run_matches_exported_launchers(v02_env, host):
    sheba = _install_sheba(v02_env, v02_env.root / "tools")
    fake = _fake_host(v02_env, host, "pi 1.10.0" if host == "pi" else "codex-cli 0.179.0")
    v02_env.write_global_config(f"""
[defaults]
host = "{host}"
[defaults.profiles]
{host} = "{host}-daily"
[profiles.{host}-daily]
host = "{host}"
shim_name = "{host}-daily"
""")
    bin_dir = v02_env.root / "bin ' with spaces"
    result = subprocess.run(
        [sheba, "export-bin", "--bin-dir", bin_dir],
        cwd=v02_env.root,
        env=v02_env.env,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    manifest = _manifest_path(v02_env)
    before = manifest.read_bytes()
    records = json.loads(before)
    assert records["schema_version"] == 1
    for name, profile in ((f"sheba-{host}", None), (f"{host}-daily", f"{host}-daily")):
        launcher = bin_dir / name
        exact = f" --profile {profile}" if profile else ""
        expected = os.fsencode(
            f"#!/bin/sh\n{SHIM_MARKER}\nexec {shlex.quote(str(sheba))} _launch --host {host}"
            f'{exact} --shim-dir {shlex.quote(str(bin_dir))} -- "$@"\n'
        )
        assert launcher.read_bytes() == expected
        assert records["directories"][str(bin_dir)][name] == {
            "name": name,
            "host": host,
            "profile": profile,
            "sheba_bin": str(sheba),
            "sha256": hashlib.sha256(expected).hexdigest(),
        }

    tail = (
        ("--mode=rpc", "--no-session", "--", "café & 'quote'\n")
        if host == "pi"
        else ("café & 'quote'\n",)
    )
    observations = []
    shell = ["/bin/sh", "-c", 'exec "$@"', "launch-test"]
    for command in (
        [*shell, sheba, "run", host, "--profile=daily", "--", *tail],
        [*shell, sheba, "run", "--", *tail],
        [bin_dir / f"sheba-{host}", *tail],
        [bin_dir / f"{host}-daily", *tail],
    ):
        result = subprocess.run(
            command, cwd=v02_env.root, env=v02_env.env, capture_output=True, check=False
        )
        assert result.returncode == 0 and not result.stderr, (result.stdout, result.stderr)
        capture = json.loads(fake.capture.read_bytes())
        observations.append((result.stdout, capture))
    assert observations == [observations[0]] * 4
    assert observations[0][1]["cwd"] == str(v02_env.root)
    assert manifest.read_bytes() == before
    conflicting = bin_dir / f"{host}-daily"
    conflicting.write_text("#!/bin/sh\nexit 99\n")
    result = _cli(v02_env, "run", host, "--profile=daily", "--", *tail)
    assert result.returncode == 0 and not result.stderr
    assert manifest.read_bytes() == before


def test_v031_surface_projection_capacity_guidance_for_run_and_shim(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    sheba = v02_env.root / "tools" / "sheba"
    # Reach publication admission with one generation, including when tests run as root.
    sheba.write_text(
        f"#!{sys.executable}\n"
        "from functools import partial\n"
        "from sheba import shims\n"
        "from sheba.cli import main\n"
        "from sheba.resources import projections\n"
        "shims.launch_host = partial(shims.launch_host, effective_uid_fn=lambda: 1001)\n"
        "projections.MAX_PROJECTION_INDEX_PUBLISH_BYTES = 1\n"
        "raise SystemExit(main())\n",
        encoding="utf-8",
    )
    sheba.chmod(0o700)
    v02_env.write_global_config("""
[profiles.capacity-fixture]
host = "pi"
shim_name = "capacity-fixture"

[rules.capacity-rule]
text = "fixture rule body"
visibility = "public"
enabled_by_default = true
hosts = ["pi"]
""")
    bin_dir = v02_env.root / "bin"
    result = subprocess.run(
        [sheba, "export-bin", "--bin-dir", bin_dir],
        cwd=v02_env.root,
        env=v02_env.env,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr

    for command in (
        [sheba, "run", "pi", "--profile", "capacity-fixture", "--"],
        [bin_dir / "capacity-fixture"],
    ):
        result = subprocess.run(
            [*command, "--mode=rpc", "--", "fixture-private-prompt\nsecond line"],
            cwd=v02_env.root,
            env=v02_env.env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == ExitCode.CONFLICT_OR_DENIED
        assert result.stdout == ""
        assert result.stderr == (
            "sheba: projection_index_capacity_reached. Close sessions using older resources. "
            "Review the native settings writes that sync may perform. If needed, run "
            "`sheba sync --host HOST [--profile PROFILE]` in the affected workspace "
            "to reconcile obsolete projections. If capacity is still exhausted, "
            "see `sheba sync --help` for retired tombstone cleanup requirements.\n"
        )
    assert load_projection_index_readonly(v02_env.sheba_state_dir) is None


def test_v031_surface_run_preserves_native_signals(v02_env):
    native = _fake_host(v02_env, "pi", "pi 1.10.0").binary
    native.write_text("#!/bin/sh\nkill -TERM $$\n")
    native.chmod(0o700)
    result = _cli(v02_env, "run", "pi", "--", "-p", "fixture")
    assert (result.returncode, result.stdout, result.stderr) == (-signal.SIGTERM, "", "")


@pytest.mark.parametrize("precedence", ["caller-wins", "profile-wins"])
def test_v031_surface_run_instance_precedence(v02_env, precedence):
    fake = _fake_host(v02_env, "pi", "pi 1.10.0")
    roots = {key: v02_env.root / key for key in ("profile", "caller")}
    for root in roots.values():
        root.mkdir(mode=0o700)
    v02_env.write_host_toml(f"""
[profiles.pi-daily]
host = "pi"
instance_id = "profile"
arg_precedence = "{precedence}"
[hosts.pi.instances.profile]
root_dir = "{roots["profile"]}"
visibility = "public"
[hosts.pi.instances.caller]
root_dir = "{roots["caller"]}"
visibility = "public"
""")
    result = _cli(v02_env, "run", "--instance=caller", "pi", "--profile=daily", "--", "--mode=rpc")
    assert result.returncode == 0, result.stderr
    selected = "profile" if precedence == "profile-wins" else "caller"
    assert json.loads(fake.capture.read_bytes())["env"]["PI_CODING_AGENT_DIR"] == str(
        roots[selected]
    )
    result = _cli(v02_env, "run", "pi", "--profile=daily", "--instance=missing")
    assert result.returncode == 3 and not result.stdout


def test_v031_surface_run_rejects_unconfigured_instance(v02_env):
    result = _cli(v02_env, "run", "pi", "--instance=work")
    assert result.returncode == 3 and not result.stdout


def test_v031_surface_run_rejects_changes_to_inferred_host(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    target = v02_env.root / "work"
    target.mkdir()
    (target / "sheba.toml").write_text('schema_version = 1\ndefault_host = "codex"\n')
    cwd_change = _cli(v02_env, "run", "--", "--cwd", str(target), "--mode=rpc")
    assert cwd_change.returncode == 4 and "ambiguous_launch_host" in cwd_change.stderr
    v02_env.write_global_config('[defaults]\nhost = "pi"\n')
    (v02_env.root / "sheba.toml").write_text('schema_version = 1\ndefault_host = "codex"\n')
    _fake_host(v02_env, "codex", "codex-cli 0.179.0")
    reuse = _cli(v02_env, "run", "--", "app-server")
    assert reuse.returncode == 4 and "ambiguous_launch_host" in reuse.stderr
    assert cwd_change.stdout == reuse.stdout == ""


def test_v031_surface_locked_run_rechecks_initial_cwd_host(v02_env, monkeypatch):
    fake = _fake_host(v02_env, "pi", "pi 1.10.0")
    target = v02_env.root / "target"
    target.mkdir()
    project = v02_env.root / "sheba.toml"
    project.write_text('schema_version = 1\ndefault_host = "pi"\n')
    (target / "sheba.toml").write_text('schema_version = 1\ndefault_host = "pi"\n')
    v02_env.write_global_config("""
[rules.active]
text = "fixture"
visibility = "public"
enabled_by_default = true
hosts = ["pi"]
""")
    original_lock = shims.acquire_state_lock

    @contextmanager
    def change_initial_host(state_dir):
        with original_lock(state_dir) as lock:
            project.write_text('schema_version = 1\ndefault_host = "codex"\n')
            yield lock

    monkeypatch.setattr(shims, "acquire_state_lock", change_initial_host)
    with pytest.raises(ConflictOrDeniedError) as error:
        shims.launch_host(
            None, None, ["--cwd", str(target), "--mode=rpc"], v02_env.env, str(v02_env.root)
        )
    assert error.value.exit_code == ExitCode.CONFLICT_OR_DENIED
    assert error.value.code == "launch_inputs_changed"
    assert load_projection_index_readonly(v02_env.sheba_state_dir) is None
    assert not fake.capture.exists()


@pytest.mark.parametrize("layer", ["global", "machine"])
def test_v031_surface_run_rejects_wrong_host_default_profile(v02_env, layer):
    pi = _fake_host(v02_env, "pi", "pi 1.10.0")
    codex = _fake_host(v02_env, "codex", "codex-cli 0.179.0")
    v02_env.write_global_config("""
[defaults]
host = "pi"
[profiles.codex-daily]
host = "codex"
""")
    write = v02_env.write_global_config if layer == "global" else v02_env.write_host_toml
    defaults = '[defaults.profiles]\npi = "codex-daily"\n'
    if layer == "global":
        defaults += '[defaults]\nhost = "pi"\n[profiles.codex-daily]\nhost = "codex"\n'
    write(defaults)
    for args in ((), ("pi",)):
        result = _cli(v02_env, "run", *args)
        assert result.returncode == 3 and not result.stdout, result.stderr
    assert not pi.capture.exists() and not codex.capture.exists()


def test_v031_surface_named_shim_defers_unused_project_profile(v02_env):
    sheba = _install_sheba(v02_env, v02_env.root / "tools")
    _fake_host(v02_env, "pi", "pi 1.10.0")
    v02_env.write_global_config('[profiles.pi-daily]\nhost = "pi"\nshim_name = "pi-daily"\n')
    bin_dir = v02_env.root / "bin"
    result = _cli(v02_env, "export-bin", "--bin-dir", str(bin_dir))
    assert result.returncode == 0, result.stderr
    (v02_env.root / "sheba.toml").write_text(
        'schema_version = 1\ndefault_profile = "nonexistent"\n'
    )
    for command in ([sheba, "run", "pi", "--profile=daily"], [bin_dir / "pi-daily"]):
        result = subprocess.run(
            command, cwd=v02_env.root, env=v02_env.env, capture_output=True, check=False
        )
        assert result.returncode == 0 and not result.stderr, result.stderr


@pytest.mark.parametrize("command", ["check", "doctor"])
def test_v031_surface_dsh_diagnostics_accept_parsed_args(v02_env, command):
    result = _cli(v02_env, command, "--host=dsh", "--json")
    assert result.returncode == 0 and not result.stderr, result.stderr
    report = json.loads(result.stdout)
    assert report["host"] == "dsh"
    assert "missing_host_binary" in report["blockers"]


@pytest.mark.parametrize("command", ["check", "doctor"])
def test_v031_surface_preview_rejects_public_only_host_change(v02_env, command):
    _fake_host(v02_env, "codex", "codex-cli 0.179.0")
    v02_env.write_global_config('[defaults]\nhost = "pi"\n')
    (v02_env.root / "sheba.toml").write_text('schema_version = 1\ndefault_host = "codex"\n')
    result = _cli(v02_env, command, "--surface=codex-app-server", "--json")
    assert result.returncode == 4 and not result.stdout
    assert json.loads(result.stderr)["error"]["code"] == "ambiguous_launch_host"
    explicit = _cli(v02_env, command, "--host=codex", "--surface=codex-app-server", "--json")
    assert explicit.returncode == 0, explicit.stderr


@pytest.mark.parametrize("command", ["check", "doctor"])
def test_v031_surface_diagnostics_reports_filtered_catalog_and_approval(v02_env, command):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    v02_env.write_global_config("""
[profiles.pi-daily]
host = "pi"
rules = ["sample"]
[profiles.pi-daily.pi]
guardrails = true
[rules.sample]
path = "deliberately-missing.md"
surfaces = ["terminal-tui"]
""")
    args = (
        command,
        "--host",
        "pi",
        "--profile",
        "daily",
        "--surface",
        "t3-rpc",
        "--entry",
        "terminal",
    )
    result = _cli(v02_env, *args, "--json")
    assert result.returncode == 0 and not result.stderr, result.stderr
    report = json.loads(result.stdout)
    assert report["entry"] == "terminal"
    preview = report["readiness"]["launch"]
    assert preview == {
        "surface": "t3-rpc",
        "entry_mode": "rpc",
        "public_only": False,
        "instance_scope": "native",
        "approval_owner": "rpc-client",
        "approval_verified": False,
        "components": [
            {"scope": "pi.guardrails", "action": "excluded", "reason": "terminal_ui_only"},
            {"scope": "rule:sample", "action": "excluded", "reason": "surface_excluded"},
        ],
        "pi": {
            "resource_loading": "additive",
            "tools_add_requested": [],
            "tools_add_planned": [],
            "tools_skipped": [],
            "engineering_rules": False,
            "prompt_templates": [],
            "footer": {"requested": False, "planned": False, "nerd_font": False},
            "guardrails": {
                "requested": True,
                "planned": False,
                "version": "0.24.2",
                "materialization": "not_checked",
                "qualification": "unverified",
                "detail": None,
            },
        },
    }
    assert report["runtime_observed"]["surface_verified"] is False
    resource = next(item for item in report["resources"]["catalog"] if item["id"] == "sample")
    assert resource["active"] is False and resource["footprint"] is None
    assert not report["resources"]["effective"]
    text = _cli(v02_env, *args)
    assert text.returncode == 0 and not text.stderr
    assert (
        "RPC approval belongs to the client. Sheba has not verified client approval." in text.stdout
    )
    assert f"{command} --host pi --profile daily --surface t3-rpc --cwd" in text.stdout
    assert not v02_env.sheba_state_dir.exists()


@pytest.mark.parametrize(
    ("host", "surface", "mode"),
    [("codex", "codex-app-server", "app-server"), ("agy", "agy-acp", "acp")],
)
def test_v031_surface_diagnostics_describes_public_instance_remap(v02_env, host, surface, mode):
    _fake_host(v02_env, host, "codex-cli 0.179.0" if host == "codex" else "agy 1.6.2")
    profile, dedicated = _reused_config(v02_env, host)
    args = ("doctor", "--host", host, "--surface", surface, "--profile", profile, "--json")
    result = _cli(v02_env, *args)
    assert result.returncode == 0, result.stderr
    launch = json.loads(result.stdout)["readiness"]["launch"]
    assert (launch["surface"], launch["entry_mode"], launch["public_only"]) == (surface, mode, True)
    assert launch["instance_scope"] == "dedicated-public"
    assert launch["instance_remapped"] and launch["instance_source"] == "profile"
    assert str(dedicated) not in json.dumps(launch)
    assert _cli(v02_env, *args, "--instance=managed").returncode == 4
    explicit = _cli(v02_env, *args, "--instance=public")
    assert explicit.returncode == 0, explicit.stderr
    assert "instance_remapped" not in json.loads(explicit.stdout)["readiness"]["launch"]
    assert not v02_env.sheba_state_dir.exists()


@pytest.mark.parametrize("surface", ["bogus", "", "agy-acp"])
def test_v031_surface_diagnostics_rejects_unknown_or_wrong_host(v02_env, surface):
    result = _cli(v02_env, "check", "--host=pi", f"--surface={surface}", "--json")
    assert result.returncode == 2 and not result.stdout
    assert json.loads(result.stderr)["error"]["code"] == "invalid_surface"


@pytest.mark.parametrize("option", ["--surface=terminal-tui", "--instance=public"])
def test_v031_surface_diagnostics_preset_conflicts(v02_env, option):
    assert _cli(v02_env, "doctor", "--preset=pi-lite", option).returncode == 2


@pytest.mark.parametrize("shell", ["bash", "zsh", "fish"])
def test_v031_surface_completion_sources_agree(v02_env, shell):
    python = _cli(v02_env, "completion", shell)
    source = subprocess.run(
        [_CHECKOUT / "scripts" / "sheba", "completion", shell],
        cwd=v02_env.root,
        env=v02_env.env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert (source.returncode, source.stdout, source.stderr) == (0, python.stdout, "")
    assert all(token in python.stdout for token in ("run", "surface", "instance", "headless-json"))
    assert "_launch" not in python.stdout
    executable = shutil.which(shell)
    if executable is None:
        pytest.skip(f"{shell} unavailable for shell loading")
    path = v02_env.root / f"completion.{shell}"
    path.write_text(python.stdout)
    if shell == "bash":
        script = r"""
source "$1"
verify() {
    local required=$1
    shift
    COMP_WORDS=(sheba "$@")
    COMP_CWORD=$(("${#COMP_WORDS[@]}" - 1))
    _sheba_complete
    [[ " ${COMPREPLY[*]} " == *" $required "* ]]
}
verify pi run --profile daily '' &&
verify codex run --instance pi '' &&
verify daily run pi --profile d &&
verify --profile=daily run --profile=d &&
verify daily run --profile = d &&
verify t3-rpc doctor --surface t &&
verify managed bootstrap --instance m &&
verify --revision preset apply --r &&
verify --wait mux run --w &&
! verify pi run codex '' &&
! verify pi run --instance p &&
! verify --profile run pi -- --p
"""
        command = [executable, "--noprofile", "--norc", "-c", script, "bash", str(path)]
    elif shell == "zsh":
        script = r"""
compdef() { :; }
source "$1"
compadd() { print -r -- "$*"; }
words=(sheba run --profile daily '')
CURRENT=5
setopt KSH_ARRAYS
first=$(_sheba_complete)
unsetopt KSH_ARRAYS
words=(sheba run pi -- '')
CURRENT=5
second=$(_sheba_complete)
[[ " $first " == *" pi "* && -z "$second" ]]
"""
        command = [executable, "-f", "-c", script, "zsh", str(path)]
    else:
        script = r"""
source $argv[1]
complete -C 'sheba run --profile daily ' | string match -rq '^pi$'
and not complete -C 'sheba run pi -- ' | string match -q '*profile*'
"""
        command = [executable, "--no-config", "-c", script, str(path)]
    loaded = subprocess.run(
        command, cwd=v02_env.root, env=v02_env.env, capture_output=True, text=True, check=False
    )
    assert loaded.returncode == 0, (loaded.stdout, loaded.stderr)


def test_v031_surface_run_native_profile_selector_keeps_literal_id(v02_env):
    fake = _fake_host(v02_env, "pi", "pi 1.10.0")
    selected = v02_env.root / "literal-profile-root"
    selected.mkdir(mode=0o700)
    v02_env.write_host_toml(f"""
[hosts.pi.instances.literal]
root_dir = "{selected}"
visibility = "public"
[profiles.clean]
host = "pi"
instance_id = "literal"
[profiles.pi-clean]
host = "pi"
[profiles.pi-daily]
host = "pi"
""")
    result = _cli(v02_env, "run", "pi", "--profile=daily", "--", "--profile=clean", "--mode=rpc")
    assert result.returncode == 0, result.stderr
    assert json.loads(fake.capture.read_bytes())["env"]["PI_CODING_AGENT_DIR"] == str(selected)
    result = _cli(v02_env, "run", "pi", "--profile=clean", "--", "--mode=rpc")
    assert result.returncode == 0, result.stderr
    assert json.loads(fake.capture.read_bytes())["env"]["PI_CODING_AGENT_DIR"] != str(selected)


def test_v031_surface_run_full_profile_can_select_host(v02_env):
    pi = _fake_host(v02_env, "pi", "pi 1.10.0")
    codex = _fake_host(v02_env, "codex", "codex-cli 0.179.0")
    v02_env.write_global_config("""
[defaults]
host = "pi"
[profiles.codex-daily]
host = "codex"
""")
    result = _cli(v02_env, "run", "--profile=codex-daily")
    assert result.returncode == 0 and not result.stderr
    assert codex.capture.exists() and not pi.capture.exists()
    bad = _cli(v02_env, "run", "pi", "--profile=codex-daily")
    assert bad.returncode == 3 and not bad.stdout


def test_v031_surface_diagnostics_agy_reads_digest_without_version_subprocess(
    v02_env, monkeypatch, capsys
):
    from sheba import cli
    from sheba.hosts import agy

    fake = _fake_host(v02_env, "agy", "1.6.2")
    profile, _ = _reused_config(v02_env, "agy")
    monkeypatch.setattr(agy, "_PINNED_SHA256", hashlib.sha256(fake.binary.read_bytes()).hexdigest())
    monkeypatch.setattr(cli, "_environment", lambda: v02_env.env.copy())
    monkeypatch.chdir(v02_env.root)
    assert (
        cli.main(["doctor", "--host=agy", "--surface=agy-acp", "--profile", profile, "--json"]) == 0
    )
    assert not fake.capture.exists(), "a native metadata probe ran during diagnostics"
    report = json.loads(capsys.readouterr().out)
    assert report["readiness"]["host_binary"] == {"status": "available", "version": "1.6.2"}


def test_v031_surface_diagnostics_reports_codex_exec_as_blocked(v02_env):
    result = _cli(v02_env, "check", "--host=codex", "--surface=codex-exec", "--json")
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["readiness"]["launch"]["entry_mode"] is None
    assert "unsupported_codex_backend" in report["blockers"]


def test_v031_surface_diagnostics_shell_quotes_replay(v02_env):
    cwd = v02_env.root / "work ' $(printf unsafe)"
    cwd.mkdir()
    result = _cli(v02_env, "doctor", "--host=pi", "--surface=t3-rpc", "-C", str(cwd))
    assert result.returncode == 0, result.stderr
    command = shlex.split(result.stdout.splitlines()[-1])
    assert command[1:] == ["doctor", "--host", "pi", "--surface", "t3-rpc", "--cwd", str(cwd)]


def test_v031_surface_codex_preview_checks_native_mcp_reintroduction(v02_env):
    v02_env.write_global_config("""
[mcps.filtered]
transport = "stdio"
command = "fixture-mcp"
enabled_by_default = true
surfaces = ["codex-app-server"]
""")
    (v02_env.codex_home / "config.toml").write_text(
        '[mcp_servers.filtered]\ncommand = "fixture-mcp"\n'
    )
    result = _cli(v02_env, "doctor", "--host=codex", "--surface=terminal-tui", "--json")
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert "surface_suppression_unverified" in report["blockers"]
    resource = next(item for item in report["resources"]["catalog"] if item["id"] == "filtered")
    assert resource["footprint"] is None and resource["active"] is False


def test_v031_surface_codex_preview_isolated_generation_needs_no_public_home(v02_env, fake_hosts):
    v02_env.write_global_config("""
[rules.active]
text = "fixture"
visibility = "public"
enabled_by_default = true
hosts = ["codex"]
""")
    preview = _cli(v02_env, "doctor", "--host=codex", "--surface=codex-app-server", "--json")
    assert preview.returncode == 0, preview.stderr
    report = json.loads(preview.stdout)
    assert report["readiness"]["launch"]["instance_scope"] == "isolated-generation"
    assert "missing_public_codex_home" not in report["blockers"]
    launch = _cli(v02_env, "run", "codex", "--", "app-server")
    assert launch.returncode == 0, launch.stderr
    assert fake_hosts["codex"].capture.is_file()


@pytest.mark.parametrize(
    ("host", "surface", "args", "exit_code", "reason"),
    [
        ("codex", "codex-app-server", ("app-server",), 3, "missing_env_var:FIXTURE_MCP_ENV"),
        ("pi", "t3-rpc", ("--mode=rpc",), 4, "resource_projection_unverified"),
    ],
)
def test_v031_surface_mcp_preview_reports_launch_blockers(
    v02_env, fake_hosts, host, surface, args, exit_code, reason
):
    executable = v02_env.root / "mcp-server"
    executable.write_text("#!/bin/sh\nexit 0\n")
    executable.chmod(0o700)
    v02_env.write_host_toml(f"""
[mcp_env.fixture]
env_var = "FIXTURE_MCP_ENV"
visibility = "public"
[mcps.fixture]
transport = "stdio"
command = {json.dumps(str(executable))}
env_ref = "fixture"
visibility = "public"
enabled_by_default = true
hosts = ["{host}"]
""")
    preview = _cli(v02_env, "check", f"--host={host}", f"--surface={surface}", "--json")
    assert preview.returncode == 0, preview.stderr
    report = json.loads(preview.stdout)
    assert {"scope": "mcp:fixture", "action": "blocked", "reason": reason} in (
        report["readiness"]["launch"]["components"]
    )
    assert reason in report["blockers"]
    launch = _cli(v02_env, "run", host, "--", *args)
    assert launch.returncode == exit_code and reason.partition(":")[0] in launch.stderr
    assert not fake_hosts[host].capture.exists()
    if host == "codex":
        v02_env.env["FIXTURE_MCP_ENV"] = "fixture"
        ready = _cli(v02_env, "check", "--host=codex", f"--surface={surface}", "--json")
        assert ready.returncode == 0, ready.stderr
        report = json.loads(ready.stdout)
        assert reason not in report["blockers"]
        component = next(
            item
            for item in report["readiness"]["launch"]["components"]
            if item["scope"] == "mcp:fixture"
        )
        assert component["action"] == "enabled"


def test_project_host_profile_binding_mismatch_does_not_switch_host(v02_env):
    pi = _fake_host(v02_env, "pi", "pi 1.10.0")
    codex = _fake_host(v02_env, "codex", "codex-cli 0.179.0")
    v02_env.write_global_config('[defaults]\nhost = "pi"\n[profiles.codex-daily]\nhost = "codex"\n')
    (v02_env.root / "sheba.toml").write_text(
        'schema_version = 1\n[hosts.pi]\nprofile = "codex-daily"\n'
    )

    for args in ((), ("pi",)):
        result = _cli(v02_env, "run", *args)
        assert result.returncode == 3 and not result.stdout, result.stderr
    assert not codex.capture.exists() and not pi.capture.exists()


def test_codex_app_server_preview_validates_project_config_like_launch(v02_env):
    codex = _fake_host(v02_env, "codex", "codex-cli 0.179.0")
    (v02_env.root / "sheba.toml").write_text(
        'schema_version = 1\n[hosts.pi]\ndefault_model = "missing"\n'
    )

    preview = _cli(v02_env, "check", "--host=codex", "--surface=codex-app-server", "--json")
    launch = _cli(v02_env, "run", "codex", "--", "app-server")
    assert preview.returncode == 3, (preview.stdout, preview.stderr)
    assert launch.returncode == 3, (launch.stdout, launch.stderr)
    assert not codex.capture.exists()
