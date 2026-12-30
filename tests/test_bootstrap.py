import hashlib
import json
import stat

import pytest

from conftest import run_sheba_subprocess


def fake_pi(henv, version="1.10.0"):
    binary = henv.root / "pi-distribution" / "pi"
    binary.parent.mkdir(exist_ok=True)
    binary.write_text("#!/bin/sh\nexit 99\n")
    binary.chmod(0o700)
    (binary.parent / "package.json").write_text(
        json.dumps(
            {
                "name": "@earendil-works/pi-coding-agent",
                "version": version,
                "bin": {"pi": "pi"},
            }
        )
    )
    return henv.env | {"PATH": f"{binary.parent}:{henv.env['PATH']}"}


def test_managed_bootstrap_lifecycle(v02_env):
    import tomllib

    env = fake_pi(v02_env)
    args = [
        "bootstrap",
        "pi",
        "--profile",
        "daily",
        "--instance",
        "managed",
        "--instance-name",
        "personal",
        "--model",
        "pi-sonnet",
        "--json",
    ]
    preview = run_sheba_subprocess([*args, "--dry-run"], env, cwd=v02_env.root)
    assert preview.returncode == 0, (preview.stdout, preview.stderr)
    report = json.loads(preview.stdout)
    assert report["status"] == "preview"
    assert report["guardrails_status"] == "disabled"
    assert report["initial_settings"] == {
        "scope": "new_managed_instance",
        "path": "settings.json",
        "values": {"quietStartup": "header"},
    }
    root = v02_env.xdg_data / "sheba" / "instances" / "pi" / "personal"
    assert not root.exists()
    assert not v02_env.sheba_state_dir.exists()
    applied = run_sheba_subprocess(
        [*args, "--accept-plan", report["plan_digest"]], env, cwd=v02_env.root
    )
    assert applied.returncode == 0, (applied.stdout, applied.stderr)
    applied_report = json.loads(applied.stdout)
    assert applied_report["status"] == "applied"
    assert applied_report["initial_settings"] == report["initial_settings"]
    assert stat.S_IMODE(root.stat().st_mode) == 0o700
    settings = root / "settings.json"
    assert stat.S_IMODE(settings.stat().st_mode) == 0o600
    assert json.loads(settings.read_bytes()) == {"quietStartup": "header"}
    assert "initial_theme" not in report and not (root / "themes").exists()
    machine = v02_env.sheba_config_dir / "host.toml"
    assert stat.S_IMODE(machine.stat().st_mode) == 0o600
    profiles = tomllib.loads(machine.read_text())["profiles"]
    assert profiles["pi-clean"]["instance_id"] == profiles["pi-daily"]["instance_id"] == "personal"
    assert len(list(v02_env.sheba_bin_dir.iterdir())) == 9
    assert not (v02_env.root / "sheba.toml").exists()
    for content in (b'{"keep": true}\n', b"{}\n", b"", None):
        if content is None:
            settings.unlink()
        else:
            settings.write_bytes(content)
        before = settings.stat() if content is not None else None
        repeat = run_sheba_subprocess([*args, "--yes"], env, cwd=v02_env.root)
        assert repeat.returncode == 0, (repeat.stdout, repeat.stderr)
        repeat_report = json.loads(repeat.stdout)
        assert repeat_report["status"] == "unchanged"
        assert "initial_settings" not in repeat_report
        if content is None:
            assert not settings.exists()
        else:
            assert settings.stat().st_ino == before.st_ino
            assert settings.stat().st_mtime_ns == before.st_mtime_ns
            assert settings.read_bytes() == content


@pytest.mark.parametrize("theme", ["", "lytmode"])
def test_managed_bootstrap_shows_initial_settings_before_confirmation(v02_env, monkeypatch, theme):
    import io
    import sys

    from sheba import cli

    env = fake_pi(v02_env)
    # Keep the default model, skip Guardrails, choose a theme, and decline the plan.
    stdin = io.StringIO(f"\nn\n{theme}\nn\n")
    stderr = io.StringIO()
    monkeypatch.setattr(stdin, "isatty", lambda: True)
    monkeypatch.setattr(stderr, "isatty", lambda: True)
    monkeypatch.setattr(sys, "stdin", stdin)
    monkeypatch.setattr(sys, "stderr", stderr)
    monkeypatch.setattr(cli, "_environment", lambda: env)
    args = ["bootstrap", "pi", "--profile", "daily", "--instance", "managed"]
    assert cli.main([*args, "--cwd", str(v02_env.root)]) == 4
    prompts = stderr.getvalue()
    preview, confirmation, _ = prompts.partition("Apply these changes? [y/N]")
    assert confirmation
    assert "Dark terminal theme (lytmode recommended, mocha, tide, system) [system]: " in preview
    report = json.loads(preview[preview.index("{") :])
    assert report["status"] == "preview"
    values = {"quietStartup": "header"}
    if theme:
        values["theme"] = "system/sheba-lytmode"
        assert report["initial_theme"]["name"] == "sheba-lytmode"
    else:
        assert "initial_theme" not in report
    assert report["initial_settings"] == {
        "scope": "new_managed_instance",
        "path": "settings.json",
        "values": values,
    }
    assert not (v02_env.xdg_data / "sheba" / "instances").exists()
    assert not v02_env.sheba_state_dir.exists()


@pytest.mark.parametrize(
    ("theme", "theme_id", "has_notice"),
    [
        ("system", None, False),
        ("lytmode", "sheba-lytmode", True),
        ("mocha", "catppuccin-mocha", True),
        ("tide", "sheba-tide", False),
    ],
)
def test_managed_bootstrap_theme_preview_and_apply(v02_env, theme, theme_id, has_notice):
    from sheba.pi_themes import load_pi_theme_files

    env = fake_pi(v02_env)
    args = ["bootstrap", "pi", "--instance", "managed", "--theme", theme, "--json"]
    result = run_sheba_subprocess([*args, "--dry-run"], env, cwd=v02_env.root)
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    root = v02_env.xdg_data / "sheba" / "instances" / "pi" / "default"
    assert not root.exists()
    assert not (v02_env.sheba_config_dir / "host.toml").exists()
    assert not v02_env.sheba_state_dir.exists()

    expected_settings = {"quietStartup": "header"}
    if theme_id is None:
        assert "initial_theme" not in report
        files = {}
    else:
        expected_settings["theme"] = f"system/{theme_id}"
        files = load_pi_theme_files(theme_id)
        names = [f"{theme_id}.json"]
        if has_notice:
            names.append(f"{theme_id}.LICENSE.txt")
        assert set(files) == set(names)
        assert report["initial_theme"] == {
            "name": theme_id,
            "files": [
                {"path": f"themes/{name}", "sha256": hashlib.sha256(files[name]).hexdigest()}
                for name in names
            ],
        }
    assert report["initial_settings"]["values"] == expected_settings

    accepted = run_sheba_subprocess(
        [*args, "--accept-plan", report["plan_digest"]], env, cwd=v02_env.root
    )
    assert accepted.returncode == 0, accepted.stderr
    assert json.loads(accepted.stdout).get("initial_theme") == report.get("initial_theme")
    assert json.loads((root / "settings.json").read_bytes()) == expected_settings
    theme_dir = root / "themes"
    if files:
        assert stat.S_IMODE(theme_dir.stat().st_mode) == 0o700
        assert {item.name: item.read_bytes() for item in theme_dir.iterdir()} == files
        assert all(stat.S_IMODE(item.stat().st_mode) == 0o600 for item in theme_dir.iterdir())
    else:
        assert not theme_dir.exists()


@pytest.mark.parametrize(
    "argv",
    [
        ["codex", "--theme", "lytmode"],
        ["agy", "--theme", "mocha"],
        ["pi", "--instance", "native", "--theme", "tide"],
        ["pi", "--profile", "clean", "--theme", "system"],
        ["pi", "--theme", "lytmode"],  # The fixture has an existing native Pi root.
        ["pi", "--instance", "managed", "--theme", "invalid"],
        ["pi", "--instance", "managed", "--theme", "lytmode", "--theme=lytmode"],
    ],
)
def test_bootstrap_rejects_invalid_theme_arguments(v02_env, argv):
    env = fake_pi(v02_env)
    result = run_sheba_subprocess(
        ["bootstrap", *argv, "--dry-run", "--json"], env, cwd=v02_env.root
    )
    assert result.returncode == 2, result.stderr
    assert "invalid_arguments" in result.stderr
    assert not (v02_env.xdg_data / "sheba" / "instances").exists()
    assert not v02_env.sheba_state_dir.exists()


@pytest.mark.parametrize("target", ["native", "clean", "codex", "registered", "explicit"])
def test_bootstrap_skips_theme_prompt_outside_new_standard_daily(v02_env, target):
    from dataclasses import replace

    from sheba.bootstrap import BootstrapOptions, choose_bootstrap_options
    from sheba.types import HostId

    options = BootstrapOptions(host=HostId.PI, profile="daily", instance="managed")
    if target == "native":
        options = replace(options, instance="native")
    elif target == "clean":
        options = replace(options, profile="clean")
    elif target == "codex":
        options = replace(options, host=HostId.CODEX)
    elif target == "registered":
        root = v02_env.xdg_data / "registered-pi"
        v02_env.write_host_toml(
            "schema_version = 1\n[hosts.pi.instances.default]\n"
            f'root_dir = "{root}"\nvisibility = "public"\n'
        )
    else:
        options = replace(options, theme="system")

    def ask(prompt):
        assert not prompt.startswith("Dark terminal theme")
        return ""

    chosen = choose_bootstrap_options(str(v02_env.root), v02_env.env, options, ask)
    assert chosen.theme == options.theme


def test_bootstrap_does_not_reload_theme_for_registered_instance(v02_env, monkeypatch):
    from sheba import bootstrap, pi_themes
    from sheba.setup_plan import apply_setup_plan
    from sheba.types import HostId

    env = fake_pi(v02_env)
    cwd = str(v02_env.root)

    def plan(theme):
        return bootstrap.build_bootstrap_plan(
            cwd, env, bootstrap.BootstrapOptions(host=HostId.PI, instance="managed", theme=theme)
        )

    preview = plan("lytmode")
    apply_setup_plan(preview, rebuild=lambda: plan("lytmode"), env=env)
    root = v02_env.xdg_data / "sheba" / "instances" / "pi" / "default"
    settings = root / "settings.json"
    settings.write_bytes(b'{"theme":"manual-preference"}\n')
    missing_notice = root / "themes" / "sheba-lytmode.LICENSE.txt"
    missing_notice.unlink()

    def unexpected_load(_name):
        pytest.fail("a registered instance must not load bundled theme files")

    monkeypatch.setattr(pi_themes, "load_pi_theme_files", unexpected_load)
    for theme in (None, "mocha"):
        preview = plan(theme)
        report = apply_setup_plan(preview, rebuild=lambda theme=theme: plan(theme), env=env)
        assert report["status"] == "unchanged"
        assert "initial_theme" not in report and "initial_settings" not in report
        if theme is not None:
            assert {
                "target": "instance",
                "key": "theme",
                "reason": "existing_instance_preserved",
            } in report["skipped"]
    assert settings.read_bytes() == b'{"theme":"manual-preference"}\n'
    assert not missing_notice.exists()
    assert not (root / "themes" / "catppuccin-mocha.json").exists()


def test_bootstrap_theme_plan_rejects_changed_theme_or_notice(v02_env, monkeypatch):
    from sheba import bootstrap, pi_themes
    from sheba.setup_plan import apply_setup_plan
    from sheba.types import ConflictOrDeniedError, HostId

    env = fake_pi(v02_env)

    def plan(theme):
        return bootstrap.build_bootstrap_plan(
            str(v02_env.root),
            env,
            bootstrap.BootstrapOptions(host=HostId.PI, instance="managed", theme=theme),
        )

    preview = plan("lytmode")
    with pytest.raises(ConflictOrDeniedError) as exc:
        apply_setup_plan(preview, rebuild=lambda: plan("mocha"), env=env)
    assert exc.value.code == "setup_plan_changed"

    files = pi_themes.load_pi_theme_files("sheba-lytmode")
    files["sheba-lytmode.LICENSE.txt"] += b"changed notice\n"
    monkeypatch.setattr(pi_themes, "load_pi_theme_files", lambda _name: files)
    with pytest.raises(ConflictOrDeniedError) as exc:
        apply_setup_plan(preview, rebuild=lambda: plan("lytmode"), env=env)
    assert exc.value.code == "setup_plan_changed"
    assert not (v02_env.xdg_data / "sheba" / "instances").exists()
    assert not (v02_env.sheba_config_dir / "host.toml").exists()
    assert not (v02_env.sheba_global_dir / "config.toml").exists()


def test_bootstrap_rolls_back_theme_files_when_settings_write_fails(v02_env, monkeypatch):
    from sheba import bootstrap, safeio
    from sheba.setup_plan import apply_setup_plan
    from sheba.types import HostId, StateIOError

    env = fake_pi(v02_env)
    root = v02_env.xdg_data / "sheba" / "instances" / "pi" / "default"
    options = bootstrap.BootstrapOptions(host=HostId.PI, instance="managed", theme="mocha")
    exclusive_create = safeio.exclusive_create_bytes
    attempted_files = []

    def create(parent, name, content, **kwargs):
        if parent == root / "themes" or parent == root:
            attempted_files.append(name)
        if parent == root and name == "settings.json":
            raise StateIOError("injected settings write failure")
        return exclusive_create(parent, name, content, **kwargs)

    def rebuild():
        return bootstrap.build_bootstrap_plan(str(v02_env.root), env, options)

    preview = rebuild()
    monkeypatch.setattr(safeio, "exclusive_create_bytes", create)
    with pytest.raises(StateIOError, match="injected settings write failure"):
        apply_setup_plan(preview, rebuild=rebuild, env=env)
    assert attempted_files == [
        "catppuccin-mocha.json",
        "catppuccin-mocha.LICENSE.txt",
        "settings.json",
    ]
    assert not root.exists()
    assert not (v02_env.sheba_config_dir / "host.toml").exists()
    assert not (v02_env.sheba_global_dir / "config.toml").exists()


@pytest.mark.parametrize("profile_source", ["clean", "global", "machine"])
def test_managed_bootstrap_keeps_default_settings_outside_standard_daily(v02_env, profile_source):
    from sheba.bootstrap import BootstrapOptions, choose_bootstrap_options
    from sheba.types import HostId

    env = fake_pi(v02_env)
    profile = "clean"
    if profile_source != "clean":
        profile = "daily"
        write_profile = (
            v02_env.write_global_config if profile_source == "global" else v02_env.write_host_toml
        )
        write_profile(
            'schema_version = 1\n[profiles.pi-daily]\nhost = "pi"\n'
            'shim_name = "pi-daily"\narg_precedence = "profile-wins"\n'
        )

    def ask(prompt):
        assert not prompt.startswith("Dark terminal theme")
        return ""

    options = BootstrapOptions(host=HostId.PI, profile=profile, instance="managed")
    choose_bootstrap_options(str(v02_env.root), env, options, ask)
    theme_args = ["--theme", "lytmode"] if profile == "daily" else []
    result = run_sheba_subprocess(
        [
            "bootstrap",
            "pi",
            "--profile",
            profile,
            "--instance",
            "managed",
            *theme_args,
            "--yes",
            "--json",
        ],
        env,
        cwd=v02_env.root,
    )
    assert result.returncode == 0, (result.stdout, result.stderr)
    report = json.loads(result.stdout)
    assert "initial_settings" not in report and "initial_theme" not in report
    if theme_args:
        assert {
            "target": "instance",
            "key": "theme",
            "reason": "custom_profile_preserved",
        } in report["skipped"]
    root = v02_env.xdg_data / "sheba" / "instances" / "pi" / "default"
    assert (root / "settings.json").read_bytes() == b"{}\n"
    assert not (root / "themes").exists()


@pytest.mark.parametrize("model_args", [[], ["--model", "pi-sonnet"]])
def test_managed_bootstrap_rejects_unqualified_guardrails(v02_env, model_args):
    env = fake_pi(v02_env)
    args = [
        "bootstrap",
        "pi",
        "--profile",
        "daily",
        "--instance",
        "managed",
        "--instance-name",
        "personal",
        "--with-guardrails",
        "--theme",
        "mocha",
        *model_args,
        "--json",
    ]
    preview = run_sheba_subprocess([*args, "--dry-run"], env, cwd=v02_env.root)
    assert preview.returncode == 4, (preview.stdout, preview.stderr)
    report = json.loads(preview.stdout)
    assert report["status"] == "blocked"
    assert report["can_apply"] is False
    assert report["guardrails_status"] == "unverified"
    assert "source_missing" in report["blockers"]
    assert report["entry_readiness"]["standalone"] == "unverified"
    assert report["entry_readiness"]["standalone_blocker"] == "source_missing"
    assert report["entries"] == []
    assert report["t3_candidate"] is None
    assert "initial_settings" not in report and "initial_theme" not in report
    assert not report["changes"]
    root = v02_env.xdg_data / "sheba" / "instances" / "pi" / "personal"
    assert not root.exists()
    assert not (v02_env.sheba_config_dir / "host.toml").exists()
    assert not v02_env.sheba_state_dir.exists()


def test_blocked_guardrails_preview_only_lists_existing_unchanged_launchers(v02_env):
    env = fake_pi(v02_env)
    args = ["bootstrap", "pi", "--profile", "daily", "--instance", "managed", "--json"]
    applied = run_sheba_subprocess([*args, "--yes"], env, cwd=v02_env.root)
    assert applied.returncode == 0, applied.stderr
    missing = v02_env.sheba_bin_dir / "pi-daily"
    missing.unlink()
    result = run_sheba_subprocess([*args, "--with-guardrails", "--dry-run"], env, cwd=v02_env.root)
    assert result.returncode == 4, (result.stdout, result.stderr)
    report = json.loads(result.stdout)
    assert "source_missing" in report["blockers"]
    assert report["entries"]
    assert all(entry["action"] == "unchanged" for entry in report["entries"])
    assert report["t3_candidate"] is None
    assert not missing.exists()


def test_native_bootstrap_and_wrong_pin(v02_env):
    env = fake_pi(v02_env, "1.0.0")
    args = ["bootstrap", "pi", "--instance", "native", "--yes", "--json"]
    result = run_sheba_subprocess(args, env, cwd=v02_env.root)
    assert result.returncode == 5, (result.stdout, result.stderr)
    assert not v02_env.sheba_state_dir.exists()
    env = fake_pi(v02_env)
    settings = v02_env.pi_agent_dir / "settings.json"
    settings.write_text('{"keep": true}\n')
    result = run_sheba_subprocess(args, env, cwd=v02_env.root)
    assert result.returncode == 0, (result.stdout, result.stderr)
    report = json.loads(result.stdout)
    assert report["instance"] == "native"
    assert "initial_settings" not in report
    assert settings.read_text() == '{"keep": true}\n'


def test_managed_bootstrap_refuses_unrecorded_root_and_keeps_local_shim(v02_env):
    env = fake_pi(v02_env)
    root = v02_env.xdg_data / "sheba" / "instances" / "pi" / "default"
    root.mkdir(parents=True)
    args = ["bootstrap", "pi", "--instance", "managed", "--yes", "--json"]
    result = run_sheba_subprocess(args, env, cwd=v02_env.root)
    assert result.returncode == 4
    assert "setup_root_conflict" in result.stderr
    root.rmdir()
    v02_env.sheba_bin_dir.mkdir(mode=0o700)
    unmanaged = v02_env.sheba_bin_dir / "pi-daily"
    unmanaged.write_text("local script")
    result = run_sheba_subprocess(args, env, cwd=v02_env.root)
    assert result.returncode == 4
    assert "shim_conflict" in result.stderr
    assert unmanaged.read_text() == "local script"
    assert not (v02_env.sheba_config_dir / "host.toml").exists()


def test_managed_bootstrap_preserves_settings_created_after_preview(v02_env):
    env = fake_pi(v02_env)
    args = ["bootstrap", "pi", "--instance", "managed", "--json"]
    preview = run_sheba_subprocess([*args, "--dry-run"], env, cwd=v02_env.root)
    assert preview.returncode == 0, (preview.stdout, preview.stderr)
    report = json.loads(preview.stdout)
    assert report["initial_settings"]["values"] == {"quietStartup": "header"}

    root = v02_env.xdg_data / "sheba" / "instances" / "pi" / "default"
    root.mkdir(parents=True, mode=0o700)
    settings = root / "settings.json"
    settings.write_bytes(b"{}\n")
    before = settings.stat()
    accepted = run_sheba_subprocess(
        [*args, "--accept-plan", report["plan_digest"]], env, cwd=v02_env.root
    )
    assert accepted.returncode == 4, (accepted.stdout, accepted.stderr)
    assert "setup_root_conflict" in accepted.stderr
    assert settings.stat().st_ino == before.st_ino
    assert settings.stat().st_mtime_ns == before.st_mtime_ns
    assert settings.read_bytes() == b"{}\n"
    assert not (v02_env.sheba_config_dir / "host.toml").exists()
    assert not v02_env.sheba_state_dir.exists()


@pytest.mark.parametrize("instance", ["native", "managed"])
def test_bootstrap_codex_has_an_independent_public_home(v02_env, instance):
    import tomllib

    binary = v02_env.root / "codex-package" / "bin" / "codex"
    binary.parent.mkdir(parents=True)
    binary.write_text("#!/bin/sh\nexit 99\n")
    binary.chmod(0o700)
    (binary.parent.parent / "codex-package.json").write_text(
        json.dumps(
            {
                "layoutVersion": 1,
                "variant": "codex",
                "entrypoint": "bin/codex",
                "version": "0.179.0",
            }
        )
    )
    env = v02_env.env | {"PATH": f"{binary.parent}:{v02_env.env['PATH']}"}
    result = run_sheba_subprocess(
        ["bootstrap", "codex", "--instance", instance, "--yes", "--json"], env, cwd=v02_env.root
    )
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert "initial_settings" not in json.loads(result.stdout)
    config = tomllib.loads((v02_env.sheba_config_dir / "host.toml").read_text())
    host = config["hosts"]["codex"]
    if instance == "managed":
        assert host["public"]["codex_home"] != host["instances"]["default"]["root_dir"]
    assert host["public"]["codex_home"] != str(v02_env.codex_home)
    repeat = run_sheba_subprocess(
        ["bootstrap", "codex", "--instance", instance, "--yes", "--json"], env, cwd=v02_env.root
    )
    assert repeat.returncode == 0, repeat
    assert json.loads(repeat.stdout)["status"] == "unchanged"


def test_bootstrap_preserves_recorded_dsh_launcher(v02_env):
    env = fake_pi(v02_env)
    old = run_sheba_subprocess(["export-bin", "--include-unverified"], env, cwd=v02_env.root)
    assert old.returncode == 0, old.stderr
    dsh = v02_env.sheba_bin_dir / "sheba-dsh"
    before = (dsh.stat().st_ino, dsh.read_bytes())
    result = run_sheba_subprocess(["bootstrap", "pi", "--yes"], env, cwd=v02_env.root)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert (dsh.stat().st_ino, dsh.read_bytes()) == before
    manifest = json.loads((v02_env.sheba_state_dir / "v1" / "shims.json").read_text())
    assert "sheba-dsh" in manifest["directories"][str(v02_env.sheba_bin_dir)]


@pytest.fixture
def agy_binary(v02_env, monkeypatch):
    import hashlib

    from sheba.hosts import agy

    binary = v02_env.root / "tools" / "agy"
    binary.write_text("#!/bin/sh\nprintf '1.6.2\\n'\n")
    binary.chmod(0o700)
    monkeypatch.setattr(agy, "_PINNED_SHA256", hashlib.sha256(binary.read_bytes()).hexdigest())
    return binary


@pytest.mark.parametrize("instance", ["native", "managed"])
def test_bootstrap_agy_repeat_and_custom_root_readiness(v02_env, agy_binary, instance):
    from sheba.bootstrap import BootstrapOptions
    from sheba.setup_plan import apply_setup_plan, plan_bootstrap
    from sheba.types import HostId

    env = v02_env.env
    cwd = str(v02_env.root)
    if instance == "native":
        root = v02_env.root / "custom-agy"
        root.mkdir()
        v02_env.write_host_toml(f'[hosts.agy]\nroot_dir = "{root}"\n')

    def rebuild():
        return plan_bootstrap(
            cwd, env, options=BootstrapOptions(host=HostId.AGY, instance=instance)
        )

    result = apply_setup_plan(rebuild(), rebuild=rebuild, env=env)
    assert result["status"] == "applied"
    assert result["entry_readiness"]["standalone"] == "unverified"
    assert result["t3_candidate"] is None
    assert result["entry_readiness"]["standalone_blocker"] == "agy_standalone_isolation_unverified"
    instance_dir = v02_env.xdg_data / "sheba" / "instances"
    installed = [
        instance_dir / "agy-public" / "antigravity-cli" / "settings.json",
    ]
    if instance == "managed":
        installed.append(instance_dir / "agy" / "default" / "antigravity-cli" / "settings.json")
    assert apply_setup_plan(rebuild(), rebuild=rebuild, env=env)["status"] == "unchanged"
    assert all(
        path.read_bytes() == b"{}\n" and path.stat().st_mode & 0o777 == 0o600 for path in installed
    )


def test_bootstrap_materialization_keeps_effective_profile(v02_env):
    import tomllib

    env = fake_pi(v02_env)
    profile = (
        'host = "pi"\nshim_name = "my-daily"\ndefault_model = "custom"\n'
        'plugins_disable = ["example"]\narg_precedence = "caller-wins"\n'
    )
    config = v02_env.write_global_config(
        '[providers.sample]\nprotocol = "anthropic-messages"\nauth_kind = "none"\n'
        'base_url = "https://example.invalid"\nvisibility = "public"\n'
        '[models.custom]\nprovider = "sample"\nremote_id = "custom-model"\nvisibility = "public"\n'
        '[plugins.example]\nhost = "pi"\nnative_ref = "example"\nvisibility = "public"\n'
        f"[profiles.pi-daily]\n{profile}[profiles.pi-daily.pi]\nguardrails = true\n"
    )
    before = tomllib.loads(config.read_text())["profiles"]["pi-daily"]
    result = run_sheba_subprocess(
        ["bootstrap", "pi", "--profile", "daily", "--instance", "managed", "--yes", "--json"],
        env,
        cwd=v02_env.root,
    )
    assert result.returncode == 0, result
    machine = tomllib.loads((v02_env.sheba_config_dir / "host.toml").read_text())
    assert machine["profiles"]["pi-daily"] == before | {"instance_id": "default"}


@pytest.mark.parametrize("after_callback", [False, True])
def test_post_manifest_rename_reports_every_residual(v02_env, monkeypatch, after_callback):
    import errno
    import os

    from sheba import shims
    from sheba.bootstrap import BootstrapOptions
    from sheba.setup_plan import apply_setup_plan, plan_bootstrap
    from sheba.types import HostId, StateIOError

    env = fake_pi(v02_env)
    manifest = v02_env.sheba_state_dir / "v1" / "shims.json"
    atomic_write = shims.atomic_write_bytes

    def fail_after_rename(root, relpath, *args, **kwargs):
        atomic_write(root, relpath, *args, **kwargs)
        if root / relpath == manifest:
            raise OSError(errno.EIO, "injected post-manifest rename failure")

    if after_callback:
        monkeypatch.setattr(shims, "atomic_write_bytes", fail_after_rename)
    else:
        replace_entry = os.replace

        def fail_after_replace(source, target, **kwargs):
            replace_entry(source, target, **kwargs)
            if target == manifest.name:
                raise OSError(errno.EIO, "injected manifest rename error")

        monkeypatch.setattr(os, "replace", fail_after_replace)

    def rebuild():
        return plan_bootstrap(str(v02_env.root), env, options=BootstrapOptions(host=HostId.PI))

    with pytest.raises(StateIOError, match="preview setup again") as caught:
        apply_setup_plan(rebuild(), rebuild=rebuild, env=env)
    assert caught.value.code == "setup_compensation_incomplete"
    shims_left = list(v02_env.sheba_bin_dir.iterdir())
    assert len(shims_left) == 9 and manifest.exists()
    assert all(str(path) in str(caught.value) for path in [manifest, *shims_left])
    assert not (v02_env.sheba_global_dir / "config.toml").exists()
    assert not (v02_env.sheba_config_dir / "host.toml").exists()


def test_bootstrap_accept_plan_binds_shim_mode(v02_env):
    env = fake_pi(v02_env)
    args = ["bootstrap", "pi", "--json"]
    installed = run_sheba_subprocess([*args, "--yes"], env, cwd=v02_env.root)
    assert installed.returncode == 0, installed
    preview = run_sheba_subprocess([*args, "--dry-run"], env, cwd=v02_env.root)
    assert preview.returncode == 0, preview
    digest = json.loads(preview.stdout)["plan_digest"]
    shim = v02_env.sheba_bin_dir / "pi-clean"
    inode = shim.stat().st_ino
    shim.chmod(0o600)
    accepted = run_sheba_subprocess([*args, "--accept-plan", digest], env, cwd=v02_env.root)
    assert accepted.returncode == 4, accepted
    assert "setup_plan_changed" in accepted.stdout
    assert shim.stat().st_ino == inode and stat.S_IMODE(shim.stat().st_mode) == 0o600


@pytest.mark.parametrize("error_code", [5, 6])
def test_bootstrap_agy_probe_errors_are_controlled(v02_env, agy_binary, monkeypatch, error_code):
    import errno
    import subprocess

    from sheba.bootstrap import BootstrapOptions
    from sheba.hosts.agy import AgyAdapter
    from sheba.setup_plan import plan_bootstrap
    from sheba.types import HostId, ShebaError

    def probe(*args):
        if error_code == 6:
            raise OSError(errno.EIO, "injected AGY probe failure")
        raise subprocess.TimeoutExpired("agy", 1)

    monkeypatch.setattr(AgyAdapter, "_probe_pinned_version", probe)
    with pytest.raises(ShebaError) as caught:
        plan_bootstrap(str(v02_env.root), v02_env.env, options=BootstrapOptions(host=HostId.AGY))
    assert caught.value.exit_code == error_code


def test_bootstrap_redacts_launcher_path_components(v02_env, monkeypatch):
    from sheba import bootstrap
    from sheba.types import HostId

    env = fake_pi(v02_env)
    export = bootstrap._export_configured_shims

    def export_with_synthetic_entry(*args, **kwargs):
        result = export(*args, **kwargs)
        entry = next(entry for entry in result.entries if entry["profile"] == "pi-daily")
        entry["name"] = "pi-key-sample"
        entry["path"] = str(v02_env.sheba_bin_dir / entry["name"])
        return result

    monkeypatch.setattr(bootstrap, "_export_configured_shims", export_with_synthetic_entry)
    options = bootstrap.BootstrapOptions(host=HostId.PI, dry_run=True)
    report = bootstrap.build_bootstrap_plan(str(v02_env.root), env, options).report("preview")
    assert "pi-key-sample" not in json.dumps(report)
    assert report["t3_candidate"].endswith("/<redacted>")


@pytest.mark.parametrize("identical", [True, False])
def test_bootstrap_reuses_only_identical_starter_provider(v02_env, identical):
    import tomllib

    from sheba.starters import load_standard_starter
    from sheba.tomledit import add_missing_toml_fields

    env = fake_pi(v02_env)
    starter = load_standard_starter()
    fields = tomllib.loads(starter.catalog_bytes.decode())["providers"]["anthropic"]
    if not identical:
        fields["base_url"] = "https://other.example.invalid"
    machine = v02_env.write_host_toml(
        add_missing_toml_fields(
            None, {("providers", "anthropic", k): v for k, v in fields.items()}
        ).decode()
    )
    before = machine.read_bytes()
    result = run_sheba_subprocess(
        ["bootstrap", "pi", "--model", "pi-sonnet", "--yes", "--json"], env, cwd=v02_env.root
    )
    if identical:
        assert result.returncode == 0, result
        data = tomllib.loads(machine.read_text())
        assert data["providers"] == {"anthropic": fields}
        assert data["models"]["pi-sonnet"]["provider"] == "anthropic"
    else:
        assert result.returncode == 4, result
        assert "setup_field_conflict" in result.stderr
        assert machine.read_bytes() == before


def test_bootstrap_repeat_checks_saved_model_credential(v02_env):
    env = fake_pi(v02_env)
    args = ["bootstrap", "pi", "--yes", "--json"]
    for options in (["--model", "pi-sonnet"], []):
        result = run_sheba_subprocess([*args, *options], env, cwd=v02_env.root)
        assert result.returncode == 0, result
        report = json.loads(result.stdout)
        assert report["credential_required"] == "ANTHROPIC_API_KEY"
        assert report["t3_candidate"] is None


@pytest.mark.parametrize(
    "launcher", ["pi-clean", "pi-daily", "codex-clean", "codex-daily", "agy-clean", "agy-daily"]
)
def test_zero_config_check_considers_every_starter_shim(v02_env, launcher):
    env = fake_pi(v02_env)
    v02_env.sheba_bin_dir.mkdir(mode=0o700)
    target = v02_env.sheba_bin_dir / launcher
    target.write_text("unmanaged fixture\n")
    result = run_sheba_subprocess(["check", "--host", "pi", "--json"], env, cwd=v02_env.root)
    report = json.loads(result.stdout)
    assert " bootstrap " not in report["next_action"]
    assert launcher in report["next_action"]
    assert target.read_text() == "unmanaged fixture\n"


@pytest.mark.parametrize("root_base", ["process", "effective"])
def test_relative_native_root_is_forbidden_setup_target(v02_env, root_base):
    env = fake_pi(v02_env)
    process = v02_env.root / "process"
    effective = v02_env.root / "effective"
    process.mkdir()
    effective.mkdir()
    native = {"process": process, "effective": effective}[root_base] / "native"
    native.mkdir()
    target = native / "config.toml"
    target.write_text("# preserve\n")
    v02_env.write_host_toml('[hosts.codex]\ncodex_home = "native"\n')

    result = run_sheba_subprocess(
        ["bootstrap", "pi", "--cwd", str(effective), "--dry-run", "--json"],
        env | {"SHEBA_GLOBAL_CONFIG": str(target)},
        cwd=process,
    )
    assert result.returncode == 2, result
    assert "unsafe_setup_target" in result.stderr
    assert target.read_text() == "# preserve\n"


@pytest.mark.parametrize("output", [[], ["--json"]], ids=["text", "json"])
def test_bootstrap_redacts_managed_instance_in_setup_report(v02_env, output):
    result = run_sheba_subprocess(
        ["bootstrap", "pi", "--instance-name", "pi-key-sample", "--dry-run", *output],
        fake_pi(v02_env),
        cwd=v02_env.root,
    )
    assert result.returncode == 0, result
    assert "pi-key-sample" not in result.stdout + result.stderr
    report = json.loads(result.stdout)
    assert any(
        change["key"] == "hosts.pi.instances.<redacted>.root_dir" for change in report["changes"]
    )


@pytest.mark.parametrize("enabled", [True, False])
def test_bootstrap_agy_catalog_plugin_blocks_standalone_and_acp(v02_env, agy_binary, enabled):
    from sheba.bootstrap import BootstrapOptions
    from sheba.setup_plan import plan_bootstrap
    from sheba.types import HostId

    (v02_env.home / ".gemini").mkdir()
    v02_env.write_global_config(
        '[plugins.fixture]\nhost = "agy"\nnative_ref = "fixture"\n'
        f'visibility = "public"\nenabled_by_default = {str(enabled).lower()}\n'
    )
    report = plan_bootstrap(
        str(v02_env.root), v02_env.env, options=BootstrapOptions(host=HostId.AGY, instance="native")
    ).report("preview")
    assert report["entry_readiness"]["standalone"] == "unverified"
    assert report["entry_readiness"]["standalone_blocker"] == "agy_standalone_isolation_unverified"
    assert report["entry_readiness"]["t3_blocker"] == "agy_plugin_projection_unverified"
    assert report["t3_candidate"] is None


def test_bootstrap_requires_machine_env_var_binding_for_global_api_key_provider(v02_env):
    env = fake_pi(v02_env)
    v02_env.write_global_config(
        '[providers.fixture]\nprotocol = "openai-compatible"\nauth_kind = "api-key"\n'
        'base_url = "https://public.example.invalid/v1"\nvisibility = "public"\n'
        '[models.fixture]\nprovider = "fixture"\nremote_id = "fixture"\nvisibility = "public"\n'
    )
    result = run_sheba_subprocess(
        ["bootstrap", "pi", "--model", "fixture", "--dry-run", "--json"], env, cwd=v02_env.root
    )
    assert result.returncode == 0, result
    report = json.loads(result.stdout)
    assert report["entry_readiness"]["standalone_blocker"] == "missing_env_var_binding"
    assert report["entry_readiness"]["t3_blocker"] == "missing_env_var_binding"
    assert report["t3_candidate"] is None
    assert "env_var in Machine config" in report["next_action"]


@pytest.mark.parametrize(
    "relative_native_root",
    ["data/sheba/instances/pi/default", "data/sheba/bin"],
    ids=["managed-instance", "launcher-bin"],
)
def test_bootstrap_rejects_process_cwd_relative_native_root_overlap(v02_env, relative_native_root):
    process = v02_env.root / "process-cwd"
    target_cwd = v02_env.root / "target-cwd"
    process.mkdir()
    target_cwd.mkdir()
    env = {
        **fake_pi(v02_env),
        "XDG_DATA_HOME": str(process / "data"),
        "PI_CODING_AGENT_DIR": relative_native_root,
    }

    result = run_sheba_subprocess(
        [
            "bootstrap",
            "pi",
            "--cwd",
            str(target_cwd),
            "--instance",
            "managed",
            "--dry-run",
            "--json",
        ],
        env,
        cwd=process,
    )

    assert result.returncode == 4, result
    assert json.loads(result.stderr)["error"]["code"] == "setup_root_conflict"
    assert not (process / "data").exists()


@pytest.mark.parametrize("instance", ["native", "managed"])
def test_bootstrap_rejects_codex_literal_tilde_bin_dir_overlap(v02_env, instance):
    binary = v02_env.root / "codex-tilde" / "bin" / "codex"
    binary.parent.mkdir(parents=True)
    binary.write_text("#!/bin/sh\nexit 99\n")
    binary.chmod(0o700)
    (binary.parent.parent / "codex-package.json").write_text(
        json.dumps(
            {
                "layoutVersion": 1,
                "variant": "codex",
                "entrypoint": "bin/codex",
                "version": "0.179.0",
            }
        )
    )
    codex_dir = v02_env.root / "~" / "bin"
    codex_dir.mkdir(parents=True, mode=0o700)
    marker = codex_dir / "config.toml"
    marker.write_text("# preserve\n")
    v02_env.write_host_toml('[export]\nbin_dir = "~/bin"\n')
    env = v02_env.env | {
        "PATH": f"{binary.parent}:{v02_env.env['PATH']}",
        "CODEX_HOME": "~/bin",
    }

    for flag in ("--dry-run", "--yes"):
        result = run_sheba_subprocess(
            ["bootstrap", "codex", "--instance", instance, flag, "--json"],
            env,
            cwd=v02_env.root,
        )
        assert result.returncode == 4, result
        assert json.loads(result.stderr)["error"]["code"] == "setup_root_conflict"
    assert list(codex_dir.iterdir()) == [marker]
    assert marker.read_text() == "# preserve\n"


@pytest.mark.parametrize("instance", ["native", "managed"])
def test_bootstrap_rejects_state_dir_overlapping_relative_native_root(v02_env, instance):
    process = v02_env.root / "state-process"
    target_cwd = v02_env.root / "state-target"
    process.mkdir()
    target_cwd.mkdir()
    env = {
        **fake_pi(v02_env),
        "XDG_STATE_HOME": str(process / "state"),
        "PI_CODING_AGENT_DIR": "state/sheba/v1",
    }

    for flag in ("--dry-run", "--yes"):
        result = run_sheba_subprocess(
            [
                "bootstrap",
                "pi",
                "--cwd",
                str(target_cwd),
                "--instance",
                instance,
                flag,
                "--json",
            ],
            env,
            cwd=process,
        )
        assert result.returncode == 4, result
        assert json.loads(result.stderr)["error"]["code"] == "setup_root_conflict"
    assert not (process / "state").exists()


@pytest.mark.parametrize("section", ["private-instance", "public-root"])
@pytest.mark.parametrize("instance", ["native", "managed"])
def test_bootstrap_and_import_reject_state_dir_overlapping_codex_roots(v02_env, section, instance):
    state_home = v02_env.root / "codex-state"
    conflict_root = state_home / "sheba" / "v1"
    conflict_root.mkdir(parents=True, mode=0o700)
    if section == "private-instance":
        v02_env.write_host_toml(
            f'[hosts.codex.instances.work]\nroot_dir = "{conflict_root}"\n'
            'visibility = "granted-projects"\n'
        )
    else:
        v02_env.write_host_toml(f'[hosts.codex.public]\ncodex_home = "{conflict_root}"\n')
    env = fake_pi(v02_env) | {"XDG_STATE_HOME": str(state_home)}

    for flag in ("--dry-run", "--yes"):
        result = run_sheba_subprocess(
            ["bootstrap", "pi", "--instance", instance, flag, "--json"],
            env,
            cwd=v02_env.root,
        )
        assert result.returncode == 4, result
        assert json.loads(result.stderr)["error"]["code"] == "setup_root_conflict"
    for output in ([], ["--json"]):
        import_result = run_sheba_subprocess(
            ["import", "--host", "pi", "--dry-run", *output],
            env,
            cwd=v02_env.root,
        )
        assert import_result.returncode == 4, import_result
        if output:
            assert json.loads(import_result.stderr)["error"]["code"] == "setup_root_conflict"
        else:
            assert "state directory overlaps an active root" in import_result.stderr
    assert list(conflict_root.iterdir()) == []
    assert not (state_home / "sheba" / ".setup.lock").exists()


@pytest.mark.parametrize("instance", ["native", "managed"])
def test_bootstrap_rejects_relative_home_effective_cwd_bin_dir_overlap(v02_env, instance):
    process = v02_env.root / "rel-home-process"
    effective = v02_env.root / "rel-home-effective"
    process.mkdir()
    effective.mkdir()
    codex_dir = effective / "home" / ".codex"
    codex_dir.mkdir(parents=True, mode=0o700)
    marker = codex_dir / "config.toml"
    marker.write_text("# preserve\n")
    binary = v02_env.root / "codex-rel-home" / "bin" / "codex"
    binary.parent.mkdir(parents=True)
    binary.write_text("#!/bin/sh\nexit 99\n")
    binary.chmod(0o700)
    (binary.parent.parent / "codex-package.json").write_text(
        json.dumps(
            {
                "layoutVersion": 1,
                "variant": "codex",
                "entrypoint": "bin/codex",
                "version": "0.179.0",
            }
        )
    )
    v02_env.write_host_toml(f'[export]\nbin_dir = "{codex_dir}"\n')
    env = {
        key: value
        for key, value in v02_env.env.items()
        if key not in {"CODEX_HOME", "PI_CODING_AGENT_DIR"}
    } | {
        "HOME": "home",
        "PATH": f"{binary.parent}:{v02_env.env['PATH']}",
    }

    for flag in ("--dry-run", "--yes"):
        result = run_sheba_subprocess(
            [
                "bootstrap",
                "codex",
                "--cwd",
                str(effective),
                "--instance",
                instance,
                flag,
                "--json",
            ],
            env,
            cwd=process,
        )
        assert result.returncode == 4, result
        assert json.loads(result.stderr)["error"]["code"] == "setup_root_conflict"
    assert list(codex_dir.iterdir()) == [marker]
    assert marker.read_text() == "# preserve\n"


@pytest.mark.parametrize("instance", ["native", "managed"])
def test_bootstrap_rejects_project_native_dir_bin_dir_overlap(v02_env, instance):
    project = v02_env.root / "project"
    project_pi = project / ".pi"
    project_pi.mkdir(parents=True, mode=0o700)
    marker = project_pi / "settings.json"
    marker.write_text('{"keep": true}\n')
    v02_env.write_host_toml('[export]\nbin_dir = "project/.pi"\n')
    env = fake_pi(v02_env)

    for flag in ("--dry-run", "--yes"):
        result = run_sheba_subprocess(
            [
                "bootstrap",
                "pi",
                "--cwd",
                str(project),
                "--instance",
                instance,
                flag,
                "--json",
            ],
            env,
            cwd=v02_env.root,
        )
        assert result.returncode == 4, result
        assert json.loads(result.stderr)["error"]["code"] == "setup_root_conflict"
    assert list(project_pi.iterdir()) == [marker]
    assert marker.read_text() == '{"keep": true}\n'


@pytest.mark.parametrize("instance", ["native", "managed"])
def test_bootstrap_and_import_reject_worktree_root_symlink_native_dir(v02_env, instance):
    project = v02_env.root / "wt-project"
    sub = project / "src"
    sub.mkdir(parents=True)
    (project / ".git").mkdir()
    export_dir = v02_env.root / "symlinked-export"
    export_dir.mkdir(mode=0o700)
    (project / ".pi").symlink_to(export_dir, target_is_directory=True)
    v02_env.write_host_toml(f'[export]\nbin_dir = "{export_dir}"\n')
    env = fake_pi(v02_env)

    for flag in ("--dry-run", "--yes"):
        result = run_sheba_subprocess(
            [
                "bootstrap",
                "pi",
                "--cwd",
                str(sub),
                "--instance",
                instance,
                flag,
                "--json",
            ],
            env,
            cwd=v02_env.root,
        )
        assert result.returncode == 4, result
        assert json.loads(result.stderr)["error"]["code"] == "setup_root_conflict"
    assert list(export_dir.iterdir()) == []

    state_home = v02_env.root / "wt-state"
    (state_home / "sheba").mkdir(parents=True, mode=0o700)
    (project / ".pi").unlink()
    (project / ".pi").symlink_to(state_home / "sheba", target_is_directory=True)
    (v02_env.pi_agent_dir / "models.json").write_text(
        json.dumps(
            {
                "providers": {
                    "gw": {
                        "baseUrl": "https://gw.example.invalid/v1",
                        "apiKey": "GW_API_KEY",
                        "models": [{"id": "gw-1"}],
                    }
                }
            }
        )
    )
    import_env = env | {"XDG_STATE_HOME": str(state_home)}
    import_result = run_sheba_subprocess(
        ["import", "--host", "pi", "--apply", "--yes", "--json"],
        import_env,
        cwd=sub,
    )
    assert import_result.returncode == 4, import_result
    assert json.loads(import_result.stderr)["error"]["code"] == "setup_root_conflict"
    assert list((state_home / "sheba").iterdir()) == []


def test_bootstrap_treats_empty_native_root_env_var_as_unset(v02_env):
    import shutil

    shutil.rmtree(v02_env.home / ".pi")
    env = fake_pi(v02_env) | {"PI_CODING_AGENT_DIR": ""}
    result = run_sheba_subprocess(
        ["bootstrap", "pi", "--dry-run", "--json"],
        env,
        cwd=v02_env.root,
    )
    assert result.returncode == 0, result
    report = json.loads(result.stdout)
    assert report["instance"] == "managed"
    assert (
        str(v02_env.root) not in report["instance_root"]
        or "instances/pi/default" in report["instance_root"]
    )


def test_v031_surface_bootstrap_default_daily_and_preserves_clean(v02_env):
    from sheba.bootstrap import BootstrapOptions, choose_bootstrap_options

    env = fake_pi(v02_env)
    cwd = str(v02_env.root)
    answers = []

    def accept_defaults(prompt):
        answers.append(prompt)
        return ""

    chosen = choose_bootstrap_options(cwd, env, BootstrapOptions(), accept_defaults)
    assert chosen.profile is None and chosen.guardrails is False
    assert "Profile (clean, daily) [daily]: " in answers
    preview = run_sheba_subprocess(
        ["bootstrap", "pi", "--dry-run", "--json"], env, cwd=v02_env.root
    )
    assert preview.returncode == 0, preview.stderr
    assert json.loads(preview.stdout)["profile"] == "pi-daily"
    clean = run_sheba_subprocess(
        ["bootstrap", "pi", "--profile=clean", "--instance=native", "--yes", "--json"],
        env,
        cwd=v02_env.root,
    )
    assert clean.returncode == 0, clean.stderr
    chosen = choose_bootstrap_options(cwd, env, BootstrapOptions(), accept_defaults)
    assert chosen.profile is None and "Profile (clean, daily) [clean]: " in answers
    repeat = run_sheba_subprocess(
        ["bootstrap", "pi", "--instance=native", "--yes", "--json"], env, cwd=v02_env.root
    )
    assert repeat.returncode == 0, repeat.stderr
    report = json.loads(repeat.stdout)
    assert report["profile"] == "pi-clean" and report["status"] == "unchanged"


def test_v031_surface_bootstrap_preserves_existing_custom_default(v02_env):
    import tomllib

    env = fake_pi(v02_env)
    machine = v02_env.write_host_toml("""
schema_version = 1
[defaults.profiles]
pi = "local-profile"
[profiles.local-profile]
host = "pi"
shim_name = "my-pi"
""")
    result = run_sheba_subprocess(
        ["bootstrap", "pi", "--instance=native", "--yes", "--json"], env, cwd=v02_env.root
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["profile"] == "local-profile"
    data = tomllib.loads(machine.read_text())
    assert data["defaults"]["profiles"]["pi"] == "local-profile"
    assert data["profiles"]["local-profile"] == {"host": "pi", "shim_name": "my-pi"}


def _allow_synthetic_guardrails_bootstrap(monkeypatch):
    from sheba.types import CapabilityState

    monkeypatch.setattr(
        "sheba.bootstrap.verify_sealed_guardrails_tree", lambda *_a, **_kw: "verified"
    )
    monkeypatch.setattr(
        "sheba.bootstrap.check_guardrails_shadow_node_modules", lambda *_a, **_kw: None
    )
    monkeypatch.setattr("sheba.bootstrap.verify_guardrails_host_target", lambda *_a, **_kw: None)
    monkeypatch.setattr(
        "sheba.bootstrap.guardrails_evidence_state", lambda **_kw: CapabilityState.PASSED
    )


def test_guardrails_bootstrap_plan_binds_source_and_sealed_pins_on_cache_hit(v02_env, monkeypatch):
    from sheba import bootstrap, pi_guardrails
    from sheba.types import HostId

    env = fake_pi(v02_env)
    _allow_synthetic_guardrails_bootstrap(monkeypatch)

    def unexpected_source_read(*args, **kwargs):
        pytest.fail("verified cache reuse should skip the default source")

    monkeypatch.setattr(bootstrap, "default_guardrails_source_dir", unexpected_source_read)
    monkeypatch.setattr(bootstrap, "read_and_verify_guardrails_source", unexpected_source_read)
    options = bootstrap.BootstrapOptions(
        host=HostId.PI, profile="daily", instance="native", guardrails=True, dry_run=True
    )

    plan = bootstrap.build_bootstrap_plan(str(v02_env.root), env, options)

    assert not plan.blockers
    assert plan.prepare_locked is None
    assert plan.details["guardrails_status"] == "qualified"
    fingerprint = plan.fingerprint["guardrails"]
    assert fingerprint["policy_revision"] == 4
    assert fingerprint["source_tree_digest"] == pi_guardrails.PI_GUARDRAILS_SOURCE_TREE_SHA256
    assert fingerprint["tree_digest"] == pi_guardrails.PI_GUARDRAILS_TREE_SHA256
    assert fingerprint["source_tree_digest"] != fingerprint["tree_digest"]
    assert not v02_env.sheba_state_dir.exists()


@pytest.mark.parametrize("default_profile", ["pi-clean", "local-profile"])
@pytest.mark.parametrize("default_layer", ["global", "machine"])
def test_guardrails_reimport_preserves_existing_default_profile(
    v02_env, monkeypatch, capsys, default_profile, default_layer
):
    import tomllib

    from sheba import bootstrap, cli

    env = fake_pi(v02_env)
    default = f'[defaults.profiles]\npi = "{default_profile}"\n'
    global_cfg = v02_env.write_global_config(
        "schema_version = 1\n"
        + (default if default_layer == "global" else "")
        + '[profiles.pi-clean]\nhost = "pi"\nshim_name = "pi-clean"\n'
        + '[profiles.local-profile]\nhost = "pi"\nshim_name = "my-pi"\n'
        + '[profiles.pi-daily]\nhost = "pi"\nshim_name = "pi-daily"\n'
        + "[profiles.pi-daily.pi]\nguardrails = true\n"
    )
    machine = v02_env.write_host_toml(
        "schema_version = 1\n" + (default if default_layer == "machine" else "")
    )
    source = v02_env.root / "restored-guardrails"
    (source / "node_modules").mkdir(parents=True)
    _allow_synthetic_guardrails_bootstrap(monkeypatch)
    published = []
    monkeypatch.setattr(cli, "_environment", lambda: env.copy())
    monkeypatch.setattr(bootstrap, "read_and_verify_guardrails_source", lambda *_, **__: {})
    monkeypatch.setattr(
        bootstrap, "verify_sealed_guardrails_tree", lambda _: "verified" if published else "missing"
    )
    monkeypatch.setattr(
        bootstrap,
        "publish_guardrails_tree_locked",
        lambda _, *, source, **kw: published.append(source),
    )
    args = [
        "bootstrap",
        "pi",
        "--profile",
        "daily",
        "--instance",
        "native",
        "--with-guardrails",
        "--guardrails-source",
        str(source),
        "--cwd",
        str(v02_env.root),
        "--json",
    ]

    assert cli.main([*args, "--dry-run"]) == 0
    preview = json.loads(capsys.readouterr().out)
    assert preview["profile"] == "pi-daily"
    assert not published
    assert all(change["key"] != "defaults.profiles.pi" for change in preview["changes"])
    assert {
        "target": "machine",
        "key": "defaults.profiles.pi",
        "reason": "existing_default_preserved",
    } in preview["skipped"]
    assert cli.main([*args, "--accept-plan", preview["plan_digest"]]) == 0
    applied = json.loads(capsys.readouterr().out)
    assert applied["status"] == "applied"
    assert applied["guardrails_status"] == "qualified"
    assert published == [source]
    assert "--profile daily --surface terminal-tui" in applied["next_action"]
    assert "--profile daily --surface terminal-tui" in applied["check_command"]
    saved = tomllib.loads(machine.read_text()).get("defaults", {}).get("profiles", {})
    assert saved.get("pi") == (default_profile if default_layer == "machine" else None)
    if default_layer == "global":
        saved_global = tomllib.loads(global_cfg.read_text())["defaults"]["profiles"]
        assert saved_global["pi"] == default_profile


@pytest.mark.parametrize("guardrails_already_enabled", [False, True])
def test_bootstrap_default_conflict_outside_guardrails_reimport(
    v02_env, guardrails_already_enabled
):
    env = fake_pi(v02_env)
    v02_env.write_global_config(
        'schema_version = 1\n[profiles.pi-clean]\nhost = "pi"\nshim_name = "pi-clean"\n'
        '[profiles.pi-daily]\nhost = "pi"\nshim_name = "pi-daily"\n'
        + ("[profiles.pi-daily.pi]\nguardrails = true\n" if guardrails_already_enabled else "")
    )
    machine = v02_env.write_host_toml('schema_version = 1\n[defaults.profiles]\npi = "pi-clean"\n')
    before = machine.read_bytes()
    args = ["bootstrap", "pi", "--profile", "daily", "--instance", "native", "--yes", "--json"]
    if not guardrails_already_enabled:
        args.append("--with-guardrails")

    result = run_sheba_subprocess(args, env, cwd=v02_env.root)

    assert result.returncode == 4, (result.stdout, result.stderr)
    assert "setup_field_conflict" in result.stderr
    assert machine.read_bytes() == before


@pytest.mark.parametrize(
    ("default_profile", "clean_state"),
    [
        ("pi-clean", "native"),
        ("pi-daily", "native"),
        ("local-profile", "global-binding"),
        ("pi-daily", "absent"),
    ],
)
def test_managed_guardrails_reimport_only_configures_daily(
    v02_env, monkeypatch, default_profile, clean_state
):
    import tomllib

    from sheba import bootstrap
    from sheba.setup_plan import apply_setup_plan
    from sheba.types import HostId

    env = fake_pi(v02_env)
    bound_root = v02_env.root / "daily-root"
    clean_root = v02_env.root / "clean-root"
    bound_root.mkdir(mode=0o700)
    clean_root.mkdir(mode=0o700)
    settings = bound_root / "settings.json"
    settings.write_bytes(b"{}\n")
    global_config = (
        'schema_version = 1\n[profiles.local-profile]\nhost = "pi"\nshim_name = "my-pi"\n'
    )
    if clean_state != "absent":
        global_config += '[profiles.pi-clean]\nhost = "pi"\nshim_name = "pi-clean"\n'
    if clean_state == "global-binding":
        global_config += 'instance_id = "clean-work"\n'
    global_cfg = v02_env.write_global_config(global_config)
    machine = v02_env.write_host_toml(
        f'schema_version = 1\n[defaults.profiles]\npi = "{default_profile}"\n'
        f'[hosts.pi.instances.daily-work]\nroot_dir = "{bound_root}"\nvisibility = "public"\n'
        f'[hosts.pi.instances.clean-work]\nroot_dir = "{clean_root}"\nvisibility = "public"\n'
        '[profiles.pi-daily]\nhost = "pi"\nshim_name = "pi-daily"\ninstance_id = "daily-work"\n'
        "[profiles.pi-daily.pi]\nguardrails = true\n"
    )
    source = v02_env.root / "restored-guardrails"
    (source / "node_modules").mkdir(parents=True)
    _allow_synthetic_guardrails_bootstrap(monkeypatch)
    published = []
    monkeypatch.setattr(bootstrap, "read_and_verify_guardrails_source", lambda *_, **__: {})
    monkeypatch.setattr(
        bootstrap, "verify_sealed_guardrails_tree", lambda _: "verified" if published else "missing"
    )
    monkeypatch.setattr(
        bootstrap,
        "publish_guardrails_tree_locked",
        lambda _, *, source, **kw: published.append(source),
    )
    options = bootstrap.BootstrapOptions(
        host=HostId.PI, profile="daily", guardrails=True, guardrails_source=str(source)
    )

    def rebuild():
        return bootstrap.build_bootstrap_plan(str(v02_env.root), env, options)

    before = tomllib.loads(machine.read_text())
    preview = rebuild()
    assert not preview.blockers
    assert preview.details["instance"] == "managed"
    assert preview.details["instance_root"] == str(bound_root)
    assert not published
    other_profile_changes = [
        change
        for change in preview.changes
        if change["target"] in ("global", "machine")
        and change["key"].startswith("profiles.")
        and not change["key"].startswith("profiles.pi-daily.")
    ]
    assert other_profile_changes == []
    applied = apply_setup_plan(preview, rebuild=rebuild, env=env)
    assert applied["status"] == "applied"
    assert published == [source]
    assert settings.read_bytes() == b"{}\n"
    saved_machine = tomllib.loads(machine.read_text())
    assert saved_machine["defaults"] == before["defaults"]
    assert saved_machine["hosts"]["pi"]["instances"] == before["hosts"]["pi"]["instances"]
    assert set(saved_machine["profiles"]) == {"pi-daily"}
    assert saved_machine["profiles"]["pi-daily"]["instance_id"] == "daily-work"
    saved_global = tomllib.loads(global_cfg.read_text())["profiles"]
    assert {key: value for key, value in saved_global.items() if key != "pi-daily"} == (
        tomllib.loads(global_config)["profiles"]
    )


def test_p2_2_bootstrap_guardrails_drops_empty_pi_table_placeholder(v02_env, monkeypatch):
    import tomllib

    from sheba.bootstrap import BootstrapOptions, build_bootstrap_plan
    from sheba.types import HostId

    _allow_synthetic_guardrails_bootstrap(monkeypatch)
    env = fake_pi(v02_env)
    v02_env.write_global_config(
        "schema_version = 1\n"
        "[profiles.pi-daily]\n"
        'host = "pi"\n'
        'shim_name = "pi-daily"\n'
        'arg_precedence = "caller-wins"\n'
        "[profiles.pi-daily.pi]\n"
    )
    plan = build_bootstrap_plan(
        str(v02_env.root),
        env,
        BootstrapOptions(host=HostId.PI, profile="daily", instance="native", guardrails=True),
    )
    machine_fp = plan.fingerprint["machine"]
    assert ["profiles", "pi-daily", "pi"] not in [
        list(item[0]) if isinstance(item, (list, tuple)) else item for item in machine_fp
    ]
    assert not any(
        change.get("key") == "profiles.pi-daily.pi" and change.get("target") == "machine"
        for change in plan.changes
    )
    machine_write = next(write for write in plan.writes if write.target == "machine")
    parsed = tomllib.loads(machine_write.content.decode("utf-8"))
    assert parsed["profiles"]["pi-daily"]["pi"] == {
        "guardrails": True,
        "resource_loading": "additive",
    }


def test_p2_2r_bootstrap_guardrails_global_empty_pi_is_idempotent(v02_env, monkeypatch):
    import tomllib

    from sheba.bootstrap import BootstrapOptions, build_bootstrap_plan
    from sheba.setup_plan import apply_setup_plan
    from sheba.types import HostId

    _allow_synthetic_guardrails_bootstrap(monkeypatch)
    env = fake_pi(v02_env)
    global_cfg = v02_env.write_global_config(
        "schema_version = 1\n"
        "[profiles.pi-daily]\n"
        'host = "pi"\n'
        'shim_name = "pi-daily"\n'
        'arg_precedence = "caller-wins"\n'
        "[profiles.pi-daily.pi]\n"
    )
    global_before = global_cfg.read_text(encoding="utf-8")
    daily_only_keys = {"skills", "tools_add", "engineering_rules", "prompt_templates", "footer"}
    opts = BootstrapOptions(host=HostId.PI, profile="daily", instance="managed", guardrails=True)

    preview1 = build_bootstrap_plan(str(v02_env.root), env, opts)
    report1 = apply_setup_plan(
        preview1, rebuild=lambda: build_bootstrap_plan(str(v02_env.root), env, opts), env=env
    )
    assert report1["status"] == "applied"
    assert any(
        item
        == {
            "target": "global",
            "key": "profiles.pi-daily",
            "reason": "custom_profile_preserved",
        }
        for item in report1["skipped"]
    )
    machine = tomllib.loads((v02_env.sheba_config_dir / "host.toml").read_text(encoding="utf-8"))
    machine_daily = machine["profiles"]["pi-daily"]
    assert machine_daily["pi"] == {"guardrails": True, "resource_loading": "additive"}
    assert daily_only_keys.isdisjoint(machine_daily)
    assert daily_only_keys.isdisjoint(machine_daily["pi"])
    global_after1 = tomllib.loads(global_cfg.read_text(encoding="utf-8"))
    assert (
        global_after1["profiles"]["pi-daily"]
        == tomllib.loads(global_before)["profiles"]["pi-daily"]
    )

    preview2 = build_bootstrap_plan(str(v02_env.root), env, opts)
    report2 = apply_setup_plan(
        preview2, rebuild=lambda: build_bootstrap_plan(str(v02_env.root), env, opts), env=env
    )
    assert report2["status"] == "unchanged"
    assert any(
        item
        == {
            "target": "global",
            "key": "profiles.pi-daily",
            "reason": "custom_profile_preserved",
        }
        for item in report2["skipped"]
    )
    assert any(
        item
        == {
            "target": "machine",
            "key": "profiles.pi-daily",
            "reason": "custom_profile_preserved",
        }
        for item in report2["skipped"]
    )
    machine_after = tomllib.loads(
        (v02_env.sheba_config_dir / "host.toml").read_text(encoding="utf-8")
    )
    assert machine_after["profiles"]["pi-daily"] == machine_daily

    run3 = run_sheba_subprocess(
        ["bootstrap", "pi", "--profile", "daily", "--instance", "managed", "--yes", "--json"],
        env,
        cwd=v02_env.root,
    )
    assert run3.returncode == 0, (run3.stdout, run3.stderr)
    assert json.loads(run3.stdout)["status"] == "unchanged"


@pytest.mark.parametrize("pi_layout", ["table", "inline"])
def test_p2_2r_bootstrap_guardrails_machine_empty_pi_is_idempotent(v02_env, monkeypatch, pi_layout):
    import tomllib

    from sheba.bootstrap import BootstrapOptions, build_bootstrap_plan
    from sheba.setup_plan import apply_setup_plan
    from sheba.types import HostId

    _allow_synthetic_guardrails_bootstrap(monkeypatch)
    env = fake_pi(v02_env)
    pi_block = "[profiles.pi-daily.pi]\n" if pi_layout == "table" else "pi = {}\n"
    machine_cfg = v02_env.write_host_toml(
        "schema_version = 1\n"
        "[profiles.pi-daily]\n"
        'host = "pi"\n'
        'shim_name = "pi-daily"\n'
        'arg_precedence = "caller-wins"\n'
        f"{pi_block}"
    )
    daily_only_keys = {"skills", "tools_add", "engineering_rules", "prompt_templates", "footer"}
    opts = BootstrapOptions(host=HostId.PI, profile="daily", instance="native", guardrails=True)

    preview1 = build_bootstrap_plan(str(v02_env.root), env, opts)
    report1 = apply_setup_plan(
        preview1, rebuild=lambda: build_bootstrap_plan(str(v02_env.root), env, opts), env=env
    )
    assert report1["status"] == "applied"
    assert any(
        item
        == {
            "target": "machine",
            "key": "profiles.pi-daily",
            "reason": "custom_profile_preserved",
        }
        for item in report1["skipped"]
    )
    machine1 = tomllib.loads(machine_cfg.read_text(encoding="utf-8"))
    daily1 = machine1["profiles"]["pi-daily"]
    assert daily1["pi"] == {"guardrails": True, "resource_loading": "additive"}
    assert daily_only_keys.isdisjoint(daily1)
    assert daily_only_keys.isdisjoint(daily1["pi"])

    preview2 = build_bootstrap_plan(str(v02_env.root), env, opts)
    report2 = apply_setup_plan(
        preview2, rebuild=lambda: build_bootstrap_plan(str(v02_env.root), env, opts), env=env
    )
    assert report2["status"] == "unchanged"
    assert any(
        item
        == {
            "target": "machine",
            "key": "profiles.pi-daily",
            "reason": "custom_profile_preserved",
        }
        for item in report2["skipped"]
    )
    machine2 = tomllib.loads(machine_cfg.read_text(encoding="utf-8"))
    assert machine2["profiles"]["pi-daily"] == daily1
