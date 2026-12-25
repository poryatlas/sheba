"""Launch-surface policy and native handoff contracts with synthetic host roots."""

from __future__ import annotations

import errno
import hashlib
import json
import os
from dataclasses import replace
from itertools import product
from pathlib import Path

import pytest

from conftest import init_git_repo
from sheba import shims, state
from sheba.config import load_config
from sheba.hosts import agy, get_adapter, pi
from sheba.policy import grant_clone, resolve_effective, revoke_clone, visible_resources
from sheba.resources.projections import load_projection_index_readonly
from sheba.safeio import resolve_state_dir
from sheba.surfaces import GUARDRAILS_ENTRYPOINTS, classify_surface, parse_surfaces
from sheba.types import (
    CapabilityState,
    ConflictOrDeniedError,
    ExitCode,
    HostId,
    InvalidInputError,
    MissingBindingError,
    ResourceKind,
    Surface,
)
from test_shims import _fake_host

_TTY = Surface.TERMINAL_TUI
_RPC = Surface.T3_RPC
_PRINT = Surface.HEADLESS_PRINT
_JSON = Surface.HEADLESS_JSON
_CODEX = Surface.CODEX_APP_SERVER
_ACP = Surface.AGY_ACP


@pytest.mark.parametrize(("stdin", "stdout"), tuple(product((False, True), repeat=2)))
@pytest.mark.parametrize(
    ("host", "args", "tty", "pipe", "mode", "public_only"),
    [
        ("pi", [], _TTY, _PRINT, "standalone", False),
        ("pi", ["-p", "request"], _PRINT, _PRINT, "standalone", False),
        ("pi", ["--print"], _PRINT, _PRINT, "standalone", False),
        ("pi", ["--mode=text", "--", "-p"], _TTY, _PRINT, "standalone", False),
        ("pi", ["--name=--print"], _TTY, _PRINT, "standalone", False),
        ("pi", ["--mode=rpc", "-p"], _RPC, _RPC, "rpc", False),
        ("pi", ["--mode", "rpc", "--mode", "invalid"], _RPC, _RPC, "rpc", False),
        ("pi", ["--mode=rpc", "--mode=text"], _TTY, _PRINT, "standalone", False),
        ("pi", ["--mode=json", "--no-session"], _JSON, _JSON, "standalone", False),
        ("pi", ["--mode", "rpc", "--session-id", "sample"], _RPC, _RPC, "rpc", True),
        ("pi", ["--mode", "rpc", "--resume", "--no-session"], _RPC, _RPC, "rpc", True),
        ("pi", ["list"], None, None, None, False),
        ("pi", ["--list-models"], None, None, None, False),
        ("codex", [], _TTY, None, "standalone", False),
        ("codex", ["-p", "app-server"], _TTY, None, "standalone", False),
        ("codex", ["-p", "codex-daily", "app-server"], _CODEX, _CODEX, "app-server", True),
        ("codex", ["--", "app-server"], _TTY, None, "standalone", False),
        ("codex", ["exec", "review this"], Surface.CODEX_EXEC, Surface.CODEX_EXEC, None, False),
        ("codex", ["e", "review this"], Surface.CODEX_EXEC, Surface.CODEX_EXEC, None, False),
        ("agy", [], _TTY, None, "standalone", False),
        ("agy", ["-i", "request"], _TTY, None, "standalone", False),
        ("agy", ["--prompt_interactive=--print"], _TTY, None, "standalone", False),
        ("agy", ["-p", "acp"], _PRINT, _PRINT, "standalone", False),
        ("agy", ["--prompt=request"], _PRINT, _PRINT, "standalone", False),
        ("agy", ["--print", "request"], _PRINT, _PRINT, "standalone", False),
        ("agy", ["acp", "--stdio"], _ACP, _ACP, "acp", True),
    ],
)
def test_v031_surface_classification(
    host, args, tty, pipe, mode, public_only, stdin, stdout, tmp_path
):
    parsed = get_adapter(host).parse_args(args, str(tmp_path))
    context = classify_surface(HostId(host), parsed, stdin_tty=stdin, stdout_tty=stdout)
    assert context.surface == (tty if stdin and stdout else pipe)
    assert context.entry_mode == mode
    assert context.public_only is public_only
    assert (context.stdin_tty, context.stdout_tty) == (stdin, stdout)


@pytest.mark.parametrize(
    ("host", "args"),
    [
        ("pi", ["--mode"]),
        ("pi", ["--mode=tui"]),
        ("agy", ["--print"]),
        ("agy", ["-p", "one", "--prompt_interactive=two"]),
    ],
)
def test_v031_surface_rejects_invalid_modes(host, args, tmp_path):
    with pytest.raises(InvalidInputError):
        get_adapter(host).parse_args(args, str(tmp_path))


@pytest.mark.parametrize(
    ("host", "args", "code"),
    [
        ("codex", ["exec", "sample"], "unsupported_codex_backend"),
        ("codex", ["e", "sample"], "unsupported_codex_backend"),
        ("codex", ["--remote", "ws://localhost"], "unsupported_codex_backend"),
        ("agy", ["--hub"], "unsupported_agy_backend"),
    ],
)
def test_v031_surface_rejects_unverified_backends(v02_env, host, args, code):
    _fake_host(v02_env, host, "0.0.0")
    with pytest.raises(ConflictOrDeniedError) as error:
        _plan(v02_env, host, args)
    assert error.value.code == code


@pytest.mark.parametrize(
    "raw",
    [
        [],
        True,
        "terminal-tui",
        [True],
        [1],
        [["t3-rpc"]],
        ["*"],
        [" t3-rpc"],
        ["T3-RPC"],
        ["t3-rpc", "t3-rpc"],
        ["agy-acp"],
    ],
)
def test_v031_surface_invalid_component_masks(raw):
    with pytest.raises(InvalidInputError, match="component surfaces") as error:
        parse_surfaces(raw, (HostId.PI,))
    assert error.value.code == "invalid_component_surfaces"


def test_v031_surface_masks_narrow_across_layers(v02_env):
    v02_env.write_global_config("""
[plugins.hook]
host = "pi"
native_ref = "ext:hook"
surfaces = ["t3-rpc", "terminal-tui"]
[rules.doc]
text = "sample"
hosts = ["pi", "codex"]
surfaces = ["codex-app-server", "t3-rpc", "terminal-tui"]
[skills.adversarial-review]
surfaces = ["t3-rpc"]
""")
    v02_env.write_host_toml("""
[plugins.hook]
host = "pi"
native_ref = "ext:hook"
[rules.doc]
hosts = ["pi"]
""")
    config = load_config(v02_env.root, v02_env.env)
    assert config.plugins["hook"].surfaces == (_TTY, _RPC)
    assert config.rules["doc"].surfaces == (_TTY, _RPC)
    assert config.skills["adversarial-review"].surfaces == (_RPC,)
    v02_env.write_host_toml("""
[plugins.hook]
host = "pi"
native_ref = "ext:hook"
surfaces = ["headless-print"]
""")
    with pytest.raises(InvalidInputError, match="component surfaces"):
        load_config(v02_env.root, v02_env.env)


@pytest.mark.parametrize(
    "table",
    [
        '[plugins.hook]\nhost = "dsh"\nnative_ref = "hook"\nsurfaces = ["terminal-tui"]',
        '[rules.hook]\ntext = "sample"\nhosts = ["dsh"]\nsurfaces = ["terminal-tui"]',
        """
[plugins.one]
host = "pi"
native_ref = "ext:hook"
surfaces = ["t3-rpc"]
[plugins.two]
host = "pi"
native_ref = "ext:hook"
surfaces = ["terminal-tui"]
""",
    ],
)
def test_v031_surface_rejects_dsh_and_alias_conflicts(v02_env, table):
    v02_env.write_global_config(table)
    with pytest.raises(InvalidInputError) as error:
        load_config(v02_env.root, v02_env.env)
    assert error.value.code == "invalid_component_surfaces"


def _plan(henv, host, args, profile=None, **options):
    return shims._plan_launch(
        get_adapter(host),
        profile,
        args,
        henv.env,
        str(henv.root),
        shim_dir=None,
        effective_uid_fn=os.geteuid,
        **options,
    )


def _resolution(henv, host, profile, args, **options):
    parsed = get_adapter(host).parse_args(args, str(henv.root))
    context = classify_surface(HostId(host), parsed, stdin_tty=False, stdout_tty=False)
    return resolve_effective(
        load_config(henv.root, henv.env),
        effective_cwd=str(henv.root),
        env=henv.env,
        host=host,
        cli_profile=profile,
        subcommand=parsed.subcommand,
        surface_context=context,
        **options,
    )


def test_v031_surface_authorizes_before_filtering(v02_env):
    v02_env.write_host_toml("""
[rules.secret-rule]
text = "sample"
visibility = "granted-projects"
surfaces = ["terminal-tui"]
[profiles.pi-daily]
host = "pi"
rules = ["secret-rule"]
""")
    with pytest.raises(ConflictOrDeniedError) as error:
        _resolution(v02_env, "pi", "pi-daily", ["--mode=rpc"])
    assert error.value.code == "grant_required:resource"


def test_v031_surface_resource_filtering_preserves_shared_consumers_and_deny_wins(v02_env):
    v02_env.write_host_toml("""
[mcp_env.only]
env_var = "SYNTHETIC_ONLY"
visibility = "public"
[mcp_env.shared]
env_var = "SYNTHETIC_SHARED"
visibility = "public"
[mcp_env.deny]
env_var = "SYNTHETIC_SHARED"
visibility = "granted-projects"
[mcps.excluded-only]
transport = "stdio"
command = "missing"
env_ref = "only"
visibility = "public"
surfaces = ["terminal-tui"]
[mcps.excluded-shared]
transport = "stdio"
command = "missing"
env_ref = "shared"
visibility = "public"
surfaces = ["terminal-tui"]
[mcps.kept-shared]
transport = "stdio"
command = "literal"
env_ref = "shared"
visibility = "public"
[profiles.pi-daily]
host = "pi"
mcps = ["excluded-only", "excluded-shared", "kept-shared"]
""")
    resolved = _resolution(v02_env, "pi", "pi-daily", ["--mode=rpc"])
    assert [item.id for item in resolved.mcps_enabled] == ["kept-shared"]
    assert resolved.filtered_only_env == {"SYNTHETIC_ONLY"}
    assert resolved.env_vars_to_scrub == {"SYNTHETIC_SHARED"}
    assert set(resolved.required_private_scopes) == {("mcp", "kept-shared")}


def test_v031_surface_pi_guardrails_intent(v02_env, monkeypatch):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    v02_env.write_global_config("""
[profiles.pi-daily]
host = "pi"
[profiles.pi-daily.pi]
guardrails = true
""")
    monkeypatch.setattr(shims, "_launch_tty", lambda fd: True)
    with pytest.raises(ConflictOrDeniedError) as error:
        _plan(v02_env, "pi", [], "pi-daily")
    assert error.value.code == "pi_guardrails_unverified"
    for args in (["--mode=rpc"], ["-p"], ["--mode=json"]):
        plan = _plan(v02_env, "pi", args, "pi-daily")
        assert "--no-extensions" not in plan.argv
        assert [(d.scope, d.action, d.reason) for d in plan.resolution.surface_decisions] == [
            ("pi.guardrails", "excluded", "terminal_ui_only"),
        ]


def test_v031_surface_pi_guardrails_atomic_replay_and_caller_aliases(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    package = v02_env.pi_agent_dir / "guardrails-package"
    brother = package / "extensions" / "ordinary.ts"
    for relative in (*GUARDRAILS_ENTRYPOINTS, "extensions/ordinary.ts"):
        file = package / relative
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text("fixture", encoding="utf-8")
    (package / "package.json").write_text(
        json.dumps(
            {
                "name": "@aliou/pi-guardrails",
                "pi": {"extensions": [*GUARDRAILS_ENTRYPOINTS, "extensions/ordinary.ts"]},
            }
        ),
        encoding="utf-8",
    )
    (v02_env.pi_agent_dir / "settings.json").write_text(
        json.dumps({"packages": [str(package)]}),
        encoding="utf-8",
    )
    bridge = v02_env.root / "bridge.ts"
    bridge.write_text("fixture", encoding="utf-8")
    plan = _plan(v02_env, "pi", ["--mode=rpc", "-e", str(bridge)])
    assert "--no-extensions" in plan.argv
    assert str(brother) in plan.argv and str(bridge) in plan.argv
    assert all(str(package / entry) not in plan.argv for entry in GUARDRAILS_ENTRYPOINTS)
    alias = v02_env.root / "alias.ts"
    alias.hardlink_to(package / GUARDRAILS_ENTRYPOINTS[1])
    symlink = v02_env.root / "alias-link.ts"
    symlink.symlink_to(package / GUARDRAILS_ENTRYPOINTS[0])
    for path in (package, alias, symlink, *(package / entry for entry in GUARDRAILS_ENTRYPOINTS)):
        with pytest.raises(ConflictOrDeniedError) as error:
            _plan(v02_env, "pi", ["--mode=rpc", "-e", str(path)])
        assert error.value.code == "unauthorized_plugin_override"

    with pytest.raises(ConflictOrDeniedError) as error:
        _plan(v02_env, "pi", ["--mode=rpc", "-e", "\ufeffnpm:@aliou/pi-guardrails"])
    assert error.value.code == "unauthorized_plugin_override"


def test_v031_surface_pi_masked_extension_suppresses_same_inode(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    extensions = v02_env.pi_agent_dir / "extensions"
    extensions.mkdir()
    original = extensions / "footer.ts"
    original.write_text("fixture", encoding="utf-8")
    alias = v02_env.root / "alias.ts"
    alias.hardlink_to(original)
    v02_env.write_global_config("""
[plugins.footer]
host = "pi"
native_ref = "ext:footer"
enabled_by_default = true
surfaces = ["terminal-tui"]
""")
    plan = _plan(v02_env, "pi", ["--mode=rpc"])
    assert "--no-extensions" in plan.argv
    assert str(original) not in plan.argv
    with pytest.raises(ConflictOrDeniedError) as error:
        _plan(v02_env, "pi", ["--mode=rpc", "-e", str(alias)])
    assert error.value.code == "unauthorized_plugin_override"


def _reused_config(
    henv, host, *, public=True, plugin=False, profile=None, precedence="caller-wins"
):
    profile = profile or f"{host}-daily"
    ordinary = henv.root / "managed"
    ordinary.mkdir(exist_ok=True)
    dedicated = henv.codex_public_home if host == "codex" else henv.root / "agy-public"
    dedicated.mkdir(exist_ok=True)
    public_key = "codex_home" if host == "codex" else "root_dir"
    public_config = f"\n[hosts.{host}.public]\n{public_key} = {json.dumps(str(dedicated))}\n"
    ref = "ordinary@fixture"
    henv.write_host_toml(
        f'''
[hosts.{host}.instances.managed]
root_dir = {json.dumps(str(ordinary))}
visibility = "public"
{public_config if public else ""}
[rules.terminal]
text = "example"
hosts = ["{host}"]
surfaces = ["terminal-tui"]
visibility = "public"
[profiles.{profile}]
host = "{host}"
instance_id = "managed"
arg_precedence = "{precedence}"
rules = ["terminal"]
{'plugins_enable = ["ordinary"]' if plugin else ""}
'''
        + (
            f'''
[plugins.ordinary]
host = "{host}"
native_ref = "{ref}"
visibility = "public"
surfaces = ["terminal-tui"]
'''
            if plugin
            else ""
        )
    )
    return profile, dedicated


@pytest.mark.parametrize(("host", "args"), [("codex", ["app-server"]), ("agy", ["acp", "--stdio"])])
def test_v031_surface_daemon_uses_dedicated_public_when_last_resource_is_filtered(
    v02_env, monkeypatch, host, args
):
    _fake_host(v02_env, host, "codex-cli 0.179.0" if host == "codex" else "agy 1.6.2")
    profile, dedicated = _reused_config(v02_env, host, plugin=host == "codex")
    monkeypatch.setattr(shims, "_launch_tty", lambda fd: False)
    plan = _plan(v02_env, host, args, profile)
    assert plan.resolution.public_only and plan.resolution.instance_remapped
    assert plan.resolution.instance.id == "public"
    assert plan.generation is None
    assert not plan.resolution.rules_enabled
    if host == "codex":
        assert plan.final_env["CODEX_HOME"] == str(dedicated)
        assert 'plugins={"ordinary@fixture"={enabled=false}}' in plan.argv
        with pytest.raises(ConflictOrDeniedError):
            _plan(
                v02_env, host, ["-c", 'plugins={"ordinary@fixture"={enabled=true}}', *args], profile
            )
    else:
        assert "--include-default-customizations=false" in plan.argv
        assert "--gemini-dir" in plan.argv and "--app-data-dir" in plan.argv
        _reused_config(v02_env, host, plugin=True)
        with pytest.raises(ConflictOrDeniedError) as error:
            _plan(v02_env, host, args, profile)
        assert error.value.code == "agy_plugin_projection_unverified"


@pytest.mark.parametrize(("host", "args"), [("codex", ["app-server"]), ("agy", ["acp"])])
def test_v031_surface_daemon_instance_selectors(v02_env, host, args):
    profile, _ = _reused_config(v02_env, host)
    with pytest.raises(ConflictOrDeniedError) as error:
        _resolution(v02_env, host, profile, args, cli_instance_id="managed")
    assert error.value.code == "reused_daemon_requires_public"
    selected = _resolution(v02_env, host, profile, args, cli_instance_id="public")
    assert selected.instance.id == "public" and not selected.instance_remapped
    profile, _ = _reused_config(v02_env, host, precedence="profile-wins")
    with pytest.raises(MissingBindingError):
        _resolution(v02_env, host, profile, args, cli_instance_id="missing")
    selected = _resolution(v02_env, host, profile, args, cli_instance_id="public")
    assert selected.instance.id == "public" and selected.instance_remapped
    profile, _ = _reused_config(v02_env, host, public=False)
    with pytest.raises(ConflictOrDeniedError, match="configured Machine public root"):
        _resolution(v02_env, host, profile, args)


def test_v031_surface_non_tty_standalone_blocks_masked_components(v02_env):
    profile, _ = _reused_config(v02_env, "codex")
    _fake_host(v02_env, "codex", "codex-cli 0.179.0")
    with pytest.raises(ConflictOrDeniedError) as error:
        _plan(v02_env, "codex", [], profile)
    assert error.value.code == "unverified_launch_surface"


def test_v031_surface_public_only_catalog_ignores_project_grants(v02_env):
    profile, _ = _reused_config(v02_env, "codex")
    init_git_repo(v02_env.root, env=v02_env.env)
    (v02_env.root / "sheba.toml").write_text(
        """
schema_version = 1
[rules.local]
path = "local.md"
surfaces = ["codex-app-server"]
""",
        encoding="utf-8",
    )
    resolved = _resolution(v02_env, "codex", profile, ["app-server"])
    config = load_config(v02_env.root, v02_env.env)
    assert config.rules["local"].surfaces == (_CODEX,)
    assert "local" not in {
        item.id for item in visible_resources(config, resolved, worktree_root=str(v02_env.root))
    }


def test_v031_surface_pi_lite_does_not_filter_enabled_resources(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    instance = v02_env.root / "preset-instance"
    instance.mkdir()
    v02_env.write_host_toml(f"""
[hosts.pi.instances.preset]
root_dir = {json.dumps(str(instance))}
visibility = "public"
[rules.terminal]
text = "example"
hosts = ["pi"]
surfaces = ["terminal-tui"]
visibility = "public"
enabled_by_default = true
""")
    with pytest.raises(ConflictOrDeniedError) as error:
        _plan(v02_env, "pi", [], "pi-lite", preset_instance="preset")
    assert error.value.code == "preset_resources"


def test_v031_surface_sync_keeps_latest_live_generation_per_selection(v02_env, monkeypatch):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    v02_env.write_global_config("""
[rules.terminal]
text = "terminal"
hosts = ["pi"]
surfaces = ["terminal-tui"]
[rules.rpc]
text = "rpc"
hosts = ["pi"]
surfaces = ["t3-rpc"]
[rules.print]
text = "print"
hosts = ["pi"]
surfaces = ["headless-print", "headless-json"]
[profiles.pi-daily]
host = "pi"
rules = ["terminal", "rpc", "print"]
""")
    monkeypatch.setattr(shims, "_launch_tty", lambda fd: True)
    monkeypatch.setattr(shims, "_handoff_launch", lambda adapter, plan, env: None)
    for args in ([], [], ["--mode=rpc"], ["-p"], ["--mode=json"]):
        shims.launch_host("pi", "pi-daily", args, v02_env.env, v02_env.root)
    state_dir = resolve_state_dir(v02_env.env)
    before = load_projection_index_readonly(state_dir)
    state._sync_projection_step(v02_env.root, v02_env.env, state_dir, HostId.PI, "pi-daily", False)
    after = load_projection_index_readonly(state_dir)
    assert len(before.generations) == 5
    assert after.generations == tuple(before.generations[i] for i in (1, 2, 4))


def test_v031_surface_locked_replan_rejects_tty_change(v02_env, monkeypatch):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    v02_env.write_global_config("""
[rules.active]
text = "same content on both launches"
hosts = ["pi"]
enabled_by_default = true
""")
    tty_states = iter((False, False, True, False))
    monkeypatch.setattr(shims, "_launch_tty", lambda fd: next(tty_states))
    with pytest.raises(ConflictOrDeniedError) as error:
        shims.launch_host("pi", None, [], v02_env.env, v02_env.root)
    assert error.value.code == "launch_inputs_changed"
    assert load_projection_index_readonly(resolve_state_dir(v02_env.env)) is None


def test_v031_surface_revocation_takes_precedence_over_pruning(v02_env, monkeypatch):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    repo = init_git_repo(v02_env.root / "repo", env=v02_env.env)
    v02_env.write_host_toml("""
[rules.private]
text = "private"
hosts = ["pi"]
visibility = "granted-projects"
surfaces = ["terminal-tui"]
[rules.public]
text = "public"
hosts = ["pi"]
visibility = "public"
surfaces = ["t3-rpc"]
[profiles.pi-daily]
host = "pi"
rules = ["private", "public"]
""")
    grant_clone(repo, v02_env.env, raw_scopes=["rule:private"])
    monkeypatch.setattr(shims, "_launch_tty", lambda fd: True)
    monkeypatch.setattr(shims, "_handoff_launch", lambda adapter, plan, env: None)
    for args in ([], ["--mode=rpc"]):
        shims.launch_host("pi", "pi-daily", args, v02_env.env, repo)
    state_dir = resolve_state_dir(v02_env.env)
    before = load_projection_index_readonly(state_dir)
    assert len(before.generations) == 2
    revoke_clone(repo, v02_env.env)
    after = load_projection_index_readonly(state_dir)
    assert after.generations == before.generations[1:]
    with pytest.raises(ConflictOrDeniedError) as error:
        shims.launch_host("pi", "pi-daily", ["--mode=rpc"], v02_env.env, repo)
    assert error.value.code == "grant_required:resource"


def test_v031_surface_sync_fences_shared_native_target_before_read(v02_env, monkeypatch):
    init_git_repo(v02_env.root, env=v02_env.env)
    v02_env.write_host_toml("""
[hosts.codex.shared_resources.user_config]
mcps = ["docs"]
[mcps.docs]
transport = "stdio"
command = "missing"
visibility = "public"
hosts = ["codex"]
surfaces = ["terminal-tui"]
enabled_by_default = true
""")

    def unexpected(*args, **kwargs):
        pytest.fail("shared native target opened before surface fence")

    monkeypatch.setattr(state, "_read_native", unexpected)
    with pytest.raises(state.NativeSyncError) as error:
        state.sync_target(v02_env.root, v02_env.env, host=HostId.CODEX, target_id="user_config")
    assert error.value.code == "surface_write_fenced"


def test_v031_surface_resource_path_alias_is_filtered(v02_env):
    rules = v02_env.root / "rules"
    rules.mkdir()
    original = rules / "screen.md"
    original.write_text("fixture", encoding="utf-8")
    alias = rules / "alias.md"
    alias.hardlink_to(original)
    v02_env.write_host_toml(f"""
[rules.screen]
path = {json.dumps(str(original))}
hosts = ["pi"]
visibility = "public"
surfaces = ["terminal-tui"]
[rules.alias]
path = {json.dumps(str(alias))}
hosts = ["pi"]
visibility = "public"
[profiles.pi-daily]
host = "pi"
rules = ["alias"]
""")
    resolved = _resolution(v02_env, "pi", "pi-daily", ["--mode=rpc"])
    assert not resolved.rules_enabled
    assert [(d.scope, d.reason) for d in resolved.surface_decisions] == [
        ("rule:alias", "surface_excluded"),
    ]


def test_v031_surface_rejects_caller_resource_alias_with_no_generation(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    rule = v02_env.root / "rule.md"
    rule.write_text("fixture", encoding="utf-8")
    alias = v02_env.root / "alias.md"
    alias.hardlink_to(rule)
    compatible = v02_env.root / "compatible.md"
    compatible.write_text("fixture", encoding="utf-8")
    v02_env.write_host_toml(f"""
[rules.screen]
path = {json.dumps(str(rule))}
hosts = ["pi"]
visibility = "public"
enabled_by_default = true
surfaces = ["terminal-tui"]
""")
    args = ["--mode=rpc", "--append-system-prompt"]
    plan = _plan(v02_env, "pi", [*args, str(compatible)])
    assert plan.generation is None
    assert str(compatible) in plan.argv
    with pytest.raises(ConflictOrDeniedError) as error:
        _plan(v02_env, "pi", [*args, str(alias)])
    assert error.value.code == "surface_suppression_unverified"


def test_v031_surface_codex_rejects_managed_policy_reintroduction(v02_env, monkeypatch):
    from sheba.hosts import codex

    _fake_host(v02_env, "codex", "codex-cli 0.179.0")
    profile, _ = _reused_config(v02_env, "codex", plugin=True)
    policy = {"plugins": {"ordinary@fixture": {"enabled": True}}}
    monkeypatch.setattr(codex, "_load_managed_policy_layers", lambda *a, **k: (policy, {}, {}, {}))
    with pytest.raises(ConflictOrDeniedError) as error:
        _plan(v02_env, "codex", ["app-server"], profile)
    assert error.value.code == "surface_suppression_unverified"


def test_pi_endpoint_lock_validates_environment_after_surface_scrub(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    origin = "https://primary.openai.azure.com"
    v02_env.env.update(
        AZURE_OPENAI_BASE_URL=f"{origin}/openai/v1",
        AZURE_OPENAI_RESOURCE_NAME="secondary",
        AZURE_OPENAI_API_KEY="synthetic-azure-key",
    )
    v02_env.write_host_toml(f"""
[providers.azure]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "AZURE_OPENAI_API_KEY"
base_url = "{origin}/openai/v1"
allowed_origins = ["{origin}"]
visibility = "public"
[mcp_env.azure-url]
env_var = "AZURE_OPENAI_BASE_URL"
visibility = "public"
[mcps.terminal]
transport = "stdio"
command = "unused"
env_ref = "azure-url"
visibility = "public"
surfaces = ["terminal-tui"]
[profiles.pi-daily]
host = "pi"
mcps = ["terminal"]
""")
    (v02_env.pi_agent_dir / "settings.json").write_text(
        '{"defaultProvider":"azure","defaultModel":"gpt-6.2-sol"}', encoding="utf-8"
    )
    assert (
        _plan(v02_env, "pi", ["--mode=rpc"]).final_env["AZURE_OPENAI_BASE_URL"].startswith(origin)
    )
    with pytest.raises(InvalidInputError) as error:
        _plan(v02_env, "pi", ["--mode=rpc"], "pi-daily")
    assert (error.value.exit_code, error.value.code) == (
        ExitCode.INVALID_INPUT_OR_SECURITY,
        "endpoint_lock_violation",
    )


@pytest.mark.parametrize("args", [["--mode=rpc"], ["--mode=json"], ["--print"]])
@pytest.mark.parametrize("index", ["index.ts", "index.js"])
def test_pi_guardrails_suppresses_entrypoint_directory_aliases(v02_env, args, index):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    package = v02_env.root / "guardrails"
    entries = [Path(entry).with_name(index) for entry in GUARDRAILS_ENTRYPOINTS]
    for entry in entries:
        file = package / entry
        file.parent.mkdir(parents=True)
        file.write_text("fixture", encoding="utf-8")
    (package / "package.json").write_text(
        json.dumps(
            {"name": "@aliou/pi-guardrails", "pi": {"extensions": [str(e) for e in entries]}}
        ),
        encoding="utf-8",
    )
    settings = v02_env.pi_agent_dir / "settings.json"
    for entry in entries:
        directory = str(package / entry.parent)
        for ref in (directory, str(package / entry)):
            with pytest.raises(ConflictOrDeniedError) as error:
                _plan(v02_env, "pi", [*args, "-e", ref])
            assert error.value.code == "unauthorized_plugin_override"
        settings.write_text(json.dumps({"extensions": [directory]}), encoding="utf-8")
        argv = _plan(v02_env, "pi", args).argv
        assert "--no-extensions" in argv
        assert directory not in argv and str(package / entry) not in argv

    settings.unlink()
    auto = v02_env.pi_agent_dir / "extensions" / "local-guardrails"
    auto.parent.mkdir()
    package.rename(auto)
    argv = _plan(v02_env, "pi", args).argv
    assert "--no-extensions" in argv
    assert all(str(auto / entry) not in argv for entry in entries)


@pytest.mark.parametrize("surface", ["codex-app-server", "terminal-tui"])
def test_codex_public_daemon_omits_plugin_identity_shared_with_private_alias(v02_env, surface):
    _fake_host(v02_env, "codex", "codex-cli 0.179.0")
    profile, dedicated = _reused_config(v02_env, "codex")
    config = v02_env.sheba_config_dir / "host.toml"
    v02_env.write_host_toml(
        config.read_text(encoding="utf-8")
        + f"""
[plugins.private-alias]
host = "codex"
native_ref = "shared@fixture"
visibility = "granted-projects"
[plugins.public-alias]
host = "codex"
native_ref = "shared@fixture"
visibility = "public"
enabled_by_default = true
surfaces = ["{surface}"]
"""
    )
    plan = _plan(v02_env, "codex", ["app-server"], profile)
    assert plan.final_env["CODEX_HOME"] == str(dedicated)
    assert not plan.resolution.plugins_enabled and not plan.resolution.plugins_disabled
    assert all("shared@fixture" not in arg for arg in plan.argv)


def test_codex_public_home_cannot_reload_last_surface_excluded_mcp(v02_env):
    _fake_host(v02_env, "codex", "codex-cli 0.179.0")
    _, dedicated = _reused_config(v02_env, "codex")
    config = v02_env.sheba_config_dir / "host.toml"
    v02_env.write_host_toml(
        config.read_text(encoding="utf-8")
        + """
[mcps.terminal]
transport = "stdio"
command = "/synthetic/mcp"
hosts = ["codex"]
visibility = "public"
enabled_by_default = true
surfaces = ["terminal-tui"]
"""
    )
    native = dedicated / "config.toml"
    native.write_text(
        '[mcp_servers.terminal]\ncommand = "/synthetic/mcp"\nenabled = true\n',
        encoding="utf-8",
    )
    with pytest.raises(ConflictOrDeniedError) as error:
        _plan(v02_env, "codex", ["app-server"])
    assert (error.value.exit_code, error.value.code) == (
        ExitCode.CONFLICT_OR_DENIED,
        "surface_suppression_unverified",
    )
    native.write_text(
        '[mcp_servers.terminal]\ncommand = "/synthetic/mcp"\nenabled = false\n',
        encoding="utf-8",
    )
    plan = _plan(v02_env, "codex", ["app-server"])
    assert plan.generation is None and plan.final_env["CODEX_HOME"] == str(dedicated)


@pytest.mark.parametrize(
    ("declaration", "native"),
    [
        ('command = "/synthetic/mcp"', 'command = "/synthetic/./mcp"'),
        ('endpoint_ref = "docs"', 'url = "HTTPS://DOCS.example.invalid:443/a/../mcp"'),
    ],
)
def test_codex_public_home_rejects_alias_of_last_surface_excluded_mcp(v02_env, declaration, native):
    _fake_host(v02_env, "codex", "codex-cli 0.179.0")
    _, dedicated = _reused_config(v02_env, "codex")
    transport = "stdio" if declaration.startswith("command") else "streamable-http"
    v02_env.write_global_config("""
[providers.docs]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://docs.example.invalid/mcp"
visibility = "public"
""")
    config = v02_env.sheba_config_dir / "host.toml"
    v02_env.write_host_toml(
        config.read_text(encoding="utf-8")
        + f"""
[mcps.terminal]
transport = "{transport}"
{declaration}
hosts = ["codex"]
visibility = "public"
enabled_by_default = true
surfaces = ["terminal-tui"]
"""
    )
    clean = _plan(v02_env, "codex", ["app-server"])
    assert not clean.resolution.mcps_enabled and clean.generation is None
    config = dedicated / "config.toml"
    config.write_text(f"[mcp_servers.alias]\n{native}\n", encoding="utf-8")
    with pytest.raises(ConflictOrDeniedError) as error:
        _plan(v02_env, "codex", ["app-server"])
    assert error.value.code == "surface_suppression_unverified"


def _same_path_rule_aliases(v02_env, host):
    path = v02_env.root / "screen.md"
    path.write_text("fixture", encoding="utf-8")
    v02_env.write_host_toml(f"""
[rules.terminal]
path = {json.dumps(str(path))}
hosts = ["{host}"]
visibility = "public"
surfaces = ["terminal-tui"]
[rules.alias]
path = {json.dumps(str(path))}
hosts = ["{host}"]
visibility = "public"
enabled_by_default = true
[rules.base]
text = "base rule for both surfaces"
hosts = ["{host}"]
visibility = "public"
enabled_by_default = true
""")


def test_codex_non_tty_blocks_surface_mask_from_unselected_rule_alias(v02_env, monkeypatch):
    _fake_host(v02_env, "codex", "codex-cli 0.179.0")
    _same_path_rule_aliases(v02_env, "codex")
    monkeypatch.setattr(shims, "_launch_tty", lambda fd: False)
    with pytest.raises(ConflictOrDeniedError) as error:
        _plan(v02_env, "codex", [])
    assert (error.value.exit_code, error.value.code) == (
        ExitCode.CONFLICT_OR_DENIED,
        "unverified_launch_surface",
    )


@pytest.mark.parametrize("layout", ["outside", "auto-files", "auto-directory"])
def test_pi_locked_replan_rejects_extension_package_member_replacement(
    v02_env, monkeypatch, layout
):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    v02_env.write_global_config("""
[rules.active]
text = "force locked replan"
hosts = ["pi"]
enabled_by_default = true
""")
    package = v02_env.root / "package"
    args = ["--mode=rpc"]
    if layout != "outside":
        package = v02_env.pi_agent_dir / "extensions" / "package"
        args.append("--no-extensions")
        v02_env.write_host_toml("""
[plugins.package]
host = "pi"
native_ref = "ext:index"
visibility = "public"
enabled_by_default = true
""")
    package.mkdir(parents=True)
    member_root = package / "members" if layout == "auto-directory" else package
    member_root.mkdir(exist_ok=True)
    member = member_root / "member.ts"
    member.write_text("first", encoding="utf-8")
    if layout != "outside":
        (package / "index.ts").write_text("index", encoding="utf-8")
        member_entry = "members" if layout == "auto-directory" else "member.ts"
        (package / "package.json").write_text(
            json.dumps({"pi": {"extensions": ["index.ts", member_entry]}}), encoding="utf-8"
        )
    args.extend(("-e", str(package)))
    original = package.stat()
    plan_launch = shims._plan_launch

    def replace_before_locked_replan(*args, **kwargs):
        if kwargs.get("previous_resolution") is not None:
            replacement = package / "replacement.ts"
            replacement.write_text("first", encoding="utf-8")
            replacement.replace(member)
            os.utime(package, ns=(original.st_atime_ns, original.st_mtime_ns))
            assert os.path.samestat(package.stat(), original)
        return plan_launch(*args, **kwargs)

    monkeypatch.setattr(shims, "_plan_launch", replace_before_locked_replan)
    monkeypatch.setattr(
        shims, "_handoff_launch", lambda *_: pytest.fail("replaced member reached handoff")
    )
    with pytest.raises(ConflictOrDeniedError) as error:
        shims.launch_host("pi", None, args, v02_env.env, v02_env.root)
    assert (error.value.exit_code, error.value.code) == (
        ExitCode.CONFLICT_OR_DENIED,
        "launch_inputs_changed",
    )
    assert load_projection_index_readonly(resolve_state_dir(v02_env.env)) is None


def test_sync_pruning_keeps_pi_rpc_selected_through_unmasked_rule_alias(v02_env, monkeypatch):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    _same_path_rule_aliases(v02_env, "pi")
    monkeypatch.setattr(shims, "_launch_tty", lambda fd: True)
    monkeypatch.setattr(shims, "_handoff_launch", lambda adapter, plan, env: None)
    for args in ([], ["--mode=rpc"]):
        shims.launch_host("pi", None, args, v02_env.env, v02_env.root)
    state_dir = resolve_state_dir(v02_env.env)
    before = load_projection_index_readonly(state_dir)
    assert [generation.entry_mode for generation in before.generations] == ["standalone", "rpc"]
    counts = state._sync_projection_step(
        v02_env.root, v02_env.env, state_dir, HostId.PI, None, False
    )
    assert counts["removed_generations"] == 0
    assert load_projection_index_readonly(state_dir).generations == before.generations


def test_sync_missing_binding_fallback_fences_shared_target_before_read(v02_env, monkeypatch):
    init_git_repo(v02_env.root, env=v02_env.env)
    v02_env.write_host_toml("""
[hosts.codex.shared_resources.user_config]
mcps = ["terminal"]
[mcps.terminal]
transport = "stdio"
command = "unused"
visibility = "public"
hosts = ["codex"]
surfaces = ["terminal-tui"]
[profiles.unrelated]
host = "codex"
default_model = "missing"
""")

    def unexpected(*args, **kwargs):
        pytest.fail("fallback opened shared native target before surface fence")

    monkeypatch.setattr(state, "_read_native", unexpected)
    with pytest.raises(state.NativeSyncError) as error:
        state.sync_target(v02_env.root, v02_env.env, host=HostId.CODEX, target_id="user_config")
    assert (error.value.exit_code, error.value.code) == (
        ExitCode.CONFLICT_OR_DENIED,
        "surface_write_fenced",
    )


@pytest.mark.parametrize("args", [["--mode=rpc"], ["--mode=json"], ["--print"]])
def test_pi_known_footer_digest_limits_renamed_copy(v02_env, args, monkeypatch):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    monkeypatch.setattr(shims, "_launch_tty", lambda fd: True)
    footer = Path(__file__).resolve().parents[1] / "src/sheba/presets/catalog/pi-footer.ts"
    extensions = v02_env.pi_agent_dir / "extensions"
    extensions.mkdir()
    alias = extensions / "unrelated-name.ts"
    alias.write_bytes(footer.read_bytes())
    tty = _plan(v02_env, "pi", ["-e", str(alias)])
    assert str(alias) in tty.argv and "--no-extensions" not in tty.argv
    plan = _plan(v02_env, "pi", args)
    assert "--no-extensions" in plan.argv and str(alias) not in plan.argv
    with pytest.raises(ConflictOrDeniedError) as error:
        _plan(v02_env, "pi", [*args, "-e", str(alias)])
    assert error.value.code == "unauthorized_plugin_override"


def _write_footer_copy(path):
    footer = Path(__file__).resolve().parents[1] / "src/sheba/presets/catalog/pi-footer.ts"
    path.write_bytes(footer.read_bytes())


@pytest.mark.parametrize("args", [["--mode", "rpc"], ["--mode", "json"], ["-p"]])
@pytest.mark.parametrize("ref_kind", ["guardrails", "footer"])
@pytest.mark.parametrize("export_args", [["--export="], ["--export=fixture.jsonl", "--export="]])
def test_pi_empty_export_retains_surface_enforcement(v02_env, args, ref_kind, export_args):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    ref = "npm:@aliou/pi-guardrails"
    if ref_kind == "footer":
        copy = v02_env.root / "alias.ts"
        _write_footer_copy(copy)
        ref = str(copy)
    with pytest.raises(ConflictOrDeniedError) as error:
        _plan(v02_env, "pi", [*export_args, *args, "-e", ref])
    assert error.value.code == "unauthorized_plugin_override"


def test_pi_rejects_export_operand_that_can_be_reparsed_as_an_option(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    with pytest.raises(InvalidInputError) as error:
        _plan(v02_env, "pi", ["--export=--print", "-e", "npm:@aliou/pi-guardrails"])
    assert error.value.code == "invalid_arguments"


@pytest.mark.parametrize("args", [["--mode=rpc"], ["--mode=json"], ["-p"]])
@pytest.mark.parametrize("key", ["extensions", "packages"])
def test_pi_settings_absolute_parent_segments_cannot_reload_guardrails(v02_env, args, key):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    package = v02_env.root / "local" / "guardrails"
    for entry in GUARDRAILS_ENTRYPOINTS:
        file = package / entry
        file.parent.mkdir(parents=True)
        file.write_text("fixture", encoding="utf-8")
    (package / "package.json").write_text(
        json.dumps({"name": "@aliou/pi-guardrails", "pi": {"extensions": GUARDRAILS_ENTRYPOINTS}}),
        encoding="utf-8",
    )
    detour = v02_env.root / "detour"
    detour.mkdir()
    alias = f"{detour}/../local/guardrails"
    (v02_env.pi_agent_dir / "settings.json").write_text(
        json.dumps({key: [alias]}), encoding="utf-8"
    )
    plan = _plan(v02_env, "pi", args)
    assert "--no-extensions" in plan.argv
    assert not any(str(package) in arg or arg == alias for arg in plan.argv)


@pytest.mark.parametrize("args", [["--mode=rpc"], ["--mode=json"], ["-p"]])
def test_pi_writable_auto_discovery_subdirectory_fails_closed(v02_env, args):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    package = v02_env.pi_agent_dir / "extensions" / "local"
    package.mkdir(parents=True)
    _write_footer_copy(package / "index.ts")
    package.chmod(0o775)
    with pytest.raises(ConflictOrDeniedError) as error:
        _plan(v02_env, "pi", args)
    assert error.value.code == "surface_suppression_unverified"


@pytest.mark.parametrize("key", ["extensions", "packages"])
@pytest.mark.parametrize("use_dotdot", [False, True], ids=["direct", "dotdot"])
@pytest.mark.parametrize("args", [["--mode=rpc"], ["--mode=json"], ["-p"]])
def test_pi_writable_settings_package_outside_extensions_fails_closed(
    v02_env, key, use_dotdot, args
):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    package = v02_env.root / "external-footer"
    package.mkdir(parents=True)
    _write_footer_copy(package / "index.ts")
    package.chmod(0o775)
    if use_dotdot:
        detour = v02_env.root / "detour"
        detour.mkdir()
        ref = f"{detour}/../external-footer"
    else:
        ref = str(package)
    (v02_env.pi_agent_dir / "settings.json").write_text(json.dumps({key: [ref]}), encoding="utf-8")
    with pytest.raises(ConflictOrDeniedError) as error:
        _plan(v02_env, "pi", args)
    assert error.value.code == "surface_suppression_unverified"


def test_pi_auto_discovery_package_io_failure_preserves_exit_six(v02_env, monkeypatch):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    package = v02_env.pi_agent_dir / "extensions" / "local"
    package.mkdir(parents=True)
    _write_footer_copy(package / "index.ts")
    verify = pi._verify_package_entry

    def fail_package_verification(path, info):
        if path == package:
            raise OSError(errno.EIO, "injected Pi package read failure")
        verify(path, info)

    monkeypatch.setattr(pi, "_verify_package_entry", fail_package_verification)
    with pytest.raises(pi.PathError) as error:
        _plan(v02_env, "pi", ["--mode=rpc"])
    assert error.value.exit_code == ExitCode.IO_OR_CORRUPT_STATE


@pytest.mark.parametrize(("host", "args"), [("codex", ["app-server"]), ("agy", ["acp"])])
def test_daemon_profile_wins_with_explicit_public_selects_dedicated_root(v02_env, host, args):
    _fake_host(v02_env, host, "codex-cli 0.179.0" if host == "codex" else "agy 1.6.2")
    profile, dedicated = _reused_config(v02_env, host, precedence="profile-wins")
    implicit = _plan(v02_env, host, args, profile)
    explicit = _plan(v02_env, host, args, profile, cli_instance_id="public")
    assert explicit.resolution.instance == implicit.resolution.instance
    assert explicit.resolution.instance.id == "public"
    assert explicit.resolution.provenance["instance"].value == "public"
    assert explicit.argv == implicit.argv and explicit.final_env == implicit.final_env
    if host == "codex":
        assert explicit.final_env["CODEX_HOME"] == str(dedicated)
    else:
        pos = explicit.argv.index("--gemini-dir")
        assert explicit.argv[pos + 1] == str(dedicated / "customizations")


@pytest.mark.parametrize(
    ("ref", "valid"), [("example@two", True), ("example@one", False), ("example", False)]
)
def test_agy_plugin_masks_keep_distinct_marketplace_qualifiers(v02_env, ref, valid):
    v02_env.write_global_config(f"""
[plugins.first]
host = "agy"
native_ref = "example@one"
surfaces = ["terminal-tui"]
[plugins.second]
host = "agy"
native_ref = "{ref}"
surfaces = ["agy-acp"]
""")
    if valid:
        config = load_config(v02_env.root, v02_env.env)
        assert config.plugins["first"].surfaces == (_TTY,)
        assert config.plugins["second"].surfaces == (_ACP,)
    else:
        with pytest.raises(InvalidInputError) as error:
            load_config(v02_env.root, v02_env.env)
        assert error.value.code == "invalid_component_surfaces"


def test_agy_acp_renders_distinct_qualified_plugin_toggles(v02_env, monkeypatch):
    fake = _fake_host(v02_env, "agy", "agy 1.6.2")
    fake.binary.write_text('#!/bin/sh\nprintf "1.6.2\\n"\n', encoding="utf-8")
    monkeypatch.setattr(agy, "_PINNED_SHA256", hashlib.sha256(fake.binary.read_bytes()).hexdigest())
    adapter = get_adapter("agy")
    capability = replace(
        adapter.capability(),
        version_resource_capabilities={
            ("1.6.2", "acp"): {ResourceKind.RULE: CapabilityState.PASSED}
        },
    )
    monkeypatch.setattr(adapter, "capability", lambda: capability)
    _reused_config(v02_env, "agy")
    v02_env.write_global_config("""
[rules.active]
text = "select isolated resource rendering"
hosts = ["agy"]
visibility = "public"
enabled_by_default = true

[plugins.first]
host = "agy"
native_ref = "example@one"
visibility = "public"
enabled_by_default = true
surfaces = ["terminal-tui"]

[plugins.second]
host = "agy"
native_ref = "example@two"
visibility = "public"
enabled_by_default = true
surfaces = ["agy-acp"]
""")
    plan = _plan(v02_env, "agy", ["acp"])
    assert plan.resources is not None
    config = next(
        output
        for output in plan.resources.native_outputs
        if output.relative_path == "native/config/config.json"
    )
    toggles = json.loads(config.content)["plugins"]
    assert toggles == {
        "example@one": {"enabled": False},
        "example@two": {"enabled": True},
        "sheba-rule-active": {"enabled": True},
    }
