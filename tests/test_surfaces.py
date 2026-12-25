"""Launch-surface policy and native handoff contracts with synthetic host roots."""

from __future__ import annotations

import errno
import json
import os
from dataclasses import replace
from itertools import product
from pathlib import Path

import pytest

from sheba import shims
from sheba.config import load_config
from sheba.hosts import get_adapter, pi
from sheba.policy import resolve_effective
from sheba.resources.projections import load_projection_index_readonly
from sheba.safeio import resolve_state_dir
from sheba.surfaces import GUARDRAILS_ENTRYPOINTS, classify_surface, parse_surfaces
from sheba.types import (
    ConflictOrDeniedError,
    ExitCode,
    HostId,
    InvalidInputError,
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


def test_v031_surface_policy_filters_authorized_rule(v02_env):
    v02_env.write_global_config("""
[rules.example]
text = "sample"
hosts = ["pi"]
enabled_by_default = true
""")
    config = load_config(v02_env.root, v02_env.env)
    rule = replace(config.rules["example"], surfaces=(_TTY,))
    parsed = get_adapter("pi").parse_args(["--mode=rpc"], str(v02_env.root))
    context = classify_surface(HostId.PI, parsed, stdin_tty=False, stdout_tty=False)
    resolution = resolve_effective(
        replace(config, rules={"example": rule}),
        effective_cwd=str(v02_env.root),
        env=v02_env.env,
        host="pi",
        surface_context=context,
    )
    assert not resolution.rules_enabled
    assert [(d.scope, d.action, d.reason) for d in resolution.surface_decisions] == [
        ("rule:example", "excluded", "surface_excluded"),
    ]
