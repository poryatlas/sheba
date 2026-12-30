"""Pi Daily launch and diagnostic parity regressions."""

from __future__ import annotations

import json

import pytest

from sheba import cli, pi_guardrails, shims
from sheba.hosts import pi
from sheba.types import ConflictOrDeniedError, ExitCode
from test_pi_daily_guardrails import _fake_pi
from test_pi_daily_plan import _daily_global, _plan, _setup_locked_provider


def _install_pi(env, version="1.10.0"):
    _, launch_env = _fake_pi(env, version)
    env.env["PATH"] = launch_env["PATH"]


def _diagnose(capsys, *args, command="check"):
    assert cli.main([command, "--host", "pi", "--profile", "daily", "--json", *args]) == 0
    captured = capsys.readouterr()
    assert not captured.err
    return json.loads(captured.out)


@pytest.fixture
def daily_cli(v02_env, monkeypatch):
    monkeypatch.chdir(v02_env.root)
    monkeypatch.setattr(cli, "_environment", lambda: v02_env.env.copy())
    monkeypatch.setattr(shims, "_launch_tty", lambda _: True)
    return v02_env


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize(("loading", "tools"), [("additive", ["+grep"]), ("isolated", [])])
def test_diagnostics_gate_daily_only_enhancements_by_version(
    daily_cli, capsys, command, loading, tools
):
    _install_pi(daily_cli, "0.9.0")
    daily_cli.write_global_config(_daily_global(loading=loading, tools_add=tools))

    report = _diagnose(capsys, command=command)

    assert report["on_disk"]["projected_generations"] == []
    assert report["resources"]["effective"] == []
    assert report["readiness"]["host_binary"]["version"] == "0.9.0"
    assert "resource_projection_unverified" in report["blockers"]


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize(("version", "supported"), [("0.9.0", False), ("1.10.0", True)])
@pytest.mark.parametrize(
    "skills", [[], ["sheba-repo-navigation"]], ids=["daily-only", "with-skill"]
)
def test_daily_enhancement_previews_follow_version_gate(
    daily_cli, capsys, command, version, supported, skills
):
    _install_pi(daily_cli, version)
    daily_cli.write_global_config(
        _daily_global(
            tools_add=["+grep"],
            engineering_rules=True,
            prompt_templates=["sheba-do"],
            footer=True,
            footer_nerd_font=True,
            skills=skills,
        )
    )

    report = _diagnose(capsys, "--surface", "terminal-tui", command=command)
    launch = report["readiness"]["launch"]
    daily = launch["pi"]
    blocker = "resource_projection_unverified"
    assert [resource["id"] for resource in report["resources"]["effective"]] == skills
    assert report["blockers"].count(blocker) == (0 if supported else 1)
    if not supported:
        with pytest.raises(ConflictOrDeniedError) as exc:
            _plan(daily_cli, [], "pi-daily")
        assert exc.value.code == blocker
    assert daily["tools_add_requested"] == ["+grep"]
    assert daily["tools_add_planned"] == (["+grep"] if supported else [])
    assert daily["tools_skipped"] == ([] if supported else [{"tool": "+grep", "reason": blocker}])
    assert daily["engineering_rules"] is supported
    assert daily["prompt_templates"] == (["sheba-do"] if supported else [])
    assert daily["footer"] == {"requested": True, "planned": supported, "nerd_font": supported}
    action, reason = ("enabled", "surface_allowed") if supported else ("blocked", blocker)
    scopes = ("pi.engineering_rules", "pi.prompt:sheba-do", "pi.footer")
    for scope in scopes:
        assert {"scope": scope, "action": action, "reason": reason} in launch["components"]

    assert (
        cli.main([command, "--host", "pi", "--profile", "daily", "--surface", "terminal-tui"]) == 0
    )
    captured = capsys.readouterr()
    assert not captured.err
    assert captured.out.splitlines().count(f"Blocker {blocker}") == (0 if supported else 1)
    if supported:
        assert "tools=+grep rules=on prompts=sheba-do footer=on (nerd-font)" in captured.out
    else:
        assert "tools=none rules=off prompts=none footer=off" in captured.out
    for scope in scopes:
        assert f"Component {scope} {action} ({reason})" in captured.out


def test_daily_preview_uses_active_mcp_transport_capability(daily_cli, capsys):
    _install_pi(daily_cli)
    daily_cli.write_global_config(
        _daily_global(tools_add=["+grep"], footer=True)
        + """
[mcps.fixture]
transport = "stdio"
command = "fixture-mcp"
hosts = ["pi"]
enabled_by_default = true
surfaces = ["terminal-tui"]
"""
    )

    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(daily_cli, [], "pi-daily")
    blocker = "resource_projection_unverified"
    assert exc.value.code == blocker
    terminal = _diagnose(capsys, "--surface", "terminal-tui")
    (resource,) = terminal["resources"]["effective"]
    assert (resource["kind"], resource["host_capability"]) == ("mcp", "unverified")
    assert terminal["blockers"].count(blocker) == 1
    launch = terminal["readiness"]["launch"]
    assert {"scope": "pi.footer", "action": "blocked", "reason": blocker} in launch["components"]
    assert launch["pi"]["tools_skipped"] == [{"tool": "+grep", "reason": blocker}]

    rpc = _diagnose(capsys, "--surface", "t3-rpc")
    assert rpc["resources"]["effective"] == []
    assert blocker not in rpc["blockers"]
    assert rpc["readiness"]["launch"]["pi"]["tools_add_planned"] == ["+grep"]


@pytest.mark.parametrize("tools", [[], ["+grep"]], ids=["footer-only", "with-tools"])
def test_footer_version_gate_preserves_surface_exclusion(daily_cli, capsys, tools):
    _install_pi(daily_cli, "0.9.0")
    daily_cli.write_global_config(_daily_global(tools_add=tools, footer=True))

    terminal = _diagnose(capsys, "--surface", "terminal-tui")
    terminal_launch = terminal["readiness"]["launch"]
    assert "resource_projection_unverified" in terminal["blockers"]
    assert {
        "scope": "pi.footer",
        "action": "blocked",
        "reason": "resource_projection_unverified",
    } in terminal_launch["components"]
    assert terminal_launch["pi"]["footer"] == {
        "requested": True,
        "planned": False,
        "nerd_font": False,
    }

    rpc = _diagnose(capsys, "--surface", "t3-rpc")
    rpc_launch = rpc["readiness"]["launch"]
    assert ("resource_projection_unverified" in rpc["blockers"]) == bool(tools)
    assert {
        "scope": "pi.footer",
        "action": "excluded",
        "reason": "terminal_ui_only",
    } in rpc_launch["components"]
    assert rpc_launch["pi"]["footer"] == terminal_launch["pi"]["footer"]


@pytest.mark.parametrize(
    "skills", [[], ["sheba-repo-navigation"]], ids=["daily-only", "with-skill"]
)
def test_endpoint_lock_takes_priority_for_footer_with_failed_version_gate(
    daily_cli, capsys, skills
):
    _install_pi(daily_cli, "0.9.0")
    _setup_locked_provider(daily_cli)
    daily_cli.write_global_config(
        _daily_global(tools_add=["+grep", "+codemode"], footer=True, skills=skills)
    )

    report = _diagnose(capsys, "--model", "m1", "--surface", "terminal-tui")

    assert {"resource_projection_unverified", "endpoint_lock_violation"} <= set(report["blockers"])
    launch = report["readiness"]["launch"]
    assert {
        "scope": "pi.footer",
        "action": "blocked",
        "reason": "endpoint_lock_violation",
    } in launch["components"]
    assert launch["pi"]["footer"]["planned"] is False
    assert launch["pi"]["tools_add_planned"] == []
    assert launch["pi"]["tools_skipped"] == [
        {"tool": "+grep", "reason": "resource_projection_unverified"},
        {"tool": "+codemode", "reason": "endpoint_lock_violation"},
    ]


def test_endpoint_lock_tightening_alone_keeps_older_plan_compatible(daily_cli, capsys):
    _install_pi(daily_cli, "0.9.0")
    _setup_locked_provider(daily_cli)
    daily_cli.write_global_config(_daily_global(tools_add=[]))

    plan = _plan(daily_cli, ["--model", "m1"], "pi-daily")
    assert plan.native.pi_daily.tighten_endpoint_lock_no_ext
    assert "--no-extensions" in plan.argv
    report = _diagnose(capsys, "--model", "m1")
    assert "resource_projection_unverified" not in report["blockers"]
    assert "endpoint_lock_violation" not in report["blockers"]


def test_invalid_native_settings_keep_daily_request_intent(daily_cli, capsys):
    _install_pi(daily_cli)
    daily_cli.write_global_config(
        _daily_global(loading="isolated", tools_add=["+grep"], footer=True, guardrails=True)
    )
    (daily_cli.pi_agent_dir / "settings.json").write_text("{ broken json", encoding="utf-8")

    report = _diagnose(capsys)

    assert "native_config_unverified" in report["blockers"]
    daily = report["readiness"]["launch"]["pi"]
    assert daily["resource_loading"] == "isolated"
    assert daily["tools_add_requested"] == ["+grep"]
    assert daily["tools_add_planned"] == []
    assert daily["footer"] == {"requested": True, "planned": False, "nerd_font": False}
    assert daily["guardrails"]["requested"] is True
    assert daily["guardrails"]["planned"] is False
    assert daily["guardrails"]["materialization"] == "not_checked"
    assert daily["guardrails"]["qualification"] == "unverified"


def test_guardrails_shadow_dependencies_do_not_prompt_cache_deletion(
    daily_cli, capsys, monkeypatch
):
    _install_pi(daily_cli)
    daily_cli.write_global_config(_daily_global(guardrails=True))
    state = daily_cli.sheba_state_dir
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    (state / "node_modules").mkdir()
    monkeypatch.setattr(pi, "verify_sealed_guardrails_tree", lambda _: "verified")

    report = _diagnose(capsys)

    assert "pi_guardrails_unverified" in report["blockers"]
    assert report["readiness"]["launch"]["pi"]["guardrails"]["detail"] == "tree_invalid"
    guidance = report["next_action"]
    assert "storage location" in guidance
    assert "parent `node_modules`" in guidance
    assert "integrity" in guidance
    assert "remove" not in guidance.lower()


def test_run_preserves_missing_guardrails_source_and_recovery(daily_cli, capsys):
    _install_pi(daily_cli)
    daily_cli.write_global_config(_daily_global(guardrails=True))

    status = cli.main(["run", "pi", "--profile", "daily"])

    captured = capsys.readouterr()
    assert status == ExitCode.CONFLICT_OR_DENIED
    assert not captured.out
    assert "pi_guardrails_unverified (source_missing)" in captured.err
    assert (
        "sheba bootstrap pi --profile daily --with-guardrails --guardrails-source <DIR>"
        in captured.err
    )
    assert str(daily_cli.root) not in captured.err
    for command in ("check", "doctor"):
        assert f"sheba {command} --host pi --profile daily --surface terminal-tui" in captured.err
        report = _diagnose(capsys, "--surface", "terminal-tui", command=command)
        assert report["readiness"]["launch"]["pi"]["guardrails"]["detail"] == "source_missing"
        assert "Earlier sealed copies stay in place." in report["next_action"]


@pytest.mark.parametrize("detail", ["evidence_missing", "synthetic-private-detail"])
def test_run_keeps_other_guardrails_detail_and_messages_redacted(
    daily_cli, capsys, monkeypatch, detail
):
    private_message = "synthetic-private-message"
    private_hint = "synthetic-private-hint"
    if detail in pi_guardrails.PI_GUARDRAILS_DETAIL_ENUM:
        error = pi_guardrails.GuardrailsError(private_message, detail=detail, hint=private_hint)
    else:
        error = ConflictOrDeniedError(
            private_message, code="pi_guardrails_unverified", hint=private_hint
        )
        error.detail = detail

    def fail_launch(*args, **kwargs):
        raise error

    monkeypatch.setattr(shims, "launch_host", fail_launch)

    assert cli.main(["run", "pi", "--profile", "daily"]) == ExitCode.CONFLICT_OR_DENIED
    stderr = capsys.readouterr().err
    assert "pi_guardrails_unverified" in stderr
    assert "diagnostics" in stderr
    for private_value in (detail, private_message, private_hint):
        assert private_value not in stderr


@pytest.mark.parametrize("has_extension", [False, True])
def test_endpoint_lock_guidance_covers_model_origin_and_extensions(
    daily_cli, capsys, has_extension
):
    _install_pi(daily_cli)
    _setup_locked_provider(daily_cli)
    daily_cli.write_global_config(_daily_global(tools_add=["+codemode"] if has_extension else []))
    if not has_extension:
        model_file = daily_cli.pi_agent_dir / "models.json"
        catalog = json.loads(model_file.read_text(encoding="utf-8"))
        model = catalog["providers"]["locked"]["models"][0]
        model["baseUrl"] = "https://unapproved.example.invalid/v1"
        model_file.write_text(json.dumps(catalog), encoding="utf-8")

    report = _diagnose(capsys, "--model", "m1")

    assert "endpoint_lock_violation" in report["blockers"]
    guidance = report["next_action"]
    assert "model's actual endpoint" in guidance
    assert "`allowed_origins`" in guidance
    assert "If extensions are active" in guidance
    assert "`--no-extensions`" in guidance
