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
