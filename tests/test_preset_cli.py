"""Public preset syntax and rendering through the normal CLI entry point."""

from __future__ import annotations

import io
import json
import sys
from types import ModuleType

import pytest

from sheba import cli, shims
from sheba.types import MissingBindingError


@pytest.fixture
def preset_service(monkeypatch, v02_env):
    service = ModuleType("sheba.presets.service")
    calls = []
    result = {"schema_version": 1, "status": "preview", "preset": {}, "blockers": []}

    def run(args, cwd, env, confirm):
        calls.append((args, cwd))
        assert env == v02_env.env
        assert confirm("Approve fixture change?") is False
        return result, 0

    service.run_preset = run
    monkeypatch.setitem(sys.modules, service.__name__, service)
    monkeypatch.setattr(cli, "_environment", lambda: v02_env.env)
    monkeypatch.chdir(v02_env.root)
    return service, calls


@pytest.mark.parametrize(
    "argv",
    [
        ["preset"],
        ["preset", "apply"],
        ["preset", "apply", "PI/LITE"],
        ["preset", "apply", "pi-lite", "--revi", "1"],
        ["preset", "apply", "pi-lite", "--instance"],
        ["preset", "apply", "pi-lite", "--revision", "1", "--revision=1"],
        ["preset", "apply", "pi-lite", "--dry-run", "--dry-run"],
        ["preset", "apply", "pi-lite", "--review-model", "reviewer"],
        ["preset", "apply", "pi-lite", "--approval", "manual", "--review-model", "reviewer"],
        ["preset", "apply", "pi-lite", "--dry-run", "--accept-plan", "a" * 64],
        ["preset", "apply", "pi-lite", "--accept-plan", "bad-digest"],
        ["preset", "remove", "pi-lite", "--cwd", "."],
        ["preset", "recover", "pi-lite", "--revision", "1"],
        ["check", "--preset", "pi-lite", "--host", "pi"],
        ["doctor", "--preset", "pi-lite", "--profile", "personal"],
        ["check", "--preset", "pi-lite", "--model", "model"],
        ["doctor", "--preset", "pi-lite", "--cwd", ".", "-C", "."],
        ["check", "--preset", "pi-lite", "--preset=dsh-lite"],
        ["check", "--preset", "pi-lite", "--json"],
    ],
)
def test_malformed_preset_syntax(argv, preset_service, capsys):
    _, calls = preset_service
    assert cli.main([*argv, "--json"]) == 2
    output = capsys.readouterr()
    assert not output.out
    assert json.loads(output.err) == {
        "error": {"code": "invalid_arguments", "message": "invalid command line arguments"}
    }
    assert not calls


@pytest.mark.parametrize("operation", ["apply", "remove", "recover"])
def test_mutation_dispatches_with_automation_arguments(operation, preset_service, v02_env, capsys):
    _, calls = preset_service
    trailing = ["--accept-plan", "a" * 64, "--json"]
    if operation == "apply":
        trailing += ["--revision=1", "--instance", "personal", "--source", "source"]
    assert cli.main(["preset", operation, "pi-lite", *trailing]) == 0
    output = capsys.readouterr()
    assert not output.err
    assert json.loads(output.out)["status"] == "preview"
    [(args, cwd)] = calls
    assert (args.operation, args.name, args.accept_plan) == (operation, "pi-lite", "a" * 64)
    assert cwd == str(v02_env.root)
    if operation == "apply":
        assert (args.revision, args.instance, args.source) == ("1", "personal", "source")


@pytest.mark.parametrize(
    ("status", "can_apply", "exit_code"),
    [("preview", False, 0), ("unchanged", True, 0), ("blocked", False, 4)],
)
def test_mutation_preserves_report_status_and_exit(
    status, can_apply, exit_code, preset_service, capsys
):
    service, _ = preset_service
    report = {
        "schema_version": 1,
        "operation": "apply",
        "name": "dsh-lite",
        "status": status,
        "can_apply": can_apply,
        "plan_digest": None,
        "preset": {"id": "dsh-lite", "path": None, "launch": "blocked"},
        "changes": [],
        "blockers": [] if can_apply else ["dsh_release_unverified"],
        "next_action": "Verify the DSH release." if not can_apply else None,
    }
    service.run_preset = lambda *_: (report, exit_code)
    assert cli.main(["preset", "apply", "dsh-lite", "--dry-run", "--json"]) == exit_code
    output = capsys.readouterr()
    assert not output.err
    assert json.loads(output.out) == report


def test_missing_input_keeps_semantic_error_envelope(preset_service, capsys):
    service, _ = preset_service

    def unavailable(*_):
        raise MissingBindingError("preset source is missing", code="missing_preset_source")

    service.run_preset = unavailable
    assert cli.main(["preset", "apply", "pi-lite", "--json"]) == 3
    output = capsys.readouterr()
    assert not output.out
    assert json.loads(output.err)["error"]["code"] == "missing_preset_source"


def test_text_preview_shows_local_paths_components_and_warnings(preset_service, capsys):
    service, _ = preset_service
    service.run_preset = lambda *_: (
        {
            "operation": "apply",
            "name": "pi-lite",
            "status": "preview",
            "preset": {
                "revision": "1",
                "instance": "personal",
                "path": "/fixture/bin/pi-lite",
                "launcher": "absent",
                "login": "Sign in separately for this instance.",
                "discovery": "Automatic package discovery disabled.",
                "path_precedence": "Another launcher wins on PATH.",
                "components": [{"role": "display", "version": "1.0.0", "bytes": 4096}],
            },
            "blockers": ["grant_required"],
            "next_action": "Verify the grant.",
        },
        0,
    )
    assert cli.main(["preset", "apply", "pi-lite", "--dry-run"]) == 0
    output = capsys.readouterr()
    assert not output.err
    for text in (
        "Proposed launcher /fixture/bin/pi-lite",
        "Sign in separately for this instance.",
        "Automatic package discovery disabled.",
        "Another launcher wins on PATH.",
        "Component display 1.0.0 4096 bytes",
        "Blocker grant_required",
        "Verify the grant.",
    ):
        assert text in output.out


class _Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


@pytest.mark.parametrize(
    ("answer", "flags", "interactive", "accepted"),
    [
        ("yes\n", [], True, True),
        ("n\n", [], True, False),
        ("", [], True, False),
        ("yes", [], True, False),
        ("yes\n", [], False, False),
        ("yes\n", ["--json"], False, False),
        ("yes\n", ["--dry-run"], False, False),
        ("yes\n", ["--accept-plan", "a" * 64], False, False),
    ],
)
def test_confirmation_requires_text_tty_and_explicit_consent(
    answer, flags, interactive, accepted, preset_service, monkeypatch
):
    service, _ = preset_service
    stdin = io.StringIO(answer) if answer and not flags and not interactive else _Terminal(answer)
    stdout, stderr = _Terminal(), _Terminal()
    monkeypatch.setattr(sys, "stdin", stdin)
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.setattr(sys, "stderr", stderr)

    def run(args, cwd, env, confirm):
        assert confirm("Approve fixture change?") is accepted
        return {"operation": args.operation, "name": args.name, "status": "unchanged"}, 0

    service.run_preset = run
    assert cli.main(["preset", "apply", "pi-lite", *flags]) == 0
    assert ("Approve fixture change?" in stderr.getvalue()) is interactive
    assert "Approve fixture change?" not in stdout.getvalue()
    if not interactive:
        assert stdin.tell() == 0


@pytest.mark.parametrize("command", ["check", "doctor"])
def test_dsh_diagnostics_preserve_blocked_host_and_v1_evidence(
    command, preset_service, v02_env, monkeypatch, capsys
):
    service, _ = preset_service
    report = {
        "schema_version": 1,
        "host": "dsh",
        "profile": None,
        "declared": {"provider": "coding", "model": "dsh-fixture"},
        "resources": {"catalog": [], "effective": [], "effective_footprint": {}},
        "on_disk": {"drifted": True},
        "preset": {
            "id": "dsh-lite",
            "provider": "coding",
            "model": "dsh-fixture",
            "launch": "blocked",
            "reviewer": {"requested": None, "observed": None, "status": "unverified"},
        },
        "shim": {"name": "dsh-lite", "status": "missing"},
        "blockers": ["dsh_release_unverified"],
        "next_action": "Verify the DSH release.",
    }
    service.run_preset = lambda *_: (report, 0)
    evidence = {
        "schema_version": 1,
        "entry": "fixture-label",
        "host": "dsh",
        "session_id": "coding-session",
        "cwd": str(v02_env.root),
        "provider": "coding",
        "model": "different-model",
    }
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(evidence)))
    assert (
        cli.main(
            [
                command,
                "--preset",
                "dsh-lite",
                "--entry",
                "fixture-label",
                "--evidence",
                "-",
                "--json",
            ]
        )
        == 0
    )
    output = capsys.readouterr()
    assert not output.err
    result = json.loads(output.out)
    assert result["entry"] == "fixture-label"
    assert result["effective_cwd"] == str(v02_env.root)
    assert result["host"] == "dsh"
    assert result["on_disk"]["drifted"] is True
    assert result["runtime_observed"]["status"] == "failed"
    assert result["preset"]["reviewer"]["observed"] is None
    assert result["blockers"] == ["dsh_release_unverified", "runtime_mismatch"]


def test_private_launch_prefix_preserves_full_native_arguments(preset_service, monkeypatch, capsys):
    received = []
    monkeypatch.setattr(shims, "launch_preset", lambda *args: received.append(args), raising=False)
    installation = "f" * 32
    host_args = ["--", "--json", "x y", "--installation-id", "literal"]
    assert (
        cli.main(
            [
                "_preset-launch",
                "--name",
                "pi-lite",
                "--installation-id",
                installation,
                "--",
                *host_args,
            ]
        )
        == 0
    )
    assert received[0][:3] == ("pi-lite", installation, host_args)
    assert (
        cli.main(
            [
                "_preset-launch",
                "--installation-id",
                installation,
                "--name",
                "pi-lite",
                "--",
                "--json",
            ]
        )
        == 2
    )
    assert len(received) == 1
    output = capsys.readouterr()
    assert not output.out and output.err == "sheba: invalid command line arguments\n"


@pytest.mark.parametrize("entry", ["standalone", "app-server"])
def test_codex_guidance_separates_terminal_commands_and_resume(entry, v02_env, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_environment", lambda: v02_env.env)
    monkeypatch.chdir(v02_env.root)
    args = ["check", "--host", "codex", "--entry", entry]
    assert cli.main(args) == 0
    plain = capsys.readouterr().out
    assert ("Native Codex terminal" in plain) == (entry == "standalone")
    assert "new task" in plain and "resend" in plain
    assert cli.main([*args, "--json"]) == 0
    structured = json.loads(capsys.readouterr().out)
    assert structured["schema_version"] == 1 and structured["next_action"] in plain


@pytest.mark.parametrize("cmd", ["check", "doctor"])
@pytest.mark.parametrize(
    "entry",
    ["tok-fixture", "key-fixture", "sq0fixture", "pi-tok-fixture", "t3:pi-key-fixture"],
)
def test_preset_diagnostics_redact_credential_shaped_entry(
    cmd, entry, v02_env, monkeypatch, capsys
):
    monkeypatch.setattr(cli, "_environment", lambda: v02_env.env)
    monkeypatch.chdir(v02_env.root)
    args = [cmd, "--preset", "pi-lite", "--entry", entry]

    assert cli.main([*args, "--json"]) == 0
    raw_json = capsys.readouterr()
    assert not raw_json.err
    assert entry not in raw_json.out
    assert json.loads(raw_json.out)["entry"] == "<redacted>"

    assert cli.main(args) == 0
    plain = capsys.readouterr()
    assert not plain.err
    assert entry not in plain.out
    assert "'<redacted>'" in plain.out
