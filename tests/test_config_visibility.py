"""L0 CLI contracts for zero-config diagnostics and project scaffolding."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import tomllib
from contextlib import suppress
from pathlib import Path
from subprocess import CompletedProcess
from typing import Any
from unittest.mock import patch

import pytest

from conftest import (
    HermeticEnv,
    add_linked_worktree,
    create_canary_files,
    init_git_repo,
    make_fake_host_binary,
    run_sheba_subprocess,
)

_PI_ENTRY = "t3:sheba-pi"
_PI_ARGS = ("--host", "pi", "--entry", _PI_ENTRY)
_PI_SETTINGS = ".pi/settings.json"
_PI_DEFAULTS = {"defaultProvider": "public_default", "defaultModel": "fast-v2"}
_SESSION_ID = "synthetic-session-us1-401"
_LEDGER_CANARY = "-".join(("sk", "secret", "ledger", "6666"))
_EVIDENCE_JSON_CANARY = "-".join(("sk", "secret", "evidence", "leak", "9999"))
_EVIDENCE_KEY_CANARY = "-".join(("sk", "secret", "key", "8888"))
_EVIDENCE_REASON_CANARY = "-".join(("sk", "secret", "reason", "7777"))
_CAPABILITY_STATES = {"passed", "failed", "unmet", "unverified"}


@pytest.fixture
def repo(hermetic_env: HermeticEnv) -> Path:
    henv = hermetic_env
    git = shutil.which("git")
    assert git is not None, "Git is required for the L0 CLI tests"
    bin_dir = henv.root / "bin"
    bin_dir.mkdir()
    (bin_dir / "git").symlink_to(Path(git).resolve())
    templates = henv.root / "git-templates"
    templates.mkdir()

    # Keep the Git fixture helpers and the CLI on the same isolated environment.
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
            "PYTHONWARNINGS",
        )
    }
    henv.env.clear()
    henv.env.update(
        isolated,
        PATH=str(bin_dir),
        TMPDIR=str(henv.root),
        XDG_CACHE_HOME=str(henv.root / "xdg_cache"),
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_TEMPLATE_DIR=str(templates),
        PYTHONDONTWRITEBYTECODE="1",
        PYTHONNOUSERSITE="1",
    )
    for directory in (henv.home, henv.pi_agent_dir.parent, henv.pi_agent_dir, henv.codex_home):
        directory.chmod(0o700)
    with patch.dict(os.environ, henv.env, clear=True):
        return init_git_repo(henv.root / "repo")


@pytest.fixture
def pi_settings(repo: Path) -> Path:
    path = repo / _PI_SETTINGS
    _write_private_text(path, json.dumps(_PI_DEFAULTS, indent=2) + "\n")
    return path


def _write_private_text(path: Path, content: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o600)


def _snapshot(root: Path) -> dict[Path, tuple[int, int, int, int, bytes | Path | None]]:
    # Include directory timestamps to catch creation and removal of transient locks.
    # Ignore atime because reads, including this snapshot, may change it.
    snapshot = {}
    for path in (root, *sorted(root.rglob("*"))):
        info = path.lstat()
        content: bytes | Path | None = None
        if stat.S_ISREG(info.st_mode):
            content = path.read_bytes()
        elif stat.S_ISLNK(info.st_mode):
            content = path.readlink()
        snapshot[path] = (info.st_mode, info.st_ino, info.st_mtime_ns, info.st_ctime_ns, content)
    return snapshot


def _diagnose(
    henv: HermeticEnv, cwd: Path, *args: str, stdin_text: str | None = None
) -> CompletedProcess[str]:
    # The fixture root contains the repo, HOME, and every XDG directory.
    before = _snapshot(henv.root)
    result = run_sheba_subprocess([*args, "--json"], henv.env, cwd=cwd, stdin_text=stdin_text)
    after = _snapshot(henv.root)
    assert all(path.name != "state.lock" for path in after)
    assert after == before
    return result


def _report(result: CompletedProcess[str]) -> dict[str, Any]:
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert isinstance(report, dict)
    return report


def _assert_no_echo(result: CompletedProcess[str], *fragments: str) -> None:
    for stream in (result.stdout, result.stderr):
        views = [stream]
        with suppress(json.JSONDecodeError):
            views.append(str(json.loads(stream)))
        for fragment in fragments:
            assert all(fragment not in view for view in views)


def _next_action_argv(report: dict[str, Any]) -> list[str]:
    action = report["next_action"]
    assert isinstance(action, str) and len(action.strip().splitlines()) == 1
    assert action.count("`") in (0, 2)
    embedded = re.findall(r"`([^`]+)`", action)
    lexer = shlex.shlex(embedded[0] if embedded else action, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    argv = list(lexer)
    assert len(argv) >= 2 and Path(argv[0]).name == "sheba"
    assert not any(set(token) <= set("();<>|&") for token in argv[1:])
    return argv


def test_check_and_doctor_share_the_zero_config_report(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    canaries = create_canary_files(hermetic_env)
    state_v1 = hermetic_env.sheba_state_dir / "v1"
    assert not state_v1.exists()

    check = _diagnose(hermetic_env, repo, "check", *_PI_ARGS)
    doctor = _diagnose(hermetic_env, repo, "doctor", *_PI_ARGS)
    report = _report(check)
    assert _report(doctor) == report
    for result in (check, doctor):
        _assert_no_echo(result, *canaries.all_tokens)
    assert not state_v1.exists()

    assert type(report["schema_version"]) is int and report["schema_version"] == 1
    assert report["host"] == "pi"
    assert report["profile"] is None
    assert report["entry"] == _PI_ENTRY
    assert report["effective_cwd"] == str(repo.resolve())
    assert report["declared"] is None

    on_disk = report["on_disk"]
    assert on_disk["config_observe_status"] in _CAPABILITY_STATES
    assert on_disk["baseline_status"] == "missing"
    assert on_disk["drifted"] is False
    assert on_disk["provider"] is None and on_disk["model"] is None
    assert "source" in on_disk and isinstance(on_disk["affected_instances"], list)

    readiness = report["readiness"]
    assert readiness["host_binary"]["status"] == "missing"
    assert readiness["host_binary"]["version"] is None
    assert isinstance(readiness["provider_url_missing"], bool)
    assert isinstance(readiness["env_vars"], list)
    for item in readiness["env_vars"]:
        assert set(item) == {"name", "present"}
        assert isinstance(item["name"], str) and isinstance(item["present"], bool)
    assert readiness["native_oauth"] == "unverified"
    trust = readiness["native_trust"]
    policy = readiness["host_managed_policy"]
    assert set(trust) == {"verdict", "source"}
    assert trust["verdict"] in {"trusted", "untrusted", "unknown", "unverified"}
    assert set(policy) == {"status", "source"}
    assert policy["status"] in {"none", "enforced", "unverified"}

    shim = report["shim"]
    assert shim["name"] == "sheba-pi"
    assert shim["status"] == "missing"
    assert Path(shim["path"]).is_absolute()
    runtime = report["runtime_observed"]
    assert runtime["status"] == "unverified"
    assert runtime["evidence_received"] is False
    assert runtime["session_id"] is None and runtime["cwd"] is None
    assert runtime["provider"] is None and runtime["model"] is None
    assert runtime["evidence_source"] is None
    assert "session_bound_host_readout" in runtime["missing"]
    assert isinstance(runtime["candidate_causes"], list)
    assert isinstance(report["blockers"], list)
    _next_action_argv(report)


@pytest.mark.parametrize("has_binary", [True, False], ids=["write-capable-version", "missing"])
def test_codex_version_inspection_is_write_free(
    hermetic_env: HermeticEnv, repo: Path, has_binary: bool
) -> None:
    marker = hermetic_env.root / "codex-invoked.json"
    if has_binary:
        make_fake_host_binary(hermetic_env.root / "bin", "codex", capture_file=marker)

    result = _diagnose(hermetic_env, repo, "check", "--host", "codex")
    report = _report(result)
    assert report["host"] == "codex" and report["declared"] is None
    assert report["on_disk"]["baseline_status"] == "missing"
    binary = report["readiness"]["host_binary"]
    assert binary["status"] == ("unverified" if has_binary else "missing")
    assert binary["version"] is None
    assert not marker.exists()


def test_codex_project_trust_is_observed_separately_from_managed_policy(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    args = ("check", "--host", "codex")
    before = _report(_diagnose(hermetic_env, repo, *args))["readiness"]
    project_key = json.dumps(str(repo.resolve()), ensure_ascii=False)
    _write_private_text(
        hermetic_env.codex_home / "config.toml",
        f'[projects.{project_key}]\ntrust_level = "trusted"\n',
    )

    readiness = _report(_diagnose(hermetic_env, repo, *args))["readiness"]
    trust = readiness["native_trust"]
    policy = readiness["host_managed_policy"]
    assert set(trust) == {"verdict", "source"}
    assert trust["verdict"] == "trusted"
    assert isinstance(trust["source"], str) and trust["source"].strip()
    assert set(policy) == {"status", "source"}
    assert policy == before["host_managed_policy"]
    assert readiness["native_oauth"] == "unverified"


def test_pi_config_observation_is_independent_of_binary_readiness(
    hermetic_env: HermeticEnv, repo: Path, pi_settings: Path
) -> None:
    without_binary = _report(_diagnose(hermetic_env, repo, "check", *_PI_ARGS))
    make_fake_host_binary(
        hermetic_env.root / "bin", "pi", capture_file=hermetic_env.root / "pi-invoked.json"
    )
    with_binary = _report(_diagnose(hermetic_env, repo, "check", *_PI_ARGS))

    assert without_binary["readiness"]["host_binary"]["status"] == "missing"
    assert with_binary["readiness"]["host_binary"]["status"] == "unverified"
    on_disk = without_binary["on_disk"]
    assert on_disk == with_binary["on_disk"]
    assert on_disk["provider"] == _PI_DEFAULTS["defaultProvider"]
    assert on_disk["model"] == _PI_DEFAULTS["defaultModel"]
    assert on_disk["source"].endswith(pi_settings.relative_to(repo).as_posix())
    assert str(hermetic_env.pi_agent_dir.resolve()) in on_disk["affected_instances"]
    assert on_disk["config_observe_status"] in _CAPABILITY_STATES
    for report in (with_binary, without_binary):
        runtime = report["runtime_observed"]
        assert runtime["status"] == "unverified" and runtime["evidence_received"] is False
        assert runtime["provider"] is None and runtime["model"] is None

    evidence = _evidence(repo)
    with_readout = _report(_check_evidence(hermetic_env, repo, json.dumps(evidence)))
    assert with_readout["on_disk"] == on_disk
    assert with_readout["runtime_observed"]["status"] == "passed"
    assert with_readout["runtime_observed"]["provider"] == evidence["provider"]


def _evidence(cwd: Path) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "entry": _PI_ENTRY,
        "host": "pi",
        "cwd": str(cwd),
        "session_id": _SESSION_ID,
        "provider": "readout-provider",
        "model": "fast-v2",
        "capability_supported": True,
    }


def _check_evidence(henv: HermeticEnv, repo: Path, payload: str) -> CompletedProcess[str]:
    return _diagnose(henv, repo, "check", *_PI_ARGS, "--evidence", "-", stdin_text=payload)


@pytest.mark.parametrize(
    ("overrides", "status", "missing"),
    [
        pytest.param({}, "passed", (), id="complete"),
        pytest.param(
            {"provider": None, "model": None},
            "unverified",
            ("observed_provider", "observed_model"),
            id="dual-null-supported",
        ),
        pytest.param(
            {
                "provider": None,
                "model": None,
                "capability_supported": False,
                "unmet_reason": "unsupported_host_flag",
            },
            "unmet",
            None,
            id="dual-null-unsupported",
        ),
        pytest.param({"provider": None}, "unverified", ("observed_provider",), id="model-only"),
        pytest.param({"model": None}, "unverified", ("observed_model",), id="provider-only"),
    ],
)
def test_check_matched_evidence_priority(
    hermetic_env: HermeticEnv,
    repo: Path,
    overrides: dict[str, Any],
    status: str,
    missing: tuple[str, ...] | None,
) -> None:
    alias = hermetic_env.root / "repo-alias"
    alias.symlink_to(repo, target_is_directory=True)
    evidence = _evidence(alias) | overrides
    report = _report(_check_evidence(hermetic_env, repo, json.dumps(evidence)))

    assert report["declared"] is None
    runtime = report["runtime_observed"]
    assert runtime["evidence_received"] is True
    assert runtime["status"] == status
    assert runtime["session_id"] == _SESSION_ID
    assert runtime["cwd"] == report["effective_cwd"] == str(repo.resolve())
    assert runtime["provider"] == evidence["provider"]
    assert runtime["model"] == evidence["model"]
    if missing is not None:
        assert {"observed_provider", "observed_model"}.intersection(runtime["missing"]) == set(
            missing
        )
    if "unmet_reason" in evidence:
        assert evidence["unmet_reason"] in report["blockers"]


@pytest.mark.parametrize("dimension", ["entry", "host", "cwd"])
def test_check_rejects_evidence_from_a_different_entry_host_or_worktree(
    hermetic_env: HermeticEnv, repo: Path, dimension: str
) -> None:
    evidence = _evidence(repo)
    if dimension == "cwd":
        with patch.dict(os.environ, hermetic_env.env, clear=True):
            other_worktree = add_linked_worktree(repo, hermetic_env.root / "worktree-b")
        evidence["cwd"] = str(other_worktree.resolve())
    else:
        evidence[dimension] = {"entry": "terminal:pi", "host": "codex"}[dimension]

    report = _report(_check_evidence(hermetic_env, repo, json.dumps(evidence)))
    runtime = report["runtime_observed"]
    assert runtime["evidence_received"] is False
    assert runtime["status"] == "unverified"
    assert any("mismatch" in blocker.lower() for blocker in report["blockers"])


@pytest.mark.parametrize(
    ("input_data", "forbidden"),
    [
        pytest.param(
            f'{{"session_id": "{_EVIDENCE_JSON_CANARY}",',
            (_EVIDENCE_JSON_CANARY,),
            id="invalid-json",
        ),
        pytest.param(
            {"extra_secret": _EVIDENCE_KEY_CANARY}, (_EVIDENCE_KEY_CANARY,), id="extra-key"
        ),
        pytest.param(
            {"capability_supported": False, "unmet_reason": "native readout fixture is off"},
            ("native readout fixture is off",),
            id="free-form-unmet-reason",
        ),
        pytest.param(
            {"capability_supported": False, "unmet_reason": _EVIDENCE_REASON_CANARY},
            (_EVIDENCE_REASON_CANARY,),
            id="credential-in-unmet-reason",
        ),
        pytest.param(
            {"unmet_reason": "unsupported_host_flag"},
            ("unsupported_host_flag",),
            id="unmet-reason-with-capability-supported",
        ),
        pytest.param({"schema_version": 2}, (), id="wrong-schema-version"),
        pytest.param({"schema_version": True}, (), id="boolean-schema-version"),
        pytest.param({"session_id": ""}, (), id="empty-session-id"),
        pytest.param({"cwd": "rel/path"}, ("rel/path",), id="relative-cwd"),
        pytest.param(
            {"provider": ["raw-provider-array"]}, ("raw-provider-array",), id="wrong-type"
        ),
    ],
)
def test_check_rejects_invalid_evidence_without_echoing_input(
    hermetic_env: HermeticEnv,
    repo: Path,
    input_data: str | dict[str, Any],
    forbidden: tuple[str, ...],
) -> None:
    payload = (
        input_data if isinstance(input_data, str) else json.dumps(_evidence(repo) | input_data)
    )
    result = _check_evidence(hermetic_env, repo, payload)

    assert result.returncode == 2, result.stderr
    assert result.stdout.strip() or result.stderr.strip()
    _assert_no_echo(result, payload, _SESSION_ID, "readout-provider", *forbidden)


def _field_baselines(settings: dict[str, str]) -> dict[str, dict[str, str]]:
    return {
        f"/{name}": {
            "pointer": f"/{name}",
            "value_type": "string",
            "normalized_sha256": hashlib.sha256(
                json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
                    "utf-8"
                )
            ).hexdigest(),
        }
        for name, value in settings.items()
    }


def _ledger_target(repo: Path, settings_path: Path) -> dict[str, Any]:
    worktree_root = str(repo.resolve())
    git_dir = str((repo / ".git").resolve())
    target_key = hashlib.sha256(
        json.dumps([worktree_root, git_dir, _PI_SETTINGS], separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    info = settings_path.stat()
    return {
        "target_key": target_key,
        "worktree_root": worktree_root,
        "git_dir": git_dir,
        "relative_path": _PI_SETTINGS,
        "target_dev": info.st_dev,
        "target_ino": info.st_ino,
        "fields": _field_baselines(_PI_DEFAULTS),
        "pending": None,
    }


def _pending_intent(settings_path: Path, target_key: str) -> dict[str, Any]:
    txid = "0123456789abcdef"
    temp_name = f".sheba-tmp-{target_key[:8]}-{txid}"
    staged_path = settings_path.with_name(temp_name)
    next_settings = _PI_DEFAULTS | {"defaultModel": "fast-v3"}
    _write_private_text(staged_path, json.dumps(next_settings, indent=2) + "\n")
    parent = settings_path.parent.stat()
    pre = settings_path.stat()
    staged = staged_path.stat()
    return {
        "txid": txid,
        "parent_dev": parent.st_dev,
        "parent_ino": parent.st_ino,
        "pre_exists": True,
        "pre_dev": pre.st_dev,
        "pre_ino": pre.st_ino,
        "pre_digest": hashlib.sha256(settings_path.read_bytes()).hexdigest(),
        "expected_digest": hashlib.sha256(staged_path.read_bytes()).hexdigest(),
        "staged_dev": staged.st_dev,
        "staged_ino": staged.st_ino,
        "temp_name": temp_name,
        "next_fields": _field_baselines(next_settings),
    }


def _ledger_json(target: dict[str, Any]) -> str:
    return json.dumps({"schema_version": 1, "targets": {target["target_key"]: target}})


def _write_ledger(henv: HermeticEnv, content: str) -> None:
    henv.sheba_state_dir.mkdir(mode=0o700)
    _write_private_text(henv.sheba_state_dir / "v1" / "ledger.json", content)


@pytest.mark.parametrize("baseline_status", ["matched", "drifted", "pending"])
def test_diagnostics_observe_a_preexisting_ledger_read_only(
    hermetic_env: HermeticEnv, repo: Path, pi_settings: Path, baseline_status: str
) -> None:
    target = _ledger_target(repo, pi_settings)
    if baseline_status == "drifted":
        target["fields"].update(_field_baselines({"defaultModel": "fast-v1"}))
    elif baseline_status == "pending":
        target["pending"] = _pending_intent(pi_settings, target["target_key"])
    _write_ledger(hermetic_env, _ledger_json(target))

    check = _diagnose(hermetic_env, repo, "check", *_PI_ARGS)
    doctor = _diagnose(hermetic_env, repo, "doctor", *_PI_ARGS)
    report = _report(check)
    assert _report(doctor) == report
    assert report["on_disk"]["baseline_status"] == baseline_status
    assert report["on_disk"]["drifted"] is (baseline_status == "drifted")
    if baseline_status == "pending":
        assert any("pending" in blocker.lower() for blocker in report["blockers"])
        assert _next_action_argv(report)[1] == "recover"


@pytest.mark.parametrize("malformed", [True, False], ids=["invalid-json", "invalid-field-digest"])
def test_check_rejects_corrupt_ledger_without_writes_or_echo(
    hermetic_env: HermeticEnv, repo: Path, pi_settings: Path, malformed: bool
) -> None:
    if malformed:
        content = f'{{"schema_version": 1, "targets": "{_LEDGER_CANARY}",'
    else:
        target = _ledger_target(repo, pi_settings)
        target["fields"]["/defaultModel"]["normalized_sha256"] = _LEDGER_CANARY
        content = _ledger_json(target)
    _write_ledger(hermetic_env, content)

    result = _diagnose(hermetic_env, repo, "check", *_PI_ARGS)
    assert result.returncode == 6, result.stderr
    assert result.stdout.strip() or result.stderr.strip()
    _assert_no_echo(result, content, _LEDGER_CANARY)


def test_init_creates_only_project_toml_then_preserves_custom_bytes(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    root = hermetic_env.root
    project = repo / "sheba.toml"
    args = ["init", "--cwd", str(repo), "--json"]
    before = _snapshot(root)

    result = run_sheba_subprocess(args, hermetic_env.env, cwd=root)
    assert _report(result)["status"] == "created"
    after = _snapshot(root)
    assert after.keys() - before.keys() == {project}
    assert project.is_file() and not project.is_symlink()
    config = tomllib.loads(project.read_text(encoding="utf-8"))
    assert config == {"schema_version": 1}
    assert type(config["schema_version"]) is int
    # Creating the file changes the repo directory's timestamps.
    del before[repo], after[repo], after[project]
    assert after == before

    customized = b'# Local defaults\r\nschema_version = 1\ndefault_host = "codex"\r\n# Keep me\n'
    project.write_bytes(customized)
    before = _snapshot(root)
    result = run_sheba_subprocess(args, hermetic_env.env, cwd=root)
    assert _report(result)["status"] == "preserved"
    assert project.read_bytes() == customized
    assert _snapshot(root) == before
