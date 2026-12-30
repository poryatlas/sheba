"""L0 CLI contracts for zero-config diagnostics and project scaffolding."""

from __future__ import annotations

import errno
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import stat
import struct
import sys
import tomllib
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import replace
from datetime import time
from pathlib import Path
from subprocess import DEVNULL, PIPE, CompletedProcess, run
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
    synthetic_passwd_home,
)

_PI_ENTRY = "t3:sheba-pi"
_PI_ARGS = ("--host", "pi", "--entry", _PI_ENTRY)
_TERMINAL_EVIDENCE_ARGS = ("check", "--host", "pi", "--entry", "terminal", "--evidence", "-")
_PI_SETTINGS = ".pi/settings.json"
_PI_DEFAULTS = {"defaultProvider": "public_default", "defaultModel": "fast-v2"}
_PI_ALPHA_DEFAULT = {"defaultProvider": "alpha", "defaultModel": "alpha-model"}
_PI_ALPHA_SCOPE = {"enabledModels": ["alpha/alpha-model"]}
_PI_ALPHA_GLOB_SCOPE = {"enabledModels": ["alpha/*"]}
_PI_OBSOLETE_SCOPE = {"enabledModels": ["gone/missing"]}
_SESSION_ID = "synthetic-session-us1-401"
_LEDGER_CANARY = "-".join(("sk", "secret", "ledger", "6666"))
_EVIDENCE_JSON_CANARY = "-".join(("sk", "secret", "evidence", "leak", "9999"))
_EVIDENCE_KEY_CANARY = "-".join(("sk", "secret", "key", "8888"))
_EVIDENCE_REASON_CANARY = "-".join(("sk", "secret", "reason", "7777"))
_CAPABILITY_STATES = {"passed", "failed", "unmet", "unverified"}
_ASCII_LOCALE = {"LC_ALL": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"}
_LOCALE_ENVS = [
    pytest.param({"LC_ALL": "C.UTF-8"}, id="utf8"),
    pytest.param(_ASCII_LOCALE, id="ascii"),
]


def test_phase2_host_ids_and_project_selections_cover_four_hosts() -> None:
    from sheba.config import _parse_project
    from sheba.types import HostId

    hosts = ("pi", "codex", "dsh", "agy")
    assert tuple(HostId) == hosts
    project = _parse_project(
        {"schema_version": 1, "hosts": {host: {"default_model": host} for host in hosts}}
    )
    assert {host.value: entry.default_model for host, entry in project.hosts.items()} == dict(
        zip(hosts, hosts, strict=True)
    )


@pytest.mark.parametrize("host", ["pi", "codex", "dsh", "agy"])
def test_phase2_stdin_evidence_accepts_each_host(
    hermetic_env: HermeticEnv, repo: Path, host: str
) -> None:
    # The evidence host and checked host can differ. A mismatch is a diagnostic, not a parse error.
    evidence = _evidence(repo) | {"host": host}
    _assert_exit(_check_evidence(hermetic_env, repo, json.dumps(evidence)), 0)


@pytest.mark.parametrize("host", ["unknown", ["codex"], None])
def test_phase2_stdin_evidence_rejects_unknown_host(
    hermetic_env: HermeticEnv, repo: Path, host: object
) -> None:
    _assert_exit(
        _check_evidence(hermetic_env, repo, json.dumps(_evidence(repo) | {"host": host})), 2
    )


@pytest.mark.parametrize("host", ["pi", "codex"])
def test_phase2_check_denies_projected_ambient_root_before_native_reads(
    hermetic_env: HermeticEnv, repo: Path, host: str
) -> None:
    henv = hermetic_env
    ambient_var = {"pi": "PI_CODING_AGENT_DIR", "codex": "CODEX_HOME"}[host]
    real_root = henv.root / "cross-state" / "projected" / "w-0123456789abcdef" / "native"
    real_root.mkdir(parents=True)
    ambient = henv.root / "alias"
    ambient.symlink_to(real_root, target_is_directory=True)
    result = run_sheba_subprocess(
        ["check", "--host", host, "--json"], cwd=repo, env=henv.env | {ambient_var: str(ambient)}
    )
    _assert_exit(result, 4)
    assert "projected_root_reuse_denied" in result.stderr
    assert result.stdout == ""


def test_phase2_host_resource_evidence_round_trips_closed_fields() -> None:
    from sheba import types as t
    from sheba.hosts import base

    evidence = t.HostResourceEvidence(
        host=t.HostId.AGY,
        version="1.6.2",
        binary_sha256="a" * 64,
        entry_mode="acp",
        resource_kind=t.ResourceKind.MCP,
        mcp_transport=t.McpTransport.STDIO,
        projected=t.CapabilityState.PASSED,
        enumerated=t.CapabilityState.PASSED,
        selected=t.CapabilityState.PASSED,
        execution_status=t.ExecutionStatus.PASS,
        capability_state=t.CapabilityState.PASSED,
        unmet_reason=None,
        evidence_notes="Fixture marker observed",
    )
    assert base.validate_host_resource_evidence(evidence) is evidence
    payload = base.serialize_host_resource_evidence(evidence)
    assert payload == {
        "host": "agy",
        "version": "1.6.2",
        "binary_sha256": "a" * 64,
        "entry_mode": "acp",
        "resource_kind": "mcp",
        "mcp_transport": "stdio",
        "projected": "passed",
        "enumerated": "passed",
        "selected": "passed",
        "execution_status": "PASS",
        "capability_state": "passed",
        "unmet_reason": None,
        "evidence_notes": "Fixture marker observed",
    }
    for changes in (
        {"host": t.HostId.DSH},
        {"entry_mode": "app-server"},
        {"binary_sha256": "invalid"},
        {"resource_kind": t.ResourceKind.SKILL},
        {"unmet_reason": "missing_resource_surface"},
        {"mcp_transport": None},
        {"execution_status": t.ExecutionStatus.BLOCKED},
        {"selected": t.CapabilityState.UNVERIFIED},
        {"evidence_notes": _EVIDENCE_JSON_CANARY},
    ):
        with pytest.raises(t.InvalidInputError) as exc:
            base.serialize_host_resource_evidence(replace(evidence, **changes))
        assert exc.value.code == "invalid_host_resource_evidence"
        assert _EVIDENCE_JSON_CANARY not in str(exc.value)

    blocked = replace(
        evidence,
        version=None,
        binary_sha256=None,
        projected=t.CapabilityState.UNVERIFIED,
        enumerated=t.CapabilityState.UNVERIFIED,
        selected=t.CapabilityState.UNVERIFIED,
        execution_status=t.ExecutionStatus.BLOCKED,
        capability_state=t.CapabilityState.UNVERIFIED,
    )
    assert base.validate_host_resource_evidence(blocked) is blocked
    unmet = replace(
        blocked,
        host=t.HostId.DSH,
        entry_mode="standalone",
        version="0.2.0",
        binary_sha256="b" * 64,
        mcp_transport=None,
        execution_status=t.ExecutionStatus.PASS,
        capability_state=t.CapabilityState.UNMET,
        unmet_reason="missing_resource_surface",
    )
    assert (
        base.serialize_host_resource_evidence(unmet)["unmet_reason"] == "missing_resource_surface"
    )


@pytest.mark.parametrize(
    ("stdio", "http", "expected"),
    [
        ("failed", "passed", "failed"),
        ("unverified", "passed", "passed"),
        ("passed", "unmet", "passed"),
        ("unmet", "unmet", "unmet"),
        ("unmet", "unverified", "unverified"),
    ],
)
def test_phase2_mcp_kind_derives_from_exact_transport_caps(
    stdio: str, http: str, expected: str
) -> None:
    from sheba import types as t
    from sheba.hosts.base import validate_host_adapter_capability

    key = ("0.179.0", "standalone")
    cap = validate_host_adapter_capability(
        t.HostAdapterCapability(
            t.HostId.CODEX,
            key[0],
            {},
            version_mcp_transport_capabilities={
                (*key, t.McpTransport.STDIO): t.CapabilityState(stdio),
                (*key, t.McpTransport.STREAMABLE_HTTP): t.CapabilityState(http),
            },
        )
    )
    assert cap.accepted_launch_versions == (key[0],)
    assert cap.resource_capabilities[t.ResourceKind.MCP] == expected
    assert cap.version_resource_capabilities[key][t.ResourceKind.MCP] == expected
    assert cap.resource_state(*key, t.ResourceKind.MCP) == expected
    assert cap.mcp_transport_state(*key, t.McpTransport.STDIO) == stdio
    assert cap.resource_state(key[0], "app-server", t.ResourceKind.MCP) == "unverified"
    assert cap.mcp_transport_state("0.172.0", key[1], t.McpTransport.STDIO) == "unverified"
    assert cap.discovery_tree_read_only.get(key, False) is False


def test_phase2_fixture_codex_capabilities_activate_for_test_version_only() -> None:
    from conftest import make_fixture_codex_adapter
    from sheba import types as t

    version = "0.175.99"
    cap = make_fixture_codex_adapter(version, entry_mode="app-server", read_only=True).capability()
    assert cap.resource_state(version, "app-server", t.ResourceKind.SKILL) == "passed"
    assert cap.mcp_transport_state(version, "app-server", t.McpTransport.STDIO) == "passed"
    assert cap.discovery_tree_read_only[(version, "app-server")] is True
    assert cap.resource_state(version, "standalone", t.ResourceKind.SKILL) == "unverified"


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
def pi_settings(repo: Path, hermetic_env: HermeticEnv) -> Path:
    path = repo / _PI_SETTINGS
    _write_private_text(path, json.dumps(_PI_DEFAULTS, indent=2) + "\n")
    _write_private_text(
        hermetic_env.pi_agent_dir / "trust.json", json.dumps({str(repo.resolve()): True})
    )
    return path


def _write_private_text(path: Path, content: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o600)


def _snapshot(
    root: Path, *, unreadable: Path | None = None
) -> dict[Path, tuple[int, int, int, int, bytes | Path | None]]:
    # Include directory timestamps to catch creation and removal of transient locks.
    # Ignore atime because reads, including this snapshot, may change it.
    snapshot = {}
    for path in (root, *sorted(root.rglob("*"))):
        info = path.lstat()
        content: bytes | Path | None = None
        if stat.S_ISREG(info.st_mode) and path != unreadable:
            content = path.read_bytes()
        elif stat.S_ISLNK(info.st_mode):
            content = path.readlink()
        snapshot[path] = (info.st_mode, info.st_ino, info.st_mtime_ns, info.st_ctime_ns, content)
    return snapshot


@contextmanager
def _inject_file_eio(operation: str, target: Path) -> Iterator[None]:
    injected = False

    def fail_once() -> None:
        nonlocal injected
        if not injected:
            injected = True
            raise OSError(errno.EIO, f"injected {operation} failure")

    if operation == "read":
        target_info = target.stat()
        read = os.read

        def read_with_fault(fd: int, size: int) -> bytes:
            if os.path.samestat(os.fstat(fd), target_info):
                fail_once()
            return read(fd, size)

        patch_io = patch.object(os, "read", side_effect=read_with_fault)
    elif operation in ("stat", "lstat", "path_lstat", "readlink"):
        path_owner = Path if operation == "path_lstat" else os
        path_operation = "lstat" if operation == "path_lstat" else operation
        path_call = getattr(path_owner, path_operation)

        def path_call_with_fault(path, **kwargs):
            if kwargs.get("dir_fd") is None and path in (target, str(target)):
                fail_once()
            return path_call(path, **kwargs)

        patch_io = patch.object(path_owner, path_operation, path_call_with_fault)
    elif operation == "access":
        from ctypes import set_errno

        from sheba import _safe_path

        target_bytes = os.fsencode(target)

        def access_with_fault(path: bytes, mode: int) -> int:
            nonlocal injected
            if path == target_bytes and mode == os.X_OK:
                injected = True
                set_errno(errno.EIO)
                return -1
            return 0 if os.access(path, mode) else -1

        patch_io = patch.object(_safe_path, "_load_libc_access", return_value=access_with_fault)
    elif operation == "realpath":
        realpath = os.path.realpath

        def realpath_with_fault(path, *, strict=False):
            if strict and os.path.abspath(path) == str(target):
                fail_once()
            return realpath(path, strict=strict)

        patch_io = patch.object(os.path, "realpath", side_effect=realpath_with_fault)
    else:
        raise ValueError(f"unknown filesystem operation {operation!r}")

    with patch_io:
        yield
    assert injected, f"expected {operation} on {target}"


def _diagnose(
    henv: HermeticEnv,
    cwd: Path,
    *args: str,
    stdin_text: str | None = None,
    unreadable: Path | None = None,
) -> CompletedProcess[str]:
    # The fixture root contains the repo, HOME, and every XDG directory.
    before = _snapshot(henv.root, unreadable=unreadable)
    result = run_sheba_subprocess([*args, "--json"], henv.env, cwd=cwd, stdin_text=stdin_text)
    after = _snapshot(henv.root, unreadable=unreadable)
    assert after == before
    return result


def _diagnose_with_closed_name(
    henv: HermeticEnv,
    cwd: Path,
    capsys: pytest.CaptureFixture[str],
    *args: str,
    closed_name: str,
) -> dict[str, Any]:
    from sheba.cli import main

    descriptor_open = os.open
    file_open = io.open

    def assert_open_allowed(path):
        # The forbidden name is also visible in descriptor-relative component opens.
        candidate = Path(os.fsdecode(path))
        assert closed_name not in candidate.parts, f"unexpected open of {candidate}"

    def guarded_descriptor_open(path, *open_args, **open_kwargs):
        assert_open_allowed(path)
        return descriptor_open(path, *open_args, **open_kwargs)

    def guarded_file_open(file, *open_args, **open_kwargs):
        if not isinstance(file, int):
            assert_open_allowed(file)
        return file_open(file, *open_args, **open_kwargs)

    with (
        patch.dict(os.environ, henv.env, clear=True),
        patch.object(os, "open", side_effect=guarded_descriptor_open),
        patch.object(io, "open", side_effect=guarded_file_open),
        patch("builtins.open", side_effect=guarded_file_open),
    ):
        status = main([*args, "--cwd", str(cwd), "--json"])
    output = capsys.readouterr()
    assert status == 0, output.err
    return json.loads(output.out)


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


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("selector", ["--profile", "--model"])
def test_diagnostics_require_explicit_bindings_without_config(
    hermetic_env: HermeticEnv, repo: Path, command: str, selector: str
) -> None:
    _assert_exit(_diagnose(hermetic_env, repo, command, selector, "missing"), 3)


@pytest.mark.parametrize("layer", ["machine", "global", "project"])
def test_check_reports_declared_for_host_only_config(
    hermetic_env: HermeticEnv, repo: Path, layer: str
) -> None:
    defaults = '[defaults]\nhost = "pi"\n'
    if layer == "machine":
        hermetic_env.write_host_toml(defaults)
    elif layer == "global":
        hermetic_env.write_global_config(defaults)
    else:
        _write_project(repo, 'default_host = "pi"\n')

    declared = _report(_diagnose(hermetic_env, repo, "check"))["declared"]
    assert isinstance(declared, dict)
    assert declared["provider"] is None and declared["model"] is None


@pytest.mark.parametrize("host", ["pi", "codex"])
def test_check_rejects_relative_machine_host_binary(
    hermetic_env: HermeticEnv, repo: Path, host: str
) -> None:
    hermetic_env.write_host_toml(f'[hosts.{host}]\nbinary = "./bin/{host}"\n')

    result = _diagnose(hermetic_env, repo, "check", "--host", host)
    _assert_exit(result, 2)
    assert json.loads(result.stderr)["error"]["code"] == "invalid_host_binary"


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("host", ["pi", "codex"])
@pytest.mark.parametrize("operation", ["read", "lstat"])
def test_diagnostics_propagate_host_binary_eio(
    hermetic_env: HermeticEnv,
    repo: Path,
    capsys: pytest.CaptureFixture[str],
    command: str,
    host: str,
    operation: str,
) -> None:
    from sheba.cli import main
    from sheba.types import ExitCode

    henv = hermetic_env
    binary = make_fake_host_binary(henv.root / "bin", host)
    args = (command, "--host", host)
    report = _report(_diagnose(henv, repo, *args))
    assert report["readiness"]["host_binary"]["status"] == "unverified"

    before = _snapshot(henv.root)
    with patch.dict(os.environ, henv.env, clear=True), _inject_file_eio(operation, binary):
        status = main([*args, "--cwd", str(repo), "--json"])
    output = capsys.readouterr()
    assert status == ExitCode.IO_OR_CORRUPT_STATE, output
    assert not output.out
    assert _snapshot(henv.root) == before

    binary.chmod(0o600)
    report = _report(_diagnose(henv, repo, *args))
    assert report["readiness"]["host_binary"] == {"status": "missing", "version": None}


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("host", ["pi", "codex"])
@pytest.mark.parametrize("operation", ["stat", "access"])
def test_diagnostics_propagate_configured_binary_eio(
    hermetic_env: HermeticEnv,
    repo: Path,
    capsys: pytest.CaptureFixture[str],
    command: str,
    host: str,
    operation: str,
) -> None:
    from sheba.cli import main
    from sheba.types import ExitCode

    henv = hermetic_env
    binary = make_fake_host_binary(henv.root / "native", host)
    henv.write_host_toml(_CONFIG_V1 + f"[hosts.{host}]\nbinary = {json.dumps(str(binary))}\n")
    args = (command, "--host", host)
    report = _report(_diagnose(henv, repo, *args))
    assert report["readiness"]["host_binary"]["status"] == "unverified"

    before = _snapshot(henv.root)
    with patch.dict(os.environ, henv.env, clear=True), _inject_file_eio(operation, binary):
        status = main([*args, "--cwd", str(repo), "--json"])
    output = capsys.readouterr()
    assert status == ExitCode.IO_OR_CORRUPT_STATE, output
    assert not output.out
    assert _snapshot(henv.root) == before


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


@pytest.mark.parametrize(
    ("field", "value"),
    [
        pytest.param(None, None, id="valid-manifest"),
        pytest.param("version", "0.173.0", id="unsupported-version"),
        pytest.param("layoutVersion", 2, id="unknown-layout"),
        pytest.param("variant", "other", id="wrong-variant"),
        pytest.param("entrypoint", "bin/other", id="wrong-entrypoint"),
        pytest.param("symlink", None, id="symlinked-manifest"),
    ],
)
def test_codex_diagnostics_verify_standalone_manifest_without_executing_binary(
    hermetic_env: HermeticEnv, repo: Path, field: str | None, value: str | int | None
) -> None:
    henv = hermetic_env
    root = henv.root / "standalone"
    capture = henv.root / "codex-invoked.json"
    binary = make_fake_host_binary(root / "bin", "codex", capture, version_text="codex-cli 9.9.9")
    henv.env["PATH"] = os.pathsep.join((str(binary.parent), henv.env["PATH"]))
    metadata = {
        "layoutVersion": 1,
        "variant": "codex",
        "entrypoint": "bin/codex",
        "version": "0.179.0",
    }
    manifest = root / "codex-package.json"
    if field == "symlink":
        target = root / "manifest-data.json"
        _write_private_text(target, json.dumps(metadata))
        manifest.symlink_to(target.name)
    else:
        if field is not None:
            metadata[field] = value
        _write_private_text(manifest, json.dumps(metadata))
    _write_private_text(henv.codex_home / "config.toml", 'model = "gpt-5.4"\n')

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "codex"))
        assert report["readiness"]["host_binary"] == (
            {"status": "available", "version": "0.173.0" if field == "version" else "0.179.0"}
            if field in (None, "version")
            else {"status": "unverified", "version": None}
        )
        assert report["on_disk"]["config_observe_status"] == "passed"
        assert report["on_disk"]["model"] == "gpt-5.4"
        assert ("unsupported_codex_backend" in report["blockers"]) is (field == "version")
        assert not capture.exists()


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    ("encoding", "package_json", "expected_version"),
    [
        pytest.param("utf-16", None, None, id="utf16-standalone-manifest"),
        pytest.param("utf-8", '{"type": "module"}', "0.179.0", id="unrelated-package-json"),
        pytest.param("utf-8", "{", "0.179.0", id="malformed-package-json"),
    ],
)
def test_codex_diagnostics_read_standalone_release_metadata(
    hermetic_env: HermeticEnv,
    repo: Path,
    diagnostic: str,
    encoding: str,
    package_json: str | None,
    expected_version: str | None,
) -> None:
    henv = hermetic_env
    release = henv.root / "codex-release"
    binary = make_fake_host_binary(release / "bin", "codex")
    henv.env["PATH"] = os.pathsep.join((str(binary.parent), henv.env["PATH"]))
    metadata = {
        "layoutVersion": 1,
        "variant": "codex",
        "entrypoint": "bin/codex",
        "version": "0.179.0",
    }
    (release / "codex-package.json").write_text(json.dumps(metadata), encoding=encoding)
    if package_json is not None:
        _write_private_text(release / "package.json", package_json)

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "codex"))
    assert report["readiness"]["host_binary"] == {
        "status": "unverified" if expected_version is None else "available",
        "version": expected_version,
    }
    if expected_version is not None:
        assert report["blockers"] == []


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


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX locale handling")
@pytest.mark.parametrize("locale_env", _LOCALE_ENVS)
def test_diagnostics_observe_utf8_project_trust_across_locales(
    hermetic_env: HermeticEnv, repo: Path, locale_env: dict[str, str]
) -> None:
    henv = replace(hermetic_env, env=hermetic_env.env | locale_env)
    worktree = henv.root / "café"
    _add_detached_worktree(henv, repo, worktree)
    canonical_worktree = str(worktree.resolve())
    _write_private_text(
        henv.pi_agent_dir / "trust.json", json.dumps({canonical_worktree: True}, ensure_ascii=False)
    )
    _write_private_text(henv.pi_agent_dir / "settings.json", '{"defaultModel": "user-pi"}\n')
    _write_private_text(worktree / _PI_SETTINGS, '{"defaultModel": "project-pi"}\n')

    # Inspect Codex below the marker in a linked worktree so the primary repo cannot supply trust.
    nested = worktree / "nested"
    nested.mkdir()
    marker = worktree / "repère"
    marker.touch()
    project_key = json.dumps(canonical_worktree, ensure_ascii=False)
    _write_private_text(
        henv.codex_home / "config.toml",
        f'model = "user-codex"\nproject_root_markers = ["{marker.name}"]\n'
        f'[projects.{project_key}]\ntrust_level = "trusted"\n',
    )
    _write_private_text(worktree / ".codex" / "config.toml", 'model = "project-codex"\n')

    for command in ("check", "doctor"):
        for host, cwd, source in (
            ("pi", worktree, "pi-agent/trust.json"),
            ("codex", nested, "CODEX_HOME/config.toml"),
        ):
            report = _report(_diagnose(henv, cwd, command, "--host", host))
            assert report["readiness"]["native_trust"] == {"verdict": "trusted", "source": source}
            assert report["on_disk"]["model"] == f"project-{host}"


def test_check_propagates_codex_project_root_marker_stat_eio(
    hermetic_env: HermeticEnv,
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex
    from sheba.types import ExitCode

    henv = hermetic_env
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(henv.root / "system-codex"))
    project = repo / "marked-project"
    cwd = project / "nested"
    cwd.mkdir(parents=True)
    marker = project / "root-marker"
    marker.touch()
    _write_private_text(
        henv.codex_home / "config.toml",
        f'project_root_markers = ["{marker.name}"]\n'
        f'[projects.{json.dumps(str(project))}]\ntrust_level = "trusted"\n',
    )
    args = ["check", "--host", "codex", "--cwd", str(cwd), "--json"]
    with patch.dict(os.environ, henv.env, clear=True):
        assert main(args) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["readiness"]["native_trust"] == {
            "verdict": "trusted",
            "source": "CODEX_HOME/config.toml",
        }
        with _inject_file_eio("stat", marker):
            status = main(args)

    output = capsys.readouterr()
    assert status == ExitCode.IO_OR_CORRUPT_STATE, output
    assert not output.out


@pytest.mark.parametrize("override", ["unrelated", "model", "trust"])
def test_codex_diagnostics_attribute_model_and_project_trust_independently(
    hermetic_env: HermeticEnv,
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    override: str,
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex

    henv = hermetic_env
    system = henv.root / "system-codex"
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system))
    project = f"[projects.{json.dumps(str(repo))}]\n"
    _write_private_text(
        system / "config.toml", 'model = "system-model"\n' + project + 'trust_level = "trusted"\n'
    )
    setting = {
        "unrelated": "",
        "model": 'model = "home-model"\n',
        "trust": project + 'trust_level = "untrusted"\n',
    }[override]
    _write_private_text(
        henv.codex_home / "config.toml", 'model_reasoning_effort = "high"\n' + setting
    )

    system_source, home_source = "/etc/codex/config.toml", "CODEX_HOME/config.toml"
    for command in ("check", "doctor"):
        with patch.dict(os.environ, henv.env, clear=True):
            assert main([command, "--host", "codex", "--cwd", str(repo), "--json"]) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["on_disk"]["model"] == (
            "home-model" if override == "model" else "system-model"
        )
        assert report["on_disk"]["source"] == (
            home_source if override == "model" else system_source
        )
        assert report["readiness"]["native_trust"] == {
            "verdict": "untrusted" if override == "trust" else "trusted",
            "source": home_source if override == "trust" else system_source,
        }


@pytest.mark.parametrize("scope", ["root", "nested", "nested-override", "alias-cwd", "alias-key"])
def test_codex_diagnostics_attribute_canonical_and_inherited_trust(
    hermetic_env: HermeticEnv,
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    scope: str,
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex

    henv = hermetic_env
    system = henv.root / "system-codex"
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system))
    alias = henv.root / "repo-alias"
    alias.symlink_to(repo, target_is_directory=True)
    subdir = repo / "sub" / "deep"
    subdir.mkdir(parents=True)
    alias_only = scope == "alias-key"
    if not alias_only:
        _write_private_text(
            system / "config.toml",
            f'[projects.{json.dumps(str(repo.resolve()))}]\ntrust_level = "trusted"\n',
        )
    alias_verdict = "trusted" if alias_only else "untrusted"
    home_trust = f'[projects.{json.dumps(str(alias))}]\ntrust_level = "{alias_verdict}"\n'
    if scope == "nested-override":
        home_trust += f'[projects.{json.dumps(str(subdir))}]\ntrust_level = "untrusted"\n'
    _write_private_text(henv.codex_home / "config.toml", home_trust)
    cwd = {"root": repo, "alias-cwd": alias, "alias-key": alias}.get(scope, subdir)
    expected_trust = {"verdict": "trusted", "source": "/etc/codex/config.toml"}
    if alias_only:
        expected_trust = {"verdict": "unverified", "source": None}
    elif scope == "nested-override":
        expected_trust = {"verdict": "untrusted", "source": "CODEX_HOME/config.toml"}

    for command in ("check", "doctor"):
        with patch.dict(os.environ, henv.env, clear=True):
            assert main([command, "--host", "codex", "--cwd", str(cwd), "--json"]) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["readiness"]["native_trust"] == expected_trust


@pytest.mark.parametrize("managed_verdict", ["trusted", "untrusted"])
def test_codex_diagnostics_attribute_trust_to_managed_config(
    hermetic_env: HermeticEnv,
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    managed_verdict: str,
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex

    henv = hermetic_env
    system = henv.root / "system-codex"
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system))
    project = f"[projects.{json.dumps(str(repo.resolve()))}]\n"
    _write_private_text(
        system / "managed_config.toml", project + f'trust_level = "{managed_verdict}"\n'
    )
    if managed_verdict == "untrusted":
        _write_private_text(henv.codex_home / "config.toml", project + 'trust_level = "trusted"\n')

    for command in ("check", "doctor"):
        with patch.dict(os.environ, henv.env, clear=True):
            assert main([command, "--host", "codex", "--cwd", str(repo), "--json"]) == 0
        readiness = json.loads(capsys.readouterr().out)["readiness"]
        source = "/etc/codex/managed_config.toml"
        assert readiness["host_managed_policy"] == {"status": "enforced", "source": source}
        assert readiness["native_trust"] == {"verdict": managed_verdict, "source": source}


@pytest.mark.parametrize("source", ["home-config", "managed-config"])
def test_check_propagates_codex_native_config_read_eio(
    hermetic_env: HermeticEnv,
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    source: str,
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex
    from sheba.types import ExitCode

    henv = hermetic_env
    system = henv.root / "system-codex"
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system))
    home_config = henv.codex_home / "config.toml"
    managed_config = system / "managed_config.toml"
    _write_private_text(home_config, 'model = "gpt-5.4"\n')
    _write_private_text(managed_config, 'sandbox_mode = "read-only"\n')
    target = home_config if source == "home-config" else managed_config

    args = ["check", "--host", "codex", "--cwd", str(repo), "--json"]
    with patch.dict(os.environ, henv.env, clear=True):
        assert main(args) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["on_disk"]["model"] == "gpt-5.4"
        assert report["on_disk"]["source"] == "CODEX_HOME/config.toml"
        assert report["readiness"]["host_managed_policy"] == {
            "status": "enforced",
            "source": "/etc/codex/managed_config.toml",
        }
        with _inject_file_eio("read", target):
            status = main(args)

    output = capsys.readouterr()
    assert status == ExitCode.IO_OR_CORRUPT_STATE, output
    assert not output.out


@pytest.mark.parametrize(
    ("filename", "cases"),
    [
        pytest.param(
            "requirements.toml",
            (
                ('allowed_sandbox_modes = ["read-only"]', "enforced"),
                ('allowed_sandbox_modes = ["unknown-mode"]', "unverified"),
                ("allowed_sandbox_modes = 42", "unverified"),
                ('enforce_residency = "us"', "enforced"),
                ('enforce_residency = "eu"', "unverified"),
                ("enforce_residency = true", "unverified"),
                ("allowed_login_methods = []", "enforced"),
                ("[features]\nshell_tool = false\n", "enforced"),
                ('[features]\nshell_tool = "no"\n', "unverified"),
                ('sandbox_mode = "read-only"\n', "none"),
            ),
            id="requirements",
        ),
        pytest.param(
            "managed_config.toml",
            (
                ('sandbox_mode = "read-only"', "enforced"),
                ('allow_login_shell = "yes"', "unverified"),
                ("features = { foo = true }", "enforced"),
                ('features = { foo = "bad" }', "unverified"),
                ('model_reasoning_effort = "high"', "enforced"),
                ("model_reasoning_effort = false", "unverified"),
                ('model_reasoning_effort = "invalid"', "unverified"),
                ("[agents]\nmax_concurrent_threads_per_session = 4\n", "enforced"),
                ('[agents]\nmax_concurrent_threads_per_session = "four"\n', "unverified"),
                ("[agents]\nmax_concurrent_threads_per_session = 0\n", "unverified"),
                ("[agents]\nmax_concurrent_threads_per_session = -1\n", "unverified"),
            ),
            id="managed-config",
        ),
    ],
)
def test_codex_managed_policy_requires_enforcement_settings(
    hermetic_env: HermeticEnv,
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    filename: str,
    cases: tuple[tuple[str, str], ...],
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex

    henv = hermetic_env
    system_policy_dir = henv.root / "system-codex"
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system_policy_dir))
    policy_file = system_policy_dir / filename
    for content, status in (
        ("", "none"),
        ('fixture_note = "unrelated"\n\n[features]\n', "none"),
        *cases,
    ):
        _write_private_text(policy_file, content)
        with patch.dict(os.environ, henv.env, clear=True):
            assert main(["check", "--host", "codex", "--cwd", str(repo), "--json"]) == 0

        policy = json.loads(capsys.readouterr().out)["readiness"]["host_managed_policy"]
        assert policy == {
            "status": status,
            "source": f"/etc/codex/{filename}" if status == "enforced" else None,
        }, content


_HTTP_MCP_SERVER = """\
[mcp_servers.fixture]
url = "https://mcp.example.invalid"
"""
_MCP_OAUTH_TABLE = "[mcp_servers.fixture.oauth]\n"
_HTTP_MCP_OAUTH = _HTTP_MCP_SERVER + 'auth = "ema_auth"\n' + _MCP_OAUTH_TABLE
_MCP_CLIENT_ID = 'client_id = "fixture"\n'
_MCP_CLIENT_SECRET = 'client_secret = "synthetic-fixture-value"\n'
_ENTERPRISE_MCP = _HTTP_MCP_OAUTH + _MCP_CLIENT_ID + _MCP_CLIENT_SECRET

_GATEWAY_PROVIDER_HEADER = '[model_providers.p]\nname = "Fixture"\n'
_GATEWAY_PROVIDER = _GATEWAY_PROVIDER_HEADER + 'base_url = "https://fixture.example.invalid/v1"\n'
_GATEWAY_OAUTH_TABLE = "[model_providers.p.gateway_oauth]\n"
_GATEWAY_OAUTH = (
    _GATEWAY_OAUTH_TABLE + 'client_id = "fixture-client"\n'
    'authorization_url = "https://fixture.example.invalid/authorize"\n'
    'token_url = "https://fixture.example.invalid/token"\n'
)
_GATEWAY_BASE = _GATEWAY_PROVIDER + _GATEWAY_OAUTH
_GATEWAY_HEADER_BASE = _GATEWAY_BASE + 'delivery = { kind = "header", name = "X-Old" }\n'
_GATEWAY_EXPORT_BASE = (
    _GATEWAY_PROVIDER
    + _GATEWAY_OAUTH_TABLE
    + 'credential_export = { command = "fixture-export", timeout_ms = 5000 }\n'
)
_PERSIAN_ORIGIN = "https://نامه\u200cای.example"
_PERSIAN_ASCII_ORIGIN = "https://xn--mgba3gch31f060k.example"
_INVALID_JOINER_ORIGINS = (
    ("latin-zwnj", "https://a\u200cb.example"),
    ("latin-zwj", "https://a\u200db.example"),
    ("nonjoining-arabic-zwnj", "https://ا\u200cا.example"),
)


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize(
    ("filename", "content", "status", "base_config"),
    [
        *(
            pytest.param(filename, content, status, "", id=f"{filename}-{case}")
            for filename in ("requirements.toml", "managed_config.toml")
            for case, content, status in (
                (
                    "aws-command-type",
                    "[model_providers.amazon-bedrock.aws.auth_refresh]\ncommand = 123\n",
                    "unverified",
                ),
                (
                    "negative-retries",
                    '[model_providers.p]\nname = "Fixture provider"\nrequest_max_retries = -1\n',
                    "unverified",
                ),
                (
                    "valid-aws-refresh",
                    '[model_providers.amazon-bedrock.aws.auth_refresh]\ncommand = "aws"\n'
                    'args = ["sso", "login"]\n',
                    "enforced",
                ),
                (
                    "aws-refresh-on-custom-provider",
                    '[model_providers.aws_p]\nname = "Fixture AWS alias"\n'
                    '[model_providers.aws_p.aws.auth_refresh]\ncommand = "aws"\n',
                    "unverified",
                ),
                (
                    "non-aws-refresh-command",
                    '[model_providers.amazon-bedrock.aws.auth_refresh]\ncommand = "echo"\n',
                    "unverified",
                ),
                (
                    "openai-base-url",
                    '[model_providers.openai]\nbase_url = "https://api.openai.com/v1"\n',
                    "unverified",
                ),
                (
                    "reserved-ollama",
                    '[model_providers.ollama]\nname = "Reserved fixture"\n',
                    "unverified",
                ),
                (
                    "reserved-lmstudio",
                    '[model_providers.lmstudio]\nname = "Reserved fixture"\n',
                    "unverified",
                ),
                (
                    "relative-gcp-credential-file",
                    '[model_providers.gcp]\ncredential_file = "fixture.json"\n',
                    "unverified",
                ),
                (
                    "absolute-gcp-credential-file",
                    '[model_providers.gcp]\ncredential_file = "/fixture/credentials.json"\n',
                    "enforced",
                ),
            )
        ),
        *(
            pytest.param(
                "managed_config.toml",
                f"[mcp_servers.fixture]\n{content}\n",
                "unverified",
                "",
                id=case,
            )
            for case, content in (
                ("stdio-with-url", 'command = "fixture-mcp"\nurl = "https://mcp.example.invalid"'),
                ("stdio-with-headers", 'command = "fixture-mcp"\nhttp_headers = { X = "test" }'),
                ("http-with-args", 'url = "https://mcp.example.invalid"\nargs = ["fixture"]'),
                ("standalone-transportless", "enabled = false"),
                (
                    "blank-http-helper",
                    'url = "https://mcp.example.invalid"\nhttp_headers_helper = " "',
                ),
                (
                    "http-helper-with-environment",
                    'url = "https://mcp.example.invalid"\nhttp_headers_helper = "fixture-helper"\n'
                    'environment_id = "fixture-env"',
                ),
                (
                    "oauth-auth-method-without-ema-auth",
                    'url = "https://mcp.example.invalid"\nauth = "oauth"\n'
                    'oauth = { client_id = "fixture", client_secret = "synthetic-fixture-value", '
                    'token_endpoint_auth_method = "client_secret_basic" }',
                ),
            )
        ),
        pytest.param(
            "managed_config.toml",
            "[mcp_servers.fixture]\nenabled = false\n",
            "enforced",
            '[mcp_servers.fixture]\ncommand = "fixture-mcp"\n',
            id="disable-inherited-stdio",
        ),
        *(
            pytest.param(
                "managed_config.toml",
                _HTTP_MCP_OAUTH + f'client_id = "{client_id}"\nclient_secret = "{secret}"\n',
                status,
                "",
                id=f"managed-mcp-oauth-{case}",
            )
            for case, client_id, secret, status in (
                ("empty-id", "", "synthetic-fixture-value", "unverified"),
                ("blank-id", "  ", "synthetic-fixture-value", "unverified"),
                ("blank-secret", "fixture", "  ", "unverified"),
                ("nonblank-credentials", "fixture", "synthetic-fixture-value", "enforced"),
            )
        ),
        pytest.param(
            "managed_config.toml",
            _MCP_OAUTH_TABLE + _MCP_CLIENT_SECRET,
            "unverified",
            _HTTP_MCP_OAUTH + _MCP_CLIENT_ID,
            id="merged-mcp-oauth-nonblank-credentials",
        ),
        *(
            pytest.param("managed_config.toml", overlay, status, _ENTERPRISE_MCP, id=case)
            for case, overlay, status in (
                (
                    "enterprise-mcp-managed-scopes",
                    '[mcp_servers.fixture]\nscopes = ["read"]',
                    "unverified",
                ),
                (
                    "enterprise-mcp-managed-resource",
                    '[mcp_servers.fixture]\noauth_resource = "https://mcp.example.invalid/resource"',
                    "unverified",
                ),
                (
                    "enterprise-mcp-managed-lifecycle",
                    "[mcp_servers.fixture]\nenabled = false\n"
                    "required = true\nstartup_timeout_ms = 5000",
                    "enforced",
                ),
            )
        ),
        *(
            pytest.param(
                "managed_config.toml",
                _MCP_OAUTH_TABLE + _MCP_CLIENT_SECRET,
                "enforced",
                _HTTP_MCP_SERVER + auth + _MCP_OAUTH_TABLE + _MCP_CLIENT_ID,
                id=case,
            )
            for case, auth in (
                ("split-ordinary-mcp-oauth", 'auth = "oauth"\n'),
                ("split-implicit-mcp-oauth", ""),
            )
        ),
        *(
            pytest.param(
                "managed_config.toml",
                _MCP_OAUTH_TABLE + f'client_secret = "{secret}"\n',
                "unverified",
                _HTTP_MCP_SERVER + _MCP_OAUTH_TABLE + f'client_id = "{client_id}"\n',
                id=f"merged-mcp-oauth-{case}",
            )
            for case, client_id, secret in (
                ("empty-id", "", "synthetic-fixture-value"),
                ("blank-id", "  ", "synthetic-fixture-value"),
                ("blank-secret", "fixture", "  "),
            )
        ),
        *(
            pytest.param(
                filename,
                f'[model_providers.{provider}]\nauth = {{ command = "fixture-auth" }}\n'
                + ("" if merged else options),
                status,
                f"[model_providers.{provider}]\n{options}" if merged else "",
                id=f"{scope}-{case}",
            )
            for scope, filename, merged in (
                ("managed", "managed_config.toml", False),
                ("requirements", "requirements.toml", False),
                ("merged", "managed_config.toml", True),
            )
            for case, provider, options, status in (
                (
                    "auth-with-env-key",
                    "p",
                    'name = "Fixture"\nenv_key = "FIXTURE_KEY"\n',
                    "unverified",
                ),
                (
                    "auth-with-bearer-token",
                    "p",
                    'name = "Fixture"\nexperimental_bearer_token = "synthetic-fixture-value"\n',
                    "unverified",
                ),
                (
                    "auth-with-openai",
                    "p",
                    'name = "Fixture"\nrequires_openai_auth = true\n',
                    "unverified",
                ),
                (
                    "auth-without-openai",
                    "p",
                    'name = "Fixture"\nrequires_openai_auth = false\n',
                    "enforced",
                ),
                (
                    "auth-with-aws",
                    "amazon-bedrock",
                    'aws = { region = "us-east-1" }\n',
                    "unverified",
                ),
            )
        ),
        pytest.param(
            "managed_config.toml",
            '[model_providers.p]\nauth = { command = "fixture-auth" }\n',
            "unverified",
            _GATEWAY_BASE,
            id="merged-auth-with-gateway-oauth",
        ),
        *(
            pytest.param(
                "managed_config.toml",
                _GATEWAY_OAUTH_TABLE + overlay,
                status,
                _GATEWAY_BASE,
                id=case,
            )
            for case, overlay, status in (
                ("gateway-oauth-client-id", 'client_id = "override-client"\n', "enforced"),
                (
                    "gateway-oauth-cookie",
                    'delivery = { kind = "cookie", name = "sid" }\n',
                    "enforced",
                ),
                (
                    "gateway-oauth-header",
                    'delivery = { kind = "header", name = "X-Auth" }\n',
                    "enforced",
                ),
                (
                    "gateway-oauth-invalid-delivery",
                    'delivery = { kind = "bearer" }\n',
                    "unverified",
                ),
                (
                    "gateway-oauth-conflicting-credential-export",
                    'credential_export = { command = "fixture-export" }\n',
                    "unverified",
                ),
            )
        ),
        *(
            pytest.param(
                filename,
                _GATEWAY_PROVIDER + _GATEWAY_OAUTH_TABLE + 'client_id = "override-client"\n',
                "unverified",
                base_config,
                id=case,
            )
            for case, filename, base_config in (
                ("gateway-oauth-partial-without-base", "managed_config.toml", ""),
                ("gateway-oauth-partial-requirements", "requirements.toml", _GATEWAY_BASE),
            )
        ),
        *(
            pytest.param(
                "managed_config.toml",
                f"[model_providers.p.gateway_oauth.{table}]\n{setting}\n",
                status,
                base,
                id=case,
            )
            for case, table, setting, status, base in (
                (
                    "gateway-oauth-partial-header",
                    "delivery",
                    'name = "X-New"',
                    "enforced",
                    _GATEWAY_HEADER_BASE,
                ),
                (
                    "gateway-oauth-reserved-header",
                    "delivery",
                    'name = "Proxy-Authorization"',
                    "unverified",
                    _GATEWAY_HEADER_BASE,
                ),
                (
                    "gateway-oauth-invalid-kind",
                    "delivery",
                    'kind = "bearer"',
                    "unverified",
                    _GATEWAY_HEADER_BASE,
                ),
                (
                    "gateway-export-partial-timeout",
                    "credential_export",
                    "timeout_ms = 10000",
                    "enforced",
                    _GATEWAY_EXPORT_BASE,
                ),
                (
                    "gateway-export-invalid-timeout",
                    "credential_export",
                    "timeout_ms = 0",
                    "unverified",
                    _GATEWAY_EXPORT_BASE,
                ),
            )
        ),
        pytest.param(
            "requirements.toml",
            '[model_providers.p.gateway_oauth.delivery]\nname = "X-New"\n',
            "unverified",
            _GATEWAY_HEADER_BASE,
            id="gateway-oauth-nested-partial-requirements",
        ),
        pytest.param(
            "managed_config.toml",
            _GATEWAY_PROVIDER_HEADER + _GATEWAY_OAUTH,
            "unverified",
            "",
            id="gateway-oauth-missing-endpoint",
        ),
        pytest.param(
            "managed_config.toml",
            _GATEWAY_OAUTH,
            "enforced",
            _GATEWAY_PROVIDER,
            id="gateway-oauth-inherited-endpoint",
        ),
        *(
            pytest.param(
                "managed_config.toml",
                _GATEWAY_PROVIDER_HEADER
                + f'base_url = "{base}/v1"\nmodel_catalog_url = "{catalog}/models"\n'
                + _GATEWAY_OAUTH,
                status,
                "",
                id=f"gateway-catalog-{case}",
            )
            for case, base, catalog, status in (
                ("persian-zwnj", _PERSIAN_ORIGIN, _PERSIAN_ASCII_ORIGIN, "enforced"),
                ("distinct-origin", _PERSIAN_ORIGIN, "https://نامهای.example", "unverified"),
                *((case, origin, origin, "unverified") for case, origin in _INVALID_JOINER_ORIGINS),
            )
        ),
        *(
            pytest.param(
                "requirements.toml", f'[config_server]\nbase_url = "{url}"\n', status, "", id=case
            )
            for case, url, status in (
                ("http-url", "http://insecure.example", "unverified"),
                ("invalid-url", "not-a-url", "unverified"),
                ("query-url", "https://cfg.example/?q=1", "unverified"),
                ("valid-url", "https://cfg.example", "enforced"),
            )
        ),
    ],
)
def test_diagnostics_and_zero_layer_launch_validate_nested_codex_managed_policy(
    hermetic_env: HermeticEnv,
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    command: str,
    filename: str,
    content: str,
    status: str,
    base_config: str,
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex

    system_policy = hermetic_env.root / "system-codex"
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system_policy))
    _write_private_text(system_policy / filename, content)
    if base_config:
        _write_private_text(hermetic_env.codex_home / "config.toml", base_config)
    binary = make_fake_host_binary(
        hermetic_env.root / "bin", "codex", version_text="codex-cli 0.179.0"
    )

    with patch.dict(os.environ, hermetic_env.env, clear=True):
        assert main([command, "--host", "codex", "--cwd", str(repo), "--json"]) == 0

    report = json.loads(capsys.readouterr().out)
    assert report["declared"] is None
    assert report["readiness"]["host_managed_policy"] == {
        "status": status,
        "source": f"/etc/codex/{filename}" if status == "enforced" else None,
    }
    assert ("native_policy_unverified" in report["blockers"]) is (status == "unverified")

    monkeypatch.chdir(repo)
    with (
        patch.dict(os.environ, hermetic_env.env, clear=True),
        patch("sheba.shims._exec_host") as handoff,
    ):
        result = main(["_launch", "--host", "codex", "--"])
    if status == "unverified":
        assert result == 4
        assert "native Codex managed policy could not be verified" in capsys.readouterr().err
        handoff.assert_not_called()
    else:
        assert result == 0
        handoff.assert_called_once()
        assert handoff.call_args.args[0][0] == str(binary)


@pytest.mark.skipif(sys.platform == "win32", reason="Unix Codex system policy sources")
@pytest.mark.parametrize("filename", ["managed_config.toml", "requirements.toml"])
@pytest.mark.parametrize(
    ("auth", "expected_status"),
    [
        pytest.param('auth = "ema_auth"\n', "unverified", id="split-enterprise-base-layers"),
        pytest.param('auth = "oauth"\n', "enforced", id="split-ordinary-base-layers"),
    ],
)
def test_codex_policy_rejects_split_enterprise_mcp_across_system_and_user_config(
    hermetic_env: HermeticEnv,
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    filename: str,
    auth: str,
    expected_status: str,
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex

    system_policy = hermetic_env.root / "system-codex"
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system_policy))
    _write_private_text(
        system_policy / "config.toml",
        _HTTP_MCP_SERVER + auth + _MCP_OAUTH_TABLE + _MCP_CLIENT_ID,
    )
    _write_private_text(
        hermetic_env.codex_home / "config.toml",
        _MCP_OAUTH_TABLE + _MCP_CLIENT_SECRET,
    )
    policy_content = (
        'approval_policy = "never"\n'
        if filename == "managed_config.toml"
        else 'allowed_sandbox_modes = ["read-only"]\n'
    )
    _write_private_text(system_policy / filename, policy_content)
    binary = make_fake_host_binary(
        hermetic_env.root / "bin", "codex", version_text="codex-cli 0.179.0"
    )

    with patch.dict(os.environ, hermetic_env.env, clear=True):
        assert main(["check", "--host", "codex", "--cwd", str(repo), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["readiness"]["host_managed_policy"] == {
        "status": expected_status,
        "source": f"/etc/codex/{filename}" if expected_status == "enforced" else None,
    }
    assert ("native_policy_unverified" in report["blockers"]) is (expected_status == "unverified")

    monkeypatch.chdir(repo)
    with (
        patch.dict(os.environ, hermetic_env.env, clear=True),
        patch("sheba.shims._exec_host") as handoff,
    ):
        result = main(["_launch", "--host", "codex", "--"])
    if expected_status == "unverified":
        assert result == 4
        handoff.assert_not_called()
    else:
        assert result == 0
        handoff.assert_called_once()
        assert handoff.call_args.args[0][0] == str(binary)


@pytest.mark.skipif(sys.platform == "win32", reason="Unix Codex system config source")
@pytest.mark.parametrize(
    ("system_config", "user_config", "blockers"),
    [
        pytest.param(
            _ENTERPRISE_MCP,
            '[mcp_servers.fixture]\nscopes = ["read"]\n',
            ["native_config_unverified"],
            id="split-scopes",
        ),
        pytest.param(
            _HTTP_MCP_OAUTH + _MCP_CLIENT_ID,
            _MCP_OAUTH_TABLE + _MCP_CLIENT_SECRET,
            ["native_config_unverified"],
            id="split-client-secret",
        ),
        pytest.param(
            _ENTERPRISE_MCP,
            "[mcp_servers.fixture]\nenabled = false\n",
            [],
            id="lifecycle-override",
        ),
    ],
)
def test_codex_diagnostics_check_enterprise_mcp_without_managed_policy(
    hermetic_env: HermeticEnv,
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    system_config: str,
    user_config: str,
    blockers: list[str],
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex

    henv = hermetic_env
    system = henv.root / "system-codex"
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system))
    _write_private_text(system / "config.toml", system_config)
    _write_private_text(henv.codex_home / "config.toml", user_config)
    make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")

    for command in ("check", "doctor"):
        with patch.dict(os.environ, henv.env, clear=True):
            assert main([command, "--host", "codex", "--cwd", str(repo), "--json"]) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["readiness"]["host_managed_policy"] == {"status": "none", "source": None}
        assert report["blockers"] == blockers


@pytest.mark.skipif(sys.platform == "win32", reason="Unix Codex system policy sources")
@pytest.mark.parametrize("command", ["check", "doctor"])
def test_codex_home_policy_does_not_report_unix_enforcement(
    hermetic_env: HermeticEnv,
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    command: str,
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex

    henv = hermetic_env
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(henv.root / "system-codex"))
    _write_private_text(
        henv.codex_home / "requirements.toml", 'allowed_sandbox_modes = ["read-only"]'
    )
    _write_private_text(henv.codex_home / "managed_config.toml", 'sandbox_mode = "read-only"')

    with patch.dict(os.environ, henv.env, clear=True):
        assert main([command, "--host", "codex", "--cwd", str(repo), "--json"]) == 0

    report = json.loads(capsys.readouterr().out)
    assert report["readiness"]["host_managed_policy"] == {"status": "none", "source": None}
    assert "native_policy_unverified" not in report["blockers"]


def _install_pi_package(
    henv: HermeticEnv,
    capture: Path | None = None,
    *,
    entrypoint: str = "./cli.js",
    package_name: str = "@earendil-works/pi-coding-agent",
) -> Path:
    package = henv.root / "pi-package"
    entry = package / entrypoint
    binary = make_fake_host_binary(entry.parent, entry.name, capture, version_text="pi 1.10.0")
    _write_private_text(
        package / "package.json",
        json.dumps(
            {
                "name": package_name,
                "bin": {"pi": entrypoint},
                "version": "1.10.0",
            }
        ),
    )
    (henv.root / "bin" / "pi").symlink_to(binary)
    return binary


def _install_codex_package(henv: HermeticEnv, *, standalone: bool) -> tuple[Path, Path]:
    package = henv.root / "codex-package"
    binary = make_fake_host_binary(package / "bin", "codex")
    metadata: dict[str, object]
    if standalone:
        manifest = package / "codex-package.json"
        metadata = {
            "layoutVersion": 1,
            "variant": "codex",
            "entrypoint": "bin/codex",
            "version": "0.179.0",
        }
    else:
        manifest = package / "package.json"
        metadata = {
            "name": "@openai/codex",
            "bin": {"codex": "bin/codex"},
            "version": "0.179.0",
        }
    _write_private_text(manifest, json.dumps(metadata))
    henv.env["PATH"] = os.pathsep.join((str(binary.parent), henv.env["PATH"]))
    return binary, manifest


@pytest.mark.parametrize(
    ("host", "package_name", "pinned"),
    [("pi", "@earendil-works/pi-coding-agent", "1.10.0"), ("codex", "@openai/codex", "0.179.0")],
)
@pytest.mark.parametrize(
    ("separator", "marker"),
    [
        pytest.param("", "", id="pinned"),
        pytest.param("-rc.", "a1b2c3d4" * 5, id="hex-prerelease"),
        pytest.param("+", "a1b2c3d4" * 5, id="hex-build"),
        pytest.param("-", "-".join(("sk", "fixture", "token123456")), id="token-prerelease"),
    ],
)
def test_diagnostics_render_host_versions_from_package_metadata(
    hermetic_env: HermeticEnv,
    repo: Path,
    host: str,
    package_name: str,
    pinned: str,
    separator: str,
    marker: str,
) -> None:
    henv = hermetic_env
    version = f"{pinned}{separator}{marker}"
    expected_status = "unverified" if host == "pi" and marker else "available"
    expected_version = "<redacted>" if marker else pinned
    expected_blockers = ["unsupported_codex_backend"] if host == "codex" and marker else []
    capture = henv.root / "host-invoked.json"
    binary = make_fake_host_binary(henv.root / "bin", host, capture, version_text="fixture 9.9.9")
    _write_private_text(
        binary.with_name("package.json"),
        json.dumps({"name": package_name, "bin": {host: f"./{host}"}, "version": version}),
    )

    for command in ("check", "doctor"):
        args = (command, "--host", host)
        structured = _diagnose(henv, repo, *args)
        plain = run_sheba_subprocess(list(args), henv.env, cwd=repo)
        if marker:
            _assert_no_echo(structured, marker)
            _assert_no_echo(plain, marker)
        report = _report(structured)
        assert report["readiness"]["host_binary"] == {
            "status": expected_status,
            "version": expected_version,
        }
        assert report["blockers"] == expected_blockers
        _assert_exit(plain, 0)
        lines = plain.stdout.splitlines()
        assert f"Host binary {expected_status} (version {expected_version!r})" in lines
        assert [line for line in lines if line.startswith("Blocker ")] == [
            f"Blocker {blocker}" for blocker in expected_blockers
        ]
    assert not capture.exists()


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    ("host", "package_name", "version"),
    [("pi", "@earendil-works/pi-coding-agent", "1.10.0"), ("codex", "@openai/codex", "0.179.0")],
)
@pytest.mark.parametrize(
    ("encoding", "status"),
    [
        ("utf-16-le", "unverified"),
        ("utf-16-be", "unverified"),
        ("utf-8-sig", "available"),
    ],
    ids=["utf16le", "utf16be", "utf8-bom"],
)
def test_diagnostics_require_utf8_package_json(
    hermetic_env: HermeticEnv,
    repo: Path,
    diagnostic: str,
    host: str,
    package_name: str,
    version: str,
    encoding: str,
    status: str,
) -> None:
    henv = hermetic_env
    binary = make_fake_host_binary(henv.root / "bin", host)
    metadata = {"name": package_name, "bin": {host: f"./{host}"}, "version": version}
    binary.with_name("package.json").write_text(json.dumps(metadata), encoding=encoding)

    report = _report(_diagnose(henv, repo, diagnostic, "--host", host))
    assert report["readiness"]["host_binary"] == {
        "status": status,
        "version": version if status == "available" else None,
    }


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
@pytest.mark.parametrize(
    ("host", "standalone"),
    [
        pytest.param("pi", False, id="pi"),
        pytest.param("codex", False, id="codex-npm"),
        pytest.param("codex", True, id="codex-standalone"),
    ],
)
def test_diagnostics_reject_nonstandard_package_json_constants(
    hermetic_env: HermeticEnv,
    repo: Path,
    diagnostic: str,
    constant: str,
    host: str,
    standalone: bool,
) -> None:
    henv = hermetic_env
    if host == "pi":
        manifest = _install_pi_package(henv).with_name("package.json")
    else:
        _, manifest = _install_codex_package(henv, standalone=standalone)
    metadata = json.loads(manifest.read_text(encoding="utf-8"))
    # Keep the package identity intact so the parser must reject the constant itself.
    metadata["extra"] = float(constant)
    _write_private_text(manifest, json.dumps(metadata))

    report = _report(_diagnose(henv, repo, diagnostic, "--host", host))
    assert report["readiness"]["host_binary"] == {"status": "unverified", "version": None}


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    ("ancillary", "expected_version"),
    [
        pytest.param(b'{"type": "module"}', "1.10.0", id="module-scope"),
        pytest.param(b"{", None, id="malformed"),
        pytest.param('{"type": "module"}'.encode("utf-16"), None, id="utf16"),
        pytest.param(b'{"type": "module", "extra": NaN}', None, id="nan"),
        pytest.param(b'{"name": "other"}', None, id="different-package"),
    ],
)
def test_pi_diagnostics_read_past_ancillary_package_json(
    hermetic_env: HermeticEnv,
    repo: Path,
    diagnostic: str,
    ancillary: bytes,
    expected_version: str | None,
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv, entrypoint="dist/bundle/cli.js")
    _write_private_text(binary.with_name("package.json"), '{"type": "module"}')
    (binary.parent.parent / "package.json").write_bytes(ancillary)

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
    assert report["readiness"]["host_binary"] == {
        "status": "unverified" if expected_version is None else "available",
        "version": expected_version,
    }


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    ("standalone", "ancillary", "root_suffix"),
    [
        pytest.param(True, '{"type": "module"}', None, id="standalone-module"),
        pytest.param(True, '{"name": "unrelated"}', None, id="standalone-unrelated"),
        pytest.param(False, '{"type": "module"}', None, id="npm-module"),
        pytest.param(False, '{"type": "module"}', ', "extra": NaN}', id="npm-nan"),
        pytest.param(False, '{"type": "module"}', "", id="npm-malformed"),
        pytest.param(True, '{"type": "module"}', "", id="standalone-malformed"),
    ],
)
def test_codex_diagnostics_read_release_metadata_above_bin_package_json(
    hermetic_env: HermeticEnv,
    repo: Path,
    diagnostic: str,
    standalone: bool,
    ancillary: str,
    root_suffix: str | None,
) -> None:
    henv = hermetic_env
    binary, manifest = _install_codex_package(henv, standalone=standalone)
    _write_private_text(binary.with_name("package.json"), ancillary)
    if root_suffix is not None:
        content = manifest.read_text(encoding="utf-8").removesuffix("}")
        _write_private_text(manifest, content + root_suffix)

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "codex"))
    assert report["readiness"]["host_binary"] == (
        {"status": "available", "version": "0.179.0"}
        if root_suffix is None
        else {"status": "unverified", "version": None}
    )


@pytest.mark.parametrize("registered", [False, True], ids=["native-path", "shim-directory"])
def test_check_reports_pinned_pi_readiness(
    hermetic_env: HermeticEnv, repo: Path, registered: bool
) -> None:
    henv = hermetic_env
    capture = henv.root / "pi-invoked.json"
    binary = _install_pi_package(henv, capture)
    if registered:
        bin_dir = henv.root / "registered-bin"
        _assert_exit(
            run_sheba_subprocess(["export-bin", "--bin-dir", str(bin_dir)], henv.env, cwd=repo), 0
        )
        (bin_dir / "pi").symlink_to(binary)
        henv.env["PATH"] = os.pathsep.join((str(bin_dir), henv.env["PATH"]))

    report = _report(_check_config(henv, repo, "--host", "pi"))
    readiness = report["readiness"]
    if registered:
        assert readiness["host_binary"] == {"status": "unverified", "version": None}
        assert "shim_loop" in report["blockers"]
    else:
        assert readiness["host_binary"] == {"status": "available", "version": "1.10.0"}
        assert readiness["host_managed_policy"] == {"status": "none", "source": None}
    assert not capture.exists()


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(("host", "version"), [("pi", "1.10.0"), ("codex", "0.179.0")])
@pytest.mark.parametrize(
    ("binary_kind", "status"),
    [
        ("plain-text", "unverified"),
        ("native-header", "available"),
        pytest.param(
            "elf-relocatable",
            "unverified",
            marks=pytest.mark.skipif(sys.platform != "linux", reason="Linux ELF header check"),
        ),
    ],
    ids=["plain-text", "native-header", "elf-relocatable"],
)
def test_diagnostics_verify_host_executable_without_shebang(
    hermetic_env: HermeticEnv,
    repo: Path,
    diagnostic: str,
    host: str,
    version: str,
    binary_kind: str,
    status: str,
) -> None:
    henv = hermetic_env
    if host == "pi":
        binary = _install_pi_package(henv)
    else:
        binary, _ = _install_codex_package(henv, standalone=True)
    if binary_kind == "plain-text":
        contents = b"exit 0\n"
    elif binary_kind == "elf-relocatable":
        contents = _elf_fixture(elf_type=1)
    elif sys.platform == "darwin":
        contents = bytes.fromhex("cf fa ed fe 07 00 00 01 03 00 00 00 02 00 00 00") + bytes(16)
    else:
        contents = _elf_fixture()
    binary.write_bytes(contents)
    binary.chmod(0o755)

    report = _report(_diagnose(henv, repo, diagnostic, "--host", host))
    assert report["readiness"]["host_binary"] == {"status": status, "version": version}
    assert ("missing_host_interpreter" in report["blockers"]) == (status == "unverified")


def _host_elf_abi() -> tuple[int, int, int]:
    """Return the fixture's native (EI_CLASS, EI_DATA, e_machine)."""
    if sys.platform != "linux":
        return (2, 1, 62)
    machine = os.uname().machine.lower()
    abi = {
        "x86_64": (2, 1, 62),
        "amd64": (2, 1, 62),
        "i386": (1, 1, 3),
        "i686": (1, 1, 3),
        "aarch64": (2, 1, 183),
        "arm64": (2, 1, 183),
        "armv7l": (1, 1, 40),
        "armv6l": (1, 1, 40),
        "arm": (1, 1, 40),
        "riscv64": (2, 1, 243),
        "ppc64le": (2, 1, 21),
        "s390x": (2, 2, 22),
        "loongarch64": (2, 1, 258),
    }.get(machine)
    if abi is None:
        pytest.skip(f"no native ELF fixture for {machine}")
    return abi


def _incompatible_elf_abi() -> tuple[int, int, int]:
    elf_class, data, machine = _host_elf_abi()
    if elf_class == 1:
        return elf_class, data, 40 if machine == 3 else 3
    return elf_class, data, 183 if machine == 62 else 62


def _elf_fixture(
    *,
    elf_type: int = 2,
    interpreter: Path | None = None,
    abi: tuple[int, int, int] | None = None,
    zero_phdr: bool = False,
    include_load: bool = True,
    load_past_eof: bool = False,
) -> bytes:
    """Build a synthetic ELF with optional program headers for static inspection."""
    elf_class, data, machine = _host_elf_abi() if abi is None else abi
    endian = "<" if data == 1 else ">"
    is_64 = elf_class == 2
    header_format = struct.Struct(endian + ("16sHHIQQQI6H" if is_64 else "16sHHIIIII6H"))
    program_format = struct.Struct(endian + ("II6Q" if is_64 else "8I"))
    program_count = 0 if zero_phdr else 1 + int(interpreter is not None)
    base_address = 0x400000
    header = header_format.pack(
        b"\x7fELF" + bytes((elf_class, data, 1)),
        elf_type,
        machine,
        1,  # e_version
        base_address,  # e_entry
        header_format.size if program_count else 0,  # e_phoff
        0,  # e_shoff
        0,  # e_flags
        header_format.size,  # e_ehsize
        program_format.size,  # e_phentsize
        program_count,  # e_phnum
        0,  # e_shentsize
        0,  # e_shnum
        0,  # e_shstrndx
    )
    if zero_phdr:
        return header

    def segment(kind: int, flags: int, offset: int, size: int) -> bytes:
        address = base_address + offset
        fields = (offset, address, address, size, size)  # p_offset through p_memsz
        if is_64:
            return program_format.pack(kind, flags, *fields, 1)
        return program_format.pack(kind, *fields, flags, 1)

    payload_offset = header_format.size + program_count * program_format.size
    if not include_load:
        assert interpreter is None
        note = struct.pack(endian + "III", 4, 4, 1) + b"TST\x00note"
        return header + segment(4, 4, payload_offset, len(note)) + note  # PT_NOTE

    payload = b"" if interpreter is None else os.fsencode(interpreter) + b"\x00"
    load_size = payload_offset + len(payload) + int(load_past_eof)
    load = segment(1, 5, 0, load_size)  # PT_LOAD, PF_R | PF_X
    if interpreter is None:
        return header + load
    interp = segment(3, 4, payload_offset, len(payload))  # PT_INTERP, PF_R
    return header + interp + load + payload


@pytest.mark.skipif(sys.platform != "linux", reason="Linux ELF ABI check")
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize("defect", ["wrong-machine", "zero-phdr", "note-only", "load-past-eof"])
def test_pi_diagnostics_reject_invalid_elf_executable(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, defect: str
) -> None:
    binary = _install_pi_package(hermetic_env)
    binary.write_bytes(
        _elf_fixture(
            abi=_incompatible_elf_abi() if defect == "wrong-machine" else None,
            zero_phdr=defect == "zero-phdr",
            include_load=defect != "note-only",
            load_past_eof=defect == "load-past-eof",
        )
    )

    report = _report(_diagnose(hermetic_env, repo, diagnostic, "--host", "pi"))
    assert report["readiness"]["host_binary"] == {"status": "unverified", "version": "1.10.0"}
    assert "missing_host_interpreter" in report["blockers"]


@pytest.mark.skipif(sys.platform != "linux", reason="Linux ELF PT_INTERP check")
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    ("loader_kind", "mode", "status"),
    [
        pytest.param("native", 0o700, "available", id="executable"),
        pytest.param("missing", None, "unverified", id="missing"),
        pytest.param("native", 0o444, "unverified", id="non-executable"),
        pytest.param("native", 0o111, "available", id="execute-only"),
        pytest.param("script", 0o700, "unverified", id="script"),
        pytest.param("wrong-class", 0o700, "unverified", id="wrong-elf-class"),
        pytest.param("wrong-machine", 0o700, "unverified", id="wrong-elf-machine"),
        pytest.param("zero-phdr", 0o700, "unverified", id="zero-phdr"),
        pytest.param("note-only", 0o700, "unverified", id="note-only"),
        pytest.param("symlink-loop", None, "unverified", id="symlink-loop"),
    ],
)
def test_pi_diagnostics_verify_elf_dynamic_loader(
    hermetic_env: HermeticEnv,
    repo: Path,
    diagnostic: str,
    loader_kind: str,
    mode: int | None,
    status: str,
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    loader = henv.root / "ld-fixture.so"
    binary.write_bytes(_elf_fixture(interpreter=loader))
    if loader_kind == "symlink-loop":
        loader.symlink_to(loader.name)
    elif mode is not None:
        if loader_kind == "script":
            contents = b"#!/bin/sh\nexit 0\n"
        elif loader_kind == "wrong-class":
            elf_class, data, machine = _host_elf_abi()
            compat_machine = {62: 3, 183: 40}.get(machine, machine)
            contents = _elf_fixture(elf_type=3, abi=(3 - elf_class, data, compat_machine))
        elif loader_kind == "wrong-machine":
            contents = _elf_fixture(elf_type=3, abi=_incompatible_elf_abi())
        else:
            contents = _elf_fixture(
                elf_type=3,
                zero_phdr=loader_kind == "zero-phdr",
                include_load=loader_kind != "note-only",
            )
        loader.write_bytes(contents)
        loader.chmod(mode)

    try:
        unreadable = loader if mode == 0o111 else None
        report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi", unreadable=unreadable))
        assert report["readiness"]["host_binary"] == {"status": status, "version": "1.10.0"}
        assert ("missing_host_interpreter" in report["blockers"]) == (status == "unverified")
    finally:
        if mode == 0o111:
            loader.chmod(0o700)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux ELF PT_INTERP check")
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
def test_pi_diagnostics_do_not_open_protected_elf_dynamic_loader(
    hermetic_env: HermeticEnv, repo: Path, capsys: pytest.CaptureFixture[str], diagnostic: str
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    loader = henv.home / ".netrc"
    loader.write_bytes(_elf_fixture(elf_type=3))
    loader.chmod(0o700)
    binary.write_bytes(_elf_fixture(interpreter=loader))

    report = _diagnose_with_closed_name(
        henv, repo, capsys, diagnostic, "--host", "pi", closed_name=loader.name
    )
    assert report["readiness"]["host_binary"] == {"status": "unverified", "version": "1.10.0"}
    assert "missing_host_interpreter" in report["blockers"]


@pytest.mark.skipif(sys.platform != "linux", reason="Linux ELF PT_INTERP check")
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    ("loader_kind", "fallback_status"),
    [
        pytest.param("missing", "available", id="enoent"),
        pytest.param("non-executable", "available", id="eacces-mode-0444"),
        pytest.param("directory", "available", id="eacces-directory"),
        pytest.param("non-directory-ancestor", "available", id="enotdir"),
        pytest.param("script", "unverified", id="elibbad"),
        pytest.param("symlink-loop", "unverified", id="eloop"),
    ],
)
def test_pi_diagnostics_env_path_fallback_for_elf_loader_failure(
    hermetic_env: HermeticEnv,
    repo: Path,
    diagnostic: str,
    loader_kind: str,
    fallback_status: str,
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    binary.write_text("#!/usr/bin/env node\n", encoding="utf-8")
    loader = henv.root / "ld-fixture.so"
    if loader_kind == "non-executable":
        loader.write_bytes(_elf_fixture(elf_type=3))
        loader.chmod(0o444)
    elif loader_kind == "directory":
        loader.mkdir()
    elif loader_kind == "non-directory-ancestor":
        loader.touch()
        loader = loader / "missing"
    elif loader_kind == "script":
        loader.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        loader.chmod(0o700)
    elif loader_kind == "symlink-loop":
        loader.symlink_to(loader.name)
    first = henv.root / "bin" / "node"
    first.write_bytes(_elf_fixture(interpreter=loader))
    first.chmod(0o700)
    second = make_fake_host_binary(henv.root / "fallback-bin", "node")
    henv.env["PATH"] = os.pathsep.join((henv.env["PATH"], str(second.parent)))
    args = (diagnostic, "--host", "pi")

    report = _report(_diagnose(henv, repo, *args))
    assert report["readiness"]["host_binary"] == {"status": fallback_status, "version": "1.10.0"}
    assert ("missing_host_interpreter" in report["blockers"]) == (fallback_status == "unverified")

    second.unlink()
    report = _report(_diagnose(henv, repo, *args))
    assert report["readiness"]["host_binary"] == {"status": "unverified", "version": "1.10.0"}
    assert "missing_host_interpreter" in report["blockers"]


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    ("name", "target", "arguments", "status"),
    [
        pytest.param("env", "/bin/sh", (), "available", id="shell-named-env"),
        pytest.param(
            "env-alias", "/usr/bin/env", ("nonexistent-fixture-cmd",), "unverified", id="env-alias"
        ),
    ],
)
def test_pi_diagnostics_classify_resolved_env_interpreter(
    hermetic_env: HermeticEnv,
    repo: Path,
    diagnostic: str,
    name: str,
    target: str,
    arguments: tuple[str, ...],
    status: str,
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    interpreter = henv.root / "bin" / name
    interpreter.symlink_to(target)
    shebang = " ".join((str(interpreter), *arguments))
    binary.write_text(f'#!{shebang}\nprintf "1.10.0\\n"\n', encoding="utf-8")

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
    assert report["readiness"]["host_binary"] == {"status": status, "version": "1.10.0"}
    assert ("missing_host_interpreter" in report["blockers"]) == (status == "unverified")


@pytest.mark.skipif(sys.platform != "linux", reason="Linux ELF env fixture")
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize("implementation", ["busybox", "toybox", "unknown"])
@pytest.mark.parametrize(
    ("env_arg", "status"),
    [
        pytest.param("-S /bin/true", "unverified", id="split-string"),
        pytest.param("-S -C . /bin/true", "unverified", id="chdir"),
        pytest.param("-vS /bin/true", "unverified", id="debug"),
        pytest.param("--split-string=/bin/true", "unverified", id="long-option"),
        pytest.param("/bin/true", "available", id="posix-command"),
    ],
)
def test_pi_diagnostics_restrict_non_gnu_env_options(
    hermetic_env: HermeticEnv,
    repo: Path,
    diagnostic: str,
    implementation: str,
    env_arg: str,
    status: str,
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    env_binary = henv.root / "bin" / "env"
    target = env_binary if implementation == "unknown" else env_binary.with_name(implementation)
    # Option strings alone do not identify a GNU coreutils executable.
    target.write_bytes(_elf_fixture() + b"\x00debug\x00chdir\x00split-string\x00")
    target.chmod(0o700)
    if target != env_binary:
        env_binary.symlink_to(target.name)
    binary.write_text(f"#!{env_binary} {env_arg}\n", encoding="utf-8")

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
    assert report["readiness"]["host_binary"] == {"status": status, "version": "1.10.0"}
    assert ("missing_host_interpreter" in report["blockers"]) == (status == "unverified")


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    ("payload", "env_arg", "hardlinked", "status"),
    [
        pytest.param(
            b"GNU coreutils compat(uutils coreutils) 0.10.0"
            b"ignore-environmentchdirsplit-stringdebugargv0block-signal",
            "-S --chd . --block-signal=TERM /bin/true",
            False,
            "available",
            id="uutils-full-with-gnu-mention",
        ),
        pytest.param(
            b"(uutils coreutils) 0.7.0ignore-environmentchdirsplit-string",
            "-S --block-signal=TERM /bin/true",
            False,
            "unverified",
            id="uutils-missing-block-signal",
        ),
        pytest.param(
            b"(uutils coreutils) 0.7.0ignore-environmentchdirsplit-string",
            "-S --unknown-option /bin/true",
            False,
            "unverified",
            id="uutils-unknown-option",
        ),
        pytest.param(
            b"(uutils coreutils) 0.7.0ignore-environmentchdirsplit-string",
            "-S /bin/true",
            True,
            "unverified",
            id="uutils-user-hardlink-rejected",
        ),
    ],
)
def test_pi_diagnostics_inspect_uutils_coreutils_env_options(
    hermetic_env: HermeticEnv,
    repo: Path,
    diagnostic: str,
    payload: bytes,
    env_arg: str,
    hardlinked: bool,
    status: str,
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    env_binary = henv.root / "bin" / "env"
    env_binary.write_bytes(_elf_fixture() + payload)
    env_binary.chmod(0o700)
    if hardlinked:
        os.link(env_binary, henv.root / "bin" / "env-hardlink")
    binary.write_text(f"#!{env_binary} {env_arg}\n", encoding="utf-8")

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
    assert report["readiness"]["host_binary"] == {"status": status, "version": "1.10.0"}
    assert ("missing_host_interpreter" in report["blockers"]) == (status == "unverified")


def test_env_capability_binary_stat_allows_only_unwritable_root_multicall_hardlinks() -> None:
    from sheba.shim_state import _ENV_MAX_SCAN_BYTES, _is_trusted_env_binary_stat

    def _stat(mode: int, nlink: int, uid: int, size: int = 12 * 1024 * 1024) -> os.stat_result:
        return os.stat_result((mode, 1, 1, nlink, uid, 0, size, 0, 0, 0))

    assert _is_trusted_env_binary_stat(_stat(0o100755, 80, 0))
    assert not _is_trusted_env_binary_stat(_stat(0o100775, 80, 0))
    assert not _is_trusted_env_binary_stat(_stat(0o100757, 80, 0))
    assert not _is_trusted_env_binary_stat(_stat(0o100700, 2, 1000))
    assert not _is_trusted_env_binary_stat(_stat(0o100755, 1, 0, _ENV_MAX_SCAN_BYTES + 1))


@pytest.mark.skipif(sys.platform != "linux", reason="Linux BINPRM_BUF_SIZE=256 rules")
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    ("leading", "path_size", "suffix", "status"),
    [
        pytest.param(b"", 254, b"\n", "unverified", id="254-newline"),
        pytest.param(b"", 254, b"", "unverified", id="254-eof"),
        pytest.param(b"", 254, b" arg\n", "unverified", id="254-argument"),
        pytest.param(b"", 253, b"\n", "available", id="253-newline"),
        pytest.param(b"", 253, b" arg\n", "available", id="253-argument"),
        pytest.param(b"", 253, b"", "available", id="253-eof"),
        pytest.param(b"  ", 252, b"\n", "unverified", id="252-leading-spaces"),
        pytest.param(b"  ", 251, b"\n", "available", id="251-leading-spaces"),
    ],
)
def test_pi_diagnostics_check_linux_shebang_path_boundary(
    hermetic_env: HermeticEnv,
    repo: Path,
    diagnostic: str,
    leading: bytes,
    path_size: int,
    suffix: bytes,
    status: str,
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    base = henv.root / "bin"
    pad = path_size - len(os.fsencode(base)) - 1
    assert 0 < pad <= 255, "fixture directory must leave room for the interpreter basename"
    interpreter = base / ("i" * pad)
    interpreter.symlink_to("/bin/true")
    binary.write_bytes(b"#!" + leading + os.fsencode(interpreter) + suffix)

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
    assert report["readiness"]["host_binary"] == {"status": status, "version": "1.10.0"}
    assert ("missing_host_interpreter" in report["blockers"]) == (status == "unverified")


@pytest.mark.skipif(sys.platform != "linux", reason="Linux BINPRM_BUF_SIZE=256 rules")
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    ("shebang", "status"),
    [
        pytest.param(b"#!/bin/true " + b"a" * 300 + b"\n", "available", id="long-argument"),
        pytest.param(
            b"#!/usr/bin/env -S " + b"A=1 " * 60 + b"/bin/true\n",
            "unverified",
            id="truncated-env-command",
        ),
        pytest.param(b"#!/bin/true\x00/nonexistent\n", "available", id="nul-after-interpreter"),
    ],
)
def test_pi_diagnostics_check_linux_shebang_truncation(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, shebang: bytes, status: str
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    binary.write_bytes(shebang)

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
    assert report["readiness"]["host_binary"] == {"status": status, "version": "1.10.0"}
    assert ("missing_host_interpreter" in report["blockers"]) == (status == "unverified")


@pytest.mark.skipif(sys.platform != "linux", reason="Linux binfmt_script trailing whitespace rules")
@pytest.mark.parametrize("diagnostic", ("check", "doctor"))
@pytest.mark.parametrize(
    ("shebang", "runner_name", "status"),
    [
        pytest.param(b"#!/usr/bin/env p53-runner ", "p53-runner ", "available", id="space-eof"),
        pytest.param(
            b"#!/usr/bin/env p53-runner \x00unused\n", "p53-runner ", "available", id="space-nul"
        ),
        pytest.param(
            b"#!/usr/bin/env p53-runner \n", "p53-runner ", "unverified", id="space-newline"
        ),
        pytest.param(b"#!/usr/bin/env p53-tab\t", "p53-tab\t", "available", id="tab-eof"),
        pytest.param(b"#!/usr/bin/env p53-tab\t\n", "p53-tab\t", "unverified", id="tab-newline"),
        pytest.param(
            b"#!/usr/bin/env p53-runner".ljust(255, b" "),
            "p53-runner",
            "available",
            id="255-byte-trimmed-runner",
        ),
        pytest.param(
            b"#!/usr/bin/env p53-runner".ljust(255, b" "),
            "p53-runner ",
            "unverified",
            id="255-byte-space-runner",
        ),
        pytest.param(
            b"#!/usr/bin/env p53-runner".ljust(256, b" "),
            "p53-runner",
            "available",
            id="256-byte-trimmed-runner",
        ),
        pytest.param(
            b"#!/usr/bin/env p53-runner".ljust(256, b" "),
            "p53-runner ",
            "unverified",
            id="256-byte-space-runner",
        ),
        pytest.param(b"#!/usr/bin/env   ", None, "unverified", id="no-command"),
    ],
)
def test_pi_diagnostics_check_linux_shebang_trailing_whitespace(
    hermetic_env: HermeticEnv,
    repo: Path,
    diagnostic: str,
    shebang: bytes,
    runner_name: str | None,
    status: str,
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    if runner_name is not None:
        (henv.root / "bin" / runner_name).symlink_to("/bin/true")
    binary.write_bytes(shebang)

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
    assert report["readiness"]["host_binary"] == {"status": status, "version": "1.10.0"}
    assert ("missing_host_interpreter" in report["blockers"]) == (status == "unverified")


@pytest.mark.skipif(sys.platform != "linux", reason="Linux BINPRM_BUF_SIZE=256 NUL rules")
@pytest.mark.parametrize("diagnostic", ("check", "doctor"))
@pytest.mark.parametrize(
    ("shebang", "runner_name", "status"),
    [
        pytest.param(
            b"#!/usr/bin/env".ljust(244) + b"p53-runner \x00",
            "p53-runner",
            "available",
            id="nul-255-bare-runner",
        ),
        pytest.param(
            b"#!/usr/bin/env".ljust(244) + b"p53-runner \x00",
            "p53-runner ",
            "unverified",
            id="nul-255-space-runner",
        ),
        pytest.param(
            b"#!/usr/bin/env".ljust(243) + b"p53-runner \x00\x00",
            "p53-runner ",
            "available",
            id="nul-254-space-runner",
        ),
        pytest.param(
            b"#!/usr/bin/env".ljust(243) + b"p53-runner \x00\x00",
            "p53-runner",
            "unverified",
            id="nul-254-bare-runner",
        ),
    ],
)
def test_pi_diagnostics_check_linux_shebang_nul_at_buffer_end(
    hermetic_env: HermeticEnv,
    repo: Path,
    diagnostic: str,
    shebang: bytes,
    runner_name: str,
    status: str,
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    (henv.root / "bin" / runner_name).symlink_to("/bin/true")
    binary.write_bytes(shebang)

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
    assert report["readiness"]["host_binary"] == {"status": status, "version": "1.10.0"}
    assert ("missing_host_interpreter" in report["blockers"]) == (status == "unverified")


@pytest.mark.skipif(sys.platform != "linux", reason="Linux BINPRM_BUF_SIZE=256 NUL rules")
@pytest.mark.parametrize("diagnostic", ("check", "doctor"))
@pytest.mark.parametrize(
    ("shebang", "status"),
    [
        pytest.param(b"#!/bin/true\x00" + b"x" * 256, "available", id="nul-before-nonspace"),
        pytest.param(b"#!/bin/true\x00" + b" " * 256, "available", id="nul-before-space"),
        pytest.param(None, "unverified", id="254-byte-path-without-nul"),
    ],
)
def test_pi_diagnostics_check_linux_shebang_early_nul(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, shebang: bytes | None, status: str
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    if shebang is None:
        base = henv.root / "bin"
        pad = 254 - len(os.fsencode(base)) - 1
        assert 1 < pad <= 255, "fixture directory must leave room for the interpreter basenames"
        interpreter = base / ("i" * pad)
        interpreter.symlink_to("/bin/true")
        # Make the truncated path executable too, so accepting it fails the test.
        interpreter.with_name(interpreter.name[:-1]).symlink_to("/bin/true")
        shebang = b"#!" + os.fsencode(interpreter) + b"\n"
    binary.write_bytes(shebang)

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
    assert report["readiness"]["host_binary"] == {"status": status, "version": "1.10.0"}
    assert ("missing_host_interpreter" in report["blockers"]) == (status == "unverified")


@pytest.mark.skipif(sys.platform != "linux", reason="Linux BINPRM_BUF_SIZE=256 rules")
@pytest.mark.parametrize("diagnostic", ("check", "doctor"))
@pytest.mark.parametrize(
    ("shebang", "status"),
    [
        pytest.param(b"#!/bin/true".ljust(255) + b"x\n", "available", id="space-padded-255"),
        pytest.param(
            b"#!/bin/true" + b"\t" * (255 - len(b"#!/bin/true")) + b"x\n",
            "available",
            id="tab-padded-255",
        ),
        pytest.param(b"#!/bin/true".ljust(254) + b"x\n", "available", id="space-padded-254"),
        pytest.param(b"#!/usr/bin/env".ljust(255) + b"x\n", "unverified", id="env-command-at-255"),
    ],
)
def test_pi_diagnostics_check_linux_shebang_padded_argument_boundary(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, shebang: bytes, status: str
) -> None:
    # The env control would resolve x if the argument at byte 255 were retained.
    (hermetic_env.root / "bin" / "x").symlink_to("/bin/true")
    binary = _install_pi_package(hermetic_env)
    binary.write_bytes(shebang)

    report = _report(_diagnose(hermetic_env, repo, diagnostic, "--host", "pi"))
    assert report["readiness"]["host_binary"] == {"status": status, "version": "1.10.0"}
    assert ("missing_host_interpreter" in report["blockers"]) == (status == "unverified")


@pytest.mark.skipif(sys.platform != "linux", reason="Linux BINPRM_BUF_SIZE=256 rules")
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
def test_pi_diagnostics_check_linux_shebang_nul_in_missing_interpreter(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    interpreter = henv.root / "bin" / "tr"
    # Use a fixture directory because /bin/tr can be executable on the test host.
    interpreter.with_name("true").symlink_to("/bin/true")
    binary.write_bytes(b"#!" + os.fsencode(interpreter) + b"\x00ue\n")

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
    assert report["readiness"]["host_binary"] == {"status": "unverified", "version": "1.10.0"}
    assert "missing_host_interpreter" in report["blockers"]


@pytest.mark.skipif(sys.platform != "linux", reason="Linux shebang recursion boundary")
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    ("script_count", "final_interpreter", "status"),
    [
        pytest.param(5, "/bin/true", "available", id="five-direct"),
        pytest.param(5, "/usr/bin/env /bin/true", "available", id="five-via-env"),
        pytest.param(6, "/bin/true", "unverified", id="six-direct"),
    ],
)
def test_pi_diagnostics_check_shebang_chain_boundary(
    hermetic_env: HermeticEnv,
    repo: Path,
    diagnostic: str,
    script_count: int,
    final_interpreter: str,
    status: str,
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    scripts = [binary, *(henv.root / "bin" / f"w{i}" for i in range(1, script_count))]
    for script, interpreter in zip(scripts, [*scripts[1:], final_interpreter], strict=True):
        script.write_text(f"#!{interpreter}\n", encoding="utf-8")
        script.chmod(0o700)

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
    assert report["readiness"]["host_binary"] == {"status": status, "version": "1.10.0"}
    assert ("missing_host_interpreter" in report["blockers"]) == (status == "unverified")


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    ("via_env", "status"), [(False, "unverified"), (True, "available")], ids=["direct", "env"]
)
def test_pi_diagnostics_distinguish_direct_and_env_plain_text_interpreters(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, via_env: bool, status: str
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    node = henv.root / "bin" / "node"
    node.write_text("exit 0\n", encoding="utf-8")
    node.chmod(0o755)
    interpreter = "/usr/bin/env node" if via_env else str(node)
    binary.write_text(f"#!{interpreter}\n", encoding="utf-8")

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
    assert report["readiness"]["host_binary"] == {"status": status, "version": "1.10.0"}
    assert ("missing_host_interpreter" in report["blockers"]) == (status == "unverified")


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    "shebang",
    [
        pytest.param("#!/usr/bin/env node", id="env"),
        pytest.param("#!/nonexistent/interp", id="direct"),
    ],
)
def test_pi_diagnostics_report_shebang_interpreter_readiness(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, shebang: str
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    binary.write_text(shebang + "\n", encoding="utf-8")
    henv.write_host_toml(_CONFIG_V1 + f"\n[hosts.pi]\nbinary = {json.dumps(str(binary))}\n")
    system_path = "/usr/bin:/bin"
    if shutil.which("node", path=system_path) is None:
        henv.env["PATH"] = system_path

    args = (diagnostic, "--host", "pi")
    report = _report(_diagnose(henv, repo, *args))
    assert report["readiness"]["host_binary"] == {"status": "unverified", "version": "1.10.0"}
    assert "missing_host_interpreter" in report["blockers"]

    if shebang == "#!/usr/bin/env node":
        node = make_fake_host_binary(henv.root / "node-bin", "node", henv.root / "node-invoked")
        henv.env["PATH"] = os.pathsep.join((str(node.parent), henv.env["PATH"]))
        report = _report(_diagnose(henv, repo, *args))
        assert report["readiness"]["host_binary"] == {"status": "available", "version": "1.10.0"}
        assert "missing_host_interpreter" not in report["blockers"]


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    ("env_arg", "status"),
    [
        pytest.param("-S /bin/true", "available", id="system-env-absolute-command"),
        pytest.param("-S ${HOME}/bin/node", "available", id="unquoted-home"),
        pytest.param('-S "${HOME}/bin/node"', "available", id="double-quoted-home"),
        pytest.param("-iS PATH=${HOME}/bin node", "available", id="bundled-path-assignment"),
        pytest.param("-S '${HOME}/bin/node'", "unverified", id="single-quoted-home"),
        pytest.param(r"-S no\de", "unverified", id="invalid-escape"),
        pytest.param("-S node \\", "unverified", id="trailing-backslash"),
        pytest.param(r'-S node "\c"', "unverified", id="quoted-stop-escape"),
        pytest.param("-S node $HOME/bin/node", "unverified", id="unbraced-variable"),
        pytest.param("-S node ${1BAD}/node", "unverified", id="invalid-variable-name"),
        pytest.param("-S --unknown-option node", "unverified", id="unknown-long-option"),
        pytest.param("-S -Z node", "unverified", id="unknown-short-option"),
        pytest.param("-S -0 node", "unverified", id="null-with-command"),
        pytest.param("-S -u", "unverified", id="missing-unset-argument"),
        pytest.param("-S -C /no/such/dir node", "unverified", id="missing-chdir-target"),
    ],
)
def test_pi_diagnostics_validate_env_split_shebang(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, env_arg: str, status: str
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    binary.write_text(f"#!/usr/bin/env {env_arg}\n", encoding="utf-8")
    # Keep node on PATH so malformed options and arguments must fail during parsing.
    node = make_fake_host_binary(henv.home / "bin", "node", henv.root / "node-invoked")
    henv.env["PATH"] = os.pathsep.join((henv.env["PATH"], str(node.parent)))

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
    assert report["readiness"]["host_binary"] == {"status": status, "version": "1.10.0"}
    assert ("missing_host_interpreter" in report["blockers"]) == (status == "unverified")


@pytest.fixture
def gnu_env_split() -> None:
    reason = "requires GNU env -S with variable expansion on Linux"
    if sys.platform != "linux" or not os.access("/usr/bin/env", os.X_OK):
        pytest.skip(reason)
    native = run(
        ["/usr/bin/env", "-S", "${SHEBA_TEST_ENV} --version"],
        env={"SHEBA_TEST_ENV": "/usr/bin/env", "LC_ALL": "C"},
        capture_output=True,
        check=False,
        timeout=20,
    )
    if native.returncode != 0 or b"GNU coreutils" not in native.stdout:
        pytest.skip(reason)


@pytest.mark.usefixtures("gnu_env_split")
@pytest.mark.parametrize("whitespace", ("\r", "\v", "\f"), ids=("cr", "vt", "ff"))
def test_pi_diagnostics_accept_env_split_leading_whitespace(
    hermetic_env: HermeticEnv, repo: Path, whitespace: str
) -> None:
    binary = _install_pi_package(hermetic_env, entrypoint="pi")
    binary.write_text(
        f"#!/usr/bin/env -S {whitespace}/bin/sh\nprintf 'pi 1.10.0\\n'\n",
        encoding="utf-8",
    )

    for diagnostic in ("check", "doctor"):
        report = _report(_diagnose(hermetic_env, repo, diagnostic, "--host", "pi"))
        assert report["readiness"]["host_binary"] == {"status": "available", "version": "1.10.0"}
        assert report["blockers"] == []

    launched = run(
        [str(binary), "--version"],
        cwd=repo,
        env=hermetic_env.env,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    _assert_exit(launched, 0)
    assert launched.stdout == "pi 1.10.0\n"


@pytest.mark.usefixtures("gnu_env_split")
@pytest.mark.parametrize("whitespace", ("\r", "\v", "\f"), ids=("cr", "vt", "ff"))
def test_pi_diagnostics_preserve_env_split_whitespace_after_assignment(
    hermetic_env: HermeticEnv, repo: Path, whitespace: str
) -> None:
    binary = _install_pi_package(hermetic_env, entrypoint="pi")
    binary.write_text(f"#!/usr/bin/env -S FOO=1 {whitespace}/bin/sh\n", encoding="utf-8")

    for diagnostic in ("check", "doctor"):
        report = _report(_diagnose(hermetic_env, repo, diagnostic, "--host", "pi"))
        assert report["readiness"]["host_binary"] == {"status": "unverified", "version": "1.10.0"}
        assert "missing_host_interpreter" in report["blockers"]


@pytest.mark.usefixtures("gnu_env_split")
def test_pi_diagnostics_use_configured_agent_dir_for_interpreter(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv, package_name="@mariozechner/pi-coding-agent")
    binary.write_text("#!/usr/bin/env node\n", encoding="utf-8")
    node = henv.root / "bin" / "node"
    node.write_text(
        """#!/usr/bin/env -S ${PI_CODING_AGENT_DIR}/bin/sh
for arg in "$@"; do
    if [ "$arg" = --version ]; then
        printf '1.10.0\\n'
        exit 0
    fi
done
exit 1
""",
        encoding="utf-8",
    )
    node.chmod(0o700)
    agent_dir = henv.root / "configured-agent"
    configured_shell = agent_dir / "bin" / "sh"
    configured_shell.parent.mkdir(mode=0o700, parents=True)
    configured_shell.symlink_to("/bin/sh")
    henv.write_host_toml(
        _CONFIG_V1
        + f"\n[hosts.pi]\nbinary = {json.dumps(str(binary))}\n"
        + f"agent_dir = {json.dumps(str(agent_dir))}\n"
    )

    _assert_exit(run_sheba_subprocess(["export-bin"], henv.env, cwd=repo), 0)
    for diagnostic in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
        assert report["readiness"]["host_binary"] == {"status": "available", "version": "1.10.0"}
        assert report["blockers"] == []
        assert report["shim"]["status"] == "current"

    launched = run(
        [str(henv.sheba_bin_dir / "sheba-pi"), "--offline", "--version"],
        cwd=repo,
        env=henv.env,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    _assert_exit(launched, 0)
    assert launched.stdout == "1.10.0\n"

    caller_shell = henv.pi_agent_dir / "bin" / "sh"
    caller_shell.parent.mkdir(mode=0o700)
    configured_shell.rename(caller_shell)
    for diagnostic in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
        assert report["readiness"]["host_binary"] == {"status": "unverified", "version": "1.10.0"}
        assert "missing_host_interpreter" in report["blockers"]


@pytest.mark.usefixtures("gnu_env_split")
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
def test_pi_diagnostics_preserve_unset_home_for_interpreter(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(
        henv, entrypoint="bin/pi", package_name="@mariozechner/pi-coding-agent"
    )
    binary.write_text("#!/usr/bin/env -S ${HOME}/bin/sh\n", encoding="utf-8")
    henv.write_host_toml(_CONFIG_V1 + f"\n[hosts.pi]\nbinary = {json.dumps(str(binary))}\n")

    del henv.env["HOME"]
    with synthetic_passwd_home(henv) as child:
        _assert_exit(run_sheba_subprocess(["export-bin"], child.env, cwd=repo), 0)
    args = (diagnostic, "--host", "pi")
    with synthetic_passwd_home(henv) as child:
        available = _report(_diagnose(child, repo, *args))
    assert available["readiness"]["host_binary"] == {"status": "available", "version": "1.10.0"}
    assert available["blockers"] == []
    assert available["shim"]["status"] == "current"

    henv.env["HOME"] = str(henv.root / "missing-home")
    unverified = _report(_diagnose(henv, repo, *args))
    assert unverified["readiness"]["host_binary"] == {"status": "unverified", "version": "1.10.0"}
    assert "missing_host_interpreter" in unverified["blockers"]


def test_internal_paths_fall_back_to_process_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sheba import safeio, shim_state

    monkeypatch.setenv("HOME", str(tmp_path))
    home = Path.home()
    env: dict[str, str] = {}
    assert safeio.resolve_state_dir(env) == home / ".local" / "state" / "sheba"
    assert shim_state.resolve_bin_dir(env, None)[0] == home / ".local" / "share" / "sheba" / "bin"
    assert env == {}

    for home_override in ("", "/custom"):
        override_env = {"HOME": home_override}
        assert safeio.resolve_home_dir(override_env) == home_override
        assert override_env == {"HOME": home_override}


@pytest.mark.usefixtures("gnu_env_split")
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
def test_pi_diagnostics_scrub_unauthorized_interpreter_env_var(
    hermetic_env: HermeticEnv, repo: Path, public_catalog: None, diagnostic: str
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    binary.write_text("#!/usr/bin/env node\n", encoding="utf-8")
    node = henv.root / "bin" / "node"
    node.write_text("#!/usr/bin/env -S ${PRIVATE_HELPER_DIR}/bin/sh_custom\n", encoding="utf-8")
    node.chmod(0o700)
    helper_dir = henv.root / "private-helper"
    shell = helper_dir / "bin" / "sh_custom"
    shell.parent.mkdir(mode=0o700, parents=True)
    shell.symlink_to("/bin/sh")
    henv.env["PRIVATE_HELPER_DIR"] = str(helper_dir)
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.priv]
protocol = "openai-compatible"
auth_kind = "api-key"
base_url = "https://priv.example.invalid/v1"
env_var = "PRIVATE_HELPER_DIR"
visibility = "granted-projects"
"""
    )
    _write_project(repo, 'default_model = "public-fast"\n')

    args = (diagnostic, "--host", "pi")
    before = _report(_diagnose(henv, repo, *args))
    assert before["readiness"]["host_binary"] == {"status": "unverified", "version": "1.10.0"}
    assert "missing_host_interpreter" in before["blockers"]

    assert _report(_grant(henv, repo, "provider:priv"))["scopes"] == ["provider:priv"]
    after = _report(_diagnose(henv, repo, *args))
    assert after["readiness"]["host_binary"] == {"status": "available", "version": "1.10.0"}
    assert "missing_host_interpreter" not in after["blockers"]


@pytest.mark.usefixtures("gnu_env_split")
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
def test_codex_diagnostics_use_configured_home_for_interpreter(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str
) -> None:
    henv = hermetic_env
    binary, _ = _install_codex_package(henv, standalone=False)
    binary.write_text("#!/usr/bin/env -S ${CODEX_HOME}/bin/sh\n", encoding="utf-8")
    codex_home = henv.root / "configured-codex"
    configured_shell = codex_home / "bin" / "sh"
    configured_shell.parent.mkdir(mode=0o700, parents=True)
    configured_shell.symlink_to("/bin/sh")
    henv.write_host_toml(
        _CONFIG_V1
        + f"\n[hosts.codex]\nbinary = {json.dumps(str(binary))}\n"
        + f"codex_home = {json.dumps(str(codex_home))}\n"
    )

    args = (diagnostic, "--host", "codex")
    available = _report(_diagnose(henv, repo, *args))
    assert available["readiness"]["host_binary"] == {"status": "available", "version": "0.179.0"}
    assert available["blockers"] == []

    caller_shell = henv.codex_home / "bin" / "sh"
    caller_shell.parent.mkdir(mode=0o700)
    configured_shell.rename(caller_shell)
    unverified = _report(_diagnose(henv, repo, *args))
    assert unverified["readiness"]["host_binary"] == {"status": "unverified", "version": "0.179.0"}
    assert "missing_host_interpreter" in unverified["blockers"]


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    ("env_args", "status"),
    [
        pytest.param("-- PATH=/usr/bin:/bin sh", "available", id="end-of-options"),
        pytest.param("-- - PATH=/usr/bin:/bin sh", "available", id="bare-dash-after-options"),
        pytest.param("NOTE=ok -i sh", "unverified", id="option-after-assignment"),
        pytest.param("- -i sh", "unverified", id="option-after-bare-dash"),
        pytest.param("-C '' sh", "unverified", id="empty-chdir"),
        pytest.param("-i -u BAD=NAME /bin/sh", "available", id="ignore-before-invalid-unset"),
        pytest.param("-u BAD=NAME -i /bin/sh", "available", id="ignore-after-invalid-unset"),
        pytest.param("-u BAD=NAME - /bin/sh", "available", id="dash-after-invalid-unset"),
        pytest.param("-u BAD=NAME /bin/sh", "unverified", id="invalid-unset"),
    ],
)
def test_pi_diagnostics_follow_gnu_env_argument_order(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, env_args: str, status: str
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    binary.write_text(f"#!/usr/bin/env -S {env_args}\n", encoding="utf-8")
    henv.env["PATH"] += ":/usr/bin:/bin"
    assert shutil.which("sh", path=henv.env["PATH"]) is not None

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
    assert report["readiness"]["host_binary"] == {"status": status, "version": "1.10.0"}
    assert ("missing_host_interpreter" in report["blockers"]) == (status == "unverified")


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    ("env_command", "status"),
    [
        pytest.param("absent-fixture-command", "unverified", id="missing-command"),
        pytest.param("/bin/sh", "available", id="absolute-command"),
    ],
)
def test_pi_diagnostics_inspect_symlinked_env_interpreter(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, env_command: str, status: str
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    wrapper = henv.root / "bin" / "env-wrapper"
    wrapper.symlink_to("/usr/bin/env")
    binary.write_text(f"#!{wrapper} {env_command}\n", encoding="utf-8")

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
    assert report["readiness"]["host_binary"] == {"status": status, "version": "1.10.0"}
    assert report["blockers"] == (["missing_host_interpreter"] if status == "unverified" else [])


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
def test_pi_diagnostics_reject_zero_byte_executable(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    binary.write_bytes(b"")
    binary.chmod(0o755)

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
    assert report["readiness"]["host_binary"] == {"status": "unverified", "version": "1.10.0"}
    assert "missing_host_interpreter" in report["blockers"]


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
def test_pi_diagnostics_search_cwd_for_node_with_empty_path(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    binary.write_text("#!/usr/bin/env node\n", encoding="utf-8")
    henv.write_host_toml(_CONFIG_V1 + f"\n[hosts.pi]\nbinary = {json.dumps(str(binary))}\n")
    henv.env["PATH"] = ""
    node = make_fake_host_binary(repo, "node", henv.root / "node-invoked")

    args = (diagnostic, "--host", "pi")
    report = _report(_diagnose(henv, repo, *args))
    assert report["readiness"]["host_binary"] == {"status": "available", "version": "1.10.0"}
    assert "missing_host_interpreter" not in report["blockers"]

    node.unlink()
    report = _report(_diagnose(henv, repo, *args))
    assert report["readiness"]["host_binary"] == {"status": "unverified", "version": "1.10.0"}
    assert "missing_host_interpreter" in report["blockers"]


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
def test_pi_diagnostics_search_cwd_for_host_with_empty_path(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    binary.write_bytes(b"#!/usr/bin/env node\n")
    pi = (henv.root / "bin" / "pi").rename(repo / "pi")
    make_fake_host_binary(repo, "node", henv.root / "node-invoked")
    henv.env["PATH"] = ""

    args = (diagnostic, "--host", "pi")
    report = _report(_diagnose(henv, repo, *args))
    assert report["readiness"]["host_binary"] == {"status": "available", "version": "1.10.0"}
    assert report["blockers"] == []

    pi.unlink()
    report = _report(_diagnose(henv, repo, *args))
    assert report["readiness"]["host_binary"] == {"status": "missing", "version": None}


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    "path",
    [pytest.param("tools:/usr/bin:/bin", id="relative-path"), pytest.param("", id="empty-path")],
)
def test_pi_diagnostics_resolve_path_in_colon_worktree(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, path: str
) -> None:
    henv = hermetic_env
    worktree = henv.root / "work:tree"
    _add_detached_worktree(henv, repo, worktree)
    binary = _install_pi_package(henv)
    binary.write_text("#!/usr/bin/env node\n", encoding="utf-8")
    tools = worktree / "tools" if path else worktree
    node = make_fake_host_binary(tools, "node")
    (henv.root / "bin" / "pi").rename(tools / "pi")
    henv.env["PATH"] = path

    args = (diagnostic, "--host", "pi", "--cwd", str(worktree))
    report = _report(_diagnose(henv, repo, *args))
    assert report["readiness"]["host_binary"] == {"status": "available", "version": "1.10.0"}
    assert "missing_host_interpreter" not in report["blockers"]

    # The worktree's node takes precedence even if the system path also provides node.
    node.write_text("#!/no/such/audit-interpreter\n", encoding="utf-8")
    report = _report(_diagnose(henv, repo, *args))
    assert report["readiness"]["host_binary"] == {"status": "unverified", "version": "1.10.0"}
    assert "missing_host_interpreter" in report["blockers"]


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    ("host", "relative_path", "env_arg", "status_with_node"),
    [
        pytest.param("pi", True, "node", "available", id="pi-relative"),
        pytest.param("codex", False, "node", "available", id="codex-absolute"),
        pytest.param("codex", True, "node", "available", id="codex-relative"),
        pytest.param("codex", False, '-S "node" --no-warnings', "available", id="codex-env-split"),
        pytest.param(
            "codex", False, "node --no-warnings", "unverified", id="codex-env-single-argument"
        ),
        pytest.param("codex", False, "node\r", "unverified", id="codex-env-crlf"),
        pytest.param("codex", False, "-S node\r", "unverified", id="codex-env-split-crlf"),
        pytest.param(
            "codex", False, r"-S node\_--no-warnings", "available", id="codex-env-split-underscore"
        ),
    ],
)
def test_diagnostics_resolve_npm_wrapper_node_interpreter(
    hermetic_env: HermeticEnv,
    repo: Path,
    diagnostic: str,
    host: str,
    relative_path: bool,
    env_arg: str,
    status_with_node: str,
) -> None:
    henv = hermetic_env
    if host == "pi":
        binary = _install_pi_package(henv)
        version = "1.10.0"
    else:
        package = henv.root / "codex-package"
        binary = package / "bin" / "codex.js"
        version = "0.179.0"
        _write_private_text(
            package / "package.json",
            json.dumps(
                {"name": "@openai/codex", "version": version, "bin": {"codex": "bin/codex.js"}}
            ),
        )
    binary.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    binary.write_bytes(f"#!/usr/bin/env {env_arg}\n".encode("ascii"))
    binary.chmod(0o700)
    henv.write_host_toml(_CONFIG_V1 + f"\n[hosts.{host}]\nbinary = {json.dumps(str(binary))}\n")

    node_free_path = "/usr/bin:/bin"
    if shutil.which("node", path=node_free_path) is not None:
        node_free_path = henv.env["PATH"]
    tools = henv.root / "caller" / "tools"
    make_fake_host_binary(tools, "node", henv.root / "node-invoked")
    caller = repo
    args = (diagnostic, "--host", host)
    henv.env["PATH"] = node_free_path
    if relative_path:
        caller = tools.parent
        args += ("--cwd", str(repo))
        henv.env["PATH"] = os.pathsep.join((tools.name, node_free_path))

    report = _report(_diagnose(henv, caller, *args))
    assert report["readiness"]["host_binary"] == {"status": "unverified", "version": version}
    assert "missing_host_interpreter" in report["blockers"]

    repo_tools = repo / "tools"
    tools.rename(repo_tools)
    if not relative_path:
        henv.env["PATH"] = os.pathsep.join((str(repo_tools), node_free_path))
    report = _report(_diagnose(henv, caller, *args))
    assert report["readiness"]["host_binary"] == {"status": status_with_node, "version": version}
    assert report["blockers"] == (
        ["missing_host_interpreter"] if status_with_node == "unverified" else []
    )


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    ("host", "package_name", "version"),
    [("pi", "@earendil-works/pi-coding-agent", "1.10.0"), ("codex", "@openai/codex", "0.179.0")],
)
@pytest.mark.parametrize(
    "node_shebang",
    [
        pytest.param("#!/no/such/audit-interpreter", id="missing-nested-interpreter"),
        pytest.param("#!/usr/bin/env node", id="interpreter-cycle"),
    ],
)
def test_diagnostics_reject_unusable_node_interpreter_chain(
    hermetic_env: HermeticEnv,
    repo: Path,
    diagnostic: str,
    host: str,
    package_name: str,
    version: str,
    node_shebang: str,
) -> None:
    henv = hermetic_env
    tools = henv.root / "bin"
    binary = make_fake_host_binary(tools, host)
    binary.write_text("#!/usr/bin/env node\n", encoding="utf-8")
    _write_private_text(
        tools / "package.json",
        json.dumps({"name": package_name, "bin": {host: f"./{host}"}, "version": version}),
    )
    node = make_fake_host_binary(tools, "node")
    node.write_text(node_shebang + "\n", encoding="utf-8")

    report = _report(_diagnose(henv, repo, diagnostic, "--host", host))
    assert report["readiness"]["host_binary"] == {"status": "unverified", "version": version}
    assert "missing_host_interpreter" in report["blockers"]


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() == 0, reason="requires a non-root POSIX user"
)
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    ("host", "package_name", "version"),
    [("pi", "@earendil-works/pi-coding-agent", "1.10.0"), ("codex", "@openai/codex", "0.179.0")],
)
def test_diagnostics_reject_execute_only_node_and_empty_shebang(
    hermetic_env: HermeticEnv,
    repo: Path,
    diagnostic: str,
    host: str,
    package_name: str,
    version: str,
) -> None:
    henv = hermetic_env
    tools = henv.root / "bin"
    binary = make_fake_host_binary(tools, host)
    binary.write_text("#!/usr/bin/env node\n", encoding="utf-8")
    _write_private_text(
        tools / "package.json",
        json.dumps({"name": package_name, "bin": {host: f"./{host}"}, "version": version}),
    )
    node = tools / "node"
    node.write_text("#!/no/such/audit-interpreter\n", encoding="utf-8")
    args = (diagnostic, "--host", host)

    try:
        node.chmod(0o100)
        execute_only = _report(_diagnose(henv, repo, *args, unreadable=node))
    finally:
        node.chmod(0o700)

    binary.write_text("#!\n", encoding="utf-8")
    empty = _report(_diagnose(henv, repo, *args))
    for case, report in (("execute-only node", execute_only), ("empty shebang", empty)):
        assert report["readiness"]["host_binary"] == {
            "status": "unverified",
            "version": version,
        }, case
        assert "missing_host_interpreter" in report["blockers"], case


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
def test_pi_diagnostics_find_later_node_when_first_interpreter_is_missing(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    binary.write_text("#!/usr/bin/env node\n", encoding="utf-8")
    henv.write_host_toml(_CONFIG_V1 + f"\n[hosts.pi]\nbinary = {json.dumps(str(binary))}\n")
    first, second = henv.root / "first", henv.root / "second"
    for directory, interpreter in ((first, "/no/such/audit-interpreter"), (second, "/bin/sh")):
        node = directory / "node"
        _write_private_text(node, f"#!{interpreter}\n")
        node.chmod(0o700)
    henv.env["PATH"] = os.pathsep.join((str(first), str(second), "/usr/bin", "/bin"))

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))

    assert report["readiness"]["host_binary"] == {"status": "available", "version": "1.10.0"}
    assert "missing_host_interpreter" not in report["blockers"]


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize("nested", [False, True], ids=["path-entry-loop", "shebang-target-loop"])
def test_pi_diagnostics_stop_at_looping_node(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, nested: bool
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    binary.write_text("#!/usr/bin/env node\n", encoding="utf-8")
    second = make_fake_host_binary(henv.root / "second", "node")
    first = henv.root / "first"
    first.mkdir()
    node = first / "node"
    if nested:
        interpreter = first / "interpreter"
        interpreter.symlink_to(interpreter.name)
        node.write_text(f"#!{interpreter}\n", encoding="utf-8")
        node.chmod(0o700)
    else:
        node.symlink_to(node.name)
    henv.env["PATH"] = os.pathsep.join((str(first), str(second.parent), henv.env["PATH"]))

    args = (diagnostic, "--host", "pi")
    report = _report(_diagnose(henv, repo, *args))
    assert report["readiness"]["host_binary"] == {"status": "unverified", "version": "1.10.0"}
    assert "missing_host_interpreter" in report["blockers"]

    node.unlink()
    report = _report(_diagnose(henv, repo, *args))
    assert report["readiness"]["host_binary"] == {"status": "available", "version": "1.10.0"}
    assert "missing_host_interpreter" not in report["blockers"]


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() == 0, reason="requires a non-root POSIX user"
)
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
def test_pi_diagnostics_require_env_chdir_target_to_be_searchable(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    binary.write_text("#!/usr/bin/env -S -C locked /bin/sh\n", encoding="utf-8")
    locked = repo / "locked"
    locked.mkdir(mode=0o700)
    args = (diagnostic, "--host", "pi")

    try:
        locked.chmod(0o600)
        blocked = _report(_diagnose(henv, repo, *args))
        assert blocked["readiness"]["host_binary"] == {"status": "unverified", "version": "1.10.0"}
        assert "missing_host_interpreter" in blocked["blockers"]
    finally:
        locked.chmod(0o700)

    repaired = _report(_diagnose(henv, repo, *args))
    assert repaired["readiness"]["host_binary"] == {"status": "available", "version": "1.10.0"}
    assert repaired["blockers"] == []


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    "option",
    [
        pytest.param("--chd .", id="chdir-abbreviation"),
        pytest.param("--block-signal=TERM", id="block-signal"),
    ],
)
def test_pi_diagnostics_match_installed_env_option_support(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, option: str
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    binary.write_text(f"#!/usr/bin/env -S {option} /bin/sh\n", encoding="utf-8")
    status = "available"
    if option == "--block-signal=TERM":
        native = run(
            ["/usr/bin/env", "-S", f"{option} /bin/true"],
            cwd=repo,
            env=henv.env,
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        assert native.returncode in (0, 125), native.stderr
        if native.returncode == 125:
            status = "unverified"

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))

    assert report["readiness"]["host_binary"] == {"status": status, "version": "1.10.0"}
    assert ("missing_host_interpreter" in report["blockers"]) == (status == "unverified")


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


@pytest.mark.parametrize(
    ("default", "extension", "saved", "verdict", "source"),
    [
        pytest.param("always", False, False, "trusted", "pi-agent/settings.json", id="always"),
        pytest.param("never", False, False, "untrusted", "pi-agent/settings.json", id="never"),
        pytest.param("ask", False, False, "unverified", None, id="ask"),
        pytest.param("always", True, False, "unverified", None, id="extension-with-default"),
        pytest.param("ask", True, True, "unverified", None, id="extension-with-saved-verdict"),
    ],
)
def test_pi_diagnostics_observe_effective_default_project_trust(
    hermetic_env: HermeticEnv,
    repo: Path,
    default: str,
    extension: bool,
    saved: bool,
    verdict: str,
    source: str | None,
) -> None:
    henv = hermetic_env
    _write_private_text(
        henv.pi_agent_dir / "settings.json", json.dumps({"defaultProjectTrust": default})
    )
    _write_private_text(repo / _PI_SETTINGS, "{}\n")
    if saved:
        _write_private_text(
            henv.pi_agent_dir / "trust.json", json.dumps({str(repo.resolve()): True})
        )
    if extension:
        _write_private_text(
            henv.pi_agent_dir / "extensions" / "fixture.ts", "export default () => {};\n"
        )

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "pi"))
        assert report["readiness"]["native_trust"] == {"verdict": verdict, "source": source}


@pytest.mark.parametrize("default_trust", ["never", "ask"])
def test_pi_diagnostics_gate_project_selection_on_trust(
    hermetic_env: HermeticEnv, repo: Path, default_trust: str
) -> None:
    henv = hermetic_env
    _write_private_text(
        henv.pi_agent_dir / "settings.json",
        json.dumps(
            {
                "defaultProvider": "openai",
                "defaultModel": "gpt-4o",
                "defaultProjectTrust": default_trust,
            }
        ),
    )
    _write_private_text(repo / _PI_SETTINGS, '{"defaultModel": "gpt-4o-mini"}\n')

    for command in ("check", "doctor"):
        on_disk = _report(_diagnose(henv, repo, command, "--host", "pi"))["on_disk"]
        selection = (on_disk["provider"], on_disk["model"], on_disk["source"])
        if default_trust == "never":
            assert selection == ("openai", "gpt-4o", "pi-agent/settings.json")
            assert on_disk["config_observe_status"] == "passed"
        else:
            assert selection == (None, None, None)
            assert on_disk["config_observe_status"] == "unverified"


@pytest.mark.parametrize(
    ("agent_overrides", "project", "status", "selection"),
    [
        pytest.param(
            {}, {"defaultModel": "Review Two"}, "unverified", (None, None, None), id="model"
        ),
        pytest.param(
            {"defaultProvider": "Prov One", "defaultModel": "same-model"},
            {"defaultProvider": "Prov Two"},
            "unverified",
            (None, None, None),
            id="provider",
        ),
        pytest.param(
            {},
            {"defaultModel": "Review One"},
            "passed",
            ("openai", "<redacted>", "pi-agent/settings.json"),
            id="identical-model",
        ),
    ],
)
def test_pi_diagnostics_compare_raw_selection_when_project_trust_is_unresolved(
    hermetic_env: HermeticEnv,
    repo: Path,
    agent_overrides: dict[str, str],
    project: dict[str, str],
    status: str,
    selection: tuple[str | None, str | None, str | None],
) -> None:
    henv = hermetic_env
    agent = {
        "defaultProvider": "openai",
        "defaultModel": "Review One",
        "defaultProjectTrust": "ask",
    }
    _write_private_text(henv.pi_agent_dir / "settings.json", json.dumps(agent | agent_overrides))
    _write_private_text(repo / _PI_SETTINGS, json.dumps(project))

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "pi"))
        assert report["readiness"]["native_trust"] == {"verdict": "unverified", "source": None}
        on_disk = report["on_disk"]
        assert on_disk["config_observe_status"] == status
        assert (on_disk["provider"], on_disk["model"], on_disk["source"]) == selection


@pytest.mark.parametrize(
    ("agent_overrides", "project", "default_trust", "status"),
    [
        pytest.param({"defaultModel": 123}, {}, "always", "failed", id="numeric-model"),
        pytest.param({"defaultProvider": 42}, {}, "always", "failed", id="numeric-provider"),
        pytest.param({}, {"defaultModel": ["gpt-4o"]}, "always", "failed", id="trusted-array"),
        pytest.param(
            {"defaultProvider": "openai"},
            {"defaultModel": ["gpt-4o"]},
            "never",
            "passed",
            id="untrusted-array",
        ),
        pytest.param({"defaultProvider": None}, {}, "always", "failed", id="agent-null-provider"),
        pytest.param(
            {"defaultProvider": "openai", "defaultModel": None},
            {},
            "always",
            "failed",
            id="agent-null-model",
        ),
        pytest.param(
            {"defaultProvider": "openai"},
            {"defaultProvider": None, "defaultModel": "gpt-5.2"},
            "always",
            "failed",
            id="trusted-null-provider",
        ),
        pytest.param(
            {},
            {"defaultProvider": "openai", "defaultModel": None},
            "always",
            "failed",
            id="trusted-null-model",
        ),
        pytest.param({}, {}, "always", "passed", id="absent-provider"),
        pytest.param(
            {"defaultProvider": "openai"},
            {"defaultProvider": None},
            "never",
            "passed",
            id="untrusted-null-provider",
        ),
    ],
)
def test_pi_diagnostics_validate_active_native_selector_types(
    hermetic_env: HermeticEnv,
    repo: Path,
    agent_overrides: dict[str, object],
    project: dict[str, object],
    default_trust: str,
    status: str,
) -> None:
    henv = hermetic_env
    make_fake_host_binary(henv.root / "bin", "pi", version_text="pi 1.10.0")
    agent = {"defaultModel": "gpt-5.2", "defaultProjectTrust": default_trust} | agent_overrides
    _write_private_text(henv.pi_agent_dir / "settings.json", json.dumps(agent))
    if project:
        _write_private_text(repo / _PI_SETTINGS, json.dumps(project))

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "pi"))
        on_disk = report["on_disk"]
        assert on_disk["config_observe_status"] == status
        selection = (on_disk["provider"], on_disk["model"], on_disk["source"])
        if status == "failed":
            assert selection == (None, None, None)
            assert report["blockers"] == ["native_config_unverified"]
        else:
            assert selection == (agent.get("defaultProvider"), "gpt-5.2", "pi-agent/settings.json")
            assert report["blockers"] == []


@pytest.mark.parametrize("resource", ["settings", "skills"])
def test_pi_diagnostics_skip_trust_for_resource_free_projects(
    hermetic_env: HermeticEnv, repo: Path, resource: str
) -> None:
    henv = hermetic_env
    project = repo.rename(henv.home / "repo")
    cwd = project
    if resource == "skills":
        cwd = project / "sub"
        cwd.mkdir()
    _write_private_text(henv.pi_agent_dir / "settings.json", '{"defaultProjectTrust": "never"}\n')

    def assert_trust(verdict: str, source: str | None) -> None:
        for command in ("check", "doctor"):
            readiness = _report(_diagnose(henv, cwd, command, "--host", "pi"))["readiness"]
            assert readiness["native_trust"] == {"verdict": verdict, "source": source}

    assert_trust("trusted", None)
    (henv.home / ".agents" / "skills").mkdir(parents=True)
    assert_trust("trusted", None)

    if resource == "skills":
        (project / ".agents" / "skills").mkdir(parents=True)
    else:
        _write_private_text(project / _PI_SETTINGS, "{}\n")
    assert_trust("untrusted", "pi-agent/settings.json")


@pytest.mark.parametrize("target_name", ["prompts", "trust.json", "settings.json"])
def test_check_propagates_pi_project_trust_io_error(
    hermetic_env: HermeticEnv, repo: Path, capsys: pytest.CaptureFixture[str], target_name: str
) -> None:
    from sheba.cli import main
    from sheba.types import ExitCode

    henv = hermetic_env
    prompts = repo / ".pi" / "prompts"
    prompts.mkdir(mode=0o700, parents=True)
    if target_name == "prompts":
        operation, target = "stat", prompts
        expected_trust = {"verdict": "unverified", "source": None}
    else:
        operation, target = "read", henv.pi_agent_dir / target_name
        trust = (
            {str(repo): True} if target_name == "trust.json" else {"defaultProjectTrust": "always"}
        )
        _write_private_text(target, json.dumps(trust))
        expected_trust = {"verdict": "trusted", "source": f"pi-agent/{target_name}"}

    args = ("check", "--host", "pi", "--cwd", str(repo))
    report = _report(_diagnose(henv, repo, *args))
    assert report["readiness"]["native_trust"] == expected_trust

    with patch.dict(os.environ, henv.env, clear=True), _inject_file_eio(operation, target):
        status = main([*args, "--json"])
    output = capsys.readouterr()
    assert status == ExitCode.IO_OR_CORRUPT_STATE, output
    assert not output.out


def test_check_propagates_pi_pre_trust_settings_read_eio(
    hermetic_env: HermeticEnv, repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from sheba.cli import main
    from sheba.types import ExitCode

    henv = hermetic_env
    (repo / ".pi" / "prompts").mkdir(mode=0o700, parents=True)
    _write_private_text(henv.pi_agent_dir / "trust.json", json.dumps({str(repo.resolve()): True}))
    settings = henv.pi_agent_dir / "settings.json"
    _write_private_text(settings, "{}\n")

    args = ("check", "--host", "pi", "--cwd", str(repo))
    report = _report(_diagnose(henv, repo, *args))
    assert report["readiness"]["native_trust"] == {
        "verdict": "trusted",
        "source": "pi-agent/trust.json",
    }

    # Fail only the first read, when Pi checks for extensions before trusting the project.
    with patch.dict(os.environ, henv.env, clear=True), _inject_file_eio("read", settings):
        status = main([*args, "--json"])

    output = capsys.readouterr()
    assert status == ExitCode.IO_OR_CORRUPT_STATE, output
    assert not output.out


def test_check_redacts_credential_shaped_pi_native_labels(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    henv = hermetic_env
    provider = "_".join(("PK", "TEST", "0123456789ABCDEF"))
    model = "_".join(("RK", "TEST", "FEDCBA9876543210"))
    _write_private_text(
        henv.pi_agent_dir / "settings.json",
        json.dumps({"defaultProvider": provider, "defaultModel": model}),
    )

    result = _diagnose(henv, repo, "check", *_PI_ARGS)
    _assert_no_echo(result, provider, model)
    on_disk = _report(result)["on_disk"]
    assert (on_disk["provider"], on_disk["model"]) == ("<redacted>", "<redacted>")

    plain = run_sheba_subprocess(["check", *_PI_ARGS], henv.env, cwd=repo)
    _assert_no_echo(plain, provider, model)
    _assert_exit(plain, 0)
    assert "(provider '<redacted>', model '<redacted>'," in plain.stdout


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


@pytest.mark.parametrize("payload_kind", ["valid-utf8", "invalid-utf8", "truncated-json"])
def test_check_stdin_evidence_utf8(
    hermetic_env: HermeticEnv, repo: Path, payload_kind: str
) -> None:
    session_id = "fixture-é"
    evidence = _evidence(repo) | {"entry": "terminal", "session_id": session_id}
    payload = json.dumps(evidence, ensure_ascii=False).encode("utf-8")
    if payload_kind == "invalid-utf8":
        payload = payload.replace(session_id.encode("utf-8"), b"fixture\xff", 1)
    elif payload_kind == "truncated-json":
        payload = payload[:-1]

    henv = hermetic_env
    before = _snapshot(henv.root)
    result = run(
        [Path(sys.executable).with_name("sheba"), *_TERMINAL_EVIDENCE_ARGS, "--json"],
        env=henv.env | {"LC_ALL": "C.UTF-8"},
        cwd=repo,
        input=payload,
        capture_output=True,
        check=False,
    )
    assert _snapshot(henv.root) == before

    if payload_kind == "valid-utf8":
        assert result.returncode == 0, result.stderr
        report = json.loads(result.stdout)
        assert report["declared"] is None
        runtime = report["runtime_observed"]
        assert runtime["evidence_received"] is True
        assert runtime["status"] == "passed"
        assert runtime["session_id"] == session_id
    else:
        assert result.returncode == 2, result.stdout + result.stderr
        assert not result.stdout
        assert json.loads(result.stderr)["error"]["code"] == "invalid_evidence"


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX locale handling")
@pytest.mark.parametrize("entry", ["terminal", "terminal:café"], ids=["ascii-entry", "utf8-entry"])
def test_diagnostics_match_utf8_evidence_cwd_and_entry_across_locales(
    hermetic_env: HermeticEnv, repo: Path, entry: str
) -> None:
    henv = hermetic_env
    worktree = henv.root / "café"
    _add_detached_worktree(henv, repo, worktree)
    cwd = str(worktree.resolve())
    evidence = _evidence(worktree) | {"entry": entry, "cwd": cwd}
    payload = json.dumps(evidence, ensure_ascii=False).encode("utf-8")

    before = _snapshot(henv.root)
    args = ("--host", "pi", "--entry", entry, "--evidence", "-", "--json")
    for env in (henv.env, henv.env | _ASCII_LOCALE):
        for command in ("check", "doctor"):
            result = run(
                [Path(sys.executable).with_name("sheba"), command, *args],
                env=env,
                cwd=worktree,
                input=payload,
                capture_output=True,
                check=False,
            )
            assert result.returncode == 0, (command, env["LC_ALL"], result.stderr)
            report = json.loads(result.stdout)
            assert report["declared"] is None
            assert report["effective_cwd"] == cwd
            assert report["entry"] == entry
            runtime = report["runtime_observed"]
            assert runtime["evidence_received"] is True
            assert runtime["status"] == "passed"
            assert runtime["cwd"] == cwd
            assert not any(
                blocker.startswith("evidence_mismatch") for blocker in report["blockers"]
            )
            assert _snapshot(henv.root) == before


@pytest.mark.parametrize("field", ["session_id", "entry", "provider", "model", "cwd"])
def test_check_rejects_escaped_surrogate_in_evidence(
    hermetic_env: HermeticEnv, repo: Path, field: str
) -> None:
    evidence = _evidence(repo) | {"entry": "terminal"}
    evidence[field] += "\udcff"
    result = _diagnose(
        hermetic_env, repo, *_TERMINAL_EVIDENCE_ARGS, stdin_text=json.dumps(evidence)
    )

    _assert_exit(result, 2)
    assert not result.stdout
    assert json.loads(result.stderr)["error"]["code"] == "invalid_evidence"


@pytest.mark.parametrize("buffered", [True, False], ids=["buffer", "text"])
def test_check_propagates_evidence_stdin_read_eio(
    hermetic_env: HermeticEnv, repo: Path, capsys: pytest.CaptureFixture[str], buffered: bool
) -> None:
    from sheba.cli import main
    from sheba.types import ExitCode

    stdin = io.TextIOWrapper(io.BytesIO(), encoding="utf-8") if buffered else io.StringIO()
    reader = stdin.buffer if isinstance(stdin, io.TextIOWrapper) else stdin
    henv = hermetic_env
    before = _snapshot(henv.root)
    with (
        stdin,
        patch.dict(os.environ, henv.env, clear=True),
        patch.object(sys, "stdin", stdin),
        patch.object(
            reader, "read", side_effect=OSError(errno.EIO, "injected read failure")
        ) as read,
    ):
        status = main([*_TERMINAL_EVIDENCE_ARGS, "--cwd", str(repo), "--json"])
    output = capsys.readouterr()
    assert status == ExitCode.IO_OR_CORRUPT_STATE, output
    read.assert_called_once()
    assert not output.out
    assert _snapshot(henv.root) == before


@pytest.mark.parametrize("operation", ["stat", "realpath"])
def test_check_propagates_evidence_cwd_resolution_eio(
    hermetic_env: HermeticEnv, repo: Path, capsys: pytest.CaptureFixture[str], operation: str
) -> None:
    from sheba.cli import main
    from sheba.types import ExitCode

    henv = hermetic_env
    # The alias matches the checked directory but is resolved only for the evidence.
    evidence_cwd = henv.root / "evidence-cwd"
    evidence_cwd.symlink_to(repo, target_is_directory=True)
    payload = json.dumps(_evidence(evidence_cwd) | {"entry": "terminal"})
    args = (*_TERMINAL_EVIDENCE_ARGS, "--cwd", str(repo))
    report = _report(_diagnose(henv, repo, *args, stdin_text=payload))
    assert report["declared"] is None
    assert report["runtime_observed"]["status"] == "passed"

    with (
        patch.dict(os.environ, henv.env, clear=True),
        patch.object(sys, "stdin", io.StringIO(payload)),
        _inject_file_eio(operation, evidence_cwd),
    ):
        status = main([*args, "--json"])
    output = capsys.readouterr()
    assert status == ExitCode.IO_OR_CORRUPT_STATE, output
    assert not output.out


@pytest.mark.parametrize("operation", ["lstat", "readlink"])
def test_realpath_preserving_io_propagates_missing_suffix_eio(
    tmp_path: Path, operation: str
) -> None:
    from sheba.safeio import realpath_preserving_io
    from sheba.types import ExitCode, PathError

    target = tmp_path / "target"
    target.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(target.name, target_is_directory=True)
    # The first missing component forces fallback before resolution reaches the alias.
    path = tmp_path / "missing" / ".." / alias.name / "tail"
    assert realpath_preserving_io(path) == str(target / "tail")

    with _inject_file_eio(operation, alias), pytest.raises(PathError) as error:
        realpath_preserving_io(path)
    assert error.value.exit_code == ExitCode.IO_OR_CORRUPT_STATE


def test_realpath_preserving_io_normalizes_symlink_loop_parent(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    from sheba.safeio import realpath_preserving_io
    from sheba.types import ExitCode, PathError

    loop = repo / "loop"
    loop.symlink_to(loop.name)
    loop_parent = f"{repo}/loop/.."
    assert realpath_preserving_io(loop_parent) == os.path.realpath(loop_parent)
    assert realpath_preserving_io(loop_parent) == str(repo.resolve())

    payload = json.dumps(_evidence(Path(loop_parent)) | {"entry": "terminal"})
    result = _diagnose(
        hermetic_env, repo, *_TERMINAL_EVIDENCE_ARGS, "--cwd", str(repo), stdin_text=payload
    )
    report = _report(result)
    assert report["runtime_observed"]["evidence_received"] is False
    assert report["runtime_observed"]["status"] == "unverified"
    assert any(blocker.startswith("evidence_mismatch:") for blocker in report["blockers"])

    with _inject_file_eio("lstat", loop), pytest.raises(PathError) as error:
        realpath_preserving_io(loop_parent)
    assert error.value.exit_code == ExitCode.IO_OR_CORRUPT_STATE


def test_check_reports_evidence_mismatch_for_missing_cwd(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    payload = json.dumps(_evidence(repo / "missing") | {"entry": "terminal"})
    result = _diagnose(
        hermetic_env, repo, *_TERMINAL_EVIDENCE_ARGS, "--cwd", str(repo), stdin_text=payload
    )
    report = _report(result)
    assert report["runtime_observed"]["status"] == "unverified"
    assert any(blocker.startswith("evidence_mismatch:") for blocker in report["blockers"])


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
def test_diagnostics_require_resolvable_evidence_cwd(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str
) -> None:
    ordinary_file = repo / "ordinary-file"
    ordinary_file.touch()
    subdir = repo / "existing-dir"
    subdir.mkdir()
    gone = repo / "gone"
    assert not gone.exists()
    args = (diagnostic, "--cwd", str(repo), "--host", "pi", "--evidence", "-")
    evidence = _evidence(subdir / "..") | {"entry": "sheba-pi"}

    control = _report(_diagnose(hermetic_env, repo, *args, stdin_text=json.dumps(evidence)))
    assert control["runtime_observed"]["evidence_received"] is True
    assert control["runtime_observed"]["status"] == "passed"
    assert not any(blocker.startswith("evidence_mismatch:") for blocker in control["blockers"])

    for invalid_parent in (ordinary_file, gone):
        evidence["cwd"] = str(invalid_parent / "..")
        report = _report(_diagnose(hermetic_env, repo, *args, stdin_text=json.dumps(evidence)))
        assert report["runtime_observed"]["evidence_received"] is False, evidence["cwd"]
        assert report["runtime_observed"]["status"] == "unverified"
        assert any(blocker.startswith("evidence_mismatch:") for blocker in report["blockers"])


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX stdin descriptors")
@pytest.mark.parametrize(
    ("stdin_source", "expected_exit"), [("closed", 6), ("nonblocking-pipe", 6), ("devnull", 2)]
)
def test_check_evidence_stdin_descriptor(
    hermetic_env: HermeticEnv, repo: Path, stdin_source: str, expected_exit: int
) -> None:
    argv = [sys.executable, "-m", "sheba", *_TERMINAL_EVIDENCE_ARGS, "--json"]
    stdin = DEVNULL
    with ExitStack() as descriptors:
        if stdin_source == "closed":
            argv = ["/bin/sh", "-c", 'exec "$@" 0<&-', "sh", *argv]
        elif stdin_source == "nonblocking-pipe":
            read_fd, write_fd = os.pipe()
            descriptors.callback(os.close, read_fd)
            # Keep the write end open until the child exits to avoid ordinary EOF.
            descriptors.callback(os.close, write_fd)
            os.set_blocking(read_fd, False)
            stdin = read_fd
        result = run(
            argv,
            cwd=repo,
            env=hermetic_env.env,
            stdin=stdin,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    _assert_exit(result, expected_exit)
    assert not result.stdout
    error = json.loads(result.stderr)["error"]
    assert error["code"] and error["message"]
    if stdin_source == "devnull":
        assert error["code"] == "invalid_evidence"


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX stdin descriptors")
@pytest.mark.parametrize("unbuffered", [False, True], ids=["buffered", "unbuffered"])
@pytest.mark.parametrize("stdin_case", ["partial-open", "complete-open", "complete-closed"])
def test_check_requires_eof_on_nonblocking_evidence_stdin(
    hermetic_env: HermeticEnv, repo: Path, unbuffered: bool, stdin_case: str
) -> None:
    argv = [
        sys.executable,
        "-m",
        "sheba",
        "check",
        "--host",
        "pi",
        "--cwd",
        str(repo),
        "--evidence",
        "-",
        "--json",
    ]
    env = hermetic_env.env | ({"PYTHONUNBUFFERED": "1"} if unbuffered else {})
    evidence = _evidence(repo) | {"entry": "sheba-pi"}
    payload = (
        b'{"schema_version":'
        if stdin_case == "partial-open"
        else json.dumps(evidence).encode("utf-8")
    )
    read_fd, write_fd = os.pipe()
    with ExitStack() as descriptors, ExitStack() as writer:
        descriptors.callback(os.close, read_fd)
        writer.callback(os.close, write_fd)
        os.set_blocking(read_fd, False)
        assert os.write(write_fd, payload) == len(payload)
        if stdin_case == "complete-closed":
            writer.close()
        result = run(
            argv,
            cwd=repo,
            env=env,
            stdin=read_fd,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    if stdin_case == "complete-closed":
        assert _report(result)["runtime_observed"]["status"] == "passed"
    else:
        _assert_exit(result, 6)
        assert not result.stdout
        assert json.loads(result.stderr)["error"]["code"] != "invalid_evidence"


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX stdin descriptors")
@pytest.mark.parametrize(
    ("writer_open", "inject_error"),
    [
        pytest.param(True, False, id="writer-open"),
        pytest.param(False, False, id="writer-closed"),
        pytest.param(True, True, id="get-blocking-eio"),
    ],
)
def test_check_propagates_evidence_stdin_get_blocking_eio(
    hermetic_env: HermeticEnv,
    repo: Path,
    public_catalog: None,
    capsys: pytest.CaptureFixture[str],
    writer_open: bool,
    inject_error: bool,
) -> None:
    from sheba.cli import main
    from sheba.types import ExitCode

    evidence = _evidence(repo) | {
        "entry": "sheba-pi",
        "provider": "public_default",
        "model": "public-fast",
    }
    payload = json.dumps(evidence).encode("utf-8")
    args = ["check", "--host", "pi", "--cwd", str(repo), "--evidence", "-", "--json"]
    read_fd, write_fd = os.pipe()
    with ExitStack() as writer, os.fdopen(read_fd, encoding="utf-8") as stdin:
        writer.callback(os.close, write_fd)
        os.set_blocking(read_fd, False)
        assert os.write(write_fd, payload) == len(payload)
        if not writer_open:
            writer.close()
        with (
            patch.dict(os.environ, hermetic_env.env, clear=True),
            patch.object(sys, "stdin", stdin),
            patch.object(
                os,
                "get_blocking",
                wraps=os.get_blocking,
                side_effect=OSError(errno.EIO, "I/O error") if inject_error else None,
            ) as get_blocking,
        ):
            status = main(args)
        get_blocking.assert_called_once_with(read_fd)

    output = capsys.readouterr()
    if writer_open:
        assert status == ExitCode.IO_OR_CORRUPT_STATE, output
        assert not output.out
    else:
        assert status == 0, output.err
        assert json.loads(output.out)["runtime_observed"]["status"] == "passed"


@pytest.mark.parametrize("readme", ["README.md", "README.zh-CN.md"])
def test_day_one_readme_pi_example_matches_check_and_accepts_readout(
    hermetic_env: HermeticEnv, repo: Path, readme: str
) -> None:
    henv = hermetic_env
    text = (Path(__file__).resolve().parents[1] / readme).read_text(encoding="utf-8")
    check_argv = ["sheba", "check", *_PI_ARGS, "--json"]
    setup, command, workflow = text.partition(shlex.join(check_argv) + "\n")
    _, fence, setup = setup.rpartition("```sh\n")
    assert command and fence and workflow.startswith("```\n")
    commands = [
        argv
        for line in (setup + command).splitlines()
        if (argv := shlex.split(line, comments=True))
    ]
    assert commands == [
        ["sheba", "check", "--json"],
        ["sheba", "init"],
        ["sheba", "export-bin", "--dry-run"],
        ["sheba", "export-bin"],
        check_argv,
    ]
    example = re.search(r"^```json\n(.*?)^```$", workflow, re.MULTILINE | re.DOTALL)
    assert example is not None
    documented = json.loads(example[1])

    _install_pi_package(henv)
    (henv.root / "bin" / "sheba").symlink_to(Path(sys.executable).with_name("sheba"))
    results = []
    for argv in commands:
        result = run(argv, cwd=repo, env=henv.env, capture_output=True, text=True, timeout=20)
        _assert_exit(result, 0)
        results.append(result)
    initial, _, _, _, final = results
    assert _report(initial)["declared"] is None
    report = _report(final)
    declared = report["declared"]
    assert documented == {
        **{
            key: report[key]
            for key in ("schema_version", "host", "profile", "entry", "next_action")
        },
        "declared": {
            **{key: declared[key] for key in ("provider", "model", "visibility")},
            "provenance": {"host": declared["provenance"]["host"]},
        },
        "on_disk": {key: report["on_disk"][key] for key in ("provider", "model", "source")},
        "shim": {key: report["shim"][key] for key in ("name", "status")},
        "runtime_observed": {
            key: report["runtime_observed"][key]
            for key in ("status", "missing", "candidate_causes")
        },
    }
    action = _next_action_argv(documented)
    assert action == ["sheba", "check", *_PI_ARGS, "--evidence", "-"]

    # Verify a complete readout on the zero-config path with the exported shims still present.
    project_config = repo / "sheba.toml"
    assert tomllib.loads(project_config.read_text(encoding="utf-8")) == {"schema_version": 1}
    project_config.unlink()
    with_readout = _report(
        _diagnose(henv, repo, *action[1:], stdin_text=json.dumps(_evidence(repo)))
    )
    assert with_readout["declared"] is None
    assert with_readout["shim"]["status"] == "current"
    assert with_readout["runtime_observed"]["status"] == "passed"


def test_config_schema_examples_support_both_hosts(
    hermetic_env: HermeticEnv,
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex

    henv = hermetic_env
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(henv.root / "system-codex"))
    schema = (
        Path(__file__).resolve().parents[1] / "specs/001-v01-core-launch/contracts/config-schema.md"
    ).read_text(encoding="utf-8")
    global_toml, machine_toml, project_toml = re.findall(
        r"^```toml\n(.*?)^```$", schema, re.MULTILINE | re.DOTALL
    )
    pi_binary = _install_pi_package(henv)
    codex_binary = make_fake_host_binary(
        henv.root / "bin", "codex", version_text="codex-cli 0.179.0"
    )
    _write_private_text(
        codex_binary.with_name("package.json"),
        json.dumps({"name": "@openai/codex", "bin": {"codex": "./codex"}, "version": "0.179.0"}),
    )
    paths = {
        ".config/sheba/global": henv.sheba_global_dir,
        ".local/share/sheba/bin": henv.sheba_bin_dir,
        ".local/share/sheba/codex-public": henv.codex_public_home,
        ".local/bin/pi": pi_binary,
        ".local/bin/codex": codex_binary,
    }
    machine_toml = re.sub(
        r'"/home/user/([^"\n]+)"',
        lambda match: json.dumps(
            str(paths.get(match[1], henv.home / match[1])), ensure_ascii=False
        ),
        machine_toml,
    )
    henv.write_global_config(global_toml)
    henv.write_host_toml(machine_toml)
    _write_private_text(repo / "sheba.toml", project_toml)

    reports = {}
    with patch.dict(os.environ, henv.env, clear=True):
        for host, version in (("pi", "1.10.0"), ("codex", "0.179.0")):
            status = main(["check", "--host", host, "--cwd", str(repo), "--json"])
            output = capsys.readouterr()
            assert status == 0, output.err
            report = json.loads(output.out)
            assert report["host"] == host
            assert report["readiness"]["host_binary"] == {"status": "available", "version": version}
            reports[host] = report

    pi_report = reports["pi"]
    assert pi_report["profile"] == "pi-public"
    _assert_provenance(pi_report["declared"], "profile", "pi-public", "project")
    assert pi_report["declared"]["plugins_enabled"] == ["local-pi-ext"]

    codex_report = reports["codex"]
    assert codex_report["profile"] is None
    assert codex_report["declared"]["plugins_enabled"] == ["local-codex-plugin"]


@pytest.mark.parametrize("global_override", ["SHEBA_GLOBAL_CONFIG", "SHEBA_GLOBAL_DIR"])
@pytest.mark.parametrize("existing_git_dir", [False, True], ids=["fresh-git-dir", "existing-repo"])
def test_day_one_quickstart_walkthrough_isolates_exports_from_caller_repo(
    hermetic_env: HermeticEnv, repo: Path, global_override: str, existing_git_dir: bool
) -> None:
    henv = hermetic_env
    quickstart = Path(__file__).resolve().parents[1] / "specs/001-v01-core-launch/quickstart.md"
    script = re.search(
        r"^## 4\.[^\n]*\n\n```sh\n(.*?)^```$",
        quickstart.read_text(encoding="utf-8"),
        re.MULTILINE | re.DOTALL,
    )
    assert script is not None
    _write_project(repo, 'default_model = "elsewhere"\n')
    git_sentinels = henv.root / "caller-git"
    git_sentinels.mkdir()
    caller_git_paths = {
        "GIT_DIR": repo / ".git" if existing_git_dir else git_sentinels / "git-dir",
        "GIT_WORK_TREE": repo,
        "GIT_COMMON_DIR": git_sentinels / "common",
        "GIT_INDEX_FILE": git_sentinels / "index",
        "GIT_OBJECT_DIRECTORY": git_sentinels / "objects",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES": git_sentinels / "alternate-objects",
    }
    for name in ("GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"):
        directory = caller_git_paths[name]
        directory.mkdir()
        (directory / "sentinel").write_text(f"{name}\n", encoding="utf-8")
    caller_git_paths["GIT_INDEX_FILE"].write_bytes((repo / ".git" / "index").read_bytes())
    caller_git_before = _snapshot(git_sentinels)
    caller_repo_before = _snapshot(repo)
    caller_bin = henv.root / "caller-bin"
    caller_bin.mkdir(mode=0o700)
    caller_bin_before = _snapshot(caller_bin)
    caller_host = henv.root / "caller-config" / "host.toml"
    _write_private_text(
        caller_host, _CONFIG_V1 + f"\n[export]\nbin_dir = {json.dumps(str(caller_bin))}\n"
    )
    caller_global = henv.root / "caller-global" / "config.toml"
    _write_private_text(
        caller_global,
        _CONFIG_V1
        + """
[defaults]
model = "elsewhere"

[providers.caller]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://caller.example.invalid/v1"
visibility = "public"

[models.elsewhere]
provider = "caller"
remote_id = "caller-model"
visibility = "public"
""",
    )
    henv.env["SHEBA_HOST_CONFIG"] = str(caller_host)
    henv.env[global_override] = str(
        caller_global if global_override == "SHEBA_GLOBAL_CONFIG" else caller_global.parent
    )
    bin_dir = henv.root / "bin"
    (bin_dir / "sheba").symlink_to(Path(sys.executable).with_name("sheba"))
    for utility in ("mktemp", "mkdir", "cp", "cmp"):
        executable = shutil.which(utility)
        assert executable is not None, f"{utility} is required for the shell walkthrough"
        (bin_dir / utility).symlink_to(Path(executable).resolve())
    _install_pi_package(henv)
    workspace = henv.root / "walkthrough"
    workspace.mkdir()
    caller_preview = _report(_diagnose(henv, repo, "export-bin", "--dry-run"))
    assert caller_preview["bin_dir"] == str(caller_bin)

    result = run(
        ["/bin/sh", "-e"],
        input=script[1],
        cwd=repo,
        env=henv.env
        | {
            "TMPDIR": str(workspace),
            **{name: str(path) for name, path in caller_git_paths.items()},
        },
        text=True,
        capture_output=True,
        timeout=20,
    )
    _assert_exit(result, 0)
    (tmp,) = workspace.iterdir()
    walkthrough_repo = tmp / "repo"
    git_dir = walkthrough_repo / ".git"
    assert git_dir.is_dir() and git_dir.resolve() == git_dir
    git_location = run(
        ["git", "-C", str(walkthrough_repo), "rev-parse", "--show-toplevel", "--absolute-git-dir"],
        env=henv.env,
        text=True,
        capture_output=True,
        timeout=20,
    )
    _assert_exit(git_location, 0)
    assert git_location.stdout.splitlines() == [str(walkthrough_repo), str(git_dir)]
    assert _snapshot(git_sentinels) == caller_git_before
    assert _snapshot(repo) == caller_repo_before
    initial, doctor, preview, exported, final = [
        json.loads(line) for line in result.stdout.splitlines() if line.startswith("{")
    ]
    assert initial["declared"] is doctor["declared"] is None
    assert preview["dry_run"] is True
    assert exported["dry_run"] is False
    shim_dir = tmp / "data" / "sheba" / "bin"
    assert preview["bin_dir"] == exported["bin_dir"] == str(shim_dir)
    shims = list(shim_dir.iterdir())
    assert {shim.name for shim in shims} == {"sheba-pi", "sheba-codex", "sheba-agy"}
    for shim in shims:
        assert shim.is_file() and shim.resolve() == shim and os.access(shim, os.X_OK)
    manifest = tmp / "state" / "sheba" / "v1" / "shims.json"
    assert manifest.is_file() and manifest.resolve() == manifest
    directories = json.loads(manifest.read_bytes())["directories"]
    assert set(directories) == {str(shim_dir)}
    assert set(directories[str(shim_dir)]) == {shim.name for shim in shims}
    assert final["effective_cwd"] == str(walkthrough_repo)
    assert final["entry"] == _PI_ENTRY
    assert final["shim"]["status"] == "current"
    assert final["blockers"] == []
    assert not list(caller_bin.iterdir())
    assert _snapshot(caller_bin) == caller_bin_before
    assert not henv.sheba_state_dir.exists()


@pytest.mark.parametrize("next_command", ["bootstrap", "export-bin", "check"])
@pytest.mark.parametrize("with_evidence", [False, True], ids=["no-evidence", "matching-evidence"])
def test_check_redacts_credential_shaped_paths(
    hermetic_env: HermeticEnv, repo: Path, next_command: str, with_evidence: bool
) -> None:
    henv = hermetic_env
    parent = henv.root / "-".join(("repo", "sk", "live", "syntheticpath00001"))
    parent.mkdir()
    sensitive_repo = repo.rename(parent / "_".join(("pk", "test", "syntheticpath00002")))
    display_cwd = henv.root.resolve() / "<redacted>" / "<redacted>"
    henv.env.update(
        PI_CODING_AGENT_DIR=str(sensitive_repo / "pi-agent"),
        XDG_DATA_HOME=str(sensitive_repo / "data"),
    )
    _write_private_text(sensitive_repo / "pi-agent" / "settings.json", "{}")
    evidence = _evidence(sensitive_repo.resolve())
    if next_command != "bootstrap":
        henv.write_global_config(
            _CONFIG_V1
            + f"""
[defaults]
model = "fixture-fast"

[providers.readout-provider]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://fixture.example.invalid/v1"
visibility = "public"

[models.fixture-fast]
provider = "{evidence["provider"]}"
remote_id = "{evidence["model"]}"
visibility = "public"
"""
        )
    if next_command == "check":
        from sheba.shim_state import render_shim_script
        from sheba.types import HostId

        # Model a shim and manifest written before export rejected sensitive paths.
        sheba_bin = str(Path(sys.executable).with_name("sheba").resolve(strict=True))
        shim_dir = sensitive_repo / "data" / "sheba" / "bin"
        shim = shim_dir / "sheba-pi"
        script = render_shim_script(sheba_bin, HostId.PI, None, shim_dir=str(shim_dir))
        _write_private_text(shim, script.decode())
        shim.chmod(0o700)
        record = {
            "name": shim.name,
            "host": "pi",
            "profile": None,
            "sha256": hashlib.sha256(script).hexdigest(),
            "sheba_bin": sheba_bin,
        }
        henv.sheba_state_dir.mkdir(mode=0o700)
        _write_private_text(
            henv.sheba_state_dir / "v1" / "shims.json",
            json.dumps({"schema_version": 1, "directories": {str(shim_dir): {shim.name: record}}}),
        )

    args = ["check", *_PI_ARGS, "--cwd", str(sensitive_repo)]
    if with_evidence:
        args.extend(("--evidence", "-"))
    payload = json.dumps(evidence) if with_evidence else None
    before = _snapshot(henv.root)
    structured = run_sheba_subprocess([*args, "--json"], henv.env, henv.root, stdin_text=payload)
    plain = run_sheba_subprocess(args, henv.env, henv.root, stdin_text=payload)
    for result in (structured, plain):
        _assert_no_echo(result, parent.name, sensitive_repo.name)
        _assert_exit(result, 0)
    assert _snapshot(henv.root) == before

    report = _report(structured)
    runtime = report["runtime_observed"]
    status = "passed" if with_evidence else "unverified"
    assert report["effective_cwd"] == str(display_cwd)
    assert runtime["cwd"] == (str(display_cwd) if with_evidence else None)
    assert runtime["status"] == status
    assert runtime["evidence_received"] is with_evidence
    assert report["on_disk"]["affected_instances"] == [str(display_cwd / "pi-agent")]
    assert report["shim"]["path"] == str(display_cwd / "data" / "sheba" / "bin" / "sheba-pi")
    assert report["shim"]["status"] == ("current" if next_command == "check" else "missing")
    expected_command = [str(Path(sys.executable).with_name("sheba")), next_command]
    if next_command == "bootstrap":
        expected_command.append("pi")
    if next_command == "check":
        expected_command.extend(("--json", *_PI_ARGS))
    assert _next_action_argv(report) == expected_command
    assert "from the target working directory" in report["next_action"]
    assert str(display_cwd) in plain.stdout
    assert f"Runtime observed {status}" in plain.stdout
    assert report["next_action"] in plain.stdout.splitlines()


@pytest.mark.parametrize("target", ["clone", "host-config"])
def test_grant_rejects_credential_shaped_paths_before_mutation(
    hermetic_env: HermeticEnv, repo: Path, target: str
) -> None:
    henv = hermetic_env
    credential = "-".join(("sk", "synthetic", "grantpath00001"))
    sensitive_dir = henv.root / f"work-{credential}"
    host_toml = henv.write_host_toml(_CONFIG_V1)
    if target == "clone":
        repo = repo.rename(sensitive_dir)
    else:
        host_toml = host_toml.parent.rename(sensitive_dir) / host_toml.name
        henv.env["SHEBA_HOST_CONFIG"] = str(host_toml)
    before = _snapshot(henv.root)

    result = _grant(henv, repo, "provider:fixture")

    _assert_no_echo(result, credential, str(sensitive_dir))
    _assert_exit(result, 2)
    assert not result.stdout
    assert json.loads(result.stderr)["error"]["code"] == "invalid_persisted_path"
    assert not (henv.sheba_state_dir / "state.lock").exists()
    assert not _clone_id_file(repo).exists()
    assert _snapshot(henv.root) == before


def test_complete_evidence_is_compared_with_unset_selection_after_init(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    henv = hermetic_env
    payload = json.dumps(_evidence(repo) | {"provider": "openai", "model": "gpt-5"})
    zero_config = _report(_check_evidence(henv, repo, payload))
    assert zero_config["declared"] is None
    assert zero_config["runtime_observed"]["status"] == "passed"
    assert zero_config["runtime_observed"]["evidence_received"] is True

    init = run_sheba_subprocess(["init", "--json"], henv.env, cwd=repo)
    assert _report(init)["status"] == "created"

    report = _report(_check_evidence(henv, repo, payload))
    declared = report["declared"]
    assert isinstance(declared, dict)
    assert (declared["provider"], declared["model"]) == (None, None)
    runtime = report["runtime_observed"]
    assert runtime["evidence_received"] is True
    assert runtime["status"] == "failed"
    assert (runtime["provider"], runtime["model"]) == ("openai", "gpt-5")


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


def test_check_accepts_empty_evidence_entry(hermetic_env: HermeticEnv, repo: Path) -> None:
    evidence = _evidence(repo) | {"entry": ""}
    result = _diagnose(
        hermetic_env,
        repo,
        "check",
        "--host",
        "pi",
        "--entry",
        "",
        "--evidence",
        "-",
        stdin_text=json.dumps(evidence),
    )
    report = _report(result)
    assert report["entry"] == ""
    assert report["runtime_observed"]["evidence_received"] is True
    assert report["runtime_observed"]["status"] == "passed"


@pytest.mark.parametrize(
    ("field", "secret"),
    [
        *(
            pytest.param(field, "-".join(("sk", "live", "synthetic1234567890")), id=field)
            for field in ("session_id", "entry", "provider", "model")
        ),
        pytest.param(
            "session_id", "_".join(("PK", "TEST", "0123456789ABCDEF")), id="uppercase-test-token"
        ),
    ],
)
def test_check_redacts_accepted_secret_shaped_evidence(
    hermetic_env: HermeticEnv, repo: Path, field: str, secret: str
) -> None:
    evidence = _evidence(repo) | {field: secret}
    args = ("check", "--host", "pi", "--entry", evidence["entry"], "--evidence", "-")
    payload = json.dumps(evidence)

    result = _diagnose(hermetic_env, repo, *args, stdin_text=payload)
    _assert_no_echo(result, secret)
    report = _report(result)
    runtime = report["runtime_observed"]
    assert runtime["evidence_received"] is True
    assert (report if field == "entry" else runtime)[field] == "<redacted>"

    plain = run_sheba_subprocess(list(args), hermetic_env.env, cwd=repo, stdin_text=payload)
    _assert_no_echo(plain, secret)
    _assert_exit(plain, 0)
    assert "<redacted>" in plain.stdout
    if field == "session_id":
        assert "session '<redacted>'" in plain.stdout


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize(
    "suffix",
    [
        pytest.param("", id="plain"),
        pytest.param("?view=1", id="query"),
        pytest.param("#section", id="fragment"),
        pytest.param("?token={query_token}", id="token-query"),
    ],
)
def test_diagnostics_redact_matched_evidence_session_urls(
    hermetic_env: HermeticEnv, repo: Path, command: str, suffix: str
) -> None:
    path_token = "a1b2c3d4" * 5
    query_token = "d4c3b2a1" * 5
    session_id = (
        f"https://sessions.example.invalid/{path_token}{suffix.format(query_token=query_token)}"
    )
    payload = json.dumps(_evidence(repo) | {"session_id": session_id})
    args = (command, *_PI_ARGS, "--evidence", "-")

    result = _diagnose(hermetic_env, repo, *args, stdin_text=payload)
    runtime = _report(result)["runtime_observed"]
    assert runtime["evidence_received"] is True
    assert runtime["status"] == "passed"
    assert runtime["session_id"] == "<redacted>"
    _assert_no_echo(result, path_token, query_token)

    plain = run_sheba_subprocess(list(args), hermetic_env.env, cwd=repo, stdin_text=payload)
    _assert_exit(plain, 0)
    assert "Runtime observed passed" in plain.stdout
    assert "session '<redacted>'" in plain.stdout
    _assert_no_echo(plain, path_token, query_token)


def test_check_retains_whitespace_only_evidence_session_id(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    session_id = "   "
    payload = json.dumps(_evidence(repo) | {"session_id": session_id})

    runtime = _report(_check_evidence(hermetic_env, repo, payload))["runtime_observed"]

    assert runtime["evidence_received"] is True
    assert runtime["session_id"] == session_id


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
        pytest.param({"cwd": "rel/path"}, ("rel/path",), id="relative-cwd"),
        pytest.param({"session_id": ""}, (), id="empty-session-id"),
        pytest.param({"session_id": "\0"}, ("\0", r"\u0000"), id="nul-only-session-id"),
        pytest.param({"session_id": None}, (), id="null-session-id"),
        pytest.param({"entry": None}, (), id="null-entry"),
        *(
            pytest.param({field: value}, ("raw-evidence-label",), id=f"{label}-{field}")
            for field in ("entry", "session_id", "provider", "model")
            for label, value in (
                ("wrong-type", ["raw-evidence-label"]),
                ("nul", "raw-evidence-label\0"),
            )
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
    assert not result.stdout
    assert json.loads(result.stderr)["error"]["code"] == "invalid_evidence"
    _assert_no_echo(
        result, payload, _PI_ENTRY, _SESSION_ID, "readout-provider", "fast-v2", *forbidden
    )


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


def _ledger_target(
    repo: Path, settings_path: Path, *, relative_path: str = _PI_SETTINGS
) -> dict[str, Any]:
    worktree_root = str(repo.resolve())
    git_dir = str((repo / ".git").resolve())
    target_key = hashlib.sha256(
        json.dumps([worktree_root, git_dir, relative_path], separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    info = settings_path.stat()
    return {
        "target_key": target_key,
        "worktree_root": worktree_root,
        "git_dir": git_dir,
        "relative_path": relative_path,
        "target_dev": info.st_dev,
        "target_ino": info.st_ino,
        "fields": _field_baselines(_PI_DEFAULTS),
        "pending": None,
    }


def _pending_intent(
    settings_path: Path, target_key: str, next_settings: dict[str, str]
) -> dict[str, Any]:
    txid = "0123456789abcdef"
    temp_name = f".sheba-tmp-{target_key[:8]}-{txid}"
    staged_path = settings_path.with_name(temp_name)
    if settings_path.suffix == ".toml":
        content = "".join(f"{key} = {json.dumps(value)}\n" for key, value in next_settings.items())
    else:
        content = json.dumps(next_settings, indent=2) + "\n"
    _write_private_text(staged_path, content)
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
        target["pending"] = _pending_intent(
            pi_settings, target["target_key"], _PI_DEFAULTS | {"defaultModel": "fast-v3"}
        )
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


@pytest.mark.parametrize(
    ("missing_identity", "baseline_status"),
    [
        pytest.param((), "matched", id="recorded-identity"),
        pytest.param(("target_dev",), None, id="null-device"),
        pytest.param(("target_ino",), None, id="null-inode"),
        pytest.param(("target_dev", "target_ino"), "invalidated", id="null-identity"),
    ],
)
def test_check_validates_ledger_inode_identity(
    hermetic_env: HermeticEnv,
    repo: Path,
    pi_settings: Path,
    missing_identity: tuple[str, ...],
    baseline_status: str | None,
) -> None:
    target = _ledger_target(repo, pi_settings)
    for key in missing_identity:
        target[key] = None
    _write_ledger(hermetic_env, _ledger_json(target))

    result = _diagnose(hermetic_env, repo, "check", "--host", "pi")
    if baseline_status is None:
        _assert_exit(result, 6)
        assert not result.stdout
        assert json.loads(result.stderr)["error"]["code"] == "corrupt_ledger"
    else:
        on_disk = _report(result)["on_disk"]
        assert on_disk["baseline_status"] == baseline_status
        assert on_disk["drifted"] is (baseline_status == "invalidated")


@pytest.mark.parametrize(
    ("location", "baseline_status"),
    [
        pytest.param("project", "missing", id="project-without-baseline"),
        pytest.param("project", "unverified", id="project-with-baseline"),
        pytest.param("agent", "missing", id="agent"),
    ],
)
def test_pi_diagnostics_observe_exact_zero_byte_settings(
    hermetic_env: HermeticEnv, repo: Path, pi_settings: Path, location: str, baseline_status: str
) -> None:
    henv = hermetic_env
    make_fake_host_binary(henv.root / "bin", "pi", version_text="pi 1.10.0")
    agent = henv.pi_agent_dir / "settings.json"
    if location == "project":
        _write_private_text(agent, '{"defaultProvider": "openai", "defaultModel": "gpt-4.1"}')
        selection = ("openai", "gpt-4.1", "pi-agent/settings.json")
        if baseline_status == "unverified":
            _write_ledger(henv, _ledger_json(_ledger_target(repo, pi_settings)))
        _write_private_text(pi_settings, "")
    else:
        _write_private_text(agent, "")
        selection = (_PI_DEFAULTS["defaultProvider"], _PI_DEFAULTS["defaultModel"], _PI_SETTINGS)

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, *_PI_ARGS))
        on_disk = report["on_disk"]
        assert report["readiness"]["native_trust"]["verdict"] == "trusted"
        assert on_disk["config_observe_status"] == "passed"
        assert (on_disk["provider"], on_disk["model"], on_disk["source"]) == selection
        assert on_disk["baseline_status"] == baseline_status
        assert on_disk["drifted"] is False
        assert report["blockers"] == []


@pytest.mark.parametrize(
    ("location", "edit"),
    [
        pytest.param("agent", "duplicate-model", id="agent-duplicate-model"),
        pytest.param("project", "duplicate-model", id="claimed-duplicate-model"),
        pytest.param("project", "bom", id="claimed-bom"),
    ],
)
def test_pi_diagnostics_observe_native_json_independently_of_baseline(
    hermetic_env: HermeticEnv, repo: Path, location: str, edit: str
) -> None:
    henv = hermetic_env
    _install_pi_package(henv)
    original = '{"defaultProvider": "openai", "defaultModel": "gpt-5.4"}\n'
    if location == "project":
        settings = repo / _PI_SETTINGS
        _write_private_text(settings, original)
        _write_private_text(
            henv.pi_agent_dir / "trust.json", json.dumps({str(repo.resolve()): True})
        )
        henv.write_host_toml(
            _CONFIG_V1
            + """
[defaults]
model = "gpt-5.4"

[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://api.openai.com/v1"
visibility = "public"

[models."gpt-5.4"]
provider = "openai"
remote_id = "gpt-5.4"
visibility = "public"
"""
        )
        _assert_exit(
            run_sheba_subprocess(["claim", "--host", "pi", "--json"], henv.env, cwd=repo), 0
        )
        before = _report(_diagnose(henv, repo, "check", *_PI_ARGS))
        assert before["on_disk"]["baseline_status"] == "matched"
    else:
        settings = henv.pi_agent_dir / "settings.json"

    updated = (
        "\ufeff" + original
        if edit == "bom"
        else original.replace('"defaultModel":', '"defaultModel": "old-model", "defaultModel":')
    )
    _write_private_text(settings, updated)

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, *_PI_ARGS))
        on_disk = report["on_disk"]
        assert on_disk["model"] == "gpt-5.4"
        assert on_disk["config_observe_status"] == "passed"
        assert on_disk["baseline_status"] == ("unverified" if location == "project" else "missing")
        assert on_disk["drifted"] is False
        assert report["blockers"] == []


@pytest.mark.parametrize("location", ["project", "agent"])
@pytest.mark.parametrize("content", ["   ", "{bad"], ids=["whitespace", "malformed"])
def test_pi_diagnostics_reject_nonempty_invalid_settings(
    hermetic_env: HermeticEnv, repo: Path, pi_settings: Path, location: str, content: str
) -> None:
    henv = hermetic_env
    agent = henv.pi_agent_dir / "settings.json"
    _write_private_text(agent, '{"defaultProvider": "openai", "defaultModel": "gpt-4.1"}')
    _write_private_text(pi_settings if location == "project" else agent, content)

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, *_PI_ARGS))
        on_disk = report["on_disk"]
        assert on_disk["config_observe_status"] == "failed"
        assert (on_disk["provider"], on_disk["model"], on_disk["source"]) == (None, None, None)
        assert "Invalid Pi settings JSON" in report["blockers"]


@pytest.mark.parametrize("host", ["codex", "pi"])
@pytest.mark.parametrize(
    "fault",
    [
        "malformed",
        pytest.param(
            "unreadable",
            marks=pytest.mark.skipif(os.geteuid() == 0, reason="chmod must deny read access"),
        ),
    ],
)
def test_diagnostics_distinguish_unverified_and_deleted_ledger_targets(
    hermetic_env: HermeticEnv, repo: Path, pi_settings: Path, host: str, fault: str
) -> None:
    henv = hermetic_env
    if host == "codex":
        native = henv.codex_home / "config.toml"
        _write_private_text(native, 'model = "recorded-model"\n')
        target = _ledger_target(repo, native, relative_path=native.name)
        target["fields"] = _field_baselines({"model": "recorded-model"})
        next_settings = {"model": "next-model"}
        invalid, parse_error = "model = [", "CODEX_HOME/config.toml could not be parsed as TOML"
        read_error = "CODEX_HOME/config.toml could not be read safely"
    else:
        native = pi_settings
        target = _ledger_target(repo, native)
        next_settings = _PI_DEFAULTS | {"defaultModel": "fast-v3"}
        invalid, parse_error = "{invalid", "Invalid Pi settings JSON"
        read_error = "Pi settings cannot be read safely"
    ledger = henv.sheba_state_dir / "v1" / "ledger.json"
    _write_ledger(henv, _ledger_json(target))

    def assert_baseline(
        status: str, blocker: str | None = None, *, unreadable: Path | None = None
    ) -> None:
        for command in ("check", "doctor"):
            report = _report(_diagnose(henv, repo, command, "--host", host, unreadable=unreadable))
            on_disk = report["on_disk"]
            assert on_disk["baseline_status"] == status
            assert on_disk["drifted"] is (status == "drifted")
            if blocker is not None:
                assert blocker in report["blockers"]
            # The CLI exposes has_pending through the blocker and recovery action.
            assert ("unresolved_pending_transaction" in report["blockers"]) is (status == "pending")
            if status == "pending":
                assert _next_action_argv(report)[1] == "recover"

    assert_baseline("matched")
    if fault == "malformed":
        original = native.read_text(encoding="utf-8")
        _write_private_text(native, invalid)
        assert_baseline("unverified", parse_error)
        _write_private_text(native, original)
    else:
        native.chmod(0o000)
        try:
            assert_baseline("unverified", read_error, unreadable=native)
        finally:
            native.chmod(0o600)
        assert_baseline("matched")

        target["pending"] = _pending_intent(native, target["target_key"], next_settings)
        _write_private_text(ledger, _ledger_json(target))
        native.chmod(0o000)
        try:
            assert_baseline("pending", read_error, unreadable=native)
        finally:
            native.chmod(0o600)
        target["pending"] = None
        _write_private_text(ledger, _ledger_json(target))

    assert_baseline("matched")
    native.unlink()
    assert_baseline("drifted")
    _write_private_text(ledger, '{"schema_version": 1, "targets": {}}')
    assert_baseline("missing")


def test_codex_diagnostics_observe_trusted_project_model_and_home_baseline(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    henv = hermetic_env
    home_values = {"model": "home-model", "model_provider": "home-provider"}
    native = henv.codex_home / "config.toml"
    _write_private_text(
        native,
        'model = "home-model"\nmodel_provider = "home-provider"\n'
        f'[projects.{json.dumps(str(repo.resolve()))}]\ntrust_level = "trusted"\n',
    )
    _write_private_text(
        repo / ".codex" / "config.toml",
        'model = "worktree-model"\nmodel_provider = "worktree-provider"\n',
    )
    target = _ledger_target(repo, native, relative_path=native.name)
    target["fields"] = _field_baselines(home_values)
    _write_ledger(henv, _ledger_json(target))

    for command in ("check", "doctor"):
        on_disk = _report(_diagnose(henv, repo, command, "--host", "codex"))["on_disk"]
        assert (on_disk["provider"], on_disk["model"], on_disk["source"]) == (
            "home-provider",
            "worktree-model",
            ".codex/config.toml",
        )
        assert on_disk["config_observe_status"] == "passed"
        assert on_disk["baseline_status"] == "matched" and on_disk["drifted"] is False


@pytest.mark.parametrize("shadow", ["model", "provider", "both"])
def test_codex_diagnostics_withhold_managed_policy_selection(
    hermetic_env: HermeticEnv,
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    shadow: str,
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex

    henv = hermetic_env
    system = henv.root / "system-codex"
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system))
    _write_private_text(
        henv.codex_home / "config.toml", 'model = "home-model"\nmodel_provider = "home-provider"\n'
    )
    if shadow in ("model", "both"):
        _write_private_text(system / "managed_config.toml", 'model = "managed-model"\n')
    if shadow in ("provider", "both"):
        _write_private_text(system / "requirements.toml", 'model_provider = "managed-provider"\n')

    for command in ("check", "doctor"):
        with patch.dict(os.environ, henv.env, clear=True):
            assert main([command, "--host", "codex", "--cwd", str(repo), "--json"]) == 0
        output = capsys.readouterr()
        report = json.loads(output.out)
        assert report["readiness"]["host_managed_policy"]["status"] == "enforced"
        on_disk = report["on_disk"]
        assert (on_disk["provider"], on_disk["model"], on_disk["source"]) == (None, None, None)
        assert on_disk["config_observe_status"] == "unverified"
        for value in ("managed-model", "managed-provider"):
            assert value not in output.out and value not in output.err


@pytest.mark.parametrize("nested_settings", [False, True], ids=["agent-settings", "cwd-settings"])
def test_pi_diagnostics_observe_cwd_selection_and_worktree_baseline(
    hermetic_env: HermeticEnv, repo: Path, nested_settings: bool
) -> None:
    henv = hermetic_env
    subdir = repo / "sub"
    subdir.mkdir()
    project_settings = repo / _PI_SETTINGS
    project = {"defaultModel": "gpt-4o"}
    _write_private_text(project_settings, json.dumps(project))
    _write_private_text(
        henv.pi_agent_dir / "settings.json",
        '{"defaultProvider": "openai", "defaultModel": "gpt-4.1"}\n',
    )
    _write_private_text(henv.pi_agent_dir / "trust.json", json.dumps({str(repo.resolve()): True}))
    if nested_settings:
        _write_private_text(subdir / _PI_SETTINGS, '{"defaultModel": "gpt-4o-mini"}\n')
    target = _ledger_target(repo, project_settings)
    target["fields"] = _field_baselines(project)
    _write_ledger(henv, _ledger_json(target))

    def assert_observed(baseline: str, *, drifted: bool) -> None:
        check = _report(_diagnose(henv, subdir, "check", *_PI_ARGS))
        assert _report(_diagnose(henv, subdir, "doctor", *_PI_ARGS)) == check
        assert check["effective_cwd"] == str(subdir)
        on_disk = check["on_disk"]
        assert on_disk["config_observe_status"] == "passed"
        assert on_disk["provider"] == "openai"
        assert on_disk["model"] == ("gpt-4o-mini" if nested_settings else "gpt-4.1")
        assert on_disk["source"] == (_PI_SETTINGS if nested_settings else "pi-agent/settings.json")
        assert on_disk["baseline_status"] == baseline and on_disk["drifted"] is drifted

    assert_observed("matched", drifted=False)
    _write_private_text(project_settings, '{"theme": "dark"}\n')
    assert_observed("drifted", drifted=True)

    replacement = project_settings.with_name("replacement.json")
    _write_private_text(replacement, '{"theme": "dark"}\n')
    replacement.replace(project_settings)
    assert_observed("invalidated", drifted=True)


@pytest.mark.parametrize("location", ["nested-cwd", "untrusted-worktree"])
def test_pi_diagnostics_preserve_agent_selection_when_inactive_ledger_target_is_invalid(
    hermetic_env: HermeticEnv, repo: Path, location: str
) -> None:
    henv = hermetic_env
    settings = {"defaultProvider": "openai", "defaultModel": "gpt-4.1"}
    if location == "nested-cwd":
        cwd = repo / "sub"
        cwd.mkdir()
        trust = "trusted"
    else:
        cwd = repo
        settings["defaultProjectTrust"] = "never"
        trust = "untrusted"
    _write_private_text(henv.pi_agent_dir / "settings.json", json.dumps(settings))

    project_settings = repo / _PI_SETTINGS
    _write_private_text(project_settings, json.dumps(_PI_DEFAULTS))
    _write_ledger(henv, _ledger_json(_ledger_target(repo, project_settings)))
    _write_private_text(project_settings, "{invalid")

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, cwd, command, *_PI_ARGS))
        on_disk = report["on_disk"]
        assert report["effective_cwd"] == str(cwd)
        assert report["readiness"]["native_trust"]["verdict"] == trust
        assert on_disk["provider"] == "openai"
        assert on_disk["model"] == "gpt-4.1"
        assert on_disk["source"] == "pi-agent/settings.json"
        assert on_disk["config_observe_status"] == "passed"
        assert on_disk["baseline_status"] == "unverified"
        assert on_disk["drifted"] is False
        assert "Invalid Pi settings JSON" in report["blockers"]


@pytest.mark.parametrize(
    ("host", "source"),
    [("pi", "project"), ("codex", "home"), ("codex", "system")],
)
def test_diagnostics_leave_selection_empty_for_unrelated_native_settings(
    hermetic_env: HermeticEnv,
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    host: str,
    source: str,
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex

    henv = hermetic_env
    system = henv.root / "system-codex"
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system))
    if host == "pi":
        native_path = repo / _PI_SETTINGS
        relative_path = _PI_SETTINGS
        original = json.dumps(_PI_DEFAULTS)
        unrelated = '{"theme":"dark"}\n'
        fields = _PI_DEFAULTS
    else:
        native_path = (system if source == "system" else henv.codex_home) / "config.toml"
        relative_path = "config.toml"
        original = 'model_provider = "fixture"\nmodel = "old-model"\n'
        unrelated = "project_doc_max_bytes = 12345\n"
        fields = {"model_provider": "fixture", "model": "old-model"}

    if source == "system":
        _write_private_text(native_path, unrelated)
    else:
        _write_private_text(native_path, original)
        target = _ledger_target(repo, native_path, relative_path=relative_path)
        target["fields"] = _field_baselines(fields)
        _write_ledger(henv, _ledger_json(target))
        # Replacing the file must still invalidate the recorded target identity.
        replacement = native_path.with_suffix(".replacement")
        _write_private_text(replacement, unrelated)
        replacement.replace(native_path)

    for command in ("check", "doctor"):
        with patch.dict(os.environ, henv.env, clear=True):
            assert main([command, "--host", host, "--cwd", str(repo), "--json"]) == 0
        on_disk = json.loads(capsys.readouterr().out)["on_disk"]
        assert on_disk["config_observe_status"] == "passed"
        assert (on_disk["provider"], on_disk["model"], on_disk["source"]) == (None, None, None)
        assert on_disk["baseline_status"] == ("missing" if source == "system" else "invalidated")
        assert on_disk["drifted"] is (source != "system")


@pytest.mark.parametrize("source", ["system", "home"])
def test_codex_diagnostics_attribute_malformed_config_only_in_blockers(
    hermetic_env: HermeticEnv,
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    source: str,
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex

    henv = hermetic_env
    system = henv.root / "system-codex"
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system))
    home_config = henv.codex_home / "config.toml"
    if source == "system":
        _write_private_text(system / "config.toml", "project_doc_max_bytes = [\n")
        _write_private_text(home_config, "project_doc_max_bytes = 12345\n")
        failed_source = "/etc/codex/config.toml"
    else:
        _write_private_text(home_config, "model = [\n")
        failed_source = "CODEX_HOME/config.toml"

    for command in ("check", "doctor"):
        with patch.dict(os.environ, henv.env, clear=True):
            assert main([command, "--host", "codex", "--cwd", str(repo), "--json"]) == 0
        report = json.loads(capsys.readouterr().out)
        on_disk = report["on_disk"]
        assert (on_disk["provider"], on_disk["model"], on_disk["source"]) == (None, None, None)
        assert on_disk["config_observe_status"] == "failed"
        assert any(failed_source in blocker for blocker in report["blockers"])


@pytest.mark.parametrize(
    ("field", "value"),
    [
        pytest.param("model", "12", id="integer-model"),
        pytest.param("model_provider", "12", id="integer-provider"),
        pytest.param("model", "true", id="boolean-model"),
    ],
)
def test_codex_diagnostics_withhold_nonstring_native_selection(
    hermetic_env: HermeticEnv, repo: Path, field: str, value: str
) -> None:
    henv = hermetic_env
    selection = {"model": '"native-fixture-model"', "model_provider": '"native-fixture-provider"'}
    selection[field] = value
    _write_private_text(
        henv.codex_home / "config.toml",
        "".join(f"{key} = {entry}\n" for key, entry in selection.items()),
    )

    for command in ("check", "doctor"):
        result = _diagnose(henv, repo, command, "--host", "codex")
        report = _report(result)
        on_disk = report["on_disk"]
        assert (on_disk["provider"], on_disk["model"], on_disk["source"]) == (None, None, None)
        assert on_disk["config_observe_status"] == "failed"
        assert report["blockers"] == ["native_config_unverified", "missing_host_binary"]
        assert not result.stderr
        _assert_no_echo(
            result, f"{field} = {value}", "native-fixture-model", "native-fixture-provider"
        )


@pytest.mark.parametrize(
    "invalid_entry",
    [
        pytest.param("", id="native-toml"),
        pytest.param(r'fixture_bad_escape = "\xZZ"', id="invalid-hex-escape"),
        pytest.param("fixture_bad_table = {,}", id="empty-inline-entry"),
    ],
)
def test_codex_diagnostics_read_native_toml(
    hermetic_env: HermeticEnv, repo: Path, invalid_entry: str
) -> None:
    henv = hermetic_env
    project_key = json.dumps(str(repo.resolve()), ensure_ascii=False)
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
    _write_private_text(henv.codex_home / "config.toml", native)
    make_fake_host_binary(henv.root / "bin", "codex")

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "codex"))
        on_disk = report["on_disk"]
        if invalid_entry:
            assert on_disk["config_observe_status"] == "failed"
            assert on_disk["model"] is None
            assert "native_config_unverified" in report["blockers"]
        else:
            assert on_disk["config_observe_status"] == "passed"
            assert on_disk["model"] == "gpt-5.4"
            assert report["readiness"]["native_trust"]["verdict"] == "trusted"
            assert report["blockers"] == []

    if not invalid_entry:
        from sheba.safeio import parse_native_toml

        parsed = parse_native_toml(native)
        assert parsed["fixture_literal"] == r"\x34"
        assert parsed["fixture_time"] == time(12, 34)


@pytest.mark.parametrize(
    ("value", "valid"),
    [
        pytest.param("9223372036854775808", False, id="i64-overflow"),
        pytest.param("-9223372036854775809", False, id="i64-underflow"),
        pytest.param("9223372036854775807", True, id="i64-max"),
        pytest.param("-9223372036854775808", True, id="i64-min"),
        pytest.param("23:59:60", True, id="leap-second"),
        pytest.param("0000-01-01", True, id="year-zero"),
    ],
)
def test_codex_diagnostics_verify_native_toml_boundary_values(
    hermetic_env: HermeticEnv, repo: Path, value: str, valid: bool
) -> None:
    henv = hermetic_env
    _write_private_text(henv.codex_home / "config.toml", f'model = "gpt-5.4"\nfixture = {value}\n')
    make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")

    for command in ("check", "doctor"):
        result = _diagnose(henv, repo, command, "--host", "codex")
        report = _report(result)
        on_disk = report["on_disk"]
        assert on_disk["config_observe_status"] == ("passed" if valid else "failed")
        assert on_disk["model"] == ("gpt-5.4" if valid else None)
        if valid:
            assert report["blockers"] == []
        else:
            assert "native_config_unverified" in report["blockers"]
            _assert_no_echo(result, value)


@pytest.mark.parametrize("configured", [False, True], ids=["zero-config", "configured"])
@pytest.mark.parametrize(
    "provider",
    [
        pytest.param(None, id="omitted"),
        pytest.param("", id="empty"),
        pytest.param("nonexistent-secret-provider", id="unknown"),
        "openai",
        "ollama",
        "lmstudio",
        "amazon-bedrock",
        "amazon-bedrock-runtime",
        "gcp",
        "custom",
    ],
)
def test_codex_diagnostics_verify_native_provider_ids(
    hermetic_env: HermeticEnv, repo: Path, configured: bool, provider: str | None
) -> None:
    henv = hermetic_env
    if configured:
        henv.write_host_toml(_CONFIG_V1)
    native = 'model = "fixture-model"\n'
    if provider is not None:
        native += f"model_provider = {json.dumps(provider)}\n"
    if provider == "custom":
        native += '[model_providers.custom]\nname = "Fixture provider"\n'
    _write_private_text(henv.codex_home / "config.toml", native)

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "codex"))
        assert (report["declared"] is not None) is configured
        blockers = report["blockers"]
        assert ("native_config_unverified" in blockers) is (
            provider in ("", "nonexistent-secret-provider")
        )
        if provider == "nonexistent-secret-provider":
            assert all(provider not in blocker for blocker in blockers)


@pytest.mark.parametrize("selected", [True, False], ids=["selected", "unselected"])
@pytest.mark.parametrize(
    ("provider", "options", "valid"),
    [
        pytest.param("custom", "", False, id="missing-name"),
        pytest.param(
            "custom", 'name = "Custom"\nwire_api = "chat"\n', False, id="removed-wire-api"
        ),
        pytest.param("ollama", 'name = "Custom"\n', False, id="reserved-ollama"),
        pytest.param("lmstudio", 'name = "Custom"\n', False, id="reserved-lmstudio"),
        pytest.param(
            "custom", 'name = "Custom"\nwire_api = "responses"\n', True, id="valid-custom"
        ),
        pytest.param(
            "custom",
            'name = "Custom"\n[model_providers.custom.capabilities]\nunknown_field = true\n',
            True,
            id="unknown-nested-field",
        ),
        pytest.param(
            "custom",
            'name = "Custom"\n'
            "[model_providers.custom.capabilities]\n"
            'external_web_access = "false"\n',
            False,
            id="invalid-known-nested-field",
        ),
        pytest.param(
            "custom",
            'name = "Custom"\ncapabilities.remote_compaction = { v2 = {} }\n',
            True,
            id="remote-compaction-v2-table",
        ),
        pytest.param(
            "custom",
            'name = "Custom"\ncapabilities.remote_compaction = { unsupported = {} }\n',
            True,
            id="remote-compaction-unsupported-table",
        ),
        pytest.param(
            "custom",
            'name = "Custom"\ncapabilities.remote_compaction = "v2"\n',
            True,
            id="remote-compaction-v2-string",
        ),
        pytest.param(
            "custom",
            'name = "Custom"\ncapabilities.remote_compaction = { bogus = {} }\n',
            False,
            id="remote-compaction-unknown-table",
        ),
        pytest.param(
            "custom",
            'name = "Custom"\ncapabilities.remote_compaction = { v2 = [] }\n',
            True,
            id="remote-compaction-v2-empty-array",
        ),
        pytest.param(
            "custom",
            'name = "Custom"\ncapabilities.remote_compaction = { unsupported = [] }\n',
            True,
            id="remote-compaction-unsupported-empty-array",
        ),
        pytest.param(
            "custom",
            'name = "Custom"\ncapabilities.remote_compaction = { v2 = [1] }\n',
            False,
            id="remote-compaction-v2-nonempty-array",
        ),
        pytest.param(
            "custom",
            'name = "Custom"\ncapabilities.remote_compaction = { bogus = [] }\n',
            False,
            id="remote-compaction-unknown-empty-array",
        ),
    ],
)
def test_codex_diagnostics_verify_native_provider_definitions(
    hermetic_env: HermeticEnv, repo: Path, selected: bool, provider: str, options: str, valid: bool
) -> None:
    henv = hermetic_env
    endpoint = "https://api.example.invalid"
    active_provider = provider if selected else "openai"
    _write_private_text(
        henv.codex_home / "config.toml",
        f'model_provider = "{active_provider}"\n'
        f'[model_providers.{provider}]\nbase_url = "{endpoint}"\n{options}',
    )
    make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")

    for command in ("check", "doctor"):
        result = _diagnose(henv, repo, command, "--host", "codex")
        report = _report(result)
        assert report["declared"] is None
        assert report["blockers"] == ([] if valid else ["native_config_unverified"])
        _assert_no_echo(result, endpoint, f"[model_providers.{provider}]", 'name = "Custom"')


@pytest.mark.parametrize(
    ("options", "api_origin", "blocker"),
    [
        pytest.param(
            "supports_websockets = false", "https://api.openai.com", None, id="default-websockets"
        ),
        pytest.param(
            'supports_websockets = "false"',
            "https://api.openai.com",
            "native_config_unverified",
            id="invalid-known-field",
        ),
        pytest.param(
            'wire_api = "responses"', "https://api.openai.com", None, id="default-wire-api"
        ),
        pytest.param(
            'wire_api = "chat"',
            "https://api.openai.com",
            "native_config_unverified",
            id="removed-wire-api",
        ),
        pytest.param(
            'wire_api = "responses"',
            "https://fixture.example.invalid",
            "endpoint_lock_violation",
            id="disallowed-origin",
        ),
    ],
)
def test_codex_diagnostics_verify_builtin_openai_provider_overrides(
    hermetic_env: HermeticEnv, repo: Path, options: str, api_origin: str, blocker: str | None
) -> None:
    henv = hermetic_env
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
    _write_private_text(
        henv.codex_home / "config.toml",
        f'openai_base_url = "{api_origin}/v1"\n[model_providers.openai]\n{options}\n',
    )
    make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "codex"))
        if blocker is None:
            assert report["blockers"] == []
        else:
            assert blocker in report["blockers"]


_CODEX_MODEL_CATALOG = json.dumps(
    {
        "models": [
            {
                "slug": "gpt-5.4",
                "display_name": "Fixture model",
                "default_reasoning_level": "medium",
                "supported_reasoning_levels": [{"effort": "medium", "description": "Balanced"}],
                "shell_type": "disabled",
                "visibility": "list",
                "supported_in_api": True,
                "priority": 0,
                "base_instructions": "Synthetic model instructions.",
                "support_verbosity": True,
                "truncation_policy": {"mode": "tokens", "limit": 10000},
                "experimental_supported_tools": [],
            }
        ]
    }
)


def _codex_catalog_with_approvals(approvals: object) -> str:
    catalog = json.loads(_CODEX_MODEL_CATALOG)
    catalog["models"][0]["model_messages"] = {"approvals": approvals}
    return json.dumps(catalog)


def _codex_catalog_with_duplicate_model_field(field: str, positional: bool) -> str:
    model = json.loads(_CODEX_MODEL_CATALOG)["models"][0]
    model.setdefault(field, "Fixture comment")
    duplicate = json.dumps({field: model[field]})
    model_json = f"{json.dumps(model)[:-1]}, {duplicate[1:]}"
    return f"[[{model_json}]]" if positional else f'{{"models":[{model_json}]}}'


@pytest.mark.parametrize(
    "setting", ["model_catalog_json", "model_instructions_file", "experimental_compact_prompt_file"]
)
@pytest.mark.parametrize("absolute", [True, False], ids=["absolute", "parent-relative"])
def test_codex_trusted_project_cannot_open_unrelated_startup_files(
    hermetic_env: HermeticEnv,
    repo: Path,
    capsys: pytest.CaptureFixture[str],
    setting: str,
    absolute: bool,
) -> None:
    henv = hermetic_env
    make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")
    _write_private_text(
        henv.codex_home / "config.toml",
        f'model = "home-model"\n[projects.{json.dumps(str(repo))}]\ntrust_level = "trusted"\n',
    )
    sibling = repo.parent / "unrelated-sibling"
    target = sibling / "startup-data"
    contents = _CODEX_MODEL_CATALOG if setting == "model_catalog_json" else "Fixture prompt.\n"
    _write_private_text(target, contents)
    project = repo / ".codex" / "config.toml"
    reference = str(target) if absolute else os.path.relpath(target, project.parent)
    _write_private_text(project, f'model = "project-model"\n{setting} = {json.dumps(reference)}\n')

    for command in ("check", "doctor"):
        report = _diagnose_with_closed_name(
            henv, repo, capsys, command, "--host", "codex", closed_name=sibling.name
        )
        assert report["readiness"]["native_trust"]["verdict"] == "trusted"
        assert report["on_disk"]["model"] == "project-model"
        assert report["on_disk"]["config_observe_status"] == "passed"
        assert report["blockers"] == ["native_config_unverified"]


@pytest.mark.parametrize(
    ("settings", "valid"),
    [
        pytest.param("approval_policy = 42\n", False, id="invalid-approval-policy"),
        pytest.param("model_reasoning_effort = 42\n", False, id="invalid-reasoning-effort"),
        pytest.param('sandbox_mode = "invalid"\n', False, id="invalid-sandbox-mode"),
        pytest.param('[history]\npersistence = "sometimes"\n', False, id="invalid-history"),
        pytest.param("model_catalog_json = 3\n", False, id="invalid-model-catalog"),
        pytest.param('sandbox_mode = { "read-only" = [] }\n', True, id="sandbox-empty-array"),
        pytest.param(
            '[history]\npersistence = { "save-all" = [] }\n', True, id="history-empty-array"
        ),
        pytest.param(
            '[sandbox_workspace_write]\nnetwork_access = "yes"\n',
            False,
            id="invalid-network-access",
        ),
        pytest.param("[agents]\nmax_threads = 0\n", False, id="invalid-max-threads"),
        pytest.param(
            'approval_policy = "never"\n'
            'model_reasoning_effort = "medium"\n'
            'sandbox_mode = "workspace-write"\n'
            '[history]\npersistence = "save-all"\n'
            "[sandbox_workspace_write]\nnetwork_access = false\n"
            "[agents]\nmax_threads = 1\n",
            True,
            id="valid-settings",
        ),
    ],
)
def test_codex_diagnostics_validate_native_startup_settings(
    hermetic_env: HermeticEnv, repo: Path, settings: str, valid: bool
) -> None:
    henv = hermetic_env
    if valid:
        catalog = henv.codex_home / "fixture-catalog.json"
        _write_private_text(catalog, _CODEX_MODEL_CATALOG)
        settings = f"model_catalog_json = {json.dumps(str(catalog))}\n" + settings
    _write_private_text(henv.codex_home / "config.toml", 'model = "gpt-5.4"\n' + settings)
    make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")

    for command in ("check", "doctor"):
        result = _diagnose(henv, repo, command, "--host", "codex")
        report = _report(result)
        assert report["on_disk"]["config_observe_status"] == "passed"
        assert report["on_disk"]["model"] == "gpt-5.4"
        assert report["blockers"] == ([] if valid else ["native_config_unverified"])
        if not valid:
            _assert_no_echo(result, settings.strip())


@pytest.mark.parametrize(
    ("model", "inactive_profile", "valid"),
    [
        pytest.param("", False, False, id="empty"),
        pytest.param(" ", False, False, id="space"),
        pytest.param("\t", False, False, id="tab"),
        pytest.param("\u00a0", False, False, id="nbsp"),
        pytest.param("\u0085", False, False, id="nel"),
        pytest.param(None, False, True, id="omitted"),
        pytest.param("gpt-5.4", False, True, id="nonblank"),
        pytest.param("gpt-5.4", True, True, id="inactive-blank-profile"),
    ],
)
def test_codex_diagnostics_validate_root_model_selector(
    hermetic_env: HermeticEnv,
    repo: Path,
    model: str | None,
    inactive_profile: bool,
    valid: bool,
) -> None:
    henv = hermetic_env
    settings = "" if model is None else f"model = {json.dumps(model)}\n"
    _write_private_text(henv.codex_home / "config.toml", settings)
    if inactive_profile:
        _write_private_text(henv.codex_home / "inactive.config.toml", 'model = ""\n')
    make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "codex"))
        assert report["on_disk"]["config_observe_status"] == "passed"
        assert report["blockers"] == ([] if valid else ["native_config_unverified"])


def _write_codex_v2_profile(henv: HermeticEnv, settings: str) -> Path:
    _append_toml(
        henv.sheba_global_dir / "config.toml",
        '\n[models.public-fast.native.codex]\nnative_profile = "active"\n',
    )
    profile = henv.codex_home / "active.config.toml"
    _write_private_text(profile, settings)
    return profile


@pytest.mark.parametrize(
    ("root_model", "profile_model", "valid"),
    [
        pytest.param("", "gpt-5.4", True, id="profile-replaces-blank-model"),
        pytest.param("gpt-5.4", "", False, id="profile-overrides-with-empty-model"),
        pytest.param("gpt-5.4", " ", False, id="profile-overrides-with-space-model"),
    ],
)
def test_codex_diagnostics_validate_model_selector_after_v2_profile(
    hermetic_env: HermeticEnv,
    repo: Path,
    public_catalog: None,
    capsys: pytest.CaptureFixture[str],
    root_model: str,
    profile_model: str,
    valid: bool,
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex
    from sheba.types import EffectiveResolution

    henv = hermetic_env
    _write_private_text(
        henv.codex_home / "config.toml",
        f"model = {json.dumps(root_model)}\n"
        'model_providers.public_default.name = "Public default"\n',
    )
    _write_codex_v2_profile(henv, f"model = {json.dumps(profile_model)}\n")
    make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")

    native_overrides = codex._native_default_overrides

    def inherit_native_model(resolution: EffectiveResolution) -> dict[str, object]:
        overrides = native_overrides(resolution)
        del overrides["model"]
        return overrides

    # Select the native profile through its model binding and isolate the
    # profile's model value from the explicit model override.
    with (
        patch.dict(os.environ, henv.env, clear=True),
        patch.object(codex, "_native_default_overrides", side_effect=inherit_native_model),
    ):
        for command in ("check", "doctor"):
            status = main(
                [command, "--host", "codex", "--model", "public-fast", "--cwd", str(repo), "--json"]
            )
            output = capsys.readouterr()
            assert status == 0, output.err
            report = json.loads(output.out)
            assert report["on_disk"]["config_observe_status"] == "passed"
            assert report["blockers"] == ([] if valid else ["native_config_unverified"])


@pytest.fixture(params=["root", "v2-profile"])
def codex_startup_layer(
    hermetic_env: HermeticEnv, public_catalog: None, request: pytest.FixtureRequest
) -> Path:
    henv = hermetic_env
    config = henv.codex_home / "config.toml"
    _write_private_text(
        config, 'model = "gpt-5.4"\nmodel_providers.public_default.name = "Public default"\n'
    )
    make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")
    return config if request.param == "root" else _write_codex_v2_profile(henv, "")


@pytest.mark.parametrize(
    ("contents", "valid"),
    [
        pytest.param(None, False, id="missing"),
        pytest.param("{bad", False, id="malformed"),
        pytest.param('{"models":[]}', False, id="empty"),
        pytest.param(_CODEX_MODEL_CATALOG, True, id="nonempty"),
        pytest.param(_codex_catalog_with_approvals(123), False, id="invalid-approval-messages"),
        pytest.param(
            _codex_catalog_with_approvals(
                {"on_request": "Request approval.", "granular": {"intro": "Approval rules."}}
            ),
            True,
            id="valid-approval-messages",
        ),
        pytest.param(
            json.dumps([json.loads(_CODEX_MODEL_CATALOG)["models"]]), True, id="positional"
        ),
        pytest.param("[[]]", False, id="empty-positional-models"),
        pytest.param("[]", False, id="empty-positional-record"),
        pytest.param(
            r'{"metadata": {"ignored": "\uD800"}, '
            + _CODEX_MODEL_CATALOG[1:].replace(
                '"priority": 0', '"priority": 0, "comment": 1e400, "comment": 0'
            ),
            True,
            id="ignored-metadata",
        ),
        pytest.param(
            _CODEX_MODEL_CATALOG.replace('"priority": 0', '"priority": 1e400'),
            False,
            id="overflowing-priority",
        ),
        pytest.param(
            _CODEX_MODEL_CATALOG.replace('"priority": 0', '"priority": "0"'),
            False,
            id="string-priority",
        ),
        *(
            pytest.param(
                _codex_catalog_with_duplicate_model_field(field, positional),
                valid,
                id=f"duplicate-{field}-{envelope}",
            )
            for field, valid in (("comment", True), ("priority", False))
            for positional, envelope in ((False, "object"), (True, "positional"))
        ),
    ],
)
def test_codex_diagnostics_validate_referenced_model_catalog(
    hermetic_env: HermeticEnv,
    repo: Path,
    codex_startup_layer: Path,
    contents: str | None,
    valid: bool,
) -> None:
    henv = hermetic_env
    catalog = henv.codex_home / "fixture-catalog.json"
    if contents is not None:
        _write_private_text(catalog, contents)
    _append_toml(codex_startup_layer, f'model_catalog_json = "{catalog.name}"\n')

    for command in ("check", "doctor"):
        result = _diagnose(henv, repo, command, "--host", "codex", "--model", "public-fast")
        report = _report(result)
        assert report["on_disk"]["config_observe_status"] == "passed"
        assert report["blockers"] == ([] if valid else ["native_config_unverified"])


@pytest.mark.parametrize(
    ("child", "access", "valid"),
    [
        pytest.param("../shared", "read", False, id="parent-traversal"),
        pytest.param("./sub", "read", False, id="dot-prefixed-child"),
        pytest.param("/etc", "read", False, id="absolute-child"),
        pytest.param("docs/*.md", "read", False, id="read-glob"),
        pytest.param("docs/*.md", "write", False, id="write-glob"),
        pytest.param("docs/**/sub", "read", False, id="intermediate-glob"),
        pytest.param("docs/*.md", "deny", True, id="deny-glob"),
        pytest.param("docs/*.md", "none", True, id="none-glob"),
        pytest.param("docs/**", "read", True, id="recursive-read"),
        pytest.param("docs/**", "write", True, id="recursive-write"),
    ],
)
def test_codex_diagnostics_validate_selected_workspace_permissions(
    hermetic_env: HermeticEnv,
    repo: Path,
    codex_startup_layer: Path,
    child: str,
    access: str,
    valid: bool,
) -> None:
    _append_toml(
        codex_startup_layer,
        'default_permissions = "fixture"\n'
        '[permissions.fixture]\nextends = ":read-only"\n'
        f'filesystem.":workspace_roots"."{child}" = "{access}"\n',
    )

    for command in ("check", "doctor"):
        report = _report(
            _diagnose(hermetic_env, repo, command, "--host", "codex", "--model", "public-fast")
        )
        assert report["on_disk"]["config_observe_status"] == "passed"
        assert report["blockers"] == ([] if valid else ["native_config_unverified"])


@pytest.mark.parametrize("filesystem_key", [":root", ":minimal", ":tmpdir", ":slash_tmp"])
@pytest.mark.parametrize(
    ("access", "blockers"),
    [
        pytest.param('{ relative = "read" }', ["native_config_unverified"], id="relative"),
        pytest.param('"read"', [], id="scalar"),
        pytest.param('{ "." = "read" }', [], id="whole-path"),
        pytest.param('{ "./**" = "read" }', [], id="whole-subtree"),
        pytest.param("{}", [], id="empty-table"),
    ],
)
def test_codex_diagnostics_validate_selected_whole_path_permission(
    hermetic_env: HermeticEnv,
    repo: Path,
    codex_startup_layer: Path,
    filesystem_key: str,
    access: str,
    blockers: list[str],
) -> None:
    henv = hermetic_env
    _append_toml(
        codex_startup_layer,
        'default_permissions = "fixture"\n'
        '[permissions.fixture]\nextends = ":read-only"\n'
        f'filesystem."{filesystem_key}" = {access}\n',
    )

    for command in ("check", "doctor"):
        report = _report(
            _diagnose(henv, repo, command, "--host", "codex", "--model", "public-fast")
        )
        assert report["on_disk"]["config_observe_status"] == "passed"
        assert report["blockers"] == blockers


@pytest.mark.parametrize(
    ("settings", "valid"),
    [
        pytest.param("model_instructions_file = false\n", False, id="non-string-instructions"),
        pytest.param(
            'model_instructions_file = "fixture-instructions.md"\n',
            False,
            id="missing-instructions",
        ),
        pytest.param('forced_login_method = "invalid"\n', False, id="invalid-login"),
        *(
            pytest.param(
                'model_instructions_file = "fixture-instructions.md"\n'
                f'forced_login_method = "{login}"\n',
                True,
                id=login,
            )
            for login in ("chatgpt", "api")
        ),
    ],
)
def test_codex_diagnostics_validate_model_instructions_and_forced_login(
    hermetic_env: HermeticEnv, repo: Path, codex_startup_layer: Path, settings: str, valid: bool
) -> None:
    henv = hermetic_env
    if valid:
        _write_private_text(henv.codex_home / "fixture-instructions.md", "Fixture instructions.\n")
    _append_toml(codex_startup_layer, settings)

    for command in ("check", "doctor"):
        result = _diagnose(henv, repo, command, "--host", "codex", "--model", "public-fast")
        report = _report(result)
        assert report["on_disk"]["config_observe_status"] == "passed"
        assert report["blockers"] == ([] if valid else ["native_config_unverified"])


_VALID_CODEX_STARTUP_SETTINGS = (
    "tool_output_token_limit = 10\n"
    'chatgpt_base_url = "https://chatgpt.example.invalid/backend-api/"\n'
    'experimental_compact_prompt_file = "compact.md"\n'
    "apps._default.enabled = false\n"
    'forced_chatgpt_workspace_id = "fixture-workspace"\n'
    "ghost_snapshot.disable_warnings = true\n"
    'projects.example.trust_level = "untrusted"\n'
    '[plugins."demo@fixture"]\nenabled = false\n'
)


@pytest.mark.parametrize(
    ("settings", "valid"),
    [
        pytest.param('[plugins."demo@fixture"]\nenabled = "yes"\n', False, id="plugin-enabled"),
        pytest.param('tool_output_token_limit = "ten"\n', False, id="tool-output-limit"),
        pytest.param("chatgpt_base_url = 123\n", False, id="chatgpt-base-url"),
        pytest.param(
            'experimental_compact_prompt_file = "missing.md"\n', False, id="missing-compact-prompt"
        ),
        pytest.param('apps._default.enabled = "no"\n', False, id="app-default-enabled"),
        pytest.param("forced_chatgpt_workspace_id = 42\n", False, id="workspace-id"),
        pytest.param('ghost_snapshot.disable_warnings = "no"\n', False, id="ghost-warnings"),
        pytest.param("projects.example.trust_level = 1\n", False, id="project-trust-level"),
        pytest.param(_VALID_CODEX_STARTUP_SETTINGS, True, id="valid-settings"),
    ],
)
def test_codex_diagnostics_validate_startup_settings_in_active_layer(
    hermetic_env: HermeticEnv,
    repo: Path,
    codex_startup_layer: Path,
    settings: str,
    valid: bool,
) -> None:
    henv = hermetic_env
    if valid:
        _write_private_text(henv.codex_home / "compact.md", "Fixture compaction prompt.\n")
    _append_toml(codex_startup_layer, settings)

    for command in ("check", "doctor"):
        report = _report(
            _diagnose(henv, repo, command, "--host", "codex", "--model", "public-fast")
        )
        assert report["on_disk"]["config_observe_status"] == "passed"
        assert report["blockers"] == ([] if valid else ["native_config_unverified"])


def test_codex_diagnostics_validate_startup_settings_after_v2_profile_overrides(
    hermetic_env: HermeticEnv, repo: Path, public_catalog: None
) -> None:
    henv = hermetic_env
    make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")
    _write_private_text(
        henv.codex_home / "config.toml",
        'model = "gpt-5.4"\n'
        'model_providers.public_default.name = "Public default"\n'
        'tool_output_token_limit = "ten"\n'
        "chatgpt_base_url = 123\n"
        'experimental_compact_prompt_file = "missing.md"\n'
        '[plugins."demo@fixture"]\nenabled = "yes"\n',
    )
    _write_private_text(henv.codex_home / "compact.md", "Fixture compaction prompt.\n")
    _write_codex_v2_profile(henv, _VALID_CODEX_STARTUP_SETTINGS)

    for command in ("check", "doctor"):
        report = _report(
            _diagnose(henv, repo, command, "--host", "codex", "--model", "public-fast")
        )
        assert report["on_disk"]["config_observe_status"] == "passed"
        assert report["blockers"] == []


@pytest.mark.parametrize(
    "setting", ["model_instructions_file", "model_catalog_json", "experimental_compact_prompt_file"]
)
@pytest.mark.parametrize(
    ("home_mode", "mode", "link", "valid"),
    [
        pytest.param(0o700, 0o644, None, True, id="0700-0644"),
        pytest.param(0o700, 0o664, None, True, id="0700-0664"),
        pytest.param(0o777, 0o644, None, False, id="0777-0644"),
        *([pytest.param(0o700, 0o000, None, False, id="unreadable")] if os.geteuid() != 0 else []),
        pytest.param(0o700, 0o644, "symlink", False, id="symlink"),
        pytest.param(0o700, 0o644, "hardlink", False, id="hardlink"),
    ],
)
def test_codex_diagnostics_validate_startup_file_permissions(
    hermetic_env: HermeticEnv,
    repo: Path,
    setting: str,
    home_mode: int,
    mode: int,
    link: str | None,
    valid: bool,
) -> None:
    henv = hermetic_env
    make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")
    _write_private_text(
        henv.codex_home / "config.toml",
        f'model = "gpt-5.4"\n{setting} = "startup-data"\n',
    )
    startup_file = henv.codex_home / "startup-data"
    target = startup_file if link is None else henv.codex_home / "original"
    contents = _CODEX_MODEL_CATALOG if setting == "model_catalog_json" else "Fixture prompt.\n"
    _write_private_text(target, contents)
    target.chmod(mode)
    if link == "symlink":
        startup_file.symlink_to(target.name)
    elif link == "hardlink":
        os.link(target, startup_file)
    henv.codex_home.chmod(home_mode)

    for command in ("check", "doctor"):
        report = _report(
            _diagnose(
                henv, repo, command, "--host", "codex", unreadable=target if mode == 0 else None
            )
        )
        assert report["on_disk"]["config_observe_status"] == "passed"
        assert report["blockers"] == ([] if valid else ["native_config_unverified"])


def test_codex_diagnostics_validate_the_effective_native_selection(
    hermetic_env: HermeticEnv,
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex

    henv = hermetic_env
    system = henv.root / "system-codex"
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system))
    _write_private_text(system / "config.toml", "model = 12\n")

    secret_label = "https://secret.example.invalid"
    for model, expected in (("gpt-5.4", "gpt-5.4"), (secret_label, "<redacted>")):
        _write_private_text(henv.codex_home / "config.toml", f'model = "{model}"\n')
        for command in ("check", "doctor"):
            with patch.dict(os.environ, henv.env, clear=True):
                assert main([command, "--host", "codex", "--cwd", str(repo), "--json"]) == 0
            output = capsys.readouterr()
            assert secret_label not in output.out + output.err
            report = json.loads(output.out)
            on_disk = report["on_disk"]
            assert on_disk["model"] == expected
            assert on_disk["source"] == "CODEX_HOME/config.toml"
            assert on_disk["config_observe_status"] == "passed"
            assert "native_config_unverified" not in report["blockers"]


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


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
def test_diagnostics_reject_nan_in_shim_manifest(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str
) -> None:
    henv = hermetic_env
    _assert_exit(run_sheba_subprocess(["export-bin"], henv.env, cwd=repo), 0)
    manifest = henv.sheba_state_dir / "v1" / "shims.json"
    state = json.loads(manifest.read_bytes())
    state["directories"][str(henv.sheba_bin_dir)]["sheba-pi"]["profile"] = float("nan")
    _write_private_text(manifest, json.dumps(state))

    result = _diagnose(henv, repo, diagnostic, "--host", "pi")
    _assert_exit(result, 6)
    assert not result.stdout
    assert json.loads(result.stderr)["error"]["code"] == "corrupt_shim_manifest"


@pytest.mark.parametrize("command", ["init", "check", "grant"])
@pytest.mark.parametrize("operation", ["realpath", "stat", "getcwd"])
def test_commands_propagate_cwd_eio(
    hermetic_env: HermeticEnv,
    repo: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    command: str,
    operation: str,
) -> None:
    from sheba.cli import main
    from sheba.types import ExitCode

    henv = hermetic_env
    cwd = repo.resolve()
    before = _snapshot(henv.root)
    with patch.dict(os.environ, henv.env, clear=True):
        if operation == "getcwd":
            monkeypatch.chdir(cwd)
            error = OSError(errno.EIO, "injected getcwd failure")
            with patch.object(os, "getcwd", side_effect=error) as getcwd:
                status = main([command, "--json"])
            getcwd.assert_called_once_with()
        else:
            with _inject_file_eio(operation, cwd):
                status = main([command, "--cwd", str(cwd), "--json"])
    output = capsys.readouterr()
    assert status == ExitCode.IO_OR_CORRUPT_STATE, output
    assert not output.out
    assert _snapshot(henv.root) == before


@pytest.mark.parametrize("command", ["init", "check", "grant"])
@pytest.mark.parametrize("cwd_name", ["missing", "README.md"])
def test_commands_reject_missing_or_non_directory_cwd(
    hermetic_env: HermeticEnv, repo: Path, command: str, cwd_name: str
) -> None:
    result = _diagnose(hermetic_env, repo, command, "--cwd", str(repo / cwd_name))

    _assert_exit(result, 2)
    assert not result.stdout
    assert json.loads(result.stderr)["error"]["code"] == "invalid_cwd"


def test_check_and_init_reject_cwd_through_regular_file(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    ordinary_file = repo / "ordinary-file"
    ordinary_file.touch()
    subdir = repo / "subdir"
    subdir.mkdir()

    invalid_cwd = str(ordinary_file / "..")
    for args in (("check", "--host", "pi"), ("init",)):
        result = _diagnose(hermetic_env, repo, *args, "--cwd", invalid_cwd)
        _assert_exit(result, 2)
        assert not result.stdout
        assert json.loads(result.stderr)["error"]["code"] == "invalid_cwd"
    assert not (repo / "sheba.toml").exists()

    valid_cwd = str(subdir / "..")
    check = _diagnose(hermetic_env, repo, "check", "--cwd", valid_cwd, "--host", "pi")
    assert _report(check)["effective_cwd"] == str(repo.resolve())
    init = run_sheba_subprocess(["init", "--cwd", valid_cwd, "--json"], hermetic_env.env, cwd=repo)
    assert _report(init)["status"] == "created"
    assert (repo / "sheba.toml").is_file()


@pytest.mark.skipif(
    sys.platform != "linux" or not Path("/dev/full").is_char_device(),
    reason="requires Linux /dev/full",
)
@pytest.mark.parametrize(
    ("command", "unbuffered", "stderr_full"),
    [
        pytest.param("check", False, False, id="check-buffered"),
        pytest.param("check", True, False, id="check-unbuffered"),
        pytest.param("check", False, True, id="check-both-streams"),
        pytest.param("init", False, False, id="init"),
        pytest.param("recover", False, False, id="recover"),
    ],
)
def test_cli_report_output_io_error(
    hermetic_env: HermeticEnv, repo: Path, command: str, unbuffered: bool, stderr_full: bool
) -> None:
    args = ["init", "--cwd", str(repo)] if command == "init" else [command, "--host", "pi"]
    env = hermetic_env.env | ({"PYTHONUNBUFFERED": "1"} if unbuffered else {})
    with Path("/dev/full").open("wb") as full:
        result = run(
            [sys.executable, "-m", "sheba", *args, "--json"],
            cwd=repo,
            env=env,
            stdout=full,
            stderr=full if stderr_full else PIPE,
            text=True,
            timeout=10,
            check=False,
        )

    assert result.returncode == 6, result.stderr
    if not stderr_full:
        assert json.loads(result.stderr)["error"]["code"] == "output_io_error"


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX stdout descriptors")
@pytest.mark.parametrize("unbuffered", [False, True], ids=["buffered", "unbuffered"])
@pytest.mark.parametrize("pipe_full", [False, True], ids=["writable", "full"])
def test_check_reports_full_nonblocking_stdout(
    hermetic_env: HermeticEnv, repo: Path, unbuffered: bool, pipe_full: bool
) -> None:
    argv = [sys.executable, "-m", "sheba", "check", "--host", "pi", "--cwd", str(repo), "--json"]
    env = hermetic_env.env | ({"PYTHONUNBUFFERED": "1"} if unbuffered else {})
    with ExitStack() as descriptors:
        stdout = PIPE
        if pipe_full:
            read_fd, write_fd = os.pipe()
            descriptors.callback(os.close, read_fd)
            descriptors.callback(os.close, write_fd)
            os.set_blocking(write_fd, False)
            with suppress(BlockingIOError):
                while True:
                    os.write(write_fd, b"x" * 4096)
            # A chunk may not fit while there is still room to write a few bytes.
            with pytest.raises(BlockingIOError):
                while True:
                    os.write(write_fd, b"x")
            stdout = write_fd
        result = run(
            argv,
            cwd=repo,
            env=env,
            stdout=stdout,
            stderr=PIPE,
            text=True,
            timeout=10,
            check=False,
        )

    if pipe_full:
        assert result.returncode == 6, result.stderr
        assert json.loads(result.stderr)["error"]["code"] == "output_io_error"
    else:
        assert _report(result)["host"] == "pi"


@pytest.mark.skipif(
    sys.platform != "linux" or not Path("/dev/full").is_char_device(),
    reason="requires Linux /dev/full",
)
@pytest.mark.parametrize("command", [(), ("check",)], ids=["top-level", "check"])
@pytest.mark.parametrize("unbuffered", [False, True], ids=["buffered", "unbuffered"])
@pytest.mark.parametrize("stdout_full", [False, True], ids=["writable", "dev-full"])
def test_cli_help_output_io_error(
    hermetic_env: HermeticEnv,
    repo: Path,
    command: tuple[str, ...],
    unbuffered: bool,
    stdout_full: bool,
) -> None:
    argv = [sys.executable, "-m", "sheba", *command, "--help"]
    env = hermetic_env.env | ({"PYTHONUNBUFFERED": "1"} if unbuffered else {})
    with ExitStack() as descriptors:
        stdout = descriptors.enter_context(Path("/dev/full").open("wb")) if stdout_full else PIPE
        result = run(
            argv,
            cwd=repo,
            env=env,
            stdout=stdout,
            stderr=PIPE,
            text=True,
            timeout=10,
            check=False,
        )

    assert result.returncode == (6 if stdout_full else 0), result.stderr
    if not stdout_full:
        assert result.stdout.startswith("usage: sheba")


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


def test_init_fstat_failure_leaves_no_project_file_and_allows_retry(
    hermetic_env: HermeticEnv, repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from sheba import safeio
    from sheba.cli import main

    henv = hermetic_env
    project = repo / "sheba.toml"
    args = ["init", "--cwd", str(repo), "--json"]
    fstat = os.fstat
    exclusive_create = safeio.exclusive_create_bytes
    injected = False

    def fail_first_regular_fstat(fd: int) -> os.stat_result:
        nonlocal injected
        info = fstat(fd)
        if not injected and stat.S_ISREG(info.st_mode) and info.st_size == 0:
            injected = True
            raise OSError(errno.EIO, "injected init fstat failure")
        return info

    def create_with_fault(*args, **kwargs):
        with patch.object(os, "fstat", side_effect=fail_first_regular_fstat):
            return exclusive_create(*args, **kwargs)

    with (
        patch.dict(os.environ, henv.env, clear=True),
        patch.object(safeio, "exclusive_create_bytes", side_effect=create_with_fault),
    ):
        status = main(args)
    output = capsys.readouterr()
    assert injected
    assert status == 6, output.err
    assert project not in repo.iterdir()
    assert not list(repo.rglob(".sheba-tmp-*"))

    retry = run_sheba_subprocess(args, henv.env, cwd=repo)
    assert _report(retry)["status"] == "created"
    assert tomllib.loads(project.read_text(encoding="utf-8")) == {"schema_version": 1}
    _assert_exit(_check_config(henv, repo, "--host", "pi"), 0)


_CONFIG_V1 = "schema_version = 1\n"
_CORP_ORIGIN = "https://corp-gateway.example.invalid"
_CORP_URL = f"{_CORP_ORIGIN}/internal/v1"
_CORP_ROUTE = f"""
[providers.corp]
protocol = "openai-compatible"
base_url = "{_CORP_URL}"
allowed_origins = ["{_CORP_ORIGIN}"]
"""
_CORP_PROVIDER = _CORP_ROUTE + 'auth_kind = "none"\n'
_CORP_MODEL = """
[models.corp-fast]
remote_id = "corp-fast"
provider = "corp"
"""
_CORP_MCP_ENV = '\n[mcp_env.corp_jira]\nenv_var = "CORP_JIRA_TOKEN"\n'
_CORP_SELECTION = ("--model", "corp-fast")
_CORP_SCOPES = ("model:corp-fast", "provider:corp")
_PLUGIN_ENABLE = 'plugins_enable = ["corp-pi-ext"]\n'
_PLUGIN_DISABLE = 'plugins_disable = ["corp-pi-ext"]\n'
_ORPHAN_CLONE_ID = "0123456789abcdef0123456789abcdef"


@pytest.fixture
def public_catalog(hermetic_env: HermeticEnv, repo: Path) -> None:
    hermetic_env.write_global_config(
        _CONFIG_V1
        + """
[defaults]
host = "pi"
model = "public-fast"

[model_templates.fast]
remote_id = "vendor/fast-v2"
context_window = 16384
max_output_tokens = 4096
reasoning_efforts = ["low", "medium"]

[providers.public_default]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://public.example.invalid/v1"
visibility = "public"

[models.public-fast]
remote_id = "public-fast"
provider = "public_default"
visibility = "public"
"""
    )


@pytest.fixture
def private_catalog(hermetic_env: HermeticEnv, public_catalog: None) -> Path:
    return hermetic_env.write_host_toml(
        "# user comments\nschema_version = 1  # keep the schema\n" + _CORP_PROVIDER + _CORP_MODEL
    )


@pytest.fixture
def precedence_toml(public_catalog: None) -> str:
    models = {
        "machine-fast": "corp",
        "project-fast": "public_default",
        "clone-fast": "corp",
        "profile-fast": "public_default",
        "caller-fast": "corp",
    }
    text = (
        _CONFIG_V1
        + '\n[defaults]\nmodel = "machine-fast"\n'
        + _CORP_PROVIDER
        + 'visibility = "public"\n'
    )
    for model, provider in models.items():
        text += f'\n[models.{model}]\nremote_id = "{model}"\nprovider = "{provider}"\n'
        text += 'visibility = "public"\n'
    for precedence in ("caller-wins", "profile-wins"):
        text += f"""
[profiles.{precedence}]
host = "pi"
default_model = "profile-fast"
arg_precedence = "{precedence}"
"""
    return text


def _write_project(repo: Path, selection: str) -> Path:
    path = repo / "sheba.toml"
    _write_private_text(path, _CONFIG_V1 + selection)
    return path


def _append_toml(path: Path, text: str) -> None:
    with path.open("a", encoding="utf-8") as stream:
        stream.write(text)


def _check_config(
    henv: HermeticEnv, cwd: Path, *args: str, stdin_text: str | None = None
) -> CompletedProcess[str]:
    # A prior grant may have created state.lock. Check must leave it and all other files alone.
    before = _snapshot(henv.root)
    result = run_sheba_subprocess(
        ["check", *args, "--json"], henv.env, cwd=cwd, stdin_text=stdin_text
    )
    assert _snapshot(henv.root) == before
    return result


def _grant(
    henv: HermeticEnv, target: Path, *scopes: str, revoke: bool = False
) -> CompletedProcess[str]:
    args = ["grant", "--cwd", str(target), "--json"]
    for scope in scopes:
        args.extend(("--scope", scope))
    if revoke:
        args.append("--revoke")
    return run_sheba_subprocess(args, henv.env, cwd=henv.root)


def _assert_exit(result: CompletedProcess[str], expected: int) -> None:
    assert result.returncode == expected, result.stdout + result.stderr


def _declared(result: CompletedProcess[str], provider: str, model: str) -> dict[str, Any]:
    declared = _report(result)["declared"]
    assert isinstance(declared, dict)
    assert (declared["provider"], declared["model"]) == (provider, model)
    return declared


def _assert_provenance(declared: dict[str, Any], field: str, value: str | bool, layer: str) -> None:
    provenance = declared["provenance"][field]
    assert provenance["value"] == value
    assert provenance["source_layer"] == layer
    assert isinstance(provenance["source_label"], str) and provenance["source_label"].strip()


def test_check_redacts_credential_shaped_declared_ids(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    henv = hermetic_env
    provider = "-".join(("sk", "provider", "1234567890"))
    model = "-".join(("sk", "model", "1234567890"))
    henv.write_global_config(
        f"""[defaults]
model = "{model}"

[providers.{provider}]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://public.example.invalid/v1"
visibility = "public"

[models.{model}]
provider = "{provider}"
remote_id = "native-fixture"
visibility = "public"
"""
    )

    result = _diagnose(henv, repo, "check", *_PI_ARGS)
    declared = _declared(result, "<redacted>", "<redacted>")
    _assert_provenance(declared, "provider", "<redacted>", "global")
    _assert_provenance(declared, "model", "<redacted>", "global")
    _assert_no_echo(result, provider, model)

    plain = run_sheba_subprocess(["check", *_PI_ARGS], henv.env, cwd=repo)
    _assert_exit(plain, 0)
    assert "Declared provider '<redacted>', model '<redacted>'" in plain.stdout.splitlines()
    _assert_no_echo(plain, provider, model)


def test_us2_selection_precedence_and_redacted_provenance(
    hermetic_env: HermeticEnv, repo: Path, precedence_toml: str
) -> None:
    henv = hermetic_env

    def check_selection(provider: str, model: str, layer: str, *args: str) -> None:
        result = _check_config(henv, repo, *args)
        declared = _declared(result, provider, model)
        _assert_provenance(declared, "model", model, layer)
        assert declared["provenance"]["provider"]["value"] == provider
        _assert_no_echo(result, _CORP_URL, _CORP_ORIGIN)

    check_selection("public_default", "public-fast", "global")

    host_toml = henv.write_host_toml(precedence_toml)
    check_selection("corp", "machine-fast", "machine")

    _write_project(repo, '\n[hosts.pi]\ndefault_model = "project-fast"\n')
    check_selection("public_default", "project-fast", "project")

    grant = _report(_grant(henv, repo))
    _append_toml(
        host_toml,
        f'\n[clone_overrides."{grant["clone_id"]}"]\ndefault_model = "clone-fast"\n',
    )
    check_selection("corp", "clone-fast", "machine_clone")
    check_selection("public_default", "profile-fast", "profile", "--profile", "caller-wins")
    check_selection(
        "corp", "caller-fast", "cli", "--profile", "caller-wins", "--model", "caller-fast"
    )
    check_selection(
        "public_default",
        "profile-fast",
        "profile",
        "--profile",
        "profile-wins",
        "--model",
        "caller-fast",
    )


@pytest.mark.parametrize(
    ("profile", "expected_exit"),
    [("profile-wins", 0), ("caller-wins", 3), ("unpinned-profile-wins", 3)],
)
def test_us2_provider_validation_respects_profile_precedence(
    hermetic_env: HermeticEnv,
    repo: Path,
    precedence_toml: str,
    profile: str,
    expected_exit: int,
) -> None:
    from sheba.config import load_config
    from sheba.policy import resolve_effective
    from sheba.types import EffectiveResolution, MissingBindingError

    henv = hermetic_env
    henv.write_host_toml(
        precedence_toml
        + """
[profiles.unpinned-profile-wins]
host = "pi"
arg_precedence = "profile-wins"
"""
    )

    # The caller provider is a launch selector. Diagnostics expose the profile selector.
    def resolve() -> EffectiveResolution:
        return resolve_effective(
            load_config(repo, henv.env),
            effective_cwd=str(repo),
            env=henv.env,
            cli_profile=profile,
            cli_provider="retired",
        )

    if expected_exit == 3:
        with pytest.raises(MissingBindingError, match="^missing provider binding$") as exc:
            resolve()
        assert exc.value.exit_code == expected_exit
        return

    resolution = resolve()
    assert resolution.provider is not None and resolution.provider.id == "public_default"
    assert resolution.model is not None and resolution.model.id == "profile-fast"
    assert resolution.provenance["provider"].source_layer == "profile"

    _install_pi_package(henv)
    _register_pi_public_default(henv, "profile-fast")
    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--profile", profile))
        assert report["blockers"] == []
        declared = report["declared"]
        assert (declared["provider"], declared["model"]) == ("public_default", "profile-fast")
        _assert_provenance(declared, "provider", "public_default", "profile")
        _assert_provenance(declared, "model", "profile-fast", "profile")


def test_us2_model_inherits_template_remote_id_with_provider_and_native_compat(
    hermetic_env: HermeticEnv, repo: Path, public_catalog: None
) -> None:
    from sheba.config import load_config
    from sheba.types import CodexModelNativeCompat, HostId, PiModelNativeCompat

    henv = hermetic_env
    henv.write_host_toml(
        _CONFIG_V1
        + _CORP_PROVIDER
        + 'visibility = "public"\n'
        + """
[models.corp-fast]
template = "fast"
provider = "corp"
visibility = "public"

[models.corp-fast.native.pi]
disabled_thinking_levels = ["off"]
max_tokens_field = "max_completion_tokens"
thinking_level_map = {high = "medium"}

[models.corp-fast.native.codex]
reasoning_effort = "medium"
native_profile = "fixture-native"
"""
    )
    _write_project(repo, 'default_model = "corp-fast"\n')
    declared = _report(_check_config(henv, repo))["declared"]
    assert isinstance(declared, dict) and declared["provider"] == "corp"
    _assert_provenance(declared, "model", "corp-fast", "project")

    loaded = load_config(repo, henv.env)
    assert loaded is not None
    model = loaded.models["corp-fast"]
    assert model.template == "fast"
    assert model.remote_id == loaded.model_templates["fast"].remote_id == "vendor/fast-v2"
    provider = loaded.providers[model.provider]
    assert provider.id == "corp"
    assert provider.protocol == "openai-compatible"
    assert provider.base_url == _CORP_URL
    assert model.native == {
        HostId.PI: PiModelNativeCompat(
            disabled_thinking_levels=("off",),
            thinking_level_map={"high": "medium"},
            max_tokens_field="max_completion_tokens",
        ),
        HostId.CODEX: CodexModelNativeCompat(
            reasoning_effort="medium", native_profile="fixture-native"
        ),
    }


@pytest.mark.parametrize(
    ("provider", "model", "status", "missing"),
    [
        pytest.param("public_default", "project-fast", "passed", [], id="match"),
        pytest.param("corp", "project-fast", "failed", [], id="wrong-provider"),
        pytest.param("public_default", "public-fast", "failed", [], id="wrong-model"),
        pytest.param("", "project-fast", "failed", [], id="empty-provider"),
        pytest.param("public_default", "", "failed", [], id="empty-model"),
        pytest.param(None, "project-fast", "unverified", ["observed_provider"], id="null-provider"),
        pytest.param("public_default", None, "unverified", ["observed_model"], id="null-model"),
    ],
)
def test_us2_matched_evidence_is_compared_with_declared_selection(
    hermetic_env: HermeticEnv,
    repo: Path,
    precedence_toml: str,
    pi_settings: Path,
    provider: str | None,
    model: str | None,
    status: str,
    missing: list[str],
) -> None:
    hermetic_env.write_host_toml(precedence_toml)
    _write_project(repo, 'default_model = "project-fast"\n')
    evidence = _evidence(repo.resolve()) | {"provider": provider, "model": model}
    report = _report(_check_evidence(hermetic_env, repo, json.dumps(evidence)))

    assert isinstance(report["declared"], dict)
    assert (report["declared"]["provider"], report["declared"]["model"]) == (
        "public_default",
        "project-fast",
    )
    assert report["on_disk"]["model"] == _PI_DEFAULTS["defaultModel"]
    runtime = report["runtime_observed"]
    assert runtime["evidence_received"] is True
    assert runtime["status"] == status
    assert runtime["session_id"] == evidence["session_id"]
    assert (runtime["provider"], runtime["model"]) == (provider, model)
    assert runtime["missing"] == missing


@pytest.mark.parametrize("profile", [None, "runtime"], ids=["default-shim", "profile-shim"])
def test_diagnostics_match_implicit_shim_entry_and_native_model_id(
    hermetic_env: HermeticEnv, repo: Path, public_catalog: None, profile: str | None
) -> None:
    henv = hermetic_env
    henv.write_host_toml(
        """[defaults]
model = "catalog-fast"

[models.catalog-fast]
template = "fast"
provider = "public_default"
visibility = "public"

[profiles.runtime]
host = "pi"
shim_name = "pi-runtime-custom"
default_model = "catalog-fast"
"""
    )
    entry = "sheba-pi" if profile is None else "pi-runtime-custom"
    args = () if profile is None else ("--profile", profile)
    evidence = _evidence(repo) | {
        "entry": entry,
        "provider": "public_default",
        "model": "vendor/fast-v2",
    }
    payload = json.dumps(evidence)
    result = _diagnose(henv, repo, "check", *args, "--evidence", "-", stdin_text=payload)
    report = _report(result)
    assert (
        _report(_diagnose(henv, repo, "doctor", *args, "--evidence", "-", stdin_text=payload))
        == report
    )
    assert report["entry"] == report["shim"]["name"] == entry
    assert report["profile"] == profile
    declared = _declared(result, "public_default", "catalog-fast")
    _assert_provenance(
        declared, "model", "catalog-fast", "machine" if profile is None else "profile"
    )
    assert declared["provenance"]["provider"]["value"] == "public_default"
    runtime = report["runtime_observed"]
    assert runtime["evidence_received"] is True
    assert runtime["status"] == "passed"
    assert runtime["model"] == "vendor/fast-v2"


@pytest.mark.parametrize(
    ("model_visibility", "provider_visibility"),
    [
        pytest.param("project-opt-in", "project-opt-in", id="opt-in-model+opt-in-provider"),
        pytest.param("project-opt-in", "granted-projects", id="opt-in-model+grant-provider"),
        pytest.param("granted-projects", "project-opt-in", id="grant-model+opt-in-provider"),
        pytest.param("granted-projects", "granted-projects", id="grant-model+grant-provider"),
    ],
)
@pytest.mark.parametrize(
    ("granted", "opted_in"),
    [
        pytest.param(False, False, id="ungranted-cli"),
        pytest.param(False, True, id="ungranted-project"),
        pytest.param(True, False, id="granted-cli"),
        pytest.param(True, True, id="granted-project"),
    ],
)
def test_us2_model_and_provider_visibility_are_conjunctive(
    hermetic_env: HermeticEnv,
    repo: Path,
    public_catalog: None,
    model_visibility: str,
    provider_visibility: str,
    granted: bool,
    opted_in: bool,
) -> None:
    henv = hermetic_env
    henv.write_host_toml(
        _CONFIG_V1
        + _CORP_PROVIDER
        + f'visibility = "{provider_visibility}"\n'
        + _CORP_MODEL
        + f'visibility = "{model_visibility}"\n'
    )
    if granted:
        assert _report(_grant(henv, repo))["status"] == "granted"
    if opted_in:
        _write_project(repo, 'default_model = "corp-fast"\n')

    visibilities = (model_visibility, provider_visibility)
    grant_satisfied = granted or "granted-projects" not in visibilities
    opt_in_satisfied = opted_in or "project-opt-in" not in visibilities
    result = _check_config(henv, repo, *(() if opted_in else _CORP_SELECTION))
    if grant_satisfied and opt_in_satisfied:
        _declared(result, "corp", "corp-fast")
    else:
        _assert_exit(result, 4)


@pytest.mark.parametrize("override", ["public_default", "alternate-private"])
def test_phase_two_authorizes_model_provider_and_caller_provider_override(
    hermetic_env: HermeticEnv, repo: Path, public_catalog: None, override: str
) -> None:
    from sheba.config import load_config
    from sheba.policy import resolve_effective
    from sheba.types import ConflictOrDeniedError, EffectiveResolution

    henv = hermetic_env
    henv.write_host_toml(
        _CORP_PROVIDER
        + _CORP_MODEL
        + 'visibility = "public"\n'
        + _CORP_PROVIDER.replace("[providers.corp]", "[providers.alternate-private]")
    )

    def resolve() -> EffectiveResolution:
        return resolve_effective(
            load_config(repo, henv.env),
            effective_cwd=str(repo),
            env=henv.env,
            cli_model="corp-fast",
            cli_provider=override,
        )

    with pytest.raises(ConflictOrDeniedError) as denied:
        resolve()
    assert denied.value.code == "grant_required:provider:corp"

    scopes = ("provider:corp",)
    assert _report(_grant(henv, repo, *scopes))["scopes"] == list(scopes)
    if override == "alternate-private":
        with pytest.raises(ConflictOrDeniedError) as denied:
            resolve()
        assert denied.value.code == "grant_scope_missing:provider:alternate-private"
        assert _report(_grant(henv, repo, *scopes, f"provider:{override}"))["status"] == "updated"

    resolution = resolve()
    assert resolution.model is not None and resolution.model.provider == "corp"
    assert resolution.provider is not None and resolution.provider.id == override


@pytest.mark.parametrize("dependency", ["provider", "plugin", "instance"])
def test_declared_visibility_includes_private_dependencies_of_public_model(
    hermetic_env: HermeticEnv, repo: Path, public_catalog: None, dependency: str
) -> None:
    henv = hermetic_env
    catalog, selection, scope = {
        "provider": (
            _CORP_PROVIDER.replace("[providers.corp]", "[providers.public_default]"),
            "",
            "provider:public_default",
        ),
        "plugin": (
            '\n[plugins.corp-pi-ext]\nhost = "pi"\nnative_ref = "ext:corp-pi-ext"\n',
            _PLUGIN_ENABLE,
            "plugin:corp-pi-ext",
        ),
        "instance": (
            f"\n[hosts.pi.instances.corp]\nroot_dir = {json.dumps(str(henv.pi_agent_dir))}\n",
            'instance_id = "corp"\n',
            "instance:corp",
        ),
    }[dependency]
    henv.write_host_toml(
        catalog + '\n[profiles.fixture]\nhost = "pi"\ndefault_model = "public-fast"\n' + selection
    )
    assert _report(_grant(henv, repo, scope))["scopes"] == [scope]

    result = _check_config(henv, repo, "--profile", "fixture")
    assert _declared(result, "public_default", "public-fast")["visibility"] == "granted-projects"


@pytest.mark.parametrize("source", ["project", "machine_clone", "profile"])
def test_us2_opt_in_propagates_to_provider_and_instance_and_requires_plugin_enable(
    hermetic_env: HermeticEnv, repo: Path, public_catalog: None, source: str
) -> None:
    henv = hermetic_env
    model_selection = 'default_model = "corp-fast"\n'
    profile_selection = 'profile = "opt-in"\n' + model_selection
    host_toml = henv.write_host_toml(
        _CONFIG_V1
        + _CORP_PROVIDER
        + 'visibility = "project-opt-in"\n'
        + _CORP_MODEL
        + f"""visibility = "project-opt-in"

[hosts.pi.instances.corp]
root_dir = {json.dumps(str(henv.pi_agent_dir))}
visibility = "project-opt-in"

[plugins.corp-pi-ext]
host = "pi"
native_ref = "ext:corp-pi-ext"
visibility = "project-opt-in"
enabled_by_default = true

[profiles.opt-in]
host = "pi"
instance_id = "corp"
"""
        + (model_selection if source == "profile" else "")
    )
    args = ()
    selection_path = host_toml
    if source == "project":
        selection_path = _write_project(repo, "\n[hosts.pi]\n" + profile_selection)
    elif source == "machine_clone":
        clone_id = _report(_grant(henv, repo))["clone_id"]
        _append_toml(host_toml, f'\n[clone_overrides."{clone_id}"]\n' + profile_selection)
    else:
        args = ("--profile", "opt-in")

    result = _check_config(henv, repo, *args)
    declared = _declared(result, "corp", "corp-fast")
    assert _report(result)["profile"] == "opt-in"
    _assert_provenance(declared, "model", "corp-fast", source)
    _assert_provenance(declared, "instance", "corp", "profile")
    assert "corp-pi-ext" not in declared["plugins_enabled"]

    _append_toml(selection_path, _PLUGIN_ENABLE)
    declared = _declared(_check_config(henv, repo, *args), "corp", "corp-fast")
    assert "corp-pi-ext" in declared["plugins_enabled"]
    _assert_provenance(declared, "plugin:corp-pi-ext", True, source)


def test_us2_grant_scopes_authorize_each_private_dependency_independently(
    hermetic_env: HermeticEnv, repo: Path, private_catalog: Path
) -> None:
    henv = hermetic_env
    _append_toml(
        private_catalog,
        f"""
[hosts.pi.instances.corp]
root_dir = {json.dumps(str(henv.pi_agent_dir))}

[plugins.corp-pi-ext]
host = "pi"
native_ref = "ext:corp-pi-ext"

[profiles.with-extension]
host = "pi"
default_model = "corp-fast"
{_PLUGIN_ENABLE}
[profiles.with-instance]
host = "pi"
default_model = "corp-fast"
instance_id = "corp"
"""
        + _CORP_MCP_ENV,
    )
    for scope in _CORP_SCOPES:
        assert _report(_grant(henv, repo, scope))["scopes"] == [scope]
        _assert_exit(_check_config(henv, repo, *_CORP_SELECTION), 4)

    assert _report(_grant(henv, repo, *_CORP_SCOPES))["scopes"] == list(_CORP_SCOPES)
    _declared(_check_config(henv, repo, *_CORP_SELECTION), "corp", "corp-fast")
    _assert_exit(_check_config(henv, repo, "--profile", "with-extension"), 4)
    _assert_exit(_check_config(henv, repo, "--profile", "with-instance"), 4)

    scopes = (*_CORP_SCOPES, "plugin:corp-pi-ext", "instance:corp")
    assert _report(_grant(henv, repo, *scopes))["scopes"] == sorted(scopes)
    extension = _declared(
        _check_config(henv, repo, "--profile", "with-extension"), "corp", "corp-fast"
    )
    assert "corp-pi-ext" in extension["plugins_enabled"]
    instance = _declared(
        _check_config(henv, repo, "--profile", "with-instance"), "corp", "corp-fast"
    )
    _assert_provenance(instance, "instance", "corp", "profile")


def test_us2_mcp_env_scope_controls_scrubbing(
    hermetic_env: HermeticEnv, repo: Path, public_catalog: None
) -> None:
    from sheba.config import load_config
    from sheba.policy import resolve_effective
    from sheba.types import EffectiveResolution, MissingBindingError

    henv = hermetic_env
    value = "-".join(("sk", "synthetic", "jira", "1234567890"))
    henv.env["CORP_JIRA_TOKEN"] = value
    # Reuse the credential name in the selected provider so scrubbing is observable
    # through the required-env gate while the caller still has the variable set.
    henv.write_host_toml(
        _CONFIG_V1
        + _CORP_ROUTE
        + 'auth_kind = "api-key"\nenv_var = "CORP_JIRA_TOKEN"\n'
        + _CORP_MODEL
        + _CORP_MCP_ENV
    )

    def resolve(*, strict: bool = False) -> EffectiveResolution:
        return resolve_effective(
            load_config(repo, henv.env),
            effective_cwd=str(repo),
            env=henv.env,
            cli_model="corp-fast",
            enforce_required_env_vars=strict,
        )

    assert _report(_grant(henv, repo, *_CORP_SCOPES))["scopes"] == list(_CORP_SCOPES)
    assert resolve().env_vars_to_scrub == {"CORP_JIRA_TOKEN"}
    with pytest.raises(MissingBindingError) as denied:
        resolve(strict=True)
    assert denied.value.exit_code == 3

    scopes = (*_CORP_SCOPES, "mcp_env:corp_jira")
    assert _report(_grant(henv, repo, *scopes))["scopes"] == sorted(scopes)
    assert resolve(strict=True).env_vars_to_scrub == frozenset()
    admitted = _check_config(henv, repo, *_CORP_SELECTION)
    _declared(admitted, "corp", "corp-fast")
    _assert_no_echo(admitted, value)


@pytest.mark.parametrize(
    "shadow",
    [
        pytest.param(
            '\n[providers.shadow]\nprotocol = "openai-compatible"\nauth_kind = "api-key"\n',
            id="provider",
        ),
        pytest.param("\n[mcp_env.shadow]\n", id="mcp-env"),
    ],
)
def test_required_provider_env_readiness_matches_launch_after_scrubbing(
    hermetic_env: HermeticEnv, repo: Path, shadow: str
) -> None:
    from sheba.config import load_config
    from sheba.policy import resolve_effective
    from sheba.types import EffectiveResolution, MissingBindingError

    henv = hermetic_env
    name = "CORP_API_KEY"
    henv.env[name] = "synthetic-api-key"
    capture = henv.root / "pi-invoked.json"
    make_fake_host_binary(henv.root / "bin", "pi", capture_file=capture)
    _write_private_text(
        henv.pi_agent_dir / "models.json",
        json.dumps({"providers": {"corp": {"baseUrl": _CORP_URL}}}),
    )
    catalog = (
        _CORP_ROUTE
        + f'auth_kind = "api-key"\nenv_var = "{name}"\nvisibility = "public"\nhosts = ["pi"]\n'
        + _CORP_MODEL
        + 'visibility = "public"\n'
        + shadow
        + f'env_var = "{name}"\nhosts = ["codex"]\n'
    )

    def resolve(*, strict: bool) -> EffectiveResolution:
        return resolve_effective(
            load_config(repo, henv.env),
            effective_cwd=str(repo),
            env=henv.env,
            host="pi",
            cli_model="corp-fast",
            enforce_required_env_vars=strict,
        )

    henv.write_host_toml(catalog + 'visibility = "public"\n')
    assert name not in resolve(strict=True).env_vars_to_scrub
    public = _report(_check_config(henv, repo, *_CORP_SELECTION))
    assert public["readiness"]["env_vars"] == [{"name": name, "present": True}]
    assert f"missing_env_var:{name}" not in public["blockers"]

    henv.write_host_toml(catalog + 'visibility = "granted-projects"\n')
    assert resolve(strict=False).env_vars_to_scrub == {name}
    with pytest.raises(MissingBindingError) as denied:
        resolve(strict=True)
    assert denied.value.code == "missing_env_var"
    scrubbed = _report(_check_config(henv, repo, *_CORP_SELECTION))
    assert scrubbed["readiness"]["env_vars"] == [{"name": name, "present": False}]
    assert f"missing_env_var:{name}" in scrubbed["blockers"]

    launch = run_sheba_subprocess(
        ["_launch", "--host", "pi", "--", *_CORP_SELECTION], henv.env, cwd=repo
    )
    _assert_exit(launch, 3)
    assert "required provider environment variable is missing after sanitization" in launch.stderr
    assert not capture.exists()


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("host", ["pi", "codex"])
@pytest.mark.parametrize(
    ("base_url", "env_state"),
    [
        pytest.param(None, "absent", id="missing-url-and-env"),
        pytest.param(_CORP_URL, "present", id="present"),
        pytest.param(_CORP_URL, "scrubbed", id="post-scrub"),
    ],
)
def test_diagnostics_report_readiness_from_effective_native_defaults(
    hermetic_env: HermeticEnv,
    repo: Path,
    command: str,
    host: str,
    base_url: str | None,
    env_state: str,
) -> None:
    henv = hermetic_env
    env_var = "CORP_API_KEY"
    catalog = (
        _CONFIG_V1
        + f"""
[providers.corp]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "{env_var}"
visibility = "public"
hosts = ["{host}"]
"""
    )
    if base_url is not None:
        catalog += f'base_url = "{base_url}"\n'
    if env_state != "absent":
        henv.env[env_var] = "synthetic-route-key"
    if env_state == "scrubbed":
        catalog += f'\n[mcp_env.shadow]\nenv_var = "{env_var}"\nvisibility = "granted-projects"\n'
    henv.write_host_toml(catalog)

    if host == "pi":
        _write_private_text(
            henv.pi_agent_dir / "settings.json",
            json.dumps({"defaultProvider": "corp", "defaultModel": "native-fast"}),
        )
        _write_private_text(
            henv.pi_agent_dir / "trust.json", json.dumps({str(repo.resolve()): False})
        )
        _write_private_text(repo / _PI_SETTINGS, json.dumps({"defaultProvider": "observed-only"}))
    else:
        _write_private_text(
            henv.codex_home / "config.toml",
            'model_provider = "observed-only"\nprofile = "native"\n',
        )
        _write_private_text(
            henv.codex_home / "native.config.toml",
            'model_provider = "corp"\nmodel = "native-fast"\n',
        )

    report = _report(_diagnose(henv, repo, command, "--host", host))

    present = env_state == "present"
    missing_url = base_url is None
    assert report["readiness"]["env_vars"] == [{"name": env_var, "present": present}]
    assert report["readiness"]["provider_url_missing"] is missing_url
    assert ("missing_provider_url" in report["blockers"]) is missing_url
    assert (f"missing_env_var:{env_var}" in report["blockers"]) is (not present)
    assert report["on_disk"]["provider"] == ("corp" if host == "pi" else "observed-only")
    if host == "codex":
        assert "native_config_unverified" in report["blockers"]
    declared = report["declared"]
    assert declared["provider"] is None and declared["model"] is None
    runtime = report["runtime_observed"]
    assert runtime["status"] == "unverified" and runtime["evidence_received"] is False
    assert runtime["provider"] is None and runtime["model"] is None


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX locale handling")
@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("host", ["pi", "codex"])
@pytest.mark.parametrize("locale_env", _LOCALE_ENVS)
@pytest.mark.parametrize(
    ("value", "present"),
    [
        pytest.param(b"\xe3\x80\x80", False, id="ideographic-space"),
        pytest.param(b"synthetic-binding", True, id="non-whitespace"),
    ],
)
def test_diagnostics_report_utf8_api_key_presence_across_locales(
    hermetic_env: HermeticEnv,
    repo: Path,
    command: str,
    host: str,
    locale_env: dict[str, str],
    value: bytes,
    present: bool,
) -> None:
    henv = hermetic_env
    henv.write_host_toml(
        _CONFIG_V1
        + """
[defaults]
model = "fixture-fast"

[providers.fixture]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "FIXTURE_AUTH"
base_url = "https://fixture.example.invalid/v1"
visibility = "public"

[models.fixture-fast]
remote_id = "fixture-fast"
provider = "fixture"
visibility = "public"
"""
    )
    # subprocess converts this back to the original bytes when building the child environment.
    henv.env.update(locale_env, FIXTURE_AUTH=os.fsdecode(value))

    report = _report(_diagnose(henv, repo, command, "--host", host))
    assert report["host"] == host
    assert report["readiness"]["env_vars"] == [{"name": "FIXTURE_AUTH", "present": present}]
    assert ("missing_env_var:FIXTURE_AUTH" in report["blockers"]) is (not present)


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("auth_source", ["env", "models-json"])
def test_diagnostics_skip_pi_fallback_for_authenticated_copilot_saved_default(
    hermetic_env: HermeticEnv, repo: Path, command: str, auth_source: str
) -> None:
    henv = hermetic_env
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
        _write_private_text(
            henv.pi_agent_dir / "models.json",
            '{"providers":{"github-copilot":{"apiKey":"${FIXTURE_COPILOT_KEY}"}}}',
        )
    _write_private_text(
        henv.pi_agent_dir / "settings.json",
        '{"defaultProvider":"github-copilot","defaultModel":"gpt-6.1-sol"}',
    )

    report = _report(_diagnose(henv, repo, command, "--host", "pi"))

    assert report["readiness"]["env_vars"] == (
        [{"name": "FIXTURE_COPILOT_KEY", "present": True}] if auth_source == "models-json" else []
    )
    assert "missing_env_var:OPENAI_API_KEY" not in report["blockers"]


@pytest.mark.parametrize(
    ("value", "scrubbed"),
    [
        pytest.param(None, False, id="unset"),
        pytest.param("   ", False, id="blank"),
        pytest.param("synthetic-ok", False, id="present"),
        pytest.param("synthetic-ok", True, id="scrubbed"),
    ],
)
def test_diagnostics_report_only_the_selected_pi_provider_env_key(
    hermetic_env: HermeticEnv, repo: Path, value: str | None, scrubbed: bool
) -> None:
    henv = hermetic_env
    env_var = "PI_FIXTURE_API_KEY"
    if value is not None:
        henv.env[env_var] = value
    if scrubbed:
        henv.write_host_toml(
            _CONFIG_V1
            + f'\n[mcp_env.shadow]\nenv_var = "{env_var}"\nvisibility = "granted-projects"\n'
        )
    _write_private_text(
        henv.pi_agent_dir / "settings.json",
        '{"defaultProvider":"openai","defaultModel":"gpt-6.2-sol"}',
    )
    _write_private_text(
        henv.pi_agent_dir / "models.json",
        json.dumps(
            {
                "providers": {
                    "openai": {"apiKey": f"${env_var}"},
                    "anthropic": {"apiKey": "$INACTIVE_API_KEY"},
                }
            }
        ),
    )
    _install_pi_package(henv)

    present = bool(value and value.strip()) and not scrubbed
    for command in ("check", "doctor"):
        result = _diagnose(henv, repo, command, "--host", "pi")
        report = _report(result)
        assert (report["declared"] is not None) is scrubbed
        assert report["readiness"]["env_vars"] == [{"name": env_var, "present": present}]
        assert report["blockers"] == ([] if present else [f"missing_env_var:{env_var}"])
        _assert_no_echo(result, "INACTIVE_API_KEY", "synthetic-ok")


@pytest.mark.parametrize(
    ("provider", "settings"),
    [
        pytest.param("openai", "", id="empty-settings"),
        pytest.param("custom", "", id="sole-custom-provider"),
        pytest.param(
            "custom",
            '{"defaultProvider":"anthropic","defaultModel":"retired-model"}',
            id="unusable-saved-default",
        ),
    ],
)
def test_pi_diagnostics_report_env_refs_for_native_fallback(
    hermetic_env: HermeticEnv, repo: Path, provider: str, settings: str
) -> None:
    henv = hermetic_env
    route: dict[str, object] = {
        "apiKey": "$AUDIT_KEY",
        "headers": {"X-Audit": "$AUDIT_HEADER"},
    }
    if provider == "custom":
        route.update(
            api="openai-completions",
            baseUrl="https://api.example.invalid/v1",
            models=[{"id": "fixture-model"}],
        )
    providers = {provider: route}
    if provider == "openai":
        providers["deepseek"] = route | {"headers": {"X-Audit": "$INACTIVE_HEADER"}}
    _write_private_text(henv.pi_agent_dir / "settings.json", settings)
    _write_private_text(henv.pi_agent_dir / "models.json", json.dumps({"providers": providers}))
    henv.env["AUDIT_KEY"] = "synthetic-pi-key"
    _install_pi_package(henv)

    for command in ("check", "doctor"):
        result = _diagnose(henv, repo, command, "--host", "pi")
        report = _report(result)
        assert report["declared"] is None
        assert report["readiness"]["env_vars"] == [
            {"name": "AUDIT_KEY", "present": True},
            {"name": "AUDIT_HEADER", "present": False},
        ]
        assert report["readiness"]["candidate_env_vars"] == report["readiness"]["env_vars"]
        assert report["blockers"] == []
        _assert_no_echo(result, "synthetic-pi-key", "INACTIVE_HEADER")


@pytest.mark.parametrize("first_provider", ["alpha", "beta"])
def test_pi_diagnostics_stop_at_the_first_available_custom_fallback(
    hermetic_env: HermeticEnv, repo: Path, first_provider: str
) -> None:
    henv = hermetic_env
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.beta]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "UNUSED_KEY"
visibility = "public"
base_url = "https://beta.example.invalid/v1"
"""
    )
    _write_private_text(henv.pi_agent_dir / "settings.json", "")
    second_provider = "beta" if first_provider == "alpha" else "alpha"
    providers = {
        provider: {
            "apiKey": f"${provider.upper()}_KEY",
            "api": "openai-completions",
            "baseUrl": f"https://{provider}.example.invalid/v1",
            "models": [{"id": f"{provider}-model"}],
        }
        for provider in (first_provider, second_provider)
    }
    _write_private_text(henv.pi_agent_dir / "models.json", json.dumps({"providers": providers}))
    henv.env.update(ALPHA_KEY="synthetic-alpha-key", BETA_KEY="synthetic-beta-key")
    _install_pi_package(henv)

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "pi"))
        env_vars = {item["name"]: item["present"] for item in report["readiness"]["env_vars"]}
        if first_provider == "alpha":
            assert env_vars == {"ALPHA_KEY": True}
            assert report["blockers"] == []
        else:
            assert env_vars == {"BETA_KEY": True, "UNUSED_KEY": False}
            assert report["blockers"] == ["missing_env_var:UNUSED_KEY"]


@pytest.mark.parametrize(
    ("auth_state", "settings", "expected_env"),
    [
        pytest.param("unset", {}, {"BETA_HEADER": True}, id="falls-back-to-beta"),
        pytest.param(
            "unset", _PI_ALPHA_DEFAULT, {"BETA_HEADER": True}, id="unavailable-saved-default"
        ),
        pytest.param(
            "unset", _PI_ALPHA_SCOPE, {"BETA_HEADER": True}, id="unavailable-enabled-models"
        ),
        pytest.param(
            "unset",
            _PI_ALPHA_DEFAULT | _PI_ALPHA_SCOPE,
            {"BETA_HEADER": True},
            id="unavailable-saved-and-enabled",
        ),
        pytest.param("set", {}, {"ALPHA_BINDING": True, "ALPHA_HEADER": True}, id="selects-alpha"),
        pytest.param(
            "stored",
            {},
            {"ALPHA_BINDING": False, "ALPHA_HEADER": False, "BETA_HEADER": True},
            id="uncertain-stored-auth",
        ),
    ],
)
def test_pi_diagnostics_skip_fallback_with_provably_unavailable_auth(
    hermetic_env: HermeticEnv,
    repo: Path,
    capsys: pytest.CaptureFixture[str],
    auth_state: str,
    settings: dict[str, object],
    expected_env: dict[str, bool],
) -> None:
    henv = hermetic_env
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.alpha]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "ALPHA_BINDING"
visibility = "public"
base_url = "https://alpha.example.invalid/v1"

[providers.beta]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"
base_url = "https://beta.example.invalid/v1"
"""
    )
    providers = {
        provider: {
            "api": "openai-completions",
            "baseUrl": f"https://{provider}.example.invalid/v1",
            "models": [{"id": f"{provider}-model"}],
        }
        for provider in ("alpha", "beta")
    }
    providers["alpha"].update(apiKey="$ALPHA_BINDING", headers={"X-Fixture": "$ALPHA_HEADER"})
    providers["beta"].update(apiKey="synthetic-beta-key", headers={"X-Fixture": "$BETA_HEADER"})
    _write_private_text(henv.pi_agent_dir / "models.json", json.dumps({"providers": providers}))
    if settings:
        _write_private_text(henv.pi_agent_dir / "settings.json", json.dumps(settings))
    auth = henv.pi_agent_dir / "auth.json"
    if auth_state == "stored":
        _write_private_text(auth, '{"alpha":{"type":"api_key","key":"synthetic-stored-key"}}')
    elif auth_state == "set":
        henv.env.update(ALPHA_BINDING="synthetic-alpha-key", ALPHA_HEADER="synthetic-alpha-header")
    henv.env["BETA_HEADER"] = "synthetic-beta-header"
    _install_pi_package(henv)

    for command in ("check", "doctor"):
        report = _diagnose_with_closed_name(
            henv, repo, capsys, command, "--host", "pi", closed_name=auth.name
        )
        assert report["on_disk"]["config_observe_status"] == "passed"
        assert {
            item["name"]: item["present"] for item in report["readiness"]["env_vars"]
        } == expected_env
        if auth_state == "stored":
            assert report["blockers"] == ["missing_env_var:ALPHA_BINDING"]
            assert {item["name"] for item in report["readiness"]["candidate_env_vars"]} == {
                "ALPHA_HEADER",
                "BETA_HEADER",
            }
        else:
            assert report["blockers"] == []


def _pi_fixture_provider(provider: str, **settings: object) -> dict[str, object]:
    return {
        "api": "openai-completions",
        "baseUrl": f"https://{provider}.example.invalid/v1",
        "models": [{"id": f"{provider}-model"}],
        **settings,
    }


def _write_public_fixture_model(
    henv: HermeticEnv, provider: str, *, remote_id: str = "fixture-model"
) -> None:
    provider_id = json.dumps(provider)
    henv.write_global_config(
        _CONFIG_V1
        + f"""
[defaults]
model = "fixture-model"

[providers.{provider_id}]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://fixture.example.invalid/v1"
visibility = "public"

[models.fixture-model]
provider = {provider_id}
remote_id = {json.dumps(remote_id)}
visibility = "public"
"""
    )


@pytest.mark.parametrize(
    ("provider", "registry"),
    [
        pytest.param("fixture", "absent", id="absent"),
        pytest.param("fixture", "empty-models", id="empty-custom-models"),
        pytest.param("fixture", "registered", id="registered"),
        pytest.param("radius", "empty-cache", id="empty-radius-cache"),
        pytest.param("radius-alias", "empty-cache", id="empty-radius-alias-cache"),
        pytest.param("radius", "uncached", id="uncached-radius"),
        pytest.param("radius-alias", "uncached", id="uncached-radius-alias"),
        pytest.param("openai", "builtin", id="builtin"),
        pytest.param("fixture", "extension", id="active-extension"),
        pytest.param("fixture", "unverified", id="unverified-pin"),
    ],
)
def test_pi_diagnostics_check_declared_provider_against_pinned_registry(
    hermetic_env: HermeticEnv, repo: Path, provider: str, registry: str
) -> None:
    henv = hermetic_env
    _write_public_fixture_model(henv, provider, remote_id="audit-1")
    providers = {"beta": _pi_fixture_provider("beta", apiKey="synthetic-beta-key")}
    if registry in {"empty-models", "registered"}:
        providers[provider] = _pi_fixture_provider(
            provider,
            apiKey="synthetic-fixture-key",
            models=[{"id": "audit-1"}] if registry == "registered" else [],
        )
    if provider == "radius-alias":
        providers[provider] = _pi_fixture_provider(provider, oauth="radius", models=[])
    _write_private_text(henv.pi_agent_dir / "models.json", json.dumps({"providers": providers}))
    if registry == "empty-cache":
        _write_private_text(
            henv.pi_agent_dir / "models-store.json", json.dumps({provider: {"models": []}})
        )
    if registry == "extension":
        _write_private_text(
            henv.pi_agent_dir / "extensions" / "fixture.ts", "export default function () {}\n"
        )
    if registry == "unverified":
        make_fake_host_binary(henv.root / "bin", "pi", version_text="pi 1.10.0")
    else:
        _install_pi_package(henv)

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "pi"))
        assert report["declared"]["provider"] == provider
        assert report["declared"]["visibility"] == "public"
        assert report["readiness"]["host_binary"] == (
            {"status": "unverified", "version": None}
            if registry == "unverified"
            else {"status": "available", "version": "1.10.0"}
        )
        assert report["blockers"] == (
            ["missing_native_provider"]
            if registry in {"absent", "empty-models", "empty-cache"}
            else []
        )


_CREDENTIAL_SHAPED_PROVIDER = "-".join(("sk", "fixture", "provider123456"))


@pytest.mark.parametrize(
    ("provider", "registry", "expected_blockers"),
    [
        pytest.param("fixture", "absent", ["missing_provider_binding"], id="absent"),
        pytest.param(
            _CREDENTIAL_SHAPED_PROVIDER, "absent", ["missing_provider_binding"], id="redacted"
        ),
        pytest.param("fixture", "registered", [], id="registered"),
        pytest.param("fixture", "unpackaged", ["native_config_unverified"], id="unpackaged"),
        *(
            pytest.param(provider, "builtin", [], id=provider)
            for provider in (
                "openai",
                "ollama",
                "lmstudio",
                "amazon-bedrock",
                "amazon-bedrock-runtime",
                "gcp",
            )
        ),
    ],
)
def test_codex_diagnostics_check_declared_provider_against_pinned_registry(
    hermetic_env: HermeticEnv,
    repo: Path,
    provider: str,
    registry: str,
    expected_blockers: list[str],
) -> None:
    henv = hermetic_env
    _write_public_fixture_model(henv, provider)
    effective_home = henv.root / "effective-codex-home"
    henv.env["CODEX_HOME"] = str(effective_home)
    provider_table = f'[model_providers.{json.dumps(provider)}]\nname = "Fixture provider"\n'
    if registry == "registered":
        native_config = provider_table
    else:
        native_config = '[model_providers.unrelated]\nname = "Unrelated provider"\n'
    _write_private_text(effective_home / "config.toml", native_config)
    if registry == "absent":
        # A matching entry in the default home cannot satisfy the effective CODEX_HOME.
        _write_private_text(henv.codex_home / "config.toml", provider_table)

    binary = make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")
    if registry != "unpackaged":
        _write_private_text(
            binary.with_name("package.json"),
            json.dumps(
                {"name": "@openai/codex", "bin": {"codex": "./codex"}, "version": "0.179.0"}
            ),
        )

    redacted = provider == _CREDENTIAL_SHAPED_PROVIDER
    for command in ("check", "doctor"):
        args = (command, "--host", "codex")
        result = _diagnose(henv, repo, *args)
        report = _report(result)
        assert report["declared"]["provider"] == ("<redacted>" if redacted else provider)
        assert report["declared"]["visibility"] == "public"
        assert report["readiness"]["host_binary"] == (
            {"status": "unverified", "version": None}
            if registry == "unpackaged"
            else {"status": "available", "version": "0.179.0"}
        )
        assert report["blockers"] == expected_blockers
        if redacted:
            _assert_no_echo(result, provider)
            plain = run_sheba_subprocess(list(args), henv.env, cwd=repo)
            _assert_exit(plain, 0)
            _assert_no_echo(plain, provider)
            assert "Blocker missing_provider_binding" in plain.stdout.splitlines()


_PI_ALPHA_HOST_CONFIG = (
    _CONFIG_V1
    + """
[providers.alpha]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "ALPHA_BINDING"
visibility = "public"
base_url = "https://alpha.example.invalid/v1"
"""
)


@pytest.mark.parametrize(
    ("settings", "case"),
    [
        pytest.param({"defaultProvider": "alpha"}, "incomplete", id="provider-only"),
        pytest.param({"defaultModel": "alpha-model"}, "incomplete", id="model-only"),
        pytest.param(_PI_ALPHA_DEFAULT | {"defaultModel": ""}, "incomplete", id="empty-model"),
        pytest.param(
            _PI_ALPHA_DEFAULT | {"defaultProvider": ""}, "incomplete", id="empty-provider"
        ),
        pytest.param(_PI_ALPHA_DEFAULT, "complete", id="complete-pair"),
        pytest.param({"defaultProvider": "alpha"}, "extension", id="active-extension"),
        pytest.param({"defaultModel": "alpha-model"}, "unverified", id="unverified-pin"),
    ],
)
def test_pi_diagnostics_skip_incomplete_saved_pair_with_opaque_auth(
    hermetic_env: HermeticEnv, repo: Path, settings: dict[str, str], case: str
) -> None:
    henv = hermetic_env
    extension = henv.pi_agent_dir / "extensions" / "fixture.ts"
    _write_private_text(extension, "export default function () {}\n")
    henv.write_host_toml(
        _PI_ALPHA_HOST_CONFIG
        + f"""
[models.alpha-fixture]
provider = "alpha"
remote_id = "alpha-model"
visibility = "public"

[plugins.fixture-extension]
host = "pi"
native_ref = {json.dumps(str(extension))}
visibility = "public"
enabled_by_default = true
"""
    )
    if case != "extension":
        _write_project(repo, '[hosts.pi]\nplugins_disable = ["fixture-extension"]\n')
    # Only beta can be selected as a native fallback in the incomplete-pair cases.
    providers = {"beta": _pi_fixture_provider("beta", apiKey="$BETA_KEY")}
    if case == "complete":
        providers["alpha"] = _pi_fixture_provider("alpha", apiKey="synthetic-alpha-key")
    _write_private_text(henv.pi_agent_dir / "models.json", json.dumps({"providers": providers}))
    _write_private_text(henv.pi_agent_dir / "settings.json", json.dumps(settings))
    auth = henv.pi_agent_dir / "auth.json"
    _write_private_text(auth, '{"unrelated":{"type":"api_key","key":"synthetic-stored-key"}}')
    henv.env["BETA_KEY"] = "synthetic-beta-key"
    if case == "unverified":
        make_fake_host_binary(henv.root / "bin", "pi", version_text="pi 1.10.0")
    else:
        _install_pi_package(henv)

    expected_env = {"BETA_KEY": True}
    if case != "incomplete":
        expected_env["ALPHA_BINDING"] = False
    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "pi", unreadable=auth))
        assert report["declared"]["model"] is None
        assert report["readiness"]["host_binary"] == (
            {"status": "unverified", "version": None}
            if case == "unverified"
            else {"status": "available", "version": "1.10.0"}
        )
        assert {
            item["name"]: item["present"] for item in report["readiness"]["env_vars"]
        } == expected_env
        assert report["blockers"] == (
            [] if case == "incomplete" else ["missing_env_var:ALPHA_BINDING"]
        )


_PI_REMOVED_ALPHA_DEFAULT = _PI_ALPHA_DEFAULT | {"defaultModel": "removed-model"}


@pytest.mark.parametrize(
    ("settings", "catalog_state", "check_alpha_binding"),
    [
        pytest.param(_PI_REMOVED_ALPHA_DEFAULT, "verified", False, id="deleted-saved-model"),
        pytest.param(
            _PI_ALPHA_DEFAULT | {"defaultModel": "ALPHA-MODEL"},
            "verified",
            False,
            id="case-mismatched-saved-model",
        ),
        pytest.param(
            {"enabledModels": ["alpha/removed-model"]},
            "verified",
            False,
            id="deleted-inherited-enabled-model",
        ),
        pytest.param({"defaultProvider": "alpha"}, "verified", False, id="provider-only"),
        pytest.param({"defaultModel": "alpha-model"}, "verified", False, id="model-only"),
        pytest.param(_PI_ALPHA_DEFAULT | {"defaultModel": ""}, "verified", False, id="empty-model"),
        pytest.param(
            _PI_ALPHA_DEFAULT | {"defaultProvider": ""}, "verified", False, id="empty-provider"
        ),
        pytest.param(_PI_ALPHA_DEFAULT, "verified", True, id="existing-saved-model"),
        pytest.param(_PI_REMOVED_ALPHA_DEFAULT, "extension", True, id="active-extension"),
        pytest.param(_PI_REMOVED_ALPHA_DEFAULT, "unverified", True, id="unverified-catalog"),
        pytest.param(
            {"defaultProvider": "alpha"}, "extension", True, id="provider-only-active-extension"
        ),
        pytest.param(
            {"defaultModel": "alpha-model"}, "unverified", True, id="model-only-unverified-pin"
        ),
    ],
)
def test_pi_diagnostics_exclude_unselectable_models_from_verified_static_catalog(
    hermetic_env: HermeticEnv,
    repo: Path,
    settings: dict[str, object],
    catalog_state: str,
    check_alpha_binding: bool,
) -> None:
    henv = hermetic_env
    # A model-only selector could be matched to this Sheba binding.
    henv.write_host_toml(
        _PI_ALPHA_HOST_CONFIG
        + """
[models.alpha-fixture]
provider = "alpha"
remote_id = "alpha-model"
visibility = "public"
"""
    )
    # Both native keys work. Beta is first in the registry for the fallback path.
    providers = {
        "beta": _pi_fixture_provider("beta", apiKey="$BETA_KEY"),
        "alpha": _pi_fixture_provider("alpha", apiKey="$ALPHA_KEY"),
    }
    _write_private_text(henv.pi_agent_dir / "models.json", json.dumps({"providers": providers}))
    _write_private_text(henv.pi_agent_dir / "settings.json", json.dumps(settings))
    henv.env.update(ALPHA_KEY="synthetic-alpha-key", BETA_KEY="synthetic-beta-key")
    if catalog_state == "extension":
        _write_private_text(
            henv.pi_agent_dir / "extensions" / "fixture.ts", "export default function () {}\n"
        )
    if catalog_state == "unverified":
        make_fake_host_binary(henv.root / "bin", "pi", version_text="pi 1.10.0")
    else:
        _install_pi_package(henv)

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "pi"))
        env_vars = {item["name"]: item["present"] for item in report["readiness"]["env_vars"]}
        if check_alpha_binding:
            assert env_vars["ALPHA_BINDING"] is False
            assert report["blockers"] == ["missing_env_var:ALPHA_BINDING"]
        else:
            assert env_vars == {"BETA_KEY": True}
            assert report["blockers"] == []


@pytest.mark.parametrize(
    ("provider", "case"),
    [
        pytest.param("retired", "deleted-pair", id="deleted-saved-model"),
        pytest.param("retired", "deleted-scope", id="deleted-inherited-enabled-model"),
        pytest.param("alpha", "registered", id="existing-saved-model"),
        pytest.param("retired", "extension", id="active-extension"),
        pytest.param("retired", "unverified", id="unverified-pin"),
        pytest.param("llama.cpp", "llama-cache", id="dynamic-llama-catalog"),
        pytest.param("radius-alias", "uncached-radius", id="uncached-radius-alias"),
    ],
)
def test_pi_diagnostics_skip_deleted_native_selectors_with_opaque_auth(
    hermetic_env: HermeticEnv, repo: Path, provider: str, case: str
) -> None:
    henv = hermetic_env
    model = "alpha-model" if case == "registered" else "gone"
    provider_id = json.dumps(provider)
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.{provider_id}]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "SAVED_BINDING"
visibility = "public"
base_url = "https://{provider}.example.invalid/v1"

[models.saved-fixture]
provider = {provider_id}
remote_id = "{model}"
visibility = "public"
"""
    )
    providers = {
        "beta": _pi_fixture_provider(
            "beta",
            apiKey="$BETA_KEY",
            models=[
                {"id": "working", "headers": {"X-Fixture": "$BETA_WORKING_HEADER"}},
                {"id": "spare", "headers": {"X-Fixture": "$BETA_SPARE_HEADER"}},
            ],
        ),
    }
    if case == "registered":
        providers[provider] = _pi_fixture_provider(provider, apiKey="synthetic-alpha-key")
    if case == "uncached-radius":
        providers[provider] = _pi_fixture_provider(provider, oauth="radius", models=[])
    if case == "llama-cache":
        _write_private_text(
            henv.pi_agent_dir / "models-store.json", '{"llama.cpp":{"lastModified":0,"models":[]}}'
        )
    if case == "extension":
        _write_private_text(
            henv.pi_agent_dir / "extensions" / "fixture.ts", "export default function () {}\n"
        )
    if case == "unverified":
        make_fake_host_binary(henv.root / "bin", "pi", version_text="pi 1.10.0")
    else:
        _install_pi_package(henv)

    settings = (
        {"enabledModels": [f"{provider}/{model}"]}
        if case == "deleted-scope"
        else {"defaultProvider": provider, "defaultModel": model}
    )
    _write_private_text(henv.pi_agent_dir / "settings.json", json.dumps(settings))
    _write_private_text(henv.pi_agent_dir / "models.json", json.dumps({"providers": providers}))
    auth = henv.pi_agent_dir / "auth.json"
    _write_private_text(auth, '{"unrelated":{"type":"api_key","key":"synthetic-stored-key"}}')
    henv.env.update(BETA_KEY="synthetic-beta-key", BETA_WORKING_HEADER="synthetic-working-header")

    # Only the first beta model's header is required on the fallback path.
    expected_env = {"BETA_KEY": True, "BETA_WORKING_HEADER": True}
    expected_blockers = []
    if case not in {"deleted-pair", "deleted-scope"}:
        expected_env["SAVED_BINDING"] = False
        expected_blockers.append("missing_env_var:SAVED_BINDING")

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "pi", unreadable=auth))
        assert report["on_disk"]["config_observe_status"] == "passed"
        assert report["readiness"]["host_binary"] == (
            {"status": "unverified", "version": None}
            if case == "unverified"
            else {"status": "available", "version": "1.10.0"}
        )
        assert {
            item["name"]: item["present"] for item in report["readiness"]["env_vars"]
        } == expected_env
        assert report["blockers"] == expected_blockers


@pytest.mark.parametrize(
    ("settings", "auth_source"),
    [
        pytest.param(json.dumps(_PI_ALPHA_DEFAULT), "absent", id="saved-default"),
        pytest.param(json.dumps(_PI_ALPHA_SCOPE), "absent", id="enabled-exact"),
        pytest.param(json.dumps(_PI_ALPHA_GLOB_SCOPE), "absent", id="enabled-glob"),
        pytest.param("{}", "absent", id="empty-settings-object"),
        pytest.param("", "absent", id="empty-settings-file"),
        pytest.param(None, "absent", id="absent-settings"),
        pytest.param("{}", "empty-store", id="empty-store-empty-settings"),
        pytest.param(json.dumps(_PI_ALPHA_DEFAULT), "empty-store", id="empty-store-saved-default"),
        pytest.param(json.dumps(_PI_ALPHA_SCOPE), "empty-store", id="empty-store-enabled-models"),
        pytest.param("{}", "opaque-store", id="opaque-store"),
        pytest.param("{}", "active-extension", id="empty-store-active-extension"),
    ],
)
def test_pi_diagnostics_skip_keyless_custom_provider_with_working_fallback(
    hermetic_env: HermeticEnv, repo: Path, settings: str | None, auth_source: str
) -> None:
    henv = hermetic_env
    henv.write_host_toml(_PI_ALPHA_HOST_CONFIG)
    providers = {
        "alpha": _pi_fixture_provider("alpha", headers={"X-Fixture": "$ALPHA_HEADER"}),
        "beta": _pi_fixture_provider(
            "beta", apiKey="synthetic-beta-key", headers={"X-Fixture": "$BETA_HEADER"}
        ),
    }
    _write_private_text(henv.pi_agent_dir / "models.json", json.dumps({"providers": providers}))
    if settings is not None:
        _write_private_text(henv.pi_agent_dir / "settings.json", settings)
    auth = henv.pi_agent_dir / "auth.json"
    if auth_source in {"empty-store", "active-extension"}:
        _write_private_text(auth, "{}")
    if auth_source == "opaque-store":
        _write_private_text(auth, '{"type":"oauth"}')
    if auth_source == "active-extension":
        _write_private_text(
            henv.pi_agent_dir / "extensions" / "fixture.ts", "export default function () {}\n"
        )
    henv.env["BETA_HEADER"] = "synthetic-beta-header"
    _install_pi_package(henv)

    missing = (
        ["ALPHA_BINDING", "ALPHA_HEADER"]
        if auth_source in {"opaque-store", "active-extension"}
        else []
    )
    for command in ("check", "doctor"):
        result = _diagnose(henv, repo, command, "--host", "pi", unreadable=auth)
        report = _report(result)
        assert report["on_disk"]["config_observe_status"] == "passed"
        assert {
            item["name"]: item["present"] for item in report["readiness"]["env_vars"]
        } == dict.fromkeys(missing, False) | {"BETA_HEADER": True}
        assert report["blockers"] == [
            f"missing_env_var:{name}" for name in missing if name != "ALPHA_HEADER"
        ]
        if missing:
            assert {"name": "ALPHA_HEADER", "present": False} in report["readiness"][
                "candidate_env_vars"
            ]
        if not missing:
            _assert_no_echo(result, "ALPHA_BINDING", "ALPHA_HEADER")


@pytest.mark.parametrize(
    "auth_contents", [None, "{}"], ids=["absent-auth-store", "empty-auth-store"]
)
@pytest.mark.parametrize(
    "settings",
    [{}, _PI_ALPHA_DEFAULT, _PI_ALPHA_SCOPE],
    ids=["empty-settings", "saved-default", "enabled-models"],
)
@pytest.mark.parametrize(
    ("radius_key", "api_key", "selects_alpha"),
    [
        pytest.param(None, None, False, id="radius-unset"),
        pytest.param(" ", None, False, id="radius-space"),
        pytest.param("\ufeff", None, False, id="radius-bom"),
        pytest.param("synthetic-radius-key", None, True, id="radius-usable"),
        pytest.param("synthetic-radius-key", "$MISSING_KEY", False, id="unresolved-explicit-key"),
    ],
)
def test_pi_diagnostics_evaluate_radius_alias_credentials(
    hermetic_env: HermeticEnv,
    repo: Path,
    auth_contents: str | None,
    settings: dict[str, object],
    radius_key: str | None,
    api_key: str | None,
    selects_alpha: bool,
) -> None:
    henv = hermetic_env
    # Keep the default Radius provider out of this Radius alias test.
    _write_private_text(henv.pi_agent_dir / "models-store.json", '{"radius":{"models":[]}}')
    henv.write_host_toml(_PI_ALPHA_HOST_CONFIG)
    alpha = _pi_fixture_provider("alpha", oauth="radius", headers={"X-Fixture": "$ALPHA_HEADER"})
    if api_key is not None:
        alpha["apiKey"] = api_key
    beta = _pi_fixture_provider(
        "beta", apiKey="synthetic-beta-key", headers={"X-Fixture": "$BETA_HEADER"}
    )
    _write_private_text(
        henv.pi_agent_dir / "models.json", json.dumps({"providers": {"alpha": alpha, "beta": beta}})
    )
    _write_private_text(henv.pi_agent_dir / "settings.json", json.dumps(settings))
    auth = henv.pi_agent_dir / "auth.json"
    if auth_contents is not None:
        _write_private_text(auth, auth_contents)
    if radius_key is not None:
        henv.env["RADIUS_API_KEY"] = radius_key
    henv.env.update(ALPHA_HEADER="synthetic-alpha-header", BETA_HEADER="synthetic-beta-header")
    _install_pi_package(henv)

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "pi", unreadable=auth))
        assert report["on_disk"]["config_observe_status"] == "passed"
        env_vars = report["readiness"]["env_vars"]
        if selects_alpha:
            assert {"name": "ALPHA_BINDING", "present": False} in env_vars
            assert {"name": "ALPHA_HEADER", "present": True} in env_vars
            assert report["blockers"] == ["missing_env_var:ALPHA_BINDING"]
        else:
            assert env_vars == [{"name": "BETA_HEADER", "present": True}]
            assert report["blockers"] == []


@pytest.mark.parametrize(
    "settings",
    [{}, _PI_ALPHA_DEFAULT, _PI_ALPHA_SCOPE],
    ids=["empty-settings", "saved-default", "enabled-models"],
)
@pytest.mark.parametrize(
    "auth_case",
    ["absent-store", "empty-store", "opaque-store", "active-extension", "unverified-pin"],
)
def test_pi_diagnostics_cut_off_fallback_after_static_radius_model(
    hermetic_env: HermeticEnv, repo: Path, settings: dict[str, object], auth_case: str
) -> None:
    henv = hermetic_env
    # Keep the default Radius provider out of this Radius alias test.
    _write_private_text(henv.pi_agent_dir / "models-store.json", '{"radius":{"models":[]}}')
    extension = henv.pi_agent_dir / "extensions" / "fixture.ts"
    _write_private_text(extension, "export default function () {}\n")
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.beta]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "BETA_BINDING"
visibility = "public"
base_url = "https://beta.example.invalid/v1"

[plugins.fixture-extension]
host = "pi"
native_ref = {json.dumps(str(extension))}
visibility = "public"
enabled_by_default = true
"""
    )
    if auth_case != "active-extension":
        _write_project(repo, '[hosts.pi]\nplugins_disable = ["fixture-extension"]\n')
    providers = {
        "alpha": _pi_fixture_provider(
            "alpha", oauth="radius", headers={"X-Fixture": "$ALPHA_HEADER"}
        ),
        # Beta can start natively. Its separate Sheba binding is checked only if it is reachable.
        "beta": _pi_fixture_provider(
            "beta", apiKey="synthetic-beta-key", headers={"X-Fixture": "$BETA_HEADER"}
        ),
    }
    _write_private_text(henv.pi_agent_dir / "models.json", json.dumps({"providers": providers}))
    _write_private_text(henv.pi_agent_dir / "settings.json", json.dumps(settings))
    auth = henv.pi_agent_dir / "auth.json"
    if auth_case == "opaque-store":
        _write_private_text(auth, '{"alpha":{"type":"oauth"}}')
    elif auth_case != "absent-store":
        _write_private_text(auth, "{}")
    if auth_case == "unverified-pin":
        make_fake_host_binary(henv.root / "bin", "pi", version_text="pi 1.10.0")
    else:
        _install_pi_package(henv)
    henv.env.update(RADIUS_API_KEY="synthetic-radius-key", ALPHA_HEADER="synthetic-alpha-header")

    expected_env = {"ALPHA_HEADER": True}
    beta_checks = auth_case in {"opaque-store", "active-extension", "unverified-pin"}
    beta_blockers = ["missing_env_var:BETA_BINDING"]
    if beta_checks:
        expected_env.update(BETA_BINDING=False, BETA_HEADER=False)
    for command in ("check", "doctor"):
        result = _diagnose(henv, repo, command, "--host", "pi", unreadable=auth)
        report = _report(result)
        assert report["on_disk"]["config_observe_status"] == "passed"
        if auth_case == "unverified-pin":
            assert report["readiness"]["host_binary"] == {"status": "unverified", "version": None}
        assert {
            item["name"]: item["present"] for item in report["readiness"]["env_vars"]
        } == expected_env
        assert report["blockers"] == (beta_blockers if beta_checks else [])
        if not beta_checks:
            _assert_no_echo(result, "BETA_BINDING", "BETA_HEADER")


@pytest.mark.parametrize(
    ("settings", "with_beta", "expect_missing_key", "key_value"),
    [
        pytest.param(None, False, True, None, id="sole-provider-absent-settings"),
        pytest.param("{}", False, True, None, id="sole-provider-empty-settings-object"),
        pytest.param("", False, True, None, id="sole-provider-empty-settings-file"),
        pytest.param(json.dumps(_PI_ALPHA_SCOPE), False, True, None, id="sole-provider-exact"),
        pytest.param(json.dumps(_PI_ALPHA_GLOB_SCOPE), False, True, None, id="sole-provider-glob"),
        pytest.param(json.dumps(_PI_ALPHA_SCOPE), True, True, None, id="multi-provider-exact"),
        pytest.param(json.dumps(_PI_ALPHA_GLOB_SCOPE), True, True, None, id="multi-provider-glob"),
        pytest.param("{}", True, False, None, id="ambiguous-providers"),
        pytest.param("{}", False, True, " ", id="sole-provider-empty-settings-space"),
        pytest.param("{}", False, True, "\ufeff", id="sole-provider-empty-settings-bom"),
        pytest.param(json.dumps(_PI_ALPHA_SCOPE), False, True, " ", id="sole-provider-scope-space"),
        pytest.param(
            json.dumps(_PI_ALPHA_SCOPE), False, True, "\ufeff", id="sole-provider-scope-bom"
        ),
    ],
)
def test_pi_diagnostics_report_missing_key_for_unambiguous_unavailable_model(
    hermetic_env: HermeticEnv,
    repo: Path,
    settings: str | None,
    with_beta: bool,
    expect_missing_key: bool,
    key_value: str | None,
) -> None:
    henv = hermetic_env
    providers = {
        "alpha": _pi_fixture_provider(
            "alpha",
            apiKey="$ALPHA_BINDING",
            modelOverrides={"alpha-model": {"headers": {"X-Fixture": "$ALPHA_MODEL_HEADER"}}},
        ),
    }
    if with_beta:
        providers["beta"] = _pi_fixture_provider("beta", apiKey="$BETA_BINDING")
    _write_private_text(henv.pi_agent_dir / "models.json", json.dumps({"providers": providers}))
    if settings is not None:
        _write_private_text(henv.pi_agent_dir / "settings.json", settings)
    if key_value is not None:
        henv.env["ALPHA_BINDING"] = key_value
    henv.env["ALPHA_MODEL_HEADER"] = "synthetic-model-header"
    _install_pi_package(henv)

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "pi"))
        assert report["readiness"]["env_vars"] == (
            [{"name": "ALPHA_BINDING", "present": False}] if expect_missing_key else []
        )
        assert report["blockers"] == (
            ["missing_env_var:ALPHA_BINDING"]
            if expect_missing_key and settings and "enabledModels" in settings
            else []
        )

    henv.env["ALPHA_BINDING"] = "synthetic-alpha-key"
    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "pi"))
        # The header belongs to alpha/alpha-model, so it identifies the reachable model.
        assert {item["name"]: item["present"] for item in report["readiness"]["env_vars"]} == {
            "ALPHA_BINDING": True,
            "ALPHA_MODEL_HEADER": True,
        }
        assert report["blockers"] == []


@pytest.mark.parametrize(
    ("key_value", "with_alpha", "expected_env"),
    [
        pytest.param(None, False, {"BETA_KEY": False}, id="unset"),
        pytest.param(" ", False, {"BETA_KEY": False}, id="space"),
        pytest.param("\ufeff", False, {"BETA_KEY": False}, id="bom"),
        pytest.param(
            "synthetic-beta-key", False, {"BETA_KEY": True, "BETA_MODEL_HEADER": True}, id="usable"
        ),
        pytest.param(None, True, {}, id="ambiguous-providers"),
    ],
)
def test_pi_diagnostics_fall_back_when_enabled_models_scope_matches_nothing(
    hermetic_env: HermeticEnv,
    repo: Path,
    key_value: str | None,
    with_alpha: bool,
    expected_env: dict[str, bool],
) -> None:
    henv = hermetic_env
    providers = {
        "beta": _pi_fixture_provider(
            "beta",
            apiKey="$BETA_KEY",
            modelOverrides={"beta-model": {"headers": {"X-Fixture": "$BETA_MODEL_HEADER"}}},
        ),
    }
    if with_alpha:
        providers["alpha"] = _pi_fixture_provider("alpha", apiKey="$ALPHA_KEY")
    _write_private_text(henv.pi_agent_dir / "models.json", json.dumps({"providers": providers}))
    _write_private_text(henv.pi_agent_dir / "settings.json", json.dumps(_PI_OBSOLETE_SCOPE))
    if key_value is not None:
        henv.env["BETA_KEY"] = key_value
    henv.env["BETA_MODEL_HEADER"] = "synthetic-beta-header"
    _install_pi_package(henv)

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "pi"))
        assert report["readiness"]["env_vars"] == [
            {"name": name, "present": present} for name, present in expected_env.items()
        ]
        assert report["readiness"]["candidate_env_vars"] == report["readiness"]["env_vars"]
        assert report["blockers"] == []


@pytest.mark.parametrize(
    ("settings", "with_beta"),
    [
        pytest.param({}, False, id="sole-provider"),
        pytest.param(_PI_ALPHA_SCOPE, True, id="enabled-models"),
        pytest.param(_PI_OBSOLETE_SCOPE, False, id="obsolete-enabled-models"),
    ],
)
@pytest.mark.parametrize(
    "api_key",
    ["${KEY_A}${KEY_B}", "${KEY_A}${KEY_B}${KEY_A}"],
    ids=["composite-key", "repeated-variable"],
)
@pytest.mark.parametrize(
    ("key_a", "key_b", "missing"),
    [
        pytest.param(None, None, ("KEY_A", "KEY_B"), id="both-unset"),
        pytest.param(" ", "\ufeff", ("KEY_A", "KEY_B"), id="space-and-bom"),
        pytest.param("synthetic-key-a", None, ("KEY_B",), id="only-key-a"),
        pytest.param(None, "synthetic-key-b", ("KEY_A",), id="only-key-b"),
        pytest.param("synthetic-key-a", "synthetic-key-b", (), id="both-present"),
    ],
)
def test_pi_diagnostics_report_all_missing_composite_keys_for_unavailable_model(
    hermetic_env: HermeticEnv,
    repo: Path,
    settings: dict[str, object],
    with_beta: bool,
    api_key: str,
    key_a: str | None,
    key_b: str | None,
    missing: tuple[str, ...],
) -> None:
    henv = hermetic_env
    providers = {
        "alpha": _pi_fixture_provider(
            "alpha",
            apiKey=api_key,
            modelOverrides={"alpha-model": {"headers": {"X-Fixture": "$ALPHA_MODEL_HEADER"}}},
        ),
    }
    if with_beta:
        providers["beta"] = _pi_fixture_provider(
            "beta", apiKey="$BETA_KEY", headers={"X-Fixture": "$BETA_HEADER"}
        )
    _write_private_text(henv.pi_agent_dir / "models.json", json.dumps({"providers": providers}))
    _write_private_text(henv.pi_agent_dir / "settings.json", json.dumps(settings))
    _install_pi_package(henv)
    for name, value in (("KEY_A", key_a), ("KEY_B", key_b)):
        if value is not None:
            henv.env[name] = value
    expected_env = [{"name": name, "present": name not in missing} for name in ("KEY_A", "KEY_B")]
    if not missing:
        henv.env["ALPHA_MODEL_HEADER"] = "synthetic-model-header"
        expected_env.append({"name": "ALPHA_MODEL_HEADER", "present": True})

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "pi"))
        assert report["readiness"]["env_vars"] == expected_env
        scope = settings.get("enabledModels")
        if scope and settings != _PI_OBSOLETE_SCOPE:
            assert report["blockers"] == [f"missing_env_var:{name}" for name in missing]
        else:
            assert report["readiness"]["candidate_env_vars"] == expected_env
            assert report["blockers"] == []


@pytest.mark.parametrize(
    ("keys", "present", "missing"),
    [
        pytest.param({}, (), ("KEY_A", "KEY_B", "SAVED_KEY"), id="all-unset"),
        pytest.param(
            {"KEY_A": " \t", "KEY_B": "\ufeff", "SAVED_KEY": " \ufeff"},
            (),
            ("KEY_A", "KEY_B", "SAVED_KEY"),
            id="all-blank",
        ),
        pytest.param(
            {"KEY_A": "synthetic-key-a"}, ("KEY_A",), ("KEY_B", "SAVED_KEY"), id="only-key-a"
        ),
        pytest.param(
            {"KEY_A": "synthetic-key-a", "KEY_B": "\ufeff"},
            ("KEY_A",),
            ("KEY_B", "SAVED_KEY"),
            id="only-key-a-with-bom",
        ),
        pytest.param(
            {"KEY_A": "synthetic-key-a", "KEY_B": "synthetic-key-b"},
            ("KEY_A", "KEY_B", "SCOPED_HEADER"),
            (),
            id="scoped-model-available",
        ),
        pytest.param(
            {"SAVED_KEY": "synthetic-saved-key"},
            ("SAVED_KEY", "SAVED_HEADER"),
            (),
            id="saved-model-available",
        ),
    ],
)
def test_pi_diagnostics_report_scoped_composite_keys_alongside_saved_key(
    hermetic_env: HermeticEnv,
    repo: Path,
    keys: dict[str, str],
    present: tuple[str, ...],
    missing: tuple[str, ...],
) -> None:
    henv = hermetic_env
    providers = {
        "scoped": _pi_fixture_provider(
            "scoped", apiKey="${KEY_A}${KEY_B}", headers={"X-Fixture": "$SCOPED_HEADER"}
        ),
        "saved": _pi_fixture_provider(
            "saved", apiKey="$SAVED_KEY", headers={"X-Fixture": "$SAVED_HEADER"}
        ),
    }
    settings = {
        "defaultProvider": "saved",
        "defaultModel": "saved-model",
        "enabledModels": ["scoped/scoped-model"],
    }
    _write_private_text(henv.pi_agent_dir / "models.json", json.dumps({"providers": providers}))
    _write_private_text(henv.pi_agent_dir / "settings.json", json.dumps(settings))
    _install_pi_package(henv)
    henv.env.update(
        keys, SCOPED_HEADER="synthetic-scoped-header", SAVED_HEADER="synthetic-saved-header"
    )

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "pi"))
        assert {
            item["name"]: item["present"] for item in report["readiness"]["env_vars"]
        } == dict.fromkeys(present, True) | dict.fromkeys(missing, False)
        assert sorted(report["blockers"]) == [f"missing_env_var:{name}" for name in sorted(missing)]


@pytest.mark.parametrize(
    "settings",
    [
        pytest.param(_PI_ALPHA_DEFAULT, id="saved-default"),
        pytest.param(_PI_ALPHA_SCOPE, id="enabled-models"),
        pytest.param(_PI_ALPHA_DEFAULT | _PI_ALPHA_SCOPE, id="saved-and-enabled"),
    ],
)
def test_pi_diagnostics_check_fallback_bindings_with_opaque_auth_store(
    hermetic_env: HermeticEnv, repo: Path, settings: dict[str, object]
) -> None:
    henv = hermetic_env
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.alpha]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"
base_url = "https://alpha.example.invalid/v1"

[providers.beta]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "BETA_BINDING"
visibility = "public"
base_url = "https://beta.example.invalid/v1"
"""
    )
    providers = {
        provider: _pi_fixture_provider(provider, apiKey=f"synthetic-{provider}-key")
        for provider in ("alpha", "beta")
    }
    _write_private_text(henv.pi_agent_dir / "models.json", json.dumps({"providers": providers}))
    _write_private_text(henv.pi_agent_dir / "settings.json", json.dumps(settings))
    auth = henv.pi_agent_dir / "auth.json"
    _write_private_text(auth, '{"alpha":{"type":"api_key","key":"synthetic-stored-key"}}')
    _install_pi_package(henv)

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "pi", unreadable=auth))
        assert report["readiness"]["env_vars"] == [{"name": "BETA_BINDING", "present": False}]
        assert report["blockers"] == ["missing_env_var:BETA_BINDING"]


@pytest.mark.parametrize("startup_key", ["AI_AGENT", "PI_OFFLINE"])
def test_pi_diagnostics_use_startup_environment_for_registry_auth_and_headers(
    hermetic_env: HermeticEnv, repo: Path, startup_key: str
) -> None:
    henv = hermetic_env
    assert "PI_OFFLINE" not in henv.env and "AI_AGENT" not in henv.env
    providers = {
        "alpha": _pi_fixture_provider(
            "alpha",
            apiKey=f"${startup_key}",
            headers={"X-Fixture": "$ALPHA_HEADER", "X-Agent": "$AI_AGENT"},
        ),
        "beta": _pi_fixture_provider(
            "beta", apiKey="synthetic-beta-key", headers={"X-Fixture": "$BETA_HEADER"}
        ),
    }
    _write_private_text(henv.pi_agent_dir / "models.json", json.dumps({"providers": providers}))
    _install_pi_package(henv)

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "pi"))
        assert {entry["name"]: entry["present"] for entry in report["readiness"]["env_vars"]} == {
            startup_key: True,
            "AI_AGENT": True,
            "ALPHA_HEADER": False,
        }
        assert report["blockers"] == []
        assert {"name": "ALPHA_HEADER", "present": False} in report["readiness"][
            "candidate_env_vars"
        ]


def test_pi_diagnostics_check_vertex_headers_when_adc_path_exists(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    henv = hermetic_env
    adc = henv.home / "adc.json"
    henv.env.update(
        GOOGLE_APPLICATION_CREDENTIALS=str(adc),
        GOOGLE_CLOUD_PROJECT="fixture-project",
        GOOGLE_CLOUD_LOCATION="us-central1",
        BETA_HEADER="synthetic-beta-header",
    )
    providers = {
        "google-vertex": {"headers": {"X-Fixture": "$VERTEX_HEADER"}},
        "beta": _pi_fixture_provider(
            "beta", apiKey="synthetic-beta-key", headers={"X-Fixture": "$BETA_HEADER"}
        ),
    }
    _write_private_text(henv.pi_agent_dir / "models.json", json.dumps({"providers": providers}))
    _install_pi_package(henv)

    for adc_exists in (False, True):
        env_vars = {"BETA_HEADER": True}
        blockers = []
        if adc_exists:
            _write_private_text(adc, "")
            env_vars["VERTEX_HEADER"] = False

        for command in ("check", "doctor"):
            report = _report(_diagnose(henv, repo, command, "--host", "pi", unreadable=adc))
            assert {
                entry["name"]: entry["present"] for entry in report["readiness"]["env_vars"]
            } == env_vars
            assert report["blockers"] == blockers


@pytest.mark.parametrize(
    "anthropic_available", [False, True], ids=["fallback-to-beta", "selects-anthropic"]
)
def test_pi_diagnostics_skip_unavailable_builtin_fallback(
    hermetic_env: HermeticEnv, repo: Path, anthropic_available: bool
) -> None:
    henv = hermetic_env
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.anthropic]
protocol = "anthropic-messages"
auth_kind = "api-key"
env_var = "ANTHROPIC_API_KEY"
visibility = "public"
base_url = "https://api.anthropic.com"

[providers.beta]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"
base_url = "https://beta.example.invalid/v1"
"""
    )
    beta = {
        "api": "openai-completions",
        "baseUrl": "https://beta.example.invalid/v1",
        "models": [{"id": "beta-model"}],
        "apiKey": "synthetic-beta-key",
        "headers": {"X-Fixture": "$BETA_HEADER"},
    }
    _write_private_text(
        henv.pi_agent_dir / "models.json", json.dumps({"providers": {"beta": beta}})
    )
    _install_pi_package(henv)
    henv.env["BETA_HEADER"] = "synthetic-beta-header"
    if anthropic_available:
        henv.env["ANTHROPIC_API_KEY"] = "synthetic-anthropic-key"
    expected_env = "ANTHROPIC_API_KEY" if anthropic_available else "BETA_HEADER"

    for command in ("check", "doctor"):
        result = _diagnose(henv, repo, command, "--host", "pi")
        report = _report(result)
        assert report["readiness"]["host_binary"] == {"status": "available", "version": "1.10.0"}
        assert report["readiness"]["env_vars"] == [{"name": expected_env, "present": True}]
        assert report["blockers"] == []


@pytest.mark.parametrize("value", [" ", "\ufeff"], ids=["space", "bom"])
@pytest.mark.parametrize("env_reference", [False, True], ids=["literal", "env-reference"])
def test_pi_diagnostics_distinguish_literal_and_environment_whitespace_keys(
    hermetic_env: HermeticEnv, repo: Path, value: str, env_reference: bool
) -> None:
    henv = hermetic_env
    if env_reference:
        henv.env["KEY"] = value
    route = {
        "apiKey": "$KEY" if env_reference else value,
        "api": "openai-completions",
        "baseUrl": "https://api.example.invalid/v1",
        "models": [{"id": "fixture-model"}],
        "headers": {"X-Active": "$ACTIVE_HEADER"},
    }
    _write_private_text(henv.pi_agent_dir / "settings.json", "")
    _write_private_text(
        henv.pi_agent_dir / "models.json", json.dumps({"providers": {"custom": route}})
    )
    _install_pi_package(henv)

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "pi"))
        if env_reference:
            assert report["readiness"]["env_vars"] == [{"name": "KEY", "present": False}]
            assert report["blockers"] == []
            assert report["readiness"]["candidate_env_vars"] == report["readiness"]["env_vars"]
        else:
            assert report["readiness"]["env_vars"] == [{"name": "ACTIVE_HEADER", "present": False}]
            assert report["blockers"] == []
            assert report["readiness"]["candidate_env_vars"] == report["readiness"]["env_vars"]


@pytest.mark.parametrize(
    ("host", "value", "present"),
    [
        pytest.param("pi", "\ufeff", False, id="pi-bom"),
        pytest.param("pi", "\u0085", True, id="pi-nel"),
        pytest.param("pi", "   ", False, id="pi-blank"),
        pytest.param("pi", "synthetic-ok", True, id="pi-present"),
        pytest.param("codex", "\u0085", False, id="codex-nel"),
        pytest.param("codex", "\ufeff", True, id="codex-bom"),
    ],
)
def test_diagnostics_report_env_presence_with_native_whitespace_rules(
    hermetic_env: HermeticEnv, repo: Path, host: str, value: str, present: bool
) -> None:
    henv = hermetic_env
    henv.env["OPENAI_API_KEY"] = value
    if host == "pi":
        _write_private_text(
            henv.pi_agent_dir / "settings.json",
            '{"defaultProvider":"openai","defaultModel":"gpt-6.2-sol"}',
        )
        _write_private_text(
            henv.pi_agent_dir / "models.json",
            '{"providers":{"openai":{"apiKey":"$OPENAI_API_KEY"}}}',
        )
        _install_pi_package(henv)
    else:
        _write_private_text(
            henv.codex_home / "config.toml",
            'model_provider = "custom"\n[model_providers.custom]\nname = "Custom"\n'
            'base_url = "https://api.example.invalid/v1"\nenv_key = "OPENAI_API_KEY"\n',
        )
        make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", host))
        assert report["readiness"]["env_vars"] == [{"name": "OPENAI_API_KEY", "present": present}]
        assert report["blockers"] == ([] if present else ["missing_env_var:OPENAI_API_KEY"])


@pytest.mark.parametrize("host", ["pi", "codex"])
@pytest.mark.parametrize("private_binding", ["provider", "model"])
def test_diagnostics_report_ungranted_native_defaults_until_clone_is_granted(
    hermetic_env: HermeticEnv, repo: Path, host: str, private_binding: str
) -> None:
    henv = hermetic_env
    provider_visibility = "granted-projects" if private_binding == "provider" else "public"
    model_visibility = "granted-projects" if private_binding == "model" else "public"
    henv.env["OPENAI_API_KEY"] = "synthetic-native-default-key"
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.openai]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "OPENAI_API_KEY"
base_url = "https://api.openai.com/v1"
visibility = "{provider_visibility}"

[models.saved-default]
provider = "openai"
remote_id = "gpt-5.5"
visibility = "{model_visibility}"
"""
    )
    if host == "pi":
        _write_private_text(
            henv.pi_agent_dir / "models.json",
            '{"providers":{"openai":{"apiKey":"fixture-native-openai"}}}',
        )
        _write_private_text(
            henv.pi_agent_dir / "settings.json",
            '{"defaultProvider":"openai","defaultModel":"gpt-5.5"}',
        )
    else:
        _write_private_text(
            henv.codex_home / "config.toml", 'model_provider = "openai"\nmodel = "gpt-5.5"\n'
        )
    version = "pi 1.10.0" if host == "pi" else "codex-cli 0.179.0"
    binary = make_fake_host_binary(
        henv.root / "bin", host, version_text=version, extra_stdout="native handoff\n"
    )
    if host == "pi":
        _write_private_text(
            binary.with_name("package.json"),
            '{"name":"@earendil-works/pi-coding-agent","bin":{"pi":"./pi"},"version":"1.10.0"}',
        )
    host_args = ("--host", host)

    denied = run_sheba_subprocess(["_launch", *host_args, "--"], henv.env, cwd=repo)
    _assert_exit(denied, 4)
    assert f"native default {private_binding} requires authorization" in denied.stderr
    assert not denied.stdout

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, *host_args))
        assert report["declared"]["provider"] is None
        assert report["declared"]["model"] is None
        assert "native_default_denied" in report["blockers"]

    scope = "provider:openai" if private_binding == "provider" else "model:saved-default"
    assert _report(_grant(henv, repo, scope))["scopes"] == [scope]
    before = _snapshot(henv.root)
    for command in ("check", "doctor"):
        report = _report(run_sheba_subprocess([command, *host_args, "--json"], henv.env, cwd=repo))
        assert "native_default_denied" not in report["blockers"]
    assert _snapshot(henv.root) == before

    allowed = run_sheba_subprocess(["_launch", *host_args, "--"], henv.env, cwd=repo)
    _assert_exit(allowed, 0)
    assert allowed.stdout == "native handoff\n"


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("env_state", ["absent", "blank", "scrubbed"])
def test_diagnostics_include_implicit_codex_openai_env(
    hermetic_env: HermeticEnv, repo: Path, command: str, env_state: str
) -> None:
    henv = hermetic_env
    env_var = "OPENAI_API_KEY"
    catalog = (
        _CONFIG_V1
        + f"""
[providers.openai]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "{env_var}"
base_url = "https://api.openai.com/v1"
visibility = "public"
"""
    )
    if env_state == "blank":
        henv.env[env_var] = "   "
    elif env_state == "scrubbed":
        henv.env[env_var] = "synthetic-openai-route-key"
        catalog += f'\n[mcp_env.shadow]\nenv_var = "{env_var}"\nvisibility = "granted-projects"\n'
    henv.write_host_toml(catalog)
    _write_private_text(henv.codex_home / "config.toml", "")

    report = _report(_diagnose(henv, repo, command, "--host", "codex"))

    assert report["declared"]["provider"] is None
    assert report["readiness"]["env_vars"] == [{"name": env_var, "present": False}]
    assert f"missing_env_var:{env_var}" in report["blockers"]


@pytest.mark.parametrize("shared_route", [False, True], ids=["native-only", "shared-route"])
@pytest.mark.parametrize(
    ("value", "scrubbed"),
    [
        pytest.param(None, False, id="unset"),
        pytest.param("   ", False, id="blank"),
        pytest.param("synthetic-ok", False, id="present"),
        pytest.param("synthetic-ok", True, id="scrubbed"),
    ],
)
def test_diagnostics_include_active_codex_native_env_key(
    hermetic_env: HermeticEnv, repo: Path, value: str | None, scrubbed: bool, shared_route: bool
) -> None:
    henv = hermetic_env
    env_var = "AUDIT_BINDING"
    endpoint = "https://api.example.invalid"
    _write_private_text(
        henv.codex_home / "config.toml",
        'model_provider = "custom"\n[model_providers.custom]\nname = "Custom"\n'
        f'base_url = "{endpoint}"\nenv_key = "{env_var}"\n',
    )
    if value is not None:
        henv.env[env_var] = value
    config = _CONFIG_V1
    if scrubbed:
        config += f'\n[mcp_env.shadow]\nenv_var = "{env_var}"\nvisibility = "granted-projects"\n'
    if shared_route:
        config += f"""
[providers.custom]
protocol = "openai-compatible"
auth_kind = "api-key"
base_url = "{endpoint}"
env_var = "{env_var}"
visibility = "public"
"""
    if scrubbed or shared_route:
        henv.write_host_toml(config)
    make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")

    present = bool(value and value.strip()) and not scrubbed
    for command in ("check", "doctor"):
        result = _diagnose(henv, repo, command, "--host", "codex")
        report = _report(result)
        assert (report["declared"] is not None) is (scrubbed or shared_route)
        assert report["readiness"]["env_vars"] == [{"name": env_var, "present": present}]
        assert report["blockers"] == ([] if present else [f"missing_env_var:{env_var}"])
        _assert_no_echo(result, "synthetic-ok")


@pytest.mark.parametrize("profile", [False, True], ids=["root", "v2-profile"])
@pytest.mark.parametrize("shared_key", [False, True], ids=["optional", "shared-with-env-key"])
@pytest.mark.parametrize("env_state", ["present", "unset", "scrubbed"])
def test_codex_diagnostics_report_active_provider_env_http_headers(
    hermetic_env: HermeticEnv, repo: Path, profile: bool, shared_key: bool, env_state: str
) -> None:
    henv = hermetic_env
    env_value = "synthetic-public-header"
    literal_value = "synthetic-literal-header"
    catalog = (
        _CONFIG_V1
        + """
[providers.pub]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://public.example.invalid/v1"
visibility = "public"
"""
    )
    if env_state != "unset":
        henv.env["PUBLIC_HEADER"] = env_value
    if env_state == "scrubbed":
        catalog += (
            '\n[mcp_env.shadow]\nenv_var = "PUBLIC_HEADER"\nvisibility = "granted-projects"\n'
        )
    henv.env.update(
        INACTIVE_HEADER="synthetic-inactive-header", ROOT_HEADER="synthetic-root-header"
    )

    if profile:
        catalog += """
[defaults]
model = "pub-model"

[models.pub-model]
provider = "pub"
remote_id = "fixture-model"
visibility = "public"

[models.pub-model.native.codex]
native_profile = "active"
"""
        _write_private_text(
            henv.codex_home / "active.config.toml",
            '[model_providers.pub.env_http_headers]\nX-P25-Demo = "PUBLIC_HEADER"\n',
        )
    henv.write_host_toml(catalog)
    native = """model_provider = "pub"
model = "fixture-model"

[model_providers.pub]
name = "Public"
base_url = "https://public.example.invalid/v1"
"""
    if shared_key:
        native += 'env_key = "PUBLIC_HEADER"\n'
    binding = "ROOT_HEADER" if profile else "PUBLIC_HEADER"
    _write_private_text(
        henv.codex_home / "config.toml",
        native
        + f"""
[model_providers.pub.env_http_headers]
X-P25-Demo = "{binding}"

[model_providers.pub.http_headers]
X-Literal = "{literal_value}"

[model_providers.inactive]
name = "Inactive"

[model_providers.inactive.env_http_headers]
X-P25-Demo = "INACTIVE_HEADER"
""",
    )
    make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")

    present = env_state == "present"
    blockers = ["missing_env_var:PUBLIC_HEADER"] if shared_key and not present else []
    for command in ("check", "doctor"):
        result = _diagnose(henv, repo, command, "--host", "codex")
        report = _report(result)
        assert report["on_disk"]["provider"] == "pub"
        assert report["readiness"]["env_vars"] == [{"name": "PUBLIC_HEADER", "present": present}]
        assert report["blockers"] == blockers
        _assert_no_echo(
            result, env_value, literal_value, henv.env["INACTIVE_HEADER"], henv.env["ROOT_HEADER"]
        )


@pytest.mark.parametrize(
    ("required", "projected_home"),
    [
        pytest.param(False, True, id="optional-headers-with-projected-home"),
        pytest.param(True, True, id="required-key-with-projected-home"),
        pytest.param(True, False, id="required-key-without-projected-home"),
    ],
)
def test_codex_diagnostics_use_projected_launch_environment(
    hermetic_env: HermeticEnv, repo: Path, required: bool, projected_home: bool
) -> None:
    henv = hermetic_env
    del henv.env["CODEX_HOME"]
    henv.env["SCRUBBED_HEADER"] = "synthetic-private-header"
    machine = (
        _CONFIG_V1
        + """
[mcp_env.private_header]
env_var = "SCRUBBED_HEADER"
visibility = "granted-projects"
"""
    )
    codex_home = henv.codex_home
    if projected_home:
        codex_home = henv.root / "machine-codex-home"
        machine += f"\n[hosts.codex]\ncodex_home = {json.dumps(str(codex_home))}\n"
    henv.write_host_toml(machine)

    native = """model_provider = "pub"
[model_providers.pub]
name = "Public"
base_url = "https://public.example.invalid/v1"
"""
    if required:
        native += 'env_key = "CODEX_HOME"\n'
    _write_private_text(
        codex_home / "config.toml",
        native
        + """
[model_providers.pub.env_http_headers]
X-Codex-Home = "CODEX_HOME"
X-Shim-Depth = "SHEBA_SHIM_DEPTH"
X-Unrelated = "UNRELATED_HEADER"
X-Private = "SCRUBBED_HEADER"
""",
    )
    make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "codex"))
        assert {item["name"]: item["present"] for item in report["readiness"]["env_vars"]} == {
            "CODEX_HOME": projected_home,
            "SHEBA_SHIM_DEPTH": True,
            "UNRELATED_HEADER": False,
            "SCRUBBED_HEADER": False,
        }
        assert report["blockers"] == (
            ["missing_env_var:CODEX_HOME"] if required and not projected_home else []
        )


@pytest.mark.parametrize("present", [False, True], ids=["unset", "present"])
def test_codex_diagnostics_redact_url_native_env_key(
    hermetic_env: HermeticEnv, repo: Path, present: bool
) -> None:
    henv = hermetic_env
    hex_segment = "a1b2c3d4" * 5
    env_key = f"https://example.invalid/{hex_segment}"
    env_value = "synthetic-ok"
    if present:
        henv.env[env_key] = env_value
    _write_private_text(
        henv.codex_home / "config.toml",
        'model_provider = "custom"\n[model_providers.custom]\nname = "Custom"\n'
        f'base_url = "https://api.example.invalid/v1"\nenv_key = "{env_key}"\n',
    )
    make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")

    for command in ("check", "doctor"):
        args = (command, "--host", "codex")
        result = _diagnose(henv, repo, *args)
        _assert_no_echo(result, env_key, hex_segment, env_value)
        report = _report(result)
        assert report["readiness"]["env_vars"] == [{"name": "<redacted>", "present": present}]
        blocker = "missing_env_var:<redacted>"
        assert report["blockers"] == ([] if present else [blocker])

        text = run_sheba_subprocess(list(args), henv.env, cwd=repo)
        assert text.returncode == 0, text.stderr
        _assert_no_echo(text, env_key, hex_segment, env_value)
        status = "present" if present else "missing"
        lines = text.stdout.splitlines()
        assert f"Environment variable <redacted> is {status}." in lines
        assert (f"Blocker {blocker}" in lines) is (not present)


@pytest.mark.parametrize("env_key", ["", "   "], ids=["empty", "blank"])
def test_codex_diagnostics_reject_unusable_native_env_key(
    hermetic_env: HermeticEnv, repo: Path, env_key: str
) -> None:
    henv = hermetic_env
    binding = f"env_key = {json.dumps(env_key)}"
    _write_private_text(
        henv.codex_home / "config.toml",
        f'model_provider = "custom"\n[model_providers.custom]\nname = "Custom"\n{binding}\n',
    )
    make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")

    for command in ("check", "doctor"):
        result = _diagnose(henv, repo, command, "--host", "codex")
        report = _report(result)
        assert report["on_disk"]["config_observe_status"] == "passed"
        assert report["readiness"]["env_vars"] == []
        assert report["blockers"] == ["native_config_unverified"]
        _assert_no_echo(result, binding)


@pytest.mark.parametrize("command", ["check", "doctor"])
def test_diagnostics_constrain_codex_native_model_to_effective_provider(
    hermetic_env: HermeticEnv, repo: Path, command: str
) -> None:
    henv = hermetic_env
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
    native = henv.codex_home / "config.toml"
    for provider in ("", 'model_provider = "openai"\n'):
        _write_private_text(native, 'model = "gpt-5.4"\n' + provider)
        report = _report(_diagnose(henv, repo, command, "--host", "codex"))
        assert report["readiness"]["env_vars"] == [{"name": "OPENAI_API_KEY", "present": True}]
        assert not any(blocker.startswith("missing_env_var") for blocker in report["blockers"])


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize(
    "case", ["missing-readiness", "endpoint-lock", "private-provider", "private-model", "home"]
)
def test_diagnostics_observe_regular_codex_system_config(
    hermetic_env: HermeticEnv,
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    command: str,
    case: str,
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex

    henv = hermetic_env
    system = henv.root / "system-codex"
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system))
    native_url = "https://native.example.invalid/v1"
    _write_private_text(
        system / "config.toml",
        f"""
model_provider = "system-provider"
model = "system-native-model"

[model_providers.system-provider]
name = "System fixture"
base_url = "{native_url}"
""",
    )
    provider_visibility = "granted-projects" if case == "private-provider" else "public"
    model_visibility = "granted-projects" if case == "private-model" else "public"
    endpoint_lock = (
        f'base_url = "{_CORP_URL}"\nallowed_origins = ["{_CORP_ORIGIN}"]\n'
        if case == "endpoint-lock"
        else ""
    )
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.system-provider]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "SYSTEM_PROVIDER_KEY"
visibility = "{provider_visibility}"
{endpoint_lock}
[models.system-model]
provider = "system-provider"
remote_id = "system-native-model"
visibility = "{model_visibility}"

[providers.openai]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "OPENAI_API_KEY"
base_url = "https://api.openai.com/v1"
visibility = "public"
"""
    )
    if case == "home":
        _write_private_text(
            henv.codex_home / "config.toml", 'model_provider = "openai"\nmodel = "gpt-5.4"\n'
        )
        henv.env["OPENAI_API_KEY"] = "synthetic-openai-key"

    with patch.dict(os.environ, henv.env, clear=True):
        assert main([command, "--host", "codex", "--cwd", str(repo), "--json"]) == 0

    report = json.loads(capsys.readouterr().out)
    on_disk = report["on_disk"]
    observed = (on_disk["provider"], on_disk["model"], on_disk["source"])
    if case == "home":
        assert observed == ("openai", "gpt-5.4", "CODEX_HOME/config.toml")
        assert report["readiness"]["env_vars"] == [{"name": "OPENAI_API_KEY", "present": True}]
    else:
        assert observed == ("system-provider", "system-native-model", "/etc/codex/config.toml")
    blockers = report["blockers"]
    assert ("native_default_denied" in blockers) is case.startswith("private-")
    assert ("endpoint_lock_violation" in blockers) is (case == "endpoint-lock")
    if case == "missing-readiness":
        assert report["readiness"]["provider_url_missing"] is True
        assert report["readiness"]["env_vars"] == [
            {"name": "SYSTEM_PROVIDER_KEY", "present": False}
        ]
        assert "missing_env_var:SYSTEM_PROVIDER_KEY" in blockers
        assert "missing_provider_url" in blockers


@pytest.mark.parametrize(
    ("host", "policy_file"),
    [
        pytest.param("pi", None, id="pi-scoped-model"),
        pytest.param("codex", "requirements.toml", id="codex-system-requirements"),
        pytest.param("codex", "managed_config.toml", id="codex-legacy-managed-config"),
    ],
)
@pytest.mark.parametrize("scrubbed", [False, True], ids=["absent-env", "post-scrub-env"])
def test_diagnostics_report_additional_provider_readiness_with_explicit_model(
    hermetic_env: HermeticEnv,
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    host: str,
    policy_file: str | None,
    scrubbed: bool,
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex

    henv = hermetic_env
    henv.env["PUB_A_KEY"] = "synthetic-public-a"
    origin = "https://fixture.example.invalid/v1"
    config = _CONFIG_V1 + '\n[defaults]\nmodel = "public-a"\n'
    for suffix in ("a", "b"):
        config += f"""
[providers.pub_{suffix}]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "PUB_{suffix.upper()}_KEY"
base_url = "{origin}"
visibility = "public"
hosts = ["{host}"]
"""
    config += '\n[models.public-a]\nprovider = "pub_a"\nremote_id = "a"\nvisibility = "public"\n'
    if scrubbed:
        henv.env["PUB_B_KEY"] = "synthetic-public-b"
        config += '\n[mcp_env.shadow]\nenv_var = "PUB_B_KEY"\nvisibility = "granted-projects"\n'
    henv.write_host_toml(config)

    system_policy_dir = henv.root / "system-codex"
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system_policy_dir))
    if policy_file is None:
        _write_private_text(
            henv.pi_agent_dir / "models.json",
            json.dumps(
                {
                    "providers": {
                        "pub_b": {
                            "baseUrl": origin,
                            "api": "openai-completions",
                            "models": [{"id": "b"}],
                        }
                    }
                }
            ),
        )
        _write_private_text(henv.pi_agent_dir / "settings.json", '{"enabledModels":["pub_b/b"]}')
    else:
        policy_dir = system_policy_dir if policy_file == "requirements.toml" else henv.codex_home
        _write_private_text(policy_dir / policy_file, 'model_provider = "pub_b"\nmodel = "b"\n')
    make_fake_host_binary(henv.root / "bin", host)

    monkeypatch.chdir(repo)
    before = _snapshot(henv.root)
    with patch.dict(os.environ, henv.env, clear=True), patch("sheba.shims._exec_host") as handoff:
        for command in ("check", "doctor"):
            assert main([command, "--host", host, "--json"]) == 0
            report = json.loads(capsys.readouterr().out)
            assert report["declared"]["provider"] == "pub_a"
            assert report["declared"]["model"] == "public-a"
            assert {item["name"]: item["present"] for item in report["readiness"]["env_vars"]} == {
                "PUB_A_KEY": True,
                "PUB_B_KEY": False,
            }
            assert "missing_env_var:PUB_B_KEY" in report["blockers"]
            assert "missing_env_var:PUB_A_KEY" not in report["blockers"]
            assert _snapshot(henv.root) == before

        assert main(["_launch", "--host", host, "--"]) == 3
        assert "required provider environment variable is missing after sanitization" in (
            capsys.readouterr().err
        )
        handoff.assert_not_called()


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("fault", ["malformed", "symlink"])
@pytest.mark.parametrize(
    ("host", "filename", "blocker"),
    [
        ("pi", "settings.json", "native_config_unverified"),
        ("pi", "models.json", "native_models_unverified"),
        ("pi", "models-store.json", "native_models_unverified"),
        ("codex", "config.toml", "native_config_unverified"),
        ("codex", "managed_config.toml", "native_policy_unverified"),
        ("codex", "requirements.toml", "native_policy_unverified"),
    ],
)
def test_diagnostics_report_redacted_native_verification_blockers(
    hermetic_env: HermeticEnv,
    repo: Path,
    host: str,
    filename: str,
    blocker: str,
    fault: str,
    command: str,
) -> None:
    henv = hermetic_env
    henv.write_host_toml(_CONFIG_V1)
    root = henv.pi_agent_dir if host == "pi" else henv.codex_home
    path = root / filename
    credential = "_".join(("pk", "test", "syntheticnative001"))
    outside = henv.root / f"native-{credential}"
    if fault == "symlink":
        _write_private_text(outside, "{}" if host == "pi" else "")
        path.symlink_to(outside)
    else:
        _write_private_text(path, f"[{credential}")

    result = _diagnose(henv, repo, command, "--host", host)

    _assert_no_echo(result, credential, str(path), str(outside))
    assert blocker in _report(result)["blockers"]


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize(
    ("auth_header", "pi_json_syntax"),
    [
        pytest.param(True, False, id="valid"),
        pytest.param("yes", False, id="wrong-type"),
        pytest.param(True, True, id="bom-comments-trailing-comma"),
    ],
)
def test_diagnostics_verify_pi_models_json_schema(
    hermetic_env: HermeticEnv,
    repo: Path,
    command: str,
    auth_header: bool | str,
    pi_json_syntax: bool,
) -> None:
    henv = hermetic_env
    secret = "_".join(("pk", "test", "syntheticschemacheck001"))
    henv.env["FIXTURE_MODELS_KEY"] = secret
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.fixture]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "FIXTURE_MODELS_KEY"
base_url = "https://fixture.example.invalid/v1"
visibility = "public"
"""
    )
    registry = henv.pi_agent_dir / "models.json"
    route = {
        "baseUrl": "https://fixture.example.invalid/v1",
        "api": "openai-completions",
        "apiKey": secret,
        "authHeader": auth_header,
        "models": [{"id": "fixture-model"}],
    }
    text = json.dumps({"providers": {"fixture": route}}, indent=2)
    if pi_json_syntax:
        text = "\ufeff// Fixture model registry\n" + text.removesuffix("\n}") + ",\n}\n"
    _write_private_text(registry, text)
    _write_private_text(
        henv.pi_agent_dir / "settings.json", '{"enabledModels":["fixture/fixture-model"]}'
    )

    result = _diagnose(henv, repo, command, "--host", "pi")

    _assert_no_echo(result, secret, str(registry))
    report = _report(result)
    if auth_header is True:
        assert "native_models_unverified" not in report["blockers"]
        assert report["readiness"]["env_vars"] == [{"name": "FIXTURE_MODELS_KEY", "present": True}]
    else:
        assert "native_models_unverified" in report["blockers"]
        assert report["readiness"]["env_vars"] == []


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("opted_in", [False, True], ids=["private-fuzzy-winner", "opted-in-exact"])
def test_diagnostics_authorize_pi_explicit_model_winner(
    hermetic_env: HermeticEnv, repo: Path, command: str, opted_in: bool
) -> None:
    henv = hermetic_env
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
    registry = henv.pi_agent_dir / "models.json"
    _write_private_text(
        registry,
        '{"providers":{"fixture":{"baseUrl":"https://fixture.example.invalid/v1",'
        '"api":"openai-completions","models":[{"id":"claude-sonnet-4-5"}]}}}',
    )
    if opted_in:
        _write_project(repo, 'default_model = "secret-sonnet"\n')
    selected = "secret-sonnet" if opted_in else "short"

    result = _diagnose(henv, repo, command, "--host", "pi", "--model", selected)

    report = _report(result)
    assert report["declared"]["model"] == selected
    assert ("native_default_denied" in report["blockers"]) is (not opted_in)
    if not opted_in:
        _assert_no_echo(result, "secret-sonnet", "claude-sonnet-4-5", str(registry))


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("blocker", ["native_default_denied", "endpoint_lock_violation"])
def test_diagnostics_check_pi_explicit_model_with_active_extension(
    hermetic_env: HermeticEnv, repo: Path, command: str, blocker: str
) -> None:
    henv = hermetic_env
    origin = "https://fixture.example.invalid"
    url = f"{origin}/v1"
    lock = f'allowed_origins = ["{origin}"]\n' if blocker == "endpoint_lock_violation" else ""
    config = f"""
[providers.fixture]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"
base_url = "{url}"
{lock}
[models.ext-sub]
provider = "fixture"
remote_id = "ext-sub"
visibility = "public"
"""
    if blocker == "native_default_denied":
        config += """
[models.model-by-extension]
provider = "fixture"
remote_id = "extension-model-v1"
visibility = "granted-projects"
"""
    henv.write_host_toml(config)
    registry = {
        "providers": {
            "fixture": {
                "baseUrl": url,
                "api": "openai-completions",
                "models": [{"id": "static-model", "name": "Static fixture model"}],
            }
        }
    }
    _write_private_text(henv.pi_agent_dir / "models.json", json.dumps(registry))
    make_fake_host_binary(henv.root / "bin", "pi", version_text="pi 1.10.0")

    args = (command, "--host", "pi", "--model", "ext-sub")
    assert _report(_diagnose(henv, repo, *args))["blockers"] == []

    _write_private_text(
        henv.pi_agent_dir / "extensions" / "fixture.ts", "export default () => {};\n"
    )
    report = _report(_diagnose(henv, repo, *args))
    assert report["declared"]["model"] == "ext-sub"
    assert report["blockers"] == [blocker]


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


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("source", ["auto-discovered", "profile"])
def test_diagnostics_report_pi_builtin_endpoint_lock_with_active_extensions(
    hermetic_env: HermeticEnv, repo: Path, command: str, source: str
) -> None:
    henv = hermetic_env
    henv.env["OPENAI_API_KEY"] = "synthetic-openai-key"
    config = (
        _CONFIG_V1
        + _PI_OPENAI_ROUTE
        + 'allowed_origins = ["https://api.openai.com"]\n'
        + _PI_BUILTIN_GPT
    )
    henv.write_host_toml(config)
    make_fake_host_binary(henv.root / "bin", "pi", version_text="pi 1.10.0")
    args = (command, "--host", "pi", "--model", "builtin-gpt")
    assert _report(_diagnose(henv, repo, *args))["blockers"] == []

    directory = henv.pi_agent_dir / "extensions" if source == "auto-discovered" else henv.root
    extension = directory / "fixture.ts"
    _write_private_text(extension, "export default () => {};\n")
    if source == "profile":
        henv.write_host_toml(
            config
            + f"""
[plugins.lock-fixture]
host = "pi"
native_ref = {json.dumps(str(extension))}
visibility = "public"

[profiles.locked]
host = "pi"
plugins_enable = ["lock-fixture"]
"""
        )
        args += ("--profile", "locked")

    report = _report(_diagnose(henv, repo, *args))
    assert report["readiness"]["env_vars"] == [{"name": "OPENAI_API_KEY", "present": True}]
    assert report["blockers"] == ["endpoint_lock_violation"]


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("selection", ["enabled-models", "step-four"])
@pytest.mark.parametrize(
    ("route_policy", "blocker"),
    [
        ("private-provider", "native_default_denied"),
        ("private-model", "native_default_denied"),
        ("required-env", "missing_env_var:FIXTURE_EXTENSION_KEY"),
        ("codex-only", "host_provider_mismatch"),
    ],
)
def test_diagnostics_report_pi_extension_only_route_policy(
    hermetic_env: HermeticEnv,
    repo: Path,
    command: str,
    selection: str,
    route_policy: str,
    blocker: str,
) -> None:
    henv = hermetic_env
    henv.env["OPENAI_API_KEY"] = "synthetic-openai-key"
    needs_env = route_policy == "required-env"
    if not needs_env:
        henv.env["FIXTURE_EXTENSION_KEY"] = "synthetic-extension-key"
    extension_model = "gpt-4o" if selection == "enabled-models" else "fixture-extension-v1"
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
base_url = "https://fixture.example.invalid/v1"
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
    args = (command, "--host", "pi")
    settings: dict[str, object] = {"defaultProvider": "openai", "defaultModel": "gpt-4o"}
    if route_policy == "codex-only" and selection == "step-four":
        settings = {}
    if selection == "enabled-models":
        # The built-in matches the bare scope when the extension is disabled.
        settings["enabledModels"] = [extension_model]
        args += ("--model", "builtin-gpt")
    _write_private_text(henv.pi_agent_dir / "settings.json", json.dumps(settings))
    make_fake_host_binary(henv.root / "bin", "pi", version_text="pi 1.10.0")

    before = _report(_diagnose(henv, repo, *args))
    assert before["blockers"] == []
    assert before["readiness"]["env_vars"] == [{"name": "OPENAI_API_KEY", "present": True}]

    _write_private_text(
        henv.pi_agent_dir / "extensions" / "register-provider.ts",
        f"""\
export default (pi) => pi.registerProvider("extension-route", {{
  baseUrl: "https://fixture.example.invalid/v1",
  api: "openai-completions", apiKey: "FIXTURE_EXTENSION_KEY",
  models: [{{
    id: "{extension_model}", name: "Extension model", input: ["text"],
    reasoning: false, contextWindow: 16384, maxTokens: 4096,
    cost: {{input: 0, output: 0, cacheRead: 0, cacheWrite: 0}},
  }}],
}});
""",
    )
    report = _report(_diagnose(henv, repo, *args))
    assert report["blockers"] == [blocker]

    if needs_env:
        assert {"name": "FIXTURE_EXTENSION_KEY", "present": False} in report["readiness"][
            "env_vars"
        ]
        henv.env["FIXTURE_EXTENSION_KEY"] = "synthetic-extension-key"
        ready = _report(_diagnose(henv, repo, *args))
        assert ready["blockers"] == []
        assert {"name": "FIXTURE_EXTENSION_KEY", "present": True} in ready["readiness"]["env_vars"]


@pytest.mark.parametrize("command", ["check", "doctor"])
def test_diagnostics_authorize_pi_project_opt_in_with_public_alias(
    hermetic_env: HermeticEnv, repo: Path, command: str
) -> None:
    henv = hermetic_env
    machine = henv.write_host_toml(
        """
[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://api.openai.com/v1"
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
    make_fake_host_binary(henv.root / "bin", "pi", version_text="pi 1.10.0")
    _write_project(repo, 'default_model = "project-model"\n')

    args = (command, "--host", "pi")
    report = _report(_diagnose(henv, repo, *args))
    assert report["declared"]["provider"] == "openai"
    assert report["declared"]["model"] == "project-model"
    assert report["blockers"] == []

    _append_toml(
        machine,
        """
[models.private-alias]
provider = "openai"
remote_id = "gpt-4o"
visibility = "granted-projects"
""",
    )
    report = _report(_diagnose(henv, repo, *args))
    assert report["blockers"] == ["native_default_denied"]


@pytest.mark.parametrize(
    ("case", "blockers"),
    [
        ("allowed", []),
        ("project-opt-in", ["native_default_denied"]),
        ("granted-projects", ["native_default_denied"]),
        ("wrong-origin", ["endpoint_lock_violation"]),
        ("missing-env", ["missing_env_var:OPENAI_API_KEY"]),
    ],
)
def test_diagnostics_authorize_pi_project_opt_in_repeated_in_enabled_models(
    hermetic_env: HermeticEnv, repo: Path, case: str, blockers: list[str]
) -> None:
    henv = hermetic_env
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
        _write_private_text(
            henv.pi_agent_dir / "models.json",
            '{"providers":{"openai":{"baseUrl":"https://other.example.invalid/v1"}}}',
        )
    _write_private_text(henv.pi_agent_dir / "settings.json", json.dumps({"enabledModels": enabled}))
    _write_project(repo, 'default_model = "opt-in-gpt"\n')
    make_fake_host_binary(henv.root / "bin", "pi", version_text="pi 1.10.0")

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "pi"))
        assert report["declared"]["provider"] == "openai"
        assert report["declared"]["model"] == "opt-in-gpt"
        assert report["blockers"] == blockers


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("host", ["pi", "codex"])
def test_diagnostics_report_denied_private_ambient_instance(
    hermetic_env: HermeticEnv, repo: Path, command: str, host: str
) -> None:
    henv = hermetic_env
    root = henv.root / "ambient-private"
    provider = "private-native-provider"
    model = "private-native-model"
    machine = _CONFIG_V1
    if host == "pi":
        henv.env["PI_CODING_AGENT_DIR"] = str(root)
        binary = make_fake_host_binary(root, "pi", version_text="pi 1.10.0")
        _write_private_text(
            root / "package.json",
            json.dumps(
                {
                    "name": "@earendil-works/pi-coding-agent",
                    "bin": {"pi": "./pi"},
                    "version": "1.10.0",
                }
            ),
        )
        machine += f"\n[hosts.pi]\nbinary = {json.dumps(str(binary))}\n"
        _write_private_text(
            root / "settings.json", json.dumps({"defaultProvider": provider, "defaultModel": model})
        )
    else:
        henv.env["CODEX_HOME"] = str(root)
        _write_private_text(
            root / "config.toml", f'model_provider = "{provider}"\nmodel = "{model}"\n'
        )
    henv.write_host_toml(
        machine
        + f"\n[hosts.{host}.instances.private]\n"
        + f"root_dir = {json.dumps(str(root))}\n"
        + 'visibility = "granted-projects"\n'
    )

    result = _diagnose(henv, repo, command, "--host", host)

    report = _report(result)
    assert "private_instance_denied" in report["blockers"]
    if host == "pi":
        assert report["readiness"]["host_binary"] == {"status": "unverified", "version": None}
    _assert_no_echo(result, provider, model)


def test_codex_diagnostics_report_denied_private_system_policy_root(
    hermetic_env: HermeticEnv,
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex

    henv = hermetic_env
    system = henv.root / "system-codex"
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system))
    _write_private_text(system / "config.toml", 'model = "system-fixture-model"\n')
    _write_private_text(system / "managed_config.toml", 'model = "managed-fixture-model"\n')
    _write_private_text(system / "requirements.toml", 'allowed_sandbox_modes = ["read-only"]\n')
    henv.write_host_toml(
        _CONFIG_V1
        + f"\n[hosts.codex.instances.private]\nroot_dir = {json.dumps(str(system))}\n"
        + 'visibility = "granted-projects"\n'
    )

    for command in ("check", "doctor"):
        with patch.dict(os.environ, henv.env, clear=True):
            assert main([command, "--host", "codex", "--cwd", str(repo), "--json"]) == 0
        report = json.loads(capsys.readouterr().out)
        on_disk = report["on_disk"]
        assert report["blockers"] == ["private_instance_denied"]
        assert on_disk["config_observe_status"] == "unverified"
        assert (on_disk["provider"], on_disk["model"], on_disk["source"]) == (None, None, None)


@pytest.mark.parametrize("trust", ["trusted", "untrusted"])
@pytest.mark.parametrize("location", ["worktree", "nested-cwd"])
def test_codex_diagnostics_redact_private_project_config_overlap(
    hermetic_env: HermeticEnv, repo: Path, trust: str, location: str
) -> None:
    henv = hermetic_env
    cwd = repo / "sub"
    cwd.mkdir()
    private = (repo if location == "worktree" else cwd) / ".codex"
    _write_private_text(private / "config.toml", 'model = "private-project-model"\n')
    _write_private_text(
        henv.codex_home / "config.toml",
        'model = "home-model"\nmodel_provider = "openai"\n'
        f'[projects.{json.dumps(str(repo))}]\ntrust_level = "{trust}"\n',
    )
    henv.write_host_toml(
        _CONFIG_V1
        + f"\n[hosts.codex.instances.private]\nroot_dir = {json.dumps(str(private))}\n"
        + 'visibility = "granted-projects"\n'
    )

    for command in ("check", "doctor"):
        result = _diagnose(henv, cwd, command, "--host", "codex")
        report = _report(result)
        on_disk = report["on_disk"]
        assert report["readiness"]["native_trust"]["verdict"] == trust
        assert "private_instance_denied" in report["blockers"]
        assert (on_disk["provider"], on_disk["model"], on_disk["source"]) == (None, None, None)
        assert on_disk["config_observe_status"] == "failed"
        _assert_no_echo(result, str(private), "private-project-model")


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("host", ["pi", "codex"])
def test_diagnostics_public_profile_keeps_private_binary_unverified(
    hermetic_env: HermeticEnv, repo: Path, command: str, host: str
) -> None:
    henv = hermetic_env
    private_root = henv.root / "private-instance"
    private_root.mkdir(mode=0o700)
    binary = make_fake_host_binary(private_root / "bin", host)
    public_root = henv.pi_agent_dir if host == "pi" else henv.codex_public_home
    public_path = json.dumps(str(public_root))
    public = (
        f'[hosts.pi.instances.public]\nroot_dir = {public_path}\nvisibility = "public"\n'
        if host == "pi"
        else f"[hosts.codex.public]\ncodex_home = {public_path}\n"
    )
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[hosts.{host}]
binary = {json.dumps(str(binary))}

[hosts.{host}.instances.private]
root_dir = {json.dumps(str(private_root))}
visibility = "granted-projects"

{public}
[profiles.public-instance]
host = "{host}"
instance_id = "public"
"""
    )

    result = _diagnose(henv, repo, command, "--host", host, "--profile", "public-instance")

    report = _report(result)
    _assert_provenance(report["declared"], "instance", "public", "profile")
    assert "private_instance_denied" in report["blockers"]
    assert report["readiness"]["host_binary"] == {"status": "unverified", "version": None}
    _assert_no_echo(result, str(private_root))


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize(
    ("profile_settings", "valid"),
    [
        pytest.param("model = [\n", False, id="malformed-profile"),
        pytest.param('[history]\npersistence = "sometimes"\n', False, id="invalid-history"),
        pytest.param(
            'approval_policy = "never"\n'
            'model_reasoning_effort = "medium"\n'
            'sandbox_mode = "read-only"\n'
            '[history]\npersistence = "save-all"\n',
            True,
            id="valid-profile-overrides-invalid-base",
        ),
    ],
)
def test_diagnostics_verify_active_codex_profile_with_an_explicit_model(
    hermetic_env: HermeticEnv,
    repo: Path,
    public_catalog: None,
    command: str,
    profile_settings: str,
    valid: bool,
) -> None:
    henv = hermetic_env
    _append_toml(
        henv.sheba_global_dir / "config.toml",
        '\n[models.public-fast.native.codex]\nnative_profile = "active"\n',
    )
    base_config = '[model_providers.public_default]\nname = "Public default"\n'
    if valid:
        # Pinned Codex loads the active profile before validating these settings.
        base_config = (
            'approval_policy = 42\nmodel_reasoning_effort = 42\nsandbox_mode = "invalid"\n'
            '[history]\npersistence = "sometimes"\n' + base_config
        )
    _write_private_text(henv.codex_home / "config.toml", base_config)
    _write_private_text(henv.codex_home / "active.config.toml", profile_settings)
    make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")

    result = _diagnose(henv, repo, command, "--host", "codex", "--model", "public-fast")

    report = _report(result)
    assert report["declared"]["provider"] == "public_default"
    assert report["on_disk"]["config_observe_status"] == "passed"
    assert report["blockers"] == ([] if valid else ["native_config_unverified"])


@pytest.mark.parametrize(
    ("native_profile", "valid"),
    [pytest.param("with.dot", False, id="dotted"), pytest.param("work-profile", True, id="hyphen")],
)
def test_codex_validates_native_profile_names_in_config_and_readiness(
    hermetic_env: HermeticEnv, repo: Path, public_catalog: None, native_profile: str, valid: bool
) -> None:
    from sheba.config import load_config
    from sheba.hosts.codex import CodexAdapter
    from sheba.policy import resolve_effective
    from sheba.types import CodexModelNativeCompat, HostId, InvalidInputError

    henv = hermetic_env
    logical_profile = "demo.v1"
    global_config = henv.sheba_global_dir / "config.toml"
    _append_toml(
        global_config,
        f'\n[profiles."{logical_profile}"]\nhost = "codex"\ndefault_model = "public-fast"\n',
    )
    _write_private_text(
        henv.codex_home / "config.toml",
        'model_providers.public_default.name = "Public default"\n',
    )
    _write_private_text(
        henv.codex_home / f"{native_profile}.config.toml",
        'model_providers.public_default.env_key = "PROFILE_KEY"\n',
    )
    henv.env["PROFILE_KEY"] = "synthetic-profile-key"
    make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")

    loaded = load_config(repo, henv.env)
    resolution = resolve_effective(
        loaded, effective_cwd=str(repo), env=henv.env, cli_profile=logical_profile
    )
    assert resolution.model is not None
    model = replace(
        resolution.model,
        native={HostId.CODEX: CodexModelNativeCompat(native_profile=native_profile)},
    )
    readiness = CodexAdapter().effective_native_readiness_readonly(
        str(repo), henv.env, loaded, replace(resolution, model=model)
    )
    assert readiness.blockers == (() if valid else ("native_config_unverified",))
    assert readiness.native_env_vars == ((("PROFILE_KEY", True),) if valid else ())

    _append_toml(
        global_config, f'\n[models.public-fast.native.codex]\nnative_profile = "{native_profile}"\n'
    )
    if not valid:
        with pytest.raises(InvalidInputError, match="native_profile"):
            load_config(repo, henv.env)
    for command in ("check", "doctor"):
        result = _diagnose(henv, repo, command, "--profile", logical_profile)
        if valid:
            report = _report(result)
            assert report["profile"] == logical_profile
            assert report["blockers"] == []
            assert report["readiness"]["env_vars"] == [{"name": "PROFILE_KEY", "present": True}]
        else:
            _assert_exit(result, 2)


@pytest.mark.parametrize(
    "native_profile",
    [
        pytest.param("UPPER", id="uppercase"),
        pytest.param("_demo", id="leading-underscore"),
        pytest.param("a" * 65, id="65-characters"),
    ],
)
def test_codex_native_overlay_names_are_broader_than_sheba_model_bindings(
    hermetic_env: HermeticEnv, repo: Path, public_catalog: None, native_profile: str
) -> None:
    from sheba.config import load_config
    from sheba.hosts.codex import _active_native_defaults
    from sheba.types import CODEX_NATIVE_PROFILE_RE, InvalidInputError

    henv = hermetic_env
    _write_private_text(
        henv.codex_home / f"{native_profile}.config.toml", 'model = "overlay-model"\n'
    )
    # An explicit native --profile selects an overlay in the startup-config reader.
    (effective,), config_unverified = _active_native_defaults(
        str(henv.codex_home),
        str(repo),
        ({}, {"model": "base-model"}),
        native_profile,
        readiness_env=henv.env,
    )
    assert not config_unverified
    assert effective["model"] == "overlay-model"

    assert CODEX_NATIVE_PROFILE_RE.fullmatch(native_profile) is None
    _append_toml(
        henv.sheba_global_dir / "config.toml",
        f'\n[models.public-fast.native.codex]\nnative_profile = "{native_profile}"\n',
    )
    with pytest.raises(InvalidInputError, match="invalid Codex native_profile"):
        load_config(repo, henv.env)


@pytest.mark.parametrize(
    ("legacy_profile", "has_v2", "expected_blockers"),
    [
        pytest.param("demo", True, {"native_config_unverified"}, id="collision"),
        pytest.param(
            "demo", False, {"native_config_unverified", "native_default_denied"}, id="legacy-only"
        ),
        pytest.param("unrelated", True, set(), id="unrelated-legacy-table"),
    ],
)
def test_codex_diagnostics_verify_legacy_tables_for_selected_profile(
    hermetic_env: HermeticEnv,
    repo: Path,
    public_catalog: None,
    legacy_profile: str,
    has_v2: bool,
    expected_blockers: set[str],
) -> None:
    henv = hermetic_env
    _append_toml(
        henv.sheba_global_dir / "config.toml",
        '\n[models.public-fast.native.codex]\nnative_profile = "demo"\n',
    )
    if has_v2:
        _write_private_text(henv.codex_home / "demo.config.toml", 'approval_policy = "never"\n')
        legacy_selection = 'model = "gpt-5.4"\n'
    else:
        henv.write_host_toml(
            _CONFIG_V1
            + _CORP_PROVIDER
            + 'visibility = "granted-projects"\n'
            + _CORP_MODEL
            + 'visibility = "granted-projects"\n'
        )
        legacy_selection = 'model_provider = "corp"\nmodel = "corp-fast"\n'
    _write_private_text(
        henv.codex_home / "config.toml",
        '[model_providers.public_default]\nname = "Public default"\n'
        f"[profiles.{legacy_profile}]\n{legacy_selection}",
    )
    make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")

    for command in ("check", "doctor"):
        report = _report(
            _diagnose(henv, repo, command, "--host", "codex", "--model", "public-fast")
        )
        assert report["on_disk"]["config_observe_status"] == "passed"
        assert set(report["blockers"]) == expected_blockers


@pytest.mark.parametrize("profile_source", ["legacy-table", "profile-file"])
def test_codex_diagnostics_redact_legacy_profile_selector_and_authorize_defaults(
    hermetic_env: HermeticEnv, repo: Path, profile_source: str
) -> None:
    henv = hermetic_env
    henv.write_host_toml(
        _CONFIG_V1
        + _CORP_PROVIDER
        + 'visibility = "granted-projects"\n'
        + _CORP_MODEL
        + 'visibility = "granted-projects"\n'
    )
    native = henv.codex_home / "config.toml"
    selection = 'model_provider = "corp"\nmodel = "corp-fast"\n'
    if profile_source == "legacy-table":
        _write_private_text(
            native, 'profile = "secret-work"\n[profiles."secret-work"]\n' + selection
        )
    else:
        _write_private_text(native, 'profile = "work"\n')
        _write_private_text(henv.codex_home / "work.config.toml", selection)

    for scopes in ((), ("provider:corp",), ("provider:corp", "model:corp-fast")):
        if scopes:
            assert _report(_grant(henv, repo, *scopes))["scopes"] == sorted(scopes)
        before = _snapshot(henv.root)
        for command in ("check", "doctor"):
            result = run_sheba_subprocess(
                [command, "--host", "codex", "--json"], henv.env, cwd=repo
            )
            _assert_no_echo(result, "secret-work", '"work"', "work.config.toml")
            blockers = _report(result)["blockers"]
            assert "native_config_unverified" in blockers
            assert ("native_default_denied" in blockers) is (len(scopes) < 2)
        assert _snapshot(henv.root) == before


def test_codex_diagnostics_ignore_profile_selector_in_trusted_project(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    henv = hermetic_env
    henv.write_host_toml(_CONFIG_V1 + _CORP_PROVIDER + 'visibility = "granted-projects"\n')
    _write_private_text(
        henv.codex_home / "config.toml",
        f'[projects.{json.dumps(str(repo.resolve()))}]\ntrust_level = "trusted"\n',
    )
    _write_private_text(henv.codex_home / "work.config.toml", 'model_provider = "corp"\n')
    _write_private_text(
        repo / ".codex" / "config.toml", 'profile = "work"\nmodel = "worktree-model"\n'
    )
    make_fake_host_binary(
        henv.root / "bin",
        "codex",
        version_text="codex-cli 0.179.0",
        extra_stdout="native handoff\n",
    )

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, "--host", "codex"))
        assert report["on_disk"]["model"] == "worktree-model"
        assert "native_config_unverified" not in report["blockers"]
        assert "native_default_denied" not in report["blockers"]

    result = run_sheba_subprocess(["_launch", "--host", "codex", "--"], henv.env, cwd=repo)
    _assert_exit(result, 0)
    assert result.stdout == "native handoff\n"


@pytest.mark.parametrize(
    ("source", "policy_status", "blockers"),
    [
        ("user-config", "none", []),
        pytest.param(
            "home-requirements",
            "none",
            [],
            marks=pytest.mark.skipif(
                sys.platform == "win32", reason="Unix requirements precedence"
            ),
        ),
        ("system-requirements", "enforced", ["native_default_denied"]),
    ],
)
def test_codex_diagnostics_authorize_new_thread_model_from_requirements(
    hermetic_env: HermeticEnv,
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    source: str,
    policy_status: str,
    blockers: list[str],
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex

    henv = hermetic_env
    system = henv.root / "system-codex"
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system))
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
        _write_private_text(system / "requirements.toml", new_thread)
    elif source == "home-requirements":
        _write_private_text(henv.codex_home / "requirements.toml", new_thread)
    else:
        model += new_thread
    _write_private_text(henv.codex_home / "config.toml", model)
    make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")

    for command in ("check", "doctor"):
        with patch.dict(os.environ, henv.env, clear=True):
            assert main([command, "--host", "codex", "--cwd", str(repo), "--json"]) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["on_disk"]["model"] == "public-fast"
        assert report["blockers"] == blockers
        assert report["readiness"]["host_managed_policy"]["status"] == policy_status


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize(
    ("provider", "native_config"),
    [
        pytest.param(
            "openai", 'openai_base_url = "https://unapproved.example.invalid/v1"\n', id="openai"
        ),
        pytest.param(
            "corp",
            'model_provider = "corp"\n[model_providers.corp]\n'
            'base_url = "https://unapproved.example.invalid/v1"\n',
            id="custom-provider",
        ),
    ],
)
def test_diagnostics_verify_codex_native_endpoint_locks(
    hermetic_env: HermeticEnv, repo: Path, command: str, provider: str, native_config: str
) -> None:
    henv = hermetic_env
    henv.write_host_toml(
        _CONFIG_V1
        + _CORP_PROVIDER.replace("[providers.corp]", f"[providers.{provider}]")
        + 'visibility = "public"\n'
    )
    _write_private_text(henv.codex_home / "config.toml", native_config)

    report = _report(_diagnose(henv, repo, command, "--host", "codex"))

    assert "endpoint_lock_violation" in report["blockers"]


@pytest.mark.parametrize("filename", ["config.toml", "managed_config.toml"])
@pytest.mark.parametrize("gateway_oauth", [False, True], ids=["custom", "gateway-oauth"])
@pytest.mark.parametrize("catalog_allowed", [True, False], ids=["allowed", "outside-allowlist"])
def test_codex_diagnostics_lock_effective_custom_catalog_origin(
    hermetic_env: HermeticEnv,
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    filename: str,
    gateway_oauth: bool,
    catalog_allowed: bool,
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex

    henv = hermetic_env
    system = henv.root / "system-codex"
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system))
    origin = "https://api.example.invalid"
    other_origin = "https://other.example.invalid"
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.p]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"
base_url = "{origin}/v1"
allowed_origins = ["{origin}"]
"""
    )
    catalog_origin = origin if catalog_allowed else other_origin
    native = 'model_provider = "p"\n' + _GATEWAY_PROVIDER.replace(
        "https://fixture.example.invalid", origin
    )
    if filename == "managed_config.toml":
        lower_origin = other_origin if catalog_allowed else origin
        native += f'model_catalog_url = "{lower_origin}/catalog"\n'
        _write_private_text(
            system / filename,
            f'[model_providers.p]\nmodel_catalog_url = "{catalog_origin}/catalog"\n',
        )
    else:
        native += f'model_catalog_url = "{catalog_origin}/catalog"\n'
    if gateway_oauth:
        native += _GATEWAY_OAUTH.replace("https://fixture.example.invalid", origin)
        native += 'delivery = { kind = "header", name = "X-Catalog-Fixture" }\n'
    _write_private_text(henv.codex_home / "config.toml", native)
    make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")

    for command in ("check", "doctor"):
        with patch.dict(os.environ, henv.env, clear=True):
            assert main([command, "--host", "codex", "--cwd", str(repo), "--json"]) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["blockers"] == ([] if catalog_allowed else ["endpoint_lock_violation"])
        status = report["readiness"]["host_managed_policy"]["status"]
        assert status == ("enforced" if filename == "managed_config.toml" else "none")


@pytest.mark.parametrize("filename", ["config.toml", "managed_config.toml", "requirements.toml"])
@pytest.mark.parametrize(
    ("catalog_allowed", "suffix"),
    [
        pytest.param(True, "", id="allowed"),
        pytest.param(False, "", id="outside-allowlist"),
        pytest.param(True, "?channel=stable", id="query"),
        pytest.param(True, "#preview", id="fragment"),
        pytest.param(True, "?channel=stable#preview", id="query-and-fragment"),
    ],
)
def test_codex_diagnostics_verify_builtin_openai_catalog_origin(
    hermetic_env: HermeticEnv,
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    filename: str,
    catalog_allowed: bool,
    suffix: str,
) -> None:
    from sheba.cli import main
    from sheba.hosts import codex

    henv = hermetic_env
    system = henv.root / "system-codex"
    monkeypatch.setattr(codex, "_SYSTEM_POLICY_DIR", str(system))
    henv.env["OPENAI_API_KEY"] = "synthetic-openai-key"
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.openai]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "OPENAI_API_KEY"
visibility = "public"
allowed_origins = ["https://chatgpt.com"]
base_url = "https://chatgpt.com/backend-api/codex"
"""
    )
    config = 'openai_base_url = "https://chatgpt.com/backend-api/codex"\n'
    catalog_host = "chatgpt.com" if catalog_allowed else "chat.openai.com"
    catalog = (
        "[model_providers.openai]\n"
        f'model_catalog_url = "https://{catalog_host}/backend-api/codex/models{suffix}"\n'
    )
    if filename == "config.toml":
        config += catalog
    else:
        _write_private_text(system / filename, catalog)
    _write_private_text(henv.codex_home / "config.toml", config)

    for command in ("check", "doctor"):
        with patch.dict(os.environ, henv.env, clear=True):
            assert main([command, "--host", "codex", "--cwd", str(repo), "--json"]) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["readiness"]["env_vars"] == [{"name": "OPENAI_API_KEY", "present": True}]
        policy = report["readiness"]["host_managed_policy"]
        assert policy["status"] == ("none" if filename == "config.toml" else "enforced")
        assert "native_policy_unverified" not in report["blockers"]
        assert ("endpoint_lock_violation" in report["blockers"]) is not catalog_allowed


@pytest.mark.parametrize(
    ("url", "canonical"),
    [
        pytest.param(
            "https://[2001:0db8:0000:0000:0000:0000:0000:0001]:443/v1",
            "https://[2001:db8::1]",
            id="expanded-ipv6",
        ),
        pytest.param(
            "https://[::FFFF:c000:0280]", "https://[::ffff:c000:280]", id="mapped-ipv4-hex"
        ),
        pytest.param(
            "https://[::ffff:192.0.2.128]", "https://[::ffff:c000:280]", id="mapped-ipv4-dotted"
        ),
        pytest.param("https://[2001:0DB8::000A]", "https://[2001:db8::a]", id="uppercase-ipv6"),
        pytest.param("http://192.0.2.128:80/v1", "http://192.0.2.128", id="ipv4"),
        pytest.param("http://127.1", "http://127.0.0.1", id="abbreviated-ipv4"),
        pytest.param("http://2130706433", "http://127.0.0.1", id="decimal-ipv4"),
        pytest.param("http://0x7f.1", "http://127.0.0.1", id="hex-ipv4"),
        pytest.param("http://0177.0.0.1", "http://127.0.0.1", id="octal-ipv4"),
        pytest.param("http://127.0.0.1.", "http://127.0.0.1", id="ipv4-trailing-dot"),
        pytest.param("https://bücher.example", "https://xn--bcher-kva.example", id="unicode"),
        pytest.param(
            "https://BÜCHER.EXAMPLE", "https://xn--bcher-kva.example", id="uppercase-idna"
        ),
        pytest.param(_PERSIAN_ORIGIN, _PERSIAN_ASCII_ORIGIN, id="contextual-zwnj"),
    ],
)
def test_normalize_origin_matches_equivalent_hosts(url: str, canonical: str) -> None:
    from sheba.config import normalize_origin

    assert normalize_origin(url) == canonical
    assert normalize_origin(canonical, origin_only=True) == canonical


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.256",
        "http://1.2.3.4.5",
        "http://09.1.1.1",
        "https://xn--.example",
        "https://bü\u200dcher.example",
        *(pytest.param(origin, id=case) for case, origin in _INVALID_JOINER_ORIGINS),
    ],
)
def test_normalize_origin_rejects_uncanonicalizable_hosts(url: str) -> None:
    from sheba.config import normalize_origin
    from sheba.types import InvalidInputError

    with pytest.raises(InvalidInputError, match="invalid provider URL"):
        normalize_origin(url, origin_only=True)


@pytest.mark.parametrize(
    "origin", [pytest.param(origin, id=case) for case, origin in _INVALID_JOINER_ORIGINS]
)
def test_codex_check_rejects_declared_origin_with_invalid_joiner(
    hermetic_env: HermeticEnv, repo: Path, origin: str
) -> None:
    hermetic_env.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.fixture]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "{_CORP_URL}"
allowed_origins = ["{_CORP_ORIGIN}", "{origin}"]
visibility = "granted-projects"
"""
    )

    result = _diagnose(hermetic_env, repo, "check", "--host", "codex")

    _assert_exit(result, 2)
    assert json.loads(result.stderr)["error"]["message"] == "invalid provider URL or origin"


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize(
    ("origin", "equivalent", "distinct"),
    [
        pytest.param(
            "https://[2001:db8::1]",
            "https://[2001:0DB8:0000:0:0:0:0:0001]",
            "https://[2001:db8::2]",
            id="expanded-ipv6",
        ),
        pytest.param(
            "https://[::ffff:c000:280]",
            "https://[::ffff:192.0.2.128]",
            "https://[::ffff:192.0.2.129]",
            id="mapped-ipv6",
        ),
        pytest.param("http://127.0.0.1", "http://127.1", "http://127.0.0.2", id="ipv4"),
        pytest.param(
            "https://xn--bcher-kva.example",
            "https://BÜCHER.EXAMPLE",
            "https://bucher.example",
            id="idna",
        ),
    ],
)
def test_diagnostics_match_granted_codex_endpoint_origins(
    hermetic_env: HermeticEnv,
    repo: Path,
    command: str,
    origin: str,
    equivalent: str,
    distinct: str,
) -> None:
    henv = hermetic_env
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.ip-route]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "{origin}/v1"
allowed_origins = ["{origin}"]
visibility = "granted-projects"
"""
    )
    native = henv.codex_home / "config.toml"
    config = (
        'model_provider = "ip-route"\n\n[model_providers.ip-route]\n'
        'name = "Granted route"\nbase_url = "{endpoint}/v1"\n'
    )
    _write_private_text(native, config.format(endpoint=equivalent))
    make_fake_host_binary(henv.root / "bin", "codex", version_text="codex-cli 0.179.0")
    args = (command, "--host", "codex")

    denied = _report(_diagnose(henv, repo, *args))
    assert denied["blockers"] == ["native_default_denied"]

    _assert_exit(_grant(henv, repo, "provider:ip-route"), 0)
    for endpoint, blockers in ((equivalent, []), (distinct, ["endpoint_lock_violation"])):
        _write_private_text(native, config.format(endpoint=endpoint))
        before = _snapshot(henv.root)
        report = _report(run_sheba_subprocess([*args, "--json"], henv.env, cwd=repo))
        assert _snapshot(henv.root) == before
        assert report["blockers"] == blockers


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize(
    ("route_host", "native_url", "blocker"),
    [
        pytest.param("codex", _CORP_URL, "host_provider_mismatch", id="host-mismatch"),
        pytest.param(
            "pi", "https://unapproved.example.invalid/v1", "endpoint_lock_violation", id="endpoint"
        ),
    ],
)
def test_diagnostics_verify_pi_native_routes(
    hermetic_env: HermeticEnv,
    repo: Path,
    command: str,
    route_host: str,
    native_url: str,
    blocker: str,
) -> None:
    henv = hermetic_env
    henv.write_host_toml(
        _CONFIG_V1 + _CORP_PROVIDER + f'visibility = "public"\nhosts = ["{route_host}"]\n'
    )
    _write_private_text(
        henv.pi_agent_dir / "settings.json", '{"defaultProvider":"corp","defaultModel":"fixture"}'
    )
    _write_private_text(
        henv.pi_agent_dir / "models.json",
        json.dumps(
            {
                "providers": {
                    "corp": {
                        "baseUrl": native_url,
                        "api": "openai-completions",
                        "models": [{"id": "fixture"}],
                    }
                }
            }
        ),
    )

    report = _report(_diagnose(henv, repo, command, "--host", "pi"))

    assert blocker in report["blockers"]


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("allowed_last", [True, False], ids=["last-url-allowed", "last-url-denied"])
def test_diagnostics_use_last_pi_duplicate_base_url_for_endpoint_lock(
    hermetic_env: HermeticEnv, repo: Path, command: str, allowed_last: bool
) -> None:
    henv = hermetic_env
    henv.write_host_toml(_CONFIG_V1 + _CORP_PROVIDER + 'visibility = "public"\n')
    unexpected = "https://unexpected.example.invalid/v1"
    first, last = (unexpected, _CORP_URL) if allowed_last else (_CORP_URL, unexpected)
    _write_private_text(
        henv.pi_agent_dir / "models.json",
        '{"providers":{"corp":{'
        f'"baseUrl":"{first}","baseUrl":"{last}",'
        '"api":"openai-completions","models":[{"id":"fixture"}]}}}',
    )
    _write_private_text(
        henv.pi_agent_dir / "settings.json", '{"defaultProvider":"corp","defaultModel":"fixture"}'
    )

    report = _report(_diagnose(henv, repo, command, "--host", "pi"))

    assert "native_models_unverified" not in report["blockers"]
    assert ("endpoint_lock_violation" in report["blockers"]) is (not allowed_last)


_AZURE_ORIGIN = "https://my-azure.openai.azure.com"
_AZURE_ROGUE_URL = "https://rogue.example/openai/v1"


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize(
    ("base_url", "resource_name", "scrub_base_url", "violation"),
    [
        pytest.param(f"{_AZURE_ORIGIN}/openai/v1", "rogue", False, False, id="approved-base-url"),
        pytest.param(_AZURE_ROGUE_URL, "my-azure", False, True, id="rogue-base-url"),
        pytest.param(None, "my-azure", False, False, id="resource-name"),
        pytest.param(_AZURE_ROGUE_URL, "my-azure", True, False, id="scrubbed-base-url"),
    ],
)
def test_diagnostics_verify_pi_azure_endpoint_after_environment_scrubbing(
    hermetic_env: HermeticEnv,
    repo: Path,
    command: str,
    base_url: str | None,
    resource_name: str,
    scrub_base_url: bool,
    violation: bool,
) -> None:
    henv = hermetic_env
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
    _write_private_text(
        henv.pi_agent_dir / "settings.json",
        '{"defaultProvider":"azure","defaultModel":"gpt-6.2-sol"}',
    )

    report = _report(_diagnose(henv, repo, command, "--host", "pi"))

    assert report["readiness"]["env_vars"] == [{"name": "AZURE_OPENAI_API_KEY", "present": True}]
    assert ("endpoint_lock_violation" in report["blockers"]) is violation


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("override", ["base-url", "resource-name"])
@pytest.mark.parametrize(
    ("model", "violation"), [("fixture-completions", False), ("fixture-responses", False)]
)
def test_diagnostics_verify_pi_azure_endpoint_by_model_api(
    hermetic_env: HermeticEnv,
    repo: Path,
    command: str,
    override: str,
    model: str,
    violation: bool,
) -> None:
    henv = hermetic_env
    provider = "azure"
    henv.env["AZURE_OPENAI_API_KEY"] = "-".join(("synthetic", "azure", "key"))
    if override == "base-url":
        henv.env["AZURE_OPENAI_BASE_URL"] = f"{_AZURE_ORIGIN}/openai/v1"
    else:
        henv.env["AZURE_OPENAI_RESOURCE_NAME"] = "my-azure"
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
    _write_private_text(
        henv.pi_agent_dir / "models.json",
        json.dumps({"providers": {provider: {"models": models}}}),
    )
    _write_private_text(
        henv.pi_agent_dir / "settings.json",
        json.dumps({"enabledModels": [f"{provider}/{model}"]}),
    )

    report = _report(_diagnose(henv, repo, command, "--host", "pi"))

    assert report["readiness"]["env_vars"] == [{"name": "AZURE_OPENAI_API_KEY", "present": True}]
    assert "native_models_unverified" not in report["blockers"]
    assert ("endpoint_lock_violation" in report["blockers"]) is violation


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("radius_entry", [False, True], ids=["absent-entry", "empty-entry"])
def test_diagnostics_verify_pi_radius_endpoint_when_store_entry_is_absent(
    hermetic_env: HermeticEnv, repo: Path, command: str, radius_entry: bool
) -> None:
    henv = hermetic_env
    henv.env["OPENROUTER_API_KEY"] = "-".join(("synthetic", "openrouter", "key"))
    henv.env["RADIUS_API_KEY"] = "-".join(("synthetic", "radius", "key"))
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.radius]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://radius.pi.dev/v1"
allowed_origins = ["https://radius.pi.dev"]
visibility = "public"
"""
    )
    store = {"radius": {"models": []}} if radius_entry else {}
    _write_private_text(henv.pi_agent_dir / "models-store.json", json.dumps(store))

    report = _report(_diagnose(henv, repo, command, "--host", "pi"))

    assert "native_models_unverified" not in report["blockers"]
    assert ("endpoint_lock_violation" in report["blockers"]) is not radius_entry


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize(
    "store",
    [
        pytest.param(None, id="missing-store"),
        pytest.param({}, id="missing-radius-entry"),
        pytest.param({"radius": {"models": []}}, id="empty-radius-entry"),
    ],
)
def test_diagnostics_authorize_private_models_on_unknown_radius(
    hermetic_env: HermeticEnv, repo: Path, command: str, store: dict[str, object] | None
) -> None:
    henv = hermetic_env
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
    path = henv.pi_agent_dir / "models-store.json"
    if store is not None:
        _write_private_text(path, json.dumps(store))

    result = _diagnose(henv, repo, command, "--host", "pi")

    _assert_no_echo(result, "private-radius", str(path), henv.env["RADIUS_API_KEY"])
    blockers = _report(result)["blockers"]
    assert "native_models_unverified" not in blockers
    assert ("native_default_denied" in blockers) is (not store)


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize(
    ("content", "valid"),
    [
        pytest.param("", True, id="zero-byte"),
        pytest.param('{"openai":{"lastModified":0,"lastModified":1}}', True, id="duplicate-key"),
        pytest.param(
            '\ufeff{"openai":{"lastModified":"bad","lastModified":1}}', True, id="bom-object"
        ),
        pytest.param('{"openai":', False, id="malformed"),
        pytest.param(
            '{"openai":{"lastModified":0,"lastModified":"bad"}}', False, id="invalid-winning-entry"
        ),
    ],
)
def test_diagnostics_verify_pi_models_store_without_sheba_config(
    hermetic_env: HermeticEnv, repo: Path, command: str, content: str, valid: bool
) -> None:
    _write_private_text(hermetic_env.pi_agent_dir / "models-store.json", content)
    _install_pi_package(hermetic_env)

    report = _report(_diagnose(hermetic_env, repo, command, "--host", "pi"))

    assert report["declared"] is None
    assert report["blockers"] == ([] if valid else ["native_models_unverified"])


@pytest.mark.parametrize("npm", [True, False], ids=["npm", "standalone"])
def test_pi_check_and_multi_instance_sync_use_distribution_store_cutoff(
    hermetic_env: HermeticEnv,
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    npm: bool,
) -> None:
    from contextlib import nullcontext

    from sheba import shim_state
    from sheba.cli import main
    from sheba.config import load_config
    from sheba.hosts.pi import ADAPTER

    henv = hermetic_env
    henv.env["OPENAI_API_KEY"] = "synthetic-openai-key"
    if npm:
        _install_pi_package(henv)
    else:
        binary = henv.root / "bin" / "pi"
        binary.write_bytes(b"\x7fELF synthetic Pi")
        binary.chmod(0o700)
        monkeypatch.setattr(shim_state, "open_pi_standalone", lambda *a, **kw: nullcontext())

    secondary = henv.root / "secondary-pi"
    secondary.mkdir(mode=0o700)
    henv.write_host_toml(
        _CONFIG_V1
        + _PI_OPENAI_ROUTE
        + 'allowed_origins = ["https://api.openai.com"]\n'
        + f"""
[models.store-sol]
provider = "openai"
remote_id = "gpt-6.2-sol"
visibility = "public"
[hosts.pi.instances.secondary]
root_dir = {json.dumps(str(secondary))}
visibility = "public"
"""
    )
    _write_project(repo, 'default_model = "store-sol"\n')
    for root, base_url in (
        (henv.pi_agent_dir, "https://first.example/v1"),
        (secondary, "https://second.example/v1"),
    ):
        _write_private_text(
            root / "models-store.json",
            json.dumps(
                {
                    "openai": {
                        "lastModified": 1797026730888,
                        "models": [
                            {
                                "provider": "openai",
                                "id": "gpt-6.2-sol",
                                "baseUrl": base_url,
                                "api": "openai-responses",
                            }
                        ],
                    }
                }
            ),
        )

    with patch.dict(os.environ, henv.env, clear=True):
        status = main(["check", "--host", "pi", "--cwd", str(repo), "--json"])
    output = capsys.readouterr()
    assert status == 0, output.err
    assert ("endpoint_lock_violation" in json.loads(output.out)["blockers"]) is npm

    config = load_config(repo, henv.env)
    checked = ADAPTER.check_multi_instance_models(str(repo), henv.env, config)
    expected = "affected Pi model registries define conflicting provider endpoints" if npm else None
    assert checked.ok is not npm, checked.reason
    assert checked.reason == expected


def test_pi_multi_instance_models_check_tracks_zero_byte_store_digest(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    from sheba.config import load_config
    from sheba.hosts.pi import ADAPTER

    henv = hermetic_env
    secondary = henv.root / "secondary-pi"
    secondary.mkdir(mode=0o700)
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[hosts.pi.instances.secondary]
root_dir = {json.dumps(str(secondary))}
visibility = "public"
"""
    )
    store = henv.pi_agent_dir / "models-store.json"
    secondary_store = secondary / "models-store.json"
    _write_private_text(store, "")
    config = load_config(repo, henv.env)
    expected_digests = {str(store): hashlib.sha256(b"").hexdigest()}

    missing_secondary = ADAPTER.check_multi_instance_models(str(repo), henv.env, config)
    assert missing_secondary.ok, missing_secondary.reason
    assert missing_secondary.models_json_digests == expected_digests

    _write_private_text(secondary_store, "{}")
    different_bytes = ADAPTER.check_multi_instance_models(str(repo), henv.env, config)
    assert different_bytes.ok, different_bytes.reason
    assert different_bytes.models_json_digests == {
        **expected_digests,
        str(secondary_store): hashlib.sha256(b"{}").hexdigest(),
    }


@pytest.mark.parametrize(
    "binding",
    [
        pytest.param(_CORP_ROUTE + 'auth_kind = "api-key"\n', id="provider"),
        pytest.param("\n[mcp_env.corp_jira]\n", id="mcp-env"),
    ],
)
@pytest.mark.parametrize(
    "reserved", ["PATH", "CODEX_HOME", "T3_MCP_BEARER_TOKEN", "SHEBA_FOO", "XDG_CONFIG_HOME"]
)
def test_us2_rejects_reserved_env_bindings(
    hermetic_env: HermeticEnv, repo: Path, binding: str, reserved: str
) -> None:
    hermetic_env.write_host_toml(_CONFIG_V1 + binding + f'env_var = "{reserved}"\n')
    result = _check_config(hermetic_env, repo)
    _assert_exit(result, 2)


_HEX_SUFFIX_ENV_NAME = "APP_TOKEN_" + ("a1b2c3d4" * 5)


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize(
    "name",
    [
        pytest.param("_".join(("SK", "LIVE", "SYNTHETIC1234567890")), id="token-prefix"),
        pytest.param(_HEX_SUFFIX_ENV_NAME, id="hex-suffix"),
    ],
)
@pytest.mark.parametrize(
    "binding",
    [
        pytest.param(_CORP_ROUTE + 'auth_kind = "api-key"\n', id="provider"),
        pytest.param("\n[mcp_env.corp_jira]\n", id="mcp-env"),
    ],
)
def test_machine_env_binding_rejects_secret_shaped_variable_name(
    hermetic_env: HermeticEnv, repo: Path, binding: str, name: str, command: str
) -> None:
    hermetic_env.write_host_toml(binding + f'env_var = "{name}"\n')

    result = _diagnose(hermetic_env, repo, command, "--host", "pi")
    _assert_no_echo(result, name)
    _assert_exit(result, 2)
    assert json.loads(result.stderr)["error"]["code"] == "plaintext_secret"


@pytest.mark.parametrize("command", ["check", "doctor"])
def test_diagnostics_redact_secret_shaped_env_names_from_native_routes(
    hermetic_env: HermeticEnv, repo: Path, capsys: pytest.CaptureFixture[str], command: str
) -> None:
    from sheba.cli import main
    from sheba.hosts.base import NativeReadiness
    from sheba.hosts.pi import PiAdapter
    from sheba.types import ProviderRoute

    route = ProviderRoute(
        id="fixture",
        protocol="openai-compatible",
        auth_kind="api-key",
        env_var=_HEX_SUFFIX_ENV_NAME,
        base_url=_CORP_URL,
    )
    args = [command, "--host", "pi", "--cwd", str(repo)]
    # Inject a route after config validation to exercise output redaction directly.
    with (
        patch.dict(os.environ, hermetic_env.env, clear=True),
        patch.object(
            PiAdapter, "effective_native_readiness_readonly", return_value=NativeReadiness((route,))
        ),
    ):
        assert main([*args, "--json"]) == 0
        output = capsys.readouterr()
        assert _HEX_SUFFIX_ENV_NAME not in output.out + output.err
        report = json.loads(output.out)
        assert report["readiness"]["env_vars"] == [{"name": "<redacted>", "present": False}]
        assert "missing_env_var:<redacted>" in report["blockers"]

        assert main(args) == 0
        output = capsys.readouterr()
        assert _HEX_SUFFIX_ENV_NAME not in output.out + output.err
        assert "Environment variable <redacted> is missing." in output.out
        assert "Blocker missing_env_var:<redacted>" in output.out


@pytest.mark.parametrize("reserved", [False, True], ids=["dedicated-public-root", "reserved-id"])
def test_us2_codex_public_instance_has_a_dedicated_table(
    hermetic_env: HermeticEnv, repo: Path, public_catalog: None, reserved: bool
) -> None:
    from sheba.config import load_config
    from sheba.types import HostId, Visibility

    henv = hermetic_env
    path = json.dumps(str(henv.codex_public_home))
    instance = (
        f"\n[hosts.codex.instances.public]\nroot_dir = {path}\n"
        if reserved
        else f"\n[hosts.codex.public]\ncodex_home = {path}\n"
    )
    henv.write_host_toml(
        _CONFIG_V1
        + instance
        + """
[profiles.codex-public]
host = "codex"
instance_id = "public"
default_model = "public-fast"
"""
    )
    result = _check_config(henv, repo, "--host", "codex", "--profile", "codex-public")
    if reserved:
        _assert_exit(result, 2)
    else:
        declared = _declared(result, "public_default", "public-fast")
        _assert_provenance(declared, "instance", "public", "profile")
        loaded = load_config(repo, henv.env)
        assert loaded is not None
        public_instance = loaded.instances[HostId.CODEX, "public"]
        assert public_instance.root_dir == str(henv.codex_public_home.resolve())
        assert public_instance.visibility is Visibility.PUBLIC


@pytest.mark.parametrize("operation", ["samefile", "realpath"])
def test_check_propagates_codex_root_identity_eio(
    hermetic_env: HermeticEnv, repo: Path, capsys: pytest.CaptureFixture[str], operation: str
) -> None:
    from sheba import config
    from sheba.cli import main
    from sheba.types import ExitCode

    henv = hermetic_env
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[hosts.codex]
codex_home = {json.dumps(str(henv.codex_home))}

[hosts.codex.public]
codex_home = {json.dumps(str(henv.codex_public_home))}
"""
    )
    args = ("check", "--host", "codex", "--cwd", str(repo))
    _assert_exit(_diagnose(henv, repo, *args), 0)

    same_codex_root = config._same_codex_root

    def same_codex_root_with_fault(public_home: str, private_home: str) -> bool:
        fault = (
            _inject_file_eio("realpath", henv.codex_public_home)
            if operation == "realpath"
            else patch.object(
                os.path, "samefile", side_effect=OSError(errno.EIO, "injected samefile failure")
            )
        )
        with fault:
            return same_codex_root(public_home, private_home)

    with (
        patch.dict(os.environ, henv.env, clear=True),
        patch.object(config, "_same_codex_root", same_codex_root_with_fault),
    ):
        status = main([*args, "--json"])
    output = capsys.readouterr()
    assert status == ExitCode.IO_OR_CORRUPT_STATE, output
    assert not output.out


def test_us2_host_toml_parse_error_reports_only_redacted_coordinates(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    secret = "-".join(("sk", "synthetic", "parse", "1234567890"))
    secret_line = f'api_key = "{secret}"'
    url_prefix = f'base_url = "{_CORP_URL}" '
    invalid_line = url_prefix + "["
    hermetic_env.write_host_toml(_CONFIG_V1 + f"[providers.corp]\n{secret_line}\n{invalid_line}\n")

    result = _check_config(hermetic_env, repo)
    _assert_exit(result, 2)
    coords = f"local.line.4.column.{len(url_prefix) + 1}"
    assert coords in result.stdout + result.stderr
    _assert_no_echo(result, secret, secret_line, _CORP_ORIGIN, _CORP_URL, invalid_line)


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
def test_diagnostics_report_invalid_host_toml_utf8_coordinates(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str
) -> None:
    host_toml = hermetic_env.write_host_toml(_CONFIG_V1)
    host_toml.write_bytes(b'schema_version=1\n[hosts.pi]\nbinary="/opt/\xffpi"\n')

    result = _diagnose(hermetic_env, repo, diagnostic)
    _assert_exit(result, 2)
    error = json.loads(result.stderr)["error"]
    assert error["code"] == "toml_parse_error"
    assert error["message"] == "local.line.3.column.14"
    _assert_no_echo(result, "schema_version=1", "[hosts.pi]", 'binary="', "/opt/")


@pytest.mark.parametrize("revoke", [False, True], ids=["grant", "revoke"])
@pytest.mark.parametrize(
    ("override", "target"),
    [
        pytest.param("SHEBA_GLOBAL_CONFIG", "absent.toml", id="absent-file"),
        pytest.param("SHEBA_GLOBAL_CONFIG", "catalog", id="directory-as-file"),
        pytest.param("SHEBA_GLOBAL_DIR", "catalog/config.toml", id="file-as-directory"),
        pytest.param(None, "missing-global", id="missing-machine-directory"),
    ],
)
def test_broken_explicit_global_paths_fail_without_writes(
    hermetic_env: HermeticEnv,
    repo: Path,
    public_catalog: None,
    override: str | None,
    target: str,
    revoke: bool,
) -> None:
    henv = hermetic_env
    catalog_dir = henv.root / "catalog"
    catalog_toml = catalog_dir / "config.toml"
    _write_private_text(catalog_toml, _CONFIG_V1)
    host_config = _CONFIG_V1
    if override is None:
        host_config += f"\n[global]\ndir = {json.dumps(str(catalog_dir))}\n"
    else:
        henv.env[override] = str(catalog_toml if override == "SHEBA_GLOBAL_CONFIG" else catalog_dir)
    host_toml = henv.write_host_toml(host_config)

    if revoke:
        _assert_exit(_check_config(henv, repo), 0)
        clone_id = _granted_clone(_grant(henv, repo), repo)
    else:
        assert not _clone_id_file(repo).exists()
        assert not (henv.sheba_state_dir / "state.lock").exists()

    invalid_path = henv.root / target
    valid_config = host_toml.read_text(encoding="utf-8")
    if override is None:
        broken_config = valid_config.replace(
            json.dumps(str(catalog_dir)), json.dumps(str(invalid_path)), 1
        )
        host_toml.write_text(broken_config, encoding="utf-8")
        broken = henv
    else:
        broken = replace(henv, env=henv.env | {override: str(invalid_path)})

    before = _snapshot(henv.root)
    _assert_exit(_check_config(broken, repo), 2)
    _assert_exit(_grant(broken, repo, revoke=revoke), 2)
    assert _snapshot(henv.root) == before

    if revoke:
        if override is None:
            host_toml.write_text(valid_config, encoding="utf-8")
        revoked = _report(_grant(henv, repo, revoke=True))
        assert (revoked["status"], revoked["clone_id"]) == ("revoked", clone_id)
        assert clone_id not in _load_host_toml(host_toml).get("grants", {})


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX flock")
@pytest.mark.parametrize("revoke", [False, True], ids=["grant", "revoke"])
def test_grant_validates_machine_global_dir_before_state_lock(
    hermetic_env: HermeticEnv, repo: Path, revoke: bool
) -> None:
    import fcntl

    henv = hermetic_env
    host_toml = henv.write_host_toml(_CONFIG_V1)
    _granted_clone(_grant(henv, repo), repo)
    valid_host = host_toml.read_bytes()
    state_lock = henv.sheba_state_dir / "state.lock"
    assert {"SHEBA_GLOBAL_CONFIG", "SHEBA_GLOBAL_DIR"}.isdisjoint(henv.env)
    _append_toml(host_toml, '\n[global]\ndir = "missing-global"\n')

    with state_lock.open("r+b") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        before = _snapshot(henv.root)
        invalid = _grant(henv, repo, revoke=revoke)
        _assert_exit(invalid, 2)
        assert json.loads(invalid.stderr)["error"]["message"] == (
            "explicit configuration path is missing"
        )
        assert _snapshot(henv.root) == before

        host_toml.write_bytes(valid_host)
        before = _snapshot(henv.root)
        denied = _grant(henv, repo, revoke=revoke)
        _assert_exit(denied, 4)
        assert json.loads(denied.stderr)["error"]["code"] == "lock_busy"
        assert _snapshot(henv.root) == before


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX flock")
def test_grant_validates_host_config_filename_before_state_lock(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    import fcntl

    henv = hermetic_env
    machine_toml = henv.sheba_config_dir / "machine.toml"
    _write_private_text(machine_toml, _CONFIG_V1)
    henv.env["SHEBA_HOST_CONFIG"] = str(machine_toml)
    state_lock = henv.sheba_state_dir / "state.lock"

    before = _snapshot(henv.root)
    result = _grant(henv, repo)
    _assert_exit(result, 2)
    assert json.loads(result.stderr)["error"]["code"] == "invalid_host_config_path"
    assert not state_lock.exists()
    assert _snapshot(henv.root) == before

    _write_private_text(state_lock, "")
    with state_lock.open("r+b") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        before = _snapshot(henv.root)
        for revoke in (False, True):
            result = _grant(henv, repo, revoke=revoke)
            _assert_exit(result, 2)
            assert json.loads(result.stderr)["error"]["code"] == "invalid_host_config_path"
            assert _snapshot(henv.root) == before


@pytest.mark.parametrize(
    "missing_provider", [False, True], ids=["valid-host", "missing-host-provider"]
)
def test_default_global_schema_errors_prevent_grant_writes(
    hermetic_env: HermeticEnv, repo: Path, missing_provider: bool
) -> None:
    henv = hermetic_env
    model = '\n[models.a]\nremote_id = "r1"\n' if missing_provider else ""
    henv.write_host_toml(_CONFIG_V1 + model)
    henv.write_global_config(
        _CONFIG_V1
        + """
[models.demo]
provider = "demo"
remote_id = "r2"

[models.demo.native.pi]
unlisted_option = true
"""
    )

    before = _snapshot(henv.root)
    assert _clone_id_file(repo) not in before
    assert henv.sheba_state_dir / "state.lock" not in before
    for args in (("check",), ("grant",), ("grant", "--revoke")):
        result = run_sheba_subprocess([*args, "--json"], henv.env, cwd=repo)
        _assert_exit(result, 2)
        assert json.loads(result.stderr)["error"]["message"] == (
            "unknown key in Pi native compatibility"
        )
        assert _snapshot(henv.root) == before


@pytest.mark.parametrize("override_default", [False, True], ids=["absent", "overridden"])
def test_grant_accepts_absent_or_overridden_default_global_config(
    hermetic_env: HermeticEnv, repo: Path, override_default: bool
) -> None:
    henv = hermetic_env
    host_config = _CONFIG_V1
    if override_default:
        henv.write_global_config(_CONFIG_V1 + "unlisted_option = true\n")
        active_catalog = henv.root / "active-global"
        _write_private_text(active_catalog / "config.toml", _CONFIG_V1)
        host_config += f"\n[global]\ndir = {json.dumps(str(active_catalog))}\n"
    host_toml = henv.write_host_toml(host_config)

    clone_id = _granted_clone(_grant(henv, repo), repo)
    assert clone_id in _load_host_toml(host_toml)["grants"]
    revoked = _report(_grant(henv, repo, revoke=True))
    assert (revoked["status"], revoked["clone_id"]) == ("revoked", clone_id)
    assert clone_id not in _load_host_toml(host_toml).get("grants", {})


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX locale handling")
@pytest.mark.parametrize("locale_env", _LOCALE_ENVS)
@pytest.mark.parametrize(
    "suffix", [pytest.param("/", id="slash"), pytest.param("/.", id="slash-dot")]
)
def test_explicit_config_file_overrides_reject_directory_suffixes(
    hermetic_env: HermeticEnv, repo: Path, locale_env: dict[str, str], suffix: str
) -> None:
    henv = hermetic_env
    host_toml = henv.write_host_toml(_CONFIG_V1)
    global_toml = henv.write_global_config(_CONFIG_V1)
    henv.env.update(
        locale_env, SHEBA_HOST_CONFIG=str(host_toml), SHEBA_GLOBAL_CONFIG=str(global_toml)
    )
    _assert_exit(_check_config(henv, repo), 0)

    before = _snapshot(henv.root)
    with patch.dict(henv.env, SHEBA_HOST_CONFIG=f"{host_toml}{suffix}"):
        _assert_exit(_check_config(henv, repo), 2)
        _assert_exit(_grant(henv, repo), 2)
    assert _snapshot(henv.root) == before

    with patch.dict(henv.env, SHEBA_GLOBAL_CONFIG=f"{global_toml}{suffix}"):
        _assert_exit(_check_config(henv, repo), 2)
        _assert_exit(_grant(henv, repo), 2)
    assert _snapshot(henv.root) == before

    _granted_clone(_grant(henv, repo), repo)
    granted = _snapshot(henv.root)
    with patch.dict(henv.env, SHEBA_GLOBAL_CONFIG=f"{global_toml}{suffix}"):
        _assert_exit(_grant(henv, repo, revoke=True), 2)
    assert _snapshot(henv.root) == granted
    assert _report(_grant(henv, repo, revoke=True))["status"] == "revoked"


def test_check_propagates_project_discovery_realpath_eio_outside_git(
    hermetic_env: HermeticEnv, repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from sheba import config
    from sheba.cli import main
    from sheba.types import ExitCode

    henv = hermetic_env
    outside_git = repo.parent.resolve()
    args = ("check", "--host", "pi", "--cwd", str(outside_git))
    _assert_exit(_diagnose(henv, outside_git, *args), 0)
    load_config = config.load_config

    def load_config_with_fault(cwd, env, *, worktree_root, **options):
        assert worktree_root is None
        with _inject_file_eio("realpath", outside_git):
            return load_config(cwd, env, worktree_root=worktree_root, **options)

    with (
        patch.dict(os.environ, henv.env, clear=True),
        patch.object(config, "load_config", load_config_with_fault),
    ):
        status = main([*args, "--json"])
    output = capsys.readouterr()
    assert status == ExitCode.IO_OR_CORRUPT_STATE, output
    assert not output.out


@pytest.mark.parametrize("explicit", [False, True], ids=["default", "explicit"])
@pytest.mark.parametrize("layer", ["host", "global"])
def test_check_propagates_config_read_eio(
    hermetic_env: HermeticEnv,
    repo: Path,
    capsys: pytest.CaptureFixture[str],
    explicit: bool,
    layer: str,
) -> None:
    from sheba.cli import main
    from sheba.types import ExitCode

    henv = hermetic_env
    paths = {
        "host": henv.write_host_toml(_CONFIG_V1),
        "global": henv.write_global_config(_CONFIG_V1),
    }
    config = paths[layer]
    env_var = f"SHEBA_{layer.upper()}_CONFIG"
    if explicit:
        henv.env[env_var] = str(config)

    args = ("check", "--host", "pi")
    _assert_exit(_diagnose(henv, repo, *args), 0)

    before = _snapshot(henv.root)
    with patch.dict(os.environ, henv.env, clear=True), _inject_file_eio("read", config):
        status = main([*args, "--cwd", str(repo), "--json"])
    output = capsys.readouterr()
    assert status == ExitCode.IO_OR_CORRUPT_STATE, output
    assert not output.out
    assert _snapshot(henv.root) == before

    if explicit:
        henv.env[env_var] = str(config.with_name("missing.toml"))
        _assert_exit(_diagnose(henv, repo, *args), 2)


@pytest.mark.parametrize("privilege", ["providers", "grants", "api_key", "env_var", "base_url"])
def test_us2_project_toml_cannot_declare_machine_privileges(
    hermetic_env: HermeticEnv, repo: Path, public_catalog: None, privilege: str
) -> None:
    secret = "-".join(("sk", "synthetic", "project", "1234567890"))
    common_dir = (repo / ".git").resolve()
    info = common_dir.stat()
    declarations = {
        "providers": '\n[providers.evil]\nprotocol = "openai-compatible"\nauth_kind = "none"\n',
        "grants": f"""
[grants."{_ORPHAN_CLONE_ID}"]
common_dir_realpath = {json.dumps(str(common_dir))}
common_dir_dev = {info.st_dev}
common_dir_ino = {info.st_ino}
granted_at = "2000-01-01T00:00:00Z"
scopes = ["*"]
""",
        "api_key": f'\n[hosts.pi]\napi_key = "{secret}"\n',
        "env_var": '\n[hosts.pi]\nenv_var = "CORP_API_KEY"\n',
        "base_url": f'\n[hosts.pi]\nbase_url = "{_CORP_URL}"\n',
    }
    _write_project(repo, declarations[privilege])

    result = _check_config(hermetic_env, repo)
    _assert_exit(result, 2)
    _assert_no_echo(result, secret, _CORP_URL)


@pytest.mark.parametrize(
    "same_layer", [True, False], ids=["same-layer-conflict", "later-layer-wins"]
)
def test_us2_plugin_enable_disable_precedence(
    hermetic_env: HermeticEnv, repo: Path, public_catalog: None, same_layer: bool
) -> None:
    hermetic_env.write_host_toml(
        _CONFIG_V1
        + """
[plugins.corp-pi-ext]
host = "pi"
native_ref = "ext:corp-pi-ext"
visibility = "public"

[profiles.without-extension]
host = "pi"
"""
        + _PLUGIN_DISABLE
    )
    project = "\n[hosts.pi]\n" + _PLUGIN_ENABLE
    if same_layer:
        _write_project(repo, project + _PLUGIN_DISABLE)
        _assert_exit(_check_config(hermetic_env, repo), 2)
    else:
        _write_project(repo, project + 'profile = "without-extension"\n')
        result = _check_config(hermetic_env, repo)
        declared = _declared(result, "public_default", "public-fast")
        assert "corp-pi-ext" not in declared["plugins_enabled"]
        assert "corp-pi-ext" in declared["plugins_disabled"]
        _assert_provenance(declared, "plugin:corp-pi-ext", False, "profile")


@pytest.mark.parametrize("violation", ["wrong-origin", "basic-auth"])
def test_us2_rejects_unsafe_provider_endpoint(
    hermetic_env: HermeticEnv, repo: Path, violation: str
) -> None:
    password = "syntheticpass"
    url = "https://corp-gateway.example.invalid:8443/internal/v1"
    if violation == "basic-auth":
        url = (
            "https://"
            + ":".join(("fixture-user", password))
            + "@"
            + _CORP_URL.removeprefix("https://")
        )
    hermetic_env.write_host_toml(_CONFIG_V1 + _CORP_PROVIDER.replace(_CORP_URL, url))

    result = _check_config(hermetic_env, repo)
    _assert_exit(result, 2)
    _assert_no_echo(result, url, password)


def test_us2_rejects_plaintext_api_key_in_host_toml(hermetic_env: HermeticEnv, repo: Path) -> None:
    secret = "-".join(("sk", "synthetic", "secret", "1234567890"))
    hermetic_env.write_host_toml(
        _CONFIG_V1 + _CORP_ROUTE + f'auth_kind = "api-key"\napi_key = "{secret}"\n'
    )

    result = _check_config(hermetic_env, repo)
    _assert_exit(result, 2)
    _assert_no_echo(result, secret)


@pytest.mark.parametrize(
    ("file_mode", "dir_mode"),
    [
        pytest.param(0o644, 0o700, id="file"),
        pytest.param(0o600, 0o755, id="directory"),
    ],
)
def test_us2_rejects_insecure_host_toml_or_directory_permissions(
    hermetic_env: HermeticEnv, repo: Path, file_mode: int, dir_mode: int
) -> None:
    hermetic_env.write_host_toml(_CONFIG_V1, mode=file_mode, dir_mode=dir_mode)
    _assert_exit(_check_config(hermetic_env, repo), 2)


@pytest.mark.parametrize(
    ("layer", "declaration"),
    [
        pytest.param("project", 'default_model = "nonexistent"\n', id="model"),
        pytest.param("project", 'default_profile = "nonexistent"\n', id="profile"),
        pytest.param("machine", 'template = "fast"\nprovider = "nonexistent"\n', id="provider"),
        pytest.param("machine", 'template = "fast"\n', id="missing-provider-field"),
        pytest.param(
            "machine", 'template = "nonexistent"\nprovider = "public_default"\n', id="template"
        ),
    ],
)
def test_us2_rejects_missing_logical_bindings(
    hermetic_env: HermeticEnv, repo: Path, public_catalog: None, layer: str, declaration: str
) -> None:
    if layer == "project":
        _write_project(repo, declaration)
    else:
        hermetic_env.write_host_toml(_CONFIG_V1 + "\n[models.corp-fast]\n" + declaration)
        _write_project(repo, 'default_model = "corp-fast"\n')

    _assert_exit(_check_config(hermetic_env, repo), 3)


@pytest.mark.parametrize(
    ("native_options", "exit_code", "message"),
    [
        pytest.param("", 3, "model requires a provider binding", id="missing-provider"),
        pytest.param(
            "\n[models.incomplete.native.pi]\nunlisted_option = true\n",
            2,
            "unknown key in Pi native compatibility",
            id="unknown-native-key",
        ),
    ],
)
def test_incomplete_default_global_model_prevents_grant_writes(
    hermetic_env: HermeticEnv, repo: Path, native_options: str, exit_code: int, message: str
) -> None:
    henv = hermetic_env
    henv.write_host_toml(_CONFIG_V1)
    henv.write_global_config(
        _CONFIG_V1 + '\n[models.incomplete]\nremote_id = "demo"\n' + native_options
    )

    before = _snapshot(henv.root)
    assert _clone_id_file(repo) not in before
    assert henv.sheba_state_dir / "state.lock" not in before
    for args in (("check",), ("grant",), ("grant", "--revoke")):
        result = run_sheba_subprocess([*args, "--json"], henv.env, cwd=repo)
        _assert_exit(result, exit_code)
        assert json.loads(result.stderr)["error"]["message"] == message
        assert _snapshot(henv.root) == before


@pytest.mark.parametrize("existing_host", [False, True], ids=["absent-host", "existing-host"])
def test_dangling_global_model_provider_prevents_grant_writes(
    hermetic_env: HermeticEnv, repo: Path, existing_host: bool
) -> None:
    henv = hermetic_env
    if existing_host:
        henv.write_host_toml(_CONFIG_V1)
    henv.write_global_config(
        _CONFIG_V1 + '\n[models.incomplete]\nremote_id = "demo"\nprovider = "absent"\n'
    )

    before = _snapshot(henv.root)
    assert _clone_id_file(repo) not in before
    assert henv.sheba_state_dir / "state.lock" not in before
    for args in (("check",), ("grant",), ("grant", "--revoke")):
        result = run_sheba_subprocess([*args, "--json"], henv.env, cwd=repo)
        _assert_exit(result, 3)
        assert json.loads(result.stderr)["error"]["message"] == "missing provider binding"
        assert _snapshot(henv.root) == before

    henv.write_host_toml(
        _CONFIG_V1 + '\n[providers.absent]\nprotocol = "openai-compatible"\nauth_kind = "none"\n'
    )
    _assert_exit(_check_config(henv, repo), 0)
    clone_id = _granted_clone(_grant(henv, repo), repo)
    revoked = _report(_grant(henv, repo, revoke=True))
    assert (revoked["status"], revoked["clone_id"]) == ("revoked", clone_id)


def test_global_model_without_provider_still_rejects_unknown_native_keys(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    henv = hermetic_env
    henv.write_host_toml(_CONFIG_V1)
    catalog = henv.root / "catalog.toml"
    henv.env["SHEBA_GLOBAL_CONFIG"] = str(catalog)
    model = _CONFIG_V1 + '\n[models.demo]\nremote_id = "demo"\n\n[models.demo.native.pi]\n'
    _write_private_text(catalog, model + "unlisted_option = true\n")

    before = _snapshot(henv.root)
    assert _clone_id_file(repo) not in before
    assert henv.sheba_state_dir / "state.lock" not in before
    for args in (("check",), ("grant",), ("grant", "--revoke")):
        result = run_sheba_subprocess([*args, "--json"], henv.env, cwd=repo)
        _assert_exit(result, 2)
        assert json.loads(result.stderr)["error"]["message"] == (
            "unknown key in Pi native compatibility"
        )
        assert _snapshot(henv.root) == before

    _write_private_text(catalog, model + 'disabled_thinking_levels = ["low"]\n')
    result = _check_config(henv, repo)
    _assert_exit(result, 3)
    assert json.loads(result.stderr)["error"]["message"] == "model requires a provider binding"


@pytest.mark.parametrize("reverse", [False, True], ids=["a-before-b", "b-before-a"])
def test_profile_shim_name_collision_precedes_missing_binding_in_either_order(
    hermetic_env: HermeticEnv, repo: Path, reverse: bool
) -> None:
    henv = hermetic_env
    profile_a = '\n[profiles.a]\nhost = "pi"\nshim_name = "pick"\ndefault_model = "missing"\n'
    profile_b = '\n[profiles.b]\nhost = "codex"\nshim_name = "pick"\n'
    profiles = profile_b + profile_a if reverse else profile_a + profile_b
    henv.write_global_config(_CONFIG_V1 + profiles)

    before = _snapshot(henv.root)
    for args in (("export-bin",), ("export-bin", "--dry-run"), ("check",), ("doctor",)):
        result = run_sheba_subprocess([*args, "--json"], henv.env, cwd=repo)
        _assert_exit(result, 2)
        assert json.loads(result.stderr)["error"]["message"] == "profile shim_name collision"
        assert _snapshot(henv.root) == before


@pytest.mark.parametrize("layer", ["host", "global"])
@pytest.mark.parametrize("reverse", [False, True], ids=["a-before-b", "b-before-a"])
def test_diagnostics_prioritize_model_schema_errors_in_either_order(
    hermetic_env: HermeticEnv, repo: Path, layer: str, reverse: bool
) -> None:
    henv = hermetic_env
    write_catalog = henv.write_host_toml if layer == "host" else henv.write_global_config
    provider = (
        _CONFIG_V1
        + """
[providers.demo]
protocol = "openai-compatible"
auth_kind = "none"
"""
    )
    model_a = '\n[models.a]\nremote_id = "r1"\n'
    model_b = '\n[models.b]\nprovider = "demo"\nremote_id = "r2"\n\n[models.b.native.pi]\n'

    for extra, status, message in (
        ("unlisted_option = true\n", 2, "unknown key in Pi native compatibility"),
        ("", 3, "model requires a provider binding"),
    ):
        models = (model_b + extra, model_a) if reverse else (model_a, model_b + extra)
        write_catalog(provider + "".join(models))
        for diagnostic in ("check", "doctor"):
            result = _diagnose(henv, repo, diagnostic)
            _assert_exit(result, status)
            assert json.loads(result.stderr)["error"]["message"] == message


@pytest.mark.parametrize("placement", ["host", "global", "host-and-global"])
def test_diagnostics_prioritize_plugin_schema_errors_over_missing_provider(
    hermetic_env: HermeticEnv, repo: Path, placement: str
) -> None:
    henv = hermetic_env
    write_catalog = henv.write_host_toml if placement == "host" else henv.write_global_config
    model = '\n[models.a]\nremote_id = "r1"\n'
    plugin = '\n[plugins.demo]\nhost = "pi"\nnative_ref = "ext:demo"\n'
    if placement == "host-and-global":
        henv.write_host_toml(_CONFIG_V1 + model)
        model = ""

    for extra, status, message in (
        ("unlisted_option = true\n", 2, "unknown key in plugins"),
        ("", 3, "model requires a provider binding"),
    ):
        write_catalog(_CONFIG_V1 + model + plugin + extra)
        for diagnostic in ("check", "doctor"):
            result = _diagnose(henv, repo, diagnostic)
            _assert_exit(result, status)
            assert json.loads(result.stderr)["error"]["message"] == message


@pytest.mark.parametrize("source", ["project", "profile"])
def test_pi_selection_rejects_codex_plugin_reference(
    hermetic_env: HermeticEnv, repo: Path, source: str
) -> None:
    catalog = '\n[plugins.codex-plugin]\nhost = "codex"\nnative_ref = "tools@fixture"\n'
    selection = 'plugins_enable = ["codex-plugin"]\n'
    args = ("--host", "pi")
    if source == "project":
        _write_project(repo, "[hosts.pi]\n" + selection)
    else:
        catalog += '\n[profiles.cross-host]\nhost = "pi"\n' + selection
        args += ("--profile", "cross-host")
    hermetic_env.write_host_toml(catalog)

    result = _check_config(hermetic_env, repo, *args)
    _assert_exit(result, 3)
    assert json.loads(result.stderr)["error"]["code"] == "host_plugin_mismatch"


def test_us2_missing_required_provider_env_is_reported_and_rejected(
    hermetic_env: HermeticEnv, repo: Path, public_catalog: None
) -> None:
    from sheba.config import load_config
    from sheba.policy import resolve_effective
    from sheba.types import MissingBindingError

    henv = hermetic_env
    henv.write_host_toml(
        _CONFIG_V1
        + _CORP_ROUTE
        + 'auth_kind = "api-key"\nenv_var = "CORP_API_KEY"\nvisibility = "public"\n'
        + _CORP_MODEL
        + 'visibility = "public"\n'
    )
    _write_project(repo, 'default_model = "corp-fast"\n')
    assert "CORP_API_KEY" not in henv.env
    result = _check_config(henv, repo)
    assert result.returncode in (0, 3), result.stdout + result.stderr
    env_vars = json.loads(result.stdout)["readiness"]["env_vars"]
    assert {"name": "CORP_API_KEY", "present": False} in env_vars

    with pytest.raises(MissingBindingError) as denied:
        resolve_effective(
            load_config(repo, henv.env),
            effective_cwd=str(repo),
            env=henv.env,
            enforce_required_env_vars=True,
        )
    assert denied.value.exit_code == 3

    value = "-".join(("sk", "synthetic", "route", "1234567890"))
    henv.env["CORP_API_KEY"] = value
    admitted = _check_config(henv, repo)
    _declared(admitted, "corp", "corp-fast")
    assert {"name": "CORP_API_KEY", "present": True} in _report(admitted)["readiness"]["env_vars"]
    _assert_no_echo(admitted, value, _CORP_URL)


def test_check_reports_readiness_blockers_and_executable_next_action(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    henv = hermetic_env
    subdir = repo / "directory with spaces"
    subdir.mkdir()
    (henv.root / "bin" / "sheba").symlink_to(Path(sys.executable).with_name("sheba"))
    henv.write_host_toml(
        """[defaults]
host = "pi"
model = "corp-fast"

[providers.corp]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "CORP_API_KEY"
visibility = "public"
"""
        + _CORP_MODEL
        + 'visibility = "public"\n'
    )
    _assert_exit(run_sheba_subprocess(["export-bin"], henv.env, cwd=repo), 0)
    args = ("--host", "codex", "--cwd", str(subdir), "--evidence", "-")
    evidence = _evidence(subdir) | {
        "entry": "sheba-codex",
        "host": "codex",
        "provider": "corp",
        "model": "wrong-native-model",
    }
    payload = json.dumps(evidence)

    report = _report(_check_config(henv, henv.root, *args, stdin_text=payload))
    assert report["shim"]["status"] == "current"
    assert report["runtime_observed"]["status"] == "failed"
    assert {
        "missing_host_binary",
        "missing_provider_url",
        "missing_env_var:CORP_API_KEY",
        "runtime_mismatch",
    } <= set(report["blockers"])
    action = _next_action_argv(report)
    assert action[action.index("--host") + 1] == "codex"
    assert action[action.index("--cwd") + 1] == str(subdir)
    rechecked = _report(
        run(action, cwd=henv.root, env=henv.env, capture_output=True, text=True, timeout=20)
    )
    assert (rechecked["host"], rechecked["effective_cwd"]) == ("codex", str(subdir))

    _append_toml(henv.sheba_bin_dir / "sheba-codex", "# local edit\n")
    conflict = _report(_check_config(henv, henv.root, *args, stdin_text=payload))
    assert conflict["shim"]["status"] == "conflict"
    assert "shim_conflict" in conflict["blockers"]


def test_zero_config_ready_shim_prompts_for_runtime_evidence(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    henv = hermetic_env
    _install_pi_package(henv)
    sheba_bin = str(Path(sys.executable).with_name("sheba"))

    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, *_PI_ARGS))
        assert report["declared"] is None
        assert report["shim"]["status"] == "missing"
        assert _next_action_argv(report) == [sheba_bin, "bootstrap", "pi"]

    _assert_exit(run_sheba_subprocess(["export-bin"], henv.env, cwd=repo), 0)

    readout_command = shlex.join([sheba_bin, "check", *_PI_ARGS, "--evidence", "-"])
    for command in ("check", "doctor"):
        report = _report(_diagnose(henv, repo, command, *_PI_ARGS))
        assert report["declared"] is None
        assert report["shim"]["status"] == "current"
        assert report["blockers"] == []
        assert report["runtime_observed"]["status"] == "unverified"
        assert report["runtime_observed"]["evidence_received"] is False
        assert report["next_action"] == (
            f"Supply redacted thread readout via `{readout_command}` to verify runtime selection."
        )


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX locale handling")
def test_check_reports_utf8_shim_and_instance_paths_under_ascii_locale(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    henv = hermetic_env
    home = henv.root / "café"
    home.mkdir(mode=0o700)
    data = home / "data"
    env = henv.env | {"HOME": str(home), "XDG_DATA_HOME": str(data)}
    del env["PI_CODING_AGENT_DIR"], env["CODEX_HOME"]
    instances = {"pi": home / ".pi" / "agent", "codex": home / ".codex"}
    for instance in instances.values():
        instance.mkdir(mode=0o700, parents=True)

    _assert_exit(run_sheba_subprocess(["export-bin", "--json"], env, cwd=repo), 0)
    ascii_env = replace(henv, env=env | _ASCII_LOCALE)
    for host, instance in instances.items():
        result = _diagnose(ascii_env, repo, "check", "--host", host)
        report = _report(result)
        assert r"\udc" not in result.stdout
        shim = report["shim"]
        assert shim["status"] == "current"
        assert shim["path"] == str(data / "sheba" / "bin" / f"sheba-{host}")
        shim_bytes = shim["path"].encode("utf-8")
        assert os.path.isfile(shim_bytes) and os.access(shim_bytes, os.X_OK)
        assert report["on_disk"]["affected_instances"] == [str(instance)]


@pytest.mark.parametrize("command", ["check", "doctor"])
def test_diagnostics_propagate_shim_read_eio(
    hermetic_env: HermeticEnv, repo: Path, capsys: pytest.CaptureFixture[str], command: str
) -> None:
    from sheba.cli import main
    from sheba.types import ExitCode

    henv = hermetic_env
    _assert_exit(run_sheba_subprocess(["export-bin"], henv.env, cwd=repo), 0)
    args = (command, "--host", "pi")
    assert _report(_diagnose(henv, repo, *args))["shim"]["status"] == "current"

    shim = henv.sheba_bin_dir / "sheba-pi"
    shim_info = shim.stat()
    read = os.read
    injected = False

    def read_with_shim_fault(fd: int, size: int) -> bytes:
        nonlocal injected
        if os.path.samestat(os.fstat(fd), shim_info):
            injected = True
            raise OSError(errno.EIO, "injected shim read failure")
        return read(fd, size)

    before = _snapshot(henv.root)
    with (
        patch.dict(os.environ, henv.env, clear=True),
        patch.object(os, "read", side_effect=read_with_shim_fault),
    ):
        status = main([*args, "--cwd", str(repo), "--json"])
    output = capsys.readouterr()
    assert injected, "expected diagnostics to read the exported shim"
    assert status == ExitCode.IO_OR_CORRUPT_STATE, output
    assert not output.out
    assert _snapshot(henv.root) == before

    with shim.open("ab") as launcher:
        launcher.write(b"# local edit\n")
    report = _report(_diagnose(henv, repo, *args))
    assert report["shim"]["status"] == "conflict"
    assert "shim_conflict" in report["blockers"]


_SELECTOR_TOKEN = "a1b2c3d4" * 5


def _register_pi_public_default(henv: HermeticEnv, *model_ids: str) -> None:
    provider = _pi_fixture_provider(
        "public_default",
        baseUrl="https://public.example.invalid/v1",
        apiKey="synthetic-public-key",
        models=[{"id": model_id} for model_id in model_ids],
    )
    _write_private_text(
        henv.pi_agent_dir / "models.json", json.dumps({"providers": {"public_default": provider}})
    )


@pytest.fixture
def named_pi_shim(hermetic_env: HermeticEnv, repo: Path, public_catalog: None) -> None:
    henv = hermetic_env
    _append_toml(
        henv.sheba_global_dir / "config.toml",
        f"""
[models.beta]
provider = "public_default"
remote_id = "beta-model"
visibility = "public"

[models.{_SELECTOR_TOKEN}]
provider = "public_default"
remote_id = "fixture-model"
visibility = "public"

[profiles.named]
host = "pi"
shim_name = "pi-named"
default_model = "public-fast"
""",
    )
    _install_pi_package(henv)
    _register_pi_public_default(henv, "public-fast", "beta-model", "fixture-model")
    _assert_exit(run_sheba_subprocess(["export-bin"], henv.env, cwd=repo), 0)


def _assert_readout_then_recheck(
    henv: HermeticEnv,
    repo: Path,
    report: dict[str, Any],
    selectors: tuple[str, ...],
    readout_model: str,
) -> None:
    assert report["blockers"] == []
    assert report["shim"]["status"] == "current"
    assert report["runtime_observed"]["status"] == "unverified"
    assert report["runtime_observed"]["evidence_received"] is False
    sheba_bin = str(Path(sys.executable).with_name("sheba"))
    action = _next_action_argv(report)
    assert action == [sheba_bin, "check", *selectors, "--evidence", "-"]

    evidence = _evidence(repo) | {
        "entry": report["entry"],
        "provider": report["declared"]["provider"],
        "model": readout_model,
    }
    observed = _report(_diagnose(henv, repo, *action[1:], stdin_text=json.dumps(evidence)))
    assert observed["runtime_observed"]["status"] == "passed"
    assert observed["blockers"] == []
    for field in ("host", "entry", "profile", "effective_cwd", "declared", "shim"):
        assert observed[field] == report[field]

    recheck = _next_action_argv(observed)
    assert recheck == [sheba_bin, "check", "--json", *selectors]
    assert _report(run_sheba_subprocess(recheck[1:], henv.env, cwd=repo)) == report


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("model", [None, "beta"], ids=["profile-default", "explicit-model"])
def test_diagnostics_recheck_command_preserves_selectors(
    hermetic_env: HermeticEnv, repo: Path, named_pi_shim: None, command: str, model: str | None
) -> None:
    henv = hermetic_env
    model_args = () if model is None else ("--model", model)
    args = ("--host", "pi", "--profile", "named", *model_args, "--entry", "terminal-named")
    report = _report(_diagnose(henv, repo, command, *args))
    assert report["host"] == "pi"
    assert report["profile"] == "named"
    assert report["entry"] == "terminal-named"
    assert report["declared"]["model"] == (model or "public-fast")
    _assert_readout_then_recheck(henv, repo, report, args, "beta-model" if model else "public-fast")


@pytest.mark.parametrize("command", ["check", "doctor"])
def test_diagnostics_recheck_command_preserves_option_like_entry(
    hermetic_env: HermeticEnv, repo: Path, public_catalog: None, command: str
) -> None:
    henv = hermetic_env
    _install_pi_package(henv)
    _register_pi_public_default(henv, "public-fast")
    _assert_exit(run_sheba_subprocess(["export-bin"], henv.env, cwd=repo), 0)
    args = ("--host", "pi", "--entry=--daily")
    report = _report(_diagnose(henv, repo, command, *args))
    assert report["entry"] == "--daily"
    assert report["host"] == "pi"
    assert report["effective_cwd"] == str(repo)
    _assert_readout_then_recheck(henv, repo, report, args, "public-fast")


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("selector", ["--model", "--entry"])
def test_diagnostics_omit_credential_shaped_selectors_from_recheck_command(
    hermetic_env: HermeticEnv, repo: Path, named_pi_shim: None, command: str, selector: str
) -> None:
    result = _diagnose(
        hermetic_env, repo, command, "--host", "pi", "--profile", "named", selector, _SELECTOR_TOKEN
    )
    report = _report(result)
    assert report["shim"]["status"] == "current"
    selected = report["entry"] if selector == "--entry" else report["declared"]["model"]
    assert selected == "<redacted>"
    _assert_no_echo(result, _SELECTOR_TOKEN)

    action = _next_action_argv(report)
    assert action[1] == "check"
    assert selector not in action


@pytest.mark.parametrize("shim_status", ["missing", "conflict"])
def test_check_export_next_action_runs_in_explicit_cwd(
    hermetic_env: HermeticEnv, repo: Path, shim_status: str
) -> None:
    henv = hermetic_env
    henv.write_global_config(_CONFIG_V1)
    subdir = repo / "owner's workspace"
    subdir.mkdir()
    linked_cwd = henv.root / "linked worktree"
    linked_cwd.symlink_to(subdir, target_is_directory=True)
    _write_project(repo, 'default_host = "pi"\n')
    bin_dir = henv.root / "bin"
    (bin_dir / "sheba").symlink_to(Path(sys.executable).with_name("sheba"))
    linked_bin = henv.root / "linked bin"
    linked_bin.symlink_to(bin_dir, target_is_directory=True)
    henv.env["PATH"] = str(linked_bin)
    if shim_status == "conflict":
        _assert_exit(run_sheba_subprocess(["export-bin"], henv.env, cwd=subdir), 0)
        _append_toml(henv.sheba_bin_dir / "sheba-pi", "# local edit\n")

    args = ("--cwd", str(linked_cwd))
    report = _report(_check_config(henv, henv.root, *args))
    assert report["shim"]["status"] == shim_status
    (command,) = re.findall(r"`([^`]+)`", report["next_action"])
    assert "sheba export-bin" in command
    assert shlex.quote(str(subdir)) in command
    assert ("--force" in command) == (shim_status == "conflict")

    # Print the working directory at the point the real CLI is invoked.
    result = run(
        ["/bin/sh", "-c", 'sheba() { pwd; command sheba "$@"; }\n' + command],
        cwd=henv.root,
        env=henv.env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    _assert_exit(result, 0)
    assert result.stdout.splitlines()[0] == str(subdir)
    assert _report(_check_config(henv, henv.root, *args))["shim"]["status"] == "current"


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize("entry", ["directory", "symlink"])
def test_diagnostics_report_obstructing_shim_entry(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, entry: str
) -> None:
    henv = hermetic_env
    _write_project(repo, "")
    _assert_exit(run_sheba_subprocess(["export-bin"], henv.env, cwd=repo), 0)
    shim = henv.sheba_bin_dir / "sheba-pi"
    shim.unlink()
    if entry == "directory":
        shim.mkdir()
        _write_private_text(shim / "keep.txt", "preserve this file\n")
    else:
        shim.symlink_to(repo / "README.md")

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
    assert report["shim"]["status"] == "conflict"
    action = report["next_action"]
    assert "obstructing" in action and str(shim) in action
    assert "export-bin" in action and "--force" not in action
    if entry == "directory":
        assert "obstructing directory" in action
        assert "preserving its contents" in action


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    ("entry", "obstruct_sibling"),
    [
        pytest.param("directory", False, id="directory"),
        pytest.param("symlink", False, id="symlink"),
        pytest.param("directory", True, id="directory-and-sibling-directory"),
    ],
)
def test_diagnostics_disclose_sibling_conflicts_for_obstructing_shim(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, entry: str, obstruct_sibling: bool
) -> None:
    henv = hermetic_env
    _write_project(repo, "")
    if obstruct_sibling:
        henv.write_global_config(
            _CONFIG_V1 + '\n[profiles.extra]\nhost = "pi"\nshim_name = "sheba-pi-extra"\n'
        )
    _assert_exit(run_sheba_subprocess(["export-bin"], henv.env, cwd=repo), 0)
    shim = henv.sheba_bin_dir / "sheba-pi"
    shim.unlink()
    if entry == "directory":
        _write_private_text(shim / "keep.txt", "preserve this file\n")
    else:
        shim.symlink_to(repo / "README.md")
    _append_toml(henv.sheba_bin_dir / "sheba-codex", "# local launcher edit\n")
    if obstruct_sibling:
        sibling = henv.sheba_bin_dir / "sheba-pi-extra"
        sibling.unlink()
        _write_private_text(sibling / "keep.txt", "preserve this file\n")

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
    assert report["shim"]["status"] == "conflict"
    action = report["next_action"]
    obstruction = "directory" if entry == "directory" else "entry"
    assert f"obstructing {obstruction} at {shim}" in action
    if entry == "directory":
        assert "preserving its contents" in action
    if obstruct_sibling:
        assert "obstructing sibling launcher sheba-pi-extra" in action
        assert "preserving any contents" in action
    assert "sheba-codex" in action and "preserve or reconcile local edits" in action
    assert "--force after moving" in action
    assert _next_action_argv(report)[1:] == ["export-bin"]


@pytest.mark.skipif(os.name != "posix", reason="requires a POSIX shell")
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
def test_diagnostics_obstruction_repair_preserves_relative_global_config(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str
) -> None:
    henv = hermetic_env
    (henv.root / "bin" / "sheba").symlink_to(Path(sys.executable).with_name("sheba"))
    caller = henv.root / "caller's directory"
    catalog = caller / "catalog.toml"
    _write_private_text(catalog, _CONFIG_V1)
    henv.env["SHEBA_GLOBAL_CONFIG"] = catalog.name
    _assert_exit(run_sheba_subprocess(["export-bin"], henv.env, cwd=caller), 0)
    shim = henv.sheba_bin_dir / "sheba-pi"
    shim.unlink()
    shim.mkdir()

    args = (diagnostic, "--host", "pi", "--cwd", str(repo))
    report = _report(_diagnose(henv, caller, *args))
    assert report["shim"]["status"] == "conflict"
    action = report["next_action"]
    assert "obstructing directory" in action
    (command,) = re.findall(r"`([^`]+)`", action)
    assert command.startswith(f"(cd {shlex.quote(str(repo.resolve()))} && ")
    assert f"SHEBA_GLOBAL_CONFIG={shlex.quote(str(catalog.resolve()))}" in command
    assert "export-bin" in command

    shim.rename(henv.root / "saved-launcher")
    result = run(
        ["/bin/sh", "-c", command],
        cwd=caller,
        env=henv.env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    _assert_exit(result, 0)
    assert _report(_diagnose(henv, caller, *args))["shim"]["status"] == "current"


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize("conflict", ["local-edit", "directory"])
def test_diagnostics_report_sibling_conflict_for_missing_shim(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, conflict: str
) -> None:
    henv = hermetic_env
    _write_project(repo, "")
    _assert_exit(run_sheba_subprocess(["export-bin"], henv.env, cwd=repo), 0)
    (henv.sheba_bin_dir / "sheba-pi").unlink()
    sibling = henv.sheba_bin_dir / "sheba-codex"
    if conflict == "directory":
        sibling.unlink()
        sibling.mkdir()
        _write_private_text(sibling / "keep.txt", "preserve this file\n")
    else:
        _append_toml(sibling, "# local edit\n")

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
    assert report["shim"]["status"] == "missing"
    action = report["next_action"]
    assert sibling.name in action and "blocking directory-wide export" in action
    assert _next_action_argv(report)[1:] == ["export-bin"]
    if conflict == "directory":
        assert "obstructing" in action and "preserving any contents" in action
        assert "--force" not in action
    else:
        assert "preserve or reconcile its edits" in action


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
def test_diagnostics_disclose_edited_sibling_before_forced_export(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str
) -> None:
    henv = hermetic_env
    _write_project(repo, "")
    _assert_exit(run_sheba_subprocess(["export-bin"], henv.env, cwd=repo), 0)
    for name in ("sheba-pi", "sheba-codex"):
        _append_toml(henv.sheba_bin_dir / name, "# local launcher edit\n")

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
    assert report["shim"]["status"] == "conflict"
    action = report["next_action"]
    assert "sheba-codex" in action
    assert "preserve or reconcile its edits before running" in action
    assert _next_action_argv(report)[1:] == ["export-bin", "--force"]


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    "mode",
    [
        pytest.param(0o755, id="0755"),
        pytest.param(0o300, id="0300"),
        pytest.param(0o100, id="0100"),
    ],
)
def test_diagnostics_disclose_conflicts_before_export_permission_repair(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, mode: int
) -> None:
    if mode in (0o300, 0o100) and (os.name != "posix" or os.geteuid() == 0):
        pytest.skip("requires a non-root POSIX user for search-only directory permissions")

    henv = hermetic_env
    _write_project(repo, "")
    _assert_exit(run_sheba_subprocess(["export-bin"], henv.env, cwd=repo), 0)
    export_dir = henv.sheba_bin_dir
    shim = export_dir / "sheba-pi"
    shim.unlink()
    _write_private_text(shim / "keep.txt", "preserve this file\n")
    _append_toml(export_dir / "sheba-codex", "# local launcher edit\n")

    try:
        export_dir.chmod(mode)
        report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
        assert report["shim"]["status"] == "conflict"
        action = report["next_action"]
        assert f"command -p chmod 0700 {shlex.quote(str(export_dir))}" in action
        assert "obstructing launcher sheba-pi" in action and "preserving any contents" in action
        assert "preserve or reconcile local edits in sheba-codex" in action
        assert "export-bin" in action and "--force after moving" in action
    finally:
        export_dir.chmod(0o700)


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() == 0, reason="requires a non-root POSIX user"
)
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    "mode",
    [
        pytest.param(0o400, id="0400"),
        pytest.param(0o600, id="0600"),
        pytest.param(0o000, id="0000"),
    ],
)
def test_diagnostics_recheck_unsearchable_export_directory_after_repair(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, mode: int
) -> None:
    henv = hermetic_env
    binary = _install_pi_package(henv)
    henv.write_host_toml(_CONFIG_V1 + f"\n[hosts.pi]\nbinary = {json.dumps(str(binary))}\n")
    _write_project(repo, "")
    _assert_exit(run_sheba_subprocess(["export-bin"], henv.env, cwd=repo), 0)
    export_dir = henv.sheba_bin_dir
    args = (diagnostic, "--host", "pi")

    try:
        export_dir.chmod(mode)
        report = _report(run_sheba_subprocess([*args, "--json"], henv.env, cwd=repo))
        assert report["readiness"]["host_binary"]["status"] == "unverified"
        assert report["shim"]["status"] == "conflict"
        assert {"unverifiable_shim_identity", "shim_conflict"} <= set(report["blockers"])
        repair, recheck = re.findall(r"`([^`]+)`", report["next_action"])
        assert repair == f"command -p chmod 0700 {shlex.quote(str(export_dir))}"
        assert shlex.split(recheck)[1:] == ["check", "--host", "pi"]
    finally:
        export_dir.chmod(0o700)

    repaired = _report(_diagnose(henv, repo, *args))
    assert repaired["shim"]["status"] == "current"
    assert repaired["readiness"]["host_binary"]["status"] == "available"


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() == 0, reason="requires a non-root POSIX user"
)
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    ("mode", "secret_path"),
    [
        pytest.param(0o400, False, id="0400"),
        pytest.param(0o600, False, id="0600"),
        pytest.param(0o000, False, id="0000"),
        pytest.param(0o600, True, id="redacted-path"),
    ],
)
def test_diagnostics_repair_unsearchable_secondary_export_directory(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, mode: int, secret_path: bool
) -> None:
    henv = hermetic_env
    _install_pi_package(henv)
    other = henv.root / "other launchers"
    _assert_exit(run_sheba_subprocess(["init"], henv.env, cwd=repo), 0)
    _assert_exit(run_sheba_subprocess(["export-bin"], henv.env, cwd=repo), 0)
    _assert_exit(
        run_sheba_subprocess(["export-bin", "--bin-dir", str(other)], henv.env, cwd=repo), 0
    )
    assert stat.S_IMODE(henv.sheba_bin_dir.stat().st_mode) == 0o700
    if secret_path:
        # Simulate a legacy manifest because export-bin rejects credential-shaped paths.
        sensitive = henv.root / "-".join(("sk", "synthetic", "secondarypath000001"))
        other.rename(sensitive)
        manifest = henv.sheba_state_dir / "v1" / "shims.json"
        state = json.loads(manifest.read_bytes())
        directories = state["directories"]
        directories[str(sensitive)] = directories.pop(str(other))
        _write_private_text(manifest, json.dumps(state))
        other = sensitive

    args = (diagnostic, "--host", "pi")
    blockers = {"unverifiable_shim_identity", "shim_conflict"}
    try:
        other.chmod(mode)
        result = run_sheba_subprocess([*args, "--json"], henv.env, cwd=repo)
        report = _report(result)
        assert report["shim"]["status"] == "current"
        assert report["shim"]["path"] == str(henv.sheba_bin_dir / "sheba-pi")
        assert report["readiness"]["host_binary"]["status"] == "unverified"
        assert blockers <= set(report["blockers"])
        action = report["next_action"]
        *repairs, recheck = re.findall(r"`([^`]+)`", action)
        assert shlex.split(recheck)[1:] == ["check", "--host", "pi"]
        if secret_path:
            _assert_no_echo(result, other.name)
            assert "unsearchable recorded export directory" in action
            assert "permissions" in action and not repairs
        else:
            assert repairs == [f"command -p chmod u+rwx {shlex.quote(str(other))}"]
    finally:
        other.chmod(0o700)

    repaired = _report(_diagnose(henv, repo, *args))
    assert blockers.isdisjoint(repaired["blockers"])
    assert repaired["readiness"]["host_binary"] == {"status": "available", "version": "1.10.0"}
    assert repaired["shim"]["status"] == "current"


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize("active", [False, True], ids=["secondary", "active-sibling"])
def test_diagnostics_report_recorded_shim_symlink_loops(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, active: bool
) -> None:
    henv = hermetic_env
    _install_pi_package(henv)
    _write_project(repo, "")
    _assert_exit(run_sheba_subprocess(["export-bin"], henv.env, cwd=repo), 0)
    export_dir = henv.sheba_bin_dir
    if not active:
        export_dir = henv.root / "secondary-bin"
        _assert_exit(
            run_sheba_subprocess(["export-bin", "--bin-dir", str(export_dir)], henv.env, cwd=repo),
            0,
        )
    export_dir.chmod(0o700)
    loop = export_dir / ("sheba-codex" if active else "sheba-pi")
    loop.unlink()
    loop.symlink_to(loop.name)

    report = _report(_diagnose(henv, repo, diagnostic, "--host", "pi"))
    assert report["shim"]["status"] == "current"
    assert report["shim"]["path"] == str(henv.sheba_bin_dir / "sheba-pi")
    assert {"unverifiable_shim_identity", "shim_conflict"} <= set(report["blockers"])
    action = report["next_action"]
    assert "symlink-loop" in action and str(loop) in action
    assert "chmod" not in action
    assert _next_action_argv(report)[1:] == ["check", "--host", "pi"]


def _move_recorded_export_directory(henv: HermeticEnv, directory: Path, target: Path) -> None:
    # Simulate a legacy manifest because export-bin rejects credential-shaped paths.
    directory.rename(target)
    manifest = henv.sheba_state_dir / "v1" / "shims.json"
    state = json.loads(manifest.read_bytes())
    directories = state["directories"]
    directories[str(target)] = directories.pop(str(directory))
    _write_private_text(manifest, json.dumps(state))


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize("loop_kind", ["directory", "ancestor", "redacted-directory"])
def test_diagnostics_report_recorded_export_directory_symlink_loops(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, loop_kind: str
) -> None:
    henv = hermetic_env
    _install_pi_package(henv)
    _write_project(repo, "")
    loop = henv.root / "secondary"
    secondary = loop / "bin" if loop_kind == "ancestor" else loop
    _assert_exit(run_sheba_subprocess(["export-bin"], henv.env, cwd=repo), 0)
    _assert_exit(
        run_sheba_subprocess(["export-bin", "--bin-dir", str(secondary)], henv.env, cwd=repo), 0
    )
    if loop_kind == "redacted-directory":
        sensitive = henv.root / "-".join(("sk", "synthetic", "loopdirectory000001"))
        _move_recorded_export_directory(henv, secondary, sensitive)
        loop = secondary = sensitive

    args = (diagnostic, "--host", "pi")
    blockers = {"unverifiable_shim_identity", "shim_conflict"}
    saved = henv.root / "saved-export"
    loop.rename(saved)
    loop.symlink_to(secondary, target_is_directory=True)
    try:
        result = _diagnose(henv, repo, *args)
        if loop_kind == "redacted-directory":
            _assert_no_echo(result, secondary.name)
        report = _report(result)
        assert report["shim"]["status"] == "current"
        assert blockers <= set(report["blockers"])
        action = report["next_action"]
        assert "symlink-loop" in action
        if loop_kind == "ancestor":
            repair = f"symlink-loop ancestor {loop} (for recorded export directory {secondary})"
            assert repair in action
        elif loop_kind == "directory":
            assert f"symlink-loop recorded export directory at {secondary}" in action
        assert "chmod" not in action
        assert _next_action_argv(report)[1:] == ["check", "--host", "pi"]
    finally:
        loop.unlink()
        saved.rename(loop)

    restored = _report(_diagnose(henv, repo, *args))
    assert blockers.isdisjoint(restored["blockers"])


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize("loop_kind", ["active-directory", "active-ancestor", "active-redacted"])
def test_diagnostics_report_active_export_directory_symlink_loops(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, loop_kind: str
) -> None:
    henv = hermetic_env
    _install_pi_package(henv)
    _write_project(repo, "")
    loop = export_dir = henv.sheba_bin_dir
    if loop_kind == "active-ancestor":
        loop = henv.root / "parent"
        export_dir = loop / "bin"
        henv.write_host_toml(_CONFIG_V1 + f"\n[export]\nbin_dir = {json.dumps(str(export_dir))}\n")
    _assert_exit(run_sheba_subprocess(["export-bin"], henv.env, cwd=repo), 0)
    if loop_kind == "active-redacted":
        sensitive = henv.root / "-".join(("sk", "synthetic", "activeloop000001"))
        _move_recorded_export_directory(henv, export_dir, sensitive)
        loop = export_dir = sensitive
        henv.write_host_toml(_CONFIG_V1 + f"\n[export]\nbin_dir = {json.dumps(str(export_dir))}\n")

    args = (diagnostic, "--host", "pi")
    saved = henv.root / "saved-export"
    loop.rename(saved)
    loop.symlink_to(loop.name, target_is_directory=True)
    try:
        result = _diagnose(henv, repo, *args)
        if loop_kind == "active-redacted":
            _assert_no_echo(result, export_dir.name)
        report = _report(result)
        assert report["shim"]["status"] == "conflict"
        assert {"unverifiable_shim_identity", "shim_conflict"} <= set(report["blockers"])
        action = report["next_action"]
        assert "symlink-loop" in action
        if loop_kind == "active-directory":
            assert f"symlink-loop export directory at {export_dir}" in action
        elif loop_kind == "active-ancestor":
            assert f"symlink-loop ancestor {loop} (for export directory {export_dir})" in action
        assert "export-bin" not in action and "chmod" not in action
        assert _next_action_argv(report)[1:] == ["check", "--host", "pi"]
    finally:
        loop.unlink()
        saved.rename(loop)

    if loop_kind != "active-redacted":
        restored = _report(_diagnose(henv, repo, *args))
        assert restored["shim"]["status"] == "current"
        assert restored["blockers"] == []


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() == 0, reason="requires a non-root POSIX user"
)
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize("active", [False, True], ids=["secondary", "active"])
def test_diagnostics_repair_unsearchable_export_ancestor(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, active: bool
) -> None:
    henv = hermetic_env
    _install_pi_package(henv)
    _write_project(repo, "")
    backup = henv.root / "backup"
    backup.mkdir(mode=0o700)
    export_dir = backup / "bin"
    export_args = ["export-bin"]
    if active:
        henv.write_host_toml(_CONFIG_V1 + f"\n[export]\nbin_dir = {json.dumps(str(export_dir))}\n")
    else:
        _assert_exit(run_sheba_subprocess(export_args, henv.env, cwd=repo), 0)
        export_args.extend(("--bin-dir", str(export_dir)))
    _assert_exit(run_sheba_subprocess(export_args, henv.env, cwd=repo), 0)
    export_dir.chmod(0o700)
    args = (diagnostic, "--host", "pi")

    try:
        backup.chmod(0o600)
        report = _report(run_sheba_subprocess([*args, "--json"], henv.env, cwd=repo))
        assert report["shim"]["status"] == ("conflict" if active else "current")
        assert "shim_conflict" in report["blockers"]
        action = report["next_action"]
        assert str(export_dir) in action
        repair, recheck = re.findall(r"`([^`]+)`", action)
        assert repair == f"command -p chmod u+x {shlex.quote(str(backup))}"
        assert shlex.split(recheck)[1:] == ["check", "--host", "pi"]
    finally:
        backup.chmod(0o700)

    repaired = _report(_diagnose(henv, repo, *args))
    assert repaired["blockers"] == []
    assert repaired["shim"]["status"] == "current"
    assert repaired["shim"]["path"] == str(
        (export_dir if active else henv.sheba_bin_dir) / "sheba-pi"
    )


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() == 0, reason="requires a non-root POSIX user"
)
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    "mode",
    [
        pytest.param(0o300, id="0300"),
        pytest.param(0o100, id="0100"),
        pytest.param(0o400, id="0400"),
        pytest.param(0o600, id="0600"),
        pytest.param(0o000, id="0000"),
    ],
)
def test_zero_config_diagnostics_prioritize_export_directory_conflicts(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, mode: int
) -> None:
    henv = hermetic_env
    _assert_exit(run_sheba_subprocess(["export-bin"], henv.env, cwd=repo), 0)
    export_dir = henv.sheba_bin_dir
    shim = export_dir / "sheba-pi"
    shim.unlink()
    shim.mkdir()
    _append_toml(export_dir / "sheba-codex", "# local edit\n")

    try:
        export_dir.chmod(mode)
        result = run_sheba_subprocess([diagnostic, "--host", "pi", "--json"], henv.env, cwd=repo)
        report = _report(result)
        assert report["declared"] is None
        assert report["shim"]["status"] == "conflict"
        assert "shim_conflict" in report["blockers"]
        action = report["next_action"]
        repair = f"command -p chmod 0700 {shlex.quote(str(export_dir))}"
        assert f"`{repair}`" in action
        assert "sheba init" not in action
        if mode & stat.S_IXUSR:
            assert "sheba-pi" in action and "sheba-codex" in action
            assert "export-bin" in action and "--force" in action
        else:
            _, recheck = re.findall(r"`([^`]+)`", action)
            assert shlex.split(recheck)[1:] == ["check", "--host", "pi"]
    finally:
        export_dir.chmod(0o700)


@pytest.mark.skipif(os.name != "posix", reason="requires a POSIX shell")
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    ("layout", "mode", "repair_mode", "repaired_mode"),
    [
        pytest.param("default", 0o755, "0700", 0o700, id="default"),
        pytest.param(
            "default",
            0o2755,
            "00700",
            0o700,
            id="default-setgid",
            marks=pytest.mark.skipif(
                os.name != "posix" or os.geteuid() == 0, reason="requires a non-root POSIX user"
            ),
        ),
        pytest.param("explicit-cwd", 0o755, "0700", 0o700, id="explicit-cwd"),
        pytest.param("relative-xdg-data", 0o755, "0700", 0o700, id="relative-xdg-data"),
        pytest.param("custom", 0o775, "go-w", 0o755, id="custom"),
        pytest.param("custom", 0o577, "u+rwx,go-w", 0o755, id="custom-0577"),
        pytest.param("custom", 0o555, "u+rwx", 0o755, id="custom-0555"),
        pytest.param("custom", 0o000, "u+rwx", 0o700, id="custom-0000"),
    ],
)
def test_diagnostics_export_directory_permission_repair_runs_verbatim(
    hermetic_env: HermeticEnv,
    repo: Path,
    diagnostic: str,
    layout: str,
    mode: int,
    repair_mode: str,
    repaired_mode: int,
) -> None:
    if os.geteuid() == 0 and mode & 0o700 != 0o700:
        pytest.skip("requires a non-root user for owner permission checks")

    henv = hermetic_env
    tools = henv.root / "sheba-bin"
    tools.mkdir()
    (tools / "sheba").symlink_to(Path(sys.executable).with_name("sheba"))
    henv.env["PATH"] = str(tools)
    assert shutil.which("chmod", path=henv.env["PATH"]) is None

    export_dir = henv.sheba_bin_dir
    host_config = _CONFIG_V1
    if layout == "custom":
        export_dir = henv.root / "owner's launchers"
        host_config += f"\n[export]\nbin_dir = {json.dumps(str(export_dir))}\n"
    henv.write_host_toml(host_config)
    export_dir.mkdir(parents=True)

    explicit_cwd = layout in {"explicit-cwd", "relative-xdg-data"}
    caller = henv.root if explicit_cwd else repo
    args = (diagnostic, "--cwd", str(repo)) if explicit_cwd else (diagnostic,)
    if layout == "relative-xdg-data":
        henv.env["XDG_DATA_HOME"] = henv.xdg_data.name

    export_dir.chmod(mode)
    try:
        report = _report(_diagnose(henv, caller, *args))
        assert report["shim"]["status"] == "conflict"
        assert report["shim"]["path"] == str(export_dir / "sheba-pi")
        action = report["next_action"]
        assert "--force" not in action
        commands = re.findall(r"`([^`]+)`", action)
        chmod = f"command -p chmod {repair_mode} {shlex.quote(str(export_dir))}"
        searchable = bool(mode & stat.S_IXUSR)
        if searchable:
            (command,) = commands
            assert f"{chmod} && " in command
            assert "sheba export-bin" in command
            if explicit_cwd:
                assert f"cd {shlex.quote(str(repo))} && " in command
        else:
            repair, recheck = commands
            assert repair == chmod
            assert shlex.split(recheck)[1:] == ["check"]
            command = " && ".join(commands)

        result = run(
            ["/bin/sh", "-c", command],
            cwd=caller,
            env=henv.env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        _assert_exit(result, 0)
        assert stat.S_IMODE(export_dir.stat().st_mode) == repaired_mode
        repaired = _report(_diagnose(henv, caller, *args))
        assert repaired["shim"] == report["shim"] | {
            "status": "current" if searchable else "missing"
        }
        if not searchable:
            assert _next_action_argv(repaired)[1:] == ["export-bin"]
    finally:
        export_dir.chmod(0o700)


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() == 0, reason="requires a non-root POSIX user"
)
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
def test_diagnostics_repair_unreadable_managed_shim(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str
) -> None:
    henv = hermetic_env
    _write_project(repo, "")
    _assert_exit(run_sheba_subprocess(["export-bin"], henv.env, cwd=repo), 0)
    export_dir = henv.sheba_bin_dir
    directory_before = export_dir.stat()
    shim = export_dir / "sheba-pi"
    sibling = export_dir / "keep.txt"
    sibling.write_text("keep this file\n", encoding="utf-8")

    args = (diagnostic, "--host", "pi")
    shim.chmod(0o111)
    try:
        report = _report(_diagnose(henv, repo, *args, unreadable=shim))
        assert report["shim"]["status"] == "conflict"
        action = report["next_action"]
        assert "unsafe export directory" not in action
        (command,) = re.findall(r"`([^`]+)`", action)
        assert "export-bin --force" in command

        result = run(
            ["/bin/sh", "-c", command],
            cwd=repo,
            env=henv.env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        _assert_exit(result, 0)
        directory_after = export_dir.stat()
        assert os.path.samestat(directory_before, directory_after)
        assert stat.S_IMODE(directory_after.st_mode) == 0o700
        assert sibling.read_text(encoding="utf-8") == "keep this file\n"
        assert _report(_diagnose(henv, repo, *args))["shim"]["status"] == "current"
    finally:
        with suppress(FileNotFoundError):
            shim.chmod(0o700)


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
def test_diagnostics_recommend_replacing_unsafe_export_directory(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str
) -> None:
    henv = hermetic_env
    real_dir = henv.root / "real-launchers"
    real_dir.mkdir(mode=0o700)
    export_dir = henv.root / "linked-launchers"
    export_dir.symlink_to(real_dir, target_is_directory=True)
    henv.write_host_toml(_CONFIG_V1 + f"\n[export]\nbin_dir = {json.dumps(str(export_dir))}\n")

    report = _report(_diagnose(henv, repo, diagnostic))
    assert report["shim"]["status"] == "conflict"
    action = report["next_action"].lower()
    assert "unsafe export directory" in action
    assert "replace" in action or "remove" in action
    assert "--force" not in action


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize("sensitive_path", ["bin-dir", "executable"])
def test_diagnostics_redact_export_permission_repair_paths(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, sensitive_path: str
) -> None:
    henv = hermetic_env
    credential = "-".join(("sk", "synthetic", "repairpath000001"))
    sensitive = henv.root / credential
    export_dir = henv.sheba_bin_dir
    executable = [sys.executable, "-m", "sheba"]
    if sensitive_path == "bin-dir":
        henv.env["XDG_DATA_HOME"] = str(sensitive)
        export_dir = sensitive / "sheba" / "bin"
    else:
        sensitive.mkdir()
        console = Path(sys.executable).with_name("sheba")
        executable = [str(shutil.copy2(console, sensitive / "sheba"))]
        shutil.copy2(console.with_name(".sheba-python"), sensitive)
    henv.write_host_toml(_CONFIG_V1)
    export_dir.mkdir(parents=True)
    export_dir.chmod(0o755)

    before = _snapshot(henv.root)
    for cwd, args in ((repo, ()), (henv.root, ("--cwd", str(repo)))):
        result = run(
            [*executable, diagnostic, *args, "--json"],
            cwd=cwd,
            env=henv.env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert _snapshot(henv.root) == before
        _assert_no_echo(result, credential)
        report = _report(result)
        assert report["shim"]["status"] == "conflict"
        assert "export directory permissions" in report["next_action"]
        assert "--force" not in report["next_action"]
        assert _next_action_argv(report) == ["sheba", "export-bin"]


@pytest.mark.skipif(os.name != "posix", reason="requires a POSIX shell")
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
def test_diagnostics_export_next_action_preserves_relative_global_config(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str
) -> None:
    henv = hermetic_env
    (henv.root / "bin" / "sheba").symlink_to(Path(sys.executable).with_name("sheba"))
    catalog = henv.root / "catalog.toml"
    content = _CONFIG_V1 + '\n[profiles.catalog]\nhost = "pi"\nshim_name = "pi-catalog"\n'
    args = (diagnostic, "--cwd", str(repo))
    _write_private_text(catalog, content)
    henv.env["SHEBA_GLOBAL_CONFIG"] = catalog.name

    credential = "-".join(("sk", "synthetic", "catalogpath00001"))
    sensitive_caller = henv.root / credential
    _write_private_text(sensitive_caller / catalog.name, content)
    redacted = _diagnose(henv, sensitive_caller, *args)
    _assert_no_echo(redacted, credential)
    assert _next_action_argv(_report(redacted)) == ["sheba", "export-bin"]

    report = _report(_diagnose(henv, henv.root, *args))
    assert report["shim"]["status"] == "missing"
    (command,) = re.findall(r"`([^`]+)`", report["next_action"])
    assert command.startswith(f"(cd {shlex.quote(str(repo.resolve()))} && ")
    assert f"SHEBA_GLOBAL_CONFIG={shlex.quote(str(catalog))}" in command

    result = run(
        ["/bin/sh", "-c", command],
        cwd=henv.root,
        env=henv.env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    _assert_exit(result, 0)
    assert (henv.sheba_bin_dir / "pi-catalog").is_file()


@pytest.mark.skipif(os.name != "posix", reason="requires a POSIX shell")
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
def test_diagnostics_export_next_action_preserves_relative_bin_dir(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str
) -> None:
    henv = hermetic_env
    (henv.root / "bin" / "sheba").symlink_to(Path(sys.executable).with_name("sheba"))
    henv.env["HOME"] = henv.home.name
    config = _CONFIG_V1 + "\n[export]\n"
    henv.write_host_toml(config + 'bin_dir = "launchers"\n')
    args = (diagnostic, "--host", "pi", "--cwd", str(repo))
    launcher = henv.root / "launchers" / "sheba-pi"
    report = _report(_diagnose(henv, henv.root, *args))
    assert report["shim"]["path"] == str(launcher)
    assert report["shim"]["status"] == "missing"
    (command,) = re.findall(r"`([^`]+)`", report["next_action"])
    assert f"HOME={shlex.quote(str(henv.home))}" in command
    result = run(
        ["/bin/sh", "-c", command],
        cwd=henv.root,
        env=henv.env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    _assert_exit(result, 0)
    assert launcher.is_file() and os.access(launcher, os.X_OK)
    assert not (repo / "launchers" / "sheba-pi").exists()
    assert _report(_diagnose(henv, henv.root, *args))["shim"]["status"] == "current"

    credential = "-".join(("sk", "synthetic", "launcherpath00001"))
    henv.write_host_toml(config + f"bin_dir = {json.dumps(credential)}\n")
    redacted = _diagnose(henv, henv.root, *args)
    _assert_no_echo(redacted, credential)
    redacted_report = _report(redacted)
    assert redacted_report["shim"]["path"] == str(henv.root / "<redacted>" / "sheba-pi")
    assert _next_action_argv(redacted_report) == ["sheba", "export-bin"]


@pytest.mark.skipif(os.name != "posix", reason="requires a POSIX shell")
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize("via_path", [True, False], ids=["relative-path", "direct"])
def test_diagnostics_export_next_action_resolves_sheba_executable(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, via_path: bool
) -> None:
    henv = hermetic_env
    henv.write_host_toml(_CONFIG_V1)
    sheba_bin = Path(sys.executable).with_name("sheba")
    env = henv.env | {"PATH": "/usr/bin:/bin"}
    executable = str(sheba_bin)
    if via_path:
        (henv.root / "bin" / "sheba").symlink_to(sheba_bin)
        env["PATH"] = "bin:/usr/bin:/bin"
        executable = "sheba"

    args = [executable, diagnostic, "--cwd", str(repo), "--json"]
    report = _report(run(args, cwd=henv.root, env=env, capture_output=True, text=True, timeout=20))
    assert report["shim"]["status"] == "missing"
    (command,) = re.findall(r"`([^`]+)`", report["next_action"])
    cd_to_repo = f"(cd {shlex.quote(str(repo.resolve()))} && "
    assert command.startswith(cd_to_repo) and command.endswith(")")
    action_executable = Path(shlex.split(command[len(cd_to_repo) : -1])[0])
    assert action_executable.is_absolute() and action_executable.samefile(sheba_bin)

    result = run(
        ["/bin/sh", "-c", command],
        cwd=henv.root,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    _assert_exit(result, 0)
    report = _report(run(args, cwd=henv.root, env=env, capture_output=True, text=True, timeout=20))
    assert report["shim"]["status"] == "current"


@pytest.mark.skipif(os.name != "posix", reason="requires a POSIX shell")
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize("action", ["bootstrap", "export-bin"])
def test_module_diagnostics_next_action_runs_without_sheba_on_path(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, action: str
) -> None:
    henv = hermetic_env
    henv.env["PATH"] = "/usr/bin:/bin"
    if shutil.which("sheba", path=henv.env["PATH"]) is not None:
        pytest.skip("requires sheba to be absent from /usr/bin:/bin")

    if action == "export-bin":
        _write_project(repo, "")
        henv.write_global_config(_CONFIG_V1)
    else:
        binary = _install_pi_package(henv)
        henv.env["PATH"] = f"{binary.parent.parent / 'bin'}:{henv.env['PATH']}"
    args = (diagnostic, "--cwd", str(repo))
    report = _report(_diagnose(henv, henv.root, *args))
    assert report["shim"]["status"] == "missing"
    (command,) = re.findall(r"`([^`]+)`", report["next_action"])
    sheba_bin = Path(sys.executable).with_name("sheba")
    assert shlex.join([str(sheba_bin), action]) in command

    result = run(
        ["/bin/sh", "-c", command + (" --yes" if action == "bootstrap" else "")],
        cwd=henv.root,
        env=henv.env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    _assert_exit(result, 0)
    if action == "bootstrap":
        assert "bootstrap pi" in command and "--yes" not in command
        assert not (repo / "sheba.toml").exists()
    assert _report(_diagnose(henv, henv.root, *args))["shim"]["status"] == "current"


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
def test_diagnostics_redact_secret_shaped_executable_paths(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str
) -> None:
    henv = hermetic_env
    henv.write_host_toml(_CONFIG_V1)
    credential = "-".join(("sk", "synthetic", "executablepath00001"))
    executable_dir = henv.root / credential
    executable_dir.mkdir()
    executable = executable_dir / "sheba"
    shutil.copy2(Path(sys.executable).with_name("sheba"), executable)
    shutil.copy2(Path(sys.executable).with_name(".sheba-python"), executable_dir)

    result = run(
        [executable, diagnostic, "--cwd", str(repo), "--json"],
        cwd=henv.root,
        env=henv.env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    report = _report(result)
    assert report["shim"]["status"] == "missing"
    _assert_no_echo(result, credential)
    assert _next_action_argv(report) == ["sheba", "export-bin"]
    assert "from the target working directory" in report["next_action"]


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX locale handling and shell")
def test_check_plain_next_action_is_executable_under_ascii_locale(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    henv = hermetic_env
    henv.write_global_config(_CONFIG_V1)
    worktree = henv.root / "café"
    _add_detached_worktree(henv, repo, worktree)
    henv.write_host_toml(_CONFIG_V1)
    sheba_bin = Path(sys.executable).with_name("sheba")
    (henv.root / "bin" / "sheba").symlink_to(sheba_bin)
    env = henv.env | _ASCII_LOCALE

    # The raw byte forces the non-ASCII stream's encoding-error fallback.
    byte_path = worktree / os.fsdecode(b"bytes-\xff")
    byte_path.mkdir()
    before = _snapshot(henv.root)
    encoded = run(
        [sheba_bin, "check", "--cwd", str(byte_path)],
        cwd=henv.root,
        env=env | {"PYTHONIOENCODING": "utf-16-le"},
        capture_output=True,
        timeout=20,
    )
    assert encoded.returncode == 0, encoded.stderr
    text = encoded.stdout.decode("utf-16-le")
    assert text.startswith("pi diagnostics for ")
    assert text.endswith(" to generate host launcher shims.\n")
    assert rf"{worktree}/bytes-\udcff" in text.splitlines()[-1]

    args = ("check", "--cwd", str(worktree))
    plain = run([sheba_bin, *args], cwd=henv.root, env=env, capture_output=True, timeout=20)
    assert plain.returncode == 0, plain.stderr
    assert rb"caf\xe9" not in plain.stdout
    (command,) = re.findall(rb"`([^`]+)`", plain.stdout)
    assert str(worktree).encode("utf-8") in command
    assert _snapshot(henv.root) == before

    exported = run(
        ["/bin/sh", "-c", command], cwd=henv.root, env=env, capture_output=True, timeout=20
    )
    assert exported.returncode == 0, exported.stderr
    report = _report(_diagnose(replace(henv, env=env), henv.root, *args))
    assert report["shim"]["status"] == "current"


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX locale handling and shell")
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize("errors", ["backslashreplace", "replace"])
def test_diagnostics_plain_next_action_preserves_utf8_under_lossy_ascii_output(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, errors: str
) -> None:
    henv = hermetic_env
    worktree = henv.root / "café"
    _add_detached_worktree(henv, repo, worktree)
    henv.write_host_toml(_CONFIG_V1)
    sheba_bin = Path(sys.executable).with_name("sheba")
    (henv.root / "bin" / "sheba").symlink_to(sheba_bin)
    env = henv.env | _ASCII_LOCALE | {"PYTHONIOENCODING": f"ascii:{errors}"}
    args = (diagnostic, "--cwd", str(worktree))

    plain = run([sheba_bin, *args], cwd=henv.root, env=env, capture_output=True, timeout=20)
    assert plain.returncode == 0, plain.stderr
    assert rb"caf\xe9" not in plain.stdout
    (command,) = re.findall(rb"`([^`]+)`", plain.stdout)
    assert str(worktree.resolve()).encode("utf-8") in command

    exported = run(
        ["/bin/sh", "-c", command], cwd=henv.root, env=env, capture_output=True, timeout=20
    )
    assert exported.returncode == 0, exported.stderr
    report = _report(_diagnose(replace(henv, env=env), henv.root, *args))
    assert report["shim"]["status"] == "current"


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX byte paths and shell")
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize("errors", ["backslashreplace", "replace"])
def test_diagnostics_plain_next_action_preserves_non_utf8_paths_under_lossy_utf8_output(
    hermetic_env: HermeticEnv, repo: Path, diagnostic: str, errors: str
) -> None:
    henv = hermetic_env
    henv.write_global_config(_CONFIG_V1)
    worktree = henv.root / os.fsdecode(b"repo-\xff")
    _add_detached_worktree(henv, repo, worktree)
    _write_project(worktree, "")
    (henv.root / "bin" / "sheba").symlink_to(Path(sys.executable).with_name("sheba"))
    henv.env.update(LC_ALL="C.UTF-8", PYTHONIOENCODING=f"utf-8:{errors}")
    args = (diagnostic, "--cwd", str(worktree))

    plain = run(
        [sys.executable, "-m", "sheba", *args],
        cwd=henv.root,
        env=henv.env,
        capture_output=True,
        timeout=20,
    )
    assert plain.returncode == 0, plain.stderr
    assert b"repo-\xff" in plain.stdout
    # The diagnostic header uses repr for display. The command must preserve path bytes.
    (command,) = re.findall(rb"`([^`]+)`", plain.stdout)
    assert os.fsencode(worktree.resolve()) in command
    assert rb"repo-\udcff" not in command
    assert b"repo-?" not in command

    exported = run(
        ["/bin/sh", "-c", command], cwd=henv.root, env=henv.env, capture_output=True, timeout=20
    )
    assert exported.returncode == 0, exported.stderr
    assert _report(_diagnose(henv, henv.root, *args))["shim"]["status"] == "current"


@pytest.mark.parametrize("omitted", ["model", "provider"])
def test_us2_omitted_machine_visibility_requires_a_grant(
    hermetic_env: HermeticEnv, repo: Path, public_catalog: None, omitted: str
) -> None:
    public = 'visibility = "public"\n'
    hermetic_env.write_host_toml(
        _CONFIG_V1
        + _CORP_PROVIDER
        + (public if omitted == "model" else "")
        + _CORP_MODEL
        + (public if omitted == "provider" else "")
    )
    _write_project(repo, 'default_model = "corp-fast"\n')
    _assert_exit(_check_config(hermetic_env, repo), 4)


def test_us2_ungranted_repo_can_select_public_bindings(
    hermetic_env: HermeticEnv, repo: Path, private_catalog: Path
) -> None:
    result = _check_config(hermetic_env, repo)
    _declared(result, "public_default", "public-fast")
    _assert_no_echo(result, _CORP_URL, _CORP_ORIGIN)


@pytest.mark.parametrize("cwd_flag", ["--cwd", "-C"])
def test_us2_grant_is_checked_for_final_cwd(
    hermetic_env: HermeticEnv, repo: Path, private_catalog: Path, cwd_flag: str
) -> None:
    henv = hermetic_env
    with patch.dict(os.environ, henv.env, clear=True):
        ungranted = init_git_repo(henv.root / "ungranted")
    assert _report(_grant(henv, repo))["status"] == "granted"
    _declared(_check_config(henv, repo, *_CORP_SELECTION), "corp", "corp-fast")

    public = _check_config(henv, repo, cwd_flag, str(ungranted))
    assert _report(public)["effective_cwd"] == str(ungranted.resolve())
    _declared(public, "public_default", "public-fast")
    denied = _check_config(henv, repo, cwd_flag, str(ungranted), *_CORP_SELECTION)
    _assert_exit(denied, 4)


def _clone_id_file(repo: Path) -> Path:
    return repo / ".git" / "sheba-clone-id"


def _granted_clone(
    result: CompletedProcess[str],
    repo: Path,
    *,
    status: str = "granted",
    scopes: tuple[str, ...] = ("*",),
) -> str:
    report = _report(result)
    assert report["status"] == status
    assert report["scopes"] == list(scopes)
    clone_id = report["clone_id"]
    assert isinstance(clone_id, str) and re.fullmatch("[0-9a-f]{32}", clone_id)
    assert _clone_id_file(repo).read_text(encoding="utf-8").strip() == clone_id
    return clone_id


def _load_host_toml(path: Path) -> dict[str, Any]:
    return tomllib.loads(path.read_text(encoding="utf-8"))


def _clone_binding(repo: Path) -> dict[str, str | int]:
    common_dir = (repo / ".git").resolve()
    info = common_dir.stat()
    return {
        "common_dir_realpath": str(common_dir),
        "common_dir_dev": info.st_dev,
        "common_dir_ino": info.st_ino,
    }


def _assert_grant_added(
    host_toml: Path, before: dict[str, Any], repo: Path, clone_id: str
) -> dict[str, Any]:
    binding = _clone_binding(repo)
    after = _load_host_toml(host_toml)
    grant = after["grants"][clone_id]
    assert isinstance(grant["granted_at"], str) and grant["granted_at"]
    assert after == before | {
        "clone_identities": before.get("clone_identities", {}) | {clone_id: binding},
        "grants": before.get("grants", {})
        | {clone_id: binding | {"scopes": ["*"], "granted_at": grant["granted_at"]}},
    }
    return after


def _assert_preserved_crlf(host_toml: Path, original: bytes) -> bytes:
    data = host_toml.read_bytes()
    assert data.startswith(original)
    without_crlf = data.replace(b"\r\n", b"")
    assert b"\n" not in without_crlf and b"\r" not in without_crlf
    assert stat.S_IMODE(host_toml.stat().st_mode) == 0o600
    return data


def test_us2_grant_add_update_and_revoke_preserve_commented_crlf_toml(
    hermetic_env: HermeticEnv, repo: Path, private_catalog: Path
) -> None:
    from datetime import datetime

    henv, host_toml = hermetic_env, private_catalog
    original = host_toml.read_bytes().replace(b"\n", b"\r\n")
    host_toml.write_bytes(original)
    original_config = _load_host_toml(host_toml)
    assert b"# user comments\r\n" in original
    assert not _clone_id_file(repo).exists()

    clone_id = _granted_clone(_grant(henv, repo), repo)
    added = _assert_grant_added(host_toml, original_config, repo, clone_id)
    first_bytes = _assert_preserved_crlf(host_toml, original)
    before_repeat = _snapshot(henv.root)
    assert _granted_clone(_grant(henv, repo, "*"), repo, status="unchanged") == clone_id
    assert _snapshot(henv.root) == before_repeat
    assert (
        _load_host_toml(host_toml)["grants"][clone_id]["granted_at"]
        == added["grants"][clone_id]["granted_at"]
    )

    # Seed an older timestamp deterministically and exercise comments on the edited fields.
    old_timestamp = "2000-01-01T00:00:00Z"
    annotated, stamp_edits = re.subn(
        rb"(?m)^granted_at[ \t]*=[^\r\n]*",
        f"granted_at  = '{old_timestamp}'  # user timestamp".encode(),
        first_bytes,
    )
    annotated, scope_edits = re.subn(
        rb"(?m)^scopes[ \t]*=[^\r\n]*",
        b"scopes  = ['*']  # user scopes",
        annotated,
    )
    assert stamp_edits == scope_edits == 1
    host_toml.write_bytes(annotated)
    before_update = _load_host_toml(host_toml)

    updated_result = _grant(henv, repo, *_CORP_SCOPES[::-1])
    assert _granted_clone(updated_result, repo, status="updated", scopes=_CORP_SCOPES) == clone_id
    updated_bytes = _assert_preserved_crlf(host_toml, original)
    editable_values = rb"(?m)^(granted_at|scopes)(  = )[^#\r\n]+(  # [^\r\n]*\r)$"
    assert re.sub(editable_values, rb"\1\2<value>\3", updated_bytes) == re.sub(
        editable_values, rb"\1\2<value>\3", annotated
    )
    updated = _load_host_toml(host_toml)
    timestamp = updated["grants"][clone_id]["granted_at"]
    assert datetime.fromisoformat(timestamp) > datetime.fromisoformat(old_timestamp)
    assert updated == before_update | {
        "grants": {
            clone_id: before_update["grants"][clone_id]
            | {"scopes": list(_CORP_SCOPES), "granted_at": timestamp}
        }
    }

    before_repeat = _snapshot(henv.root)
    repeat = _grant(henv, repo, *_CORP_SCOPES, _CORP_SCOPES[0])
    assert _granted_clone(repeat, repo, status="unchanged", scopes=_CORP_SCOPES) == clone_id
    assert _snapshot(henv.root) == before_repeat

    clone_id_bytes = _clone_id_file(repo).read_bytes()
    assert _report(_grant(henv, repo, revoke=True))["status"] == "revoked"
    revoked_bytes = _assert_preserved_crlf(host_toml, original)
    assert re.findall(rb"#[^\r\n]*\r\n", revoked_bytes) == re.findall(
        rb"#[^\r\n]*\r\n", updated_bytes
    )
    revoked = _load_host_toml(host_toml)
    assert revoked.pop("grants", {}) == {}
    assert revoked == original_config | {"clone_identities": added["clone_identities"]}
    assert _clone_id_file(repo).read_bytes() == clone_id_bytes
    before_repeat = _snapshot(henv.root)
    assert _report(_grant(henv, repo, revoke=True))["status"] == "already_ungranted"
    assert _snapshot(henv.root) == before_repeat


@pytest.mark.parametrize("layout", ["inline-table", "dotted-parent-table"])
def test_grant_update_and_revoke_preserve_comments_and_unrelated_toml(
    hermetic_env: HermeticEnv, repo: Path, layout: str
) -> None:
    henv = hermetic_env
    clone_id = _ORPHAN_CLONE_ID
    peer_id = "a" * 32
    binding = _clone_binding(repo)
    timestamp = "2000-01-01T00:00:00Z"
    record = binding | {"granted_at": timestamp, "scopes": ["*"]}
    with patch.dict(os.environ, henv.env, clear=True):
        peer_repo = init_git_repo(henv.root / "unrelated-clone")
    peer = _clone_binding(peer_repo) | {
        "granted_at": "2001-01-01T00:00:00Z",
        "scopes": ["model:unrelated"],
    }
    header = "# User settings\nschema_version = 1  # keep exactly\n\n"
    footer = '\n[defaults]  # user default\nhost  =  "pi"\n'
    identities = f'[clone_identities."{clone_id}"]  # retain identity\n' + "".join(
        f"{key} = {json.dumps(value)}\n" for key, value in binding.items()
    )
    if layout == "inline-table":
        active = ", ".join(f"{key} = {json.dumps(value)}" for key, value in record.items())
        peer_fields = ", ".join(f"{key} = {json.dumps(value)}" for key, value in peer.items())
        unrelated = f'"{peer_id}" = {{ {peer_fields} }}'
        grants = f'grants = {{ "{clone_id}" = {{ {active} }}, {unrelated} }}  # grant note\n\n'
    else:
        unrelated = "".join(
            f'"{peer_id}".{key} = {json.dumps(value)}\n' for key, value in peer.items()
        )
        active = "".join(
            f'"{clone_id}".{key} = {json.dumps(value)}\n' for key, value in record.items()
        ).replace('scopes = ["*"]', 'scopes = ["*"]  # active scope')
        grants = "[grants]  # grant note\n" + active + unrelated + "\n"
    original = header + grants + identities + footer
    host_toml = henv.write_host_toml(original)
    _write_private_text(_clone_id_file(repo), clone_id + "\n")
    initial = _load_host_toml(host_toml)

    report = _report(_grant(henv, repo, *_CORP_SCOPES))
    assert (report["status"], report["clone_id"], report["scopes"]) == (
        "updated",
        clone_id,
        list(_CORP_SCOPES),
    )
    expected = original.replace(timestamp, report["granted_at"], 1).replace(
        '["*"]', json.dumps(list(_CORP_SCOPES)), 1
    )
    assert host_toml.read_bytes() == expected.encode()

    assert _report(_grant(henv, repo, revoke=True))["status"] == "revoked"
    assert _load_host_toml(host_toml) == initial | {"grants": {peer_id: peer}}
    revoked = host_toml.read_bytes()
    assert revoked.startswith(header.encode()) and revoked.endswith(footer.encode())
    assert unrelated.encode() in revoked and identities.encode() in revoked
    assert re.findall(rb"#[^\n]*\n", revoked) == re.findall(rb"#[^\n]*\n", original.encode())


def test_grant_only_record_is_unchanged_until_scopes_change(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    from sheba.safeio import acquire_state_lock

    henv = hermetic_env
    clone_id = _ORPHAN_CLONE_ID
    binding = _clone_binding(repo)
    timestamp = "2000-01-01T00:00:00Z"
    grant = binding | {"granted_at": timestamp, "scopes": ["*"]}
    host_toml = henv.write_host_toml(
        _CONFIG_V1
        + f'\n[grants."{clone_id}"]\n'
        + "".join(f"{key} = {json.dumps(value)}\n" for key, value in grant.items())
    )
    _write_private_text(_clone_id_file(repo), clone_id + "\n")
    original = host_toml.read_bytes()
    before = host_toml.stat()
    state_before = _snapshot(henv.xdg_state)
    assert state_before.keys() == {henv.xdg_state}

    report = _report(_grant(henv, repo))
    assert report["status"] == "unchanged"
    assert report["clone_id"] == clone_id
    assert report["granted_at"] == timestamp
    assert report["scopes"] == ["*"]
    assert host_toml.read_bytes() == original
    after = host_toml.stat()
    assert (after.st_dev, after.st_ino) == (before.st_dev, before.st_ino)
    assert (after.st_mtime_ns, after.st_ctime_ns) == (before.st_mtime_ns, before.st_ctime_ns)
    assert _snapshot(henv.xdg_state) == state_before

    updated = _report(_grant(henv, repo, "model:public-fast"))
    assert updated["status"] == "updated"
    assert updated["clone_id"] == clone_id
    assert updated["granted_at"] != timestamp
    assert host_toml.read_bytes() != original
    config = _load_host_toml(host_toml)
    assert config["clone_identities"] == {clone_id: binding}
    assert config["grants"] == {
        clone_id: binding | {"granted_at": updated["granted_at"], "scopes": ["model:public-fast"]}
    }
    assert (henv.sheba_state_dir / "state.lock").is_file()

    with acquire_state_lock(henv.sheba_state_dir):
        locked = _snapshot(henv.root)
        denied = _grant(henv, repo, "model:public-fast")
        _assert_exit(denied, 4)
        assert json.loads(denied.stderr)["error"]["code"] == "lock_busy"
        assert _snapshot(henv.root) == locked


def test_revoke_retains_verified_binding_from_grant_only_record(
    hermetic_env: HermeticEnv, repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from sheba import tomledit
    from sheba.cli import main

    henv = hermetic_env
    clone_id = _ORPHAN_CLONE_ID
    binding = _clone_binding(repo)
    grant = binding | {"granted_at": "2000-01-01T00:00:00Z", "scopes": ["*"]}
    host_toml = henv.write_host_toml(
        _CONFIG_V1
        + f'\n[grants."{clone_id}"]\n'
        + "".join(f"{key} = {json.dumps(value)}\n" for key, value in grant.items())
    )
    clone_id_text = clone_id + "\n"
    _write_private_text(_clone_id_file(repo), clone_id_text)

    with (
        patch.dict(os.environ, henv.env, clear=True),
        patch.object(tomledit, "atomic_write_bytes", wraps=tomledit.atomic_write_bytes) as publish,
    ):
        status = main(["grant", "--revoke", "--json", "--cwd", str(repo)])
    output = capsys.readouterr()
    assert status == 0, output.err
    assert json.loads(output.out)["status"] == "revoked"
    publish.assert_called_once()
    revoked = _load_host_toml(host_toml)
    assert not revoked.get("grants")
    assert revoked["clone_identities"] == {clone_id: binding}
    assert _clone_id_file(repo).read_text(encoding="utf-8") == clone_id_text

    fresh_state = henv.root / "fresh-state"
    fresh_state.mkdir()
    with patch.dict(henv.env, {"XDG_STATE_HOME": str(fresh_state)}):
        before_repeat = _snapshot(henv.root)
        assert _report(_grant(henv, repo, revoke=True))["status"] == "already_ungranted"
        assert not list(fresh_state.iterdir())
        assert _snapshot(henv.root) == before_repeat

    copied = shutil.copytree(repo, henv.root / "copied-repo", symlinks=True)
    assert _clone_id_file(copied).read_text(encoding="utf-8") == clone_id_text
    before_denial = _snapshot(henv.root)
    denied = _grant(henv, copied, revoke=True)
    _assert_exit(denied, 4)
    assert json.loads(denied.stderr)["error"]["code"] == "copied_clone_identity_mismatch"
    assert _snapshot(henv.root) == before_denial

    copied_id = _granted_clone(_grant(henv, copied), copied)
    assert copied_id != clone_id
    _assert_grant_added(host_toml, revoked, copied, copied_id)
    assert _clone_id_file(repo).read_text(encoding="utf-8") == clone_id_text


@pytest.mark.parametrize("revoke_first", [False, True], ids=["active-grant", "revoked-grant"])
def test_grant_replaces_clone_id_with_unbound_override(
    hermetic_env: HermeticEnv, repo: Path, public_catalog: None, revoke_first: bool
) -> None:
    henv = hermetic_env
    grant = _clone_binding(repo) | {"granted_at": "2000-01-01T00:00:00Z", "scopes": ["*"]}
    original = (
        f'[clone_overrides."{_ORPHAN_CLONE_ID}"]  # retain user override\n'
        'default_model = "public-fast"\n\n'
        f'[grants."{_ORPHAN_CLONE_ID}"]\n'
        + "".join(f"{key} = {json.dumps(value)}\n" for key, value in grant.items())
    )
    host_toml = henv.write_host_toml(original)
    _write_private_text(_clone_id_file(repo), _ORPHAN_CLONE_ID + "\n")
    before = _load_host_toml(host_toml)
    if revoke_first:
        assert _report(_grant(henv, repo, revoke=True))["status"] == "revoked"
        revoked = _load_host_toml(host_toml)
        assert not revoked.get("grants")
        assert "clone_identities" not in revoked
        assert revoked["clone_overrides"] == before["clone_overrides"]
        before = revoked
    before_bytes = host_toml.read_bytes()

    clone_id = _granted_clone(_grant(henv, repo), repo)
    assert clone_id != _ORPHAN_CLONE_ID
    _assert_grant_added(host_toml, before, repo, clone_id)
    assert host_toml.read_bytes().startswith(before_bytes)


def test_grant_accepts_multi_value_and_repeated_scope_flags(
    hermetic_env: HermeticEnv, repo: Path, private_catalog: Path
) -> None:
    henv = hermetic_env
    multi_value = run_sheba_subprocess(
        ["grant", "--scope", *_CORP_SCOPES, "--json"], henv.env, cwd=repo
    )
    clone_id = _granted_clone(multi_value, repo, scopes=_CORP_SCOPES)
    repeated = _grant(henv, repo, *_CORP_SCOPES)
    assert _granted_clone(repeated, repo, status="unchanged", scopes=_CORP_SCOPES) == clone_id


def test_grant_scope_denial_hint_keeps_existing_and_missing_scopes(
    hermetic_env: HermeticEnv, repo: Path, private_catalog: Path
) -> None:
    henv = hermetic_env
    _append_toml(private_catalog, _CORP_MCP_ENV)
    existing = "mcp_env:corp_jira"
    assert _report(_grant(henv, repo, existing))["scopes"] == [existing]

    denied = _check_config(henv, repo, *_CORP_SELECTION)
    _assert_exit(denied, 4)
    error = json.loads(denied.stderr)["error"]
    command = re.search(r"`([^`]+)`", error["message"])
    assert command is not None
    argv = shlex.split(command[1])
    assert argv[:2] == ["sheba", "grant"]
    repaired = _report(run_sheba_subprocess([*argv[1:], "--json"], henv.env, cwd=repo))
    assert repaired["scopes"] == sorted((existing, *_CORP_SCOPES))
    _declared(_check_config(henv, repo, *_CORP_SELECTION), "corp", "corp-fast")


@pytest.mark.parametrize("command", ["check", "doctor"])
def test_grant_redacts_credential_shaped_scopes(
    hermetic_env: HermeticEnv, repo: Path, public_catalog: None, command: str
) -> None:
    henv = hermetic_env
    model_credential = "_".join(("pk", "test", "syntheticmodel001"))
    mcp_credential = "-".join(("sk", "synthetic", "scope002"))
    model = f"work_{model_credential}"
    mcp = f"corp-{mcp_credential}"
    forbidden = (model_credential, mcp_credential, model, mcp)
    catalog = (
        _CONFIG_V1
        + _CORP_PROVIDER
        + _CORP_MODEL
        + f'\n[models.{model}]\nremote_id = "fixture-model"\nprovider = "corp"\n'
        + f'\n[mcp_env.{mcp}]\nenv_var = "FIXTURE_MCP_TOKEN"\n'
    )
    host_toml = henv.write_host_toml(catalog)
    state_lock = henv.sheba_state_dir / "state.lock"
    mcp_scope = f"mcp_env:{mcp}"
    model_scope = f"model:{model}"
    before = _snapshot(henv.root)
    assert state_lock not in before and _clone_id_file(repo) not in before
    for scope in (mcp_scope, model_scope):
        structured = _grant(henv, repo, scope)
        plain = run_sheba_subprocess(["grant", "--scope", scope], henv.env, cwd=repo)
        for result in (structured, plain):
            _assert_no_echo(result, *forbidden)
            _assert_exit(result, 2)
            assert not result.stdout
        assert json.loads(structured.stderr)["error"]["code"] == "invalid_scope"
        assert _snapshot(henv.root) == before

    def diagnose(expected: int) -> tuple[CompletedProcess[str], CompletedProcess[str]]:
        args = [command, "--host", "pi", "--model", model]
        snapshot = _snapshot(henv.root)
        structured = run_sheba_subprocess([*args, "--json"], henv.env, cwd=repo)
        plain = run_sheba_subprocess(args, henv.env, cwd=repo)
        for result in (structured, plain):
            _assert_no_echo(result, *forbidden)
            _assert_exit(result, expected)
        assert _snapshot(henv.root) == snapshot
        return structured, plain

    ungranted, plain_ungranted = diagnose(4)
    assert json.loads(ungranted.stderr)["error"]["code"] == "grant_required:model:<redacted>"
    assert "the selected private item requires a clone grant" in plain_ungranted.stderr

    # Seed a legacy clone binding and grant directly from disk fixtures.
    clone_id = _ORPHAN_CLONE_ID
    _write_private_text(_clone_id_file(repo), clone_id + "\n")
    binding = "".join(
        f"{key} = {json.dumps(value)}\n" for key, value in _clone_binding(repo).items()
    )
    legacy = (
        catalog
        + f'\n[clone_identities."{clone_id}"]\n{binding}'
        + f'\n[grants."{clone_id}"]\n{binding}granted_at = "2000-01-01T00:00:00Z"\n'
    )
    _write_private_text(host_toml, legacy + f"scopes = {json.dumps([mcp_scope])}\n")
    denied, plain_denied = diagnose(4)
    error = json.loads(denied.stderr)["error"]
    assert error["code"] == "grant_scope_missing:model:<redacted>"
    hint = "`sheba grant --scope mcp_env:<redacted> model:<redacted> provider:corp`"
    assert hint in error["message"]
    assert hint in plain_denied.stderr

    legacy_scopes = ["provider:corp", model_scope, mcp_scope]
    _write_private_text(host_toml, legacy + f"scopes = {json.dumps(legacy_scopes)}\n")
    admitted, plain_admitted = diagnose(0)
    declared = _declared(admitted, "corp", "<redacted>")
    assert declared["grant"]["scopes"] == ["provider:corp", "<redacted>", "<redacted>"]
    assert "Declared provider 'corp', model '<redacted>'" in plain_admitted.stdout.splitlines()

    replacement = _grant(henv, repo, *_CORP_SCOPES)
    _assert_no_echo(replacement, *forbidden)
    assert _granted_clone(replacement, repo, status="updated", scopes=_CORP_SCOPES) == clone_id
    assert _load_host_toml(host_toml)["grants"][clone_id]["scopes"] == list(_CORP_SCOPES)


def test_us2_initial_grant_retry_reuses_existing_unbound_clone_id(
    hermetic_env: HermeticEnv, repo: Path, private_catalog: Path
) -> None:
    from sheba.safeio import acquire_state_lock

    henv = hermetic_env
    before = _load_host_toml(private_catalog)
    assert {"clone_identities", "grants", "clone_overrides"}.isdisjoint(before)
    _write_private_text(_clone_id_file(repo), _ORPHAN_CLONE_ID + "\n")
    with acquire_state_lock(henv.sheba_state_dir):
        locked = _snapshot(henv.root)
        _assert_exit(_grant(henv, repo), 4)
        assert _snapshot(henv.root) == locked

    clone_id = _granted_clone(_grant(henv, repo), repo)
    assert clone_id == _ORPHAN_CLONE_ID
    _assert_grant_added(private_catalog, before, repo, clone_id)


@pytest.mark.parametrize("operation", ["read", pytest.param("path_lstat", id="lstat"), "realpath"])
def test_grant_propagates_linked_worktree_eio(
    hermetic_env: HermeticEnv, repo: Path, capsys: pytest.CaptureFixture[str], operation: str
) -> None:
    from sheba.cli import main
    from sheba.types import ExitCode

    henv = hermetic_env
    with patch.dict(os.environ, henv.env, clear=True):
        linked = add_linked_worktree(repo, henv.root / "linked")
    clone_id = _granted_clone(_grant(henv, linked), repo)
    assert _granted_clone(_grant(henv, linked), repo, status="unchanged") == clone_id

    reverse_gitdir = repo / ".git" / "worktrees" / linked.name / "gitdir"
    target = reverse_gitdir if operation == "read" else linked.resolve() / ".git"
    before = _snapshot(henv.root)
    with patch.dict(os.environ, henv.env, clear=True), _inject_file_eio(operation, target):
        status = main(["grant", "--cwd", str(linked), "--json"])
    output = capsys.readouterr()
    assert status == ExitCode.IO_OR_CORRUPT_STATE, output
    assert not output.out
    assert _snapshot(henv.root) == before

    assert _granted_clone(_grant(henv, linked), repo, status="unchanged") == clone_id


def _add_detached_worktree(henv: HermeticEnv, repo: Path, worktree: Path) -> None:
    run(
        ["git", "-C", str(repo), "worktree", "add", "--detach", "-q", str(worktree)],
        env=henv.env,
        check=True,
        capture_output=True,
    )


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX locale handling")
def test_grant_and_revoke_utf8_clone_under_ascii_locale(
    hermetic_env: HermeticEnv, repo: Path, private_catalog: Path
) -> None:
    henv, host_toml = hermetic_env, private_catalog
    clone = henv.root / "café"
    run(
        ["git", "clone", "-q", str(repo), str(clone)], env=henv.env, check=True, capture_output=True
    )
    ascii_env = replace(henv, env=henv.env | _ASCII_LOCALE)
    selection = ("--host", "pi", *_CORP_SELECTION)
    _assert_exit(_check_config(ascii_env, clone, *selection), 4)

    grant_args = ["grant", "--json"]
    clone_id = _granted_clone(run_sheba_subprocess(grant_args, ascii_env.env, cwd=clone), clone)
    persisted_path = str((clone / ".git").resolve())
    granted = _load_host_toml(host_toml)
    assert granted["clone_identities"][clone_id]["common_dir_realpath"] == persisted_path
    assert granted["grants"][clone_id]["common_dir_realpath"] == persisted_path

    granted_bytes = host_toml.read_bytes()
    repeat = run_sheba_subprocess(grant_args, ascii_env.env, cwd=clone)
    assert _granted_clone(repeat, clone, status="unchanged") == clone_id
    assert host_toml.read_bytes() == granted_bytes
    for locale_env in (ascii_env, henv):
        result = _check_config(locale_env, clone, *selection)
        declared = _declared(result, "corp", "corp-fast")
        assert declared["grant"]["clone_id"] == clone_id

    revoked = _report(
        run_sheba_subprocess(["grant", "--revoke", "--json"], ascii_env.env, cwd=clone)
    )
    assert (revoked["status"], revoked["clone_id"]) == ("revoked", clone_id)
    _assert_exit(_check_config(ascii_env, clone, *selection), 4)


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX byte paths")
def test_linked_worktrees_with_non_utf8_paths_share_clone_grant(
    hermetic_env: HermeticEnv, repo: Path, private_catalog: Path
) -> None:
    henv = hermetic_env
    clone_id = _granted_clone(_grant(henv, repo), repo)
    non_utf8_parent = henv.root / os.fsdecode(b"parent-\xff")
    non_utf8_parent.mkdir()
    worktrees = (
        henv.root / "linked",
        henv.root / os.fsdecode(b"wt-\xff"),
        non_utf8_parent / "wt",
    )
    for worktree in worktrees:
        _add_detached_worktree(henv, repo, worktree)
        assert _granted_clone(_grant(henv, worktree), repo, status="unchanged") == clone_id
        result = _check_config(henv, worktree, "--host", "pi", *_CORP_SELECTION)
        declared = _declared(result, "corp", "corp-fast")
        assert declared["visibility"] == "granted-projects"
        assert declared["grant"]["clone_id"] == clone_id


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX byte paths")
def test_grant_and_revoke_primary_clone_with_non_utf8_path(
    hermetic_env: HermeticEnv, private_catalog: Path
) -> None:
    henv, host_toml = hermetic_env, private_catalog
    with patch.dict(os.environ, henv.env, clear=True):
        repo = init_git_repo(henv.root / os.fsdecode(b"main-\xff"))
    selection = ("--host", "pi", *_CORP_SELECTION)
    _assert_exit(_check_config(henv, repo, *selection), 4)

    clone_id = _granted_clone(_grant(henv, repo), repo)
    granted_bytes = host_toml.read_bytes()
    granted = tomllib.loads(granted_bytes.decode("utf-8"))
    persisted_path = "fsbytes:" + os.fsencode((repo / ".git").resolve()).hex()
    binding = granted["clone_identities"][clone_id]
    assert binding["common_dir_realpath"] == persisted_path
    assert granted["grants"][clone_id]["common_dir_realpath"] == persisted_path

    assert _granted_clone(_grant(henv, repo), repo, status="unchanged") == clone_id
    assert host_toml.read_bytes() == granted_bytes

    linked = henv.root / "linked"
    _add_detached_worktree(henv, repo, linked)
    for worktree in (repo, linked):
        declared = _declared(_check_config(henv, worktree, *selection), "corp", "corp-fast")
        assert declared["grant"]["clone_id"] == clone_id

    revoked = _report(_grant(henv, repo, revoke=True))
    assert (revoked["status"], revoked["clone_id"]) == ("revoked", clone_id)
    config = _load_host_toml(host_toml)
    assert config["clone_identities"][clone_id] == binding
    assert clone_id not in config.get("grants", {})
    for worktree in (repo, linked):
        _assert_exit(_check_config(henv, worktree, *selection), 4)


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX byte paths")
@pytest.mark.parametrize(
    "encoded_path",
    [
        pytest.param("fsbytes:zz", id="malformed-hex"),
        pytest.param("fsbytes:" + b"/main-\xff\0/.git".hex(), id="embedded-nul"),
        pytest.param("fsbytes:" + b"/main/.git".hex(), id="utf8-representable"),
    ],
)
def test_decode_toml_path_rejects_invalid_fsbytes(encoded_path: str) -> None:
    from sheba.safeio import decode_toml_path
    from sheba.types import InvalidInputError

    field = "common_dir_realpath"
    raw_path = b"/main-\xff/.git"
    assert decode_toml_path("fsbytes:" + raw_path.hex(), field) == os.fsdecode(raw_path)
    assert decode_toml_path("/main/.git", field) == "/main/.git"
    with pytest.raises(InvalidInputError):
        decode_toml_path(encoded_path, field)


def test_us2_copy_safe_grants_for_main_and_linked_worktrees(
    hermetic_env: HermeticEnv, repo: Path, private_catalog: Path
) -> None:
    henv, host_toml = hermetic_env, private_catalog
    original = _granted_clone(_grant(henv, repo), repo)
    clone_id_bytes = _clone_id_file(repo).read_bytes()
    _append_toml(host_toml, f'\n[clone_overrides."{original}"]\ndefault_model = "corp-fast"\n')
    granted = _load_host_toml(host_toml)
    original_selection = _check_config(henv, repo)
    _declared(original_selection, "corp", "corp-fast")
    _assert_no_echo(original_selection, _CORP_URL, _CORP_ORIGIN)
    with patch.dict(os.environ, henv.env, clear=True):
        linked = add_linked_worktree(repo, henv.root / "linked")
    _declared(_check_config(henv, linked, *_CORP_SELECTION), "corp", "corp-fast")

    linked_copy = shutil.copytree(linked, henv.root / "linked-copy", symlinks=True)
    _assert_exit(_check_config(henv, linked_copy, *_CORP_SELECTION), 4)
    before_denial = _snapshot(henv.sheba_config_dir)
    denied = _grant(henv, linked_copy)
    _assert_exit(denied, 4)
    assert json.loads(denied.stderr)["error"]["code"] == "copied_linked_worktree"
    guidance = (denied.stdout + denied.stderr).lower()
    assert "git worktree" in guidance
    assert "regist" in guidance or "git worktree add" in guidance
    assert _snapshot(henv.sheba_config_dir) == before_denial

    main_copy = shutil.copytree(repo, henv.root / "main-copy", symlinks=True)
    assert _clone_id_file(main_copy).read_bytes() == clone_id_bytes
    _assert_exit(_check_config(henv, main_copy, *_CORP_SELECTION), 4)
    _assert_exit(_grant(henv, main_copy, revoke=True), 4)
    assert _snapshot(henv.sheba_config_dir) == before_denial
    assert _clone_id_file(main_copy).read_bytes() == clone_id_bytes

    copy_id = _granted_clone(_grant(henv, main_copy), main_copy)
    assert copy_id != original
    with_copy = _assert_grant_added(host_toml, granted, main_copy, copy_id)
    assert _clone_id_file(repo).read_bytes() == clone_id_bytes
    _declared(_check_config(henv, main_copy, *_CORP_SELECTION), "corp", "corp-fast")

    assert _report(_grant(henv, repo, revoke=True))["status"] == "revoked"
    revoked = _load_host_toml(host_toml)
    assert revoked == with_copy | {"grants": {copy_id: with_copy["grants"][copy_id]}}
    assert _clone_id_file(repo).read_bytes() == clone_id_bytes
    for worktree in (repo, linked):
        _assert_exit(_check_config(henv, worktree, *_CORP_SELECTION), 4)

    revoked_copy = shutil.copytree(repo, henv.root / "revoked-copy", symlinks=True)
    assert _clone_id_file(revoked_copy).read_bytes() == clone_id_bytes
    revoked_copy_id = _granted_clone(_grant(henv, revoked_copy), revoked_copy)
    assert revoked_copy_id not in {original, copy_id}
    with_revoked_copy = _assert_grant_added(host_toml, revoked, revoked_copy, revoked_copy_id)
    _declared(_check_config(henv, revoked_copy), "public_default", "public-fast")

    assert _granted_clone(_grant(henv, repo), repo) == original
    _assert_grant_added(host_toml, with_revoked_copy, repo, original)
    _declared(_check_config(henv, repo), "corp", "corp-fast")
    _declared(_check_config(henv, linked, *_CORP_SELECTION), "corp", "corp-fast")


@pytest.mark.parametrize(
    "declaration",
    [
        '[mcps.repo-tool]\ntransport = "stdio"\ncommand = "bin/tool"',
        '[rules.repo-rule]\ntext = "inline"',
        '[skills.repo-skill]\npath = "skills/example"\nvisibility = "public"',
        '[skills.repo-skill]\npath = "skills/example"\nenabled_by_default = true',
        '[rules.repo-rule]\npath = "style.md"\nenv_var = "REPO_TOKEN"',
        '[rules.repo-rule]\npath = "style.md"\nsecret = "synthetic-value"',
        '[rules.repo-rule]\npath = ".git/config"',
        '[rules.repo-rule]\npath = ".env"',
        '[skills.repo-skill]\npath = "../outside"',
    ],
)
def test_phase3_project_resource_schema_is_closed(
    hermetic_env: HermeticEnv, repo: Path, declaration: str
) -> None:
    (repo / "sheba.toml").write_text(f"schema_version = 1\n{declaration}\n")
    _assert_exit(_check_config(hermetic_env, repo), 2)


@pytest.mark.parametrize("layer", ["bundled", "global", "machine"])
def test_phase3_repo_resource_collisions_precede_host_filtering(
    hermetic_env: HermeticEnv, repo: Path, layer: str
) -> None:
    resource_id = "ai-diff-review" if layer == "bundled" else "filtered-skill"
    binding = f'[skills.{resource_id}]\npath = "skills/filtered"\nhosts = ["agy"]\n'
    if layer == "global":
        hermetic_env.write_global_config(binding)
    elif layer == "machine":
        hermetic_env.write_host_toml(binding)
    (repo / "sheba.toml").write_text(
        f'schema_version = 1\n[skills.{resource_id}]\npath = "skills/local"\n'
    )
    _assert_exit(_check_config(hermetic_env, repo, "--host", "pi"), 2)


@pytest.mark.parametrize("field", ['path = "skills/alternate"', 'visibility = "public"'])
@pytest.mark.parametrize("layer", ["global", "machine"])
def test_phase3_bundled_skill_path_and_visibility_are_immutable(
    hermetic_env: HermeticEnv, repo: Path, layer: str, field: str
) -> None:
    write = hermetic_env.write_global_config if layer == "global" else hermetic_env.write_host_toml
    write(f"[skills.adversarial-review]\n{field}\n")
    _assert_exit(_check_config(hermetic_env, repo), 2)


def test_phase3_repo_resources_are_kind_qualified_and_self_opt_in(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    from sheba.config import load_config
    from sheba.policy import resolve_effective

    henv = hermetic_env
    root = repo / ".agents" / "skills" / "style"
    root.mkdir(parents=True)
    (root / "SKILL.md").write_text("Repo skill\n")
    config = 'schema_version = 1\n[skills.style]\npath = ".agents/skills/style"\n'
    (repo / "sheba.toml").write_text(config)
    henv.write_global_config('schema_version = 1\n[rules.style]\ntext = "Global rule"\n')
    loaded = load_config(repo, henv.env)
    assert loaded is not None
    assert loaded.skills["style"].worktree_confined is True
    assert loaded.skills["style"].asset_root == str(repo)
    assert loaded.rules["style"].worktree_confined is False
    report = _report(_check_config(henv, repo))
    assert {(row["kind"], row["id"]) for row in report["resources"]["catalog"]} >= {
        ("skill", "style"),
        ("rule", "style"),
    }
    assert [(row["kind"], row["id"]) for row in report["resources"]["effective"]] == [
        ("skill", "style")
    ]

    outside = henv.root / "outside"
    outside.mkdir()
    reused = resolve_effective(
        loaded, effective_cwd=str(outside), env=henv.env, raise_on_denied=False
    )
    assert reused.denial_reason == "project_opt_in_required:resource"
    assert not reused.skills_enabled
    (outside / "sheba.toml").write_text(config)
    denied = _check_config(henv, outside)
    _assert_exit(denied, 4)
    assert json.loads(denied.stderr)["error"]["code"] == "not_in_git_repo"


def test_phase3_resource_and_model_toggle_precedence_tracks_exact_fields(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    from sheba.config import load_config
    from sheba.policy import resolve_effective

    henv = hermetic_env
    clone_id = _granted_clone(_grant(henv, repo), repo)
    machine = henv.sheba_config_dir / "host.toml"
    machine.write_text(
        machine.read_text()
        + f'''
[clone_overrides."{clone_id}"]
rules_disable = ["review", "clone-rule"]
default_model = "fast"
'''
    )
    henv.write_global_config("""
schema_version = 1
[defaults]
model = "fast"
[providers.public]
protocol = "openai-compatible"
auth_kind = "none"
[models.fast]
provider = "public"
remote_id = "fast"
[rules.declaration-rule]
text = "default"
enabled_by_default = true
[rules.project-rule]
text = "project"
[rules.host-rule]
text = "host"
[rules.clone-rule]
text = "clone"
[rules.review]
text = "review"
enabled_by_default = true
[profiles.review]
host = "pi"
default_model = "fast"
rules = ["review"]
""")
    (repo / "sheba.toml").write_text("""
schema_version = 1
default_model = "fast"
rules_enable = ["project-rule", "host-rule", "clone-rule"]
rules_disable = ["review"]
[hosts.pi]
default_model = "fast"
rules_enable = ["review"]
rules_disable = ["host-rule"]
""")
    report = _report(_check_config(henv, repo, "--profile", "review"))
    provenance = report["declared"]["provenance"]
    assert {
        key: (provenance[key]["value"], provenance[key]["source_field"])
        for key in (
            "rule:declaration-rule",
            "rule:project-rule",
            "rule:host-rule",
            "rule:clone-rule",
            "rule:review",
        )
    } == {
        "rule:declaration-rule": (True, "rules.declaration-rule.enabled_by_default"),
        "rule:project-rule": (True, "rules_enable"),
        "rule:host-rule": (False, "hosts.pi.rules_disable"),
        "rule:clone-rule": (False, f"clone_overrides.{clone_id}.rules_disable"),
        "rule:review": (True, "profiles.review.rules"),
    }
    assert {row["id"] for row in report["resources"]["effective"]} == {
        "declaration-rule",
        "project-rule",
        "review",
    }
    without_profile = _report(_check_config(henv, repo))
    provenance = without_profile["declared"]["provenance"]
    assert provenance["rule:review"]["source_field"] == f"clone_overrides.{clone_id}.rules_disable"
    config = load_config(repo, henv.env)
    for profile, source_field in (
        ("review", "profiles.review.default_model"),
        (None, f"clone_overrides.{clone_id}.default_model"),
    ):
        result = resolve_effective(
            config, effective_cwd=str(repo), env=henv.env, cli_profile=profile
        )
        assert result.provenance["model"].value == "fast"
        assert result.provenance["model"].source_field == source_field


@pytest.mark.parametrize(
    ("preset", "code"),
    [
        ('extends = ["other"]', 2),
        ('skills = [["hidden-skill"]]', 2),
        ('skills = [{ id = "hidden-skill" }]', 2),
        ('skills = ["@other"]', 2),
        ('skills = ["hidden-skill"]\nskills_disable = ["hidden-skill"]', 2),
        ('skills = ["hidden-skill", "unknown-skill"]', 3),
        ('skills_disable = ["unknown-skill"]', 3),
    ],
)
def test_phase3_profile_presets_are_flat_and_validate_before_host_filtering(
    hermetic_env: HermeticEnv, repo: Path, preset: str, code: int
) -> None:
    hermetic_env.write_global_config(f"""
[skills.hidden-skill]
path = "unopened"
hosts = ["agy"]
[profiles.review]
host = "pi"
{preset}
""")
    _assert_exit(_check_config(hermetic_env, repo, "--profile", "review"), code)


@pytest.mark.parametrize(
    ("section", "base", "override", "switch_root"),
    [
        ("skills", 'path = "skills/example"', 'path = "local/example"', True),
        ("rules", 'text = "base"', 'text = "override"', False),
        ("mcps", 'transport = "stdio"\ncommand = "bin/mcp"', 'command = "bin/local"', True),
        ("mcps", 'transport = "stdio"\ncommand = "bin/mcp"', 'args = ["--readonly"]', False),
        ("mcps", 'transport = "stdio"\ncommand = "bin/mcp"', 'env_ref = "token"', False),
        ("mcps", 'transport = "stdio"\ncommand = "bin/mcp"', 'env_var = "LOCAL_TOKEN"', False),
        (
            "mcps",
            'transport = "streamable-http"\nendpoint_ref = "base"',
            'endpoint_ref = "override"',
            False,
        ),
    ],
)
def test_phase3_machine_override_defaults_private_and_preserves_path_origin(
    hermetic_env: HermeticEnv, repo: Path, section: str, base: str, override: str, switch_root: bool
) -> None:
    from sheba.config import load_config

    henv = hermetic_env
    henv.write_global_config(f"""
[{section}.example]
{base}
[providers.base]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://example.invalid/base"
""")
    henv.write_host_toml(f"""
[{section}.example]
{override}
[mcp_env.token]
env_var = "EXAMPLE_TOKEN"
[providers.override]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://example.invalid/override"
""")
    loaded = load_config(repo, henv.env)
    assert loaded is not None
    item = getattr(loaded, section)["example"]
    assert item.visibility == "granted-projects"
    assert item.asset_root == str(henv.sheba_config_dir if switch_root else henv.sheba_global_dir)
    field = override.split(" = ")[0]
    assert item.field_provenance[field].source_field == f"{section}.example.{field}"
    assert item.field_provenance[field].source_layer == "machine"
    if field == "args":
        assert item.command == "bin/mcp"
        assert item.field_provenance["command"].source_layer == "global"


@pytest.mark.parametrize(
    ("auth", "base_url", "mcp_fields", "code"),
    [
        ("oauth", True, "", 2),
        ("none", False, "", 2),
        ("api-key", True, 'env_ref = "token"', 2),
        ("api-key", True, 'env_var = "OTHER_TOKEN"', 2),
        ("none", True, 'env_var = "SAME_TOKEN"', 2),
        ("none", True, 'env_var = "OTHER_TOKEN"\nenv_ref = "token"', 2),
        ("none", True, 'env_ref = "missing"', 3),
        ("none", True, "args = []", 2),
        ("none", True, 'env_ref = "token"', 0),
    ],
)
def test_phase3_http_mcp_has_one_credential_source_and_a_supported_endpoint(
    hermetic_env: HermeticEnv, repo: Path, auth: str, base_url: bool, mcp_fields: str, code: int
) -> None:
    url = 'base_url = "https://example.invalid/mcp"' if base_url else ""
    hermetic_env.write_host_toml(f'''
[providers.endpoint]
protocol = "openai-compatible"
auth_kind = "{auth}"
{url}
[mcp_env.token]
env_var = "SAME_TOKEN"
[mcps.token]
transport = "streamable-http"
endpoint_ref = "endpoint"
{mcp_fields}
''')
    _assert_exit(_check_config(hermetic_env, repo), code)


def test_phase3_resource_grants_require_the_entire_dependency_closure(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    from sheba.config import load_config
    from sheba.policy import resolve_effective

    henv = hermetic_env
    henv.write_host_toml("""
[providers.private-gateway]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://example.invalid/mcp"
[mcp_env.private-binding]
env_var = "TEST_MCP_TOKEN"
[mcps.internal-tasks]
transport = "streamable-http"
endpoint_ref = "private-gateway"
env_ref = "private-binding"
[rules.internal-style]
text = "example"
[skills.internal-guide]
path = "internal-guide"
""")
    guide = henv.sheba_config_dir / "internal-guide"
    guide.mkdir()
    (guide / "SKILL.md").write_text("Internal guide\n")
    (repo / "sheba.toml").write_text("""
schema_version = 1
mcps_enable = ["internal-tasks"]
rules_enable = ["internal-style"]
skills_enable = ["internal-guide"]
""")
    scopes = (
        "mcp:internal-tasks",
        "mcp_env:private-binding",
        "provider:private-gateway",
        "rule:internal-style",
        "skill:internal-guide",
    )
    for index in range(len(scopes)):
        if index:
            _assert_exit(_grant(henv, repo, *scopes[:index]), 0)
        denied = _check_config(henv, repo)
        _assert_exit(denied, 4)
        prefix = "grant_scope_missing" if index else "grant_required"
        assert json.loads(denied.stderr)["error"]["code"] == f"{prefix}:resource"
        _assert_no_echo(
            denied,
            "internal-tasks",
            "private-binding",
            "private-gateway",
            "internal-style",
            "internal-guide",
        )

    for grant_scopes in (scopes, ("*",)):
        _assert_exit(_grant(henv, repo, *grant_scopes), 0)
        loaded = load_config(repo, henv.env)
        effective = resolve_effective(loaded, effective_cwd=str(repo), env=henv.env)
        assert effective.required_private_scopes == {
            ("mcp", "internal-tasks"): tuple(sorted(scopes[:3])),
            ("rule", "internal-style"): (scopes[3],),
            ("skill", "internal-guide"): (scopes[4],),
        }
        assert "TEST_MCP_TOKEN" not in effective.env_vars_to_scrub
        report = _report(_check_config(henv, repo))
        assert report["resources"]["effective_footprint"]["skill_body_bytes"] == 15


def test_phase3_project_opt_in_requires_explicit_selection(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    hermetic_env.write_global_config("""
[rules.optional-rule]
visibility = "project-opt-in"
enabled_by_default = true
text = "only after opt-in"
""")
    denied = _check_config(hermetic_env, repo)
    _assert_exit(denied, 4)
    assert json.loads(denied.stderr)["error"]["code"] == "project_opt_in_required:resource"
    (repo / "sheba.toml").write_text('schema_version = 1\nrules_enable = ["optional-rule"]\n')
    report = _report(_check_config(hermetic_env, repo))
    assert [row["id"] for row in report["resources"]["effective"]] == ["optional-rule"]


def test_phase3_duplicate_env_names_and_daemon_resource_closure(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    from sheba.config import load_config
    from sheba.policy import resolve_effective

    henv = hermetic_env
    henv.write_host_toml("""
[providers.public-endpoint]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "DUPLICATE_TOKEN"
base_url = "https://example.invalid/mcp"
visibility = "public"
[mcp_env.explicit]
env_var = "DUPLICATE_TOKEN"
visibility = "public"
[mcps.direct-private]
transport = "stdio"
command = "bin/mcp"
env_var = "DUPLICATE_TOKEN"
[mcps.public-mcp]
transport = "streamable-http"
endpoint_ref = "public-endpoint"
visibility = "public"
[profiles.review]
host = "codex"
mcps = ["public-mcp"]
""")
    loaded = load_config(repo, henv.env)
    single = resolve_effective(loaded, effective_cwd=str(repo), env=henv.env)
    assert single.env_vars_to_scrub == {"DUPLICATE_TOKEN"}
    _assert_exit(_grant(henv, repo, "mcp:direct-private", "mcp_env:direct-private"), 0)
    loaded = load_config(repo, henv.env)
    single = resolve_effective(loaded, effective_cwd=str(repo), env=henv.env)
    assert not single.env_vars_to_scrub
    daemon = resolve_effective(
        loaded,
        effective_cwd=str(repo),
        env=henv.env,
        cli_profile="review",
        reused_daemon_public_only=True,
    )
    assert daemon.env_vars_to_scrub == {"DUPLICATE_TOKEN"}
    assert [item.id for item in daemon.mcps_enabled] == ["public-mcp"]
    machine = henv.sheba_config_dir / "host.toml"
    machine.write_text(
        machine.read_text().replace('visibility = "public"', 'visibility = "granted-projects"', 1)
    )
    loaded = load_config(repo, henv.env)
    daemon = resolve_effective(
        loaded,
        effective_cwd=str(repo),
        env=henv.env,
        cli_profile="review",
        reused_daemon_public_only=True,
        raise_on_denied=False,
    )
    assert daemon.denial_reason == "reused_daemon_requires_public:resource"


def test_phase3_legacy_denial_keeps_model_scope_without_echoing_private_mcp_scope(
    hermetic_env: HermeticEnv, repo: Path
) -> None:
    henv = hermetic_env
    henv.write_host_toml("""
[providers.public]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"
[models.legacy-private]
provider = "public"
remote_id = "fast"
[mcps.internal-tool]
transport = "stdio"
command = "bin/tool"
env_var = "INTERNAL_TOOL_TOKEN"
""")
    _assert_exit(_grant(henv, repo, "mcp_env:internal-tool"), 0)
    allowed = _check_config(henv, repo)
    assert _report(allowed)["declared"]["grant"]["scopes"] == []
    denied = _check_config(henv, repo, "--model", "legacy-private")
    _assert_exit(denied, 4)
    assert json.loads(denied.stderr)["error"]["code"] == "grant_scope_missing:model:legacy-private"
    for result in (allowed, denied):
        _assert_no_echo(result, "internal-tool", "INTERNAL_TOOL_TOKEN")


def _phase6_model_set(env, repo, monkeypatch, capsys, model="public-fast", *flags, scope="project"):
    from sheba.cli import main

    with monkeypatch.context() as context:
        context.chdir(repo)
        with patch.dict(os.environ, env.env, clear=True):
            code = main(["model", "set", model, "--scope", scope, *flags, "--json"])
    return code, capsys.readouterr()


def _phase6_model_result(code, captured, status, key, *, winner="public-fast", source=None):
    assert code == 0, captured.err
    assert captured.err == ""
    report = json.loads(captured.out)
    assert report["schema_version"] == 1 and report["status"] == status
    assert report["saved_declaration"] == {"layer": "project", "key": key, "model": "public-fast"}
    source_layer, source_field = source or ("project", key)
    assert report["effective_next_launch"] == {
        "host": "pi",
        "model": winner,
        "provider": "public_default",
        "source_layer": source_layer,
        "source_label": {
            "project": "project:sheba.toml",
            "machine_clone": "clone_override",
            "profile": "profile:review",
        }[source_layer],
        "source_field": source_field,
    }
    assert report["shadowed"] == (source is not None)
    return report


@pytest.mark.parametrize("explicit_host", [False, True])
def test_phase6_model_set_creates_project_declaration_at_worktree_root(
    hermetic_env, repo, public_catalog, monkeypatch, capsys, explicit_host
) -> None:
    nested = repo / "nested"
    nested.mkdir()
    flags = ["--cwd", str(nested)]
    if explicit_host:
        flags.extend(("--host", "pi"))
    report = _phase6_model_result(
        *_phase6_model_set(
            hermetic_env, hermetic_env.root, monkeypatch, capsys, "public-fast", *flags
        ),
        "created",
        "hosts.pi.default_model" if explicit_host else "default_model",
    )
    path = repo / "sheba.toml"
    assert report["path"] == str(path)
    expected = (
        {"hosts": {"pi": {"default_model": "public-fast"}}}
        if explicit_host
        else {"default_model": "public-fast"}
    )
    assert _load_host_toml(path) == {"schema_version": 1, **expected}
    assert stat.S_IMODE(path.stat().st_mode) == 0o644
    assert not (nested / path.name).exists()


def test_phase6_installed_model_set_only_writes_the_project_and_state_lock(
    hermetic_env, repo, public_catalog, audited_sheba_entrypoint
) -> None:
    henv = hermetic_env
    canaries = create_canary_files(henv)
    trusted_before = _snapshot(henv.sheba_config_dir)
    result, events = audited_sheba_entrypoint(
        ["model", "set", "public-fast", "--scope", "project", "--json"], henv.env, cwd=repo
    )

    assert not result.stderr
    report = _report(result)
    assert report["status"] == "created" and report["shadowed"] is False
    assert report["effective_next_launch"]["model"] == "public-fast"
    path = repo / "sheba.toml"
    assert report["path"] == str(path)
    assert path.read_bytes() == b'schema_version = 1\ndefault_model = "public-fast"\n'
    assert _snapshot(henv.sheba_config_dir) == trusted_before
    assert {Path(event.resolved_path or event.path) for event in events}.isdisjoint(
        canaries.all_paths
    )
    lock = henv.sheba_state_dir / "state.lock"
    writes = {Path(event.resolved_path or event.path) for event in events if event.write_capable}
    assert lock in writes
    [staged] = writes - {lock}
    assert staged.parent == repo and staged.name.startswith(".sheba-tmp-")
    assert not staged.exists()
    assert set(henv.sheba_state_dir.iterdir()) == {lock}


@pytest.mark.parametrize(
    "alias",
    ["global-lexical", "global-symlink", "global-hardlink", "machine-lexical", "global-dir"],
)
def test_phase6_model_set_denies_project_destination_aliasing_trusted_config(
    hermetic_env, repo, public_catalog, monkeypatch, capsys, alias
) -> None:
    from sheba.config import load_config

    henv = hermetic_env
    destination = repo / "sheba.toml"
    destination.write_bytes(b"schema_version = 1\n")
    if alias == "machine-lexical":
        henv.env["SHEBA_HOST_CONFIG"] = str(destination)
        repo.chmod(0o700)
        destination.chmod(0o600)
    else:
        machine = """
[providers.public_default]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"

[models.public-fast]
provider = "public_default"
remote_id = "public-fast"
visibility = "public"
"""
        trusted = henv.root / "trusted-global"
        if alias == "global-dir":
            trusted.mkdir()
            machine = f'[global]\ndir = "{trusted}"\n' + machine
            global_config = trusted / "config.toml"
            global_config.write_bytes(destination.read_bytes())
            henv.write_host_toml(machine)
            config = load_config(repo, henv.env)
            assert config is not None and config.global_path == str(global_config)
            global_config.unlink()
            global_config.hardlink_to(destination)
        else:
            if alias == "global-lexical":
                trusted = destination
            elif alias == "global-symlink":
                trusted.symlink_to(destination)
            else:
                trusted.hardlink_to(destination)
            henv.env["SHEBA_GLOBAL_CONFIG"] = str(trusted)
            henv.write_host_toml(machine)

    before = _snapshot(henv.root)
    code, captured = _phase6_model_set(henv, repo, monkeypatch, capsys)
    assert code == 4 and captured.out == ""
    assert json.loads(captured.err)["error"]["code"] == "project_config_destination_conflict"
    assert _snapshot(henv.root) == before


def test_phase6_model_set_denies_destination_inside_projection(
    hermetic_env, public_catalog, monkeypatch, capsys
) -> None:
    henv = hermetic_env
    projected = henv.sheba_state_dir / "projected"
    worktree = init_git_repo(projected / "worktree", env=henv.env)
    before = _snapshot(henv.root)

    code, captured = _phase6_model_set(henv, worktree, monkeypatch, capsys)
    assert code == 4 and captured.out == ""
    assert json.loads(captured.err)["error"]["code"] == "project_config_destination_conflict"
    assert _snapshot(henv.root) == before


def test_phase6_model_set_rechecks_destination_ownership_inside_lock(
    hermetic_env, repo, public_catalog, monkeypatch, capsys
) -> None:
    from sheba import safeio

    henv = hermetic_env
    path = repo / "sheba.toml"
    original = b"schema_version = 1\n"
    path.write_bytes(original)
    trusted = henv.sheba_global_dir / "config.toml"
    lock = safeio.acquire_state_lock

    @contextmanager
    def alias_before_locked_read(*args, **kwargs):
        with lock(*args, **kwargs) as fd:
            trusted.unlink()
            trusted.hardlink_to(path)
            yield fd

    monkeypatch.setattr(safeio, "acquire_state_lock", alias_before_locked_read)
    code, captured = _phase6_model_set(henv, repo, monkeypatch, capsys)
    assert code == 4 and captured.out == ""
    assert json.loads(captured.err)["error"]["code"] == "project_config_destination_conflict"
    assert os.path.samefile(path, trusted) and path.read_bytes() == original
    assert not list(repo.glob(".sheba-tmp-*"))


@pytest.mark.parametrize("scope", ["global", "machine", "invalid"])
def test_phase6_model_set_rejects_non_project_scopes(
    hermetic_env, repo, public_catalog, monkeypatch, capsys, scope
) -> None:
    before = _snapshot(hermetic_env.root)
    code, captured = _phase6_model_set(hermetic_env, repo, monkeypatch, capsys, scope=scope)
    assert code == 2 and captured.out == ""
    assert _snapshot(hermetic_env.root) == before


@pytest.mark.parametrize(
    "model", ["bad fixture identifier", "-".join(("sk", "fixture", "model", "91234567"))]
)
def test_phase6_model_set_rejects_invalid_or_credential_shaped_model(
    hermetic_env, repo, public_catalog, monkeypatch, capsys, model
) -> None:
    code, captured = _phase6_model_set(hermetic_env, repo, monkeypatch, capsys, model)
    assert code == 2 and captured.out == "" and model not in captured.err
    assert not (repo / "sheba.toml").exists() and not hermetic_env.sheba_state_dir.exists()


@pytest.mark.parametrize("kind", ["outside", "copied-linked-worktree"])
def test_phase6_model_set_requires_verified_git_worktree(
    hermetic_env, repo, public_catalog, monkeypatch, capsys, kind
) -> None:
    cwd = hermetic_env.root / "unregistered"
    if kind == "copied-linked-worktree":
        linked = add_linked_worktree(repo, hermetic_env.root / "linked", env=hermetic_env.env)
        shutil.copytree(linked, cwd)
    else:
        cwd.mkdir()
    before = _snapshot(hermetic_env.root)
    code, captured = _phase6_model_set(hermetic_env, cwd, monkeypatch, capsys)
    assert code == 4 and captured.out == ""
    assert (
        json.loads(captured.err)["error"]["code"]
        == {"outside": "not_in_git_repo", "copied-linked-worktree": "copied_linked_worktree"}[kind]
    )
    assert _snapshot(hermetic_env.root) == before


@pytest.mark.parametrize("kind", ["unknown", "model-host", "provider-host"])
def test_phase6_model_set_requires_host_eligible_model_and_provider(
    hermetic_env, repo, public_catalog, monkeypatch, capsys, kind
) -> None:
    if kind != "unknown":
        path = hermetic_env.sheba_global_dir / "config.toml"
        with path.open("a") as stream:
            stream.write(
                '\n[providers.agy-only]\nprotocol = "openai-compatible"\nauth_kind = "none"\n'
                'hosts = ["agy"]\n'
                '\n[models.agy-model]\nremote_id = "agy-model"\nprovider = "public_default"\n'
                'hosts = ["agy"]\n'
                '\n[models.agy-route]\nremote_id = "agy-route"\nprovider = "agy-only"\n'
            )
    model = {"unknown": "absent-model", "model-host": "agy-model", "provider-host": "agy-route"}[
        kind
    ]
    code, captured = _phase6_model_set(
        hermetic_env, repo, monkeypatch, capsys, model, "--host", "pi"
    )
    assert code == 3 and captured.out == ""
    assert not (repo / "sheba.toml").exists() and not hermetic_env.sheba_state_dir.exists()


@pytest.mark.parametrize("private", ["requested-model", "requested-provider", "winner"])
def test_phase6_model_set_denies_private_requested_or_effective_model_without_mutation(
    hermetic_env, repo, public_catalog, private_catalog, monkeypatch, capsys, private
) -> None:
    if private == "requested-provider":
        private_catalog.write_text(private_catalog.read_text() + '\nvisibility = "public"\n')
    project = repo / "sheba.toml"
    winner = "corp-fast" if private == "winner" else "public-fast"
    project.write_text(f'schema_version = 1\n[hosts.pi]\ndefault_model = "{winner}"\n')
    requested = "public-fast" if private == "winner" else "corp-fast"
    before = _snapshot(hermetic_env.root)
    code, captured = _phase6_model_set(hermetic_env, repo, monkeypatch, capsys, requested)
    assert code == 4 and captured.out == ""
    assert json.loads(captured.err)["error"]["code"].startswith("grant_required:")
    assert _snapshot(hermetic_env.root) == before


def test_phase6_model_set_uses_candidate_project_declaration_as_opt_in(
    hermetic_env, repo, public_catalog, monkeypatch, capsys
) -> None:
    hermetic_env.write_host_toml(
        _CORP_PROVIDER
        + 'visibility = "project-opt-in"\n'
        + _CORP_MODEL
        + 'visibility = "project-opt-in"\n'
    )
    (repo / "sheba.toml").write_text(
        'schema_version = 1\n[hosts.pi]\ndefault_model = "public-fast"\n'
    )
    code, captured = _phase6_model_set(hermetic_env, repo, monkeypatch, capsys, "corp-fast")
    assert code == 0 and captured.err == ""
    report = json.loads(captured.out)
    assert report["saved_declaration"]["model"] == "corp-fast" and report["shadowed"]
    assert report["effective_next_launch"]["model"] == "public-fast"


@pytest.mark.parametrize("winner_layer", ["host", "clone", "profile"])
@pytest.mark.parametrize("equal_value", [False, True])
def test_phase6_model_set_tracks_exact_shadowing_field(
    hermetic_env, repo, public_catalog, monkeypatch, capsys, winner_layer, equal_value
) -> None:
    winner = "public-fast" if equal_value else "public-review"
    with (hermetic_env.sheba_global_dir / "config.toml").open("a") as stream:
        stream.write(
            '\n[models.public-review]\nremote_id = "review"\nprovider = "public_default"\n'
            f'\n[profiles.review]\nhost = "pi"\ndefault_model = "{winner}"\n'
        )
    project = repo / "sheba.toml"
    original = b"schema_version = 1\n"
    if winner_layer == "host":
        original += f'[hosts.pi]\ndefault_model = "{winner}"\n'.encode()
        source = ("project", "hosts.pi.default_model")
    elif winner_layer == "clone":
        clone_id = _granted_clone(_grant(hermetic_env, repo), repo)
        host_toml = hermetic_env.sheba_config_dir / "host.toml"
        with host_toml.open("a") as stream:
            stream.write(f'\n[clone_overrides.{clone_id}]\ndefault_model = "{winner}"\n')
        source = ("machine_clone", f"clone_overrides.{clone_id}.default_model")
    else:
        original += b'default_profile = "review"\n'
        source = ("profile", "profiles.review.default_model")
    project.write_bytes(original)
    _phase6_model_result(
        *_phase6_model_set(hermetic_env, repo, monkeypatch, capsys),
        "updated",
        "default_model",
        winner=winner,
        source=source,
    )
    assert _load_host_toml(project)["default_model"] == "public-fast"

    result = run_sheba_subprocess(
        ["model", "status", "--host", "pi", "--json"], hermetic_env.env, cwd=repo
    )
    assert result.returncode == 0, result.stderr
    active = json.loads(result.stdout)["active"]
    assert active["model"] == winner
    assert active["provenance"]["model"]["source_field"] == source[1]


@pytest.mark.parametrize(
    "layout", ["top", "host-table", "dotted", "inline", "new-host", "inline-insert"]
)
def test_phase6_model_set_preserves_project_bytes_and_mode(
    hermetic_env, repo, public_catalog, monkeypatch, capsys, layout
) -> None:
    path = repo / "sheba.toml"
    prefix = b"# heading\r\nschema_version = 1  # schema\r\n"
    declarations = {
        "top": b"default_model = 'old'  # selector\r\n[hosts.codex]\n",
        "host-table": b"[ 'hosts' . \"pi\" ] # heading\r\n'default_model'  = 'old'  # selector\r\n",
        "dotted": b"hosts.pi.default_model = 'old' # selector\r\n",
        "inline": b"hosts = { pi = {default_model = 'old'}, codex = {} } # selector\r\n",
        "new-host": b"[hosts.codex] # unrelated table\r\n",
        "inline-insert": b"hosts = { pi = {}, codex = {} } # selectors\r\n",
    }
    original = prefix + declarations[layout].replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    path.write_bytes(original)
    path.chmod(0o640)
    flags = [] if layout == "top" else ["--host", "pi"]
    _phase6_model_result(
        *_phase6_model_set(hermetic_env, repo, monkeypatch, capsys, "public-fast", *flags),
        "updated",
        "hosts.pi.default_model" if flags else "default_model",
    )
    updated = path.read_bytes()
    assert b"\n" not in updated.replace(b"\r\n", b"")
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    if b"'old'" in original:
        assert updated == original.replace(b"'old'", b"'public-fast'")
    elif layout == "new-host":
        assert updated.startswith(original) and b"[hosts.pi]" in updated
    else:
        assert updated.startswith(prefix + b"hosts = { pi = {")
        assert updated.endswith(b"}, codex = {} } # selectors\r\n")


def test_phase6_model_set_unchanged_calls_no_lock_or_writer(
    hermetic_env, repo, public_catalog, monkeypatch, capsys
) -> None:
    from sheba import safeio

    path = repo / "sheba.toml"
    path.write_text('schema_version = 1\ndefault_model = "public-fast" # leave intact\n')
    before = _snapshot(hermetic_env.root)

    def unexpected(*_args, **_kwargs):
        pytest.fail("unchanged edit called the lock or writer")

    for function in ("acquire_state_lock", "exclusive_create_bytes", "atomic_write_bytes"):
        monkeypatch.setattr(safeio, function, unexpected)
    _phase6_model_result(
        *_phase6_model_set(hermetic_env, repo, monkeypatch, capsys), "unchanged", "default_model"
    )
    assert _snapshot(hermetic_env.root) == before


def test_phase6_model_set_staged_creation_does_not_clobber_concurrent_creator(
    hermetic_env, repo, public_catalog, monkeypatch, capsys
) -> None:
    from sheba import safeio

    path = repo / "sheba.toml"
    external = b"schema_version = 1 # from another creator\n"
    publish = safeio._publish_staged_at
    competed = False

    def compete(dir_fd, temp_name, target_name, identity, **kwargs):
        nonlocal competed
        if target_name == path.name:
            assert kwargs["allow_existing"] is False
            assert not path.exists()
            path.write_bytes(external)
            competed = True
        return publish(dir_fd, temp_name, target_name, identity, **kwargs)

    monkeypatch.setattr(safeio, "_publish_staged_at", compete)
    code, captured = _phase6_model_set(hermetic_env, repo, monkeypatch, capsys)
    assert competed and code == 4 and captured.out == ""
    assert path.read_bytes() == external
    assert not list(repo.glob(".sheba-tmp-*"))


@pytest.mark.parametrize("existing", [False, True], ids=["create", "replace"])
def test_phase6_model_set_lock_free_reader_never_sees_partial_file(
    hermetic_env, repo, public_catalog, monkeypatch, capsys, existing
) -> None:
    from concurrent.futures import ThreadPoolExecutor

    path = repo / "sheba.toml"
    original = b'schema_version = 1\ndefault_model = "public-alt"\n' if existing else None
    if original is not None:
        path.write_bytes(original)
        path.chmod(0o640)
    expected = b'schema_version = 1\ndefault_model = "public-fast"\n'
    write = os.write
    staged = None

    def read_visible():
        try:
            return path.read_bytes()
        except FileNotFoundError:
            return None

    with ThreadPoolExecutor(max_workers=1) as reader:

        def pause_after_partial_write(fd, data):
            nonlocal staged
            if bytes(data) != expected:
                return write(fd, data)
            prefix = data[: len(data) // 2]
            written = write(fd, prefix)
            staged = os.fstat(fd)
            assert written == staged.st_size == len(prefix)
            [temp] = repo.glob(".sheba-tmp-*")
            assert os.path.samestat(staged, temp.stat())
            assert reader.submit(read_visible).result(timeout=5) == original
            return written

        monkeypatch.setattr(os, "write", pause_after_partial_write)
        _phase6_model_result(
            *_phase6_model_set(hermetic_env, repo, monkeypatch, capsys),
            "updated" if existing else "created",
            "default_model",
        )
        assert reader.submit(read_visible).result(timeout=5) == expected
    assert staged is not None and os.path.samestat(staged, path.stat())
    assert stat.S_IMODE(path.stat().st_mode) == (0o640 if existing else 0o644)


@pytest.mark.parametrize("failure", ["moved", "io-error"])
def test_phase6_model_set_rechecks_worktree_identity_inside_lock(
    hermetic_env, repo, public_catalog, monkeypatch, capsys, failure
) -> None:
    from sheba import safeio

    moved = repo.with_name("moved-worktree")
    lock = safeio.acquire_state_lock
    get_stat = os.stat

    def broken_stat(path, *args, **kwargs):
        if path == str(repo):
            raise OSError(errno.EIO, "synthetic worktree I/O error")
        return get_stat(path, *args, **kwargs)

    @contextmanager
    def change_worktree(*args, **kwargs):
        with lock(*args, **kwargs) as fd, monkeypatch.context() as fault:
            if failure == "moved":
                repo.rename(moved)
            else:
                fault.setattr(os, "stat", broken_stat)
            yield fd

    monkeypatch.setattr(safeio, "acquire_state_lock", change_worktree)
    code, captured = _phase6_model_set(hermetic_env, repo, monkeypatch, capsys)
    assert code == (4 if failure == "moved" else 6) and captured.out == ""
    if failure == "moved":
        assert json.loads(captured.err)["error"]["code"] == "worktree_changed"
    assert not (repo / "sheba.toml").exists() and not (moved / "sheba.toml").exists()


@pytest.mark.parametrize("change", ["bytes", "mode", "inode"])
def test_phase6_model_set_rejects_concurrent_edit_under_state_lock(
    hermetic_env, repo, public_catalog, monkeypatch, capsys, change
) -> None:
    from sheba import safeio

    path = repo / "sheba.toml"
    original = b"schema_version = 1\n"
    external = b"schema_version = 1 # externally changed\n"
    path.write_bytes(original)
    lock = safeio.acquire_state_lock

    @contextmanager
    def edit_before_locked_read(*args, **kwargs):
        with lock(*args, **kwargs) as fd:
            if change == "mode":
                path.chmod(0o600)
            elif change == "inode":
                alternate = path.with_name("alternate.toml")
                alternate.write_bytes(original)
                alternate.replace(path)
            else:
                path.write_bytes(external)
            yield fd

    monkeypatch.setattr(safeio, "acquire_state_lock", edit_before_locked_read)
    code, captured = _phase6_model_set(hermetic_env, repo, monkeypatch, capsys)
    assert code == 4 and captured.out == ""
    assert path.read_bytes() == (external if change == "bytes" else original)
    if change == "mode":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_phase6_model_set_rechecks_shadowing_winner_grant_inside_lock(
    hermetic_env, repo, public_catalog, private_catalog, monkeypatch, capsys
) -> None:
    from sheba import safeio

    env = hermetic_env
    clone_id = _granted_clone(_grant(env, repo, *_CORP_SCOPES), repo, scopes=_CORP_SCOPES)
    path = repo / "sheba.toml"
    original = b'schema_version = 1\n[hosts.pi]\ndefault_model = "corp-fast"\n'
    path.write_bytes(original)
    before = path.stat()
    lock = safeio.acquire_state_lock

    @contextmanager
    def revoke_winner_scope(*args, **kwargs):
        with lock(*args, **kwargs) as fd:
            doc = private_catalog.read_text()
            assert tomllib.loads(doc)["grants"][clone_id]["scopes"] == list(_CORP_SCOPES)
            assert '"model:corp-fast", "provider:corp"' in doc
            private_catalog.write_text(
                doc.replace('"model:corp-fast", "provider:corp"', '"model:corp-fast"')
            )
            yield fd

    monkeypatch.setattr(safeio, "acquire_state_lock", revoke_winner_scope)
    code, captured = _phase6_model_set(env, repo, monkeypatch, capsys)
    assert code == 4 and captured.out == ""
    assert json.loads(captured.err)["error"]["code"] == "grant_scope_missing:provider:corp"
    assert path.read_bytes() == original
    assert os.path.samestat(path.stat(), before) and path.stat().st_mode == before.st_mode


def test_phase6_model_set_leaves_interrupted_projection_bytes_untouched(
    hermetic_env, repo, public_catalog, monkeypatch, capsys
) -> None:
    from sheba.resources import projections
    from sheba.types import (
        HostId,
        ProjectionIndex,
        ProjectionItemRecord,
        ResourceKind,
        SourceLayer,
        Visibility,
    )

    state = hermetic_env.sheba_state_dir
    preparing = projections.build_projection_generation(
        host=HostId.AGY,
        host_version="1.6.2",
        entry_mode="standalone",
        renderer_format_version=1,
        profile_name=None,
        scope_dir=repo,
        items=(
            ProjectionItemRecord(
                "it_0123456789abcdef",
                ResourceKind.RULE,
                "fixture",
                SourceLayer.GLOBAL,
                Visibility.PUBLIC,
                (),
                "1" * 64,
            ),
        ),
        host_writable_native=False,
        generation_id="gen_0123456789abcdef",
    )
    generation = state / "projected" / (projections.canonical_rel_gen_dir(preparing) + ".staging")
    generation.mkdir(parents=True, mode=0o700)
    state.chmod(0o700)
    (generation / "native-config").write_bytes(b"existing partial generation\n")
    index = state / "v1" / "projections.json"
    index.parent.mkdir(mode=0o700)
    raw = projections.serialize_projection_index(ProjectionIndex(generations=(preparing,)))
    assert projections.decode_projection_index(raw).generations == (preparing,)
    index.write_bytes(raw)
    index.chmod(0o600)
    before = (_snapshot(index), _snapshot(state / "projected"))
    _phase6_model_result(
        *_phase6_model_set(hermetic_env, repo, monkeypatch, capsys), "created", "default_model"
    )
    assert (_snapshot(index), _snapshot(state / "projected")) == before


def test_phase6_model_set_redacts_sensitive_path_components(
    hermetic_env, repo, public_catalog, monkeypatch, capsys
) -> None:
    component = "-".join(("sk", "fixture", "path", "987654321"))
    new_root = hermetic_env.root / component
    repo.rename(new_root)
    code, captured = _phase6_model_set(hermetic_env, new_root, monkeypatch, capsys)
    report = _phase6_model_result(code, captured, "created", "default_model")
    assert component not in captured.out + captured.err and "<redacted>" in report["path"]
    assert (new_root / "sheba.toml").exists()


def test_phase6_model_set_rejects_runner_token_shaped_model_id(
    hermetic_env, repo, public_catalog, monkeypatch, capsys
) -> None:
    runner_id = "-".join(("glrt", "fixture", "9876543210"))
    code, captured = _phase6_model_set(hermetic_env, repo, monkeypatch, capsys, model=runner_id)
    assert code == 2 and captured.out == ""
    assert runner_id not in captured.out + captured.err
    assert json.loads(captured.err)["error"]["code"] == "invalid_model"
    assert not (repo / "sheba.toml").exists()


def test_preset_flat_profile_only_after_validation(preset_lab):
    from sheba.config import load_config, preset_instance
    from sheba.presets.planning import resolve_launch
    from sheba.types import HostId, ShebaError

    lab = preset_lab
    h = lab.laptop
    repo = lab.worktrees.main
    h.write_host_toml(f"""schema_version=1
[hosts.pi.instances.a]
root_dir="{h.root}/isolated-a"
visibility="public"
[hosts.pi.instances.b]
root_dir="{h.root}/isolated-b"
""")
    cfg = load_config(repo, h.env)
    with pytest.raises(ShebaError):
        preset_instance(cfg, HostId.PI, None)
    assert preset_instance(cfg, HostId.PI, "a").id == "a"
    args = ["--cwd", str(repo), "hello"]
    plan = resolve_launch("pi-lite", "a", args, h.env, str(h.root))
    assert plan.native.effective_cwd == str(repo) and "hello" in plan.argv
    assert plan.resolution.instance.id == "a"
    assert "pi-lite" not in load_config(repo, h.env).profiles
    with pytest.raises(ShebaError):
        resolve_launch("pi-lite", "b", args, h.env, str(h.root))
    (repo / "sheba.toml").write_text('schema_version=1\n[hosts.pi]\nprofile="pi-lite"\n')
    with pytest.raises(ShebaError):
        resolve_launch("pi-lite", "a", args, h.env, str(h.root))


@pytest.mark.parametrize(
    ("content", "valid"),
    [
        ('skills = ["descriptions", {enabled=false}, true, 512, []]', True),
        ('skills = [{enabled=false}, "descriptions"]', False),
        ('plugins.fixture.mcp_servers.server = [true, {}, "approve", ["one"], ["two"], {}]', True),
        ('plugins.fixture.mcp_servers.server = [true, "approve", ["one"], ["two"], {}]', False),
    ],
)
def test_codex_native_startup_validates_positional_config(content, valid):
    from sheba.hosts.codex import _valid_native_startup_settings

    assert _valid_native_startup_settings((tomllib.loads(content),)) is valid


@pytest.mark.parametrize(
    ("content", "valid"),
    [
        ('otel.exporter = "gateway"', True),
        ('otel.exporter = "invalid"', False),
        ("features.multi_agent_v2.expose_spawn_agent_environment_ids = true", True),
        ('features.multi_agent_v2.expose_spawn_agent_environment_ids = "true"', False),
        ("features.multi_agent_v2.expose_spawn_agent_service_tier = true", True),
        ('features.guardianv3.housekeeper.batch_limit = {mode="tokens", limit=500}', True),
        ('features.guardianv3.housekeeper.batch_limit = {mode="tokens", limit=0}', False),
        ("tui.max_conversation_width = 100", True),
        ("tui.max_conversation_width = 19", False),
    ],
)
def test_codex_0179_schema_validates_native_and_managed_config(content, valid):
    from sheba.hosts.codex import _evaluate_policy_file, _valid_native_startup_settings

    config = tomllib.loads(content)
    assert _valid_native_startup_settings((config,)) is valid
    assert _evaluate_policy_file("managed_config.toml", config) == (
        "enforced" if valid else "unverified"
    )


@pytest.mark.parametrize("target", ["rules", "skills", "mcps", "plugins"])
@pytest.mark.parametrize("selector", ["none", "project", "clone"])
def test_implicit_global_profile_preserves_explicit_opt_in(hermetic_env, repo, target, selector):
    from sheba.config import load_config
    from sheba.policy import resolve_effective

    henv = hermetic_env
    tables = {
        "rules": '[rules.fixture]\ntext = "Fixture"',
        "skills": '[skills.fixture]\npath = "fixture"',
        "mcps": '[mcps.fixture]\ntransport = "stdio"\ncommand = "fixture"',
        "plugins": '[plugins.fixture]\nhost = "pi"\nnative_ref = "ext:fixture"',
    }
    selection = "plugins_enable" if target == "plugins" else target
    henv.write_global_config(f"""schema_version = 1
[defaults.profiles]
pi = "daily"
[profiles.daily]
host = "pi"
{selection} = ["fixture"]
{tables[target]}
visibility = "project-opt-in"
""")
    if target == "skills":
        fixture = henv.sheba_global_dir / "fixture"
        fixture.mkdir()
        (fixture / "SKILL.md").write_text("---\nname: fixture\ndescription: Fixture\n---\n")
    if selector == "project":
        host_scope = "[hosts.pi]\n" if target == "plugins" else ""
        (repo / "sheba.toml").write_text(
            f'schema_version = 1\n{host_scope}{target}_enable = ["fixture"]\n'
        )
    if selector == "clone":
        clone_id = _granted_clone(_grant(henv, repo), repo)
        machine = henv.sheba_config_dir / "host.toml"
        with machine.open("a") as stream:
            stream.write(f'\n[clone_overrides."{clone_id}"]\n{target}_enable = ["fixture"]\n')
    config = load_config(str(repo), henv.env, worktree_root=str(repo))
    resolution = resolve_effective(
        config, effective_cwd=str(repo), env=henv.env, raise_on_denied=False
    )
    expected = "denied" if selector == "none" else "allowed"
    assert resolution.authorization_verdict == expected, resolution.denial_reason


def test_v031_surface_preview_keeps_entry_as_evidence_label(v02_env):
    result = run_sheba_subprocess(
        ["doctor", "--host=pi", "--entry=t3:fixture", "--json"],
        v02_env.env,
        cwd=v02_env.root,
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["entry"] == "t3:fixture"
    assert report["readiness"]["launch"]["surface"] == "terminal-tui"
    assert report["readiness"]["launch"]["approval_owner"] == "native"
    assert report["readiness"]["launch"]["approval_verified"] is False


def test_v031_surface_preview_redacts_credentials_in_selection_and_replay(v02_env):
    tag = "-".join(("sk", "fakesurfacecredential", "00000001234"))
    work = v02_env.root / tag
    work.mkdir()
    v02_env.write_global_config(f"""
schema_version = 1
[profiles.{tag}]
host = "pi"
rules = ["sample-rule"]
[rules.sample-rule]
text = "fixture"
surfaces = ["terminal-tui"]
""")
    for flags in ([], ["--json"]):
        result = run_sheba_subprocess(
            ["check", "--host=pi", "--surface=t3-rpc", "--profile", tag, "-C", str(work), *flags],
            v02_env.env,
            cwd=v02_env.root,
        )
        assert result.returncode == 0, result.stderr
        assert tag not in result.stdout + result.stderr
        if flags:
            report = json.loads(result.stdout)
            assert report["readiness"]["launch"]["components"][0]["scope"] == "rule:sample-rule"
            assert (
                next(
                    item for item in report["resources"]["catalog"] if item["id"] == "sample-rule"
                )["footprint"]
                is None
            )
