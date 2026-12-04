"""L2 launch and write evidence from pinned native hosts in disposable homes."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator, Sequence
from contextlib import ExitStack, contextmanager, nullcontext, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from conftest import (
    HermeticEnv,
    create_codex_fixture_marketplace,
    create_pi_fixture_extension,
    init_git_repo,
    run_sheba_subprocess,
)
from sheba.hosts import get_adapter
from sheba.shims import launch_host
from sheba.types import (
    CapabilityState,
    ConflictOrDeniedError,
    ExecutionStatus,
    HostAdapterCapability,
)

_TIMEOUT = 20
_CODEX_VERSION = "0.172.0"
_PUBLIC_PROVIDER = "public_default"
_MODEL = "fast-v2"
_PUBLIC_URL = "https://public.example.invalid/v1"
_CORP_URL = "https://corp.example.invalid/v1"
_NONPUBLIC_VARS = ("CORP_API_KEY", "CORP_JIRA_TOKEN", "OPTIN_API_KEY")


@pytest.fixture
def tmp_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    # The managed daemon appends a fixed suffix to its absolute Unix socket path.
    return tmp_path_factory.mktemp("host")


class _EvidenceUnavailable(Exception):
    """A prerequisite for observing the native capability is unavailable."""


class _CapabilityUnmet(Exception):
    """The native probe ran and found that the target does not support the capability."""


@dataclass
class _HostEvidence:
    host: str
    version: str | None = None
    binary_sha256: str | None = None
    target: str | None = None


def record_host_evidence(
    request: pytest.FixtureRequest,
    evidence: _HostEvidence,
    execution_status: ExecutionStatus,
    capability_state: CapabilityState,
    reason: str,
) -> None:
    record = {
        "host": evidence.host,
        "execution_status": execution_status,
        "capability_state": capability_state,
        "version": evidence.version,
        "binary_sha256": evidence.binary_sha256,
        "reason": reason,
    }
    if evidence.target is not None:
        record["target"] = evidence.target
    line = json.dumps(record)
    capmanager = request.config.pluginmanager.get_plugin("capturemanager")
    reporter = request.config.pluginmanager.get_plugin("terminalreporter")
    with capmanager.global_and_fixture_disabled() if capmanager is not None else nullcontext():
        if reporter is not None:
            # Quiet pytest may leave a progress marker on the current line.
            reporter.write_line("")
            reporter.write_line(line)
            reporter.flush()
        else:
            sys.__stdout__.write(line + "\n")
            sys.__stdout__.flush()


@contextmanager
def _host_evidence(
    request: pytest.FixtureRequest, host: str, *, target: str | None = None
) -> Iterator[_HostEvidence]:
    evidence = _HostEvidence(host, target=target)
    try:
        yield evidence
    except _EvidenceUnavailable as exc:
        reason = str(exc)
        record_host_evidence(
            request, evidence, ExecutionStatus.BLOCKED, CapabilityState.UNVERIFIED, reason
        )
        pytest.skip(f"BLOCKED/unverified: {reason}")
    except _CapabilityUnmet as exc:
        record_host_evidence(
            request, evidence, ExecutionStatus.PASS, CapabilityState.UNMET, str(exc)
        )
    except (Exception, pytest.fail.Exception) as exc:
        reason = str(exc).strip().partition("\n")[0] or type(exc).__name__
        record_host_evidence(
            request, evidence, ExecutionStatus.FAIL, CapabilityState.FAILED, reason
        )
        raise
    else:
        reason = (
            "Verified exclusive write window, state-changing sync and native reload"
            if target is not None
            else "Verified launch and plugin toggle"
        )
        record_host_evidence(
            request, evidence, ExecutionStatus.PASS, CapabilityState.PASSED, reason
        )


def _host_binary(host: str) -> Path:
    variable = f"SHEBA_TEST_{host.upper()}_BIN"
    configured = os.environ.get(variable)
    candidate = configured or (shutil.which("codex") if host == "codex" else None)
    if candidate is None:
        reason = f"{variable} is unset"
        if host == "codex":
            reason += " and codex was not found on PATH"
        raise _EvidenceUnavailable(reason)
    path = Path(candidate).absolute()
    try:
        is_exec = path.is_file() and os.access(path, os.X_OK)
    except OSError as exc:
        source = variable if configured else "codex on PATH"
        raise _EvidenceUnavailable(f"{source} cannot be inspected: {exc}") from exc
    if not is_exec:
        source = variable if configured else "codex on PATH"
        raise _EvidenceUnavailable(f"{source} is not an executable file")
    return path


def _synthetic_secret(label: str) -> str:
    return "-".join(("sk", "synthetic", "sheba", label, "fixture"))


def _host_env(henv: HermeticEnv) -> dict[str, str]:
    env = {
        name: henv.env[name]
        for name in (
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "PI_CODING_AGENT_DIR",
            "CODEX_HOME",
        )
    }
    helpers = henv.root / "bin"
    helpers.mkdir()
    # The npm Pi entry point uses /usr/bin/env node. Keep only the interpreter.
    for name in ("node", "git"):
        if executable := shutil.which(name):
            (helpers / name).symlink_to(Path(executable).absolute())
    for name in (
        "XDG_CACHE_HOME",
        "XDG_RUNTIME_DIR",
        "XDG_CONFIG_DIRS",
        "XDG_DATA_DIRS",
        "TMPDIR",
        "GIT_TEMPLATE_DIR",
    ):
        directory = henv.root / name.lower()
        directory.mkdir(mode=0o700)
        env[name] = str(directory)
    return env | {
        "CODEX_PUBLIC_HOME": str(henv.codex_public_home),
        "PATH": os.pathsep.join((str(helpers), str(Path(sys.executable).parent), os.defpath)),
        "LC_ALL": "C.UTF-8",
        "TERM": "xterm-256color",
        "SHELL": "/bin/sh",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "T3_MCP_URL": "https://t3.example.invalid/mcp",
        "T3_MCP_BEARER_TOKEN": _synthetic_secret("t3"),
    }


def _run(
    argv: Sequence[str | Path], env: dict[str, str], cwd: Path
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        cwd=cwd,
        env=env,
        input="",
        capture_output=True,
        text=True,
        errors="replace",
        timeout=_TIMEOUT,
        check=False,
    )


def _offline_prefix(env: dict[str, str], cwd: Path) -> list[str]:
    unshare = shutil.which("unshare")
    if sys.platform != "linux" or not Path("/proc/self/environ").is_file() or unshare is None:
        raise _EvidenceUnavailable("isolated launch evidence requires Linux /proc and unshare")
    prefix = [unshare, "--map-root-user", "--net", "--"]
    try:
        probe = _run([*prefix, "/bin/true"], env, cwd)
    except (OSError, subprocess.TimeoutExpired, UnicodeError) as exc:
        raise _EvidenceUnavailable(f"cannot isolate host network: {exc}") from exc
    if probe.returncode != 0:
        raise _EvidenceUnavailable(f"cannot isolate host network: {probe.stderr.strip()}")
    return prefix


def _trace_prefix(
    path: Path, offline: list[str], env: dict[str, str], cwd: Path, *, detached: bool = False
) -> list[str]:
    strace = shutil.which("strace")
    if strace is None:
        raise _EvidenceUnavailable("strace is required to observe native launch arguments")
    prefix = [strace, "-s", "4096", "-o", str(path), "-e", "trace=execve,connect"]
    if detached:
        # Keep the tracee as the Popen child so /proc gives us the native process's environment.
        prefix.append("-D")
    try:
        probe = _run([*prefix, *offline, "/bin/true"], env, cwd)
    except (OSError, subprocess.TimeoutExpired, UnicodeError) as exc:
        raise _EvidenceUnavailable(f"cannot trace native host processes: {exc}") from exc
    if probe.returncode != 0 or not path.is_file() or path.stat().st_size == 0:
        raise _EvidenceUnavailable(f"cannot trace native host processes: {probe.stderr.strip()}")
    return prefix


def _native_exec_lines(trace: str, binary: Path) -> list[str]:
    prefixes = tuple(f"execve({json.dumps(str(path))}, [" for path in (binary, binary.resolve()))
    return [line for line in trace.splitlines() if any(prefix in line for prefix in prefixes)]


def _verify_pin(
    evidence: _HostEvidence,
    binary: Path,
    offline: list[str],
    env: dict[str, str],
    root: Path,
    expected_version: str | None,
    *,
    expected_sha256: str | None = None,
) -> None:
    probe_home = root / "codex-version-probe"
    probe_home.mkdir(mode=0o700)
    try:
        evidence.binary_sha256 = hashlib.sha256(binary.read_bytes()).hexdigest()
    except OSError as exc:
        raise _EvidenceUnavailable(
            f"{evidence.host} binary is unreadable for SHA-256 verification: {exc}"
        ) from exc
    try:
        result = _run(
            [*offline, binary, "--version"],
            env | {"CODEX_HOME": str(probe_home), "PI_OFFLINE": "1"},
            root,
        )
    except (OSError, subprocess.TimeoutExpired, UnicodeError) as exc:
        raise _EvidenceUnavailable(
            f"{evidence.host} binary could not execute --version: {exc}"
        ) from exc
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit {result.returncode}"
        raise _EvidenceUnavailable(
            f"{evidence.host} binary prerequisite failed --version "
            f"(exit {result.returncode}): {detail}"
        )
    version_text = result.stdout.strip()
    match = re.fullmatch(r"(?:codex-cli |pi )?(\d+\.\d+\.\d+(?:[-+][\w.+-]+)?)", version_text)
    if match is None:
        raise _EvidenceUnavailable(f"Unexpected {evidence.host} --version output: {version_text!r}")
    evidence.version = match[1]
    if expected_version is not None and evidence.version != expected_version:
        raise _EvidenceUnavailable(
            f"{evidence.host} binary version pin mismatch: "
            f"expected {expected_version}, observed {evidence.version}"
        )
    if expected_sha256 and evidence.binary_sha256 != expected_sha256.lower():
        raise _EvidenceUnavailable(
            f"{evidence.host} binary SHA-256 pin mismatch: "
            f"expected {expected_sha256.lower()}, observed {evidence.binary_sha256}"
        )


def _verified_adapter_capability(evidence: _HostEvidence) -> HostAdapterCapability:
    capability = get_adapter(evidence.host).capability()
    if evidence.version != capability.pinned_version:
        raise _EvidenceUnavailable(
            f"observed {evidence.host} version {evidence.version} "
            f"does not match adapter pin {capability.pinned_version}"
        )
    return capability


def _git_repo(cwd: Path, env: dict[str, str]) -> Path:
    with patch.dict(os.environ, env, clear=True):
        return init_git_repo(cwd)


def _export_shims(henv: HermeticEnv, cwd: Path, env: dict[str, str]) -> None:
    result = run_sheba_subprocess(["export-bin", "--bin-dir", str(henv.sheba_bin_dir)], env, cwd)
    assert result.returncode == 0, result.stderr


def _proc_env(pid: int) -> dict[str, str]:
    try:
        raw = (Path("/proc") / str(pid) / "environ").read_bytes()
    except PermissionError as exc:
        raise _EvidenceUnavailable("cannot read live process environment from /proc") from exc
    return dict(os.fsdecode(item).split("=", 1) for item in raw.split(b"\0") if item)


def _assert_t3_env(child_env: dict[str, str], parent_env: dict[str, str]) -> None:
    for name in ("T3_MCP_URL", "T3_MCP_BEARER_TOKEN"):
        assert child_env.get(name) == parent_env[name], f"{name} was not preserved"


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is None:
        with suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(timeout=_TIMEOUT)


class _Rpc:
    """Read every stdout byte as NDJSON, with bounded waits and a final EOF check."""

    def __init__(self, proc: subprocess.Popen[bytes], selector: selectors.BaseSelector) -> None:
        assert proc.stdin is not None and proc.stdout is not None
        self.proc = proc
        self.stdin = proc.stdin
        self.stdout = proc.stdout
        self.selector = selector
        self.buffer = bytearray()
        self.request_id = 0
        selector.register(self.stdout, selectors.EVENT_READ)

    def send(self, message: dict[str, Any]) -> None:
        self.stdin.write(json.dumps(message).encode() + b"\n")
        self.stdin.flush()

    def _read(self, deadline: float) -> dict[str, Any] | None:
        while b"\n" not in self.buffer:
            remaining = deadline - time.monotonic()
            assert remaining > 0 and self.selector.select(remaining), (
                "Timed out reading host stdout"
            )
            chunk = os.read(self.stdout.fileno(), 65536)
            if not chunk:
                assert not self.buffer, f"Unterminated host stdout: {bytes(self.buffer)!r}"
                return None
            self.buffer.extend(chunk)
        line, _, self.buffer = self.buffer.partition(b"\n")
        assert line.startswith(b"{") and line.endswith(b"}"), f"Unexpected host stdout: {line!r}"
        return json.loads(line)

    def _response(self, request_id: int | str) -> dict[str, Any]:
        deadline = time.monotonic() + _TIMEOUT
        while (message := self._read(deadline)) is not None:
            if message.get("id") == request_id:
                return message
        pytest.fail(f"Host stdout closed before RPC response {request_id!r}")

    def pi(self, command: str) -> dict[str, Any]:
        self.send({"id": command, "type": command})
        response = self._response(command)
        assert response["type"] == "response" and response["command"] == command, response
        assert response["success"] is True, response
        return response["data"]

    def codex(self, method: str, **params: Any) -> dict[str, Any]:
        self.request_id += 1
        self.send({"jsonrpc": "2.0", "id": self.request_id, "method": method, "params": params})
        response = self._response(self.request_id)
        assert "result" in response and "error" not in response, (method, response)
        return response["result"]

    def finish(self) -> None:
        self.stdin.close()
        deadline = time.monotonic() + _TIMEOUT
        while self._read(deadline) is not None:
            pass
        assert self.proc.wait(timeout=_TIMEOUT) == 0


@contextmanager
def _rpc_process(argv: Sequence[str | Path], env: dict[str, str], cwd: Path) -> Iterator[_Rpc]:
    with (
        tempfile.TemporaryFile(dir=env["TMPDIR"]) as stderr,
        subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=stderr,
            start_new_session=True,
        ) as proc,
        selectors.DefaultSelector() as selector,
    ):
        try:
            rpc = _Rpc(proc, selector)
            yield rpc
            rpc.finish()
        except (Exception, pytest.fail.Exception) as exc:
            stderr.seek(0)
            if diagnostics := stderr.read().decode(errors="replace").strip():
                exc.add_note(diagnostics)
            raise
        finally:
            _kill_process_group(proc)


def _public_catalog(host: str) -> str:
    return f"""schema_version = 1

[defaults]
host = "{host}"
model = "public-fast"

[model_templates.fast_v2]
remote_id = "{_MODEL}"

[providers.{_PUBLIC_PROVIDER}]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "{_PUBLIC_URL}"
visibility = "public"
hosts = ["{host}"]

[models.public-fast]
template = "fast_v2"
provider = "{_PUBLIC_PROVIDER}"
visibility = "public"
hosts = ["{host}"]
"""


def _pi_auto_extension(agent_dir: Path, name: str) -> Path:
    path = create_pi_fixture_extension(agent_dir / "extensions" / name, name)
    return path.rename(path.with_suffix(".ts"))  # Native auto-discovery uses index.ts/index.js.


def test_pi_v01_launch(hermetic_env: HermeticEnv, request: pytest.FixtureRequest) -> None:
    henv = hermetic_env
    with _host_evidence(request, "pi") as evidence:
        binary = _host_binary("pi")
        expected_version = os.environ.get("SHEBA_TEST_PI_EXPECTED_VERSION") or None
        expected_sha256 = os.environ.get("SHEBA_TEST_PI_EXPECTED_SHA256") or os.environ.get(
            "SHEBA_TEST_PI_SHA256"
        )
        if not (expected_version or expected_sha256):
            raise _EvidenceUnavailable("pi binary unpinned")
        env = _host_env(henv) | {"PI_FIXTURE_API_KEY": _synthetic_secret("pi")}
        offline = _offline_prefix(env, henv.root)
        _verify_pin(
            evidence,
            binary,
            offline,
            env,
            henv.root,
            expected_version,
            expected_sha256=expected_sha256,
        )
        _verified_adapter_capability(evidence)
        repo = _git_repo(henv.root / "pi-repo", env).resolve()
        nested = repo / "nested"
        nested_settings = nested / ".pi" / "settings.json"
        nested_settings.parent.mkdir(parents=True)
        nested_name = "sheba-nested-sibling-extension"
        nested_sibling = create_pi_fixture_extension(nested / "configured-extension", nested_name)
        nested_settings_bytes = json.dumps({"extensions": [str(nested_sibling)]}).encode()
        nested_settings.write_bytes(nested_settings_bytes)
        (henv.pi_agent_dir / "trust.json").write_text(
            json.dumps({str(nested): True}), encoding="utf-8"
        )
        managed_name = "sheba-managed-extension"
        sibling_name = "sheba-sibling-extension"
        configured_name = "sheba-configured-extension"
        package_name = "sheba-package-extension"
        caller_name = "sheba-caller-extension"
        managed = _pi_auto_extension(henv.pi_agent_dir, managed_name)
        sibling = _pi_auto_extension(henv.pi_agent_dir, sibling_name)
        configured = create_pi_fixture_extension(
            henv.root / "configured-extension", configured_name
        )
        packaged = create_pi_fixture_extension(henv.root / "local-package", package_name)
        packaged.with_name("package.json").write_text(
            json.dumps(
                {"name": package_name, "version": "1.0.0", "pi": {"extensions": [packaged.name]}}
            ),
            encoding="utf-8",
        )
        caller = create_pi_fixture_extension(henv.root / "caller-extension", caller_name)

        henv.write_global_config(_public_catalog("pi"))
        henv.write_host_toml(
            f"""schema_version = 1

[hosts.pi]
binary = {json.dumps(str(binary))}
agent_dir = {json.dumps(str(henv.pi_agent_dir))}

[plugins.managed]
host = "pi"
native_ref = {json.dumps(str(managed))}
visibility = "public"
enabled_by_default = true
"""
        )
        model_provider = {
            "api": "openai-completions",
            "baseUrl": _PUBLIC_URL,
            "apiKey": "$PI_FIXTURE_API_KEY",
        }
        (henv.pi_agent_dir / "models.json").write_text(
            json.dumps(
                {
                    "providers": {
                        _PUBLIC_PROVIDER: model_provider | {"models": [{"id": _MODEL}]},
                        "native-decoy": model_provider | {"models": [{"id": "native-default"}]},
                    }
                }
            ),
            encoding="utf-8",
        )
        settings = henv.pi_agent_dir / "settings.json"
        native_settings = json.dumps(
            {
                "defaultProvider": "native-decoy",
                "defaultModel": "native-default",
                "extensions": [str(configured)],
                "packages": [str(packaged.parent)],
            }
        ).encode()
        settings.write_bytes(native_settings)
        _export_shims(henv, repo, env)

        shim = henv.sheba_bin_dir / "sheba-pi"
        trace_file = henv.root / "pi.strace"
        trace = _trace_prefix(trace_file, offline, env, nested, detached=True)
        literal_values = ["--mode=rpc", f"-e={caller}", "--name=--", "--system-prompt=--"]
        with _rpc_process([*trace, *offline, shim, *literal_values], env, nested) as rpc:
            model = rpc.pi("get_state")["model"]
            assert (model["provider"], model["id"]) == (_PUBLIC_PROVIDER, _MODEL)
            commands = {command["name"] for command in rpc.pi("get_commands")["commands"]}
            assert caller_name in commands
        execs = _native_exec_lines(trace_file.read_text(encoding="utf-8"), binary)
        assert any('"--name", "--", "--system-prompt", "--"' in line for line in execs), execs

        rpc_args = ["--mode", "rpc", "-e", str(caller)]
        for enabled in (True, False):
            argv = [*offline, shim, *rpc_args]
            if not enabled:
                (repo / "sheba.toml").write_text(
                    'schema_version = 1\n[hosts.pi]\nplugins_disable = ["managed"]\n',
                    encoding="utf-8",
                )
                denied = _run([*trace, *argv], env, nested)
                assert denied.returncode == 4, denied.stderr or denied.stdout
                assert not denied.stdout
                denied_trace = trace_file.read_text(encoding="utf-8")
                assert _native_exec_lines(denied_trace, shim)
                assert not _native_exec_lines(denied_trace, binary)

                # The shim renders the message. Inspect the exception for its structured code.
                with (
                    patch("sheba.shims._exec_host") as handoff,
                    pytest.raises(ConflictOrDeniedError) as error,
                ):
                    launch_host("pi", None, rpc_args, env, nested, shim_dir=str(shim.parent))
                assert error.value.code == "project_trust_unresolved"
                assert error.value.message in denied.stderr
                handoff.assert_not_called()

                argv = [*trace, *offline, shim, "--approve", *rpc_args]
            with _rpc_process(argv, env, nested) as rpc:
                model = rpc.pi("get_state")["model"]
                assert (model["provider"], model["id"]) == (_PUBLIC_PROVIDER, _MODEL)
                commands = {command["name"] for command in rpc.pi("get_commands")["commands"]}
                assert (managed_name in commands) is enabled
                assert {
                    sibling_name,
                    nested_name,
                    configured_name,
                    package_name,
                    caller_name,
                } <= commands

                child_env = _proc_env(rpc.proc.pid)
                assert child_env.get("PI_OFFLINE") == "1"
                assert child_env["PI_CODING_AGENT_DIR"] == str(henv.pi_agent_dir)
                _assert_t3_env(child_env, env)
            assert settings.read_bytes() == native_settings
            assert nested_settings.read_bytes() == nested_settings_bytes

        # Pi sets its process title, so /proc/cmdline no longer exposes its original arguments.
        execs = _native_exec_lines(trace_file.read_text(encoding="utf-8"), binary)
        expected_flags = (
            '"--approve"',
            '"--no-extensions"',
            *(
                f'"-e", {json.dumps(str(path))}'
                for path in (sibling, nested_sibling, configured, packaged, caller)
            ),
        )
        assert any(all(flag in line for flag in expected_flags) for line in execs), execs


def _pi_settings_bytes(selection: tuple[str, str]) -> bytes:
    provider, model = map(json.dumps, selection)
    return (
        "{\n"
        f'  "defaultProvider": {provider},\n'
        f'  "defaultModel": {model},\n'
        '  "customNote" \t:  "preserve-me"\n'
        "}\n"
    ).encode()


@contextmanager
def _hold_pi_settings_lock(settings: Path) -> Iterator[Path]:
    # Pi's native lock directory is reclaimable after ten seconds without an update.
    lock = settings.with_suffix(".json.lock")
    fresh_until = time.monotonic() + 9
    lock.mkdir()
    try:
        yield lock
        if time.monotonic() >= fresh_until:
            raise _EvidenceUnavailable("Pi lock contention probe exceeded the fresh lock interval")
    finally:
        with suppress(FileNotFoundError):
            lock.rmdir()


def _probe_pi_settings_lock(
    native: Sequence[str | Path],
    env: dict[str, str],
    probe_settings: Path,
    package: Path,
    before: bytes,
) -> bool:
    probe_settings.parent.mkdir(parents=True)
    probe_settings.write_bytes(before)
    package.mkdir()
    writer = [*native, "install", "-l", "--approve", package]
    cwd = probe_settings.parent.parent
    with _hold_pi_settings_lock(probe_settings) as lock:
        contended = _run(writer, env, cwd)
        exclusive = (
            lock.is_dir()
            and probe_settings.read_bytes() == before
            and "Lock file is already being held" in contended.stderr
        )

    # The same native writer must actually change the file when the lock is released.
    probe_settings.write_bytes(before)
    unblocked = _run(writer, env, cwd)
    assert unblocked.returncode == 0, unblocked.stderr
    assert json.loads(probe_settings.read_bytes()).get("packages"), unblocked.stderr
    return exclusive


def test_pi_settings_write_window(
    hermetic_env: HermeticEnv, request: pytest.FixtureRequest
) -> None:
    henv = hermetic_env
    target = ".pi/settings.json"
    with _host_evidence(request, "pi", target=target) as evidence:
        binary = _host_binary("pi")
        expected_version = os.environ.get("SHEBA_TEST_PI_EXPECTED_VERSION") or None
        expected_sha256 = os.environ.get("SHEBA_TEST_PI_EXPECTED_SHA256") or os.environ.get(
            "SHEBA_TEST_PI_SHA256"
        )
        if not (expected_version or expected_sha256):
            raise _EvidenceUnavailable("pi binary unpinned")
        env = _host_env(henv) | {"PI_OFFLINE": "1", "PI_FIXTURE_API_KEY": _synthetic_secret("pi")}
        offline = _offline_prefix(env, henv.root)
        _verify_pin(
            evidence,
            binary,
            offline,
            env,
            henv.root,
            expected_version,
            expected_sha256=expected_sha256,
        )

        capability = _verified_adapter_capability(evidence)
        admitted = {path for path, entry in capability.write_targets.items() if entry.admitted}
        assert admitted <= {target}

        repo = _git_repo(henv.root / "pi-repo", env).resolve()
        settings = repo / target
        settings.parent.mkdir()
        initial = ("project-decoy", "project-default")
        global_default = ("native-decoy", "native-default")
        desired = (_PUBLIC_PROVIDER, _MODEL)
        before = _pi_settings_bytes(initial)
        settings.write_bytes(before)
        (henv.pi_agent_dir / "settings.json").write_bytes(_pi_settings_bytes(global_default))
        # RPC mode loads project settings only after native trust is established.
        (henv.pi_agent_dir / "trust.json").write_text(
            json.dumps({str(repo): True}), encoding="utf-8"
        )
        providers = {
            provider: {
                "api": "openai-completions",
                "baseUrl": _PUBLIC_URL,
                "apiKey": "$PI_FIXTURE_API_KEY",
                "models": [{"id": model}],
            }
            for provider, model in (global_default, initial, desired)
        }
        (henv.pi_agent_dir / "models.json").write_text(
            json.dumps({"providers": providers}), encoding="utf-8"
        )

        native = [*offline, binary]
        launch = [*native, "--mode", "rpc"]
        with _rpc_process(launch, env, repo) as rpc:
            model = rpc.pi("get_state")["model"]
            observed = (model["provider"], model["id"])

        reason = None
        if observed != initial:
            reason = f"Trusted Pi RPC selected {observed!r} with {target} set to {initial!r}"
        elif not settings.is_file() or settings.read_bytes() != before:
            reason = f"Pi changed {target} during a trusted RPC session"
        elif not _probe_pi_settings_lock(
            native, env, henv.root / "lock-probe" / target, henv.root / "local-package", before
        ):
            reason = f"Pi's native writer did not respect the exclusive lock for {target}"
        if reason is not None:
            assert target not in admitted, reason
            raise _CapabilityUnmet(reason)

        henv.write_global_config(_public_catalog("pi"))
        henv.write_host_toml(
            f"""schema_version = 1

[hosts.pi]
binary = {json.dumps(str(binary))}
agent_dir = {json.dumps(str(henv.pi_agent_dir))}
"""
        )
        cli = [*offline, sys.executable, "-m", "sheba"]
        claimed = _run([*cli, "claim", "--host", "pi"], env, repo)
        assert claimed.returncode == 0, (
            f"sheba claim exited {claimed.returncode}: {claimed.stderr or claimed.stdout}"
        )
        assert settings.read_bytes() == before

        sync = [*cli, "sync", "--host", "pi", "--yes"]
        with _hold_pi_settings_lock(settings) as lock:
            denied = _run(sync, env, repo)
            lock_held = lock.is_dir()
        assert denied.returncode == 4, denied.stderr or denied.stdout
        assert lock_held
        assert settings.read_bytes() == before

        synced = _run(sync, env, repo)
        assert synced.returncode == 0, synced.stderr or synced.stdout
        expected = _pi_settings_bytes(desired)
        assert settings.read_bytes() == expected

        # A fresh native process selects the synced defaults without model flags.
        with _rpc_process(launch, env, repo) as rpc:
            model = rpc.pi("get_state")["model"]
            assert (model["provider"], model["id"]) == desired
            assert settings.read_bytes() == expected
        assert settings.read_bytes() == expected
        assert admitted == {target}


def _codex_catalog(public_ref: str, corp_ref: str, optin_ref: str) -> str:
    return f"""
[plugins.public-fixture]
host = "codex"
native_ref = "{public_ref}"
visibility = "public"
enabled_by_default = true

[providers.corp]
protocol = "openai-compatible"
auth_kind = "api-key"
base_url = "{_CORP_URL}"
env_var = "CORP_API_KEY"
visibility = "granted-projects"

[models.corp-fast]
template = "fast_v2"
provider = "corp"
visibility = "granted-projects"

[models.native-public-fast]
template = "fast_v2"
provider = "{_PUBLIC_PROVIDER}"
visibility = "public"

[models.native-public-fast.native.codex]
native_profile = "public-native"

[models.native-private-fast]
template = "fast_v2"
provider = "{_PUBLIC_PROVIDER}"
visibility = "public"

[models.native-private-fast.native.codex]
native_profile = "private-native"

[mcp_env.corp-jira]
env_var = "CORP_JIRA_TOKEN"
visibility = "granted-projects"
hosts = ["codex"]

[mcp_env.optin]
env_var = "OPTIN_API_KEY"
visibility = "project-opt-in"
hosts = ["codex"]

[plugins.corp-fixture]
host = "codex"
native_ref = "{corp_ref}"
visibility = "granted-projects"
enabled_by_default = true

[plugins.clone-a-only]
host = "codex"
native_ref = "{optin_ref}"
visibility = "project-opt-in"
enabled_by_default = false

[profiles.codex-corp]
host = "codex"
shim_name = "codex-corp"
default_model = "corp-fast"

[profiles.codex-optin]
host = "codex"
shim_name = "codex-optin"
default_model = "public-fast"
plugins_enable = ["clone-a-only"]

[profiles.codex-no-plugin]
host = "codex"
shim_name = "codex-no-plugin"
default_model = "public-fast"
plugins_disable = ["public-fixture"]
"""


def _codex_native_config(provider: str) -> str:
    return f"""model = "native-default"
model_provider = "{provider}"
model_reasoning_effort = "medium"
check_for_update_on_startup = false
cli_auth_credentials_store = "file"
web_search = "disabled"

[analytics]
enabled = false

[features]
remote_plugin = false

[model_providers.{_PUBLIC_PROVIDER}]
name = "sheba-public-route"
base_url = "{_PUBLIC_URL}"
wire_api = "responses"

"""


def _install_codex_fixture(
    native: Sequence[str | Path], fixture: dict[str, Any], env: dict[str, str], cwd: Path
) -> None:
    for args in (
        ("plugin", "marketplace", "add", fixture["market_dir"]),
        ("plugin", "add", fixture["plugin_ref"]),
    ):
        result = _run([*native, *args], env, cwd)
        assert result.returncode == 0, result.stderr or result.stdout


@contextmanager
def _codex_rpc(
    argv: Sequence[str | Path], env: dict[str, str], cwd: Path, public_home: Path
) -> Iterator[_Rpc]:
    with _rpc_process([*argv, "app-server", "--stdio"], env, cwd) as rpc:
        hello = rpc.codex("initialize", clientInfo={"name": "sheba-test", "version": "0.1.0"})
        assert hello["codexHome"] == str(public_home)
        rpc.send({"jsonrpc": "2.0", "method": "initialized", "params": {}})
        yield rpc


def _observe_codex_plugin(
    rpc: _Rpc, cwd: Path, fixture: dict[str, Any], *, enabled: bool
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    ref = fixture["plugin_ref"]
    config = rpc.codex("config/read", cwd=str(cwd))["config"]
    assert config["plugins"][ref]["enabled"] is enabled
    listing = rpc.codex("plugin/list", cwds=[str(cwd)], marketplaceKinds=["local"])
    plugins = {
        plugin["id"]: plugin
        for marketplace in listing["marketplaces"]
        for plugin in marketplace["plugins"]
    }
    assert plugins[ref]["installed"] is True
    assert plugins[ref]["enabled"] is enabled
    (entry,) = rpc.codex("skills/list", cwds=[str(cwd)])["data"]
    assert entry["cwd"] == str(cwd)
    skills = entry["skills"]
    plugin_skills = [skill for skill in skills if skill.get("pluginId") == ref]
    if enabled:
        name = f"{plugins[ref]['name']}:{fixture['skill_name']}"
        assert any(skill["name"] == name and skill["enabled"] for skill in plugin_skills)
    else:
        assert not plugin_skills
    return config, plugins, skills


def _trace_tui(argv: Sequence[str | Path], env: dict[str, str], cwd: Path) -> bytes:
    """Run the interactive CLI through startup and Ctrl-D without submitting a prompt."""
    import pty
    import termios

    master, slave = pty.openpty()
    output = bytearray()
    try:
        termios.tcsetwinsize(slave, (36, 120))
        proc = subprocess.Popen(
            argv, cwd=cwd, env=env, stdin=slave, stdout=slave, stderr=slave, start_new_session=True
        )
    except BaseException:
        os.close(master)
        raise
    finally:
        os.close(slave)
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(master, selectors.EVENT_READ)
            replied_to_cursor = False
            quit_sent = False
            deadline = time.monotonic() + _TIMEOUT
            while proc.poll() is None:
                remaining = deadline - time.monotonic()
                assert remaining > 0 and selector.select(remaining), bytes(output[-1200:])
                try:
                    output.extend(os.read(master, 65536))
                except OSError as exc:
                    if exc.errno == errno.EIO:  # The child closed the PTY.
                        break
                    raise
                if not replied_to_cursor and b"\x1b[6n" in output:
                    os.write(master, b"\x1b[1;1R")
                    replied_to_cursor = True
                if not quit_sent and b"state=idle:app=codex" in output:
                    os.write(master, b"\x04")
                    quit_sent = True
        assert proc.wait(timeout=_TIMEOUT) == 0, bytes(output[-1200:])
        assert quit_sent, (
            f"Codex exited before its interactive session was ready: {output[-1200:]!r}"
        )
        return bytes(output)
    finally:
        _kill_process_group(proc)
        os.close(master)


def _uses_fixture_codex_home(process: Path, home: bytes) -> bool:
    try:
        if process.stat().st_uid != os.getuid():
            return False
        for arg in (process / "cmdline").read_bytes().split(b"\0"):
            path = arg.split(b"=", 1)[-1] if arg.startswith(b"-") else arg
            if path == home or path.startswith(home + b"/"):
                return True
        environ = (process / "environ").read_bytes().split(b"\0")
        return b"CODEX_HOME=" + home in environ
    except (FileNotFoundError, PermissionError, ProcessLookupError):
        return False


def _find_fixture_codex_pids(codex_home: Path) -> list[int]:
    home = os.fsencode(codex_home)
    return [
        int(process.name)
        for process in Path("/proc").iterdir()
        if process.name.isdecimal() and _uses_fixture_codex_home(process, home)
    ]


def _terminate_fixture_codex_processes(codex_home: Path) -> None:
    # The daemon's PID-update helper can outlive `daemon stop` and be reparented.
    home = os.fsencode(codex_home)
    for sig in (signal.SIGTERM, signal.SIGKILL):
        pids = _find_fixture_codex_pids(codex_home)
        if not pids:
            return
        with ExitStack() as pidfds, selectors.DefaultSelector() as exited:
            for pid in pids:
                with suppress(ProcessLookupError):
                    fd = os.pidfd_open(pid)
                    pidfds.callback(os.close, fd)
                    # Recheck after opening a pidfd so PID reuse cannot misdirect a signal.
                    if _uses_fixture_codex_home(Path("/proc") / str(pid), home):
                        signal.pidfd_send_signal(fd, sig)
                        exited.register(fd, selectors.EVENT_READ)
            deadline = time.monotonic() + 2
            while exited.get_map() and (remaining := deadline - time.monotonic()) > 0:
                for key, _ in exited.select(remaining):
                    exited.unregister(key.fd)


def _assert_codex_daemon_isolation(
    binary: Path,
    offline: list[str],
    env: dict[str, str],
    clone_a: Path,
    henv: HermeticEnv,
) -> None:
    trace_file = henv.root / "codex.strace"
    trace = _trace_prefix(trace_file, offline, env, clone_a)

    codex_home = Path(env["CODEX_HOME"])
    socket_path = codex_home / "app-server-control" / "app-server-control.sock"
    if len(os.fsencode(socket_path)) >= 108:
        raise _EvidenceUnavailable("isolated Codex daemon socket path exceeds the Linux limit")

    native = [*offline, binary]
    daemon = [*native, "app-server", "daemon"]
    default = henv.sheba_bin_dir / "sheba-codex"
    corp = henv.sheba_bin_dir / "codex-corp"
    optin = henv.sheba_bin_dir / "codex-optin"
    remote = ("--remote", "https://example.invalid")
    denied = [
        (default, remote),
        (default, ("app-server", "daemon", "start")),
        (default, ("app-server", "proxy")),
        (default, ("remote-control",)),
        (default, ("exec-server",)),
        (default, ("--worktree",)),
        (default, ("exec",)),
        (corp, ("app-server", "--stdio")),
        (corp, remote),
        (optin, ("app-server", "--stdio")),
        (optin, remote),
    ]
    try:
        start = _run([*daemon, "start"], env, clone_a)
        assert start.returncode == 0, start.stderr
        started = json.loads(start.stdout)
        assert Path(started["socketPath"]) == socket_path and socket_path.is_socket()
        socket_inode = socket_path.stat().st_ino

        # Positive control. Bare native Codex connects to this isolated daemon.
        _trace_tui([*trace, "-f", *native], env, clone_a)
        assert any(
            "connect(" in line and str(socket_path) in line
            for line in trace_file.read_text(encoding="utf-8").splitlines()
        )

        for shim in (default, corp, optin):
            output = _trace_tui([*trace, "-f", *offline, shim], env, clone_a)
            assert os.fsencode(_MODEL) in output
            observed = trace_file.read_text(encoding="utf-8")
            assert any('"--no-daemon"' in line for line in _native_exec_lines(observed, binary)), (
                shim
            )
            assert not any(
                "connect(" in line and "app-server-control.sock" in line
                for line in observed.splitlines()
            ), shim

        status = _run([*daemon, "version"], env, clone_a)
        assert status.returncode == 0, status.stderr
        assert json.loads(status.stdout)["status"] == "running"
        assert socket_path.stat().st_ino == socket_inode

        for shim, args in denied:
            result = _run([*trace, *offline, shim, *args], env, clone_a)
            assert result.returncode == 4, (shim.name, args, result.stderr, result.stdout)
            assert not _native_exec_lines(trace_file.read_text(encoding="utf-8"), binary), args
    finally:
        try:
            stop = _run([*daemon, "stop"], env, clone_a)
            assert stop.returncode == 0, stop.stderr
        finally:
            _terminate_fixture_codex_processes(codex_home)
            assert _find_fixture_codex_pids(codex_home) == [], (
                "fixture Codex processes survived teardown"
            )


def _assert_codex_public_discovery_blocks_private_state(
    binary: Path,
    offline: list[str],
    env: dict[str, str],
    cwd: Path,
    henv: HermeticEnv,
    private_plugin: dict[str, Any],
) -> None:
    public_home = henv.codex_public_home
    config_path = public_home / "config.toml"
    public_config = config_path.read_bytes()
    trace_file = henv.root / "codex-foreground.strace"
    trace = _trace_prefix(trace_file, offline, env, cwd)
    shim = henv.sheba_bin_dir / "sheba-codex"

    def assert_blocked(reason: str) -> None:
        result = _run([*trace, "-f", *offline, shim, "app-server", "--stdio"], env, cwd)
        assert result.returncode == 4, result.stderr or result.stdout
        assert reason in result.stderr
        assert not _native_exec_lines(trace_file.read_text(encoding="utf-8"), binary)

    alias = '[model_providers.public_alias]\nname = "sheba-public-alias"\nwire_api = "responses"\n'
    blocked_configs = (
        ('[profiles.native-private]\nmodel_provider = "corp"', "non-public provider"),
        (
            f'[projects.{json.dumps(str(cwd))}]\ntrust_level = "trusted"',
            "trusts external project layers",
        ),
        (alias + f'base_url = "{_CORP_URL}/alias"', "outside public scope"),
        (
            alias + f'base_url = "{_PUBLIC_URL}"\nenv_key = "CORP_JIRA_TOKEN"',
            "outside public scope",
        ),
    )
    for extra_config, reason in blocked_configs:
        config_path.write_bytes(public_config + f"\n{extra_config}\n".encode())
        assert_blocked(reason)
    config_path.write_bytes(public_config)

    # The marketplace is discoverable without enabling or installing its private plugin.
    market = private_plugin["market_dir"]
    mixed_market = shutil.copytree(market, public_home / market.name)
    public_env = env | {"CODEX_HOME": str(public_home)}
    added = _run([*offline, binary, "plugin", "marketplace", "add", mixed_market], public_env, cwd)
    assert added.returncode == 0, added.stderr or added.stdout
    with _codex_rpc([*offline, binary], public_env, cwd, public_home) as rpc:
        config = rpc.codex("config/read", cwd=str(cwd))["config"]
        assert private_plugin["plugin_ref"] not in config["plugins"]
        listing = rpc.codex("plugin/list", cwds=[str(cwd)], marketplaceKinds=["local"])
        matches = [
            plugin
            for marketplace in listing["marketplaces"]
            for plugin in marketplace["plugins"]
            if plugin["id"] == private_plugin["plugin_ref"]
        ]
        (discovered,) = matches
        assert discovered["installed"] is False
    assert_blocked("non-public plugin")


def _assert_codex_native_profile_forwarding(
    binary: Path, offline: list[str], env: dict[str, str], cwd: Path, henv: HermeticEnv
) -> None:
    codex_home = Path(env["CODEX_HOME"])
    (codex_home / "public-native.config.toml").write_text(
        '[tui]\nalternate_screen = "never"\n', encoding="utf-8"
    )
    (codex_home / "private-native.config.toml").write_text(
        'model_provider = "corp"\n', encoding="utf-8"
    )
    trace_file = henv.root / "codex-native-profile.strace"
    trace = _trace_prefix(trace_file, offline, env, cwd)
    shim = henv.sheba_bin_dir / "sheba-codex"
    launch = [*trace, "-f", *offline, shim, "--model"]

    # Compare startup terminal behavior with the same model and no native profile.
    enter_alternate_screen = b"\x1b[?1049h"
    assert enter_alternate_screen in _trace_tui([*launch, "public-fast"], env, cwd)
    output = _trace_tui([*launch, "native-public-fast"], env, cwd)
    assert os.fsencode(_MODEL) in output
    assert enter_alternate_screen not in output
    execs = _native_exec_lines(trace_file.read_text(encoding="utf-8"), binary)
    assert any(
        '"--no-daemon"' in line and '"--profile", "public-native"' in line for line in execs
    ), execs

    denied = _run([*launch, "native-private-fast"], env, cwd)
    assert denied.returncode == 4, denied.stderr or denied.stdout
    assert "native default provider requires authorization" in denied.stderr
    assert not _native_exec_lines(trace_file.read_text(encoding="utf-8"), binary)


def test_codex_v01_launch(hermetic_env: HermeticEnv, request: pytest.FixtureRequest) -> None:
    henv = hermetic_env
    with _host_evidence(request, "codex") as evidence:
        binary = _host_binary("codex")  # Discover the ambient executable before replacing PATH.
        expected_version = os.environ.get("SHEBA_TEST_CODEX_EXPECTED_VERSION")
        private_home = henv.root / "c"  # The managed daemon uses a pathname Unix socket here.
        private_home.mkdir(mode=0o700)
        env = _host_env(henv) | {"CODEX_HOME": str(private_home)}
        env.update({name: _synthetic_secret(name.lower()) for name in _NONPUBLIC_VARS})
        offline = _offline_prefix(env, henv.root)
        _verify_pin(
            evidence,
            binary,
            offline,
            env,
            henv.root,
            _CODEX_VERSION if expected_version is None else expected_version,
            expected_sha256=os.environ.get("SHEBA_TEST_CODEX_EXPECTED_SHA256"),
        )
        capability = _verified_adapter_capability(evidence)
        assert capability.launch_projection_state is CapabilityState.PASSED
        assert capability.plugin_toggle_state is CapabilityState.PASSED

        clone_a = _git_repo(henv.root / "clone-a", env).resolve()
        clone_b = (henv.root / "clone-b").resolve()
        cloned = _run(
            ["git", "clone", "--quiet", "--no-hardlinks", clone_a, clone_b], env, henv.root
        )
        assert cloned.returncode == 0, cloned.stderr
        project_efforts = {clone_a: "low", clone_b: "high"}
        for cwd, effort in project_efforts.items():
            project_config = cwd / ".codex" / "config.toml"
            project_config.parent.mkdir()
            project_config.write_text(f'model_reasoning_effort = "{effort}"\n', encoding="utf-8")

        public = create_codex_fixture_marketplace(henv.codex_public_home)
        corp = create_codex_fixture_marketplace(
            private_home, "sheba-corp-plugin", "sheba-corp-market", "sheba-corp-skill"
        )
        optin = create_codex_fixture_marketplace(
            private_home, "sheba-clone-a-plugin", "sheba-clone-a-market", "sheba-clone-a-skill"
        )
        henv.write_global_config(_public_catalog("codex"))
        henv.write_host_toml(
            f"""schema_version = 1

[hosts.codex]
binary = {json.dumps(str(binary))}
codex_home = {json.dumps(str(private_home))}

[hosts.codex.public]
codex_home = {json.dumps(str(henv.codex_public_home))}
"""
            + _codex_catalog(public["plugin_ref"], corp["plugin_ref"], optin["plugin_ref"])
        )
        private_config = private_home / "config.toml"
        assert not private_config.exists()
        check = _run(
            [*offline, sys.executable, "-m", "sheba", "check", "--host", "codex", "--json"],
            env,
            clone_a,
        )
        assert check.returncode == 0, check.stderr or check.stdout
        on_disk = json.loads(check.stdout)["on_disk"]
        assert on_disk["config_observe_status"] == "passed"
        assert on_disk["source"] is None
        assert on_disk["affected_instances"] == [str(private_home)]
        assert not private_config.exists()

        (clone_a / "sheba.toml").write_text(
            'schema_version = 1\n[hosts.codex]\nplugins_enable = ["clone-a-only"]\n',
            encoding="utf-8",
        )
        _export_shims(henv, clone_a, env)
        granted = run_sheba_subprocess(["grant"], env, clone_a)
        assert granted.returncode == 0, granted.stderr
        assert not (clone_b / ".git" / "sheba-clone-id").exists()

        native = [*offline, binary]
        public_env = env | {"CODEX_HOME": str(henv.codex_public_home)}
        _install_codex_fixture(native, public, public_env, clone_a)
        public_config = henv.codex_public_home / "config.toml"
        native_enabled = _codex_native_config("openai") + public_config.read_text(encoding="utf-8")
        plugin_table = f'[plugins."{public["plugin_ref"]}"]\nenabled = '
        native_disabled = native_enabled.replace(plugin_table + "true", plugin_table + "false")
        assert native_disabled != native_enabled, (
            "Native plugin installation did not enable the fixture"
        )
        # Start each phase from the opposite native state so missing projection fails both ways.
        public_config.write_text(native_disabled, encoding="utf-8")

        for fixture in (corp, optin):
            _install_codex_fixture(native, fixture, env, clone_a)
        installed = private_config.read_text(encoding="utf-8")
        optin_table = f'[plugins."{optin["plugin_ref"]}"]\nenabled = '
        private_config.write_text(
            _codex_native_config("corp")
            + f"""[model_providers.corp]
name = "sheba-corp-route"
base_url = "{_CORP_URL}"
env_key = "CORP_API_KEY"
wire_api = "responses"

[projects.{json.dumps(str(clone_a))}]
trust_level = "trusted"

[projects.{json.dumps(str(clone_b))}]
trust_level = "trusted"

"""
            + installed.replace(optin_table + "true", optin_table + "false"),
            encoding="utf-8",
        )

        # Native foreground discovery exposes the pre-existing private provider and plugin.
        with _codex_rpc(native, env, clone_a, private_home) as rpc:
            config, _, _ = _observe_codex_plugin(rpc, clone_a, corp, enabled=True)
            assert config["model_provider"] == "corp"
            assert config["model_providers"]["corp"]["base_url"] == _CORP_URL
            for cwd, effort in project_efforts.items():
                config = rpc.codex("config/read", cwd=str(cwd))["config"]
                assert config["model_reasoning_effort"] == effort, cwd

        shim = henv.sheba_bin_dir / "sheba-codex"
        with _codex_rpc([*offline, shim], env, clone_a, henv.codex_public_home) as rpc:
            server_pid = rpc.proc.pid
            assert (Path("/proc") / str(server_pid) / "exe").samefile(binary)
            thread_ids = []
            for cwd in (clone_a, clone_b):
                started = rpc.codex("thread/start", cwd=str(cwd))
                assert started["cwd"] == started["thread"]["cwd"] == str(cwd)
                assert (started["modelProvider"], started["model"]) == (_PUBLIC_PROVIDER, _MODEL)
                assert started["thread"]["id"]
                thread_ids.append(started["thread"]["id"])
                assert rpc.proc.pid == server_pid and rpc.proc.poll() is None
            assert thread_ids[0] != thread_ids[1]

            private_markers = (
                "sheba-corp-route",
                corp["plugin_ref"],
                corp["skill_name"],
                optin["plugin_ref"],
                optin["skill_name"],
                *_NONPUBLIC_VARS,
            )
            for cwd in (clone_a, clone_b):
                config, plugins, skills = _observe_codex_plugin(rpc, cwd, public, enabled=True)
                assert (config["model_provider"], config["model"]) == (_PUBLIC_PROVIDER, _MODEL)
                assert config["model_reasoning_effort"] == "medium", cwd
                assert config["model_providers"][_PUBLIC_PROVIDER]["base_url"] == _PUBLIC_URL
                assert "corp" not in config["model_providers"]
                observed = json.dumps([config, plugins, skills])
                assert not any(marker in observed for marker in private_markers), cwd

            child_env = _proc_env(server_pid)
            assert child_env["CODEX_HOME"] == str(henv.codex_public_home)
            assert child_env.keys().isdisjoint(_NONPUBLIC_VARS)
            _assert_t3_env(child_env, env)

        public_config.write_text(native_enabled, encoding="utf-8")
        disabled_shim = henv.sheba_bin_dir / "codex-no-plugin"
        with _codex_rpc([*offline, disabled_shim], env, clone_b, henv.codex_public_home) as rpc:
            _observe_codex_plugin(rpc, clone_b, public, enabled=False)

        _assert_codex_daemon_isolation(binary, offline, env, clone_a, henv)
        _assert_codex_public_discovery_blocks_private_state(
            binary, offline, env, clone_a, henv, corp
        )
        _assert_codex_native_profile_forwarding(binary, offline, env, clone_b, henv)
