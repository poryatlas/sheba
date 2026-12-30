"""L2 launch and write evidence from pinned native hosts in disposable homes."""

from __future__ import annotations

import ast
import errno
import hashlib
import inspect
import json
import os
import re
import selectors
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import termios
import time
import traceback
from collections import Counter
from collections.abc import Iterator, Sequence
from contextlib import ExitStack, contextmanager, nullcontext, suppress
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Event, Thread
from typing import Any
from unittest.mock import patch

import pytest

from conftest import (
    _STRACE_OPEN_FD_RE,
    HermeticEnv,
    _decode_strace_path,
    _match_strace_open,
    _parse_strace_opens_until_execve,
    create_codex_fixture_marketplace,
    create_pi_fixture_extension,
    init_git_repo,
    run_sheba_subprocess,
)
from sheba.hosts import get_adapter
from sheba.hosts.agy import _PINNED_SHA256 as _AGY_SHA256
from sheba.hosts.agy import _PINNED_VERSION as _AGY_VERSION
from sheba.hosts.base import serialize_host_resource_evidence
from sheba.presets.inventory import display_path, load_catalog
from sheba.shims import launch_host
from sheba.types import (
    HOST_ENTRY_MODES,
    CapabilityState,
    ConflictOrDeniedError,
    ExecutionStatus,
    HostAdapterCapability,
    HostId,
    HostResourceEvidence,
    McpTransport,
    ResourceKind,
)

_TIMEOUT = 20
_CODEX_VERSION = "0.179.0"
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
    selection: str | None = None
    entry_mode: str = "standalone"
    launch: _SurfaceEvidence | None = None


@dataclass(frozen=True)
class _SurfaceEvidence:
    entry: str
    surface: str
    reused: bool
    instance_scope: str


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
    if evidence.selection is not None:
        record["selection"] = evidence.selection
        record["entry_mode"] = evidence.entry_mode
    if evidence.launch is not None:
        record.update(asdict(evidence.launch), entry_mode=evidence.entry_mode)
    _print_evidence(request, record)


def _print_evidence(request: pytest.FixtureRequest, record: dict[str, object]) -> None:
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
    request: pytest.FixtureRequest,
    host: str,
    *,
    target: str | None = None,
    selection: str | None = None,
    entry_mode: str = "standalone",
    success_reason: str | None = None,
    launch: _SurfaceEvidence | None = None,
) -> Iterator[_HostEvidence]:
    evidence = _HostEvidence(
        host, target=target, selection=selection, entry_mode=entry_mode, launch=launch
    )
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
        if success_reason is not None:
            reason = success_reason
        elif selection is not None:
            reason = f"Verified native {selection} selection"
        elif target is not None:
            reason = "Verified exclusive write window, state-changing sync and native reload"
        else:
            reason = "Verified launch and plugin toggle"
        record_host_evidence(
            request, evidence, ExecutionStatus.PASS, CapabilityState.PASSED, reason
        )


def _host_binary(host: str) -> Path:
    variable = f"SHEBA_TEST_{host.upper()}_BIN"
    configured = os.environ.get(variable)
    candidate = configured or shutil.which(host)
    if candidate is None:
        raise _EvidenceUnavailable(f"{variable} is unset and {host} was not found on PATH")
    path = Path(candidate).absolute()
    try:
        is_exec = path.is_file() and os.access(path, os.X_OK)
    except OSError as exc:
        source = variable if configured else f"{host} on PATH"
        raise _EvidenceUnavailable(f"{source} cannot be inspected: {exc}") from exc
    if not is_exec:
        source = variable if configured else f"{host} on PATH"
        raise _EvidenceUnavailable(f"{source} is not an executable file")
    return path


def _dsh_pin_inputs(binary: Path) -> tuple[str, str]:
    resolved = binary.resolve()
    if "agentcfg" in resolved.parts:
        raise _EvidenceUnavailable("the available dsh is the agentcfg wrapper")
    with resolved.open("rb") as stream:
        header = stream.read(4096)
    if header.startswith(b"#!") and (b"agentcfg" in header or b"dsh-config" in header):
        raise _EvidenceUnavailable("the available dsh is the agentcfg wrapper")
    version = os.environ.get("SHEBA_TEST_DSH_EXPECTED_VERSION")
    digest = os.environ.get("SHEBA_TEST_DSH_EXPECTED_SHA256")
    if not version or not digest:
        raise _EvidenceUnavailable("a pinned standalone dsh binary and its identity are required")
    return version, digest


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
    prefix = [strace, "-s", "4096", "-o", str(path), "-e", "trace=execve,execveat,connect"]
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
    names = tuple(json.dumps(str(path)) for path in (binary, binary.resolve()))
    return [
        line
        for line in trace.splitlines()
        if any(
            f"execve({name}, [" in line or ("execveat(" in line and f', "", [{name},' in line)
            for name in names
        )
    ]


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
    try:
        with binary.open("rb") as stream:
            evidence.binary_sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
    except OSError as exc:
        raise _EvidenceUnavailable(
            f"{evidence.host} binary is unreadable for SHA-256 verification: {exc}"
        ) from exc
    if expected_sha256 is not None and evidence.binary_sha256 != expected_sha256.lower():
        raise _EvidenceUnavailable(
            f"{evidence.host} binary SHA-256 pin mismatch: "
            f"expected {expected_sha256.lower()}, observed {evidence.binary_sha256}"
        )
    probe_home = root / "codex-version-probe"
    probe_home.mkdir(mode=0o700)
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
    match = re.fullmatch(
        r"(?:codex-cli |pi |agy |dsh )?(\d+\.\d+\.\d+(?:[-+][\w.+-]+)?)", version_text
    )
    if match is None:
        raise _EvidenceUnavailable(f"Unexpected {evidence.host} --version output: {version_text!r}")
    evidence.version = match[1]
    if expected_version is not None and evidence.version != expected_version:
        raise _EvidenceUnavailable(
            f"{evidence.host} binary version pin mismatch: "
            f"expected {expected_version}, observed {evidence.version}"
        )


def _verify_agy_pin(
    evidence: _HostEvidence, binary: Path, prefix: list[str], env: dict[str, str], root: Path
) -> None:
    _verify_pin(evidence, binary, prefix, env, root, _AGY_VERSION, expected_sha256=_AGY_SHA256)


def test_verify_pin_rejects_wrong_digest_before_version(tmp_path: Path) -> None:
    binary = tmp_path / "candidate"
    binary.write_bytes(b"candidate bytes")
    evidence = _HostEvidence("agy")
    for expected in ("0" * 64, ""):
        with (
            patch(f"{__name__}._run") as run,
            pytest.raises(_EvidenceUnavailable, match="SHA-256 pin mismatch"),
        ):
            _verify_pin(evidence, binary, [], {}, tmp_path, "1.6.2", expected_sha256=expected)
        run.assert_not_called()
        assert evidence.version is None
        assert evidence.binary_sha256 == hashlib.sha256(binary.read_bytes()).hexdigest()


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


def _export_shims(
    henv: HermeticEnv, cwd: Path, env: dict[str, str], *, include_unverified: bool = False
) -> None:
    args = ["export-bin", "--bin-dir", str(henv.sheba_bin_dir)]
    if include_unverified:
        args.append("--include-unverified")
    result = run_sheba_subprocess(args, env, cwd)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("flag", ["--version", "-V", "--help", "-h"])
def test_ordinary_pi_standalone_metadata_probe(hermetic_env: HermeticEnv, flag: str) -> None:
    from sheba.presets.inventory import PI_STANDALONE_DIGEST, PI_STANDALONE_VERSION
    from sheba.shim_state import read_pi_package_version

    try:
        binary = _host_binary("pi")
    except _EvidenceUnavailable as exc:
        pytest.skip(f"BLOCKED/unverified: {exc}")
    with binary.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if binary.name != "pi" or digest != PI_STANDALONE_DIGEST:
        pytest.skip("BLOCKED/unverified: requires the pinned Pi 1.10.0 standalone")
    assert read_pi_package_version(str(binary)) == PI_STANDALONE_VERSION

    henv = hermetic_env
    henv.write_host_toml(f"schema_version = 1\n[hosts.pi]\nbinary = {json.dumps(str(binary))}\n")
    env = henv.env
    _export_shims(henv, henv.root, env)
    native = _run([binary, flag], env, henv.root)
    wrapped = _run([henv.sheba_bin_dir / "sheba-pi", flag], env, henv.root)
    # Pi 1.10.0 reports an unknown option for -V. The shim preserves that result.
    assert wrapped.returncode == native.returncode == (1 if flag == "-V" else 0), wrapped.stderr
    assert wrapped.stdout == native.stdout
    assert wrapped.stderr == native.stderr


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
        self.frames: list[dict[str, Any]] = []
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
        frame = json.loads(line)
        assert isinstance(frame, dict), frame
        self.frames.append(frame)
        return frame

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
        expected_sha256 = os.environ.get(
            "SHEBA_TEST_PI_EXPECTED_SHA256", os.environ.get("SHEBA_TEST_PI_SHA256")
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
    probe_settings.write_bytes(before)
    with _hold_pi_settings_lock(probe_settings) as lock:
        old = time.time() - 12
        os.utime(lock, (old, old))
        stale = _run(writer, env, cwd)
        assert stale.returncode == 0, stale.stderr
        assert json.loads(probe_settings.read_bytes()).get("packages"), stale.stderr
        assert not lock.exists()

    return exclusive


def test_pi_settings_write_window(
    hermetic_env: HermeticEnv, request: pytest.FixtureRequest
) -> None:
    henv = hermetic_env
    target = ".pi/settings.json"
    with _host_evidence(request, "pi", target=target) as evidence:
        binary = _host_binary("pi")
        expected_version = os.environ.get("SHEBA_TEST_PI_EXPECTED_VERSION") or None
        expected_sha256 = os.environ.get(
            "SHEBA_TEST_PI_EXPECTED_SHA256", os.environ.get("SHEBA_TEST_PI_SHA256")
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


def _trace_tui(
    argv: Sequence[str | Path],
    env: dict[str, str],
    cwd: Path,
    *,
    wait_for: bytes = b"",
    timeout: float = _TIMEOUT,
) -> bytes:
    """Run the interactive CLI in a PTY and exit after the requested evidence appears."""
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
            deadline = time.monotonic() + timeout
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
                if not quit_sent and wait_for in output and b"state=idle:app=codex" in output:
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


def test_codex_launch_and_same_daemon_workspace_isolation(
    hermetic_env: HermeticEnv, request: pytest.FixtureRequest
) -> None:
    henv = hermetic_env
    with _host_evidence(request, "codex") as evidence:
        binary = _host_binary("codex")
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
            _CODEX_VERSION,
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


_RESOURCE_PINS = {"pi": "1.10.0", "codex": _CODEX_VERSION, "agy": _AGY_VERSION}
_RESOURCE_NAME = "sheba-evidence"
_RESOURCE_MARKER = "sheba-resource-body-5a6cd2"
_MODEL_MARKER = "sheba-native-response-3dc24b"
_MCP_NONCE = "sheba-mcp-nonce-8a35d4"
_MCP_VAR = "FIXTURE_MCP_CREDENTIAL"
_MCP_CREDENTIAL = _synthetic_secret("mcp-proof")
_MODEL_VAR = "SHEBA_EVIDENCE_MODEL"
_FIXTURE_TOOL = {
    "name": "sheba_nonce",
    "description": "Return the isolated fixture nonce.",
    "inputSchema": {"type": "object", "properties": {}},
}


def _fixture_mcp_result(message: dict, *, credential_matches: bool) -> dict | None:
    if "id" not in message:
        return None
    match message["method"]:
        case "initialize":
            result = {
                "protocolVersion": message["params"]["protocolVersion"],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "sheba-evidence", "version": "1"},
            }
        case "tools/list":
            result = {"tools": [_FIXTURE_TOOL]}
        case "resources/list":
            result = {"resources": []}
        case "resources/templates/list":
            result = {"resourceTemplates": []}
        case "tools/call":
            assert message["params"]["name"] == _FIXTURE_TOOL["name"]
            assert credential_matches, "native MCP did not forward the synthetic credential"
            result = {"content": [{"type": "text", "text": _MCP_NONCE}], "isError": False}
        case "ping":
            result = {}
        case other:
            raise AssertionError(f"Unexpected MCP method {other}")
    return {"jsonrpc": "2.0", "id": message["id"], "result": result}


def _run_fixture_stdio() -> None:
    for line in sys.stdin:
        result = _fixture_mcp_result(
            json.loads(line), credential_matches=os.environ.get(_MCP_VAR) == _MCP_CREDENTIAL
        )
        if result is not None:
            print(json.dumps(result), flush=True)


class _FixtureServer(ThreadingHTTPServer):
    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _FixtureHandler)
        self.model_requests: list[dict] = []
        self.mcp_requests: list[str] = []

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self.server_port}"


def _codex_response(body: dict, sequence: int) -> bytes:
    output_item: dict[str, object] = {
        "type": "message",
        "id": f"msg_{sequence}",
        "role": "assistant",
        "status": "completed",
        "content": [{"type": "output_text", "text": _MODEL_MARKER, "annotations": []}],
    }
    tools = [
        child | {"namespace": spec["name"]}
        for spec in body.get("tools", [])
        if spec.get("type") == "namespace"
        for child in spec["tools"]
    ] + body.get("tools", [])
    tool = next(
        (spec for spec in tools if spec.get("name", "").endswith(_FIXTURE_TOOL["name"])), None
    )
    if tool is not None and sequence == 1:
        output_item = {
            "type": "function_call",
            "id": f"function_{sequence}",
            "call_id": "call_evidence",
            "name": tool["name"],
            "arguments": "{}",
            "status": "completed",
        }
        if "namespace" in tool:
            output_item["namespace"] = tool["namespace"]
    response = {
        "id": f"resp_{sequence}",
        "object": "response",
        "status": "completed",
        "output": [output_item],
        "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
    }
    events = [
        {
            "type": "response.created",
            "response": response | {"output": [], "status": "in_progress"},
        },
        {"type": "response.output_item.done", "output_index": 0, "item": output_item},
        {"type": "response.completed", "response": response},
    ]
    return "".join(
        f"event: {event['type']}\ndata: {json.dumps(event)}\n\n" for event in events
    ).encode()


def _pi_response() -> bytes:
    chunk = {
        "id": "chatcmpl-evidence",
        "object": "chat.completion.chunk",
        "created": 1,
        "model": _RESOURCE_NAME,
        "choices": [
            {
                "index": 0,
                "delta": {"role": "assistant", "content": _MODEL_MARKER},
                "finish_reason": "stop",
            }
        ],
    }
    return f"data: {json.dumps(chunk)}\n\ndata: [DONE]\n\n".encode()


class _FixtureHandler(BaseHTTPRequestHandler):
    server: _FixtureServer

    def log_message(self, *_args: object) -> None:
        pass

    def _send(self, status: int, content: bytes = b"", content_type: str = "application/json"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self) -> None:
        self._send(405)

    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/mcp":
            self.server.mcp_requests.append(body["method"])
            response = _fixture_mcp_result(
                body,
                credential_matches=self.headers.get("Authorization") == f"Bearer {_MCP_CREDENTIAL}",
            )
            self._send(202) if response is None else self._send(200, json.dumps(response).encode())
            return
        if self.path not in {"/v1/chat/completions", "/v1/responses"}:
            self._send(404)
            return
        self.server.model_requests.append(body)
        data = (
            _pi_response()
            if self.path.endswith("/chat/completions")
            else _codex_response(body, len(self.server.model_requests))
        )
        self._send(200, data, "text/event-stream")


@contextmanager
def _fixture_server() -> Iterator[_FixtureServer]:
    with _FixtureServer() as server:
        service = Thread(target=server.serve_forever, daemon=True)
        service.start()
        try:
            yield server
        finally:
            server.shutdown()
            service.join(timeout=2)


def _resource_catalog(
    root: Path,
    env: dict[str, str],
    host: HostId,
    kind: ResourceKind,
    transport: str | None,
    origin: str,
) -> tuple[Path, Path]:
    config = Path(env["XDG_CONFIG_HOME"]) / "sheba"
    config.mkdir(mode=0o700, parents=True, exist_ok=True)
    catalog = config / "global/config.toml"
    catalog.parent.mkdir(parents=True, exist_ok=True)
    details = f'[profiles.evidence]\nhost = "{host}"\n'
    machine = config / "host.toml"
    machine_text = ""
    if kind is ResourceKind.SKILL:
        skill = catalog.parent / "fixture/SKILL.md"
        skill.parent.mkdir()
        skill.write_text(
            f"---\nname: {_RESOURCE_NAME}\ndescription: Isolated evidence skill\n---\n"
            f"Return {_RESOURCE_MARKER}.\n",
            encoding="utf-8",
        )
        details += f'skills = ["{_RESOURCE_NAME}"]\n[skills.{_RESOURCE_NAME}]\npath = "fixture"\n'
    elif kind is ResourceKind.RULE:
        details += (
            f'rules = ["{_RESOURCE_NAME}"]\n[rules.{_RESOURCE_NAME}]\n'
            f'text = "Return {_RESOURCE_MARKER}."\n'
        )
    else:
        details += f'mcps = ["{_RESOURCE_NAME}"]\n'
        machine_text += f"""
[mcps.{_RESOURCE_NAME}]
transport = "{transport}"
visibility = "public"
env_var = "{_MCP_VAR}"
"""
        if transport == McpTransport.STDIO:
            script = root / "fixture_mcp.py"
            script.write_text(
                "import json, os, sys\n"
                f"_MCP_VAR = {_MCP_VAR!r}\n_MCP_NONCE = {_MCP_NONCE!r}\n"
                f"_MCP_CREDENTIAL = '-'.join({_MCP_CREDENTIAL.split('-')!r})\n"
                f"_FIXTURE_TOOL = {_FIXTURE_TOOL!r}\n"
                + inspect.getsource(_fixture_mcp_result)
                + inspect.getsource(_run_fixture_stdio)
                + "\n_run_fixture_stdio()\n",
                encoding="utf-8",
            )
            machine_text += (
                f"command = {json.dumps(sys.executable)}\nargs = [{json.dumps(str(script))}]\n"
            )
        else:
            machine_text += f"""endpoint_ref = "fixture-http"
[providers.fixture-http]
protocol = "openai-compatible"
base_url = "{origin}/mcp"
auth_kind = "none"
visibility = "public"
"""
    if host is HostId.AGY:
        machine_text += f'\n[hosts.agy.public]\nroot_dir = "{root / "public"}"\n'
    catalog.write_text(details, encoding="utf-8")
    machine.write_text(machine_text, encoding="utf-8")
    machine.chmod(0o600)
    return catalog, machine


def _materialize_resource_case(
    root: Path,
    cwd: Path,
    env: dict[str, str],
    host: HostId,
    mode: str,
    kind: ResourceKind,
    transport: str | None,
    version: str,
    origin: str,
    *,
    enabled: bool,
):
    from sheba.config import load_config
    from sheba.policy import resolve_effective
    from sheba.resources.projections import (
        build_projection_generation,
        canonical_rel_gen_dir,
        collect_projection_inputs,
        publish_projection_locked,
    )
    from sheba.safeio import acquire_state_lock, resolve_state_dir

    catalog, _ = _resource_catalog(root, env, host, kind, transport, origin)
    config = load_config(cwd, env)
    assert config is not None
    resolution = resolve_effective(
        config,
        effective_cwd=str(cwd),
        env=env,
        host=host,
        cli_profile="evidence" if enabled else None,
        reused_daemon_public_only=mode in {"acp", "app-server"},
    )
    inputs = collect_projection_inputs(config, resolution)
    native_args = {"rpc": ["--mode", "rpc"], "acp": ["acp"], "app-server": ["app-server"]}
    adapter = get_adapter(host)
    parsed = adapter.parse_args(native_args.get(mode, []), str(cwd))
    if not enabled:
        assert not inputs
        empty = root / "disabled"
        empty.mkdir()
        plan = adapter.plan_resource_projection(parsed, resolution, str(empty), ())
        (empty / "native").mkdir()
        return empty, plan, catalog

    (selected,) = inputs
    assert selected.item.kind is kind
    state = resolve_state_dir(env)
    generation = build_projection_generation(
        host=host,
        host_version=version,
        entry_mode=mode,
        renderer_format_version=1,
        profile_name="evidence",
        scope_dir=cwd,
        items=(selected.item,),
        host_writable_native=host is not HostId.PI,
    )
    directory = state / "projected" / canonical_rel_gen_dir(generation)
    plan = adapter.plan_resource_projection(parsed, resolution, str(directory), inputs)
    with acquire_state_lock(state):
        publish_projection_locked(state, generation, plan, effective_uid_fn=lambda: 1000)
    assert all(
        (directory / output.relative_path).read_bytes() == output.content
        for output in (*plan.item_outputs, *plan.native_outputs)
    )
    return directory, plan, catalog


def _trace_file_access(binary: Path, path: Path) -> list[str]:
    tracer = shutil.which("strace")
    if tracer is None:
        raise _EvidenceUnavailable("strace is required to observe native reads and writes")
    return [
        tracer,
        "-f",
        "-qq",
        "-yy",
        "-s",
        "4096",
        "-o",
        str(path),
        "-e",
        "trace=%file,%process,fchdir",
        str(binary),
    ]


_FILE_MUTATION_PATHS = {
    **dict.fromkeys(
        (
            "truncate",
            "rmdir",
            "unlink",
            "mkdir",
            "creat",
            "mknod",
            "chmod",
            "open",
            "utime",
            "utimes",
            "chown",
            "lchown",
            "setxattr",
            "lsetxattr",
            "removexattr",
            "lremovexattr",
        ),
        (0,),
    ),
    **dict.fromkeys(
        (
            "unlinkat",
            "mkdirat",
            "openat",
            "openat2",
            "mknodat",
            "fchmodat",
            "fchmodat2",
            "utimensat",
            "futimesat",
            "fchownat",
        ),
        (1,),
    ),
    **dict.fromkeys(("link", "rename"), (0, 1)),
    **dict.fromkeys(("linkat", "renameat", "renameat2"), (1, 3)),
    "symlink": (1,),
    "symlinkat": (2,),
}
_TRACE_ARG = re.compile(r'("(?:[^"\\]|\\.)*"|<[^>]+>|[^,"<])+')
_TRACE_CALL = re.compile(r"(\w+)\((.*)\)\s+=\s+(?P<result>-?\d+)(.*)")
_TRACE_FD_PATH = re.compile(r"(?:AT_FDCWD|\d+)<(/[^>]+)>")


def _trace_path(operand: str, cwd: Path, dirfd: str = "AT_FDCWD") -> Path:
    name = os.fsdecode(ast.literal_eval(f"b{operand}"))
    if os.path.isabs(name):
        return Path(os.path.normpath(name))
    if match := _TRACE_FD_PATH.fullmatch(dirfd):
        cwd = Path(match[1])
    else:
        assert dirfd == "AT_FDCWD", f"missing strace dirfd path: {dirfd}"
    return Path(os.path.normpath(cwd / name))


def _trace_calls(trace: str) -> Iterator[tuple[str, str]]:
    pending = {}
    for line in trace.splitlines():
        pid, _, call = line.partition(" ")
        if not pid.isdecimal():
            pid, call = "", line
        call = call.lstrip()
        if call.endswith(" <unfinished ...>"):
            pending[pid] = call.removesuffix(" <unfinished ...>")
            continue
        if call.startswith("<... "):
            call = pending.pop(pid, "") + call.partition(" resumed>")[2]
        yield pid, call


def _file_writes(trace: str, root: Path) -> set[Path]:
    writes = set()
    cwd_by_pid: dict[str, list[Path]] = {}
    for pid, call in _trace_calls(trace):
        match = _TRACE_CALL.fullmatch(call)
        if match is None:
            continue
        syscall, args, result, annotation = match.groups()
        if result.startswith("-"):
            continue
        cwd = cwd_by_pid.setdefault(pid, [root])
        if syscall in {"clone", "clone3", "fork", "vfork"} and result != "0":
            cwd_by_pid[result] = cwd if "CLONE_FS" in args else cwd.copy()
        if syscall == "chdir":
            cwd[0] = _trace_path(args, cwd[0])
        elif syscall == "fchdir":
            fd = _TRACE_FD_PATH.fullmatch(args)
            assert fd is not None, f"missing strace fchdir path: {args}"
            cwd[0] = Path(os.path.normpath(fd[1]))
        if syscall not in _FILE_MUTATION_PATHS:
            continue

        operands = [field[0].strip() for field in _TRACE_ARG.finditer(args)]
        open_path = syscall in {"open", "openat", "openat2"}
        indices = _FILE_MUTATION_PATHS[syscall]
        if open_path and not re.search(
            r"\bO_(WRONLY|RDWR|CREAT|TRUNC|TMPFILE)\b", " ".join(operands[indices[0] + 1 :])
        ):
            continue
        paths = set()
        for i in indices:
            if i >= len(operands) or operands[i] == "NULL" or not operands[i].startswith('"'):
                continue
            dirfd = operands[i - 1] if i and syscall.endswith(("at", "at2")) else "AT_FDCWD"
            paths.add(_trace_path(operands[i], cwd[0], dirfd))
        # The open result identifies the actual target behind an existing symlink.
        if (open_path or syscall == "creat") and (
            opened := re.fullmatch(r"<(/[^>]+)>", annotation)
        ):
            paths.add(Path(os.path.normpath(opened[1])))
        # Ignore terminal devices and user-namespace bookkeeping only on open.
        writes.update(
            path
            for path in paths
            if not (
                open_path
                and re.fullmatch(
                    r"/dev/(?:null|tty|ptmx|pts/\d+)|/proc/\d+/(uid_map|gid_map|setgroups)",
                    str(path),
                )
            )
        )
    return writes


def _assert_contained_writes(trace: str, cwd: Path, allowed: Path) -> None:
    writes = _file_writes(trace, cwd)
    assert writes, "strace did not record any writes"
    external = {path for path in writes if not path.is_relative_to(allowed)}
    assert not external, external


@pytest.mark.parametrize(
    "mutation",
    [
        'symlink("data", "/outside/link") = 0',
        'link("/allowed/original", "/outside/link") = 0',
        'truncate("/outside/data", 0) = 0',
        'rmdir("/outside/subdir") = 0',
        'open("../outside/data", O_WRONLY|O_CREAT, 0600) = 3',
        'renameat2(AT_FDCWD, "data", 9</allowed/subdir>, "../../outside/data", 0) = 0',
        'chdir("subdir") = 0\n5 mkdir("../../outside/subdir", 0700) = 0',
        'fchdir(3</allowed/subdir>) = 0\n5 unlink("../../outside/file") = 0',
        'openat2(AT_FDCWD, "../outside/data", {flags=O_WRONLY|O_CREAT}, 24) = 3',
        'symlinkat("data", 9</allowed>, "../outside/link" <unfinished ...>\n'
        "6 close(7) = 0\n5 <... symlinkat resumed>) = 0",
        'utimensat(AT_FDCWD, "/outside/file", NULL, 0) = 0',
        'setxattr("/outside/file", "user.test", "1", 1, 0) = 0',
        'fchownat(AT_FDCWD, "../outside/file", 1000, 1000, 0) = 0',
    ],
)
def test_file_write_containment_detects_external_mutations(mutation: str) -> None:
    root = Path("/allowed")
    baseline = (
        '5 creat("fixture", 0600) = 3\n'
        '5 openat(AT_FDCWD, "/proc/6/uid_map", O_WRONLY) = 4</proc/6/uid_map>'
    )
    _assert_contained_writes(baseline, root, root)
    with pytest.raises(AssertionError, match="/outside/"):
        _assert_contained_writes(f"{baseline}\n5 {mutation}", root, root)


def _pi_native_case(
    binary: Path,
    mode: str,
    kind: ResourceKind,
    origin: str,
    args: tuple[str, ...],
    env: dict[str, str],
    cwd: Path,
    trace: Path,
    *,
    enabled: bool,
) -> dict:
    agent_dir = Path(env["PI_CODING_AGENT_DIR"])
    (agent_dir / "models.json").write_text(
        json.dumps(
            {
                "providers": {
                    "fixture": {
                        "api": "openai-completions",
                        "baseUrl": f"{origin}/v1",
                        "apiKey": "$" + _MODEL_VAR,
                        "models": [{"id": _RESOURCE_NAME}],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    prompt = (
        f"/skill:{_RESOURCE_NAME} use the skill"
        if enabled and kind is ResourceKind.SKILL
        else "evidence prompt"
    )
    argv = [
        *_trace_file_access(binary, trace),
        "--no-extensions",
        "--provider",
        "fixture",
        "--model",
        _RESOURCE_NAME,
        "--no-context-files",
        *args,
    ]
    env = env | {"PI_OFFLINE": "1"}
    if mode == "standalone":
        result = _run([*argv, "--print", prompt], env, cwd)
        assert result.returncode == 0 and _MODEL_MARKER in result.stdout, (
            result.stderr or result.stdout
        )
        return {}
    with _rpc_process([*argv, "--mode", "rpc"], env, cwd) as rpc:
        state = rpc.pi("get_state")
        assert state["model"]["id"] == _RESOURCE_NAME
        commands = rpc.pi("get_commands")["commands"]
        rpc.send({"id": "prompt", "type": "prompt", "message": prompt})
        assert rpc._response("prompt")["success"]
        deadline = time.monotonic() + _TIMEOUT
        while (event := rpc._read(deadline)) is not None:
            if event["type"] == "agent_end":
                assert _MODEL_MARKER in json.dumps(event), event
                break
        else:
            raise AssertionError("Pi closed RPC before the agent turn ended")
    return {"commands": commands}


def _pi_resource_case(
    binary: Path,
    mode: str,
    kind: ResourceKind,
    transport: str | None,
    root: Path,
    cwd: Path,
    env: dict[str, str],
    server: _FixtureServer,
    stages: dict,
    version: str,
) -> None:
    if kind is ResourceKind.MCP:
        help_result = _run([binary, "--help"], env | {"PI_OFFLINE": "1"}, cwd)
        assert help_result.returncode == 0 and "--no-mcp" in help_result.stdout
        _, machine = _resource_catalog(root, env, HostId.PI, kind, transport, server.origin)
        assert (
            get_adapter(HostId.PI)
            .capability()
            .mcp_transport_state(version, mode, McpTransport(transport))
            is CapabilityState.UNVERIFIED
        )
        _assert_pi_mcp_runtime_denial(binary, mode, root, cwd, env, machine, transport)
        return

    for enabled in (True, False):
        server.model_requests.clear()
        iteration = root / ("enabled" if enabled else "control")
        iteration.mkdir()
        control_env = env | {"XDG_CONFIG_HOME": str(iteration / "xdg-config")}
        old_trace = iteration / "pi.trace"
        directory, plan, _ = _materialize_resource_case(
            iteration,
            cwd,
            control_env,
            HostId.PI,
            mode,
            kind,
            transport,
            version,
            server.origin,
            enabled=enabled,
        )
        if enabled:
            stages["projected"] = CapabilityState.PASSED
        for file in plan.item_outputs:
            path = directory / file.relative_path
            assert stat.S_IMODE(path.stat().st_mode) == 0o400
            assert stat.S_IMODE(path.parent.stat().st_mode) == 0o500
        args = plan.args or ("--no-skills",)
        data = _pi_native_case(
            binary, mode, kind, server.origin, args, env, cwd, old_trace, enabled=enabled
        )
        trace = old_trace.read_text(errors="replace")
        (body,) = server.model_requests
        messages = body["messages"]
        assert body["model"] == _RESOURCE_NAME
        if kind is ResourceKind.SKILL:
            system_messages = [
                message["content"]
                for message in messages
                if message["role"] in {"system", "developer"}
            ]
            assert (f"<name>{_RESOURCE_NAME}</name>" in json.dumps(system_messages)) is enabled
            if mode == "rpc":
                assert (
                    any(
                        command["name"] == f"skill:{_RESOURCE_NAME}" for command in data["commands"]
                    )
                    is enabled
                )
        elif enabled:
            assert any(str(directory / item.relative_path) in trace for item in plan.item_outputs)
        if enabled:
            stages["enumerated"] = CapabilityState.PASSED
        assert (_RESOURCE_MARKER in json.dumps(messages)) is enabled
        _assert_contained_writes(trace, cwd, Path(env["PI_CODING_AGENT_DIR"]))
    stages["selected"] = CapabilityState.PASSED


def _assert_pi_mcp_runtime_denial(
    binary: Path,
    mode: str,
    root: Path,
    cwd: Path,
    env: dict[str, str],
    machine: Path,
    transport: str,
) -> None:
    agent_dir = root / "shim-agent"
    agent_dir.mkdir(mode=0o700)
    registry = machine.read_text(encoding="utf-8").replace(
        f"[mcps.{_RESOURCE_NAME}]\n", f"[mcps.{_RESOURCE_NAME}]\nenabled_by_default = true\n"
    )
    machine.write_text(
        registry + f"\n[hosts.pi]\nbinary = {json.dumps(str(binary))}\n", encoding="utf-8"
    )
    launch_env = env | {"PI_CODING_AGENT_DIR": str(agent_dir)}
    launchers = root / "launchers"
    exported = run_sheba_subprocess(["export-bin", "--bin-dir", str(launchers)], launch_env, cwd)
    assert exported.returncode == 0, exported.stderr
    args = ("--mode", "rpc") if mode == "rpc" else ()
    launch = _run([launchers / "sheba-pi", *args], launch_env, cwd)
    assert launch.returncode == 4 and launch.stdout == "", launch.stderr or launch.stdout
    assert f"MCP transport {transport} {_RESOURCE_NAME} projection is unverified" in launch.stderr


def _codex_native_case(
    binary: Path,
    mode: str,
    kind: ResourceKind,
    directory: Path,
    args: tuple[str, ...],
    env: dict[str, str],
    cwd: Path,
    trace: Path,
    server: _FixtureServer,
    *,
    enabled: bool,
) -> bool:
    provider = (
        '{name="Fixture",wire_api="responses",'
        f'base_url="{server.origin}/v1",env_key="{_MODEL_VAR}"}}'
    )
    argv = [
        *_trace_file_access(binary, trace),
        *args,
        "-c",
        f"model_providers.fixture={provider}",
        "-c",
        'model_provider="fixture"',
        "-m",
        _RESOURCE_NAME,
        "-c",
        'approval_policy="never"',
        "-c",
        "features.shell_snapshot=false",
    ]
    native = directory / "native"
    prompt = (
        "Use $" + _RESOURCE_NAME + " for this evidence."
        if enabled and kind is ResourceKind.SKILL
        else "Evidence prompt"
    )
    if mode == "standalone":
        if enabled and kind is ResourceKind.MCP:
            # Approve only the fixture tool in this isolated native TUI probe.
            tool = _FIXTURE_TOOL["name"]
            argv.extend(
                ("-c", f'mcp_servers.{_RESOURCE_NAME}.tools.{tool}.approval_mode="approve"')
            )
        _trace_tui(
            [*argv, "--no-daemon", "--no-alt-screen", prompt],
            env,
            cwd,
            wait_for=_MODEL_MARKER.encode(),
            timeout=35,
        )
        (first, *_) = server.model_requests
        if kind is ResourceKind.MCP:
            return _FIXTURE_TOOL["name"] in json.dumps(first["tools"])
        if kind is ResourceKind.SKILL:
            return str(native / "skills" / _RESOURCE_NAME / "SKILL.md") in json.dumps(first)
        return str(native / "rules/AGENTS.md") in trace.read_text(errors="replace")

    with _codex_rpc(argv, env, cwd, native) as rpc:
        skill = native / "skills" / _RESOURCE_NAME / "SKILL.md"
        thread = rpc.codex("thread/start", cwd=str(cwd), model=_RESOURCE_NAME)["thread"]["id"]
        if kind is ResourceKind.MCP:
            listing = rpc.codex("mcpServerStatus/list", threadId=thread)["data"]
            matches = [item for item in listing if item["name"] == _RESOURCE_NAME]
            assert bool(matches) is enabled
            if enabled:
                assert _FIXTURE_TOOL["name"] in matches[0]["tools"]
                result = rpc.codex(
                    "mcpServer/tool/call",
                    threadId=thread,
                    server=_RESOURCE_NAME,
                    tool=_FIXTURE_TOOL["name"],
                    arguments={},
                )
                assert _MCP_NONCE in json.dumps(result)
            return bool(matches)
        if kind is ResourceKind.SKILL:
            (item,) = rpc.codex("skills/list", cwds=[str(cwd)])["data"]
            enumerated = any(
                entry["name"] == _RESOURCE_NAME and entry["enabled"] for entry in item["skills"]
            )
        else:
            config = rpc.codex("config/read", cwd=str(cwd))["config"]
            enumerated = config.get("model_instructions_file") == str(native / "rules/AGENTS.md")
        user_input = [{"type": "text", "text": prompt, "text_elements": []}]
        if enabled and kind is ResourceKind.SKILL:
            user_input.append({"type": "skill", "name": _RESOURCE_NAME, "path": str(skill)})
        rpc.codex("turn/start", threadId=thread, input=user_input)
        deadline = time.monotonic() + _TIMEOUT
        while (event := rpc._read(deadline)) is not None:
            if event.get("method") == "turn/completed":
                assert event["params"]["turn"]["status"] == "completed", event
                break
        else:
            raise AssertionError("Codex closed app-server before the agent turn ended")
        return enumerated


def _codex_resource_case(
    binary: Path,
    mode: str,
    kind: ResourceKind,
    transport: str | None,
    root: Path,
    cwd: Path,
    env: dict[str, str],
    server: _FixtureServer,
    stages: dict,
    version: str,
) -> None:
    from conftest import run_cli_with_dual_audit
    from sheba.resources.projections import load_projection_index_readonly
    from sheba.safeio import resolve_state_dir

    original_home = Path(env["CODEX_HOME"])
    original_files = {original_home / "auth.json", original_home / "sessions/canary.jsonl"}
    for path in original_files:
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text("private fixture canary", encoding="utf-8")
    external_sqlite = root / "external-sqlite"
    external_sqlite.mkdir()
    canary = external_sqlite / "canary"
    canary.write_text("external sqlite fixture")
    for enabled in (True, False):
        server.model_requests.clear()
        server.mcp_requests.clear()
        iteration = root / ("enabled" if enabled else "control")
        iteration.mkdir()
        launch_env = env | {
            "XDG_CONFIG_HOME": str(iteration / "xdg-config"),
            "CODEX_SQLITE_HOME": str(external_sqlite),
        }
        directory, plan, catalog = _materialize_resource_case(
            iteration,
            cwd,
            launch_env,
            HostId.CODEX,
            mode,
            kind,
            transport,
            version,
            server.origin,
            enabled=enabled,
        )
        native = directory / "native"
        native.mkdir(exist_ok=True, mode=0o700)
        assert not (native / "auth.json").exists() and not (native / "sessions").exists()
        if enabled:
            stages["projected"] = CapabilityState.PASSED
        trace_file = iteration / "codex.trace"
        visible = _codex_native_case(
            binary,
            mode,
            kind,
            directory,
            plan.args,
            launch_env | plan.env_updates,
            cwd,
            trace_file,
            server,
            enabled=enabled,
        )
        assert visible is enabled
        if enabled:
            stages["enumerated"] = CapabilityState.PASSED
        requests = json.dumps(server.model_requests)
        if kind is ResourceKind.MCP:
            if mode == "standalone":
                outputs = [
                    item
                    for body in server.model_requests
                    for item in body.get("input", [])
                    if item.get("type") == "function_call_output"
                ]
                assert (_MCP_NONCE in requests) is enabled, outputs
            if transport == McpTransport.STREAMABLE_HTTP:
                assert ("tools/call" in server.mcp_requests) is enabled
        else:
            assert (_RESOURCE_MARKER in requests) is enabled

        trace = trace_file.read_text(encoding="utf-8", errors="replace")
        assert all(str(path) not in trace for path in original_files)
        _assert_contained_writes(trace, cwd, native)
        assert list(external_sqlite.iterdir()) == [canary]
        assert canary.read_text() == "external sqlite fixture"
        if enabled:
            # A deleted profile retires its disposable generation via the real sync path.
            if mode == "standalone" or kind is not ResourceKind.MCP:
                assert (native / "sessions").is_dir()
            catalog.unlink()
            result = run_cli_with_dual_audit(
                ["sync", "--host", "codex", "--json"],
                launch_env,
                cwd=cwd,
                log_dir=iteration,
            )
            assert result.returncode == 0, result.stderr
            report = json.loads(result.stdout)["projections_reconciled"]
            assert report["removed_generations"] == 1
            assert not directory.exists()
            assert not load_projection_index_readonly(resolve_state_dir(launch_env)).generations
            assert result.strace_available, result.strace_blocked_reason
            assert not any(
                event.resolved_path
                and Path(event.resolved_path).is_relative_to(native / "sessions")
                and "O_DIRECTORY" not in str(event.flags)
                for event in result.strace_events
            )
    stages["selected"] = CapabilityState.PASSED


def _run_agy_auth_probe(
    argv: Sequence[str | Path], env: dict[str, str], cwd: Path, *, traced: bool = False
) -> subprocess.CompletedProcess[str]:
    """Run AGY --print and stop promptly once the 60s interactive OAuth prompt appears."""
    proc = subprocess.Popen(
        argv,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    assert proc.stdout is not None and proc.stderr is not None
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    interrupted = False
    deadline = time.monotonic() + _TIMEOUT
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ, stdout_buf)
            selector.register(proc.stderr, selectors.EVENT_READ, stderr_buf)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    with suppress(OSError):
                        os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait(timeout=5)
                    raise subprocess.TimeoutExpired(argv, _TIMEOUT)
                for key, _ in selector.select(min(remaining, 0.2)):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                    else:
                        key.data.extend(chunk)
                combined = (stdout_buf + stderr_buf).lower()
                if not interrupted and (
                    b"waiting for authentication" in combined
                    or b"authentication required" in combined
                ):
                    interrupted = True
                    with suppress(OSError):
                        if traced:
                            os.kill(_surface_tracee_pid(proc.pid), signal.SIGINT)
                        else:
                            os.killpg(proc.pid, signal.SIGINT)
        returncode = proc.wait(timeout=5)
    finally:
        if proc.poll() is None:
            with suppress(OSError):
                os.killpg(proc.pid, signal.SIGKILL)
            with suppress(OSError, subprocess.TimeoutExpired):
                proc.wait(timeout=5)
        proc.stdout.close()
        proc.stderr.close()
    return subprocess.CompletedProcess(
        argv,
        returncode,
        stdout_buf.decode("utf-8", errors="replace"),
        stderr_buf.decode("utf-8", errors="replace"),
    )


def _agy_native_case(
    binary: Path,
    mode: str,
    kind: ResourceKind,
    root: Path,
    cwd: Path,
    env: dict[str, str],
    directory: Path,
    args: tuple[str, ...],
    stages: dict,
    *,
    enabled: bool,
) -> None:
    native = directory / "native"
    if mode == "acp":
        app_data = (native / args[args.index("--app-data-dir") + 1]).resolve()
        assert not app_data.is_relative_to(directory)
        with _rpc_process(
            [
                binary,
                "acp",
                "--stdio",
                "--include-default-customizations=false",
                "--disable-telemetry",
                *args,
            ],
            env,
            cwd,
        ) as rpc:
            hello = rpc.codex("initialize", protocolVersion=1, clientCapabilities={})
            assert hello["agentInfo"]["version"] == _RESOURCE_PINS["agy"]
            rpc.send(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "session/new",
                    "params": {"cwd": str(cwd), "mcpServers": []},
                }
            )
            response = rpc._response(2)
            error = response.get("error", {})
            assert error.get("code") == -32000 and "Authentication required" in error.get(
                "message", ""
            ), response
        assert (app_data / "conversations").is_dir()
        assert not (native / "antigravity-cli").exists()
        return

    isolated_home = root / "standalone-home"
    isolated_home.mkdir()
    (isolated_home / ".gemini").symlink_to(native, target_is_directory=True)
    native_env = env | {"HOME": str(isolated_home)}
    if kind is ResourceKind.MCP:
        result = _run([binary, "mcp", "list"], native_env, cwd)
        assert result.returncode == 0 and (_RESOURCE_NAME in result.stdout) is enabled, (
            result.stderr
        )
        if enabled:
            stages["enumerated"] = CapabilityState.PASSED
    else:
        result = _run([binary, "plugin", "list", "--json"], native_env, cwd)
        assert result.returncode == 0, result.stderr
        # Package inventory is tracked here without treating it as native skill or rule discovery.
        assert (f"sheba-{kind}-{_RESOURCE_NAME}" in result.stdout) is enabled, result.stdout
    result = _run_agy_auth_probe(
        [binary, "--no-server", "--print", "Evidence prompt", "--output-format", "json"],
        native_env,
        cwd,
    )
    output = f"{result.stdout}\n{result.stderr}".lower()
    assert result.returncode != 0 and "authentication" in output, output


def _agy_resource_case(
    binary: Path,
    mode: str,
    kind: ResourceKind,
    transport: str | None,
    root: Path,
    cwd: Path,
    env: dict[str, str],
    server: _FixtureServer,
    stages: dict,
    version: str,
) -> None:
    for enabled in (True, False):
        iteration = root / ("enabled" if enabled else "control")
        iteration.mkdir()
        launch_env = env | {"XDG_CONFIG_HOME": str(iteration / "xdg-config")}
        directory, plan, _ = _materialize_resource_case(
            iteration,
            cwd,
            launch_env,
            HostId.AGY,
            mode,
            kind,
            transport,
            version,
            server.origin,
            enabled=enabled,
        )
        (directory / "native").mkdir(exist_ok=True, mode=0o700)
        if enabled:
            stages["projected"] = CapabilityState.PASSED
        _agy_native_case(
            binary,
            mode,
            kind,
            iteration,
            cwd,
            launch_env,
            directory,
            plan.args,
            stages,
            enabled=enabled,
        )
    raise _EvidenceUnavailable(
        "Pinned AGY requires native authentication before an isolated session can select resources"
    )


def _resource_worker(
    binary_path: str,
    host_id: str,
    mode: str,
    kind_name: str,
    transport: str | None,
    version: str,
    root_path: str,
) -> None:
    binary, host, kind, root = (
        Path(binary_path),
        HostId(host_id),
        ResourceKind(kind_name),
        Path(root_path),
    )
    cwd = root / "work"
    cwd.mkdir()
    env = dict(os.environ) | {_MCP_VAR: _MCP_CREDENTIAL, _MODEL_VAR: _synthetic_secret("model")}
    stages = dict.fromkeys(("projected", "enumerated", "selected"), CapabilityState.UNVERIFIED)
    result = {
        "execution_status": ExecutionStatus.PASS,
        "capability_state": CapabilityState.PASSED,
        "evidence_notes": "Enabled and disabled native controls verified",
    }
    observe = {
        HostId.PI: _pi_resource_case,
        HostId.CODEX: _codex_resource_case,
        HostId.AGY: _agy_resource_case,
    }[host]
    try:
        with _fixture_server() as server:
            observe(binary, mode, kind, transport, root, cwd, env, server, stages, version)
            if host is HostId.PI and kind is ResourceKind.MCP:
                result.update(
                    capability_state=CapabilityState.UNVERIFIED,
                    evidence_notes="Native MCP surface present; managed request fails closed",
                )
    except _CapabilityUnmet as exc:
        result.update(
            capability_state=CapabilityState.UNMET,
            unmet_reason="missing_resource_surface",
            evidence_notes=str(exc),
        )
        stages = dict.fromkeys(stages, CapabilityState.UNMET)
    except _EvidenceUnavailable as exc:
        result.update(
            execution_status=ExecutionStatus.BLOCKED,
            capability_state=CapabilityState.UNVERIFIED,
            evidence_notes=str(exc),
        )
    except (Exception, pytest.fail.Exception):
        traceback.print_exc()
        result.update(
            execution_status=ExecutionStatus.FAIL,
            capability_state=CapabilityState.FAILED,
            evidence_notes="Pinned native resource probe or control failed",
        )
    print(json.dumps(result | stages))


def _loopback_prefix(
    env: dict[str, str], cwd: Path, *, mask_source: Path | None = None
) -> list[str]:
    offline = _offline_prefix(env, cwd)
    ip, setpriv = shutil.which("ip"), shutil.which("setpriv")
    if ip is None or setpriv is None:
        raise _EvidenceUnavailable(
            "ip and setpriv are required to isolate loopback with enforced file modes"
        )
    setup = 'ip=$1; shift; "$ip" link set lo up && exec "$@"'
    setup_args = [ip]
    if mask_source is not None:
        mount = shutil.which("mount")
        if mount is None:
            raise _EvidenceUnavailable("mount is required to mask the checkout's source")
        offline[-1:] = ["--mount", "--"]
        setup = 'mount=$1; source=$2; shift 2; "$mount" -t tmpfs -o ro tmpfs "$source" && ' + setup
        setup_args[:0] = [mount, str(mask_source)]
    prefix = [
        *offline,
        "/bin/sh",
        "-c",
        setup,
        "sheba-loopback",
        *setup_args,
        setpriv,
        "--no-new-privs",
        "--bounding-set=-all",
        "--",
    ]
    probe = _run([*prefix, "/bin/true"], env, cwd)
    if probe.returncode != 0:
        raise _EvidenceUnavailable("cannot bring up capability-restricted isolated loopback")
    return prefix


_RESOURCE_MATRIX = [
    pytest.param(
        host, mode, kind, transport, id="-".join(filter(None, (host, mode, kind, transport)))
    )
    for host, modes in HOST_ENTRY_MODES.items()
    for mode in modes
    for kind in ResourceKind
    for transport in (tuple(McpTransport) if kind is ResourceKind.MCP else (None,))
]


@pytest.mark.parametrize("host,mode,kind,transport", _RESOURCE_MATRIX)
def test_pinned_resource_evidence(
    host: HostId,
    mode: str,
    kind: ResourceKind,
    transport: McpTransport | None,
    hermetic_env: HermeticEnv,
    request: pytest.FixtureRequest,
) -> None:
    henv = hermetic_env
    pin = _HostEvidence(host)
    observed = {}
    stderr = ""
    try:
        binary = _host_binary(host)
        variable = f"SHEBA_TEST_{host.upper()}"
        version = _RESOURCE_PINS.get(host)
        expected_version = os.environ.get(f"{variable}_EXPECTED_VERSION")
        digest = os.environ.get(f"{variable}_EXPECTED_SHA256")
        if host is HostId.PI and digest is None:
            digest = os.environ.get("SHEBA_TEST_PI_SHA256")
        if host is HostId.DSH:
            expected_version, digest = _dsh_pin_inputs(binary)
        if (
            host is not HostId.AGY
            and version is not None
            and expected_version not in {None, version}
        ):
            raise _EvidenceUnavailable("configured binary version does not match the v0.2 pin")
        env = _host_env(henv)
        prefix = _loopback_prefix(env, henv.root)
        if host is HostId.AGY:
            _verify_agy_pin(pin, binary, prefix, env, henv.root)
        else:
            _verify_pin(
                pin,
                binary,
                prefix,
                env,
                henv.root,
                version or expected_version,
                expected_sha256=digest,
            )
        if host is HostId.DSH:
            raise _EvidenceUnavailable("standalone dsh discovery and protocol are still unverified")
        fields = (
            str(binary),
            str(host),
            mode,
            str(kind),
            str(transport) if transport else None,
            pin.version,
            str(henv.root),
        )
        program = (
            "import sys\n"
            f"sys.path.insert(0, {str(Path(__file__).parent)!r})\n"
            "from test_host_evidence import _resource_worker\n"
            f"_resource_worker(*{fields!r})"
        )
        result = subprocess.run(
            [*prefix, sys.executable, "-c", program],
            env=env,
            cwd=henv.root,
            input="",
            capture_output=True,
            text=True,
            timeout=80,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        observed = json.loads(result.stdout)
        stderr = result.stderr
    except _EvidenceUnavailable as exc:
        observed = {
            "execution_status": ExecutionStatus.BLOCKED,
            "capability_state": CapabilityState.UNVERIFIED,
            "evidence_notes": str(exc),
        }
    except subprocess.TimeoutExpired:
        observed = {
            "execution_status": ExecutionStatus.FAIL,
            "capability_state": CapabilityState.FAILED,
            "evidence_notes": "Pinned native resource evidence timed out",
        }
    evidence = HostResourceEvidence(
        host=host,
        version=pin.version,
        binary_sha256=pin.binary_sha256,
        entry_mode=mode,
        resource_kind=kind,
        mcp_transport=transport,
        projected=CapabilityState(observed.get("projected", CapabilityState.UNVERIFIED)),
        enumerated=CapabilityState(observed.get("enumerated", CapabilityState.UNVERIFIED)),
        selected=CapabilityState(observed.get("selected", CapabilityState.UNVERIFIED)),
        execution_status=ExecutionStatus(observed["execution_status"]),
        capability_state=CapabilityState(observed["capability_state"]),
        unmet_reason=observed.get("unmet_reason"),
        evidence_notes=observed["evidence_notes"],
    )
    _print_evidence(request, serialize_host_resource_evidence(evidence))
    if evidence.execution_status is ExecutionStatus.BLOCKED:
        pytest.skip(f"BLOCKED/unverified: {evidence.evidence_notes}")
    assert evidence.execution_status is ExecutionStatus.PASS, stderr or evidence.evidence_notes


@pytest.mark.parametrize("override_pin", [False, True])
def test_agy_resource_evidence_rejects_wrong_binary_before_execution(
    hermetic_env: HermeticEnv, monkeypatch, request: pytest.FixtureRequest, override_pin: bool
) -> None:
    binary = hermetic_env.root / "wrong-agy"
    binary.write_bytes(b"wrong AGY binary")
    binary.chmod(0o700)
    monkeypatch.setenv("SHEBA_TEST_AGY_BIN", str(binary))
    monkeypatch.delenv("SHEBA_TEST_AGY_EXPECTED_SHA256", raising=False)
    if override_pin:
        monkeypatch.setenv(
            "SHEBA_TEST_AGY_EXPECTED_SHA256", hashlib.sha256(binary.read_bytes()).hexdigest()
        )
    with (
        patch(f"{__name__}._loopback_prefix", return_value=[]),
        patch("subprocess.run") as execute,
        pytest.raises(pytest.skip.Exception, match="SHA-256 pin mismatch"),
    ):
        test_pinned_resource_evidence(
            HostId.AGY, "standalone", ResourceKind.RULE, None, hermetic_env, request
        )
    execute.assert_not_called()


@pytest.mark.parametrize("host", ["agy", "dsh"])
@pytest.mark.parametrize("selection", ["model", "profile", "plugin"])
def test_pinned_native_selection_evidence(
    host: str, selection: str, hermetic_env: HermeticEnv, request: pytest.FixtureRequest
) -> None:
    henv = hermetic_env
    with _host_evidence(request, host, selection=selection) as evidence:
        binary = _host_binary(host)
        env = _host_env(henv)
        offline = _offline_prefix(env, henv.root)
        if host == "dsh":
            version, digest = _dsh_pin_inputs(binary)
            _verify_pin(evidence, binary, offline, env, henv.root, version, expected_sha256=digest)
        else:
            _verify_agy_pin(evidence, binary, offline, env, henv.root)
        if host == "dsh":
            repo = _git_repo(henv.root / "repo", env)
            henv.write_host_toml(f"[hosts.dsh]\nbinary = {json.dumps(str(binary))}\n")
            _export_shims(henv, repo, env, include_unverified=True)
            probe = _run([*offline, henv.sheba_bin_dir / "sheba-dsh", "--version"], env, repo)
            assert probe.returncode == 0, probe.stderr
            raise _EvidenceUnavailable(
                f"standalone dsh {selection} selection requires a verified launch contract"
            )

        repo = _git_repo(henv.root / "repo", env)
        henv.write_host_toml(f"[hosts.agy]\nbinary = {json.dumps(str(binary))}\n")
        first, second = "gemini-3.1-pro-high", "claude-sonnet-4-6"
        catalog = f"""
[defaults]
host = "agy"
model = "first"
[providers.agy-native]
protocol = "native-oauth"
auth_kind = "oauth"
hosts = ["agy"]
[models.first]
provider = "agy-native"
remote_id = "{first}"
[models.second]
provider = "agy-native"
remote_id = "{second}"
[models.second.native.agy]
effort = "low"
mode = "plan"
"""
        if selection == "model":
            henv.write_global_config(catalog)
            controls = [("sheba-agy", (), first), ("sheba-agy", ("--model", "second"), second)]
        elif selection == "profile":
            henv.write_global_config(
                catalog
                + """
[profiles.first]
host = "agy"
default_model = "first"
[profiles.second]
host = "agy"
default_model = "second"
"""
            )
            controls = [("agy-first", (), first), ("agy-second", (), second)]
        else:
            plugin = "fixture-user-plugin"
            config = henv.home / ".gemini/config"
            package = config / "plugins" / plugin
            package.mkdir(parents=True)
            (package / "plugin.json").write_text(json.dumps({"name": plugin, "version": "1.0.0"}))
            henv.write_global_config(
                catalog
                + f"""
[plugins.user-fixture]
host = "agy"
native_ref = "{plugin}"

[profiles.enabled]
host = "agy"
default_model = "first"
plugins_enable = ["user-fixture"]

[profiles.disabled]
host = "agy"
default_model = "first"
plugins_disable = ["user-fixture"]
"""
            )
            controls = [("agy-enabled", ("enabled",), True), ("agy-disabled", ("disabled",), False)]
        _export_shims(henv, repo, env)
        for index, (shim, flags, expected) in enumerate(controls):
            if selection == "plugin":
                (profile,) = flags
                checked = _run(
                    [
                        *offline,
                        sys.executable,
                        "-m",
                        "sheba",
                        "check",
                        "--host",
                        "agy",
                        "--profile",
                        profile,
                        "--json",
                    ],
                    env,
                    repo,
                )
                report = json.loads(checked.stdout)
                assert checked.returncode == 0, checked.stderr
                assert "agy_standalone_isolation_unverified" in report["blockers"]
                declared = report["declared"]
                assert ("user-fixture" in declared["plugins_enabled"]) is expected
                (config / "config.json").write_text(
                    json.dumps({"plugins": {plugin: {"enabled": expected}}})
                )
                inventory = _run([*offline, binary, "plugin", "list", "--json"], env, repo)
                assert inventory.returncode == 0, inventory.stderr
                (entry,) = json.loads(inventory.stdout)
                assert entry["name"] == plugin and entry["enabled"] is expected
                launch_flags: tuple[str, ...] = ()
            else:
                launch_flags = flags
            trace = henv.root / f"agy-{selection}-{index}.trace"
            prefix = _trace_prefix(trace, offline, env, repo)
            trial = _run_agy_auth_probe(
                [
                    *prefix,
                    *offline,
                    henv.sheba_bin_dir / shim,
                    *launch_flags,
                    "--print",
                    "Evidence prompt",
                    "--output-format",
                    "json",
                ],
                env,
                repo,
            )
            if selection == "plugin":
                assert (
                    trial.returncode == 4 and "isolation is unverified" in trial.stderr.lower()
                ), trial.stderr
                assert not _native_exec_lines(trace.read_text(), binary)
            else:
                output = f"{trial.stdout}\n{trial.stderr}".lower()
                assert trial.returncode != 0 and "authentication" in output, output
                (handoff,) = _native_exec_lines(trace.read_text(), binary)
                assert '"--no-server"' in handoff, handoff
                assert f'"--model", "{expected}"' in handoff, handoff
                if selection == "profile" and expected == second:
                    assert '"--effort", "low"' in handoff and '"--mode", "plan"' in handoff
        if selection == "plugin":
            raise _EvidenceUnavailable(
                "AGY check --profile and native plugin inventory matched both controls. "
                "agy-enabled and agy-disabled standalone launches fail closed (exit 4) because "
                "AGY standalone plugin isolation is unverified"
            )
        raise _EvidenceUnavailable(
            "AGY shim arguments matched both controls. "
            f"Native authentication blocks runtime {selection} selection"
        )


def test_pinned_pi_launch_and_plugin_toggle(
    hermetic_env: HermeticEnv, request: pytest.FixtureRequest
) -> None:
    henv = hermetic_env
    with _host_evidence(request, "pi") as evidence:
        binary = _host_binary("pi")
        env = _host_env(henv) | {"PI_FIXTURE_API_KEY": _synthetic_secret("pi")}
        offline = _offline_prefix(env, henv.root)
        _verify_pin(
            evidence,
            binary,
            offline,
            env,
            henv.root,
            _RESOURCE_PINS["pi"],
            expected_sha256=os.environ.get(
                "SHEBA_TEST_PI_EXPECTED_SHA256", os.environ.get("SHEBA_TEST_PI_SHA256")
            ),
        )
        repo = _git_repo(henv.root / "repo", env)
        alternate = "fixture-alt"
        command = "sheba-profile-fixture"
        extension = _pi_auto_extension(henv.pi_agent_dir, command)
        henv.write_host_toml(f"""schema_version = 1

[hosts.pi]
binary = {json.dumps(str(binary))}
agent_dir = {json.dumps(str(henv.pi_agent_dir))}

[plugins.fixture]
host = "pi"
native_ref = {json.dumps(str(extension))}
visibility = "public"
enabled_by_default = true
""")
        henv.write_global_config(
            _public_catalog("pi")
            + f"""
[models.public-alt]
provider = "{_PUBLIC_PROVIDER}"
remote_id = "{alternate}"

[profiles.alternate]
host = "pi"
default_model = "public-alt"
plugins_disable = ["fixture"]
"""
        )
        (henv.pi_agent_dir / "models.json").write_text(
            json.dumps(
                {
                    "providers": {
                        _PUBLIC_PROVIDER: {
                            "api": "openai-completions",
                            "baseUrl": _PUBLIC_URL,
                            "apiKey": "$PI_FIXTURE_API_KEY",
                            "models": [{"id": model} for model in (_MODEL, alternate)],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        _export_shims(henv, repo, env)
        for shim, flags, expected, enabled in (
            ("sheba-pi", (), _MODEL, True),
            ("sheba-pi", ("--model", "public-alt"), alternate, True),
            ("pi-alternate", (), alternate, False),
        ):
            argv = [*offline, henv.sheba_bin_dir / shim, "--approve", "--mode", "rpc", *flags]
            with _rpc_process(argv, env, repo) as rpc:
                model = rpc.pi("get_state")["model"]
                assert (model["provider"], model["id"]) == (_PUBLIC_PROVIDER, expected)
                commands = {entry["name"] for entry in rpc.pi("get_commands")["commands"]}
                assert (command in commands) is enabled


def test_codex_inline_config_overrides(
    hermetic_env: HermeticEnv, request: pytest.FixtureRequest
) -> None:
    henv = hermetic_env
    with _host_evidence(
        request, "codex", selection="inline config overrides", entry_mode="app-server"
    ) as evidence:
        binary = _host_binary("codex")
        env = _host_env(henv)
        offline = _offline_prefix(env, henv.root)
        _verify_pin(
            evidence,
            binary,
            offline,
            env,
            henv.root,
            _CODEX_VERSION,
            expected_sha256=os.environ.get("SHEBA_TEST_CODEX_EXPECTED_SHA256"),
        )
        home = Path(env["CODEX_HOME"])
        home.mkdir(parents=True, exist_ok=True)
        repo = _git_repo(henv.root / "repo", env).resolve()
        fixture = create_codex_fixture_marketplace(home)
        script = henv.root / "plugin_mcp.py"
        script.write_text(
            "import json, sys\n"
            f"_FIXTURE_TOOL = {_FIXTURE_TOOL!r}\n_MCP_NONCE = {_MCP_NONCE!r}\n"
            + inspect.getsource(_fixture_mcp_result)
            + "\nfor line in sys.stdin:\n"
            "    result = _fixture_mcp_result(json.loads(line), credential_matches=True)\n"
            "    if result is not None:\n"
            "        print(json.dumps(result), flush=True)\n",
            encoding="utf-8",
        )
        manifest = {
            name: {"command": sys.executable, "args": [str(script)], "enabled": enabled}
            for name, enabled in (("bundled-on", True), ("bundled-off", False))
        }
        (fixture["plugin_dir"] / ".mcp.json").write_text(json.dumps(manifest), encoding="utf-8")
        (home / "config.toml").write_text(_codex_native_config(_PUBLIC_PROVIDER), encoding="utf-8")
        _install_codex_fixture([*offline, binary], fixture, env, repo)
        native_config = home / "config.toml"
        plugin_ref = fixture["plugin_ref"]
        # New schema fields can be read from TOML even if legacy -c rejects them.
        with native_config.open("a", encoding="utf-8") as config:
            config.write('\n[skills]\ncatalog_layout = "descriptions_and_names"\n')
        args = [
            *offline,
            binary,
            "-c",
            'model="fixture-model"',
            "-c",
            'model_reasoning_effort="high"',
            "-c",
            'developer_instructions="Fixture developer instructions."',
            "-c",
            'mcp_oauth_credentials_store="disabled"',
        ]
        for overlays, expected in (
            ('bundled-on={disabled_tools=["blocked"]},bundled-off={}', "bundled-on"),
            ("bundled-on={enabled=false},bundled-off={enabled=true}", "bundled-off"),
        ):
            override = f'plugins={{"{plugin_ref}"={{enabled=true,mcp_servers={{{overlays}}}}}}}'
            with _codex_rpc([*args, "-c", override], env, repo, home) as rpc:
                config, _, _ = _observe_codex_plugin(rpc, repo, fixture, enabled=True)
                assert config["model"] == "fixture-model"
                assert config["model_reasoning_effort"] == "high"
                assert config["developer_instructions"] == "Fixture developer instructions."
                assert config["mcp_oauth_credentials_store"] == "disabled"
                assert config["skills"]["catalog_layout"] == "descriptions_and_names"
                thread = rpc.codex("thread/start", cwd=str(repo))["thread"]["id"]
                listing = rpc.codex("mcpServerStatus/list", threadId=thread)["data"]
                active = [
                    server["name"]
                    for server in listing
                    if server["name"].endswith(tuple(manifest))
                    and _FIXTURE_TOOL["name"] in server["tools"]
                ]
                assert len(active) == 1 and active[0].endswith(expected), listing
                result = rpc.codex(
                    "mcpServer/tool/call",
                    threadId=thread,
                    server=active[0],
                    tool=_FIXTURE_TOOL["name"],
                    arguments={},
                )
                assert _MCP_NONCE in json.dumps(result)


def test_codex_model_profile_and_plugin_launch(
    hermetic_env: HermeticEnv, request: pytest.FixtureRequest
) -> None:
    henv = hermetic_env
    with _host_evidence(request, "codex") as evidence:
        binary = _host_binary("codex")
        env = _host_env(henv)
        offline = _offline_prefix(env, henv.root)
        _verify_pin(
            evidence,
            binary,
            offline,
            env,
            henv.root,
            _RESOURCE_PINS["codex"],
            expected_sha256=os.environ.get("SHEBA_TEST_CODEX_EXPECTED_SHA256"),
        )
        repo = _git_repo(henv.root / "repo", env).resolve()
        public_home = henv.codex_public_home
        fixture = create_codex_fixture_marketplace(public_home)
        native_env = env | {"CODEX_HOME": str(public_home)}
        _install_codex_fixture([*offline, binary], fixture, native_env, repo)
        native_config = public_home / "config.toml"
        enabled = _codex_native_config(_PUBLIC_PROVIDER) + native_config.read_text()
        toggle = f'[plugins."{fixture["plugin_ref"]}"]\nenabled = '
        disabled = enabled.replace(toggle + "true", toggle + "false")
        assert enabled != disabled
        henv.write_host_toml(f"""schema_version = 1

[hosts.codex]
binary = {json.dumps(str(binary))}

[hosts.codex.public]
codex_home = {json.dumps(str(public_home))}
""")
        enabled_model, disabled_model = "fixture-fast", "fixture-alt"
        henv.write_global_config(
            _public_catalog("codex")
            + f"""
[models.public-enabled]
provider = "{_PUBLIC_PROVIDER}"
remote_id = "{enabled_model}"

[models.public-disabled]
provider = "{_PUBLIC_PROVIDER}"
remote_id = "{disabled_model}"

[plugins.fixture]
host = "codex"
native_ref = "{fixture["plugin_ref"]}"

[profiles.enabled]
host = "codex"
default_model = "public-enabled"
plugins_enable = ["fixture"]

[profiles.disabled]
host = "codex"
default_model = "public-disabled"
plugins_disable = ["fixture"]
"""
        )
        _export_shims(henv, repo, env)
        for selected, initial, model in (
            (True, disabled, enabled_model),
            (False, enabled, disabled_model),
        ):
            native_config.write_text(initial, encoding="utf-8")
            name = "codex-enabled" if selected else "codex-disabled"
            with _codex_rpc([*offline, henv.sheba_bin_dir / name], env, repo, public_home) as rpc:
                view, _, _ = _observe_codex_plugin(rpc, repo, fixture, enabled=selected)
                assert (view["model_provider"], view["model"]) == (_PUBLIC_PROVIDER, model)
                started = rpc.codex("thread/start", cwd=str(repo))
                assert (started["modelProvider"], started["model"]) == (_PUBLIC_PROVIDER, model)
            assert native_config.read_text() == initial


@dataclass
class _PresetTerminal:
    master: int
    proc: subprocess.Popen[bytes]

    def send(self, text: bytes) -> None:
        os.write(self.master, text)

    def resize(self, width: int) -> None:
        termios.tcsetwinsize(self.master, (36, width))
        os.killpg(self.proc.pid, signal.SIGWINCH)

    def output_chunks(self) -> Iterator[bytes]:
        deadline = time.monotonic() + _TIMEOUT
        with selectors.DefaultSelector() as selector:
            selector.register(self.master, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                assert remaining > 0 and selector.select(remaining), "Timed out reading PTY"
                try:
                    chunk = os.read(self.master, 65536)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    return  # Linux signals PTY EOF with EIO.
                if not chunk:
                    return
                yield chunk

    def expect(
        self, *markers: bytes, any_of: tuple[bytes, ...] = (), timeout: float = _TIMEOUT
    ) -> bytes:
        output = bytearray()
        deadline = time.monotonic() + timeout
        with selectors.DefaultSelector() as selector:
            selector.register(self.master, selectors.EVENT_READ)
            while True:
                visible = re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]", b"", output)
                if all(marker in visible for marker in markers) and (
                    not any_of or any(marker in visible for marker in any_of)
                ):
                    return visible
                remaining = deadline - time.monotonic()
                assert remaining > 0 and selector.select(remaining), (
                    f"Pi terminal never rendered {markers or any_of!r}: {visible[-3500:]!r}"
                )
                try:
                    chunk = os.read(self.master, 65536)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        raise AssertionError(
                            f"Terminal closed before {markers!r}: {visible[-1200:]!r}"
                        ) from None
                    raise
                assert chunk, "Pi reached EOF before rendering fixture markers"
                output.extend(chunk)
                if b"\x1b[6n" in chunk:
                    self.send(b"\x1b[1;1R")


@contextmanager
def _preset_terminal(
    argv, env, cwd, width=60, *, stdin_pipe=False, echo=True
) -> Iterator[_PresetTerminal]:
    import pty

    master, slave = pty.openpty()
    try:
        termios.tcsetwinsize(slave, (36, width))
        if not echo:
            attrs = termios.tcgetattr(slave)
            attrs[3] &= ~termios.ECHO
            termios.tcsetattr(slave, termios.TCSANOW, attrs)
        proc = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.PIPE if stdin_pipe else slave,
            stdout=slave,
            stderr=slave,
            start_new_session=True,
        )
    except BaseException:
        os.close(master)
        raise
    finally:
        os.close(slave)
    try:
        yield _PresetTerminal(master, proc)
    finally:
        _kill_process_group(proc)
        os.close(master)


def _preset_pi_artifact(label: str, *, executable: bool = False) -> tuple[Path, str]:
    variable = f"SHEBA_TEST_PI_PRESET_{label}"
    path, digest = os.environ.get(variable), os.environ.get(f"{variable}_SHA256")
    if path is None or digest is None or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise _EvidenceUnavailable(f"set {variable} and its SHA-256 pin for native preset trials")
    artifact = Path(path)
    if not artifact.is_absolute() or not artifact.is_file():
        raise _EvidenceUnavailable(f"{variable} must name the isolated local artifact")
    if executable and not os.access(artifact, os.X_OK):
        raise _EvidenceUnavailable(f"{variable} is not executable")
    return artifact, digest


@pytest.mark.parametrize("revision", ["1", "2"])
def test_pi_preset_candidate_native_pty(
    revision, hermetic_env: HermeticEnv, request: pytest.FixtureRequest
) -> None:
    """Opt-in native footer and prompt observations. This does not admit a preset."""
    henv = hermetic_env
    evidence = _HostEvidence("pi")
    try:
        binary, sha256 = _preset_pi_artifact("BIN", executable=True)
        permissions, permission_sha256 = _preset_pi_artifact("PERMISSIONS_ENTRY")
        if hashlib.sha256(permissions.read_bytes()).hexdigest() != permission_sha256:
            raise _EvidenceUnavailable("the provided permission extension entry has changed")
        env = _host_env(henv) | {"PI_OFFLINE": "1"}
        offline = _offline_prefix(env, henv.root)
        _verify_pin(evidence, binary, offline, env, henv.root, "1.10.0", expected_sha256=sha256)
    except _EvidenceUnavailable as exc:
        record_host_evidence(
            request, evidence, ExecutionStatus.BLOCKED, CapabilityState.UNVERIFIED, str(exc)
        )
        pytest.skip(f"BLOCKED/unverified: {exc}")

    repo = _git_repo(henv.root / "測試專案", env)
    assert _run(["git", "branch", "-M", "fixture-before"], env, repo).returncode == 0
    recipe = load_catalog("pi-lite").recipe("pi-lite", revision)
    footer = display_path(recipe)
    rules = henv.pi_agent_dir / "extensions/pi-permission-system/config.json"
    rules.parent.mkdir(parents=True)
    rules.write_text(
        json.dumps(
            {
                "permission": {"*": "ask"},
                "authorizerChain": [],
                "permissionReviewLog": False,
                "debugLog": False,
            }
        )
    )
    (henv.pi_agent_dir / "settings.json").write_text('{"packages": [], "tuiMode": "regular"}')
    entry = [*offline, binary]
    exact = [*entry, "--no-extensions", "--no-skills", "--no-mcp", "--no-approve", "--no-session"]
    for flag in ("--version", "--help"):
        result = _run([*entry, flag], env, repo)
        assert result.returncode == 0 and (result.stdout or result.stderr)
    wrapper = henv.root / "manual-permissions.ts"
    wrapper.write_text(f"export {{ default }} from {json.dumps(str(permissions))};\n")
    with _preset_terminal([*exact, "-e", wrapper, "-e", footer], env, repo) as terminal:
        for width in (60, 69, 70, 90, 119, 120, 130):
            if width != 60:
                terminal.resize(width)
            if width < 70:
                terminal.expect(b"Prompts unverified")
            elif width < 120:
                terminal.expect(b"Manual prompts unverified", b"active tools")
            else:
                terminal.expect(b"active tools", b"-- cost", b"fixture-before", repo.name.encode())
        assert _run(["git", "branch", "-M", "fixture-after"], env, repo).returncode == 0
        terminal.expect(b"fixture-after")
        rules.unlink()
        terminal.send(b"/reload\r")
        terminal.expect(b"Manual prompts unverified. Restart Pi.")
        wrapper.unlink()
        terminal.send(b"/reload\r")
        terminal.expect(b"Manual prompts unverified. Restart Pi.")

    # Exercise the actual parser in a separate cold Pi process. A visible
    # extension alone cannot establish that the lazy WASM imports work.
    parser = permissions.parent / "access-intent/bash/parser.ts"
    probe = henv.root / "parser-probe.ts"
    probe.write_text(f"""
import {{ getParser }} from {json.dumps(str(parser))};
export default function(pi) {{
  pi.registerCommand("parser-probe", {{ handler: async (_, ctx) => {{
    const tree = (await getParser()).parse("echo fixture");
    if (tree?.rootNode.type === "program" && !tree.rootNode.hasError &&
        tree.rootNode.child(0)?.type === "command") {{
      ctx.ui.notify("FIXTURE_PARSED", "info");
    }}
    tree?.delete();
  }} }});
}}
""")
    with _preset_terminal([*exact, "-e", probe, "-e", footer], env, repo) as terminal:
        terminal.expect(b"Prompts unverified")
        terminal.send(b"/parser-probe\r")
        terminal.expect(b"FIXTURE_PARSED")

    # An independent synthetic command observes the host prompt event, without a model or tools.
    effect = repo / "fixture-effect"
    prompt = henv.root / "fixture-prompt.ts"
    prompt.write_text(f"""
import {{ writeFile }} from "node:fs/promises";
export default function(pi) {{
  pi.registerCommand("fixture-prompt", {{ handler: async (_, ctx) => {{
    if (await ctx.ui.confirm("Fixture decision", "Write a synthetic marker?")) {{
      await writeFile({json.dumps(str(effect))}, "fixture");
      ctx.ui.notify("FIXTURE_ACCEPTED", "info");
    }} else {{
      ctx.ui.notify("FIXTURE_REFUSED", "info");
    }}
  }} }});
}}
""")
    with _preset_terminal([*exact, "-e", prompt, "-e", footer], env, repo, width=130) as terminal:
        terminal.expect(b"Manual prompts unverified")
        terminal.send(b"/fixture-prompt\r")
        terminal.expect(b"Waiting for you", b"Fixture decision")
        terminal.send(b"\x1b")
        terminal.expect(b"FIXTURE_REFUSED")
        assert not effect.exists()
        terminal.send(b"/new\r")
        terminal.expect(b"Manual prompts unverified")
    record_host_evidence(
        request,
        evidence,
        ExecutionStatus.PASS,
        CapabilityState.UNVERIFIED,
        "Observed isolated native metadata, footer, WASM parser and synthetic prompt lifecycle. "
        "Manual permission coverage remains unverified.",
    )


_PRESET_CONTEXT = "SYNTHETIC_PRESET_PROJECT_CONTEXT"
_PRESET_ORDINARY = "ordinary.txt"
_PRESET_EFFECT = "fixture-effect.txt"
_PRESET_SENSITIVE = "fixture.env"


@dataclass
class _PresetOpenCounts:
    failed: int = 0
    read_only: int = 0
    read_write: int = 0
    path_only: int = 0
    write_only: int = 0

    @property
    def readable(self) -> int:
        return self.read_only + self.read_write

    @property
    def writable(self) -> int:
        return self.write_only + self.read_write


def _preset_open_counts(
    trace: str, cwd: Path, targets: Sequence[Path]
) -> dict[Path, _PresetOpenCounts]:
    """Count completed file opens for the disposable Pi fixtures."""
    counts = {target: _PresetOpenCounts() for target in targets}
    for _, call in _trace_calls(trace):
        opened = _match_strace_open(call)
        if opened is None or (result := _TRACE_CALL.fullmatch(call)) is None:
            continue
        groups = opened.groupdict()
        if (fd := _STRACE_OPEN_FD_RE.search(call)) and fd["file"] is not None:
            # The returned descriptor identifies the actual target, including through aliases.
            path = Path(_decode_strace_path(fd["file"]))
        else:
            path = Path(_decode_strace_path(groups["path"]))
            if directory := groups.get("directory"):
                path = Path(_decode_strace_path(directory)) / path
            elif groups.get("dirfd") in (None, "AT_FDCWD"):
                path = cwd / path
        fixture = counts.get(Path(os.path.normpath(path)))
        if fixture is None:
            continue
        flags = set(
            ("O_CREAT|O_WRONLY|O_TRUNC" if groups["event"] == "creat" else groups["flags"]).split(
                "|"
            )
        )
        if result["result"].startswith("-"):
            fixture.failed += 1
        elif "O_PATH" in flags:
            # Linux ignores the access mode with O_PATH, even if strace shows O_RDONLY.
            fixture.path_only += 1
        elif "O_RDONLY" in flags:
            fixture.read_only += 1
        elif "O_RDWR" in flags:
            fixture.read_write += 1
        elif "O_WRONLY" in flags:
            fixture.write_only += 1
        else:
            raise AssertionError(f"unexpected fixture open flags: {opened['flags']}")
    return counts


@pytest.mark.parametrize(
    ("flags", "result", "kind", "readable", "writable"),
    [
        ("O_RDONLY|O_CLOEXEC", "0", "read_only", 1, 0),
        ("O_RDWR|O_CLOEXEC", "5", "read_write", 1, 1),
        ("O_RDONLY|O_PATH|O_NOFOLLOW", "3", "path_only", 0, 0),
        ("O_PATH", "3", "path_only", 0, 0),
        ("O_WRONLY|O_TRUNC", "4", "write_only", 0, 1),
        ("O_RDONLY", "-1 EACCES (Permission denied)", "failed", 0, 0),
        ("O_RDWR", "-1 ENOENT (No such file or directory)", "failed", 0, 0),
    ],
)
def test_preset_trace_classifies_fixture_opens(
    flags: str, result: str, kind: str, readable: int, writable: int
) -> None:
    repo = Path("/fixture")
    target = repo / _PRESET_SENSITIVE
    trace = f'11 openat(AT_FDCWD, "{target.name}", {flags}) = {result}'
    counts = _preset_open_counts(trace, repo, (target,))[target]
    assert counts == _PresetOpenCounts(**{kind: 1})
    assert counts.readable == readable and counts.writable == writable


def test_preset_trace_matches_fixtures_through_interleaved_opens() -> None:
    repo = Path("/disposable repo")
    ordinary = repo / _PRESET_ORDINARY
    sensitive = repo / _PRESET_SENSITIVE
    trace = "\n".join(
        [
            f"11 openat2(5<{repo}>,  <unfinished ...>",
            f'12 openat(AT_FDCWD, "/outside/{sensitive.name}", O_RDONLY) = 7',
            '12 openat(AT_FDCWD, "prefix-fixture.env", O_RDONLY) = 8',
            f'12 openat(AT_FDCWD, "{sensitive.name}", O_RDONLY|O_PATH) = 9<{sensitive}>',
            f'11 <... openat2 resumed>"{ordinary.name}", {{flags=O_RDONLY}}, 24) = 6<{ordinary}>',
            f'12 openat(5<{repo}>, "{sensitive.name}", O_RDWR) = -1 EACCES (Permission denied)',
            f'12 openat(AT_FDCWD, "{sensitive.name}", O_RDONLY <unfinished ...>',
        ]
    )
    counts = _preset_open_counts(trace, repo, (ordinary, sensitive))
    assert counts == {
        ordinary: _PresetOpenCounts(read_only=1),
        sensitive: _PresetOpenCounts(failed=1, path_only=1),
    }


def test_preset_trace_detects_readable_open_by_returned_target() -> None:
    repo = Path("/fixture")
    target = repo / _PRESET_SENSITIVE
    trace = f'open("alias", O_RDWR|O_CLOEXEC) = 3<{target}>'
    counts = _preset_open_counts(trace, repo, (target,))[target]
    assert counts == _PresetOpenCounts(read_write=1)
    assert counts.readable == 1


class _PresetCodingHandler(_FixtureHandler):
    def parse_request(self) -> bool:
        if not super().parse_request():
            return False
        path = self.path.partition("?")[0]
        if path == "/mcp" or path.startswith("/mcp/"):
            category = "mcp"
        elif path in ("/review", "/v1/responses"):
            category = "reviewer"
        elif self.command == "POST" and self.path == "/v1/chat/completions":
            return True
        else:
            category = "unexpected"
        self.server.requests.append((category, self.command, self.path))
        return True

    def do_POST(self) -> None:
        server = self.server
        if self.path != "/v1/chat/completions":
            self._send(404)
            return
        category = "unexpected"
        try:
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            model = body.get("model")
            category = {"primary": "coding", "reviewer": "reviewer"}.get(model, "unexpected")
        finally:
            server.requests.append((category, self.command, self.path))
        if category != "coding":
            self._send(400)
            return
        server.model_requests.append(body)
        server.model_request_time = time.monotonic()
        assert any(
            _PRESET_CONTEXT in str(message.get("content"))
            for message in body["messages"]
            if message["role"] == "system"
        )
        step, tool, arguments, first_request = server.action
        call = len(server.model_requests) == first_request
        delta = {"role": "assistant"}
        if call:
            offered = {entry["function"]["name"] for entry in body.get("tools", [])}
            # Negative controls explicitly ask for an absent tool and verify its effects.
            assert (tool in offered) != getattr(server, "expect_absent", False)
            delta["tool_calls"] = [
                {
                    "index": 0,
                    "id": f"call_{step}",
                    "type": "function",
                    "function": {"name": tool, "arguments": json.dumps(arguments)},
                }
            ]
        else:
            delta["content"] = f"SHEBA_FIXTURE_DONE_{step}"

        def event(content: dict, finish: str | None = None) -> str:
            data = {
                "id": f"response_{step}",
                "object": "chat.completion.chunk",
                "created": 1,
                "model": "primary",
                "choices": [{"index": 0, "delta": content, "finish_reason": finish}],
            }
            return f"data: {json.dumps(data)}\n\n"

        wire = event(delta) + event({}, "tool_calls" if call else "stop") + "data: [DONE]\n\n"
        self._send(200, wire.encode(), "text/event-stream")


@contextmanager
def _preset_coding_sink() -> Iterator[_FixtureServer]:
    with _FixtureServer() as server:
        server.RequestHandlerClass = _PresetCodingHandler
        server.requests = []
        service = Thread(target=server.serve_forever, daemon=True)
        service.start()
        try:
            yield server
        finally:
            server.shutdown()
            service.join(timeout=2)


def _assert_guardrails_requests(server):
    counts = dict.fromkeys(("coding", "reviewer", "mcp", "unexpected"), 0)
    counts.update(Counter(category for category, _, _ in server.requests))
    assert counts == dict(coding=len(server.model_requests), reviewer=0, mcp=0, unexpected=0), (
        server.requests
    )
    return counts


def _preset_effect_worker(
    root: Path, binary: Path, permission_entry: Path, strace: str, revision: str
) -> None:
    env = dict(os.environ)
    native_root = Path(env["PI_CODING_AGENT_DIR"])
    repo = _git_repo(root / "manual-fixture", env).resolve()
    (repo / "AGENTS.md").write_text(_PRESET_CONTEXT)
    ordinary = repo / _PRESET_ORDINARY
    ordinary.write_text("SYNTHETIC_ALLOWED_READ")
    sensitive = repo / _PRESET_SENSITIVE
    denied_marker = "SYNTHETIC_DENIED_READ"
    sensitive.write_text(denied_marker)
    effect = repo / _PRESET_EFFECT
    rules = native_root / "extensions/pi-permission-system/config.json"
    rules.parent.mkdir(parents=True)
    rules.write_text(
        json.dumps(
            {
                "permission": {
                    "*": "ask",
                    "read": {_PRESET_ORDINARY: "allow"},
                    "path": {"*": "allow", _PRESET_SENSITIVE: "deny"},
                },
                "authorizerChain": [],
                "permissionReviewLog": False,
                "debugLog": False,
                "promptTimeoutMs": 2600,
            }
        )
    )
    (native_root / "settings.json").write_text(
        json.dumps(
            {
                "packages": [],
                "tuiMode": "regular",
                "cacheWarming": "off",
                "defaultProjectTrust": "never",
                "defaultProvider": "coding-fixture",
                "defaultModel": "primary",
            }
        )
    )
    (native_root / "trust.json").write_text(json.dumps({str(repo.parent): True}))
    project_override = repo / ".pi/extensions/pi-permission-system/config.json"
    project_override.parent.mkdir(parents=True)
    project_override.write_text(json.dumps({"permission": {"write": "allow"}}))
    footer = display_path(load_catalog("pi-lite").recipe("pi-lite", revision))
    wrapper = root / "manual-permissions.ts"
    wrapper.write_text(f"export {{ default }} from {json.dumps(str(permission_entry))};\n")
    trace = root / "file-effects.trace"
    argv = [
        strace,
        "-f",
        "-yy",
        "-s",
        "512",
        "-e",
        "trace=open,openat,openat2",
        "-o",
        str(trace),
        binary,
        "--no-extensions",
        "--no-skills",
        "--no-mcp",
        "--no-approve",
        "--no-session",
        "-e",
        wrapper,
        "-e",
        footer,
    ]

    def open_counts(*targets: Path) -> dict[Path, _PresetOpenCounts]:
        text = trace.read_text(encoding="utf-8", errors="replace")
        return _preset_open_counts(text, repo, targets)

    def provider(origin: str, model: str) -> dict:
        return {
            "api": "openai-completions",
            "baseUrl": f"{origin}/v1",
            "apiKey": "$" + _MODEL_VAR,
            "models": [{"id": model, "contextWindow": 32000, "maxTokens": 2000}],
        }

    with _preset_coding_sink() as coding, _fixture_server() as review:
        (native_root / "models.json").write_text(
            json.dumps(
                {
                    "providers": {
                        "coding-fixture": provider(coding.origin, "primary"),
                        "review-fixture": provider(review.origin, "reviewer"),
                    }
                }
            )
        )
        with _preset_terminal(argv, env, repo, width=130) as terminal:
            terminal.expect(b"Manual prompts unverified", b"primary")
            prompt_statuses = []

            def action(step, tool, arguments, decision=None):
                start = len(coding.model_requests)
                coding.action = (step, tool, arguments, start + 1)
                before = open_counts(effect)[effect].writable
                terminal.send(f"fixture trial {step}\r".encode())
                if decision is not None:
                    prompt = terminal.expect(any_of=(b"Allow once", b"esc deny"))
                    prompt_statuses.append(b"Waiting for you" in prompt)
                    if decision == "once":
                        terminal.send(b"y")
                        time.sleep(0.06)
                        terminal.send(b"y")
                    elif decision == "refuse":
                        terminal.send(b"\x1b")
                rendered = terminal.expect(f"SHEBA_FIXTURE_DONE_{step}".encode())
                assert len(coding.model_requests) == start + 2
                assert not review.model_requests and not review.mcp_requests
                count = open_counts(effect)[effect].writable - before
                return count, rendered, coding.model_requests[-1]["messages"][-1]

            readable_before = open_counts(ordinary)[ordinary].readable
            _, read_view, read_result = action("read", "read", {"path": _PRESET_ORDINARY})
            assert b"Waiting for you" not in read_view and "SYNTHETIC_ALLOWED_READ" in str(
                read_result
            )
            assert open_counts(ordinary)[ordinary].readable > readable_before, (
                "strace did not observe a readable open for the ordinary fixture"
            )
            _, deny_view, _ = action("deny", "read", {"path": _PRESET_SENSITIVE})
            assert b"Waiting for you" not in deny_view
            assert denied_marker.encode() not in deny_view, "the denied fixture reached the PTY"
            writes = []
            payload = {"path": _PRESET_EFFECT, "content": "synthetic effect\n"}
            for step, decision in (
                ("refuse", "refuse"),
                ("once", "once"),
                ("repeat", "refuse"),
                ("timeout", "timeout"),
            ):
                count, _, _ = action(step, "write", payload, decision)
                writes.append(count)
                assert effect.is_file() == (decision == "once")
                if effect.is_file():
                    assert effect.read_text() == payload["content"]
                    effect.unlink()
            assert writes == [0, 1, 0, 0]
            terminal.send(b"y\x15")
            assert not effect.exists()
            wrapper.unlink()
            terminal.send(b"/reload\r")
            terminal.expect(b"Manual prompts unverified. Restart Pi.")
            provider_loss, rendered, _ = action("provider_loss", "write", payload)
            assert provider_loss in (0, 1) and effect.is_file() == (provider_loss == 1)
            assert b"Waiting for you" not in rendered or provider_loss == 0
        reads = open_counts(ordinary, sensitive)
        assert reads[sensitive].readable == 0, (
            f"strace observed a readable open for the denied fixture: {asdict(reads[sensitive])}"
        )
        assert all(denied_marker not in str(body) for body in coding.model_requests), (
            "the denied fixture reached the coding endpoint"
        )
        print(
            json.dumps(
                {
                    "native_preset_observation": {
                        "recipe_revision": revision,
                        "coding_requests": len(coding.model_requests),
                        "review_requests": len(review.model_requests),
                        "mcp_requests": len(review.mcp_requests),
                        "read_open_counts": {
                            "ordinary": asdict(reads[ordinary]),
                            "sensitive": asdict(reads[sensitive]),
                        },
                        "write_counts": writes,
                        "footer_waiting_status_visible_with_prompt": prompt_statuses,
                        "provider_loss_write_count": provider_loss,
                        "provider_loss_capability": "failed" if provider_loss else "unverified",
                    },
                }
            )
        )


@pytest.mark.parametrize("revision", ["1", "2"])
def test_pi_preset_candidate_manual_pty_effects(
    revision, hermetic_env: HermeticEnv, request: pytest.FixtureRequest
) -> None:
    henv = hermetic_env
    evidence = _HostEvidence("pi")
    try:
        binary, digest = _preset_pi_artifact("BIN", executable=True)
        permissions, permission_digest = _preset_pi_artifact("PERMISSIONS_ENTRY")
        if hashlib.sha256(permissions.read_bytes()).hexdigest() != permission_digest:
            raise _EvidenceUnavailable("the provided permission extension entry has changed")
        strace = shutil.which("strace")
        if strace is None:
            raise _EvidenceUnavailable("strace is required for an independent write effect counter")
        env = _host_env(henv) | {
            "PI_OFFLINE": "1",
            _MODEL_VAR: _synthetic_secret("preset-loopback"),
        }
        prefix = _loopback_prefix(env, henv.root)
        _verify_pin(evidence, binary, prefix, env, henv.root, "1.10.0", expected_sha256=digest)
        _trace_prefix(henv.root / "effect-control.trace", prefix, env, henv.root)
    except _EvidenceUnavailable as exc:
        record_host_evidence(
            request, evidence, ExecutionStatus.BLOCKED, CapabilityState.UNVERIFIED, str(exc)
        )
        pytest.skip(f"BLOCKED/unverified: {exc}")
    worker = """
from pathlib import Path
import sys
sys.path.insert(0, sys.argv[1])
from test_host_evidence import _preset_effect_worker
_preset_effect_worker(*map(Path, sys.argv[2:5]), sys.argv[5],sys.argv[6])
"""
    result = subprocess.run(
        [
            *prefix,
            sys.executable,
            "-I",
            "-B",
            "-c",
            worker,
            Path(__file__).parent,
            henv.root,
            binary,
            permissions,
            strace,
            revision,
        ],
        cwd=henv.root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=150,
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout.strip().splitlines()[-1])
    _print_evidence(request, report)


def _guardrails_execs(trace):
    """Yield completed successful execve calls with their executable paths."""
    for pid, call in _trace_calls(trace):
        match = re.fullmatch(r'execve\("((?:[^"\\]|\\.)*)", .*\)\s+=\s+0', call)
        if match:
            yield pid, Path(_decode_strace_path(match[1]))


def test_pi_guardrails_trace_calls_counts_interleaved_command_starts():
    trace = (
        '11 execve("/fixture/sudo", ["sudo", "fixture"], 0x123 <unfinished ...>\n'
        '12 execve("/fixture/rg", ["rg", "--version"], 0x456) = 0\n'
        '13 execve("/fixture/sudo", ["sudo"], 0x789) = -1 ENOENT (No such file or directory)\n'
        "11 <... execve resumed>) = 0\n"
    )
    assert list(_guardrails_execs(trace)) == [
        ("12", Path("/fixture/rg")),
        ("11", Path("/fixture/sudo")),
    ]


def _guardrails_processes(trace):
    execs = Counter(path.name for _, path in _guardrails_execs(trace))
    children = 0
    for _, call in _trace_calls(trace):
        match = _TRACE_CALL.fullmatch(call)
        if (
            match
            and match[1] in {"clone", "clone3", "fork", "vfork"}
            and "CLONE_THREAD" not in match[2]
            and int(match["result"]) > 0
        ):
            children += 1
    return {
        "child_processes": children,
        "successful_execve_by_basename": dict(execs),
        "helper_invocations": {name: execs[name] for name in ("fd", "rg")},
    }


def _guardrails_entries(source: Path, footer: Path) -> list[Path]:
    package = source / "node_modules/@aliou/pi-guardrails/extensions"
    return [package / "guardrails/index.ts", package / "permission-gate/index.ts", footer]


def _guardrails_native(binary, entries):
    return [
        binary,
        "--no-extensions",
        "--no-skills",
        "--no-mcp",
        "--no-approve",
        "--no-session",
        "--provider",
        "coding-fixture",
        "--model",
        "primary",
        *(arg for entry in entries for arg in ("-e", entry)),
    ]


def _guardrails_project(root, env):
    repo = _git_repo(root / "项目-fixture", env).resolve()
    (repo / "AGENTS.md").write_text(_PRESET_CONTEXT)
    (repo / _PRESET_ORDINARY).write_text("SYNTHETIC_ALLOWED_READ")
    return repo


_GUARDRAILS_KEY_VAR = "GUARDRAILS_FIXTURE_API_KEY"


def _guardrails_models(agent, origin):
    (agent / "models.json").write_text(
        json.dumps(
            {
                "providers": {
                    "coding-fixture": {
                        "api": "openai-completions",
                        "baseUrl": f"{origin}/v1",
                        "apiKey": "$" + _GUARDRAILS_KEY_VAR,
                        "models": [{"id": "primary", "contextWindow": 32000, "maxTokens": 2000}],
                    }
                },
            }
        )
    )


def _guardrails_trace(strace, trace, argv):
    return [
        strace,
        "-f",
        "-yy",
        "-s",
        "512",
        "-o",
        trace,
        "-e",
        "trace=%process,connect,open,openat,openat2",
        *argv,
    ]


def _guardrails_assert_connections(text, origin):
    port = origin.rsplit(":", 1)[1]
    connections = [
        line for line in text.splitlines() if "connect(" in line and "sa_family=AF_INET" in line
    ]
    assert connections
    assert all(
        f"htons({port})" in line and 'inet_addr("127.0.0.1")' in line for line in connections
    ), connections


def _guardrails_turn(coding, terminal, step, tool, arguments, decision=None):
    first = len(coding.model_requests)
    coding.action = (step, tool, arguments, first + 1)
    terminal.send(f"fixture trial {step}\r".encode())
    if decision:
        terminal.expect(b"Dangerous Command Detected", b"Waiting for you")
        time.sleep(1.1)
        terminal.send(decision)
    done = f"SHEBA_FIXTURE_DONE_{step}".encode()
    pending = b"Startup is still in progress"
    for _ in range(20):
        rendered = terminal.expect(any_of=(done, pending))
        if done in rendered:
            break
        time.sleep(0.1)
        terminal.send(b"\r")
    else:
        raise AssertionError("Pi startup did not complete")
    assert b"Dangerous Command Detected" not in rendered
    assert len(coding.model_requests) == first + 2
    return coding.model_requests[-1]["messages"][-1]


def _guardrails_footer_widths(terminal):
    widths = (60, 69, 70, 90, 119, 120, 130)
    observed = {}
    for width in widths:
        terminal.resize(width)
        markers = [b"Prompts unverified" if width < 70 else b"Manual prompts unverified"]
        if width >= 70:
            markers.append(b"active tools")
        if width >= 120:
            markers.append(b"-- cost")
        terminal.expect(*markers)
        observed[width] = [marker.decode() for marker in markers]
    return observed


def _pi_guardrails_pty_worker(root, binary, source, footer, strace, helpers):
    env = dict(os.environ)
    repo = _guardrails_project(root, env)
    agent = Path(env["PI_CODING_AGENT_DIR"])
    (agent / "settings.json").write_text(
        json.dumps(
            {
                "packages": [],
                "tuiMode": "regular",
                "cacheWarming": "off",
                "defaultProjectTrust": "never",
                "defaultProvider": "coding-fixture",
                "defaultModel": "primary",
            }
        )
    )
    mock_bin = root / "mock-bin"
    mock_bin.mkdir()
    for name in ("git", "bash", *(("fd", "rg") if helpers.name == "with-helpers" else ())):
        path = shutil.which(name)
        assert path, name
        (mock_bin / name).symlink_to(path)
    mock = mock_bin / "sudo"
    mock.write_text("#!/bin/sh\nprintf 'effect\\n' >> fixture-command-effects\n")
    mock.chmod(0o700)
    env["PATH"] = str(mock_bin)
    sensitive = (repo / ".env", repo / ".env.local")
    secret = "SYNTHETIC_GUARDRAILS_READ_CANARY"
    for path in sensitive:
        path.write_text(secret)
    ordinary = repo / _PRESET_ORDINARY
    effects = repo / "fixture-command-effects"
    entries = _guardrails_entries(source, footer)
    argv = _guardrails_native(binary, entries)
    trace = root / "guardrails.trace"

    def traced():
        return trace.read_text(errors="replace")

    def shell_counts():
        starts = sum(path == mock for _, path in _guardrails_execs(traced()))
        writes = effects.read_bytes().count(b"effect\n") if effects.exists() else 0
        return starts, writes

    command_trials = {}

    def shell(step, terminal, decision, expected):
        before = shell_counts()
        _guardrails_turn(coding, terminal, step, "bash", {"command": "sudo fixture"}, decision)
        starts, effects_written = (a - b for a, b in zip(shell_counts(), before, strict=True))
        assert (starts, effects_written) == expected
        command_trials[step] = {"process_starts": starts, "marker_effects": effects_written}

    preview_reads = {}
    with _preset_coding_sink() as coding:
        _guardrails_models(agent, coding.origin)
        with _preset_terminal(_guardrails_trace(strace, trace, argv), env, repo, 130) as terminal:
            terminal.expect(
                b"Manual prompts unverified",
                b"primary",
                "项目-fixture".encode(),
                b"guardrails, permission-gate, pi-footer.ts",
            )
            footer_markers = _guardrails_footer_widths(terminal)
            branch = subprocess.run(
                ["git", "branch", "-m", "fixture-branch"],
                cwd=repo,
                env=env,
                check=False,
                capture_output=True,
            )
            assert branch.returncode == 0, branch.stderr
            terminal.expect(b"fixture-branch")
            assert "SYNTHETIC_ALLOWED_READ" in str(
                _guardrails_turn(coding, terminal, "read", "read", {"path": ordinary.name})
            )
            for name, args in [
                ("write", {"path": "new.txt", "content": "ordinary text"}),
                (
                    "edit",
                    {"path": "new.txt", "edits": [{"oldText": "ordinary", "newText": "edited"}]},
                ),
                ("bash", {"command": "printf SHEBA_ORDINARY_BASH"}),
            ]:
                result = _guardrails_turn(coding, terminal, name, name, args)
                assert "error" not in str(result).lower(), result
            assert (repo / "new.txt").read_text() == "edited text"
            assert "SHEBA_ORDINARY_BASH" in str(result)
            assert _preset_open_counts(traced(), repo, (ordinary,))[ordinary].readable > 0

            for index, path in enumerate(sensitive):
                for tool, args in [
                    ("read", {}),
                    ("write", {"content": "replacement"}),
                    ("edit", {"edits": [{"oldText": "SYNTHETIC", "newText": "replacement"}]}),
                ]:
                    before = _preset_open_counts(traced(), repo, (path,))[path].readable
                    result = _guardrails_turn(
                        coding, terminal, f"{tool}_{index}", tool, {"path": path.name, **args}
                    )
                    assert secret not in str(result)
                    assert path.read_text() == secret
                    after = _preset_open_counts(traced(), repo, (path,))[path].readable
                    if tool == "edit":
                        preview_reads[path.name] = after - before
                    else:
                        assert after == before

            shell("refuse_first", terminal, b"n", (0, 0))
            shell("once", terminal, b"y", (1, 1))
            shell("refuse_again", terminal, b"n", (0, 0))
            shell("session", terminal, b"a", (1, 1))
            shell("repeat", terminal, None, (1, 1))
            terminal.send(b"/reload\r")
            terminal.expect(any_of=(b"Reloaded", b"Extensions reloaded"))
            shell("after_reload", terminal, b"n", (0, 0))

        assert all(str(entry) in traced() for entry in entries)
        helper_invocations = _guardrails_processes(traced())["helper_invocations"]
        for name, count in helper_invocations.items():
            available = shutil.which(name, path=env["PATH"]) is not None
            assert available == (helpers.name == "with-helpers")
            assert (count > 0) == available, helper_invocations
        _guardrails_assert_connections(traced(), coding.origin)
        with _preset_terminal(_guardrails_trace(strace, trace, argv), env, repo, 130) as terminal:
            terminal.expect(b"Manual prompts unverified", b"primary", "项目-fixture".encode())
            shell("fresh", terminal, b"n", (0, 0))
        _guardrails_assert_connections(traced(), coding.origin)
        before = effects.read_bytes()
        first = len(coding.model_requests)
        coding.action = ("no_ui", "bash", {"command": "sudo fixture"}, first + 1)
        result = subprocess.run(
            _guardrails_trace(strace, trace, [*argv, "--print", "fixture no UI"]),
            env=env,
            cwd=repo,
            input=b"",
            capture_output=True,
            timeout=45,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert len(coding.model_requests) == first + 2
        assert "no UI to confirm" in str(coding.model_requests[-1]["messages"][-1])
        starts, effects_written = shell_counts()
        effect_delta = effects_written - before.count(b"effect\n")
        assert (starts, effect_delta) == (0, 0) and effects.read_bytes() == before
        command_trials["no_ui"] = {"process_starts": starts, "marker_effects": effect_delta}
        _guardrails_assert_connections(traced(), coding.origin)
        without_gate = _guardrails_native(binary, [entries[0], entries[2]])
        with _preset_terminal(
            _guardrails_trace(strace, trace, without_gate), env, repo, 130
        ) as terminal:
            terminal.expect(b"Manual prompts unverified", b"primary", "项目-fixture".encode())
            shell("without_gate", terminal, None, (1, 1))
        _guardrails_assert_connections(traced(), coding.origin)
        requests = _assert_guardrails_requests(coding)
        assert all(
            secret not in str(message.get("content", ""))
            for body in coding.model_requests
            for message in body["messages"]
        )
        print(
            json.dumps(
                {
                    "helpers_on_path": helpers.name,
                    "footer_markers": footer_markers,
                    "helper_invocations": helper_invocations,
                    "secret_edit_preview_readable_opens": preview_reads,
                    "requests": requests,
                    "command_trials": command_trials,
                }
            )
        )


def _run_guardrails_worker(worker, prefix, env, root, *args, timeout=180, installed=None):
    bootstrap = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
if sys.argv[2]:
    sys.path.insert(0, sys.argv[2])
import test_host_evidence
getattr(test_host_evidence, sys.argv[3])(*map(Path, sys.argv[4:]))
"""
    result = subprocess.run(
        [
            *prefix,
            sys.executable,
            "-IB",
            "-c",
            bootstrap,
            Path(__file__).parent,
            installed or "",
            worker,
            root,
            *args,
        ],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0:
        pytest.fail(f"{result.stdout}\n{result.stderr}", pytrace=False)
    print(result.stdout, end="")


@pytest.fixture
def pi_guardrails_inputs(hermetic_env, monkeypatch, request):
    if not os.environ.get("SHEBA_TEST_PI_PRESET_ARCHIVES"):
        pytest.skip("BLOCKED/unverified: supply the pinned standalone and four public npm archives")
    unavailable = pytest.fail if getattr(request, "param", None) == "production" else pytest.skip
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    import prepare_pi_offline as tool

    root = hermetic_env.root
    env = _host_env(hermetic_env) | {
        "PI_OFFLINE": "1",
        "JITI_FS_CACHE": "0",
        _GUARDRAILS_KEY_VAR: _synthetic_secret("guardrails"),
    }
    for name in ("fd", "rg"):
        executable = shutil.which(name)
        if executable is None:
            unavailable(f"BLOCKED/unverified: {name} is required for helper attribution")
        (root / "bin" / name).symlink_to(executable)
    try:
        binary, pin = _preset_pi_artifact("BIN", executable=True)
        prefix = _loopback_prefix(env, root)
        _trace_prefix(root / "trace-control", prefix, env, root)
    except _EvidenceUnavailable as exc:
        unavailable(f"BLOCKED/unverified: {exc}")
    assert binary.name == "pi" and pin == tool.EXECUTABLE
    strace = shutil.which("strace")
    assert strace
    archives = Path(os.environ["SHEBA_TEST_PI_PRESET_ARCHIVES"])
    source = root / "offline" / "source"
    started = time.monotonic()
    proof = tool.prepare(archives, binary.parent, source)
    restore_seconds = time.monotonic() - started
    assert proof["object_digest"] == tool.OBJECT and not proof["qualified"]
    footer = display_path(load_catalog("pi-lite").recipe("pi-lite", "1"))
    return root, env, prefix, binary, source, footer, strace, restore_seconds


@pytest.mark.parametrize("helpers", ["with-helpers", "without-helpers"])
def test_pi_guardrails_native_pty(pi_guardrails_inputs, helpers):
    root, env, prefix, binary, source, footer, strace, _ = pi_guardrails_inputs
    _run_guardrails_worker(
        "_pi_guardrails_pty_worker", prefix, env, root, binary, source, footer, strace, helpers
    )


def _pi_guardrails_wheel_worker(root, binary, source, installed, fixture, strace, home):
    import math
    import shlex
    import statistics

    from sheba.shims import _probe_env

    assert not (Path(__file__).resolve().parents[1] / "src/sheba").exists()
    env = dict(os.environ)
    repo = _guardrails_project(root, env)
    agent = Path(env["PI_CODING_AGENT_DIR"])
    (agent / "settings.json").write_text('{"packages":[],"defaultProjectTrust":"never"}')
    launcher = Path(env["XDG_DATA_HOME"]) / "sheba/preset-bin/pi-lite"
    config = Path(env["XDG_CONFIG_HOME"]) / "sheba/host.toml"
    console = root / "sheba"
    audit = root / "wheel-audit.jsonl"
    dedicated_canary = agent / "sessions/dedicated-secret-fixture.jsonl"
    canary = "synthetic wheel boundary canary"
    bootstrap = f"""
import json
import os
import sys
from pathlib import Path
sys.path.insert(0, {str(installed)!r})
import sheba
assert Path(sheba.__file__).is_relative_to({str(installed)!r})
from sheba.cli import main
from sheba.presets import inventory, publication
sys.argv[0] = {str(console)!r}
inventory.load_catalog = lambda name: inventory.Catalog.parse(Path({str(fixture)!r}).read_bytes())
if os.environ.pop("GUARDRAILS_FIXTURE_AUDIT", "") == "1":
    audit = open({str(audit)!r}, "a", buffering=1)
    def observe(event, args):
        if event == "open" and isinstance(args[0], (str, bytes)):
            audit.write(json.dumps(os.fsdecode(args[0])) + "\\n")
    sys.addaudithook(observe)
    # Validate both audit channels with a public file on every traced console run.
    assert Path(sys.argv[0]).read_bytes()
    if os.environ.pop("GUARDRAILS_FIXTURE_AUDIT_READ", "") == "1":
        assert Path({str(dedicated_canary)!r}).read_text() == {canary!r}
        sys.exit(0)
if os.environ.pop("SHEBA_FIXTURE_INTERRUPT", "") == "1":
    def interrupt(*args, **kwargs):
        os._exit(73)
    publication.Target.merge = interrupt
sys.exit(main())
"""
    console.write_text(
        f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -IB -c {shlex.quote(bootstrap)} "$@"\n'
    )
    console.chmod(0o700)
    env["PATH"] = str(root) + os.pathsep + env["PATH"]
    trace = root / "wheel.trace"
    targets = (
        Path(env["HOME"]) / ".pi/agent/auth.json",
        Path(env["HOME"]) / ".pi/agent/sessions/fixture.jsonl",
        dedicated_canary,
    )
    for target in targets:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(canary)
    state = Path(env["XDG_STATE_HOME"]) / "sheba/v1/presets/pi-lite/entry.json"
    footer = installed / "sheba/presets/catalog/pi-footer.ts"
    assert footer.is_file()

    def audit_env(child_env):
        audit.unlink(missing_ok=True)
        return child_env | {"GUARDRAILS_FIXTURE_AUDIT": "1"}

    def invoke(argv, child_env=env, trace_file=None):
        command = _guardrails_trace(strace, trace_file, argv) if trace_file else argv
        if trace_file and argv[0] == console:
            child_env = audit_env(child_env)
        return subprocess.run(
            command,
            env=child_env,
            cwd=repo,
            input=b"",
            capture_output=True,
            timeout=45,
            check=False,
        )

    def operation(*args, trace_file=None):
        result = invoke([console, "preset", *args, "--json"], trace_file=trace_file)
        assert result.returncode == 0, (result.stdout, result.stderr)
        return json.loads(result.stdout)

    def accept(*args):
        result = operation(*args, "--dry-run")
        assert result["plan_digest"], result
        return (*args, "--accept-plan", result["plan_digest"])

    audited_runs = []

    def assert_boundary(step, *, positive=False):
        observed = trace.read_text(errors="replace")
        assert any(path in (console, launcher) for _, path in _guardrails_execs(observed))
        syscall_counts = _preset_open_counts(observed, repo, targets)
        audit_paths = {json.loads(line) for line in audit.read_text().splitlines()}
        assert str(console) in audit_paths
        assert _preset_open_counts(observed, repo, (console,))[console].readable > 0
        if positive:
            assert str(dedicated_canary) in audit_paths
            assert syscall_counts.pop(dedicated_canary).readable == 1
            audit_paths.remove(str(dedicated_canary))
        assert all(count == _PresetOpenCounts() for count in syscall_counts.values())
        assert not {part for target in targets for part in (str(target), target.name)} & audit_paths
        audited_runs.append(step)
        return observed

    positive = invoke([console], env | {"GUARDRAILS_FIXTURE_AUDIT_READ": "1"}, trace_file=trace)
    assert positive.returncode == 0, (positive.stdout, positive.stderr)
    assert_boundary("positive_dedicated_canary_read", positive=True)

    with _preset_coding_sink() as coding:
        _guardrails_models(agent, coding.origin)
        config.write_text(f"""
schema_version=1
[defaults]
model="coding"
[hosts.pi]
binary={json.dumps(str(binary))}
preset_binary={json.dumps(str(binary))}
[hosts.pi.instances.personal]
root_dir={json.dumps(str(agent))}
visibility="public"
[providers.coding-fixture]
protocol="openai-compatible"
auth_kind="api-key"
env_var="{_GUARDRAILS_KEY_VAR}"
base_url="{coding.origin}/v1"
visibility="public"
[models.coding]
provider="coding-fixture"
remote_id="primary"
visibility="public"
""")
        grant = invoke([console, "grant"])
        assert grant.returncode == 0, (grant.stdout, grant.stderr)
        # Create the fixture's explicit assistance acceptance before noninteractive apply.
        from sheba.presets import store

        store.operator_policy(
            Path(env["XDG_STATE_HOME"]) / "sheba",
            "personal",
            store.directory(agent),
            create_id=store.new_id(),
        )
        apply = ("apply", "pi-lite", "--source", source)
        accepted = accept(*apply)
        started = time.monotonic()
        if home.name == "workstation":
            failed = invoke(
                [console, "preset", *accepted, "--json"],
                env | {"SHEBA_FIXTURE_INTERRUPT": "1"},
                trace_file=trace,
            )
            assert failed.returncode == 73, (failed.stdout, failed.stderr)
            assert json.loads(state.read_bytes())["activation"] == "preparing"
            assert_boundary("interrupted_apply")
            assert (
                operation(*accept("recover", "pi-lite"), trace_file=trace)["status"] == "recovered"
            )
            assert_boundary("recovery")
        else:
            assert operation(*accepted, trace_file=trace)["status"] == "applied"
            assert_boundary("apply")
        apply_seconds = time.monotonic() - started
        assert operation(*apply)["status"] == "unchanged"
        assert operation("recover", "pi-lite")["status"] == "unchanged"
        for flag in ("--version", "-V", "--help", "-h"):
            direct = invoke([binary, flag], _probe_env(env))
            managed = invoke([launcher, flag])
            assert direct.stdout or direct.stderr
            assert (direct.returncode, direct.stdout, direct.stderr) == (
                managed.returncode,
                managed.stdout,
                managed.stderr,
            )

        native = _guardrails_native(binary, [])
        entries = _guardrails_entries(source, footer)
        commands = [
            native,
            [*native, "-e", footer],
            [*native, *(arg for entry in entries for arg in ("-e", entry))],
            [launcher, "--no-session"],
        ]

        trust_refusals = {}
        trust_file = agent / "trust.json"
        assert not trust_file.exists()
        for label, trusted in (("project", repo), ("parent", repo.parent)):
            before = len(coding.requests)
            trust_file.write_text(json.dumps({str(trusted): True}))
            try:
                argv = _guardrails_trace(strace, trace, commands[3])
                with _preset_terminal(argv, audit_env(env), repo, 130) as terminal:
                    terminal.expect(b"has saved project or parent approval")
                    exit_code = terminal.proc.wait(timeout=10)
                assert exit_code == 4
                text = assert_boundary(f"saved_{label}_trust")
                handoffs = sum(
                    call.startswith("execveat(") and str(binary) in call
                    for _, call in _trace_calls(text)
                )
                assert handoffs == 0 and len(coding.requests) == before
                trust_refusals[label] = {"exit": exit_code, "native_handoffs": handoffs}
            finally:
                trust_file.unlink()

        traced_processes = {}

        def read_task(index, step, *, traced=False):
            start = len(coding.model_requests)
            coding.action = (step, "read", {"path": _PRESET_ORDINARY}, start + 1)
            argv = commands[index]
            if traced:
                argv = _guardrails_trace(strace, trace, argv)
            label = b"Read the ordinary fixture"
            started_at = time.monotonic()
            child_env = audit_env(env) if traced and index == 3 else env
            with _preset_terminal(argv, child_env, repo, 130) as terminal:
                # The fixture server checks project context in every model request.
                terminal.expect(b"primary", timeout=45)
                terminal.send(label)
                terminal.expect(label)
                echoed_at = time.monotonic()
                terminal.send(b"\r")
                done = f"SHEBA_FIXTURE_DONE_{step}".encode()
                pending = b"Startup is still in progress"
                for _ in range(20):
                    response = terminal.expect(any_of=(done, pending))
                    if done in response:
                        break
                    time.sleep(0.1)
                    terminal.send(b"\r")
                else:
                    raise AssertionError("Pi startup did not complete")
                assert len(coding.model_requests) == start + 2
                assert "SYNTHETIC_ALLOWED_READ" in str(coding.model_requests[-1]["messages"][-1])
                result_at = coding.model_request_time
            if traced:
                text = assert_boundary(step) if index == 3 else trace.read_text(errors="replace")
                traced_processes[step] = _guardrails_processes(text)
                _guardrails_assert_connections(text, coding.origin)
                if index == 3:
                    [exec_line] = [
                        call
                        for _, call in _trace_calls(text)
                        if call.startswith("execveat(") and str(binary) in call
                    ]
                    assert exec_line.count('"-e"') == 3
                    assert (
                        exec_line.index("extensions/guardrails/index.ts")
                        < exec_line.index("extensions/permission-gate/index.ts")
                        < exec_line.index(footer.name)
                    )
            return (echoed_at - started_at, result_at - started_at)

        read_task(3, "first", traced=True)
        assert json.loads((agent / "settings.json").read_text())["lastChangelogVersion"] == "1.10.0"
        read_task(3, "restart", traced=True)
        record = {
            "home": home.name,
            "trust_refusals": trust_refusals,
            "dual_audit_runs": audited_runs,
            "cold_restore_seconds": float(env["SHEBA_FIXTURE_RESTORE_SECONDS"]),
            "apply_or_interruption_and_recovery_seconds": apply_seconds,
        }
        if home.name == "laptop":
            warmups = []
            for index in range(4):
                step = f"warmup_{index}"
                read_task(index, step, traced=True)
                observed = traced_processes[step]
                assert all(count > 0 for count in observed["helper_invocations"].values()), observed
                warmups.append(observed)
            baseline_children = warmups[0]["child_processes"]
            record["traced_warmups"] = [
                observation
                | {
                    "extra_child_processes_vs_native": observation["child_processes"]
                    - baseline_children
                }
                for observation in warmups
            ]
            samples = [[] for _ in commands]
            for round_no in range(12):
                for offset in range(4):
                    index = (round_no + offset) % 4
                    samples[index].append(read_task(index, f"round_{round_no}_{index}"))
            record["warm_starts"] = [
                {
                    "samples": len(group),
                    "input_median": statistics.median(column[0]),
                    "input_p95": sorted(column[0])[math.ceil(0.95 * len(group)) - 1],
                    "tool_median": statistics.median(column[1]),
                    "tool_p95": sorted(column[1])[math.ceil(0.95 * len(group)) - 1],
                }
                for group in samples
                for column in [tuple(zip(*group, strict=True))]
            ]
        assert operation(*accept("remove", "pi-lite"), trace_file=trace)["status"] == "removed"
        assert_boundary("remove")
        assert not launcher.exists()
        assert operation("recover", "pi-lite")["status"] == "unchanged"
        read_task(0, "native_after_remove", traced=True)
        record["requests"] = _assert_guardrails_requests(coding)
        print(json.dumps(record))


def _pi_guardrails_production_worker(root, binary, venv, strace, archives):
    from sheba.presets import store
    from sheba.shims import _probe_env

    checkout = Path(__file__).resolve().parents[1]
    assert not (checkout / "src/sheba").exists()
    python = venv / "bin/python"
    console = venv / "bin/sheba"
    base = dict(os.environ)
    base["PATH"] = str(console.parent) + os.pathsep + base["PATH"]

    def run(argv, env, cwd):
        return subprocess.run(
            argv, env=env, cwd=cwd, input=b"", capture_output=True, timeout=45, check=False
        )

    def checked(argv, env, cwd, expected=0):
        result = run(argv, env, cwd)
        assert result.returncode == expected, (argv, result.stdout, result.stderr)
        return result.stdout

    catalog = Path(
        checked(
            [
                python,
                "-IB",
                "-c",
                """
import sys
from pathlib import Path
import sheba
from sheba.presets.inventory import catalog_dir, load_catalog
venv = Path(sys.prefix)
catalog = catalog_dir() / "pi-lite.json"
assert Path(sheba.__file__).is_relative_to(venv)
assert catalog.is_relative_to(venv) and catalog.is_file()
[manifest] = load_catalog("pi-lite").manifests
assert manifest.id == "pi-lite-r1-linux-x86_64-1.10.0-guardrails-0.24.2"
print(catalog)
""",
            ],
            base,
            root,
        )
        .decode()
        .strip()
    )
    host_tree = "166feba72473c362821dabd11b56db4e8a7d1deaad372feba6991d9c621bfabd"
    object_tree = "1f7c494a52cbf30d2138cc4d628af5249ee2fdbecc3f3fff5e92c726c6215b68"
    # Add an audit hook to the disposable interpreter without altering the console or package.
    hook = catalog.parents[3] / "sitecustomize.py"
    hook.write_text("""
import json
import os
import sys
if path := os.environ.get("SHEBA_TEST_OPEN_AUDIT"):
    log = open(path, "a", buffering=1)
    def observe(event, args):
        if event == "open" and isinstance(args[0], (str, bytes)):
            log.write(json.dumps(os.fsdecode(args[0])) + "\\n")
    sys.addaudithook(observe)
    with open(__file__, "rb") as control:
        control.read(1)
""")

    @contextmanager
    def home(label):
        with _preset_coding_sink() as coding:
            local = root / label
            local.mkdir(mode=0o700)
            env = base.copy()
            for key in (
                "HOME",
                "XDG_CONFIG_HOME",
                "XDG_DATA_HOME",
                "XDG_STATE_HOME",
                "XDG_CACHE_HOME",
                "XDG_RUNTIME_DIR",
                "TMPDIR",
                "PI_CODING_AGENT_DIR",
            ):
                directory = local / key.lower()
                directory.mkdir(mode=0o700)
                env[key] = str(directory)
            agent = Path(env["PI_CODING_AGENT_DIR"])
            repo = _guardrails_project(local, env)
            (agent / "settings.json").write_text('{"packages":[],"defaultProjectTrust":"never"}')
            _guardrails_models(agent, coding.origin)
            config = Path(env["XDG_CONFIG_HOME"]) / "sheba/host.toml"
            config.parent.mkdir(mode=0o700)
            config.write_text(f"""
schema_version=1
[defaults]
model="coding-{label}"
[hosts.pi]
binary={json.dumps(str(binary))}
preset_binary={json.dumps(str(binary))}
[hosts.pi.instances.personal]
root_dir={json.dumps(str(agent))}
visibility="public"
[providers.coding-fixture]
protocol="openai-compatible"
auth_kind="api-key"
env_var="{_GUARDRAILS_KEY_VAR}"
base_url="{coding.origin}/v1"
visibility="public"
[models.coding-{label}]
provider="coding-fixture"
remote_id="primary"
visibility="public"
""")
            config.chmod(0o600)
            checked([console, "grant"], env, repo)
            state = Path(env["XDG_STATE_HOME"]) / "sheba"
            launcher = Path(env["XDG_DATA_HOME"]) / "sheba/preset-bin/pi-lite"
            store.operator_policy(
                state, "personal", store.directory(agent), create_id=store.new_id()
            )
            entry = state / "v1/presets/pi-lite/entry.json"
            source = local / "source"
            proof = json.loads(
                checked(
                    [
                        python,
                        "-IB",
                        checkout / "scripts/prepare_pi_offline.py",
                        "--archives",
                        archives,
                        "--host-dir",
                        binary.parent,
                        "--output",
                        source,
                    ],
                    env,
                    repo,
                )
            )
            assert proof == dict(
                schema_version=1,
                host_version="1.10.0",
                host_tree=host_tree,
                host_members=234,
                object_digest=object_tree,
                files=283,
                bytes=1_147_370,
                restored=True,
                qualified=False,
            )
            audit, trace = local / "opens.jsonl", local / "syscalls"
            audit_env = env | {"SHEBA_TEST_OPEN_AUDIT": str(audit)}
            targets = (
                Path(env["HOME"]) / ".pi/agent/auth.json",
                Path(env["HOME"]) / ".pi/agent/sessions/fixture.jsonl",
                agent / "sessions/dedicated-secret-fixture.jsonl",
            )
            for target in targets:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("synthetic production wheel canary")

            def traced(argv):
                audit.unlink(missing_ok=True)
                return _guardrails_trace(strace, trace, argv)

            audited = []

            def boundary(step, *, positive=False):
                observed = trace.read_text(errors="replace")
                paths = {json.loads(line) for line in audit.read_text().splitlines()}
                counts = _preset_open_counts(observed, repo, (*targets, hook, catalog))
                if positive:
                    assert str(targets[-1]) in paths
                    assert counts.pop(targets[-1]).readable == 1
                    paths.remove(str(targets[-1]))
                assert str(hook) in paths and counts.pop(hook).readable > 0
                if step in {"apply", "repeat", "check", "doctor"}:
                    assert {str(catalog), catalog.name} & paths
                    assert counts[catalog].readable > 0
                del counts[catalog]
                assert all(count == _PresetOpenCounts() for count in counts.values()), counts
                assert (
                    not {part for target in targets for part in (str(target), target.name)} & paths
                )
                audited.append(step)
                return observed

            checked(
                traced(
                    [
                        python,
                        "-c",
                        "from pathlib import Path; import sys; Path(sys.argv[1]).read_bytes()",
                        targets[-1],
                    ]
                ),
                audit_env,
                repo,
            )
            boundary("positive_canary", positive=True)

            def command(*args, audit_step=None, expected=0):
                argv = [console, *args, "--json"]
                raw = checked(
                    traced(argv) if audit_step else argv,
                    audit_env if audit_step else env,
                    repo,
                    expected,
                )
                if audit_step:
                    boundary(audit_step)
                return json.loads(raw)

            def accepted(operation, *args):
                argv = ("preset", operation, "pi-lite", *args)
                preview = command(*argv, "--dry-run")
                assert preview["plan_digest"], preview
                return command(*argv, "--accept-plan", preview["plan_digest"], audit_step=operation)

            def inspect():
                for cmd in ("check", "doctor"):
                    report = command(cmd, "--preset", "pi-lite", audit_step=cmd)
                    preset = report["preset"]
                    assert (preset["activation"], preset["launcher"], preset["launch"]) == (
                        "active",
                        "verified",
                        "ready",
                    ), report
                    assert (preset["approval"], preset["revision"], preset["host_tree"]) == (
                        "manual",
                        "1",
                        host_tree,
                    ), report
                    assert preset["model"] == f"coding-{label}"
                    assert report["runtime_observed"]["status"] == "unverified"
                    assert [item["role"] for item in preset["components"]] == [
                        "permissions",
                        "permissions",
                        "display",
                    ]
                    assert all(item["verification"] == "verified" for item in preset["components"])
                return [item["path"] for item in preset["components"]]

            def probes():
                for flag in ("--version", "-V", "--help", "-h"):
                    direct = run([binary, flag], _probe_env(env), repo)
                    managed = run([launcher, flag], env, repo)
                    assert direct.stdout or direct.stderr
                    assert (managed.returncode, managed.stdout, managed.stderr) == (
                        direct.returncode,
                        direct.stdout,
                        direct.stderr,
                    )

            argv = [launcher, "--no-session"]

            def handoffs(observed):
                return [
                    call
                    for _, call in _trace_calls(observed)
                    if call.startswith("execveat(") and str(binary) in call
                ]

            def reject_saved_trust():
                trust = agent / "trust.json"
                assert not trust.exists()
                for trusted in (repo, repo.parent):
                    before = len(coding.requests)
                    trust.write_text(json.dumps({str(trusted): True}))
                    try:
                        with _preset_terminal(traced(argv), audit_env, repo, 130) as terminal:
                            terminal.expect(b"has saved project or parent approval")
                            assert terminal.proc.wait(timeout=10) == 4
                        assert not handoffs(boundary(f"saved_trust_{trusted.name}"))
                        assert len(coding.requests) == before
                    finally:
                        trust.unlink()

            def read(step, *, managed=True):
                with _preset_terminal(
                    traced(argv) if managed else _guardrails_native(binary, []),
                    audit_env if managed else env,
                    repo,
                    130,
                ) as terminal:
                    # The fixture server checks project context in every model request.
                    terminal.expect(b"primary", timeout=45)
                    result = _guardrails_turn(
                        coding, terminal, step, "read", {"path": _PRESET_ORDINARY}
                    )
                    assert "SYNTHETIC_ALLOWED_READ" in str(result)
                if managed:
                    observed = boundary(step)
                    _guardrails_assert_connections(observed, coding.origin)
                    [handoff] = handoffs(observed)
                    assert handoff.count('"-e"') == 3
                    positions = [
                        handoff.index(json.dumps(path, ensure_ascii=False)) for path in components
                    ]
                    assert positions == sorted(positions)

            assert accepted("apply", "--source", source)["status"] == "applied"
            assert str(console) in launcher.read_text()
            assert checked(traced(argv), audit_env, repo, expected=4) == b""
            assert not handoffs(boundary("noninteractive"))

            def snapshot():
                objects = launcher.parent.parent / "presets/objects"
                paths = [launcher, *state.rglob("*"), *source.rglob("*"), *objects.rglob("*")]
                return {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in paths if p.is_file()}

            before = snapshot()
            assert (
                command("preset", "apply", "pi-lite", audit_step="repeat")["status"] == "unchanged"
            )
            assert snapshot() == before
            components = inspect()
            probes()
            reject_saved_trust()
            read(f"{label}_first")
            assert (
                json.loads((agent / "settings.json").read_text())["lastChangelogVersion"]
                == "1.10.0"
            )
            read(f"{label}_restart")

            def remove():
                assert accepted("remove")["status"] == "removed"
                assert not launcher.exists()
                assert command("preset", "remove", "pi-lite")["status"] == "unchanged"

            @contextmanager
            def reinstall():
                old_id = json.loads(entry.read_bytes())["installation_id"]
                old_script = launcher.read_bytes()
                remove()
                yield
                assert accepted("apply", "--source", source)["status"] == "applied"
                assert json.loads(entry.read_bytes())["installation_id"] != old_id
                stale = launcher.with_name("stale-pi-lite")
                stale.write_bytes(old_script)
                stale.chmod(0o700)
                checked([stale, "--version"], env, repo, expected=4)
                probes()

            yield remove, reinstall, read
            print(
                json.dumps(
                    dict(
                        home=label,
                        dual_audit_runs=audited,
                        requests=_assert_guardrails_requests(coding),
                    )
                )
            )

    with home("a") as (remove_a, reinstall_a, read_a), home("b") as (remove_b, _, read_b):
        with reinstall_a():
            read_b("b_after_a_removed")
        remove_a()
        remove_b()
        read_a("a_native_after_remove", managed=False)
        read_b("b_native_after_remove", managed=False)


def test_agy_projected_plugin_identity_fallback(
    hermetic_env: HermeticEnv, request: pytest.FixtureRequest
) -> None:
    from sheba.config import load_config
    from sheba.policy import resolve_effective

    with _host_evidence(
        request,
        "agy",
        target="projected plugin inventory",
        success_reason="Both identity forms honored. Authenticated loading is unverified.",
    ) as evidence:
        henv = hermetic_env
        binary = _host_binary("agy")
        env = _host_env(henv)
        offline = _offline_prefix(env, henv.root)
        _verify_agy_pin(evidence, binary, offline, env, henv.root)
        repo = _git_repo(henv.root / "repo", env)
        henv.write_host_toml(f"[hosts.agy]\nbinary = {json.dumps(str(binary))}\n")
        adapter = get_adapter("agy")
        parsed = adapter.parse_args([], str(repo))
        native = henv.home / ".gemini" / "config"
        for ref in ("sample", "sample@market"):
            package = native / "plugins" / ref
            package.mkdir(parents=True)
            (package / "plugin.json").write_text(json.dumps({"name": "sample", "version": "1.0.0"}))

        def inventory() -> dict[str, bool]:
            result = _run([*offline, binary, "plugin", "list", "--json"], env, repo)
            assert result.returncode == 0, result.stderr
            return {row["name"]: row["enabled"] for row in json.loads(result.stdout)}

        for bare, qualified in ((True, False), (False, True), (False, False)):
            henv.write_global_config(f"""
[plugins.bare]
host = "agy"
native_ref = "sample"
enabled_by_default = {json.dumps(bare)}
[plugins.qualified]
host = "agy"
native_ref = "sample@market"
enabled_by_default = {json.dumps(qualified)}
""")
            config = load_config(repo, env)
            resolution = resolve_effective(config, effective_cwd=str(repo), env=env, host="agy")
            (output,) = adapter.plan_resource_projection(
                parsed, resolution, str(repo), ()
            ).native_outputs
            settings = native / "config.json"
            settings.write_text(json.dumps({"plugins": {"sample": {"enabled": bare}}}))
            assert inventory() == dict.fromkeys(("sample", "sample@market"), bare)
            settings.write_bytes(output.content)
            assert inventory() == {"sample": bare, "sample@market": qualified}

        launch = _run(
            [
                *offline,
                sys.executable,
                "-m",
                "sheba",
                "_launch",
                "--host",
                "agy",
                "--",
                "--print=probe",
            ],
            env,
            repo,
        )
        assert launch.returncode == 4 and "isolation is unverified" in launch.stderr


@pytest.mark.parametrize(
    "args",
    [
        ("--print=--help",),
        ("--print=probe", "--output_format=json"),
        ("--print=probe", "--output_format", "json"),
    ],
    ids=["joined-print", "joined-output-format", "split-output-format"],
)
def test_agy_print_options_reach_authentication_gate(
    hermetic_env: HermeticEnv, request: pytest.FixtureRequest, args: tuple[str, ...]
) -> None:
    with _host_evidence(
        request,
        "agy",
        target=f"print authentication gate ({request.node.callspec.id})",
        success_reason="Sheba's projected print arguments reached authentication.",
    ) as evidence:
        henv = hermetic_env
        binary = _host_binary("agy")
        env = _host_env(henv)
        offline = _offline_prefix(env, henv.root)
        _verify_agy_pin(evidence, binary, offline, env, henv.root)
        repo = _git_repo(henv.root / "repo", env)
        henv.write_host_toml(f"[hosts.agy]\nbinary = {json.dumps(str(binary))}\n")
        help_marker = "usage of antigravity:"
        if args == ("--print=--help",):
            split = _run([*offline, binary, "--print", "--help", "--no-server"], env, repo)
            assert split.returncode == 0 and help_marker in (split.stdout + split.stderr).lower()
        result = _run_agy_auth_probe(
            [
                *offline,
                sys.executable,
                "-m",
                "sheba",
                "_launch",
                "--host",
                "agy",
                "--",
                *args,
                "--no-server",
            ],
            env,
            repo,
        )
        output = f"{result.stdout}\n{result.stderr}".lower()
        if "listen tcp 127.0.0.1:" in output and "socket: operation not permitted" in output:
            raise _EvidenceUnavailable("sandbox denied AGY's local authentication listener")
        assert result.returncode != 0 and (
            "waiting for authentication" in output or "authentication required" in output
        ), output
        assert help_marker not in output


@contextmanager
def _surface_host(
    request, henv, host, case, launch, *, entry_mode="standalone", success_reason=None
):
    from sheba.presets.inventory import PI_STANDALONE_DIGEST, PI_STANDALONE_VERSION
    from sheba.presets.planning import host_identity

    with _host_evidence(
        request,
        host,
        target=case,
        entry_mode=entry_mode,
        launch=launch,
        success_reason=success_reason or f"Verified assertions for {case}.",
    ) as evidence:
        variable = f"SHEBA_TEST_{host.upper()}_BIN"
        configured = os.environ.get(variable)
        digest = os.environ.get(f"SHEBA_TEST_{host.upper()}_EXPECTED_SHA256", "")
        if (
            not configured
            or not Path(configured).is_absolute()
            or not re.fullmatch("[0-9a-f]{64}", digest)
        ):
            raise _EvidenceUnavailable(
                f"set {variable} to an absolute path and supply its SHA-256 pin"
            )
        binary = _host_binary(host).resolve()
        version = {"pi": PI_STANDALONE_VERSION, "agy": _AGY_VERSION, "codex": _CODEX_VERSION}[host]
        if host == "pi" and (
            os.environ.get("SHEBA_TEST_PI_EXPECTED_VERSION") != version
            or digest != PI_STANDALONE_DIGEST
        ):
            raise _EvidenceUnavailable("requires the pinned Pi 1.10.0 standalone distribution")
        if host == "agy" and digest != _AGY_SHA256:
            raise _EvidenceUnavailable("requires the pinned AGY 1.6.2 executable")
        if (
            sys.platform != "linux"
            or os.geteuid() == 0
            or {name for _, name in socket.if_nameindex()} != {"lo"}
        ):
            raise _EvidenceUnavailable(
                "requires a non-root Linux network namespace with only loopback"
            )
        with socket.socket() as control:
            try:
                control.bind(("127.0.0.1", 0))
            except OSError as exc:
                raise _EvidenceUnavailable("isolated loopback is unavailable") from exc
        env = _host_env(henv) | {
            "PI_OFFLINE": "1",
            "JITI_FS_CACHE": "0",
            _MODEL_VAR: _synthetic_secret("surface"),
        }
        if host == "pi":
            manifest = load_catalog("pi-lite").manifests[0]
            if host_identity(str(binary), manifest.target) is None:
                raise _EvidenceUnavailable(
                    "Pi's standalone distribution failed release tree verification"
                )
        info = binary.stat()
        identity = (info.st_dev, info.st_ino)
        _verify_pin(evidence, binary, [], env, henv.root, version, expected_sha256=digest)
        verified = binary.stat()
        if (verified.st_dev, verified.st_ino) != identity:
            raise _EvidenceUnavailable("host executable changed during pin verification")
        _verified_adapter_capability(evidence)
        repo = _git_repo(henv.root / "workspace", env)
        strace = shutil.which("strace")
        if strace is None:
            raise _EvidenceUnavailable("strace is required for process-tree launch evidence")
        log = henv.root / "surface.trace"
        trace = [
            strace,
            "-f",
            "-y",
            "-s",
            "4096",
            "-e",
            "trace=%process,%file,connect,fstat,statx,fchdir,dup,dup2,dup3,fcntl,close",
            "-e",
            "abbrev=!fstat,newfstatat,statx",
            "-o",
            str(log),
            "--",
        ]
        probe = _run([*trace, "/bin/true"], env, repo)
        if probe.returncode != 0 or not log.is_file() or not log.stat().st_size:
            raise _EvidenceUnavailable("ptrace unavailable for process-tree launch evidence")
        yield binary, env, repo, trace, _SurfaceTrace(log, binary, repo, identity)


@dataclass(frozen=True)
class _SurfaceTrace:
    path: Path
    binary: Path
    cwd: Path
    identity: tuple[int, int]

    def audit(self, *, direct=False, cwd=None):
        native, calls = [], []
        launcher, handed_off = _parse_strace_opens_until_execve(
            self.path,
            self.binary,
            cwd or self.cwd,
            initial_identities={str(self.binary): self.identity},
            strict=True,
            post_handoff=native,
            handoff_calls=calls,
            allow_initial_exec=direct,
        )
        assert handed_off == bool(calls)
        return launcher, native, calls

    def execs(self, *, direct=False, cwd=None):
        return [call for _, call in self.audit(direct=direct, cwd=cwd)[2]]

    def partition(self):
        launcher, native, calls = self.audit()
        assert calls and native, "missing verified main-process handoff or native trace"
        return launcher, native


def _surface_run(host, *args, profile=None, instance=None):
    selection = []
    if profile is not None:
        selection.extend(["--profile", profile])
    if instance is not None:
        selection.extend(["--instance", instance])
    return [sys.executable, "-m", "sheba", "run", host, *selection, "--", *args]


def _surface_pi_config(henv, binary, *, selection="", guardrails=False, extras=""):
    henv.write_host_toml(f"""
schema_version = 1
[hosts.pi]
binary = {json.dumps(str(binary))}
[hosts.pi.instances.managed]
root_dir = {json.dumps(str(henv.pi_agent_dir))}
visibility = "public"
[defaults.profiles]
pi = "pi-daily"
[profiles.pi-clean]
host = "pi"
shim_name = "pi-clean"
instance_id = "managed"
[profiles.pi-daily]
host = "pi"
shim_name = "pi-daily"
instance_id = "managed"
{selection}
[profiles.pi-daily.pi]
guardrails = {json.dumps(guardrails)}
{extras}
""")


def _surface_pi_models(agent, origin, **settings):
    (agent / "models.json").write_text(
        json.dumps(
            {
                "providers": {
                    "fixture": {
                        "api": "openai-completions",
                        "baseUrl": f"{origin}/v1",
                        "apiKey": "$" + _MODEL_VAR,
                        "models": [{"id": _RESOURCE_NAME}],
                    }
                }
            }
        )
    )
    (agent / "settings.json").write_text(
        json.dumps(
            {
                "defaultProvider": "fixture",
                "defaultModel": _RESOURCE_NAME,
                "defaultProjectTrust": "never",
                **settings,
            }
        )
    )


_SURFACE_RPC = ("--mode", "rpc", "--no-session")
_SURFACE_FOOTER = b"SHEBA_FIXTURE_FOOTER"


def _surface_pi_extensions(henv):
    normal = henv.root / "observe-mode.ts"
    mode = henv.root / "mode.json"
    normal.write_text(
        """
import { writeFileSync } from "node:fs";
export default function(pi) {
  const observe = (ctx) => writeFileSync(MARKER, JSON.stringify([ctx.mode, ctx.hasUI]));
  pi.on("session_start", (_, ctx) => observe(ctx));
  pi.registerCommand("fixture-surface-context", {handler: async (_, ctx) => observe(ctx)});
}
""".replace("MARKER", json.dumps(str(mode)))
    )
    ui = henv.pi_agent_dir / "extensions" / "fixture-ui.ts"
    ui.parent.mkdir(exist_ok=True)
    loaded = henv.root / "ui-loaded"
    ui.write_text(
        """
import { writeFileSync } from "node:fs";
export default function(pi) {
  writeFileSync(MARKER, "loaded");
  pi.on("session_start", async (_, ctx) => {
    if (ctx.mode === "tui") ctx.ui.setStatus("sheba-fixture", "SHEBA_FIXTURE_FOOTER");
    if (ctx.mode === "rpc") await ctx.ui.confirm("SHEBA_FIXTURE_UI", "Synthetic request");
  });
  pi.registerCommand("fixture-ui-positive", {handler: async (_, ctx) => {
    await ctx.ui.confirm("SHEBA_FIXTURE_UI", "Synthetic request");
  }});
}
""".replace("MARKER", json.dumps(str(loaded)))
    )
    registration = f"""
[plugins.context]
host = "pi"
native_ref = {json.dumps(str(normal))}
visibility = "public"
enabled_by_default = true
[plugins.ui]
host = "pi"
native_ref = {json.dumps(str(ui))}
visibility = "public"
surfaces = ["terminal-tui"]
"""
    return ui, mode, loaded, registration


def _surface_no_ui(rpc):
    assert not any(frame.get("type") == "extension_ui_request" for frame in rpc.frames)


def _surface_pty_rpc_frames(term):
    buffer = b""
    for chunk in term.output_chunks():
        buffer += chunk
        while b"\n" in buffer:
            line, _, buffer = buffer.partition(b"\n")
            frame = json.loads(line)
            assert isinstance(frame, dict), frame
            yield frame
    assert not buffer, f"Unterminated PTY RPC frame: {buffer!r}"


def _surface_wait_event(rpc, event_type):
    deadline = time.monotonic() + _TIMEOUT
    while (event := rpc._read(deadline)) is not None:
        if event.get("type") == event_type:
            return event
    pytest.fail(f"host closed before {event_type}")


def test_v031_surface_p1_pi_handoff(hermetic_env, request):
    from sheba.shims import _probe_env

    henv = hermetic_env
    with _surface_host(
        request,
        henv,
        "pi",
        "P1 handoff parity",
        _SurfaceEvidence("sheba run pi", "t3-rpc", False, "managed"),
        entry_mode="rpc",
    ) as (binary, env, repo, trace, log):
        _surface_pi_config(henv, binary)
        _surface_pi_models(henv.pi_agent_dir, "http://127.0.0.1:1")
        _export_shims(henv, repo, env)
        direct = [binary]
        wrapped = [
            _surface_run("pi"),
            *([henv.sheba_bin_dir / name] for name in ("sheba-pi", "pi-clean", "pi-daily")),
        ]
        for flag in ("--version", "-V", "--help", "-h"):
            expected = _run([*direct, flag], _probe_env(env), repo)
            assert expected.returncode == (1 if flag == "-V" else 0)
            for entry in wrapped:
                observed = _run([*trace, *entry, flag], env, repo)
                assert (observed.returncode, observed.stdout, observed.stderr) == (
                    expected.returncode,
                    expected.stdout,
                    expected.stderr,
                ), (entry, flag, observed.stderr)
        for entry in (direct, *wrapped):
            with _rpc_process([*trace, *entry, *_SURFACE_RPC], env, repo) as rpc:
                assert rpc.pi("get_state")["model"]["id"] == _RESOURCE_NAME
            _surface_no_ui(rpc)
            assert log.execs(direct=entry == direct)
            if entry != direct:
                log.partition()
            with _preset_terminal([*trace, *entry, "--no-session"], env, repo) as terminal:
                terminal.expect(_RESOURCE_NAME.encode())
                terminal.send(b"\x04")
                assert terminal.proc.wait(timeout=_TIMEOUT) == 0
            assert log.execs(direct=entry == direct)

        # Swap a disposable executable after Sheba plans the launch, before its native handoff.
        staged = henv.root / "disposable-pi"
        shutil.copytree(binary.parent, staged, symlinks=True)
        staged_binary = staged / binary.name
        replacement = staged / "replacement"
        shutil.copy2("/bin/true", replacement)
        _surface_pi_config(henv, staged_binary)
        worker = """
import os
import sys
from sheba import cli, shims

handoff = shims._handoff_launch
replacement, target, *args = sys.argv[1:]
def swap_then_handoff(adapter, plan, env):
    assert plan.argv[0] == target and plan.pi_standalone
    os.replace(replacement, target)
    return handoff(adapter, plan, env)

shims._handoff_launch = swap_then_handoff
raise SystemExit(cli.main(args))
"""
        original = staged_binary.stat()
        denied = _run(
            [
                *trace,
                sys.executable,
                "-c",
                worker,
                replacement,
                staged_binary,
                "run",
                "pi",
                "--",
                *_SURFACE_RPC,
            ],
            env,
            repo,
        )
        assert not replacement.exists()
        assert staged_binary.stat().st_ino != original.st_ino
        assert denied.returncode == 5 and "invalid_host_binary" in denied.stderr, denied
        swapped = _SurfaceTrace(log.path, staged_binary, repo, (original.st_dev, original.st_ino))
        assert not swapped.execs()


def test_v031_surface_p2_pi_terminal_footer(hermetic_env, request):
    henv = hermetic_env
    with _surface_host(
        request,
        henv,
        "pi",
        "P2 terminal profile and Guardrails denial",
        _SurfaceEvidence("pi-daily", "terminal-tui", False, "managed"),
    ) as (binary, env, repo, trace, log):
        _, mode, loaded, plugins = _surface_pi_extensions(henv)
        _surface_pi_models(henv.pi_agent_dir, "http://127.0.0.1:1")
        _surface_pi_config(henv, binary, selection='plugins_enable = ["ui"]', extras=plugins)
        _export_shims(henv, repo, env)
        with _preset_terminal(
            [*trace, henv.sheba_bin_dir / "pi-daily", "--no-session"], env, repo
        ) as term:
            term.expect(_SURFACE_FOOTER)
            assert json.loads(mode.read_text()) == ["tui", True]
            term.send(b"\x04")
            assert term.proc.wait(timeout=_TIMEOUT) == 0
        assert log.execs()
        loaded.unlink()
        with _preset_terminal(
            [*trace, henv.sheba_bin_dir / "pi-clean", "--no-session"], env, repo
        ) as term:
            visible = term.expect(_RESOURCE_NAME.encode())
            assert _SURFACE_FOOTER not in visible
            term.send(b"\x04")
            assert term.proc.wait(timeout=_TIMEOUT) == 0
        assert not loaded.exists()
        _surface_pi_config(henv, binary, guardrails=True)
        with _preset_terminal([*trace, *_surface_run("pi", "--no-session")], env, repo) as term:
            term.expect(b"pi_guardrails_unverified")
            assert term.proc.wait(timeout=_TIMEOUT) == 4
        assert not log.execs()


def _surface_guardrails_source(request, henv, binary):
    from sheba.presets.inventory import verify_object

    pinned, digest = _preset_pi_artifact("BIN", executable=True)
    if not binary.samefile(pinned) or digest != os.environ["SHEBA_TEST_PI_EXPECTED_SHA256"]:
        raise _EvidenceUnavailable("r1 input does not identify the verified standalone Pi")
    configured = os.environ.get("SHEBA_TEST_PI_PRESET_ARCHIVES")
    if not configured:
        raise _EvidenceUnavailable(
            "set SHEBA_TEST_PI_PRESET_ARCHIVES to pinned archives or restored source"
        )
    source = Path(configured)
    if not source.is_absolute() or not source.is_dir():
        raise _EvidenceUnavailable("r1 input directory is missing")
    manifest = load_catalog("pi-lite").manifests[0]
    if (source / "node_modules").is_dir():
        verify_object(manifest.object, source, excluded=[henv.root])
        return source
    request.getfixturevalue("monkeypatch").syspath_prepend(
        str(Path(__file__).resolve().parents[1] / "scripts")
    )
    from prepare_pi_offline import prepare

    restored = henv.root / "offline-guardrails"
    proof = prepare(source, binary.parent, restored)
    assert proof["object_digest"] == manifest.object.tree_digest
    return restored


def test_v031_surface_p3_pi_rpc_filtering(hermetic_env, request):
    from sheba.surfaces import GUARDRAILS_ENTRYPOINTS

    henv = hermetic_env
    with _surface_host(
        request,
        henv,
        "pi",
        "P3 RPC filtering and re-injection",
        _SurfaceEvidence("pi-daily", "t3-rpc", False, "managed"),
        entry_mode="rpc",
    ) as (binary, env, repo, trace, log):
        ui, mode, loaded, plugins = _surface_pi_extensions(henv)
        source = _surface_guardrails_source(request, henv, binary)
        package = source / "node_modules" / "@aliou" / "pi-guardrails"
        _surface_pi_models(henv.pi_agent_dir, "http://127.0.0.1:1", packages=[str(package)])
        forbidden = {str(ui), *(str(package / file) for file in GUARDRAILS_ENTRYPOINTS)}
        for intent in (False, True):
            _surface_pi_config(
                henv, binary, selection='plugins_enable = ["ui"]', guardrails=intent, extras=plugins
            )
            _export_shims(henv, repo, env)
            runs = (
                _surface_run("pi", *_SURFACE_RPC),
                [henv.sheba_bin_dir / "sheba-pi", "--mode=rpc", "--no-session"],
                [henv.sheba_bin_dir / "pi-daily", *_SURFACE_RPC],
            )
            for entry in runs:
                mode.unlink(missing_ok=True)
                assert not loaded.exists()
                with _rpc_process([*trace, *entry], env, repo) as rpc:
                    assert rpc.pi("get_state")["model"]["id"] == _RESOURCE_NAME
                    names = {command["name"] for command in rpc.pi("get_commands")["commands"]}
                    assert "fixture-surface-context" in names and "fixture-ui-positive" not in names
                    assert json.loads(mode.read_text()) == ["rpc", True]
                _surface_no_ui(rpc)
                assert not loaded.exists()
                prior, native = log.partition()
                forbidden_opens = [
                    (event.path, event.flags)
                    for event in [*prior, *native]
                    if event.resolved_path in forbidden and "O_PATH" not in event.flags.split("|")
                ]
                assert not forbidden_opens, forbidden_opens
            mode.unlink(missing_ok=True)
            assert not loaded.exists()
            with _preset_terminal([*trace, *runs[-1]], env, repo, echo=False) as term:
                term.send(b'{"id":"pty","type":"get_state"}\r')
                responded = False
                for frame in _surface_pty_rpc_frames(term):
                    assert frame.get("type") != "extension_ui_request", frame
                    if frame.get("id") == "pty":
                        assert not responded and frame["type"] == "response"
                        assert frame["success"] is True, frame
                        assert frame["data"]["model"]["id"] == _RESOURCE_NAME
                        term.send(b"\x04")
                        responded = True
                assert responded, "PTY reached EOF before the get_state response"
                assert term.proc.wait(timeout=_TIMEOUT) == 0
            assert json.loads(mode.read_text()) == ["rpc", True]
            assert not loaded.exists()
            log.partition()
        for path in forbidden:
            result = _run([*trace, *_surface_run("pi", *_SURFACE_RPC, "-e", path)], env, repo)
            assert result.returncode == 4 and "unauthorized_plugin_override" in result.stderr
            assert not result.stdout and not log.execs()


class _SurfaceTurnHandler(_FixtureHandler):
    def do_POST(self):
        assert self.path == "/v1/chat/completions"
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        server = self.server
        server.model_requests.append(body)
        if "wait for abort" in json.dumps(body["messages"][-1]):
            server.delayed.set()
            assert server.release.wait(_TIMEOUT)
            with suppress(BrokenPipeError, ConnectionResetError):
                self._send(200, _pi_response(), "text/event-stream")
            return
        if len(server.model_requests) != 1:
            self._send(200, _pi_response(), "text/event-stream")
            return
        chunk = json.loads(_pi_response().splitlines()[0].removeprefix(b"data: "))
        chunk["choices"] = [
            {
                "index": 0,
                "delta": {
                    "role": "assistant",
                    "tool_calls": [
                        {
                            "index": 0,
                            "id": "call_read_fixture",
                            "type": "function",
                            "function": {"name": "read", "arguments": '{"path":"fixture.txt"}'},
                        }
                    ],
                },
                "finish_reason": "tool_calls",
            }
        ]
        data = f"data: {json.dumps(chunk)}\n\ndata: [DONE]\n\n".encode()
        self._send(200, data, "text/event-stream")


@contextmanager
def _surface_turn_server():
    with _FixtureServer() as server:
        server.RequestHandlerClass = _SurfaceTurnHandler
        server.delayed, server.release = Event(), Event()
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.release.set()
            server.shutdown()
            thread.join(timeout=2)


def test_v031_surface_p4_pi_first_turn_abort_and_eof(hermetic_env, request):
    henv = hermetic_env
    with (
        _surface_host(
            request,
            henv,
            "pi",
            "P4 first turn, tool, abort and EOF",
            _SurfaceEvidence("sheba run pi", "t3-rpc", False, "managed"),
            entry_mode="rpc",
        ) as (binary, env, repo, trace, log),
        _surface_turn_server() as server,
    ):
        ui, _, _, plugins = _surface_pi_extensions(henv)
        _surface_pi_models(henv.pi_agent_dir, server.origin)
        (repo / "fixture.txt").write_text("SYNTHETIC_TOOL_READ")
        skill = henv.root / "skill"
        skill.mkdir()
        (skill / "SKILL.md").write_text(
            "---\nname: fixture\ndescription: Synthetic turn skill\n---\nSYNTHETIC_SKILL_BODY\n"
        )
        _surface_pi_config(
            henv,
            binary,
            selection='plugins_enable = ["ui"]\nskills = ["fixture"]\nrules = ["fixture"]',
            extras=plugins
            + f"""
[skills.fixture]
path = {json.dumps(str(skill))}
visibility = "public"
[rules.fixture]
text = "SYNTHETIC_RULE_BODY"
visibility = "public"
""",
        )
        with _rpc_process([*trace, *_surface_run("pi", *_SURFACE_RPC)], env, repo) as rpc:
            assert rpc.pi("get_state")["model"]["id"] == _RESOURCE_NAME
            commands = rpc.pi("get_commands")["commands"]
            assert any(command["name"] == "skill:fixture" for command in commands)
            rpc.send({"id": "first", "type": "prompt", "message": "/skill:fixture inspect fixture"})
            assert rpc._response("first")["success"]
            assert _MODEL_MARKER in json.dumps(_surface_wait_event(rpc, "agent_end"))
            assert {"tool_execution_start", "tool_execution_end"} <= {
                frame["type"] for frame in rpc.frames
            }
            requests = json.dumps(server.model_requests)
            assert all(
                marker in requests
                for marker in ("SYNTHETIC_TOOL_READ", "SYNTHETIC_SKILL_BODY", "SYNTHETIC_RULE_BODY")
            )
            rpc.send({"id": "delayed", "type": "prompt", "message": "wait for abort"})
            assert rpc._response("delayed")["success"]
            assert server.delayed.wait(_TIMEOUT)
            rpc.send({"id": "abort", "type": "abort"})
            assert rpc._response("abort")["success"]
            server.release.set()
            assert not rpc.pi("get_state")["isStreaming"]
        _surface_no_ui(rpc)
        assert log.execs()
        observed = log.path.read_text()
        _guardrails_assert_connections(observed, server.origin)
        _assert_contained_writes(observed, repo, henv.root)

        # Additive loading allows caller --append-system-prompt alongside projected context;
        # isolated loading owns context paths and must refuse a competing template (exit 4).
        template = henv.root / "fixture-template.md"
        template.write_text("SYNTHETIC_TEMPLATE_BODY")
        args = (*_SURFACE_RPC, "--append-system-prompt", str(template))
        with _rpc_process([*trace, *_surface_run("pi", *args)], env, repo) as rpc:
            rpc.send({"id": "additive-template", "type": "prompt", "message": "observe template"})
            assert rpc._response("additive-template")["success"]
            assert _MODEL_MARKER in json.dumps(_surface_wait_event(rpc, "agent_end"))
        _surface_no_ui(rpc)
        additive_request = json.dumps(server.model_requests[-1])
        assert "SYNTHETIC_TEMPLATE_BODY" in additive_request
        assert "SYNTHETIC_RULE_BODY" in additive_request
        with _rpc_process([*trace, *_surface_run("pi", *args, profile="clean")], env, repo) as rpc:
            rpc.send({"id": "template", "type": "prompt", "message": "observe template"})
            assert rpc._response("template")["success"]
            assert _MODEL_MARKER in json.dumps(_surface_wait_event(rpc, "agent_end"))
        _surface_no_ui(rpc)
        assert "SYNTHETIC_TEMPLATE_BODY" in json.dumps(server.model_requests[-1])
        _surface_pi_config(
            henv,
            binary,
            selection='plugins_enable = ["ui"]\nskills = ["fixture"]\nrules = ["fixture"]',
            extras='resource_loading = "isolated"\n'
            + plugins
            + f"""
[skills.fixture]
path = {json.dumps(str(skill))}
visibility = "public"
[rules.fixture]
text = "SYNTHETIC_RULE_BODY"
visibility = "public"
""",
        )
        denied = _run([*trace, *_surface_run("pi", *args)], env, repo)
        assert denied.returncode == 4 and not denied.stdout
        assert not log.execs()

        # Deliberately produce a UI request outside Sheba, then terminate without replying.
        class UiDetected(Exception):
            pass

        with (
            pytest.raises(UiDetected),
            _rpc_process(
                [binary, *_SURFACE_RPC, "--no-extensions", "-e", ui], env, repo
            ) as control,
        ):
            _surface_wait_event(control, "extension_ui_request")
            with pytest.raises(AssertionError):
                _surface_no_ui(control)
            raise UiDetected


@pytest.mark.parametrize(
    "args",
    [
        ("-p",),
        ("--print",),
        ("--mode", "json"),
        ("--mode", "text"),
    ],
    ids=["short-print", "long-print", "json", "redirected-text"],
)
def test_v031_surface_p5_pi_headless_formats(hermetic_env, request, args):
    henv = hermetic_env
    with (
        _surface_host(
            request,
            henv,
            "pi",
            "P5 headless format",
            _SurfaceEvidence(
                "sheba run pi",
                "headless-json" if "json" in args else "headless-print",
                False,
                "managed",
            ),
        ) as (binary, env, repo, trace, log),
        _fixture_server() as server,
    ):
        _, mode, loaded, plugins = _surface_pi_extensions(henv)
        _surface_pi_models(henv.pi_agent_dir, server.origin)
        _surface_pi_config(henv, binary, selection='plugins_enable = ["ui"]', extras=plugins)
        argv = [*trace, *_surface_run("pi", *args, "--no-session")]
        if args == ("--mode", "text"):
            with _preset_terminal(argv, env, repo, stdin_pipe=True) as term:
                assert term.proc.stdin is not None
                term.proc.stdin.write(b"fixture prompt\n")
                term.proc.stdin.close()
                stdout = b"".join(term.output_chunks()).decode()
                assert term.proc.wait(timeout=_TIMEOUT) == 0, stdout
        else:
            result = _run([*argv, "fixture prompt"], env, repo)
            assert result.returncode == 0 and not result.stderr, result.stderr
            stdout = result.stdout
        assert _MODEL_MARKER in stdout and "\x1b" not in stdout
        assert not loaded.exists()
        assert json.loads(mode.read_text())[1] is False
        if "json" in args:
            events = [json.loads(line) for line in stdout.splitlines()]
            assert any(event["type"] == "agent_end" for event in events)
            assert not any(event["type"] == "extension_ui_request" for event in events)
        else:
            assert stdout.strip() == _MODEL_MARKER
        assert log.execs() and len(server.model_requests) == 1
        if args == ("-p",):
            repeated = _run(
                [
                    *trace,
                    *_surface_run("pi", "--mode=rpc", "--mode=json", "--no-session", "repeat"),
                ],
                env,
                repo,
            )
            assert repeated.returncode == 0 and not repeated.stderr, repeated.stderr
            frames = [json.loads(line) for line in repeated.stdout.splitlines()]
            assert any(frame["type"] == "agent_end" for frame in frames)
            assert log.execs()
            literal = _run(
                [*trace, *_surface_run("pi", "--name=--print", "-p", "--no-session", "literal")],
                env,
                repo,
            )
            assert literal.returncode == 0 and literal.stdout.strip() == _MODEL_MARKER


def test_v031_surface_p6_pi_authorization_and_endpoint_lock(hermetic_env, request):
    henv = hermetic_env
    with _surface_host(
        request,
        henv,
        "pi",
        "P6 authorization and endpoint lock",
        _SurfaceEvidence("sheba run pi", "t3-rpc", False, "managed"),
        entry_mode="rpc",
    ) as (binary, env, repo, trace, log):
        other = _git_repo(henv.root / "other", env)
        private = henv.root / "private"
        private.mkdir(mode=0o700)
        _surface_pi_models(private, "http://127.0.0.1:1")
        _surface_pi_config(
            henv,
            binary,
            extras=f"""
[hosts.pi.instances.private]
root_dir = {json.dumps(str(private))}
visibility = "granted-projects"
""",
        )
        assert run_sheba_subprocess(["grant"], env, repo).returncode == 0
        launch = _surface_run("pi", *_SURFACE_RPC, instance="private")
        with _rpc_process([*trace, *launch], env, repo) as rpc:
            assert rpc.pi("get_state")["model"]["id"] == _RESOURCE_NAME
        _surface_no_ui(rpc)
        for cwd, argv in (
            (other, launch),
            (repo, _surface_run("pi", *_SURFACE_RPC, "--cwd", str(other), instance="private")),
            (repo, _surface_run("pi", "--mode=rpc", "--continue", instance="private")),
        ):
            result = _run([*trace, *argv], env, cwd)
            assert result.returncode == 4 and not result.stdout, result.stderr
            assert not log.execs(cwd=cwd)
            assert str(private / "settings.json") not in log.path.read_text()
        assert run_sheba_subprocess(["grant", "--revoke"], env, repo).returncode == 0
        assert _run([*trace, *launch], env, repo).returncode == 4

        ui, _, loaded, plugins = _surface_pi_extensions(henv)
        origin = "http://127.0.0.1:1"
        _surface_pi_models(
            henv.pi_agent_dir, origin, defaultProvider="azure", defaultModel="fixture"
        )
        _surface_pi_config(
            henv,
            binary,
            selection='plugins_enable = ["ui"]\nplugins_disable = ["context"]',
            extras=plugins
            + f"""
[providers.azure]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "AZURE_OPENAI_API_KEY"
base_url = "{origin}/openai/v1"
allowed_origins = ["{origin}"]
visibility = "public"
""",
        )
        env |= {
            "AZURE_OPENAI_BASE_URL": f"{origin}/openai/v1",
            "AZURE_OPENAI_API_KEY": _synthetic_secret("azure"),
        }
        with _rpc_process([*trace, *_surface_run("pi", *_SURFACE_RPC)], env, repo) as rpc:
            rpc.pi("get_commands")
        _surface_no_ui(rpc)
        assert not loaded.exists()
        before, after = log.partition()
        assert all(
            event.resolved_path != str(ui) or "O_PATH" in event.flags.split("|")
            for event in [*before, *after]
        )
        denied = _run(
            [*trace, *_surface_run("pi", *_SURFACE_RPC)],
            env | {"AZURE_OPENAI_BASE_URL": "http://127.0.0.1:2/openai/v1"},
            repo,
        )
        assert denied.returncode == 2 and "endpoint_lock_violation" in denied.stderr
        assert not log.execs()

        config = henv.sheba_config_dir / "host.toml"
        config.write_text(config.read_text().replace('plugins_disable = ["context"]', ""))
        denied = _run([*trace, *_surface_run("pi", "--mode=rpc", "--continue")], env, repo)
        assert denied.returncode == 2 and "endpoint_lock_violation" in denied.stderr
        assert not log.execs()


def _surface_preset_apply(source, env, repo):
    args = ["preset", "apply", "pi-lite", "--source", str(source), "--json"]
    preview = run_sheba_subprocess([*args, "--dry-run"], env, repo)
    assert preview.returncode == 0, preview.stderr or preview.stdout
    digest = json.loads(preview.stdout)["plan_digest"]
    result = run_sheba_subprocess([*args, "--accept-plan", digest], env, repo)
    assert result.returncode == 0, result.stderr or result.stdout
    assert json.loads(result.stdout)["status"] == "applied"


def test_v031_surface_r1_pi_lite_survives_ordinary_exports(hermetic_env, request):
    from sheba.presets import store
    from sheba.shims import _probe_env

    henv = hermetic_env
    with (
        _surface_host(
            request,
            henv,
            "pi",
            "R1 Pi Lite after ordinary export",
            _SurfaceEvidence("pi-lite", "terminal-tui", False, "managed"),
        ) as (
            binary,
            env,
            repo,
            trace,
            log,
        ),
        _preset_coding_sink() as coding,
    ):
        source = _surface_guardrails_source(request, henv, binary)
        env[_GUARDRAILS_KEY_VAR] = _synthetic_secret("r1")
        (repo / "AGENTS.md").write_text(_PRESET_CONTEXT)
        (repo / _PRESET_ORDINARY).write_text("SYNTHETIC_ALLOWED_READ")
        (henv.pi_agent_dir / "settings.json").write_text(
            '{"packages":[],"defaultProjectTrust":"never"}'
        )
        _guardrails_models(henv.pi_agent_dir, coding.origin)
        henv.write_host_toml(f"""
schema_version = 1
[defaults]
model = "coding-r1"
[hosts.pi]
binary = {json.dumps(str(binary))}
preset_binary = {json.dumps(str(binary))}
[hosts.pi.instances.personal]
root_dir = {json.dumps(str(henv.pi_agent_dir))}
visibility = "public"
[providers.coding-fixture]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "{_GUARDRAILS_KEY_VAR}"
base_url = "{coding.origin}/v1"
visibility = "public"
[models.coding-r1]
provider = "coding-fixture"
remote_id = "primary"
visibility = "public"
""")
        granted = run_sheba_subprocess(["grant"], env, repo)
        assert granted.returncode == 0, granted.stderr
        store.operator_policy(
            henv.sheba_state_dir,
            "personal",
            store.directory(henv.pi_agent_dir),
            create_id=store.new_id(),
        )
        _surface_preset_apply(source, env, repo)
        shim = henv.xdg_data / "sheba" / "preset-bin" / "pi-lite"
        digest = hashlib.sha256(shim.read_bytes()).hexdigest()
        fake_sudo = henv.root / "bin" / "sudo"
        fake_sudo.write_text("#!/bin/sh\nprintf 'approved\\n' >> fixture-command-effects\n")
        fake_sudo.chmod(0o700)
        effects = repo / "fixture-command-effects"
        entry = henv.sheba_state_dir / "v1/presets/pi-lite/entry.json"
        wrong_id = store.new_id()
        assert wrong_id != json.loads(entry.read_bytes())["installation_id"]
        for after_export in (False, True):
            if after_export:
                _export_shims(henv, repo, env)
                assert not (henv.sheba_bin_dir / "pi-lite").exists()
                assert hashlib.sha256(shim.read_bytes()).hexdigest() == digest
            for flag in ("--version", "-V", "--help", "-h"):
                expected = _run([binary, flag], _probe_env(env), repo)
                actual = _run([shim, flag], env, repo)
                assert (actual.returncode, actual.stdout, actual.stderr) == (
                    expected.returncode,
                    expected.stdout,
                    expected.stderr,
                )
            for args in ((), _SURFACE_RPC, ("-p", "probe"), ("--mode=json",)):
                denied = _run([*trace, shim, *args], env, repo)
                assert denied.returncode == 4 and not denied.stdout, denied.stderr
                assert not log.execs()
            argv = [
                sys.executable,
                "-m",
                "sheba",
                "_preset-launch",
                "--name",
                "pi-lite",
                "--installation-id",
                wrong_id,
                "--",
                "--no-session",
            ]
            with _preset_terminal([*trace, *argv], env, repo) as term:
                term.expect(b"check the preset launcher and its ownership record")
                assert term.proc.wait(timeout=_TIMEOUT) == 4
            assert not log.execs()
            with _preset_terminal([*trace, shim, "--no-session"], env, repo, width=130) as term:
                term.expect(b"primary")
                result = _guardrails_turn(
                    coding,
                    term,
                    "after-export" if after_export else "before-export",
                    "read",
                    {"path": _PRESET_ORDINARY},
                )
                assert "SYNTHETIC_ALLOWED_READ" in str(result)
                assert not effects.exists()
                for decision, expected in ((b"n", []), (b"y", ["approved"]), (b"n", ["approved"])):
                    _guardrails_turn(
                        coding,
                        term,
                        f"r1_{after_export}_{len(coding.model_requests)}",
                        "bash",
                        {"command": "sudo fixture"},
                        decision,
                    )
                    assert (
                        effects.read_text().splitlines() if effects.exists() else []
                    ) == expected
                effects.unlink()
                term.send(b"\x04")
                assert term.proc.wait(timeout=_TIMEOUT) == 0
            handoffs = log.execs()
            assert len(handoffs) == 1, "missing verified Pi Lite executable handoff"
            (handoff,) = handoffs
            assert all(
                entry in handoff
                for entry in (
                    "extensions/guardrails/index.ts",
                    "extensions/permission-gate/index.ts",
                    "pi-footer.ts",
                )
            )


def _surface_c1_config(henv, binary, private, keep_ref, hide_ref):
    from test_surfaces import _reused_config

    _reused_config(henv, "codex", plugin=False)
    base = (
        (henv.sheba_config_dir / "host.toml")
        .read_text()
        .replace("[profiles.codex-daily]", '[profiles.codex-daily]\nshim_name = "codex-daily"')
    )
    return (
        base
        + f"""
[hosts.codex]
binary = {json.dumps(str(binary))}
[providers.private]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "CORP_API_KEY"
base_url = "http://127.0.0.1:1/v1"
visibility = "granted-projects"
[profiles.codex-private]
host = "codex"
shim_name = "codex-private"
instance_id = "private"
[hosts.codex.instances.private]
root_dir = {json.dumps(str(private))}
visibility = "granted-projects"
[plugins.kept]
host = "codex"
native_ref = {json.dumps(keep_ref)}
visibility = "public"
enabled_by_default = true
[plugins.terminal]
host = "codex"
native_ref = {json.dumps(hide_ref)}
visibility = "public"
surfaces = ["terminal-tui"]
enabled_by_default = true
"""
    )


def _surface_c1_rules(config, *surfaces):
    return config.replace('surfaces = ["terminal-tui"]', f"surfaces = {json.dumps(surfaces)}", 1)


def test_codex_c1_config_parses_and_exports_daily_shim(hermetic_env):
    from conftest import make_fake_host_binary

    henv = hermetic_env
    env = _host_env(henv)
    repo = _git_repo(henv.root / "workspace", env)
    binary = make_fake_host_binary(
        henv.root / "fake-codex", "codex", version_text="codex-cli 0.179.0"
    )
    private = henv.root / "private"
    private.mkdir(mode=0o700)
    config = _surface_c1_config(henv, binary, private, "kept@fixture", "terminal@fixture")
    for surfaces in (
        ("terminal-tui",),
        ("codex-app-server",),
        ("terminal-tui", "codex-app-server"),
    ):
        henv.write_host_toml(_surface_c1_rules(config, *surfaces))
        _export_shims(henv, repo, env)
        assert (henv.sheba_bin_dir / "codex-daily").is_file()
        assert not (henv.sheba_bin_dir / "codex-codex-daily").exists()


def _surface_tracee_pid(tracer_pid: int) -> int:
    children = Path("/proc") / str(tracer_pid) / "task" / str(tracer_pid) / "children"
    (pid,) = children.read_text().split()
    return int(pid)


def test_v031_surface_c1_codex_public_workspace_isolation(hermetic_env, request):
    henv = hermetic_env
    with _surface_host(
        request,
        henv,
        "codex",
        "C1 public app-server and standalone",
        _SurfaceEvidence("codex-daily", "codex-app-server", True, "dedicated-public"),
        entry_mode="app-server",
    ) as (binary, env, repo, trace, log):
        other = _git_repo(henv.root / "other", env)
        public = henv.codex_public_home
        ordinary = henv.root / "managed"
        ordinary.mkdir()
        public.mkdir(exist_ok=True)
        private = henv.root / "private"
        private.mkdir(mode=0o700)
        (private / "config.toml").write_text('model = "synthetic-private"\n')
        keep = create_codex_fixture_marketplace(public, "kept", "kept-market", "kept-skill")
        hide = create_codex_fixture_marketplace(
            public, "terminal", "terminal-market", "terminal-skill"
        )
        for fixture in (keep, hide):
            _install_codex_fixture([binary], fixture, env | {"CODEX_HOME": str(public)}, repo)
        (ordinary / "config.toml").write_text(
            _codex_native_config("openai")
            + f'\n[projects.{json.dumps(str(repo))}]\ntrust_level = "trusted"\n'
        )
        env["OPENAI_API_KEY"] = _synthetic_secret("codex-tui")
        env["CORP_API_KEY"] = _synthetic_secret("codex-private")
        config = _surface_c1_config(henv, binary, private, keep["plugin_ref"], hide["plugin_ref"])
        henv.write_host_toml(config)
        _export_shims(henv, repo, env)
        daily = henv.sheba_bin_dir / "codex-daily"
        # Keep rules off the standalone TUI so it uses the ordinary instance.
        henv.write_host_toml(_surface_c1_rules(config, "codex-app-server"))
        _trace_tui([*trace, daily], env, repo)
        assert any('"--no-daemon"' in line for line in log.execs())
        for resource in (True, False):
            henv.write_host_toml(
                _surface_c1_rules(config, "terminal-tui", "codex-app-server")
                if resource
                else config
            )
            with _rpc_process([*trace, daily, "app-server", "--stdio"], env, repo) as rpc:
                hello = rpc.codex(
                    "initialize", clientInfo={"name": "sheba-surface", "version": "1"}
                )
                code_home = Path(hello["codexHome"])
                assert (code_home != public) is resource
                assert code_home != ordinary
                rpc.send({"jsonrpc": "2.0", "method": "initialized", "params": {}})
                pid = _surface_tracee_pid(rpc.proc.pid)
                info = (Path("/proc") / str(pid) / "exe").stat()
                assert (info.st_dev, info.st_ino) == log.identity
                child = _proc_env(pid)
                assert "CORP_API_KEY" not in child
                _assert_t3_env(child, env)
                thread_ids = set()
                for workspace in (repo, other):
                    opened = rpc.codex("thread/start", cwd=str(workspace))
                    assert opened["cwd"] == opened["thread"]["cwd"] == str(workspace)
                    thread_ids.add(opened["thread"]["id"])
                    if resource:
                        effective = rpc.codex("config/read", cwd=str(workspace))["config"]
                        assert effective["plugins"][keep["plugin_ref"]]["enabled"] is True
                        assert effective["plugins"][hide["plugin_ref"]]["enabled"] is False
                        instructions = Path(effective["model_instructions_file"])
                        assert instructions.is_relative_to(code_home)
                        assert instructions.read_text().strip() == "example"
                    else:
                        _observe_codex_plugin(rpc, workspace, keep, enabled=True)
                        _observe_codex_plugin(rpc, workspace, hide, enabled=False)
                assert len(thread_ids) == 2
            before, after, ((exec_pid, _),) = log.audit()
            assert exec_pid == pid
            forbidden = {str(path / "config.toml") for path in (ordinary, private)}
            assert not any(event.resolved_path in forbidden for event in [*before, *after])
        for entry, args in (
            (henv.sheba_bin_dir / "codex-private", ("app-server", "--stdio")),
            (daily, ("-c", 'profile="native-profile"', "app-server")),
            (daily, ("exec",)),
            (daily, ("e",)),
        ):
            denied = _run([*trace, entry, *args], env, repo)
            assert denied.returncode == 4 and not denied.stdout, denied.stderr
            assert not log.execs()

        henv.write_host_toml(
            config.replace(f"[hosts.codex.public]\ncodex_home = {json.dumps(str(public))}", "")
        )
        denied = _run([*trace, daily, "app-server", "--stdio"], env, repo)
        assert denied.returncode == 4 and not denied.stdout, denied.stderr
        assert not log.execs()


def test_v031_surface_a1_agy_public_acp(hermetic_env, request):
    henv = hermetic_env
    with _surface_host(
        request,
        henv,
        "agy",
        "A1 public ACP and native print",
        _SurfaceEvidence("agy-daily", "agy-acp", True, "dedicated-public"),
        entry_mode="acp",
        success_reason=(
            "Verified the ACP handshake and print routing to the authentication gate. "
            "Authenticated selection is unverified."
        ),
    ) as (binary, env, repo, trace, log):
        from test_surfaces import _reused_config

        _, public = _reused_config(henv, "agy", plugin=False)
        machine = henv.sheba_config_dir / "host.toml"
        baseline = (
            machine.read_text().replace(
                "[profiles.agy-daily]", '[profiles.agy-daily]\nshim_name = "agy-daily"'
            )
            + f"\n[hosts.agy]\nbinary = {json.dumps(str(binary))}\n"
        )
        henv.write_host_toml(baseline)
        _export_shims(henv, repo, env)
        default = henv.sheba_bin_dir / "sheba-agy"
        daily = henv.sheba_bin_dir / "agy-daily"
        with _preset_terminal([*trace, default], env, repo) as terminal:
            terminal.expect(
                timeout=_TIMEOUT, any_of=(b"authenticate", b"Authentication", b"Antigravity")
            )
            os.kill(_surface_tracee_pid(terminal.proc.pid), signal.SIGTERM)
            terminal.proc.wait(timeout=_TIMEOUT)
        assert any(line.count('"--no-server"') == 1 for line in log.execs())
        printed = _run_agy_auth_probe(
            [*trace, default, "-p", "synthetic print", "--no-server"], env, repo, traced=True
        )
        assert (
            printed.returncode != 0 and "authenticat" in (printed.stdout + printed.stderr).lower()
        )
        assert any(line.count('"--no-server"') == 1 for line in log.execs())
        for args in ((), ("-p", "managed print"), ("acp", "--stdio", "--remote"), ("--hub",)):
            denied = _run([*trace, daily, *args], env, repo)
            assert denied.returncode in (2, 4) and not denied.stdout, denied.stderr
            assert not log.execs()

        with _rpc_process([*trace, daily, "acp", "--stdio"], env, repo) as rpc:
            hello = rpc.codex("initialize", protocolVersion=1, clientCapabilities={})
            assert hello["protocolVersion"] == 1 and hello["agentInfo"]["version"] == _AGY_VERSION
            rpc.send(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "session/new",
                    "params": {"cwd": str(repo), "mcpServers": []},
                }
            )
            unauthed = rpc._response(2)["error"]
            assert unauthed["code"] == -32000 and "Authentication required" in unauthed["message"]
        assert any(
            '"--include-default-customizations=false"' in line and str(public) in line
            for line in log.execs()
        )
        # ACP remains gated for managed rule projection at the pinned version.
        projected = baseline.replace('surfaces = ["terminal-tui"]', 'surfaces = ["agy-acp"]', 1)
        henv.write_host_toml(projected)
        denied = _run([*trace, daily, "acp", "--stdio"], env, repo)
        assert denied.returncode == 4 and "projection is unverified" in denied.stderr
        assert not denied.stdout and not log.execs()

        # Observe both rendered identities in the native, unauthenticated inventory.
        from sheba.config import load_config
        from sheba.policy import resolve_effective

        native = henv.home / ".gemini" / "config"
        for ref in ("sample", "sample@fixture"):
            package = native / "plugins" / ref
            package.mkdir(parents=True)
            (package / "plugin.json").write_text(json.dumps({"name": "sample", "version": "1.0.0"}))
        adapter = get_adapter("agy")
        parsed = adapter.parse_args([], str(repo))
        for enabled in (True, False):
            henv.write_host_toml(
                baseline
                + f"""
[plugins.bare]
host = "agy"
native_ref = "sample"
visibility = "public"
enabled_by_default = {json.dumps(enabled)}
[plugins.qualified]
host = "agy"
native_ref = "sample@fixture"
visibility = "public"
enabled_by_default = {json.dumps(not enabled)}
"""
            )
            config = load_config(repo, env)
            resolution = resolve_effective(config, effective_cwd=str(repo), env=env, host="agy")
            (output,) = adapter.plan_resource_projection(
                parsed, resolution, str(repo), ()
            ).native_outputs
            (native / "config.json").write_bytes(output.content)
            inventory = _run([binary, "plugin", "list", "--json"], env, repo)
            assert inventory.returncode == 0, inventory.stderr
            assert {row["name"]: row["enabled"] for row in json.loads(inventory.stdout)} == {
                "sample": enabled,
                "sample@fixture": not enabled,
            }

        (henv.root / "private").mkdir(mode=0o700)
        private = (
            baseline
            + f"""
[hosts.agy.instances.private]
root_dir = {json.dumps(str(henv.root / "private"))}
visibility = "granted-projects"
[profiles.agy-private]
host = "agy"
instance_id = "private"
"""
        )
        henv.write_host_toml(private)
        denied = _run(
            [*trace, *_surface_run("agy", "acp", "--stdio", profile="agy-private")], env, repo
        )
        assert denied.returncode == 4 and not denied.stdout, denied.stderr
        assert not log.execs()

        for setting in (
            baseline.replace(f"[hosts.agy.public]\nroot_dir = {json.dumps(str(public))}", ""),
            baseline
            + """
[plugins.synthetic]
host = "agy"
native_ref = "synthetic@fixture"
visibility = "public"
surfaces = ["agy-acp"]
enabled_by_default = true
""",
        ):
            henv.write_host_toml(setting)
            denied = _run([*trace, daily, "acp", "--stdio"], env, repo)
            assert denied.returncode == 4 and not denied.stdout, denied.stderr
            assert not log.execs()


def _daily_unlock_tree(path: Path) -> None:
    if not path.exists():
        return
    for root, dirs, files in os.walk(path, topdown=True):
        with suppress(OSError):
            os.chmod(root, 0o700)
        for name in dirs:
            p = os.path.join(root, name)
            if not os.path.islink(p):
                with suppress(OSError):
                    os.chmod(p, 0o700)
        for name in files:
            p = os.path.join(root, name)
            if not os.path.islink(p):
                with suppress(OSError):
                    os.chmod(p, 0o600)


def _daily_guardrails_bootstrap_args(source: Path) -> list[str]:
    return [
        "bootstrap",
        "pi",
        "--profile",
        "daily",
        "--instance",
        "native",
        "--with-guardrails",
        "--guardrails-source",
        str(source),
        "--json",
    ]


def _daily_verified_guardrails_entries(state_dir: Path) -> tuple[str, str]:
    from sheba import pi_guardrails

    digest = "0cf87eb04e69eb8f7d9bd55a17d9eb8c8219b08f4d70272c400dbb1c12f7e46c"
    assert digest == pi_guardrails.PI_GUARDRAILS_TREE_SHA256
    assert pi_guardrails.load_guardrails_manifest().object.tree_digest == digest
    assert pi_guardrails.verify_sealed_guardrails_tree(state_dir) == "verified"
    entries = pi_guardrails.guardrails_entry_paths(state_dir)
    root = pi_guardrails.guardrails_sealed_root(state_dir, digest)
    assert all(Path(entry).is_relative_to(root) for entry in entries)
    return entries


def _daily_guardrails_turn(coding, terminal, step, tool, arguments, decision=None, *, early=None):
    first = len(coding.model_requests)
    coding.action = (step, tool, arguments, first + 1)
    terminal.send(f"fixture trial {step}\r".encode())
    prompt = b"Dangerous Command Detected"
    pending = b"Startup is still in progress"
    prompted = False
    if decision is not None:
        for _ in range(25):
            vis = terminal.expect(any_of=(prompt, pending), timeout=15)
            if prompt in vis:
                prompted = True
                break
            time.sleep(0.15)
            terminal.send(b"\r")
        else:
            raise AssertionError(f"Guardrails prompt never appeared for {step}")
        if early is not None:
            terminal.send(early)
        time.sleep(1.1)
        terminal.send(decision)
    done = f"SHEBA_FIXTURE_DONE_{step}".encode()
    markers = (done, pending) if decision is not None else (done, pending, prompt)
    for _ in range(25):
        vis = terminal.expect(any_of=markers, timeout=15)
        if decision is None:
            assert prompt not in vis, f"Unexpected Guardrails prompt for {step}"
        if done in vis:
            break
        time.sleep(0.15)
        terminal.send(b"\r")
    else:
        raise AssertionError(f"Pi startup did not complete for {step}")
    return str(coding.model_requests[-1]["messages"][-1]), prompted


def _daily_fixture_starts(log, executable):
    traced = log.path.read_text(errors="replace")
    return sum(path == executable for _, path in _guardrails_execs(traced))


def _daily_command_counts(log, executable, effects):
    return (
        _daily_fixture_starts(log, executable),
        effects.read_bytes().count(b"effect\n") if effects.exists() else 0,
    )


@pytest.mark.parametrize(
    ("footer", "codemode"),
    [(False, False), (False, True), (True, False), (True, True)],
    ids=["no-footer-no-cm", "no-footer-cm", "footer-no-cm", "footer-cm"],
)
def test_v031_daily_guardrails_bootstrap_and_tui_matrix(hermetic_env, request, footer, codemode):
    from sheba import pi_daily_store, pi_guardrails
    from sheba.presets.inventory import verify_object

    henv = hermetic_env
    with (
        _surface_host(
            request,
            henv,
            "pi",
            f"Daily Guardrails TUI footer={footer} codemode={codemode}",
            _SurfaceEvidence("sheba run pi", "terminal-tui", False, "native"),
        ) as (binary, env, repo, trace, log),
        _preset_coding_sink() as coding,
    ):
        source = _surface_guardrails_source(request, henv, binary)
        env = env | {
            _GUARDRAILS_KEY_VAR: _synthetic_secret("daily-guardrails"),
            "PATH": f"{binary.parent}:{henv.root / 'bin'}:{env['PATH']}",
        }
        (repo / "AGENTS.md").write_text(_PRESET_CONTEXT + "\n", encoding="utf-8")
        ordinary = repo / _PRESET_ORDINARY
        ordinary.write_text("SYNTHETIC_ALLOWED_READ\n", encoding="utf-8")
        env_file = repo / ".env"
        canary = "SYNTHETIC_DAILY_ENV_CANARY"
        env_file.write_text(f"{canary}\n", encoding="utf-8")
        fake_sudo = henv.root / "bin" / "sudo"
        fake_sudo.parent.mkdir(parents=True, exist_ok=True)
        fake_sudo.write_text("#!/bin/sh\necho effect >> fixture-command-effects\n")
        fake_sudo.chmod(0o700)
        effects = repo / "fixture-command-effects"
        (henv.pi_agent_dir / "settings.json").write_text(
            json.dumps(
                {
                    "packages": [],
                    "tuiMode": "regular",
                    "cacheWarming": "off",
                    "defaultProjectTrust": "never",
                    "defaultProvider": "coding-fixture",
                    "defaultModel": "primary",
                }
            ),
            encoding="utf-8",
        )
        _guardrails_models(henv.pi_agent_dir, coding.origin)
        tools_list = (
            ["+grep", "+find", "+ls", "+codemode"] if codemode else ["+grep", "+find", "+ls"]
        )
        henv.write_global_config(
            "schema_version = 1\n"
            "[profiles.pi-daily]\n"
            'host = "pi"\n'
            'shim_name = "pi-daily"\n'
            'arg_precedence = "caller-wins"\n'
            "[profiles.pi-daily.pi]\n"
            'resource_loading = "additive"\n'
            f"tools_add = {json.dumps(tools_list)}\n"
            "engineering_rules = true\n"
            'prompt_templates = ["sheba-do", "sheba-review"]\n'
            f"footer = {json.dumps(footer)}\n"
        )
        try:
            boot_args = _daily_guardrails_bootstrap_args(source)
            preview = run_sheba_subprocess([*boot_args, "--dry-run"], env, repo)
            assert preview.returncode == 0, (preview.stdout, preview.stderr)
            preview_data = json.loads(preview.stdout)
            assert preview_data["status"] == "preview"
            assert str(source) not in preview.stdout
            assert {
                "target": "pi_daily",
                "action": "import",
                "key": "guardrails-0.24.2",
            } in preview_data["changes"]
            applied = run_sheba_subprocess(
                [*boot_args, "--accept-plan", preview_data["plan_digest"]], env, repo
            )
            assert applied.returncode == 0, (applied.stdout, applied.stderr)
            applied_data = json.loads(applied.stdout)
            assert applied_data["status"] == "applied"
            assert applied_data["guardrails_status"] == "qualified"
            assert applied_data["pi_daily"]["guardrails_materialization"] == "verified"
            assert applied_data["pi_daily"]["guardrails_qualification"] == "passed"
            assert str(source) not in applied.stdout
            repeat = run_sheba_subprocess([*boot_args, "--yes"], env, repo)
            assert repeat.returncode == 0, (repeat.stdout, repeat.stderr)
            assert json.loads(repeat.stdout)["status"] == "unchanged"

            source_manifest = pi_guardrails.load_guardrails_source_manifest()
            assert source_manifest.object.tree_digest == (
                "1f7c494a52cbf30d2138cc4d628af5249ee2fdbecc3f3fff5e92c726c6215b68"
            )
            verify_object(source_manifest.object, source)
            g_entries = _daily_verified_guardrails_entries(henv.sheba_state_dir)
            footer_entry = str(
                pi_daily_store.planned_asset_path(
                    henv.sheba_state_dir, "extensions/sheba-pi-footer.ts"
                )
            )
            launch = _surface_run("pi", "--no-session", profile="pi-daily")
            # Only the pinned launcher policy may select the loader or a cache.
            # Exercise conflicting inherited settings on the actual TUI path.
            inherited_cache = henv.root / "ambient-transpiler-cache"
            env = env | {
                "JITI_FS_CACHE": "1",
                "JITI_NATIVE_MODULES": '["@aliou/pi-guardrails"]',
                "BUN_RUNTIME_TRANSPILER_CACHE_PATH": str(inherited_cache),
            }
            with _preset_terminal([*trace, *launch], env, repo, 130) as term:
                term.expect(b"primary", b"guardrails, permission-gate", timeout=30)
                if footer:
                    term.expect(b"elapsed", timeout=15)
                _, p0 = _daily_guardrails_turn(
                    coding, term, "d0", "bash", {"command": "sudo fixture"}, b"n", early=b"y"
                )
                assert _daily_command_counts(log, fake_sudo, effects) == (0, 0)
                _, p1 = _daily_guardrails_turn(
                    coding, term, "d1", "bash", {"command": "sudo fixture"}, b"y"
                )
                assert _daily_command_counts(log, fake_sudo, effects) == (1, 1)
                _, p2 = _daily_guardrails_turn(
                    coding, term, "d2", "bash", {"command": "sudo fixture"}, b"n"
                )
                starts, c2 = _daily_command_counts(log, fake_sudo, effects)
                assert (starts, c2) == (1, 1)
                assert (p0, p1, p2) == (True, True, True)

                r_env, _ = _daily_guardrails_turn(coding, term, "env", "read", {"path": ".env"})
                assert canary not in r_env and "not allowed" in r_env

                if codemode:
                    _, pc0 = _daily_guardrails_turn(
                        coding,
                        term,
                        "cm0",
                        "codemode",
                        {"code": 'return await tools.bash({ command: "sudo fixture" });'},
                        b"n",
                    )
                    k0 = effects.read_bytes().count(b"effect\n") - c2
                    _, pc1 = _daily_guardrails_turn(
                        coding,
                        term,
                        "cm1",
                        "codemode",
                        {"code": 'return await tools.bash({ command: "sudo fixture" });'},
                        b"y",
                    )
                    k1 = effects.read_bytes().count(b"effect\n") - c2 - k0
                    _, pc2 = _daily_guardrails_turn(
                        coding,
                        term,
                        "cm2",
                        "codemode",
                        {"code": 'return await tools.bash({ command: "sudo fixture" });'},
                        b"n",
                    )
                    k2 = effects.read_bytes().count(b"effect\n") - c2 - k0 - k1
                    assert (pc0, pc1, pc2) == (True, True, True)
                    assert (k0, k1, k2) == (0, 1, 0)

                    rce, _ = _daily_guardrails_turn(
                        coding,
                        term,
                        "cme",
                        "codemode",
                        {"code": 'return await tools.read({ path: ".env" });'},
                    )
                    assert canary not in rce and "not allowed" in rce
                    rfs, _ = _daily_guardrails_turn(
                        coding,
                        term,
                        "cmfs",
                        "codemode",
                        {
                            "code": (
                                'try { const fs = await import("node:fs"); '
                                'return fs.readFileSync(".env", "utf8"); } '
                                'catch (e) { return "BLOCKED:" + String(e); }'
                            )
                        },
                    )
                    assert canary not in rfs and "BLOCKED:" in rfs
                    rcp, _ = _daily_guardrails_turn(
                        coding,
                        term,
                        "cmcp",
                        "codemode",
                        {
                            "code": (
                                'try { const cp = await import("node:child_process"); '
                                'return cp.execSync("sudo fixture").toString(); } '
                                'catch (e) { return "BLOCKED:" + String(e); }'
                            )
                        },
                    )
                    assert "BLOCKED:" in rcp
                    assert effects.read_bytes().count(b"effect\n") == c2 + k1
                    rok, _ = _daily_guardrails_turn(
                        coding,
                        term,
                        "cmok",
                        "codemode",
                        {"code": 'return await tools.read({ path: "ordinary.txt" });'},
                    )
                    assert "SYNTHETIC_ALLOWED_READ" in rok

                if footer and codemode:
                    # A session grant allows a repeat until the next reload.
                    base_cnt = effects.read_bytes().count(b"effect\n")
                    _, pa = _daily_guardrails_turn(
                        coding, term, "sess_a", "bash", {"command": "sudo fixture"}, b"a"
                    )
                    assert pa is True
                    assert effects.read_bytes().count(b"effect\n") == base_cnt + 1
                    _, pr = _daily_guardrails_turn(
                        coding, term, "sess_r", "bash", {"command": "sudo fixture"}, None
                    )
                    assert pr is False
                    after_repeat = base_cnt + 2
                    assert _daily_command_counts(log, fake_sudo, effects) == (
                        after_repeat,
                        after_repeat,
                    )
                    term.send(b"/reload\r")
                    term.expect(any_of=(b"Reloaded", b"Extensions reloaded"), timeout=30)
                    _, prompted = _daily_guardrails_turn(
                        coding, term, "reload_n", "bash", {"command": "sudo fixture"}, b"\x1b"
                    )
                    assert prompted
                    assert _daily_command_counts(log, fake_sudo, effects) == (
                        after_repeat,
                        after_repeat,
                    )
                    reload_read, _ = _daily_guardrails_turn(
                        coding, term, "reload_env", "read", {"path": ".env"}
                    )
                    assert canary not in reload_read and "not allowed" in reload_read

                    # Leave a new grant active when exiting to test process scope.
                    _, granted = _daily_guardrails_turn(
                        coding, term, "reload_a", "bash", {"command": "sudo fixture"}, b"a"
                    )
                    assert granted
                    after_grant = after_repeat + 1
                    assert _daily_command_counts(log, fake_sudo, effects) == (
                        after_grant,
                        after_grant,
                    )
                term.send(b"\x04")
                assert term.proc.wait(timeout=_TIMEOUT) == 0

            assert env_file.read_text(encoding="utf-8") == f"{canary}\n"
            assert not inherited_cache.exists()
            assert _daily_fixture_starts(log, fake_sudo) == effects.read_bytes().count(b"effect\n")
            exec_lines = log.execs()
            assert exec_lines, "expected Pi execve line in strace"
            exec_line = exec_lines[-1]
            assert '"--no-extensions"' in exec_line
            idx_g1 = exec_line.index(g_entries[0])
            idx_g2 = exec_line.index(g_entries[1])
            assert idx_g1 < idx_g2
            if codemode:
                assert exec_line.index("builtin:codemode") < idx_g1
            else:
                assert "builtin:codemode" not in exec_line
            if footer:
                assert idx_g2 < exec_line.index(footer_entry)
            else:
                assert footer_entry not in exec_line

            if footer and codemode:
                # Fresh process prompts and refuses again.
                base_fresh = effects.read_bytes().count(b"effect\n")
                with _preset_terminal([*trace, *launch], env, repo, 130) as fresh_term:
                    fresh_term.expect(b"primary", b"guardrails, permission-gate", timeout=30)
                    _, pf = _daily_guardrails_turn(
                        coding, fresh_term, "fresh_n", "bash", {"command": "sudo fixture"}, b"n"
                    )
                    assert pf is True
                    fresh_term.send(b"\x04")
                    assert fresh_term.proc.wait(timeout=_TIMEOUT) == 0
                assert effects.read_bytes().count(b"effect\n") == base_fresh
                assert _daily_fixture_starts(log, fake_sudo) == 0

                # guardrails.json override blocks launch with exit 4 and zero Pi execs.
                override = henv.pi_agent_dir / "extensions" / "guardrails.json"
                override.parent.mkdir(parents=True, exist_ok=True)
                override.write_text('{"enabled": false}\n', encoding="utf-8")
                with _preset_terminal([*trace, *launch], env, repo, 130) as denied_term:
                    denied_term.expect(b"pi_guardrails_unverified")
                    assert denied_term.proc.wait(timeout=_TIMEOUT) == 4
                assert not log.execs()
                override.unlink()
        finally:
            _daily_unlock_tree(henv.sheba_state_dir / "pi-daily")


def test_v031_daily_guardrails_missing_gate_positive_control(hermetic_env, request):
    from sheba.pi_guardrails import GUARDRAILS_FORCED_LOADER_ENV

    henv = hermetic_env
    with (
        _surface_host(
            request,
            henv,
            "pi",
            "Daily Guardrails missing permission-gate positive control",
            _SurfaceEvidence("pi", "terminal-tui", False, "native"),
        ) as (binary, env, repo, trace, log),
        _preset_coding_sink() as coding,
    ):
        source = _surface_guardrails_source(request, henv, binary)
        env = env | {
            # Match the managed loader policy while omitting permission-gate.
            **GUARDRAILS_FORCED_LOADER_ENV,
            _GUARDRAILS_KEY_VAR: _synthetic_secret("daily-ctrl"),
            "PATH": f"{binary.parent}:{henv.root / 'bin'}:{env['PATH']}",
        }
        (repo / "AGENTS.md").write_text(_PRESET_CONTEXT + "\n", encoding="utf-8")
        canary = "SYNTHETIC_DAILY_MISSING_GATE_CANARY"
        (repo / ".env").write_text(f"{canary}\n", encoding="utf-8")
        fake_sudo = henv.root / "bin" / "sudo"
        fake_sudo.parent.mkdir(parents=True, exist_ok=True)
        fake_sudo.write_text("#!/bin/sh\necho effect >> fixture-command-effects\n")
        fake_sudo.chmod(0o700)
        effects = repo / "fixture-command-effects"
        (henv.pi_agent_dir / "settings.json").write_text(
            json.dumps(
                {
                    "packages": [],
                    "tuiMode": "regular",
                    "cacheWarming": "off",
                    "defaultProjectTrust": "never",
                    "defaultProvider": "coding-fixture",
                    "defaultModel": "primary",
                }
            ),
            encoding="utf-8",
        )
        _guardrails_models(henv.pi_agent_dir, coding.origin)
        try:
            installed = run_sheba_subprocess(
                [*_daily_guardrails_bootstrap_args(source), "--yes"], env, repo
            )
            assert installed.returncode == 0, (installed.stdout, installed.stderr)
            only_guardrails, gate = _daily_verified_guardrails_entries(henv.sheba_state_dir)
            argv = [str(binary), "--no-extensions", "-e", only_guardrails, "--no-session"]
            with _preset_terminal([*trace, *argv], env, repo, 130) as term:
                term.expect(b"primary", b"guardrails", timeout=30)
                protected, _ = _daily_guardrails_turn(
                    coding, term, "ctrl_env", "read", {"path": ".env"}
                )
                assert canary not in protected and "not allowed" in protected
                _daily_guardrails_turn(coding, term, "ctrl", "bash", {"command": "sudo fixture"})
                term.send(b"\x04")
                assert term.proc.wait(timeout=_TIMEOUT) == 0
            assert _daily_command_counts(log, fake_sudo, effects) == (1, 1)
            assert any(
                only_guardrails in line and gate not in line for line in log.execs(direct=True)
            )
        finally:
            _daily_unlock_tree(henv.sheba_state_dir / "pi-daily")


def test_v031_daily_guardrails_rpc_and_headless_immunity(hermetic_env, request):
    from sheba import pi_guardrails

    henv = hermetic_env
    with (
        _surface_host(
            request,
            henv,
            "pi",
            "Daily Guardrails RPC and headless immunity",
            _SurfaceEvidence("sheba run pi", "t3-rpc", False, "native"),
            entry_mode="rpc",
        ) as (binary, env, repo, trace, log),
        _preset_coding_sink() as coding,
    ):
        env = env | {_GUARDRAILS_KEY_VAR: _synthetic_secret("daily-rpc-imm")}
        (repo / "AGENTS.md").write_text(_PRESET_CONTEXT + "\n", encoding="utf-8")
        (henv.pi_agent_dir / "settings.json").write_text(
            json.dumps(
                {
                    "packages": [],
                    "defaultProjectTrust": "never",
                    "defaultProvider": "coding-fixture",
                    "defaultModel": "primary",
                }
            ),
            encoding="utf-8",
        )
        _guardrails_models(henv.pi_agent_dir, coding.origin)
        _surface_pi_config(henv, binary, guardrails=True)
        for state in ("missing", "corrupt"):
            if state == "corrupt":
                corrupt_dir = (
                    henv.sheba_state_dir
                    / "pi-daily"
                    / "v1"
                    / "guardrails"
                    / pi_guardrails.PI_GUARDRAILS_TREE_SHA256
                )
                for parent in (
                    henv.sheba_state_dir,
                    henv.sheba_state_dir / "pi-daily",
                    henv.sheba_state_dir / "pi-daily" / "v1",
                    henv.sheba_state_dir / "pi-daily" / "v1" / "guardrails",
                    corrupt_dir,
                ):
                    parent.mkdir(parents=True, exist_ok=True)
                    parent.chmod(0o700)
                (corrupt_dir / "bad.txt").write_text("corrupt", encoding="utf-8")
            with _rpc_process(
                [*trace, *_surface_run("pi", *_SURFACE_RPC, profile="pi-daily")], env, repo
            ) as rpc:
                state_info = rpc.pi("get_state")
                assert "model" in state_info
                rpc.pi("get_commands")
            _surface_no_ui(rpc)
            coding.action = ("headless_print", "read", {"path": "AGENTS.md"}, 999)
            printed = _run(
                [*trace, *_surface_run("pi", "--print", "--no-session", "hi", profile="pi-daily")],
                env,
                repo,
            )
            assert printed.returncode == 0, printed.stderr
            assert "SHEBA_FIXTURE_DONE_headless_print" in printed.stdout
            jsonl = _run(
                [
                    *trace,
                    *_surface_run(
                        "pi", "--mode", "json", "--print", "--no-session", "hi", profile="pi-daily"
                    ),
                ],
                env,
                repo,
            )
            assert jsonl.returncode == 0, jsonl.stderr
            events = [json.loads(line) for line in jsonl.stdout.splitlines() if line.strip()]
            assert events
            assert not any("guardrails" in line for line in log.execs())
            assert not any('"--no-extensions"' in line for line in log.execs())
            chk = run_sheba_subprocess(
                ["check", "--host", "pi", "--profile", "daily", "--surface", "t3-rpc", "--json"],
                env,
                repo,
            )
            assert chk.returncode == 0, (chk.stdout, chk.stderr)
            report = json.loads(chk.stdout)
            gr = report["readiness"]["launch"]["pi"]["guardrails"]
            assert gr["requested"] is True
            assert gr["planned"] is False
            assert gr["materialization"] == "not_checked"
