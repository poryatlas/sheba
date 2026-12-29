"""L0/L1 contracts for capability-gated native writes and recovery."""

from __future__ import annotations

import builtins
import errno
import fcntl
import hashlib
import io
import json
import os
import pty
import re
import select
import shutil
import signal
import stat
import struct
import subprocess
import sys
import termios
import time
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass, replace
from dis import get_instructions
from pathlib import Path
from types import FrameType, SimpleNamespace
from unittest.mock import patch

import pytest

import conftest
from conftest import (
    DualAuditResult,
    HermeticEnv,
    _assert_no_canary_opens,
    create_canary_files,
    init_git_repo,
    make_fake_host_binary,
    run_cli_with_dual_audit,
    run_sheba_subprocess,
)
from sheba import _safe_write, safeio, state
from sheba.cli import main
from sheba.config import load_config
from sheba.git_identity import resolve_worktree_identity, write_clone_id
from sheba.hosts import clear_adapters, get_adapter, list_adapters, register_adapter
from sheba.hosts import codex as codex_host
from sheba.hosts import pi as pi_host
from sheba.hosts._pi_catalog import PI_BUILTIN_MODEL_DATA_GENERATED_AT
from sheba.hosts.base import (
    ManagedFieldSpec,
    NativeAuthFieldSpec,
    NativeObservation,
    ResourceRenderInput,
    ResourceRenderOutput,
    ResourceRenderPlan,
)
from sheba.hosts.pi import PiAdapter
from sheba.jsonedit import parse_json_object
from sheba.policy import resolve_effective
from sheba.resources import projections
from sheba.state import json_value_type, load_ledger_readonly
from sheba.types import (
    CapabilityState,
    CloneGrant,
    ConflictOrDeniedError,
    ExitCode,
    FieldBaseline,
    GlobalConfig,
    HostAdapterCapability,
    HostId,
    LedgerTarget,
    LoadedConfig,
    MachineConfig,
    McpEnvBinding,
    McpResource,
    McpTransport,
    ModelBinding,
    PendingIntent,
    PendingNarrowIntent,
    ProfileConfig,
    ProjectConfig,
    ProjectionGeneration,
    ProjectionGenerationState,
    ProjectionIndex,
    ProjectionNamespaceKind,
    ProjectionOutputRecord,
    ProviderRoute,
    ResourceKind,
    RuleResource,
    SkillResource,
    SourceLayer,
    StateIOError,
    TargetPurpose,
    Visibility,
    WorktreeIdentity,
    WriteTargetAdmission,
)

_A = ".pi/settings.json"
_B = ".pi/other.json"
_PROVIDER = "public_default"
_OLD = "fast-v1"
_NEW = "fast-v2"
_VERSION = "0.0.1"
_TXID = "1" * 16
_OTHER_TXID = "2" * 16
_PRIVATE_URL = "https://private.sync-fixture.invalid/v1"
_PUBLIC_URL = "https://public.sync-fixture.invalid/v1"
_AZURE_API = "azure-openai-responses"
_AZURE_ROOT = "https://fixture-res.openai.azure.com"
_AZURE_V1 = f"{_AZURE_ROOT}/openai/v1"
_PI_ENDPOINT_CONFLICT = "affected Pi model registries define conflicting provider endpoints"
_CRED_REFS = ("$CORP_API_KEY", "${CORP_API_KEY}")
_PLAINTEXT_CREDENTIAL = "-".join(("sk", "synthetic", "plaintext", "1234567890"))
_DIFF_LINE = re.compile(r"(?im)^\s*(?:(?:redacted )?diff(?:\s|:)|---\s|\+\+\+\s|@@|[+-]\s)")

_PUBLIC_CONFIG = f"""schema_version = 1

[providers.{_PROVIDER}]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "{_PUBLIC_URL}"
visibility = "public"

[models.{_OLD}]
remote_id = "{_OLD}"
provider = "{_PROVIDER}"
visibility = "public"

[models.{_NEW}]
remote_id = "{_NEW}"
provider = "{_PROVIDER}"
visibility = "public"
"""

_MACHINE_CONFIG = f"""schema_version = 1

[providers.corp]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "CORP_API_KEY"
base_url = "{_PRIVATE_URL}"
visibility = "granted-projects"

[models.corp-fast]
remote_id = "corp-fast"
provider = "corp"
visibility = "public"

[models.private-fast]
remote_id = "private-fast"
provider = "{_PROVIDER}"
visibility = "granted-projects"
"""


class _TestPiAdapter(PiAdapter):
    """Supply synthetic admission and window evidence through the host registry."""

    def __init__(self) -> None:
        self.active_target = _A
        self.purpose = TargetPurpose.SHARED_HOST_CONFIG
        self.window_available = True
        self.window_requests: list[str] = []
        self.invalid_pointer: str | None = None

    def capability(self) -> HostAdapterCapability:
        targets = {
            _A: WriteTargetAdmission(
                _A, self.purpose, CapabilityState.PASSED, CapabilityState.PASSED
            )
        }
        if self.active_target == _B:
            targets[_B] = WriteTargetAdmission(
                _B, TargetPurpose.SHARED_HOST_CONFIG, CapabilityState.PASSED
            )
        return replace(super().capability(), pinned_version=_VERSION, write_targets=targets)

    def managed_fields(self, target_relpath: str) -> tuple[ManagedFieldSpec, ...]:
        if target_relpath not in self.capability().write_targets:
            return ()
        provider, model = super().managed_fields(_A)
        if self.invalid_pointer is not None:
            model = replace(model, pointer=self.invalid_pointer)
        return provider, model

    def native_auth_fields(self, target_relpath: str) -> tuple[NativeAuthFieldSpec, ...]:
        if target_relpath in self.capability().write_targets:
            return (NativeAuthFieldSpec(target_relpath, "/apiKey"),)
        return ()

    def observe_readonly(
        self,
        cwd: str,
        env: dict[str, str],
        loaded_config: LoadedConfig | None,
        *,
        authorized_instance: object | None = None,
    ) -> NativeObservation:
        observed = replace(
            super().observe_readonly(
                cwd, env, loaded_config, authorized_instance=authorized_instance
            ),
            host_binary_status="available",
            host_binary_version=_VERSION,
        )
        if self.active_target == _A:
            return observed

        # The CLI has no --target option. Identify B in the fixture's observation
        # while keeping both paths in the same host/version capability map.
        target = Path(cwd) / self.active_target
        data = json.loads(target.read_bytes())
        dev, ino = _identity(target.stat())
        return replace(
            observed,
            provider=data.get("defaultProvider"),
            model=data.get("defaultModel"),
            source=self.active_target,
            observed_managed_fields={
                pointer: data[pointer[1:]]
                for pointer in ("/defaultProvider", "/defaultModel")
                if pointer[1:] in data
            },
            observed_target_relpath=self.active_target,
            observed_target_dev=dev,
            observed_target_ino=ino,
        )

    def verify_write_window(self, cwd: str, target_relpath: str, env: dict[str, str]) -> bool:
        self.window_requests.append(target_relpath)
        return self.window_available


def _identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json_bytes(value: object) -> bytes:
    return (json.dumps(value, indent=2) + "\n").encode()


def _settings(model: str | None = _OLD, provider: str = _PROVIDER) -> dict[str, object]:
    fields: dict[str, object] = {"defaultProvider": provider}
    if model is not None:
        fields["defaultModel"] = model
    return fields


def _baselines(fields: dict[str, object]) -> dict[str, FieldBaseline]:
    result = {}
    for key, value in fields.items():
        pointer = f"/{key}"
        normalized = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        result[pointer] = FieldBaseline(
            pointer, json_value_type(value), _sha256(normalized.encode())
        )
    return result


def _fingerprint(path: Path) -> tuple[object, ...] | None:
    """Compare physical identity, writes and bytes while ignoring read-side atime."""
    try:
        info = path.stat()
    except FileNotFoundError:
        return None
    digest = _sha256(path.read_bytes()) if stat.S_ISREG(info.st_mode) else None
    return (*_identity(info), info.st_mode, info.st_mtime_ns, info.st_ctime_ns, digest)


def _replace_inode(path: Path, data: bytes) -> None:
    sibling = path.with_name(f"{path.name}.external")
    sibling.write_bytes(data)
    sibling.chmod(stat.S_IMODE(path.stat().st_mode))
    old_identity = _identity(path.stat())
    sibling.replace(path)
    assert _identity(path.stat()) != old_identity


@dataclass
class _Workspace:
    env: HermeticEnv
    repo: Path
    adapter: _TestPiAdapter

    @property
    def project(self) -> Path:
        return self.repo / "sheba.toml"

    @property
    def target(self) -> Path:
        return self.repo / self.adapter.active_target

    @property
    def ledger(self) -> Path:
        return self.env.sheba_state_dir / "v1" / "ledger.json"

    @property
    def lock(self) -> Path:
        return self.env.sheba_state_dir / "state.lock"

    def select(self, model: str | None) -> None:
        selection = f'default_model = "{model}"\n' if model is not None else ""
        self.project.write_text("schema_version = 1\n" + selection, encoding="utf-8")

    def grant(self) -> None:
        result = run_sheba_subprocess(["grant"], self.env.env, cwd=self.repo)
        _assert_exit(result, 0)

    def entry(self, fields: dict[str, object], relative_path: str | None = None) -> LedgerTarget:
        relative_path = relative_path or self.adapter.active_target
        path = self.repo / relative_path
        git_dir = str(self.repo / ".git")
        encoded = json.dumps([str(self.repo), git_dir, relative_path], separators=(",", ":"))
        dev, ino = _identity(path.stat()) if path.exists() else (None, None)
        return LedgerTarget(
            _sha256(encoded.encode()),
            str(self.repo),
            git_dir,
            relative_path,
            dev,
            ino,
            _baselines(fields),
        )

    def save(self, *entries: LedgerTarget) -> None:
        self.env.sheba_state_dir.mkdir(mode=0o700, exist_ok=True)
        self.ledger.parent.mkdir(mode=0o700, exist_ok=True)
        data = {"schema_version": 1, "targets": {e.target_key: asdict(e) for e in entries}}
        self.ledger.write_bytes(_json_bytes(data))
        self.ledger.chmod(0o600)

    def read(self) -> dict[str, LedgerTarget]:
        entries = load_ledger_readonly(self.env.sheba_state_dir)
        assert entries is not None
        return entries

    def seed_owned(self) -> LedgerTarget:
        self.target.write_bytes(_json_bytes(_settings()))
        entry = self.entry(_settings())
        self.save(entry)
        return entry

    def sibling_entry(self) -> LedgerTarget:
        (self.repo / _B).write_bytes(_json_bytes(_settings()))
        return self.entry(_settings(), _B)

    def snapshot(self, *extra_roots: Path) -> dict[Path, tuple[object, ...] | None]:
        paths = [
            self.ledger,
            self.project,
            self.env.sheba_global_dir / "config.toml",
            self.env.sheba_config_dir / "host.toml",
            self.repo / ".git" / "sheba-clone-id",
        ]
        for root in (self.target.parent, *extra_roots):
            paths.extend((root, *root.rglob("*")))
        return {path: _fingerprint(path) for path in paths}


@pytest.fixture
def work(hermetic_env: HermeticEnv) -> Iterator[_Workspace]:
    henv = hermetic_env
    tools = henv.root / "tools"
    tools.mkdir()
    git = shutil.which("git")
    assert git is not None, "Git is required to build isolated worktree fixtures"
    (tools / "git").symlink_to(Path(git).resolve())
    keys = (
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "PI_CODING_AGENT_DIR",
        "CODEX_HOME",
        "LC_ALL",
        "PYTHONWARNINGS",
    )
    henv.env = {key: henv.env[key] for key in keys if key in henv.env}
    henv.env.update(
        PATH=str(tools),
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        PYTHONDONTWRITEBYTECODE="1",
        PYTHONNOUSERSITE="1",
        CORP_API_KEY="-".join(("sk", "synthetic", "reference", "1234567890")),
    )
    with patch.dict(os.environ, henv.env, clear=True):
        repo = init_git_repo(henv.root / "repo").resolve()
    (repo / ".pi").mkdir()
    henv.write_global_config(_PUBLIC_CONFIG)
    henv.write_host_toml(_MACHINE_CONFIG)
    work = _Workspace(henv, repo, _TestPiAdapter())
    work.select(_NEW)
    yield work
    assert not list(repo.rglob("*.bak.*")), "native files acquired backup litter"
    assert not list(henv.sheba_state_dir.rglob("*.bak.*")), "state acquired backup litter"


type CLI = Callable[..., subprocess.CompletedProcess[str]]


@pytest.fixture
def cli(work: _Workspace, capsys: pytest.CaptureFixture[str]) -> Iterator[CLI]:
    adapters = list_adapters()
    register_adapter(work.adapter)

    def run(
        *args: str, host: str | None = "pi", cwd: Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        host_args = ("--host", host) if host is not None else ()
        argv = [*args, *host_args, "--cwd", str(cwd if cwd is not None else work.repo)]
        with (
            patch.dict(os.environ, work.env.env, clear=True),
            patch.object(sys, "stdin", io.StringIO()),
            patch.object(os, "isatty", return_value=False),
        ):
            code = main(argv)
        captured = capsys.readouterr()
        return subprocess.CompletedProcess(argv, code, captured.out, captured.err)

    try:
        yield run
    finally:
        clear_adapters()
        for adapter in adapters.values():
            register_adapter(adapter)


@pytest.fixture
def pinned_pi_binary(work: _Workspace) -> Path:
    version = PiAdapter().capability().pinned_version
    assert version is not None
    package = work.env.root / "pi-package"
    executable = make_fake_host_binary(package, "cli.js", version_text=f"pi {version}")
    (package / "package.json").write_bytes(
        _json_bytes(
            {
                "name": "@earendil-works/pi-coding-agent",
                "version": version,
                "bin": {"pi": "./cli.js"},
            }
        )
    )
    (work.env.root / "tools" / "pi").symlink_to(executable)
    return executable


@pytest.fixture
def production_pi_cli(cli: CLI, pinned_pi_binary: Path) -> CLI:
    register_adapter(PiAdapter())
    return cli


@pytest.fixture
def pinned_codex_target(work: _Workspace) -> Path:
    target = work.env.codex_home / "config.toml"
    capability = get_adapter("codex").capability()
    assert capability.pinned_version is not None
    assert not capability.write_targets[target.name].admitted
    # Match the pin so admission, independently of version, controls the preview.
    binary = make_fake_host_binary(
        work.env.root / "codex-package",
        "codex.js",
        version_text=f"codex-cli {capability.pinned_version}",
    )
    (binary.parent / "package.json").write_bytes(
        _json_bytes(
            {
                "name": "@openai/codex",
                "version": capability.pinned_version,
                "bin": {"codex": binary.name},
            }
        )
    )
    (work.env.root / "tools" / "codex").symlink_to(binary)
    return target


def _output(result: subprocess.CompletedProcess[str] | DualAuditResult) -> str:
    return result.stdout + "\n" + result.stderr


def _assert_exit(result: subprocess.CompletedProcess[str] | DualAuditResult, code: int) -> None:
    assert result.returncode == code


def _assert_no_echo(output: str, *values: str) -> None:
    assert not any(value in output for value in values), "output disclosed fixture data"


def _assert_committed(work: _Workspace, fields: dict[str, object]) -> None:
    actual = work.read()[work.entry({}).target_key]
    assert actual.fields == _baselines(fields)
    assert (actual.target_dev, actual.target_ino) == _identity(work.target.stat())
    assert actual.pending is None
    assert stat.S_IMODE(work.ledger.stat().st_mode) == 0o600
    assert not list(work.target.parent.glob(".sheba-tmp-*"))


def _select_private(work: _Workspace, model: str = "corp-fast") -> None:
    work.grant()
    work.select(model)
    config = load_config(work.repo, work.env.env)
    resolved = resolve_effective(config, effective_cwd=str(work.repo), env=work.env.env, host="pi")
    assert resolved.grant is not None
    assert resolved.model is not None and resolved.provider is not None
    assert Visibility.GRANTED_PROJECTS in (resolved.model.visibility, resolved.provider.visibility)


@pytest.mark.parametrize("target", [_A, _B], ids=["admitted-A", "unadmitted-B"])
@pytest.mark.parametrize("command", ["claim", "sync"])
@pytest.mark.parametrize(
    "credential",
    [
        pytest.param(_PLAINTEXT_CREDENTIAL, id="plaintext"),
        pytest.param(f"{_CRED_REFS[1]}:suffix", id="partial-ref"),
        pytest.param(None, id="json-null"),
    ],
)
def test_credential_guard_precedes_diff_and_ledger(
    work: _Workspace, cli: CLI, target: str, command: str, credential: str | None
) -> None:
    work.adapter.active_target = target
    work.target.write_bytes(_json_bytes({**_settings(), "apiKey": credential}))
    if command == "sync":
        work.save(work.entry(_settings()))
    before = work.snapshot()

    result = cli(command, *(("--yes",) if command == "sync" else ()))

    output = _output(result)
    if credential is not None:
        _assert_no_echo(output, credential)
    _assert_exit(result, 4)
    assert not _DIFF_LINE.search(output), "credential failure emitted a diff"
    assert re.search(r"credential|api.?key|auth\b|plaintext|reference", output, re.I)
    assert not work.adapter.window_requests
    assert work.snapshot() == before


@pytest.mark.parametrize("command", ["claim", "sync"])
def test_credential_shaped_repo_rejected_before_state_lock(
    work: _Workspace, cli: CLI, command: str
) -> None:
    credential = "-".join(("sk", "live", "synthetic00001"))
    safe_repo = work.repo
    work.repo = safe_repo.rename(safe_repo.with_name(f"repo-{credential}"))
    # Sync can create both desired fields in an existing, unowned settings file.
    fields = {"theme": "dark"} if command == "sync" else _settings()
    work.target.write_bytes(_json_bytes(fields))
    options = ("--yes",) if command == "sync" else ()
    before = work.snapshot(work.env.xdg_state)

    with patch.object(state, "acquire_state_lock", wraps=state.acquire_state_lock) as acquire_lock:
        denied = cli(command, "--json", *options)

    _assert_no_echo(_output(denied), credential)
    _assert_exit(denied, 2)
    assert json.loads(denied.stderr)["error"]["code"] == "invalid_persisted_path"
    assert not denied.stdout
    acquire_lock.assert_not_called()
    assert not work.lock.exists() and not work.ledger.exists()
    assert work.snapshot(work.env.xdg_state) == before

    work.repo = work.repo.rename(safe_repo)
    allowed = cli(command, "--json", *options)
    _assert_exit(allowed, 0)
    assert json.loads(allowed.stdout)["status"] == ("committed" if command == "sync" else "claimed")


@pytest.mark.parametrize("command", ["claim", "sync"])
@pytest.mark.parametrize("path_field", ["worktree_root", "git_dir"])
def test_retained_credential_shaped_ledger_path_blocks_write(
    work: _Workspace, cli: CLI, command: str, path_field: str
) -> None:
    credential = _PLAINTEXT_CREDENTIAL
    sibling_root = work.repo.with_name("sibling")
    git_dir = sibling_root / ".git"
    if path_field == "worktree_root":
        sibling_root = sibling_root.with_name(credential)
    else:
        git_dir = git_dir / "worktrees" / credential
    sibling = LedgerTarget(
        state.compute_target_key(str(sibling_root), str(git_dir), _A),
        str(sibling_root),
        str(git_dir),
        _A,
        None,
        None,
        _baselines(_settings()),
    )
    work.save(sibling)
    fields = {"theme": "dark"} if command == "sync" else _settings()
    work.target.write_bytes(_json_bytes(fields))
    before = work.snapshot(work.env.xdg_state)
    options = ("--yes",) if command == "sync" else ()

    with patch.object(state, "acquire_state_lock", wraps=state.acquire_state_lock) as acquire_lock:
        denied = cli(command, "--json", *options)

    _assert_no_echo(_output(denied), credential)
    _assert_exit(denied, 2)
    assert json.loads(denied.stderr)["error"]["code"] == "invalid_persisted_path"
    assert not denied.stdout
    acquire_lock.assert_not_called()
    assert not work.lock.exists()
    assert work.snapshot(work.env.xdg_state) == before


@pytest.mark.parametrize("command", ["claim", "sync"])
@pytest.mark.parametrize("field_map", ["fields", "pending"])
@pytest.mark.parametrize("escaped", [False, True], ids=["literal", "escaped"])
def test_retained_credential_shaped_ledger_pointer_blocks_write(
    work: _Workspace, cli: CLI, command: str, field_map: str, escaped: bool
) -> None:
    credential = "-".join(("sk", "live", "1234567890abcdef1234"))
    # The escaped token exposes the credential component only after decoding ~1.
    pointer = f"/scope~1{credential}" if escaped else f"/{credential}"
    sibling = _stage(work.repo / _B, work.sibling_entry())
    credential_field = {pointer: replace(sibling.fields["/defaultModel"], pointer=pointer)}
    if field_map == "fields":
        tainted = replace(sibling, fields=sibling.fields | credential_field)
    else:
        pending = _intent(sibling)
        tainted = replace(
            sibling, pending=replace(pending, next_fields=pending.next_fields | credential_field)
        )
    work.save(tainted)
    fields = {"theme": "dark"} if command == "sync" else _settings()
    work.target.write_bytes(_json_bytes(fields))
    before = work.snapshot(work.env.xdg_state)
    options = ("--yes",) if command == "sync" else ()

    denied = cli(command, "--json", *options)

    _assert_no_echo(_output(denied), credential, pointer)
    _assert_exit(denied, 2)
    assert json.loads(denied.stderr)["error"]["code"] == "invalid_persisted_path"
    assert not denied.stdout
    assert work.snapshot(work.env.xdg_state) == before

    # The same sibling can be retained with its SHA-256 digests in both field maps.
    work.save(sibling)
    allowed = cli(command, "--json", *options)

    _assert_exit(allowed, 0)
    assert json.loads(allowed.stdout)["status"] == ("committed" if command == "sync" else "claimed")
    assert work.read()[sibling.target_key] == sibling


def test_claim_allows_transient_credential_shaped_registry_path(work: _Workspace, cli: CLI) -> None:
    credential = _PLAINTEXT_CREDENTIAL
    agent_dir = work.env.pi_agent_dir / credential
    _models_file(agent_dir, _PUBLIC_URL)
    work.env.env["PI_CODING_AGENT_DIR"] = str(agent_dir)
    fields = _settings()
    work.target.write_bytes(_json_bytes(fields))
    work.save()

    result = cli("claim", "--json")

    _assert_no_echo(_output(result), credential)
    _assert_exit(result, 0)
    assert json.loads(result.stdout)["status"] == "claimed"
    _assert_no_echo(work.ledger.read_text(encoding="utf-8"), credential)
    _assert_committed(work, fields)


@pytest.mark.parametrize("command", ["claim", "sync"])
def test_native_auth_refusal_precedes_missing_model_binding(
    work: _Workspace, cli: CLI, command: str
) -> None:
    work.select("missing-model")
    credential = _PLAINTEXT_CREDENTIAL
    work.target.write_bytes(_json_bytes({**_settings(), "apiKey": credential}))
    before = work.snapshot()
    state_before = _fingerprint(work.env.xdg_state)
    options = ("--yes",) if command == "sync" else ()

    result = cli(command, "--json", *options)

    _assert_exit(result, 4)
    assert json.loads(result.stderr)["error"]["code"] == "plaintext_native_auth"
    assert not result.stdout
    output = _output(result)
    assert not _DIFF_LINE.search(output)
    _assert_no_echo(output, credential)
    assert not work.lock.exists()
    assert _fingerprint(work.env.xdg_state) == state_before
    assert not work.adapter.window_requests
    assert work.snapshot() == before


@pytest.mark.parametrize("reference", _CRED_REFS, ids=["plain-ref", "braced-ref"])
def test_full_credential_references_allow_admitted_claim_and_sync(
    work: _Workspace, cli: CLI, reference: str
) -> None:
    work.target.write_bytes(_json_bytes({**_settings(), "apiKey": reference}))
    before = _fingerprint(work.target)

    _assert_exit(cli("claim"), 0)
    assert _fingerprint(work.target) == before
    _assert_committed(work, _settings())

    _assert_exit(cli("sync", "--yes"), 0)
    assert json.loads(work.target.read_bytes()) == {**_settings(_NEW), "apiKey": reference}
    _assert_committed(work, _settings(_NEW))


@pytest.mark.parametrize("private", [False, True], ids=["public-desired", "private-desired"])
def test_admitting_a_keeps_b_preview_only(work: _Workspace, cli: CLI, private: bool) -> None:
    work.seed_owned()
    _assert_exit(cli("sync", "--yes"), 0)
    if private:
        _select_private(work)
        # A is already at the selected value. B is the only planned write.
        fields = _settings("corp-fast", "corp")
        work.target.write_bytes(_json_bytes(fields))
        work.save(work.entry(fields))
    admitted_a = work.read()[work.entry({}).target_key]
    work.adapter.active_target = _B
    evidence = work.adapter.capability().write_targets
    assert evidence[_A].admitted and not evidence[_B].admitted
    unknown = "unmanaged native value should be redacted"
    work.target.write_bytes(
        _json_bytes({**_settings(), "apiKey": _CRED_REFS[private], "unknown": unknown})
    )
    work.save(admitted_a, work.entry(_settings()))
    before = work.snapshot()
    work.adapter.window_requests.clear()

    result = cli("sync", "--yes")

    output = _output(result)
    _assert_no_echo(output, unknown, _PRIVATE_URL.removesuffix("/v1"), work.env.env["CORP_API_KEY"])
    _assert_exit(result, 4)
    assert _DIFF_LINE.search(output) or "diff" in output.lower()
    assert re.search(r"default(?:Model|Provider)", output, re.I)
    assert re.search(r"\b(?:native|manual(?:ly)?|pi)\b", output, re.I)
    assert re.search(r"\b(?:edit|command|settings)\b", output, re.I)
    if private:
        assert re.search(r"private|granted-projects", output, re.I)
        assert re.search(r"shared|git", output, re.I)
        assert re.search(
            r"forbid|denied|cannot|disallow|must not|not allowed|blocked", output, re.I
        )
    assert _B not in work.adapter.window_requests
    assert work.snapshot() == before


@pytest.mark.parametrize("private", [False, True], ids=["public", "granted-projects"])
@pytest.mark.parametrize(
    ("credential", "auth_leaf"),
    [
        pytest.param(
            _PLAINTEXT_CREDENTIAL, "[model_providers.corp]\napi_key", id="plaintext-provider"
        ),
        pytest.param(
            _PLAINTEXT_CREDENTIAL,
            "[mcp_servers.fixture.http_headers]\nAuthorization",
            id="plaintext-header",
        ),
        pytest.param(_CRED_REFS[0], "[model_providers.corp]\napi_key", id="plain-ref"),
        pytest.param(
            _CRED_REFS[1], "[mcp_servers.fixture.http_headers]\nAuthorization", id="braced-ref"
        ),
        pytest.param(None, "", id="no-auth-leaf"),
    ],
)
def test_unadmitted_codex_sync_checks_auth_before_redacted_preview(
    work: _Workspace,
    cli: CLI,
    pinned_codex_target: Path,
    private: bool,
    credential: str | None,
    auth_leaf: str,
) -> None:
    if private:
        work.grant()
        work.select("corp-fast")
        work.lock.unlink(missing_ok=True)  # Start the operation without the setup lock file.
    config = 'model_provider = "native-provider"\nmodel = "native-model"\n'
    if credential is not None:
        config += f"\n{auth_leaf} = {json.dumps(credential)}\n"
    pinned_codex_target.write_text(config, encoding="utf-8")
    before = work.snapshot(work.env.xdg_state, work.env.codex_home)

    result = cli("sync", "--yes", host="codex")

    _assert_exit(result, 4)
    output = _output(result)
    _assert_no_echo(
        output,
        _PLAINTEXT_CREDENTIAL,
        *_CRED_REFS,
        work.env.env["CORP_API_KEY"],
        "native-provider",
        "native-model",
        _PROVIDER,
        _NEW,
        "corp-fast",
    )
    if credential == _PLAINTEXT_CREDENTIAL:
        assert "plaintext credential" in result.stderr
        assert not result.stdout
        assert not _DIFF_LINE.search(output)
    else:
        assert "Redacted diff" in result.stdout
        for pointer in ("/model_provider", "/model"):
            assert re.search(rf"(?m)^{pointer} \([^)]+\): <redacted> -> <redacted>$", output)
        assert "native command" in output
        if private:
            assert "Shared and Git-tracked native files forbid writes of granted-projects" in output
        else:
            assert "edit its settings manually" in output
    assert not work.lock.exists()
    assert work.snapshot(work.env.xdg_state, work.env.codex_home) == before


@pytest.mark.parametrize(
    ("table", "credential", "preview"),
    [
        pytest.param("mcp_servers.demo.env", "", False, id="empty"),
        pytest.param("mcp_servers.demo.env", "synthetic-plaintext", False, id="plaintext"),
        pytest.param("mcp_servers.demo.env", "$DEMO_API_KEY", True, id="plain-ref"),
        pytest.param("mcp_servers.demo.env", "${DEMO_API_KEY}", True, id="braced-ref"),
        pytest.param("profiles.demo.mcp_servers.demo.env", "", False, id="profile-empty"),
    ],
)
def test_codex_sync_guards_declared_mcp_env_before_preview(
    work: _Workspace,
    cli: CLI,
    pinned_codex_target: Path,
    table: str,
    credential: str,
    preview: bool,
) -> None:
    work.env.write_host_toml(_MACHINE_CONFIG + '\n[mcp_env.demo]\nenv_var = "DEMO_API_KEY"\n')
    pinned_codex_target.write_text(
        'model_provider = "native-provider"\nmodel = "native-model"\n'
        f"\n[{table}]\nDEMO_API_KEY = {json.dumps(credential)}\n",
        encoding="utf-8",
    )
    before = work.snapshot(work.env.xdg_state, work.env.codex_home)

    result = cli("sync", "--json", host="codex")

    _assert_exit(result, 4)
    output = _output(result)
    _assert_no_echo(output, "native-provider", "native-model")
    if credential:
        _assert_no_echo(output, credential)
    if preview:
        assert not result.stderr
        report = json.loads(result.stdout)
        assert report["status"] == "preview"
        assert report["diff_lines"][0] == "Redacted diff"
    else:
        assert not result.stdout
        report = json.loads(result.stderr)
        assert report["error"]["code"] == "plaintext_native_auth"
        assert not report.get("diff_lines")
        assert "Redacted diff" not in output
        assert not _DIFF_LINE.search(output)
    assert not work.lock.exists()
    assert work.snapshot(work.env.xdg_state, work.env.codex_home) == before


@pytest.mark.parametrize("command", ["claim", "sync"])
@pytest.mark.parametrize("private", [False, True], ids=["default-root", "ungranted-instance"])
@pytest.mark.parametrize(
    "host_args", [(), ("--host", "codex")], ids=["implicit-host", "explicit-host"]
)
@pytest.mark.parametrize(
    "missing_provider", [False, True], ids=["undeclared-model", "missing-provider"]
)
def test_codex_native_auth_preflight_with_missing_model_binding(
    work: _Workspace,
    pinned_codex_target: Path,
    command: str,
    private: bool,
    host_args: tuple[str, ...],
    missing_provider: bool,
) -> None:
    henv = work.env
    work.select("missing-model")
    with work.project.open("a", encoding="utf-8") as project:
        project.write('default_host = "codex"\n')
    host_config = _MACHINE_CONFIG + '\n[mcp_env.demo]\nenv_var = "DEMO_API_KEY"\n'
    if missing_provider:
        host_config += '\n[models.missing-model]\nremote_id = "native-model"\n'
    native_config = '[mcp_servers.demo.env]\nDEMO_API_KEY = ""\n'
    pinned_codex_target.write_text(native_config, encoding="utf-8")
    private_root = henv.root / "private-codex"
    if private:
        private_root.mkdir(mode=0o700)
        (private_root / pinned_codex_target.name).write_text(native_config, encoding="utf-8")
        host_config += f"""
[hosts.codex.instances.private]
root_dir = {json.dumps(str(private_root))}
visibility = "granted-projects"

[profiles.private]
host = "codex"
instance_id = "private"
"""
        with work.project.open("a", encoding="utf-8") as project:
            project.write('\n[hosts.codex]\nprofile = "private"\n')
    host_toml = henv.write_host_toml(host_config)
    before = work.snapshot(henv.xdg_state, henv.codex_home, private_root)
    argv = [command, *host_args, "--cwd", str(work.repo), "--json"]
    if command == "sync":
        argv.append("--yes")

    result = run_cli_with_dual_audit(argv, henv.env, cwd=work.repo, log_dir=henv.root)

    assert result.returncode == (3 if private else 4), _output(result)
    report = json.loads(result.stderr)
    assert not result.stdout
    assert not report.get("diff_lines")
    assert not _DIFF_LINE.search(_output(result))
    assert not henv.sheba_state_dir.exists()
    assert work.snapshot(henv.xdg_state, henv.codex_home, private_root) == before
    assert any(event.resolved_path == str(host_toml) for event in result.audit_events)
    if private:
        expected_error = (
            "model requires a provider binding" if missing_provider else "missing model binding"
        )
        assert report["error"]["message"] == expected_error
        private_opens = [
            event.path
            for event in (*result.audit_events, *result.strace_events)
            if event.resolved_path is not None
            and Path(event.resolved_path).is_relative_to(private_root)
        ]
        assert not private_opens
    else:
        assert report["error"]["code"] == "plaintext_native_auth"
        assert any(event.resolved_path == str(pinned_codex_target) for event in result.audit_events)


@pytest.mark.parametrize("host", ["pi", "codex"])
def test_sync_read_error_precedes_missing_model_binding(
    work: _Workspace,
    production_pi_cli: CLI,
    pinned_codex_target: Path,
    monkeypatch: pytest.MonkeyPatch,
    host: str,
) -> None:
    work.select("absent")
    monkeypatch.setattr(codex_host, "_SYSTEM_POLICY_DIR", str(work.env.root / "system-codex"))
    target = work.target if host == "pi" else pinned_codex_target
    target.write_bytes(b"{}\n" if host == "pi" else b"")
    roots = (work.env.xdg_state, work.env.codex_home)
    before = work.snapshot(*roots)
    args = ("sync", "--yes", "--json")

    control = production_pi_cli(*args, host=host)

    assert control.returncode == ExitCode.MISSING_BINDING, control
    assert not control.stdout
    assert json.loads(control.stderr)["error"]["message"] == "missing model binding"
    assert work.snapshot(*roots) == before

    read = os.read
    target_info = target.stat()
    failures = 0

    def read_with_fault(fd: int, size: int) -> bytes:
        nonlocal failures
        if os.path.samestat(os.fstat(fd), target_info):
            failures += 1
            raise OSError(errno.EIO, "injected native target read failure")
        return read(fd, size)

    with monkeypatch.context() as fault:
        fault.setattr(os, "read", read_with_fault)
        failed = production_pi_cli(*args, host=host)

    assert failures == 1
    assert failed.returncode == ExitCode.IO_OR_CORRUPT_STATE, failed
    assert not failed.stdout
    assert json.loads(failed.stderr)["error"]["code"] == "unsafe_path"
    assert work.snapshot(*roots) == before

    if host == "codex":
        target.write_text(
            f'experimental_bearer_token = "{_PLAINTEXT_CREDENTIAL}"\n', encoding="utf-8"
        )
        before = work.snapshot(*roots)

        denied = production_pi_cli(*args, host=host)

        assert denied.returncode == ExitCode.CONFLICT_OR_DENIED, denied
        assert not denied.stdout
        assert json.loads(denied.stderr)["error"]["code"] == "plaintext_native_auth"
        _assert_no_echo(denied.stderr, _PLAINTEXT_CREDENTIAL)
        assert work.snapshot(*roots) == before


@pytest.fixture
def codex_sync_subdir(work: _Workspace, pinned_codex_target: Path) -> Path:
    sub = work.repo / "sub"
    target = sub / "local" / pinned_codex_target.name
    target.parent.mkdir(parents=True)
    (work.repo / "local").mkdir()
    target.write_text('model = "gpt-5.4"\nmodel_provider = "openai"\n', encoding="utf-8")
    return sub


def test_codex_sync_from_subdirectory_with_relative_home(
    work: _Workspace, codex_sync_subdir: Path
) -> None:
    work.env.write_global_config(
        _PUBLIC_CONFIG
        + """
[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://api.openai.com/v1"
visibility = "public"

[models.demo]
remote_id = "gpt-5.4"
provider = "openai"
visibility = "public"
"""
    )
    work.select("demo")
    sub = codex_sync_subdir
    roots = (sub / "local", work.repo / "local", work.env.xdg_state)
    before = work.snapshot(*roots)
    args = ["sync", "--host", "codex", "--yes", "--json"]
    diffs = []
    for home in ("local", str(sub / "local")):
        result = run_sheba_subprocess(
            args, work.env.env | {"CODEX_HOME": home}, cwd=sub, stdin_text=""
        )

        _assert_exit(result, ExitCode.CONFLICT_OR_DENIED)
        report = json.loads(result.stdout)
        assert report["status"] == "preview"
        diffs.append(report["diff_lines"])
        assert work.snapshot(*roots) == before

    relative, absolute = diffs
    assert relative == absolute
    assert relative[0] == "Redacted diff"
    assert set(relative[1:]) == {
        "/model (needs_claim_matched): <redacted> -> <redacted>",
        "/model_provider (needs_claim_matched): <redacted> -> <redacted>",
    }


def test_codex_sync_from_subdirectory_checks_relative_home_auth_before_missing_binding(
    work: _Workspace, codex_sync_subdir: Path
) -> None:
    work.select("missing-model")
    sub = codex_sync_subdir
    env = work.env.env | {"CODEX_HOME": "local"}
    args = ["sync", "--host", "codex", "--yes", "--json"]

    missing = run_sheba_subprocess(args, env, cwd=sub, stdin_text="")
    _assert_exit(missing, ExitCode.MISSING_BINDING)
    assert json.loads(missing.stderr)["error"]["message"] == "missing model binding"

    with (sub / "local" / "config.toml").open("a", encoding="utf-8") as config:
        config.write(f'api_key = "{_PLAINTEXT_CREDENTIAL}"\n')
    roots = (sub / "local", work.repo / "local", work.env.xdg_state)
    before = work.snapshot(*roots)

    denied = run_sheba_subprocess(args, env, cwd=sub, stdin_text="")

    _assert_exit(denied, ExitCode.CONFLICT_OR_DENIED)
    assert json.loads(denied.stderr)["error"]["code"] == "plaintext_native_auth"
    assert not denied.stdout
    _assert_no_echo(denied.stderr, _PLAINTEXT_CREDENTIAL)
    assert work.snapshot(*roots) == before


@pytest.mark.parametrize(
    ("headers", "plaintext"),
    [
        pytest.param('{\n  Authorization = "$FIXTURE_KEY",\n}', False, id="approved-reference"),
        pytest.param(
            rf'{{ "\x41uthorization" = "\x73{_PLAINTEXT_CREDENTIAL[1:]}" }}',
            True,
            id="hex-escaped-plaintext",
        ),
        pytest.param(
            f'{{\n  Authorization = "{_PLAINTEXT_CREDENTIAL}",\n}}',
            True,
            id="multiline-inline-plaintext",
        ),
    ],
)
def test_codex_toml11_sync_checks_auth_before_redacted_preview(
    work: _Workspace, cli: CLI, pinned_codex_target: Path, headers: str, plaintext: bool
) -> None:
    pinned_codex_target.write_text(
        '\ufeffmodel_provider = "native-provider"\n'
        'model = "native-model-\\x34"\n'
        '\n[mcp_servers.fixture]\nurl = "https://mcp.example.invalid"\n'
        f"http_headers = {headers}\n",
        encoding="utf-8",
    )
    before = work.snapshot(work.env.xdg_state, work.env.codex_home)

    result = cli("sync", "--yes", "--json", host="codex")

    _assert_exit(result, 4)
    output = _output(result)
    _assert_no_echo(
        output,
        "$FIXTURE_KEY",
        _PLAINTEXT_CREDENTIAL[1:],
        "native-provider",
        "native-model",
        _PROVIDER,
        _NEW,
    )
    if plaintext:
        assert json.loads(result.stderr)["error"]["code"] == "plaintext_native_auth"
        assert not result.stdout
        assert not _DIFF_LINE.search(output)
    else:
        assert not result.stderr
        report = json.loads(result.stdout)
        assert report["status"] == "preview"
        assert report["diff_lines"][0] == "Redacted diff"
        for pointer in ("/model_provider", "/model"):
            assert any(
                re.fullmatch(rf"{pointer} \([^)]+\): <redacted> -> <redacted>", line)
                for line in report["diff_lines"]
            )
        assert "native command or edit its settings manually" in report["guidance"]
    assert not work.lock.exists()
    assert work.snapshot(work.env.xdg_state, work.env.codex_home) == before


@pytest.mark.parametrize(
    ("literal", "plaintext", "error_code"),
    [
        pytest.param("9223372036854775808", False, "unsafe_native_syntax", id="above-i64-max"),
        pytest.param("-9223372036854775809", False, "unsafe_native_syntax", id="below-i64-min"),
        pytest.param("9223372036854775807", False, None, id="i64-max"),
        pytest.param("-9223372036854775808", False, None, id="i64-min"),
        pytest.param("23:59:60", False, None, id="leap-second"),
        pytest.param("0000-01-01", False, None, id="year-zero"),
        pytest.param("23:59:60", True, "plaintext_native_auth", id="leap-second-with-plaintext"),
        pytest.param("0000-01-01", True, "plaintext_native_auth", id="year-zero-with-plaintext"),
    ],
)
def test_codex_sync_guards_preview_at_toml_boundaries(
    work: _Workspace,
    cli: CLI,
    pinned_codex_target: Path,
    literal: str,
    plaintext: bool,
    error_code: str | None,
) -> None:
    credential = "synthetic-plaintext-credential"
    config = f'model_provider = "native-provider"\nmodel = "native-model"\nfixture = {literal}\n'
    if plaintext:
        config += f'\n[model_providers.fixture]\napi_key = "{credential}"\n'
    pinned_codex_target.write_text(config, encoding="utf-8")
    before = work.snapshot(work.env.xdg_state, work.env.codex_home)

    result = cli("sync", "--yes", "--json", host="codex")

    _assert_exit(result, 4)
    output = _output(result)
    _assert_no_echo(output, literal, credential, "native-provider", "native-model", _PROVIDER, _NEW)
    if error_code is not None:
        assert json.loads(result.stderr)["error"]["code"] == error_code
        assert not result.stdout
        assert not _DIFF_LINE.search(output)
    else:
        assert not result.stderr
        report = json.loads(result.stdout)
        assert report["status"] == "preview"
        assert report["diff_lines"][0] == "Redacted diff"
        for pointer in ("/model_provider", "/model"):
            assert any(
                re.fullmatch(rf"{pointer} \([^)]+\): <redacted> -> <redacted>", line)
                for line in report["diff_lines"]
            )
    assert not work.lock.exists()
    assert work.snapshot(work.env.xdg_state, work.env.codex_home) == before


@pytest.mark.parametrize("declared", [True, False], ids=["declared-model", "init-only"])
@pytest.mark.parametrize("auth_location", ["provider", "model-header", "model-override-header"])
@pytest.mark.parametrize(
    "credential", [_PLAINTEXT_CREDENTIAL, *_CRED_REFS], ids=["plaintext", "plain-ref", "braced-ref"]
)
def test_unadmitted_pi_registry_checks_auth_before_redacted_preview(
    work: _Workspace,
    production_pi_cli: CLI,
    credential: str,
    auth_location: str,
    declared: bool,
) -> None:
    if not declared:
        work.project.unlink()
        (work.env.sheba_global_dir / "config.toml").unlink()
        (work.env.sheba_config_dir / "host.toml").unlink()
        _assert_exit(production_pi_cli("init", host=None), 0)
    relative_path = ".pi/models.json"
    native_url = "https://native.sync-fixture.invalid/v1"
    route: dict[str, object] = {"api": "openai-completions", "baseUrl": native_url}
    if auth_location == "model-header":
        route["models"] = [{"id": _NEW, "headers": {"Authorization": credential}}]
    elif auth_location == "model-override-header":
        route["modelOverrides"] = {_NEW: {"headers": {"X-Api-Key": credential}}}
    else:
        route["apiKey"] = credential
    (work.repo / relative_path).write_bytes(_json_bytes({"providers": {_PROVIDER: route}}))
    assert not get_adapter("pi").capability().write_targets[relative_path].admitted
    before = work.snapshot(work.env.xdg_state, work.env.pi_agent_dir)

    result = production_pi_cli("sync", "--host", "pi", host=None)

    _assert_exit(result, 4)
    output = _output(result)
    _assert_no_echo(output, credential, work.env.env["CORP_API_KEY"], native_url, _PUBLIC_URL)
    if credential == _PLAINTEXT_CREDENTIAL:
        assert "plaintext credential" in result.stderr
        assert not result.stdout
        assert not _DIFF_LINE.search(output)
    else:
        assert "Redacted diff" in result.stdout
        assert "native command or edit its settings manually" in result.stdout
        if declared:
            pointer = f"/providers/{_PROVIDER}/baseUrl"
            assert re.search(rf"(?m)^{pointer} \([^)]+\): <redacted> -> <redacted>$", result.stdout)
        else:
            assert "No managed changes." in result.stdout
    assert not work.target.exists()
    assert not work.lock.exists()
    assert not get_adapter("pi").capability().write_targets[relative_path].admitted
    assert work.snapshot(work.env.xdg_state, work.env.pi_agent_dir) == before


def test_sync_reports_pi_fallback_target_stat_io_error(
    work: _Workspace, production_pi_cli: CLI, monkeypatch: pytest.MonkeyPatch
) -> None:
    models = work.repo / ".pi" / "models.json"
    models.write_text("{}", encoding="utf-8")
    work.select(None)  # Falling back to absent settings without a binding would be a no-op.
    assert not work.target.exists()
    before = work.snapshot(work.env.xdg_state)

    control = production_pi_cli("sync", "--yes", "--json")

    _assert_exit(control, ExitCode.CONFLICT_OR_DENIED)
    assert json.loads(control.stdout)["status"] == "preview"
    assert work.snapshot(work.env.xdg_state) == before

    stat_file = os.stat
    failures = 0

    def stat_with_fault(
        path: str | bytes | Path | int,
        *,
        dir_fd: int | None = None,
        follow_symlinks: bool = True,
    ) -> os.stat_result:
        nonlocal failures
        if (
            dir_fd is None
            and not follow_symlinks
            and not isinstance(path, int)
            and os.fsdecode(path) == str(models)
        ):
            failures += 1
            raise OSError(errno.EIO, "I/O error")
        return stat_file(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    def lstat_with_fault(path: str | bytes | Path, *, dir_fd: int | None = None) -> os.stat_result:
        return stat_with_fault(path, dir_fd=dir_fd, follow_symlinks=False)

    with monkeypatch.context() as fault:
        fault.setattr(os, "stat", stat_with_fault)
        # Python can also probe existence without following symlinks through os.lstat.
        fault.setattr(os, "lstat", lstat_with_fault)
        result = production_pi_cli("sync", "--yes", "--json")

    assert failures == 1
    assert result.returncode == ExitCode.IO_OR_CORRUPT_STATE, result
    assert not result.stdout
    assert not work.target.exists()
    assert work.snapshot(work.env.xdg_state) == before


@pytest.mark.parametrize("command", ["claim", "sync"])
def test_managed_leaf_type_mismatch_preserves_disk_and_baselines(
    work: _Workspace, cli: CLI, command: str
) -> None:
    invalid = {**_settings(), "defaultModel": [_OLD]}
    work.target.write_bytes(_json_bytes(invalid))
    sibling = work.sibling_entry()
    # Without the type gate, sync would update an unchanged array baseline,
    # while plain claim would record the two unowned on-disk fields.
    entries = (sibling, work.entry(invalid)) if command == "sync" else (sibling,)
    work.save(*entries)
    before = work.snapshot()

    result = cli(command, *(("--yes",) if command == "sync" else ()))

    _assert_exit(result, 4)
    assert work.snapshot() == before


@pytest.mark.parametrize("disk", ["wrong-type", "missing-field", "missing-file"])
def test_release_removes_only_orphaned_baseline(work: _Workspace, cli: CLI, disk: str) -> None:
    work.select(None)
    work.target.write_bytes(_json_bytes(_settings()))
    orphan = work.entry({"defaultModel": _OLD})
    sibling = work.sibling_entry()
    work.save(orphan, sibling)
    if disk == "wrong-type":
        work.target.write_bytes(_json_bytes({**_settings(), "defaultModel": [_OLD]}))
    elif disk == "missing-field":
        work.target.write_bytes(_json_bytes(_settings(None)))
    else:
        work.target.unlink()
    native_before = _fingerprint(work.target)
    sibling_before = _fingerprint(work.repo / _B)

    _assert_exit(cli("release"), 0)

    assert _fingerprint(work.target) == native_before
    assert _fingerprint(work.repo / _B) == sibling_before
    remaining = work.read()
    if orphan.target_key in remaining:
        assert remaining.pop(orphan.target_key) == replace(orphan, fields={})
    assert remaining == {sibling.target_key: sibling}


@pytest.mark.parametrize(
    ("baseline", "current", "desired", "code", "writes"),
    [
        pytest.param(None, None, None, 0, False, id="01-ignore"),
        pytest.param(None, _OLD, None, 0, False, id="02-unmanaged"),
        pytest.param(None, None, _NEW, 0, True, id="03-create"),
        pytest.param(None, _NEW, _NEW, 4, False, id="04-needs-claim-matched"),
        pytest.param(None, _OLD, _NEW, 4, False, id="05-needs-claim-differs"),
        pytest.param(_NEW, _NEW, _NEW, 0, False, id="06-noop"),
        pytest.param(_OLD, _OLD, _NEW, 0, True, id="07-update"),
        pytest.param(_NEW, _OLD, _NEW, 4, False, id="08-drifted"),
        pytest.param(_NEW, None, _NEW, 4, False, id="08-drifted-deletion"),
        pytest.param(_OLD, _NEW, _NEW, 4, False, id="09-converged-unrecorded"),
        pytest.param(_OLD, "external", _NEW, 4, False, id="10-conflict"),
        pytest.param(_OLD, _OLD, None, 0, False, id="11-orphaned"),
    ],
)
def test_fr010_sync_decision_matrix(
    work: _Workspace,
    cli: CLI,
    baseline: str | None,
    current: str | None,
    desired: str | None,
    code: int,
    writes: bool,
) -> None:
    work.select(desired)
    work.target.write_bytes(_json_bytes(_settings(current)))
    work.save(work.entry(_settings(baseline)))
    before = work.snapshot()

    if baseline == desired and baseline is not None and current != baseline:
        check = cli("check", "--json")
        _assert_exit(check, 0)
        assert json.loads(check.stdout)["on_disk"]["drifted"] is True
        assert work.snapshot() == before

    _assert_exit(cli("sync", "--yes"), code)

    if writes:
        assert json.loads(work.target.read_bytes()) == _settings(desired)
        _assert_committed(work, _settings(desired))
    else:
        assert work.snapshot() == before


@pytest.mark.parametrize("current", [_NEW, _OLD], ids=["row-04-matched", "row-05-differs"])
def test_plain_claim_records_existing_value(work: _Workspace, cli: CLI, current: str) -> None:
    work.target.write_bytes(_json_bytes(_settings(current)))
    before = work.snapshot()

    _assert_exit(cli("claim", "--accept-current"), 4)
    assert work.snapshot() == before

    _assert_exit(cli("claim"), 0)

    assert _fingerprint(work.target) == before[work.target]
    _assert_committed(work, _settings(current))


def test_plain_claim_rejects_unowned_undeclared_field(work: _Workspace, cli: CLI) -> None:
    work.select(None)
    work.target.write_bytes(_json_bytes(_settings()))
    work.save(work.sibling_entry())
    before = work.snapshot()

    _assert_exit(cli("claim"), 4)

    assert work.snapshot() == before


@pytest.mark.parametrize("state", ["converged-unrecorded", "drifted"])
def test_accept_current_only_advances_converged_baseline(
    work: _Workspace, cli: CLI, state: str
) -> None:
    work.target.write_bytes(_json_bytes(_settings()))
    if state == "drifted":
        work.select(_OLD)
        # Both adapter fields have a recorded baseline. Only the model drifted.
        work.save(work.entry(_settings()))
    else:
        work.save(work.entry(_settings(provider="former_provider")))
    work.target.write_bytes(_json_bytes(_settings(_NEW)))
    before = work.snapshot()
    native_before = _fingerprint(work.target)

    _assert_exit(cli("claim"), 4)
    assert work.snapshot() == before

    if state == "converged-unrecorded":
        _assert_exit(cli("claim", "--accept-current"), 0)
        assert _fingerprint(work.target) == native_before
        _assert_committed(work, _settings(_NEW))
    else:
        _assert_exit(cli("claim", "--accept-current"), 4)
        assert work.snapshot() == before


@pytest.mark.parametrize("sibling_state", ["drifted", "needs-claim"])
def test_sibling_block_is_group_atomic(work: _Workspace, cli: CLI, sibling_state: str) -> None:
    work.target.write_bytes(_json_bytes(_settings(_OLD, "former_provider")))
    baseline_model = _NEW if sibling_state == "drifted" else None
    work.save(work.entry(_settings(baseline_model, "former_provider")))
    before = work.snapshot()

    _assert_exit(cli("sync", "--yes"), 4)

    assert work.snapshot() == before

    work.save(work.entry(_settings(_OLD, "former_provider")))
    _assert_exit(cli("sync", "--yes"), 0)
    _assert_committed(work, _settings(_NEW))


@pytest.mark.parametrize("purpose", [TargetPurpose.SHARED_HOST_CONFIG, TargetPurpose.GIT_TRACKED])
@pytest.mark.parametrize("plan", ["create", "update"])
@pytest.mark.parametrize(
    "model", ["corp-fast", "private-fast"], ids=["private-provider", "private-model"]
)
def test_private_write_fence_on_admitted_target(
    work: _Workspace, cli: CLI, purpose: TargetPurpose, plan: str, model: str
) -> None:
    work.adapter.purpose = purpose
    _select_private(work, model)
    current = _settings() if plan == "update" else {"theme": "dark"}
    work.target.write_bytes(_json_bytes(current))
    if plan == "update":
        work.save(work.entry(current))
    if purpose is TargetPurpose.GIT_TRACKED:
        subprocess.run(["git", "add", "--", _A], cwd=work.repo, env=work.env.env, check=True)
    before = work.snapshot()

    _assert_exit(cli("sync", "--yes"), 4)

    assert not work.adapter.window_requests
    assert work.snapshot() == before

    work.select(_NEW)
    _assert_exit(cli("sync", "--yes"), 0)
    _assert_committed(work, _settings(_NEW))


@pytest.mark.parametrize("newline", [b"\n", b"\r\n"], ids=["lf", "crlf"])
def test_json_edit_preserves_bytes_outside_updated_span(
    work: _Workspace, cli: CLI, newline: bytes
) -> None:
    raw = newline.join(
        [
            b"{  ",
            rb'  "\u0061lien" : { "defaultModel" : "fast-v1", "x": "\u4e2d" },  ',
            b'\t"defaultModel" : "fast-v1" ,   ',
            b'    "defaultProvider":"public_default",',
            rb' "last" : [true, 4.50e+01, "\u0062"]',
            b"}  ",
            b"\t ",
        ]
    )
    work.target.write_bytes(raw)
    work.save(work.entry(_settings()))

    _assert_exit(cli("sync", "--yes"), 0)

    expected = raw.replace(b'\t"defaultModel" : "fast-v1"', b'\t"defaultModel" : "fast-v2"')
    assert work.target.read_bytes() == expected
    _assert_committed(work, _settings(_NEW))


@pytest.mark.parametrize(
    "tail",
    [
        pytest.param(b" // comment\n}", id="line-comment"),
        pytest.param(b', "theme": /* comment */ "dark"}', id="block-comment"),
        pytest.param(b",}", id="trailing-comma"),
        pytest.param(b', "defaultModel":"fast-v1"}', id="duplicate"),
        pytest.param(rb', "theme":{"name":"dark","\u006eame":"light"}}', id="escaped-duplicate"),
        pytest.param(None, id="non-object-root"),
    ],
)
def test_strict_json_rejection_preserves_disk_and_ledger(
    work: _Workspace, cli: CLI, tail: bytes | None
) -> None:
    if tail is None:
        raw = b'["fast-v1"]'
    else:
        work.seed_owned()
        # A permissive reader would see C == B with an otherwise clean update.
        raw = work.target.read_bytes().rstrip().removesuffix(b"}").rstrip() + tail
    work.target.write_bytes(raw)
    before = work.snapshot()

    _assert_exit(cli("sync", "--yes"), 4)

    assert work.snapshot() == before


@pytest.mark.parametrize(
    "args",
    [pytest.param(("sync", "--yes"), id="sync"), pytest.param(("claim",), id="claim")],
)
def test_zero_byte_pi_settings_reject_mutation(
    work: _Workspace, cli: CLI, args: tuple[str, ...]
) -> None:
    work.seed_owned()
    work.target.write_bytes(b"")
    before = work.snapshot()

    result = cli(*args, "--json")

    _assert_exit(result, 4)
    assert json.loads(result.stderr)["error"]["code"] == "invalid_json_target"
    assert work.target.read_bytes() == b""
    assert work.snapshot() == before


def test_check_reports_unverified_baseline_for_zero_byte_pi_settings(
    work: _Workspace, cli: CLI
) -> None:
    work.seed_owned()
    work.target.write_bytes(b"")
    before = work.snapshot()

    result = cli("check", "--json")

    _assert_exit(result, 0)
    on_disk = json.loads(result.stdout)["on_disk"]
    assert on_disk["baseline_status"] == "unverified"
    assert on_disk["drifted"] is False
    assert work.snapshot() == before


@pytest.mark.parametrize("settings_format", ["bom", "duplicate-default-model"])
def test_pi_claimed_native_settings_require_strict_json_for_baseline_and_sync(
    work: _Workspace, production_pi_cli: CLI, settings_format: str
) -> None:
    (work.env.pi_agent_dir / "settings.json").write_bytes(
        _json_bytes({"defaultProjectTrust": "always"})
    )
    raw = _json_bytes(_settings())
    work.target.write_bytes(raw)
    claim = production_pi_cli("claim", "--json")
    _assert_exit(claim, 0)
    assert json.loads(claim.stdout)["status"] == "claimed"
    _assert_committed(work, _settings())

    identity = _identity(work.target.stat())
    if settings_format == "bom":
        changed = b"\xef\xbb\xbf" + raw
        observed_model = _OLD
    else:
        # The second member is visible to Pi but cannot be compared to the baseline.
        changed = raw.replace(b"\n}", f',\n  "defaultModel": "{_NEW}"\n}}'.encode())
        observed_model = _NEW
    work.target.write_bytes(changed)
    assert _identity(work.target.stat()) == identity
    before = work.snapshot(work.env.xdg_state)

    for command in ("check", "doctor"):
        result = production_pi_cli(command, "--json")
        _assert_exit(result, 0)
        on_disk = json.loads(result.stdout)["on_disk"]
        assert on_disk["config_observe_status"] == "passed"
        assert on_disk["model"] == observed_model
        assert on_disk["baseline_status"] == "unverified"
        assert on_disk["drifted"] is False
        assert work.snapshot(work.env.xdg_state) == before

    result = production_pi_cli("sync", "--yes", "--json")

    _assert_exit(result, 4)
    assert not result.stdout
    assert json.loads(result.stderr)["error"]["code"] == "invalid_json_target"
    assert work.target.read_bytes() == changed
    assert work.snapshot(work.env.xdg_state) == before


@pytest.mark.parametrize("pointer", ["defaultModel", "/defaultModel~2"])
def test_invalid_rfc6901_pointer_fails_closed(work: _Workspace, cli: CLI, pointer: str) -> None:
    work.adapter.invalid_pointer = pointer
    fields = _settings(provider="former_provider")
    work.target.write_bytes(_json_bytes({**fields, "defaultModel~2": _OLD}))
    work.save(work.entry(fields))
    before = work.snapshot()

    _assert_exit(cli("sync", "--yes"), 4)

    assert work.snapshot() == before


def _models_file(agent_dir: Path, endpoint: str | None) -> Path:
    agent_dir.mkdir(mode=0o700, exist_ok=True)
    path = agent_dir / "models.json"
    route: dict[str, object] = {
        "api": "openai-completions",
        "apiKey": _CRED_REFS[0],
        "models": [{"id": _OLD, "name": _OLD}, {"id": _NEW, "name": _NEW}],
    }
    if endpoint is not None:
        route["baseUrl"] = endpoint
    path.write_bytes(_json_bytes({"providers": {_PROVIDER: route}}))
    path.chmod(0o600)
    return path


def _affected_models(
    work: _Workspace,
    secondary_url: str | None = _PUBLIC_URL,
    *,
    visibility: Visibility = Visibility.PUBLIC,
) -> tuple[Path, Path]:
    secondary = work.env.root / "secondary-pi"
    config = work.env.sheba_config_dir / "host.toml"
    with config.open("a", encoding="utf-8") as stream:
        stream.write(
            "\n[hosts.pi.instances.secondary]\n"
            f"root_dir = {json.dumps(str(secondary))}\n"
            f'visibility = "{visibility}"\n'
        )
    return _models_file(work.env.pi_agent_dir, _PUBLIC_URL), _models_file(secondary, secondary_url)


def _models_store_file(agent_dir: Path, last_modified: int | str | None, endpoint: str) -> Path:
    path = agent_dir / "models-store.json"
    model = {
        "id": "gpt-4",
        "name": "GPT-4",
        "provider": "openai",
        "baseUrl": endpoint,
        "api": "openai-responses",
    }
    path.write_bytes(_json_bytes({"openai": {"lastModified": last_modified, "models": [model]}}))
    path.chmod(0o600)
    return path


@pytest.mark.parametrize(
    ("last_modified", "expected_reason"),
    [
        pytest.param(
            PI_BUILTIN_MODEL_DATA_GENERATED_AT + 1,
            "affected Pi model registries define conflicting provider endpoints",
            id="fresh",
        ),
        pytest.param(PI_BUILTIN_MODEL_DATA_GENERATED_AT, None, id="at-cutoff"),
        pytest.param(PI_BUILTIN_MODEL_DATA_GENERATED_AT - 1, None, id="older"),
        pytest.param(
            str(PI_BUILTIN_MODEL_DATA_GENERATED_AT + 1),
            "affected Pi model registries cannot be read safely",
            id="numeric-string",
        ),
    ],
)
def test_multi_instance_models_store_freshness(
    work: _Workspace, last_modified: int | str, expected_reason: str | None
) -> None:
    work.env.write_global_config(
        _PUBLIC_CONFIG
        + """
[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://api.openai.com/v1"
visibility = "public"

[models.bundled]
remote_id = "gpt-4"
provider = "openai"
visibility = "public"
"""
    )
    work.select("bundled")
    primary, _ = _affected_models(work)
    store = _models_store_file(primary.parent, last_modified, "https://proxy.example/v1")
    config = load_config(work.repo, work.env.env)

    checked = work.adapter.check_multi_instance_models(str(work.repo), work.env.env, config)

    assert checked.ok is (expected_reason is None), checked.reason
    assert checked.reason == expected_reason
    if isinstance(last_modified, int):
        assert checked.models_json_digests[str(store)] == _sha256(store.read_bytes())


def test_multi_instance_null_store_timestamp_keeps_bundled_endpoint(work: _Workspace) -> None:
    primary, secondary = _affected_models(work)
    store = _models_store_file(primary.parent, None, "https://proxy.example/v1")
    registry = json.loads(secondary.read_bytes())
    registry["providers"]["openai"] = {
        "apiKey": _CRED_REFS[0],
        "baseUrl": "https://api.openai.com/v1",
    }
    secondary.write_bytes(_json_bytes(registry))
    config = load_config(work.repo, work.env.env)

    checked = work.adapter.check_multi_instance_models(str(work.repo), work.env.env, config)

    assert checked.ok, checked.reason
    assert checked.models_json_digests[str(store)] == _sha256(store.read_bytes())


@pytest.mark.parametrize(
    ("secondary_url", "expected_reason"),
    [
        pytest.param(
            "https://radius-b.example/v1",
            "affected Pi model registries define conflicting provider endpoints",
            id="different-endpoints",
        ),
        pytest.param("https://radius-a.example/v1", None, id="matching-endpoints"),
    ],
)
def test_multi_instance_radius_uses_cached_models_without_last_modified(
    work: _Workspace, secondary_url: str, expected_reason: str | None
) -> None:
    work.env.write_global_config(
        _PUBLIC_CONFIG
        + """
[providers.radius]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://radius-a.example/v1"
visibility = "public"

[models.radius-auto]
remote_id = "auto"
provider = "radius"
visibility = "public"
"""
    )
    work.select("radius-auto")
    registries = _affected_models(work)
    stores = [registry.with_name("models-store.json") for registry in registries]
    for store, endpoint in zip(stores, ("https://radius-a.example/v1", secondary_url), strict=True):
        model = {
            "id": "auto",
            "name": "Auto",
            "provider": "radius",
            "baseUrl": endpoint,
            "api": "openai-completions",
        }
        store.write_bytes(_json_bytes({"radius": {"models": [model]}}))
        store.chmod(0o600)
    config = load_config(work.repo, work.env.env)

    checked = work.adapter.check_multi_instance_models(str(work.repo), work.env.env, config)

    assert checked.ok is (expected_reason is None), checked.reason
    assert checked.reason == expected_reason
    for store in stores:
        assert checked.models_json_digests[str(store)] == _sha256(store.read_bytes())


def test_multi_instance_radius_distinguishes_absent_and_empty_store(work: _Workspace) -> None:
    primary, secondary = _affected_models(work)
    primary_store = primary.with_name("models-store.json")
    secondary_store = secondary.with_name("models-store.json")
    radius_model = {
        "id": "auto",
        "provider": "radius",
        "api": "pi-messages",
        "baseUrl": "https://radius.example/v1",
    }
    primary_store.write_bytes(_json_bytes({"radius": {"models": [radius_model]}}))
    primary_store.chmod(0o600)
    config = load_config(work.repo, work.env.env)

    absent = work.adapter.check_multi_instance_models(str(work.repo), work.env.env, config)

    assert not absent.ok
    assert (
        absent.reason == "affected Pi model registries have unknown legacy Radius catalog endpoints"
    )

    for store in (primary_store, secondary_store):
        store.write_bytes(_json_bytes({"radius": {"models": []}}))
        store.chmod(0o600)

    empty = work.adapter.check_multi_instance_models(str(work.repo), work.env.env, config)

    assert empty.ok, empty.reason


def test_sync_revalidates_models_store_digest_under_lock(
    work: _Workspace, cli: CLI, monkeypatch: pytest.MonkeyPatch
) -> None:
    work.seed_owned()
    _, secondary = _affected_models(work)
    store = _models_store_file(
        secondary.parent, PI_BUILTIN_MODEL_DATA_GENERATED_AT + 1, "https://api.openai.com/v1"
    )
    # Change the raw bytes without altering the effective endpoint.
    concurrent_bytes = store.read_bytes() + b"\n"
    before = work.snapshot()
    flock = fcntl.flock

    def edit_at_lock(fd: int, operation: int) -> None:
        if (
            operation & fcntl.LOCK_EX
            and work.lock.exists()
            and os.path.samestat(os.fstat(fd), work.lock.stat())
        ):
            store.write_bytes(concurrent_bytes)
        flock(fd, operation)

    with monkeypatch.context() as scoped:
        scoped.setattr(fcntl, "flock", edit_at_lock)
        blocked = cli("sync", "--yes", "--json")

    _assert_exit(blocked, 4)
    assert json.loads(blocked.stderr)["error"]["code"] == "write_snapshot_changed"
    assert store.read_bytes() == concurrent_bytes
    assert work.snapshot() == before

    _assert_exit(cli("sync", "--yes"), 0)
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))


@pytest.mark.parametrize(
    "secondary_url",
    [
        pytest.param("https://other.sync-fixture.invalid/v1", id="different-endpoint"),
        pytest.param(None, id="native-default-endpoint"),
    ],
)
def test_multi_instance_provider_endpoint_mismatch_blocks_sync(
    work: _Workspace, cli: CLI, secondary_url: str | None
) -> None:
    work.seed_owned()
    primary, secondary = _affected_models(work, secondary_url)
    before = work.snapshot()
    models_before = (_fingerprint(primary), _fingerprint(secondary))

    result = cli("sync", "--yes", "--json")

    _assert_exit(result, 4)
    assert json.loads(result.stderr)["error"]["code"] == "multi_instance_models_mismatch"
    assert work.snapshot() == before
    assert (_fingerprint(primary), _fingerprint(secondary)) == models_before

    _models_file(secondary.parent, _PUBLIC_URL)
    _assert_exit(cli("sync", "--yes"), 0)
    _assert_committed(work, _settings(_NEW))


def _guard_private_pi_root(
    monkeypatch: pytest.MonkeyPatch, root: Path, *, check_metadata: bool = True
) -> None:
    """Fail on protected file opens and, by default, on descendant metadata access."""
    directories = {_identity(path.stat()): path for path in (root, root.parent)}

    def reject(
        path: str | Path | bytes | int, *, dir_fd: int | None = None, allow_root: bool = False
    ) -> None:
        if isinstance(path, int):
            return
        candidate = Path(os.fsdecode(path))
        if dir_fd is not None and not candidate.is_absolute():
            directory = directories.get(_identity(os.fstat(dir_fd)))
            if directory is None:
                return
            candidate = directory / candidate
        candidate = Path(os.path.abspath(candidate))
        if candidate.is_relative_to(root) and (candidate != root or not allow_root):
            pytest.fail(f"Attempted to access unauthorized Pi path: {candidate}")

    read = pi_host.safe_read_bytes

    def guarded_read(directory: str | Path, path: str, **kwargs: object):
        reject(Path(directory) / path)
        return read(directory, path, **kwargs)

    def guard(operation: Callable[..., object], *, allow_root: bool = False):
        def guarded(path, *args, **kwargs):
            reject(path, dir_fd=kwargs.get("dir_fd"), allow_root=allow_root)
            return operation(path, *args, **kwargs)

        return guarded

    monkeypatch.setattr(pi_host, "safe_read_bytes", guarded_read)
    for module in (os, builtins, io):
        monkeypatch.setattr(module, "open", guard(module.open))
    if check_metadata:
        # Resolving overlap may stat the root itself, without accessing its files.
        monkeypatch.setattr(os, "stat", guard(os.stat, allow_root=True))
        monkeypatch.setattr(os, "lstat", guard(os.lstat, allow_root=True))


@pytest.mark.parametrize("private_location", ["worktree", "cwd"])
@pytest.mark.parametrize("operation", ["preview", "sync", "claim", "recover", "missing-binding"])
def test_native_commands_deny_private_pi_project_root_before_access(
    work: _Workspace,
    production_pi_cli: CLI,
    monkeypatch: pytest.MonkeyPatch,
    private_location: str,
    operation: str,
) -> None:
    cwd = work.repo / "nested"
    cwd.mkdir()
    private_root = (work.repo if private_location == "worktree" else cwd) / ".pi"
    work.env.write_host_toml(
        _MACHINE_CONFIG
        + f"""
[hosts.pi.instances.private_proj]
root_dir = {json.dumps(str(private_root))}
visibility = "granted-projects"
"""
    )
    for root in {private_root, work.target.parent}:
        _models_file(root, _PUBLIC_URL)
        # A missing settings file selects models.json for preview or binding-error preflight.
        if operation not in {"preview", "missing-binding"}:
            (root / "settings.json").write_bytes(_json_bytes(_settings()))
    if operation == "recover":
        _interrupted_write(work)
    elif operation == "sync":
        work.save(work.entry(_settings()))
    elif operation == "missing-binding":
        work.select("missing-model")
    before = work.snapshot(work.env.xdg_state, private_root)
    command = "sync" if operation in {"preview", "missing-binding"} else operation
    options = ("--yes",) if command == "sync" else ()

    with monkeypatch.context() as guarded:
        _guard_private_pi_root(guarded, private_root)
        result = production_pi_cli(command, *options, "--json", cwd=cwd)

    assert result.returncode == 4, _output(result)
    assert json.loads(result.stderr)["error"]["code"] == "private_instance_denied"
    assert not result.stdout
    assert not work.lock.exists()
    assert work.snapshot(work.env.xdg_state, private_root) == before


@pytest.mark.parametrize("command", ["sync", "recover"])
def test_multi_instance_skips_ungranted_private_pi_registries(
    work: _Workspace,
    production_pi_cli: CLI,
    monkeypatch: pytest.MonkeyPatch,
    command: str,
) -> None:
    _, private_models = _affected_models(work, _PRIVATE_URL, visibility=Visibility.GRANTED_PROJECTS)
    private_root = private_models.parent
    (private_root / "models-store.json").write_bytes(b"{invalid JSON\n")
    if command == "recover":
        _interrupted_write(work, published=True)
    else:
        work.seed_owned()

    with monkeypatch.context() as guarded:
        _guard_private_pi_root(guarded, private_root)
        args = ("--yes",) if command == "sync" else ()
        result = production_pi_cli(command, *args, "--json")

    assert result.returncode == 0, _output(result)
    assert json.loads(result.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))


@pytest.mark.parametrize("command", ["sync", "recover"])
@pytest.mark.parametrize("targeting", ["environment", "configured", "overlapping-instance"])
def test_multi_instance_denies_targeted_private_pi_root_before_access(
    work: _Workspace,
    production_pi_cli: CLI,
    monkeypatch: pytest.MonkeyPatch,
    command: str,
    targeting: str,
) -> None:
    _, private_models = _affected_models(work, visibility=Visibility.GRANTED_PROJECTS)
    private_root = private_models.parent
    (private_root / "models-store.json").write_bytes(b"{}\n")
    (private_root / "settings.json").write_bytes(_json_bytes(_settings()))
    if targeting == "environment":
        work.env.env["PI_CODING_AGENT_DIR"] = str(private_root)
    else:
        host_toml = work.env.sheba_config_dir / "host.toml"
        with host_toml.open("a", encoding="utf-8") as stream:
            if targeting == "configured":
                stream.write(f"\n[hosts.pi]\nagent_dir = {json.dumps(str(private_root))}\n")
            else:
                stream.write(
                    "\n[hosts.pi.instances.overlapping]\n"
                    f"root_dir = {json.dumps(str(private_root.parent))}\n"
                    'visibility = "public"\n'
                )
    if command == "recover":
        _interrupted_write(work)
    else:
        work.seed_owned()
    before = work.snapshot(work.env.xdg_state, private_root)

    with monkeypatch.context() as guarded:
        _guard_private_pi_root(guarded, private_root)
        args = ("--yes",) if command == "sync" else ()
        result = production_pi_cli(command, *args, "--json")

    assert work.snapshot(work.env.xdg_state, private_root) == before
    assert result.returncode == 4 and result.stderr, _output(result)
    expected_code = (
        "multi_instance_models_mismatch"
        if targeting == "overlapping-instance"
        else "private_instance_denied"
    )
    assert json.loads(result.stderr)["error"]["code"] == expected_code


@pytest.mark.parametrize("scope", ["instance:secondary", "*"], ids=["instance", "wildcard"])
def test_multi_instance_checks_granted_private_pi_registries(
    work: _Workspace, production_pi_cli: CLI, monkeypatch: pytest.MonkeyPatch, scope: str
) -> None:
    _, private_models = _affected_models(work, _PRIVATE_URL, visibility=Visibility.GRANTED_PROJECTS)
    private_store = private_models.with_name("models-store.json")
    private_store.write_bytes(b"{}\n")
    grant = production_pi_cli("grant", "--scope", scope, "--json", host=None)
    assert grant.returncode == 0, _output(grant)
    assert json.loads(grant.stdout)["scopes"] == [scope]
    work.seed_owned()
    before = work.snapshot()
    reads: set[Path] = set()
    read = pi_host.safe_read_bytes

    def record_read(root: str | Path, path: str, **kwargs: object):
        reads.add(Path(root) / path)
        return read(root, path, **kwargs)

    monkeypatch.setattr(pi_host, "safe_read_bytes", record_read)
    blocked = production_pi_cli("sync", "--yes", "--json")

    assert blocked.returncode == 4, _output(blocked)
    assert json.loads(blocked.stderr)["error"]["code"] == "multi_instance_models_mismatch"
    assert {private_models, private_store} <= reads
    assert work.snapshot() == before

    _models_file(private_models.parent, _PUBLIC_URL)
    reads.clear()
    synced = production_pi_cli("sync", "--yes", "--json")

    assert synced.returncode == 0, _output(synced)
    assert json.loads(synced.stdout)["status"] == "committed"
    assert {private_models, private_store} <= reads
    _assert_committed(work, _settings(_NEW))


@pytest.mark.parametrize(
    ("provider", "api", "expected_reason"),
    [
        pytest.param("azure-openai-responses", "azure-openai-responses", None, id="azure-api"),
        pytest.param(
            "custom-azure", "azure-openai-responses", None, id="azure-api-custom-provider"
        ),
        pytest.param(
            "azure-openai-responses",
            "openai-completions",
            "affected Pi model registries define conflicting provider endpoints",
            id="non-azure-api",
        ),
    ],
)
def test_multi_instance_azure_override_depends_on_model_api(
    work: _Workspace, provider: str, api: str, expected_reason: str | None
) -> None:
    work.env.write_global_config(
        _PUBLIC_CONFIG
        + f"""
[providers.{provider}]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "{_PUBLIC_URL}"
visibility = "public"

[models.azure-target]
remote_id = "{_NEW}"
provider = "{provider}"
visibility = "public"
"""
    )
    work.select("azure-target")
    primary, secondary = _affected_models(work)
    for path, endpoint in (
        (primary, "https://catalog-a.example/v1"),
        (secondary, "https://catalog-b.example/v1"),
    ):
        route = {
            "apiKey": _CRED_REFS[0],
            "models": [{"id": _NEW, "api": api, "baseUrl": endpoint}],
        }
        path.write_bytes(_json_bytes({"providers": {provider: route}}))
    env = work.env.env | {
        "AZURE_OPENAI_BASE_URL": "https://shared-azure.openai.azure.com/openai/v1"
    }
    config = load_config(work.repo, env)

    checked = work.adapter.check_multi_instance_models(str(work.repo), env, config)

    assert checked.ok is (expected_reason is None), checked.reason
    assert checked.reason == expected_reason


@pytest.mark.parametrize(
    ("primary_url", "secondary_url", "api", "expected_reason"),
    [
        pytest.param(_AZURE_ROOT, _AZURE_V1, _AZURE_API, None, id="host-root"),
        pytest.param(f"{_AZURE_ROOT}/", _AZURE_V1, _AZURE_API, None, id="root-slash"),
        pytest.param(f"{_AZURE_ROOT}/openai", _AZURE_V1, _AZURE_API, None, id="openai"),
        pytest.param(f"{_AZURE_V1}/responses", _AZURE_V1, _AZURE_API, None, id="responses"),
        pytest.param(f"{_AZURE_ROOT}/./openai", _AZURE_V1, _AZURE_API, None, id="dot-segment"),
        pytest.param(f"{_AZURE_ROOT}/%2e/openai", _AZURE_V1, _AZURE_API, None, id="encoded-dot"),
        pytest.param(
            f"{_AZURE_ROOT}/%2E/openai/", _AZURE_V1, _AZURE_API, None, id="uppercase-encoded-dot"
        ),
        pytest.param(
            f"{_AZURE_ROOT}/a/../openai", _AZURE_V1, _AZURE_API, None, id="parent-segment"
        ),
        pytest.param(
            f"{_AZURE_ROOT}/a/%2e%2e/openai", _AZURE_V1, _AZURE_API, None, id="encoded-parent"
        ),
        pytest.param(
            f"{_AZURE_ROOT}/openai/./v1/responses", _AZURE_V1, _AZURE_API, None, id="responses-dot"
        ),
        pytest.param(f"{_AZURE_V1}/foo/..", _AZURE_V1, _AZURE_API, None, id="trailing-parent"),
        pytest.param(
            f"{_AZURE_ROOT}\\openai", _AZURE_V1, _AZURE_API, None, id="backslash-after-host"
        ),
        pytest.param(
            f"{_AZURE_ROOT}/custom/./v2/../v3/",
            f"{_AZURE_ROOT}/custom/v3",
            _AZURE_API,
            None,
            id="custom-dot-segments",
        ),
        pytest.param(
            f"{_AZURE_ROOT}/a/..%2fopenai",
            _AZURE_V1,
            _AZURE_API,
            _PI_ENDPOINT_CONFLICT,
            id="encoded-slash-after-parent",
        ),
        pytest.param(
            f"{_AZURE_ROOT}/%2e%2fopenai",
            _AZURE_V1,
            _AZURE_API,
            _PI_ENDPOINT_CONFLICT,
            id="encoded-dot-and-slash",
        ),
        pytest.param(
            "https://fixture-res.cognitiveservices.azure.com",
            "https://fixture-res.cognitiveservices.azure.com/openai/v1",
            _AZURE_API,
            None,
            id="cognitive-services",
        ),
        pytest.param(
            "https://fixture-res.ai.azure.com",
            "https://fixture-res.ai.azure.com/openai/v1",
            _AZURE_API,
            None,
            id="azure-ai",
        ),
        pytest.param(
            "https://res-a.openai.azure.com",
            "https://res-b.openai.azure.com/openai/v1",
            _AZURE_API,
            _PI_ENDPOINT_CONFLICT,
            id="different-hosts",
        ),
        pytest.param(
            f"{_AZURE_ROOT}/custom", _AZURE_V1, _AZURE_API, _PI_ENDPOINT_CONFLICT, id="custom-path"
        ),
        pytest.param(
            _AZURE_ROOT, _AZURE_V1, "openai-completions", _PI_ENDPOINT_CONFLICT, id="non-azure-api"
        ),
        # Node 24.14.0 percent-encodes path characters and preserves existing escapes.
        pytest.param(
            f"{_AZURE_ROOT}/v/../café",
            f"{_AZURE_ROOT}/caf%C3%A9",
            _AZURE_API,
            None,
            id="utf8-after-parent-segment",
        ),
        pytest.param(
            f"{_AZURE_ROOT}/a b/c", f"{_AZURE_ROOT}/a%20b/c", _AZURE_API, None, id="path-space"
        ),
        pytest.param(
            f"{_AZURE_ROOT}/a^b", f"{_AZURE_ROOT}/a%5Eb", _AZURE_API, None, id="path-caret"
        ),
        pytest.param(
            f"{_AZURE_ROOT}/proxy/東京",
            f"{_AZURE_ROOT}/proxy/%E6%9D%B1%E4%BA%AC",
            _AZURE_API,
            None,
            id="utf8-cjk",
        ),
        pytest.param(
            f'{_AZURE_ROOT}/a"b', f"{_AZURE_ROOT}/a%22b", _AZURE_API, None, id="path-quote"
        ),
        pytest.param(
            f"{_AZURE_ROOT}/a<b",
            f"{_AZURE_ROOT}/a%3Cb",
            _AZURE_API,
            None,
            id="path-left-angle-bracket",
        ),
        pytest.param(
            f"{_AZURE_ROOT}/a>b`{{c}}",
            f"{_AZURE_ROOT}/a%3Eb%60%7Bc%7D",
            _AZURE_API,
            None,
            id="path-right-angle-bracket-backtick-braces",
        ),
        pytest.param(
            f"{_AZURE_ROOT}/a%2fb/東京",
            f"{_AZURE_ROOT}/a%2fb/%E6%9D%B1%E4%BA%AC",
            _AZURE_API,
            None,
            id="utf8-preserves-lowercase-escape",
        ),
        pytest.param(
            f"{_AZURE_ROOT}/caf%C3%A9",
            f"{_AZURE_ROOT}/cafe",
            _AZURE_API,
            _PI_ENDPOINT_CONFLICT,
            id="utf8-and-ascii-conflict",
        ),
        pytest.param(
            f"{_AZURE_ROOT}/caf%C3%A9",
            f"{_AZURE_ROOT}/caf%c3%a9",
            _AZURE_API,
            _PI_ENDPOINT_CONFLICT,
            id="escape-case-conflict",
        ),
        pytest.param(
            f"{_AZURE_ROOT}/a%2Fb",
            f"{_AZURE_ROOT}/a/b",
            _AZURE_API,
            _PI_ENDPOINT_CONFLICT,
            id="encoded-slash-conflict",
        ),
        pytest.param(
            f"{_AZURE_ROOT}/a%5Eb",
            f"{_AZURE_ROOT}/a/b",
            _AZURE_API,
            _PI_ENDPOINT_CONFLICT,
            id="encoded-caret-conflict",
        ),
    ],
)
def test_multi_instance_azure_responses_normalizes_paths(
    work: _Workspace, primary_url: str, secondary_url: str, api: str, expected_reason: str | None
) -> None:
    primary, secondary = _affected_models(work)
    for path, url in ((primary, primary_url), (secondary, secondary_url)):
        registry = json.loads(path.read_bytes())
        registry["providers"][_PROVIDER]["models"] = [{"id": _NEW, "api": api, "baseUrl": url}]
        path.write_bytes(_json_bytes(registry))
    config = load_config(work.repo, work.env.env)

    checked = work.adapter.check_multi_instance_models(str(work.repo), work.env.env, config)

    assert checked.ok is (expected_reason is None), checked.reason
    assert checked.reason == expected_reason


@pytest.mark.parametrize(
    ("primary_url", "secondary_url", "expected_exit"),
    [
        pytest.param(
            "https://myres\u3002openai\u3002azure\u3002com",
            "https://myres.openai.azure.com/openai/v1",
            0,
            id="openai-ideographic-dots",
        ),
        pytest.param(
            "https://myres\u3002cognitiveservices\u3002azure\u3002com",
            "https://myres.cognitiveservices.azure.com/openai/v1",
            0,
            id="cognitive-services-ideographic-dots",
        ),
        pytest.param(
            "https://myres%2eopenai.azure.com",
            "https://myres.openai.azure.com/openai/v1",
            0,
            id="openai-percent-encoded-dot",
        ),
        pytest.param(
            "https://myres\u3002example\u3002invalid",
            "https://myres.example.invalid/openai/v1",
            4,
            id="non-azure-ideographic-dots-conflict",
        ),
    ],
)
def test_sync_compares_canonical_azure_hostnames(
    work: _Workspace,
    production_pi_cli: CLI,
    primary_url: str,
    secondary_url: str,
    expected_exit: int,
) -> None:
    primary, secondary = _affected_models(work)
    for path, url in ((primary, primary_url), (secondary, secondary_url)):
        registry = json.loads(path.read_bytes())
        registry["providers"][_PROVIDER]["models"] = [
            {"id": _NEW, "api": _AZURE_API, "baseUrl": url}
        ]
        path.write_bytes(_json_bytes(registry))
    work.seed_owned()
    before = work.snapshot()

    result = production_pi_cli("sync", "--yes", "--json")

    assert result.returncode == expected_exit, _output(result)
    if expected_exit == 0:
        assert json.loads(result.stdout)["status"] == "committed"
        assert json.loads(work.target.read_bytes()) == _settings(_NEW)
        _assert_committed(work, _settings(_NEW))
    else:
        assert json.loads(result.stderr)["error"]["code"] == "multi_instance_models_mismatch"
        assert work.snapshot() == before


def test_multi_instance_azure_resource_name_overrides_catalog_host(work: _Workspace) -> None:
    # The secondary uses its catalog URL even when the Azure resource is set.
    primary, _ = _affected_models(work, _AZURE_V1)
    registry = json.loads(primary.read_bytes())
    registry["providers"][_PROVIDER]["models"] = [
        {"id": _NEW, "api": _AZURE_API, "baseUrl": "https://catalog-res.openai.azure.com"}
    ]
    primary.write_bytes(_json_bytes(registry))
    config = load_config(work.repo, work.env.env)

    mismatched = work.adapter.check_multi_instance_models(str(work.repo), work.env.env, config)
    assert mismatched.ok is False
    assert mismatched.reason == _PI_ENDPOINT_CONFLICT

    env = work.env.env | {"AZURE_OPENAI_RESOURCE_NAME": "fixture-res"}
    checked = work.adapter.check_multi_instance_models(str(work.repo), env, config)
    assert checked.ok is True, checked.reason


@pytest.mark.parametrize(
    ("secondary_url", "expected_reason"),
    [
        pytest.param(_PUBLIC_URL, None, id="last-value"),
        pytest.param("https://first.example/v1", _PI_ENDPOINT_CONFLICT, id="first-value"),
    ],
)
def test_multi_instance_pi_registry_uses_last_duplicate_base_url(
    work: _Workspace, secondary_url: str, expected_reason: str | None
) -> None:
    primary, _ = _affected_models(work, secondary_url)
    raw = primary.read_bytes().replace(
        b'"baseUrl": ', b'"baseUrl": "https://first.example/v1", "baseUrl": ', 1
    )
    primary.write_bytes(raw)
    config = load_config(work.repo, work.env.env)

    checked = work.adapter.check_multi_instance_models(str(work.repo), work.env.env, config)

    assert checked.ok is (expected_reason is None), checked.reason
    assert checked.reason == expected_reason
    with pytest.raises(ConflictOrDeniedError, match="invalid JSON object target"):
        parse_json_object(raw)


@pytest.mark.parametrize(
    ("secondary_url", "expected_reason"),
    [
        pytest.param(_PUBLIC_URL, None, id="matching-endpoints"),
        pytest.param(
            "https://other.example/v1",
            "affected Pi model registries define conflicting provider endpoints",
            id="different-endpoints",
        ),
    ],
)
def test_multi_instance_pi_registry_accepts_comments_and_keeps_raw_digests(
    work: _Workspace, secondary_url: str, expected_reason: str | None
) -> None:
    primary, secondary = _affected_models(work, secondary_url)
    raw = f"""\ufeff{{
  // Pi model registry
  "providers": {{
    "{_PROVIDER}": {{
      "api": "openai-completions",
      "apiKey": "{_CRED_REFS[0]}",
      "baseUrl": "{_PUBLIC_URL}",
      "models": [
        {{"id": "{_NEW}",}},
      ],
    }},
  }},
}}
""".encode()
    primary.write_bytes(raw)
    config = load_config(work.repo, work.env.env)

    checked = work.adapter.check_multi_instance_models(str(work.repo), work.env.env, config)

    assert checked.ok is (expected_reason is None), checked.reason
    assert checked.reason == expected_reason
    assert checked.models_json_digests == {
        str(primary): _sha256(raw),
        str(secondary): _sha256(secondary.read_bytes()),
    }


@pytest.mark.parametrize("changed_registry", [0, 1], ids=["primary", "secondary"])
def test_equivalent_pi_registries_keep_both_raw_byte_digests(
    work: _Workspace, cli: CLI, monkeypatch: pytest.MonkeyPatch, changed_registry: int
) -> None:
    work.seed_owned()
    primary, secondary = _affected_models(work)
    registry = json.loads(primary.read_bytes())
    extra = {
        "api": "openai-completions",
        "apiKey": _CRED_REFS[0],
        "baseUrl": f"{_PUBLIC_URL}/extra",
        "models": [{"id": "extra-a"}],
    }
    registry["providers"]["extra"] = extra
    primary.write_bytes(_json_bytes(registry))
    extra["models"][0]["id"] = "extra-b"
    models = registry["providers"][_PROVIDER]["models"]
    models[0]["name"] = "Unrelated display name"
    models.reverse()
    secondary.write_bytes(_json_bytes(registry))
    registries = {path: path.read_bytes() for path in (primary, secondary)}
    assert registries[primary] != registries[secondary]
    config = load_config(work.repo, work.env.env)
    checked = work.adapter.check_multi_instance_models(str(work.repo), work.env.env, config)
    assert checked.ok, checked.reason
    assert checked.models_json_digests == {
        str(path): _sha256(raw) for path, raw in registries.items()
    }

    extra["baseUrl"] = f"{_PUBLIC_URL}/different"
    secondary.write_bytes(_json_bytes(registry))
    before = work.snapshot(primary.parent, secondary.parent, work.env.xdg_state)
    mismatch = cli("sync", "--yes", "--json")
    _assert_exit(mismatch, 4)
    assert json.loads(mismatch.stderr)["error"]["code"] == "multi_instance_models_mismatch"
    assert work.snapshot(primary.parent, secondary.parent, work.env.xdg_state) == before
    secondary.write_bytes(registries[secondary])

    changed = (primary, secondary)[changed_registry]
    model_id = (b"extra-a", b"extra-b")[changed_registry]
    concurrent_bytes = registries[changed].replace(model_id, b"extra-c", 1)
    before = work.snapshot()
    flock = fcntl.flock

    def edit_at_lock(fd: int, operation: int) -> None:
        if operation & fcntl.LOCK_EX and os.path.samestat(os.fstat(fd), work.lock.stat()):
            changed.write_bytes(concurrent_bytes)
        flock(fd, operation)

    with monkeypatch.context() as scoped:
        scoped.setattr(fcntl, "flock", edit_at_lock)
        blocked = cli("sync", "--yes", "--json")

    _assert_exit(blocked, 4)
    assert json.loads(blocked.stderr)["error"]["code"] == "write_snapshot_changed"
    assert work.snapshot() == before
    assert changed.read_bytes() == concurrent_bytes

    synced = cli("sync", "--yes", "--json")

    _assert_exit(synced, 0)
    assert json.loads(synced.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))
    assert {path: path.read_bytes() for path in registries} == registries | {
        changed: concurrent_bytes
    }


@pytest.mark.parametrize(
    ("primary_ids", "secondary_ids", "swap_urls"),
    [
        pytest.param(("alpha-1", "alpha-2"), ("alpha-1", "alpha-2"), True, id="swapped-endpoints"),
        pytest.param(
            ("alpha-1", "alpha-2"), ("alpha-2", "alpha-1"), True, id="reversed-model-order"
        ),
        pytest.param(("Alpha", "alpha"), ("alpha", "Alpha"), False, id="case-distinct-ids"),
    ],
)
def test_multi_instance_model_resolution_mismatch_blocks_sync(
    work: _Workspace,
    cli: CLI,
    primary_ids: tuple[str, str],
    secondary_ids: tuple[str, str],
    swap_urls: bool,
) -> None:
    work.env.write_global_config(
        _PUBLIC_CONFIG
        + f"""
[models.alpha]
remote_id = "alpha"
provider = "{_PROVIDER}"
visibility = "public"
"""
    )
    work.select("alpha")
    work.seed_owned()
    project_models = work.target.with_name("models.json")
    agent_models = work.env.pi_agent_dir / "models.json"
    endpoints = (_PUBLIC_URL, "https://other.sync-fixture.invalid/v1")
    for path, model_ids, urls in (
        (project_models, primary_ids, endpoints),
        (agent_models, secondary_ids, endpoints[::-1] if swap_urls else endpoints),
    ):
        route = {
            "baseUrl": _PUBLIC_URL,
            "api": "openai-completions",
            "apiKey": _CRED_REFS[0],
            "models": [
                {"id": model_id, "name": model_id, "baseUrl": url}
                for model_id, url in zip(model_ids, urls, strict=True)
            ],
        }
        path.write_bytes(_json_bytes({"providers": {_PROVIDER: route}}))
    before = work.snapshot()
    agent_before = _fingerprint(agent_models)

    result = cli("sync", "--yes", "--json")

    _assert_exit(result, 4)
    assert json.loads(result.stderr)["error"]["code"] == "multi_instance_models_mismatch"
    assert work.snapshot() == before
    assert _fingerprint(agent_models) == agent_before

    agent_models.write_bytes(project_models.read_bytes())
    _assert_exit(cli("sync", "--yes"), 0)
    _assert_committed(work, _settings("alpha"))


def _select_fuzzy_chat(work: _Workspace) -> None:
    work.env.write_global_config(
        _PUBLIC_CONFIG
        + f"""
[models.chat]
remote_id = "chat"
provider = "{_PROVIDER}"
visibility = "public"
"""
    )
    work.select("chat")


@pytest.mark.parametrize(
    ("primary_urls", "secondary_urls", "expected_ok"),
    [
        pytest.param(
            ("https://acute.example/v1", "https://grave-a.example/v1"),
            ("https://acute.example/v1", "https://grave-b.example/v1"),
            False,
            id="grave-endpoints-differ",
        ),
        pytest.param(
            ("https://acute-a.example/v1", "https://grave-same.example/v1"),
            ("https://acute-b.example/v1", "https://grave-same.example/v1"),
            True,
            id="acute-endpoints-differ",
        ),
    ],
)
def test_multi_instance_fuzzy_matches_use_secondary_collation(
    work: _Workspace,
    primary_urls: tuple[str, str],
    secondary_urls: tuple[str, str],
    expected_ok: bool,
) -> None:
    _select_fuzzy_chat(work)
    primary, secondary = _affected_models(work)
    registry = json.loads(primary.read_bytes())
    route = registry["providers"][_PROVIDER]
    for path, (acute_url, grave_url) in ((primary, primary_urls), (secondary, secondary_urls)):
        # Keep the saved-default fallback equivalent. Node 24 sorts chat-è after chat-é.
        route["models"] = [
            {"id": "fallback", "baseUrl": _PUBLIC_URL},
            {"id": "chat-é", "baseUrl": acute_url},
            {"id": "chat-è", "baseUrl": grave_url},
        ]
        path.write_bytes(_json_bytes(registry))
    config = load_config(work.repo, work.env.env)

    checked = work.adapter.check_multi_instance_models(str(work.repo), work.env.env, config)

    assert checked.ok is expected_ok, checked.reason
    if not expected_ok:
        assert (
            checked.reason == "affected Pi model registries define conflicting provider endpoints"
        )


def test_multi_instance_fuzzy_matches_respect_effective_locale(work: _Workspace) -> None:
    _select_fuzzy_chat(work)
    primary, secondary = _affected_models(work)
    registry = json.loads(primary.read_bytes())
    route = registry["providers"][_PROVIDER]
    for path, endpoint in (
        (primary, "https://a1.example/v1"),
        (secondary, "https://a2.example/v1"),
    ):
        # Both instances also use the same first model as the saved-default fallback.
        route["models"] = [
            {"id": "chat-z", "baseUrl": "https://z.example/v1"},
            {"id": "chat-ä", "baseUrl": endpoint},
        ]
        path.write_bytes(_json_bytes(registry))
    english_env = work.env.env | {"LANG": "en_US.UTF-8"}
    english_env.pop("LC_ALL")
    swedish_env = english_env | {"LC_ALL": "sv_SE.UTF-8", "LANG": "sv_SE.UTF-8"}
    config = load_config(work.repo, english_env)

    english = work.adapter.check_multi_instance_models(str(work.repo), english_env, config)
    swedish = work.adapter.check_multi_instance_models(str(work.repo), swedish_env, config)

    assert english.ok, english.reason
    assert not swedish.ok
    assert swedish.reason == "affected Pi model registries define conflicting provider endpoints"


def test_multi_instance_fuzzy_numeric_locale_blocks_conflicting_endpoints(work: _Workspace) -> None:
    _select_fuzzy_chat(work)
    primary, secondary = _affected_models(work)
    registry = json.loads(primary.read_bytes())
    route = registry["providers"][_PROVIDER]
    for path, endpoint in (
        (primary, "https://ten-a.example/v1"),
        (secondary, "https://ten-b.example/v1"),
    ):
        route["models"] = [
            {"id": "chat-2", "baseUrl": "https://two.example/v1"},
            {"id": "chat-10", "baseUrl": endpoint},
        ]
        path.write_bytes(_json_bytes(registry))
    english_env = work.env.env | {"LC_ALL": "en_US.UTF-8"}
    numeric_env = english_env | {"LC_ALL": "en-u-kn-true"}
    config = load_config(work.repo, english_env)

    english = work.adapter.check_multi_instance_models(str(work.repo), english_env, config)
    numeric = work.adapter.check_multi_instance_models(str(work.repo), numeric_env, config)

    assert english.ok, english.reason
    assert not numeric.ok
    assert numeric.reason == "affected Pi model registries define conflicting provider endpoints"


@pytest.mark.parametrize(
    ("winner", "primary_loser", "secondary_loser"),
    [
        pytest.param("chat-zz", "chat-aa", "chat-ab", id="different-aliases"),
        pytest.param("chat-ZZ", "chat-z", "chat-z", id="locale-order"),
        pytest.param("chat-A", "chat-a", "chat-a", id="case-order"),
        pytest.param("chat-z", "chat-é", "chat-é", id="accented-loser"),
    ],
)
def test_multi_instance_fuzzy_matches_with_equivalent_winners_allow_sync(
    work: _Workspace, cli: CLI, winner: str, primary_loser: str, secondary_loser: str
) -> None:
    _select_fuzzy_chat(work)
    work.seed_owned()
    primary, secondary = _affected_models(work)
    registry = json.loads(primary.read_bytes())
    route = registry["providers"][_PROVIDER]
    # Keep the saved-default fallback equivalent while varying the fuzzy candidates.
    for path, loser, loser_url in (
        (primary, primary_loser, "https://loser.example/v1"),
        (secondary, secondary_loser, "https://other-loser.example/v1"),
    ):
        route["models"] = [
            {"id": "fallback", "baseUrl": _PUBLIC_URL},
            {"id": loser, "baseUrl": loser_url},
            {"id": winner, "baseUrl": "https://winner.example/v1"},
        ]
        path.write_bytes(_json_bytes(registry))
    config = load_config(work.repo, work.env.env)
    checked = work.adapter.check_multi_instance_models(str(work.repo), work.env.env, config)
    assert checked.ok, checked.reason
    models_before = (_fingerprint(primary), _fingerprint(secondary))

    result = cli("sync", "--yes", "--json")

    _assert_exit(result, 0)
    assert json.loads(result.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings("chat")
    _assert_committed(work, _settings("chat"))
    assert (_fingerprint(primary), _fingerprint(secondary)) == models_before

    route["models"][-1]["baseUrl"] = "https://conflict.example/v1"
    secondary.write_bytes(_json_bytes(registry))
    checked = work.adapter.check_multi_instance_models(str(work.repo), work.env.env, config)
    assert not checked.ok


@pytest.mark.parametrize("ambiguous_id", ["chat-ß", "chat-ж"], ids=["sharp-s", "cyrillic"])
def test_multi_instance_fuzzy_collation_ambiguity_blocks_conflicting_endpoints(
    work: _Workspace, ambiguous_id: str
) -> None:
    _select_fuzzy_chat(work)
    primary, secondary = _affected_models(work)
    registry = json.loads(primary.read_bytes())
    models = [
        {"id": "chat-a", "baseUrl": _PUBLIC_URL},
        {"id": ambiguous_id, "baseUrl": _PUBLIC_URL},
    ]
    registry["providers"][_PROVIDER]["models"] = models
    config = load_config(work.repo, work.env.env)
    for path in (primary, secondary):
        path.write_bytes(_json_bytes(registry))
    checked = work.adapter.check_multi_instance_models(str(work.repo), work.env.env, config)
    assert checked.ok, checked.reason

    # Both instances agree on the same registry, but the winner changes the endpoint.
    models[1]["baseUrl"] = "https://other.example/v1"
    for path in (primary, secondary):
        path.write_bytes(_json_bytes(registry))

    checked = work.adapter.check_multi_instance_models(str(work.repo), work.env.env, config)

    assert not checked.ok


@pytest.mark.parametrize("secondary_registry", [False, True], ids=["absent", "omits-openai"])
def test_multi_instance_bundled_fallback_compares_native_url(
    work: _Workspace, cli: CLI, secondary_registry: bool
) -> None:
    work.env.write_global_config(
        _PUBLIC_CONFIG
        + """
[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://api.openai.com/v1"
visibility = "public"

[models.bundled]
remote_id = "gpt-5.5"
provider = "openai"
visibility = "public"
"""
    )
    work.select("bundled")
    work.seed_owned()
    primary, secondary = _affected_models(work)
    registry = json.loads(primary.read_bytes())
    openai = {"baseUrl": "https://api.openai.com/v1/", "apiKey": _CRED_REFS[0]}
    registry["providers"]["openai"] = openai
    primary.write_bytes(_json_bytes(registry))
    if not secondary_registry:
        secondary.unlink()
    config = load_config(work.repo, work.env.env)
    registries = (primary, secondary) if secondary_registry else (primary,)
    expected_digests = {str(path): _sha256(path.read_bytes()) for path in registries}
    checked = work.adapter.check_multi_instance_models(str(work.repo), work.env.env, config)
    assert checked.ok, checked.reason
    assert checked.models_json_digests == expected_digests

    openai["baseUrl"] = "https://proxy.example/v1"
    primary.write_bytes(_json_bytes(registry))
    checked = work.adapter.check_multi_instance_models(str(work.repo), work.env.env, config)
    assert not checked.ok
    roots = (primary.parent, secondary.parent, work.env.xdg_state)
    before = work.snapshot(*roots)

    result = cli("sync", "--yes", "--json")

    _assert_exit(result, 4)
    assert json.loads(result.stderr)["error"]["code"] == "multi_instance_models_mismatch"
    assert not work.lock.exists()
    assert work.snapshot(*roots) == before


def test_multi_instance_display_name_override_mismatch_blocks_sync(
    work: _Workspace, cli: CLI
) -> None:
    work.env.write_global_config(
        _PUBLIC_CONFIG
        + f"""
[models.pick-me]
remote_id = "pick-me"
provider = "{_PROVIDER}"
visibility = "public"
"""
    )
    work.select("pick-me")
    work.seed_owned()
    primary, secondary = _affected_models(work)
    registry = json.loads(primary.read_bytes())
    route = registry["providers"][_PROVIDER]
    route["models"][0]["baseUrl"] = f"{_PUBLIC_URL}/one"
    route["models"][1]["baseUrl"] = f"{_PUBLIC_URL}/two"
    for path, model_id in ((primary, _OLD), (secondary, _NEW)):
        route["modelOverrides"] = {model_id: {"name": "pick-me"}}
        path.write_bytes(_json_bytes(registry))
    before = work.snapshot()
    models_before = (_fingerprint(primary), _fingerprint(secondary))

    result = cli("sync", "--yes", "--json")

    _assert_exit(result, 4)
    assert json.loads(result.stderr)["error"]["code"] == "multi_instance_models_mismatch"
    assert work.snapshot() == before
    assert (_fingerprint(primary), _fingerprint(secondary)) == models_before

    secondary.write_bytes(primary.read_bytes())
    _assert_exit(cli("sync", "--yes"), 0)
    _assert_committed(work, _settings("pick-me"))


def test_multi_instance_override_key_order_and_bundled_thinking_override(
    work: _Workspace, cli: CLI
) -> None:
    work.env.write_global_config(
        _PUBLIC_CONFIG
        + f"""
[models.display-high]
remote_id = "display:high"
provider = "{_PROVIDER}"
visibility = "public"
"""
    )
    work.select("display-high")
    work.seed_owned()
    primary, secondary = _affected_models(work)
    base_registry = json.loads(primary.read_bytes())
    route = base_registry["providers"][_PROVIDER]
    route["models"][0] = {"id": "display", "name": "display", "baseUrl": f"{_PUBLIC_URL}/one"}
    route["baseUrl"] = f"{_PUBLIC_URL}/two"

    # Unlisted override changing display:high resolution in only one registry must block sync.
    route["modelOverrides"] = {"bundled-model": {"name": "display:high"}}
    primary.write_bytes(_json_bytes(base_registry))
    route["modelOverrides"] = {}
    secondary.write_bytes(_json_bytes(base_registry))
    before = work.snapshot()
    blocked = cli("sync", "--yes", "--json")
    _assert_exit(blocked, 4)
    assert json.loads(blocked.stderr)["error"]["code"] == "multi_instance_models_mismatch"
    assert work.snapshot() == before

    # Equivalent modelOverrides maps in different key order must be treated as compatible.
    route["modelOverrides"] = {"alpha": {"name": "one"}, "beta": {"name": "two"}}
    primary.write_bytes(_json_bytes(base_registry))
    route["modelOverrides"] = {"beta": {"name": "two"}, "alpha": {"name": "one"}}
    secondary.write_bytes(_json_bytes(base_registry))
    _assert_exit(cli("sync", "--yes"), 0)
    _assert_committed(work, _settings("display:high"))


def test_multi_instance_repeated_builtin_model_id_retains_first_url(
    work: _Workspace, cli: CLI
) -> None:
    work.seed_owned()
    primary, secondary = _affected_models(work)
    for path, suffix in ((primary, "one"), (secondary, "two")):
        registry = {
            "providers": {
                "openai": {
                    "apiKey": _CRED_REFS[0],
                    "models": [
                        {"id": "gpt-5.5", "baseUrl": f"{_PUBLIC_URL}/{suffix}"},
                        {"id": "gpt-5.5"},
                    ],
                }
            }
        }
        path.write_bytes(_json_bytes(registry))
    before = work.snapshot()

    blocked = cli("sync", "--yes", "--json")

    _assert_exit(blocked, 4)
    assert json.loads(blocked.stderr)["error"]["code"] == "multi_instance_models_mismatch"
    assert work.snapshot() == before


@pytest.mark.parametrize("command", ["sync", "recover"])
def test_single_pi_registry_allows_model_endpoint_override(
    work: _Workspace, cli: CLI, command: str
) -> None:
    models = _models_file(work.env.pi_agent_dir, _PUBLIC_URL)
    registry = json.loads(models.read_bytes())
    registry["providers"][_PROVIDER]["models"][1]["baseUrl"] = (
        "https://model.sync-fixture.invalid/v1"
    )
    models.write_bytes(_json_bytes(registry))
    models_before = _fingerprint(models)
    if command == "sync":
        work.seed_owned()
        result = cli("sync", "--yes", "--json")
    else:
        _interrupted_write(work, published=True)
        result = cli("recover", "--json")

    _assert_exit(result, 0)
    assert json.loads(result.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))
    assert _fingerprint(models) == models_before


def test_non_tty_noop_without_yes_writes_nothing(work: _Workspace, cli: CLI) -> None:
    work.select(_OLD)
    work.seed_owned()
    before = work.snapshot()

    _assert_exit(cli("sync"), 0)

    assert work.snapshot() == before


@pytest.mark.parametrize("native_exists", [False, True], ids=["all-ignore", "all-unmanaged"])
def test_undeclared_pi_sync_is_read_only(
    work: _Workspace, production_pi_cli: CLI, native_exists: bool
) -> None:
    work.select(None)
    if native_exists:
        work.target.write_bytes(_json_bytes(_settings()))
    else:
        work.target.parent.rmdir()
    before = work.snapshot(work.env.xdg_state)
    repo_before = _fingerprint(work.repo)

    result = production_pi_cli("sync", "--yes", "--json")

    _assert_exit(result, 0)
    assert json.loads(result.stdout)["status"] == "noop"
    assert work.target.parent.exists() is native_exists
    assert not work.lock.exists()
    assert _fingerprint(work.repo) == repo_before
    assert work.snapshot(work.env.xdg_state) == before


@pytest.fixture
def pi_sync_subdir(work: _Workspace, pinned_pi_binary: Path) -> Path:
    sub = work.repo / "sub"
    sub.mkdir()
    tools = pinned_pi_binary.parent.rename(sub / "tools")
    (tools / "pi").symlink_to(pinned_pi_binary.name)
    return sub


def test_pi_sync_from_subdirectory_with_relative_path(
    work: _Workspace, pi_sync_subdir: Path
) -> None:
    sub = pi_sync_subdir
    env = work.env.env | {"PATH": "tools:/usr/bin:/bin"}
    work.target.write_bytes(b"{}\n")
    work.select(None)
    before = work.snapshot(work.env.xdg_state, sub)
    args = ["sync", "--host", "pi", "--yes", "--json"]
    for path in (f"{sub / 'tools'}:/usr/bin:/bin", env["PATH"]):
        noop = run_sheba_subprocess(args, env | {"PATH": path}, cwd=sub, stdin_text="")

        _assert_exit(noop, ExitCode.SUCCESS)
        assert json.loads(noop.stdout)["status"] == "noop"
        assert work.snapshot(work.env.xdg_state, sub) == before

    work.select(_NEW)
    committed = run_sheba_subprocess(args, env, cwd=sub, stdin_text="")

    _assert_exit(committed, ExitCode.SUCCESS)
    assert json.loads(committed.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))
    assert not (sub / ".pi").exists()


def test_pi_write_window_from_subdirectory_checks_root_lock(
    work: _Workspace, pi_sync_subdir: Path
) -> None:
    sub = pi_sync_subdir
    env = work.env.env | {"PATH": "tools:/usr/bin:/bin"}
    absolute_env = env | {"PATH": f"{sub / 'tools'}:/usr/bin:/bin"}
    work.target.write_bytes(b"{}\n")
    adapter = PiAdapter()

    assert adapter.verify_write_window(str(sub), _A, env)
    with adapter.acquire_write_window(str(work.repo), _A, absolute_env):
        assert work.target.with_suffix(".json.lock").is_dir()
        assert not adapter.verify_write_window(str(sub), _A, env)


def test_pi_write_window_from_subdirectory_stays_active_and_releases_root_lock(
    work: _Workspace, pi_sync_subdir: Path
) -> None:
    sub = pi_sync_subdir
    env = work.env.env | {"PATH": "tools:/usr/bin:/bin"}
    work.target.write_bytes(b"{}\n")
    settings_lock = work.target.with_suffix(".json.lock")
    adapter = PiAdapter()

    assert adapter.verify_write_window(str(sub), _A, env) is True
    with adapter.acquire_write_window(str(sub), _A, env):
        assert settings_lock.is_dir()
        assert not (sub / ".pi").exists()
        adapter.require_active_write_window()
    assert not settings_lock.exists()

    committed = run_sheba_subprocess(
        ["sync", "--host", "pi", "--yes", "--json"], env, cwd=sub, stdin_text=""
    )

    _assert_exit(committed, ExitCode.SUCCESS)
    assert json.loads(committed.stdout)["status"] == "committed"


@pytest.mark.usefixtures("pinned_pi_binary")
def test_pi_sync_from_subdirectory_checks_relative_agent_dir(work: _Workspace) -> None:
    sub = work.repo / "sub"
    sub.mkdir()
    _models_file(work.target.parent, _PUBLIC_URL)
    _models_file(sub / "rel-agent", "https://other.sync-fixture.invalid/v1")
    env = work.env.env | {"PI_CODING_AGENT_DIR": "rel-agent"}
    work.target.write_bytes(b"{}\n")
    before = work.snapshot(work.env.xdg_state, sub)

    denied = run_sheba_subprocess(
        ["sync", "--host", "pi", "--yes", "--json"], env, cwd=sub, stdin_text=""
    )

    _assert_exit(denied, ExitCode.CONFLICT_OR_DENIED)
    assert json.loads(denied.stderr)["error"]["code"] == "multi_instance_models_mismatch"
    assert work.snapshot(work.env.xdg_state, sub) == before


def test_pi_sync_previews_utf16_package_metadata(work: _Workspace, pinned_pi_binary: Path) -> None:
    work.seed_owned()
    package = pinned_pi_binary.with_name("package.json")
    utf8 = package.read_bytes()
    # Node rejects a UTF-16 package.json with ERR_INVALID_PACKAGE_CONFIG.
    package.write_bytes(utf8.decode("utf-8").encode("utf-16"))
    args = ["sync", "--host", "pi", "--json"]
    before = work.snapshot(work.env.xdg_state)

    preview = run_sheba_subprocess(args, work.env.env, cwd=work.repo, stdin_text="")

    _assert_exit(preview, ExitCode.CONFLICT_OR_DENIED)
    assert json.loads(preview.stdout)["status"] == "preview"
    assert not preview.stderr
    assert work.snapshot(work.env.xdg_state) == before

    package.write_bytes(utf8)
    confirmation = run_sheba_subprocess(args, work.env.env, cwd=work.repo, stdin_text="")

    _assert_exit(confirmation, ExitCode.CONFLICT_OR_DENIED)
    assert json.loads(confirmation.stderr)["error"]["code"] == "confirmation_required"
    assert not confirmation.stdout
    assert work.snapshot(work.env.xdg_state) == before

    committed = run_sheba_subprocess([*args, "--yes"], work.env.env, cwd=work.repo, stdin_text="")

    _assert_exit(committed, ExitCode.SUCCESS)
    assert json.loads(committed.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_pi_sync_previews_nonfinite_package_metadata(
    work: _Workspace, pinned_pi_binary: Path, constant: str
) -> None:
    work.target.write_bytes(b"{}\n")
    package = pinned_pi_binary.with_name("package.json")
    valid_metadata = package.read_bytes()
    metadata = json.loads(valid_metadata)
    metadata["fixtureNumber"] = float(constant)
    package.write_bytes(_json_bytes(metadata))
    before = work.snapshot(work.env.xdg_state)
    args = ["sync", "--host", "pi", "--json"]

    for argv in (args, [*args, "--yes"]):
        preview = run_sheba_subprocess(argv, work.env.env, cwd=work.repo, stdin_text="yes\n")

        _assert_exit(preview, ExitCode.CONFLICT_OR_DENIED)
        assert json.loads(preview.stdout)["status"] == "preview"
        assert not preview.stderr
        assert not work.ledger.exists()
        assert work.snapshot(work.env.xdg_state) == before

    package.write_bytes(valid_metadata)
    committed = run_sheba_subprocess([*args, "--yes"], work.env.env, cwd=work.repo, stdin_text="")

    _assert_exit(committed, ExitCode.SUCCESS)
    assert json.loads(committed.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))


def test_pi_sync_previews_plain_text_entrypoint(work: _Workspace, pinned_pi_binary: Path) -> None:
    work.target.write_bytes(b"{}\n")
    valid_executable = pinned_pi_binary.read_bytes()
    pinned_pi_binary.write_bytes(b"exit 0\n")
    pinned_pi_binary.chmod(0o755)
    before = work.snapshot(work.env.xdg_state)
    adapter = PiAdapter()
    args = ["sync", "--host", "pi", "--yes", "--json"]

    assert not adapter.verify_write_window(str(work.repo), _A, dict(work.env.env))
    preview = run_sheba_subprocess(args, work.env.env, cwd=work.repo, stdin_text="")

    _assert_exit(preview, ExitCode.CONFLICT_OR_DENIED)
    assert json.loads(preview.stdout)["status"] == "preview"
    assert not preview.stderr
    assert not work.ledger.exists()
    assert work.snapshot(work.env.xdg_state) == before

    pinned_pi_binary.write_bytes(valid_executable)
    assert adapter.verify_write_window(str(work.repo), _A, dict(work.env.env))
    committed = run_sheba_subprocess(args, work.env.env, cwd=work.repo, stdin_text="")

    _assert_exit(committed, ExitCode.SUCCESS)
    assert json.loads(committed.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))


def _linux_elf(
    *,
    elf_type: int = 2,
    interpreter: Path | None = None,
    incompatible_machine: bool = False,
    zero_phdrs: bool = False,
    include_load: bool = True,
) -> bytes:
    """Build a synthetic ELF using the running Python executable's ABI."""
    with Path(sys.executable).open("rb") as native:
        native_header = native.read(64)
    is_64 = native_header[4] == 2
    endian = "<" if native_header[5] == 1 else ">"
    address = "Q" if is_64 else "I"
    ehdr = struct.Struct(f"{endian}16sHHI{address * 3}I6H")
    phdr = struct.Struct(f"{endian}II6Q" if is_64 else f"{endian}8I")
    ident, _, machine, version, _, _, _, flags, *_ = ehdr.unpack_from(native_header)
    if incompatible_machine:
        machine = 62 if machine in (40, 183) else 183

    pathname = os.fsencode(interpreter) + b"\0" if interpreter is not None else b""
    phnum = 0 if zero_phdrs else 1 + bool(pathname)
    header = ehdr.pack(
        ident,
        elf_type,
        machine,
        version,
        0,
        ehdr.size,
        0,
        flags,
        ehdr.size,
        phdr.size,
        phnum,
        0,
        0,
        0,
    )
    if zero_phdrs:
        return header

    def segment(kind: int, flags: int, offset: int, vaddr: int, size: int) -> bytes:
        fields = (offset, vaddr, vaddr, size, size)
        if is_64:
            return phdr.pack(kind, flags, *fields, 1)
        return phdr.pack(kind, *fields, flags, 1)

    # PT_INTERP, when present, comes first and points past the program headers.
    pathname_offset = ehdr.size + phnum * phdr.size
    interp = segment(3, 4, pathname_offset, 0, len(pathname)) if pathname else b""
    payload_offset = pathname_offset + len(pathname)
    if include_load:
        load = segment(1, 5, 0, 0x400000, payload_offset)
        return header + interp + load + pathname

    note = struct.pack(f"{endian}III4s", 4, 0, 1, b"TST\0")
    note_segment = segment(4, 4, payload_offset, 0, len(note))
    return header + interp + note_segment + pathname + note


def _assert_pi_sync_preview(work: _Workspace) -> None:
    before = work.snapshot(work.env.xdg_state)
    assert not PiAdapter().verify_write_window(str(work.repo), _A, dict(work.env.env))
    preview = run_sheba_subprocess(
        ["sync", "--host", "pi", "--yes", "--json"], work.env.env, cwd=work.repo, stdin_text=""
    )

    _assert_exit(preview, ExitCode.CONFLICT_OR_DENIED)
    assert json.loads(preview.stdout)["status"] == "preview"
    assert work.target.read_bytes() == b"{}\n"
    assert not work.ledger.exists()
    assert work.snapshot(work.env.xdg_state) == before


def _assert_pi_sync_commit(work: _Workspace) -> None:
    assert PiAdapter().verify_write_window(str(work.repo), _A, dict(work.env.env))
    committed = run_sheba_subprocess(
        ["sync", "--host", "pi", "--yes", "--json"], work.env.env, cwd=work.repo, stdin_text=""
    )

    _assert_exit(committed, ExitCode.SUCCESS)
    assert json.loads(committed.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))


@pytest.mark.parametrize(
    ("shell_root", "assert_sync"),
    [
        pytest.param("agent", _assert_pi_sync_commit, id="configured-shell-present"),
        pytest.param("old", _assert_pi_sync_preview, id="caller-shell-only"),
    ],
)
def test_pi_sync_checks_interpreter_in_configured_agent_dir(
    work: _Workspace,
    pinned_pi_binary: Path,
    shell_root: str,
    assert_sync: Callable[[_Workspace], None],
) -> None:
    henv = work.env
    agent = henv.root / "agent"
    old = henv.root / "old"
    agent.mkdir(mode=0o700)
    old.mkdir(mode=0o700)
    shell_dir = henv.root / shell_root / "bin"
    shell_dir.mkdir()
    (shell_dir / "sh").symlink_to("/bin/sh")
    henv.env["PI_CODING_AGENT_DIR"] = str(old)
    henv.write_host_toml(
        _MACHINE_CONFIG + f"\n[hosts.pi]\nbinary = {json.dumps(str(pinned_pi_binary))}\n"
        f"agent_dir = {json.dumps(str(agent))}\n"
    )

    pinned_pi_binary.write_bytes(b"#!/usr/bin/env node\n")
    node = henv.root / "tools" / "node"
    node.write_bytes(b"#!/usr/bin/env -S ${PI_CODING_AGENT_DIR}/bin/sh\n")
    node.chmod(0o700)
    work.target.write_bytes(b"{}\n")

    assert_sync(work)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux binfmt_script trailing whitespace rules")
@pytest.mark.parametrize(
    ("ending", "assert_sync"),
    [
        pytest.param(b"", _assert_pi_sync_commit, id="eof"),
        pytest.param(b"\x00unused\n", _assert_pi_sync_commit, id="nul"),
        pytest.param(b"\n", _assert_pi_sync_preview, id="lf"),
    ],
)
def test_pi_sync_with_trailing_space_in_env_shebang(
    work: _Workspace,
    pinned_pi_binary: Path,
    ending: bytes,
    assert_sync: Callable[[_Workspace], None],
) -> None:
    work.target.write_bytes(b"{}\n")
    (work.env.root / "tools" / "p53-runner ").symlink_to("/bin/true")
    pinned_pi_binary.write_bytes(b"#!/usr/bin/env p53-runner " + ending)

    assert_sync(work)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux shebang argument rules")
@pytest.mark.parametrize(
    ("payload", "assert_sync"),
    [
        pytest.param(b"\r/bin/sh", _assert_pi_sync_commit, id="leading-cr"),
        pytest.param(b"\v/bin/sh", _assert_pi_sync_commit, id="leading-vt"),
        pytest.param(b"\f/bin/sh", _assert_pi_sync_commit, id="leading-ff"),
        pytest.param(b"FOO=1 \r/bin/sh", _assert_pi_sync_preview, id="cr-after-assignment"),
    ],
)
def test_pi_sync_with_gnu_env_split_string_whitespace(
    work: _Workspace,
    pinned_pi_binary: Path,
    payload: bytes,
    assert_sync: Callable[[_Workspace], None],
) -> None:
    if not os.access("/usr/bin/env", os.X_OK):
        pytest.skip("requires /usr/bin/env")
    probe = subprocess.run(
        ["/usr/bin/env", "-S", "--version"],
        env=work.env.env,
        capture_output=True,
        check=False,
        timeout=5,
    )
    if probe.returncode != 0 or b"GNU coreutils" not in probe.stdout:
        pytest.skip("requires GNU env with -S support")

    work.target.write_bytes(b"{}\n")
    pinned_pi_binary.write_bytes(b"#!/usr/bin/env -S " + payload + b"\n")

    assert_sync(work)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux BINPRM_BUF_SIZE=256 NUL rules")
@pytest.mark.parametrize(
    ("shebang", "runner", "assert_sync"),
    [
        pytest.param(
            b"#!/usr/bin/env".ljust(244) + b"p53-runner \0",
            "p53-runner ",
            _assert_pi_sync_preview,
            id="nul-at-255-spaced-runner",
        ),
        pytest.param(
            b"#!/usr/bin/env".ljust(244) + b"p53-runner \0",
            "p53-runner",
            _assert_pi_sync_commit,
            id="nul-at-255-bare-runner",
        ),
        pytest.param(
            b"#!/usr/bin/env".ljust(243) + b"p53-runner \0\0",
            "p53-runner ",
            _assert_pi_sync_commit,
            id="nul-at-254-spaced-runner",
        ),
    ],
)
def test_pi_sync_with_nul_at_end_of_shebang_buffer(
    work: _Workspace,
    pinned_pi_binary: Path,
    shebang: bytes,
    runner: str,
    assert_sync: Callable[[_Workspace], None],
) -> None:
    work.target.write_bytes(b"{}\n")
    (work.env.root / "tools" / runner).symlink_to("/bin/true")
    pinned_pi_binary.write_bytes(shebang)

    assert_sync(work)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux BINPRM_BUF_SIZE=256 NUL rules")
def test_pi_sync_with_early_nul_in_full_shebang_buffer(
    work: _Workspace, pinned_pi_binary: Path
) -> None:
    work.target.write_bytes(b"{}\n")
    pinned_pi_binary.write_bytes(b"#!/bin/true\x00" + b"x" * 256)

    _assert_pi_sync_commit(work)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux BINPRM_BUF_SIZE=256 rules")
def test_pi_sync_with_shebang_argument_at_end_of_kernel_buffer(
    work: _Workspace, pinned_pi_binary: Path
) -> None:
    work.target.write_bytes(b"{}\n")
    pinned_pi_binary.write_bytes(b"#!/bin/true".ljust(255) + b"x\n")

    _assert_pi_sync_commit(work)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux BINPRM_BUF_SIZE=256 rules")
def test_pi_sync_requires_shebang_terminator_in_kernel_buffer(
    work: _Workspace, pinned_pi_binary: Path
) -> None:
    work.target.write_bytes(b"{}\n")
    interpreter_dir = work.env.root / "tools"
    prefix_size = len(os.fsencode(interpreter_dir)) + 1

    # The newline is outside the kernel buffer at byte 256, and inside at byte 255.
    for path_size, assert_sync in ((254, _assert_pi_sync_preview), (253, _assert_pi_sync_commit)):
        interpreter = interpreter_dir / ("x" * (path_size - prefix_size))
        path = os.fsencode(interpreter)
        assert len(path) == path_size
        interpreter.symlink_to("/bin/true")
        pinned_pi_binary.write_bytes(b"#!" + path + b"\n")
        assert_sync(work)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux ELF PT_INTERP check")
def test_pi_sync_requires_elf_dynamic_loader(work: _Workspace, pinned_pi_binary: Path) -> None:
    work.target.write_bytes(b"{}\n")
    loader = work.env.root / "loader"
    pinned_pi_binary.write_bytes(_linux_elf(interpreter=loader))
    _assert_pi_sync_preview(work)

    loader.write_bytes(_linux_elf(elf_type=3))
    loader.chmod(0o755)
    _assert_pi_sync_commit(work)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux ELF ABI check")
@pytest.mark.parametrize("incompatible_component", ["executable", "loader"])
def test_pi_sync_previews_incompatible_elf_machine(
    work: _Workspace, pinned_pi_binary: Path, incompatible_component: str
) -> None:
    work.target.write_bytes(b"{}\n")
    if incompatible_component == "loader":
        loader = work.env.root / "loader"
        loader.write_bytes(_linux_elf(elf_type=3, incompatible_machine=True))
        loader.chmod(0o755)
        pinned_pi_binary.write_bytes(_linux_elf(interpreter=loader))
    else:
        pinned_pi_binary.write_bytes(_linux_elf(incompatible_machine=True))

    _assert_pi_sync_preview(work)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux ELF ABI check")
def test_pi_sync_previews_elf_with_zero_program_headers(
    work: _Workspace, pinned_pi_binary: Path
) -> None:
    work.target.write_bytes(b"{}\n")
    pinned_pi_binary.write_bytes(_linux_elf(zero_phdrs=True))

    _assert_pi_sync_preview(work)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux ELF PT_LOAD check")
@pytest.mark.parametrize("component", ["executable", "loader"])
def test_pi_sync_previews_elf_without_load_segment(
    work: _Workspace, pinned_pi_binary: Path, component: str
) -> None:
    work.target.write_bytes(b"{}\n")
    if component == "loader":
        loader = work.env.root / "loader"
        loader.write_bytes(_linux_elf(elf_type=3, include_load=False))
        loader.chmod(0o755)
        pinned_pi_binary.write_bytes(_linux_elf(interpreter=loader))
    else:
        pinned_pi_binary.write_bytes(_linux_elf(include_load=False))

    _assert_pi_sync_preview(work)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux ELF ABI check")
@pytest.mark.parametrize("multicall_name", ["busybox", "toybox"])
def test_pi_sync_previews_non_gnu_env_split_string(
    work: _Workspace, pinned_pi_binary: Path, multicall_name: str
) -> None:
    work.target.write_bytes(b"{}\n")
    multicall = work.env.root / "tools" / multicall_name
    multicall.write_bytes(_linux_elf())
    multicall.chmod(0o755)
    env = multicall.with_name("env")
    env.symlink_to(multicall.name)

    pinned_pi_binary.write_text(f"#!{env} -S /bin/true\n", encoding="utf-8")
    _assert_pi_sync_preview(work)

    pinned_pi_binary.write_text(f"#!{env} /bin/true\n", encoding="utf-8")
    _assert_pi_sync_commit(work)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux ELF PT_INTERP check")
@pytest.mark.parametrize("bad_loader", ["read-only-loader", "non-directory-ancestor"])
def test_pi_sync_env_falls_back_after_unusable_elf_loader(
    work: _Workspace, pinned_pi_binary: Path, bad_loader: str
) -> None:
    work.target.write_bytes(b"{}\n")
    loader = work.env.root / "loader"
    loader.write_bytes(_linux_elf(elf_type=3))
    if bad_loader == "read-only-loader":
        loader.chmod(0o444)
    else:
        loader /= "ld.so"
    first_node = work.env.root / "tools" / "node"
    first_node.write_bytes(_linux_elf(interpreter=loader))
    first_node.chmod(0o755)
    pinned_pi_binary.write_bytes(b"#!/usr/bin/env node\n")
    _assert_pi_sync_preview(work)

    fallback = work.env.root / "fallback"
    fallback.mkdir()
    (fallback / "node").symlink_to("/bin/true")
    work.env.env["PATH"] += os.pathsep + str(fallback)
    _assert_pi_sync_commit(work)


def test_pi_sync_admits_shell_interpreter_symlink_named_env(
    work: _Workspace, pinned_pi_binary: Path
) -> None:
    work.target.write_bytes(b"{}\n")
    interpreter = work.env.root / "tools" / "env"
    interpreter.symlink_to("/bin/sh")
    pinned_pi_binary.write_text(f"#!{interpreter}\nexit 0\n", encoding="utf-8")

    assert PiAdapter().verify_write_window(str(work.repo), _A, dict(work.env.env))
    committed = run_sheba_subprocess(
        ["sync", "--host", "pi", "--yes", "--json"], work.env.env, cwd=work.repo, stdin_text=""
    )

    _assert_exit(committed, ExitCode.SUCCESS)
    assert json.loads(committed.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))


@pytest.mark.parametrize("script_count", [5, 6], ids=["five-scripts", "six-scripts"])
def test_pi_sync_respects_shebang_recursion_limit(
    work: _Workspace, pinned_pi_binary: Path, script_count: int
) -> None:
    work.target.write_bytes(b"{}\n")
    interpreter = Path("/bin/true")
    for index in range(script_count - 1, 0, -1):
        wrapper = work.env.root / "tools" / f"w{index}"
        wrapper.write_text(f"#!{interpreter}\n", encoding="utf-8")
        wrapper.chmod(0o755)
        interpreter = wrapper
    pinned_pi_binary.write_text(f"#!{interpreter}\n", encoding="utf-8")
    before = work.snapshot(work.env.xdg_state)

    admitted = script_count == 5
    assert PiAdapter().verify_write_window(str(work.repo), _A, dict(work.env.env)) is admitted
    result = run_sheba_subprocess(
        ["sync", "--host", "pi", "--yes", "--json"], work.env.env, cwd=work.repo, stdin_text=""
    )

    if admitted:
        _assert_exit(result, ExitCode.SUCCESS)
        assert json.loads(result.stdout)["status"] == "committed"
        assert json.loads(work.target.read_bytes()) == _settings(_NEW)
        _assert_committed(work, _settings(_NEW))
    else:
        _assert_exit(result, ExitCode.CONFLICT_OR_DENIED)
        assert json.loads(result.stdout)["status"] == "preview"
        assert not work.ledger.exists()
        assert work.snapshot(work.env.xdg_state) == before


def test_pi_sync_admits_package_with_ancillary_metadata(
    work: _Workspace, pinned_pi_binary: Path
) -> None:
    package = pinned_pi_binary.parent
    dist = package / "dist"
    bundle = dist / "bundle"
    bundle.mkdir(parents=True)
    executable = pinned_pi_binary.rename(bundle / "cli.js")
    pi = work.env.root / "tools" / "pi"
    pi.unlink()
    pi.symlink_to(executable)
    package_json = package / "package.json"
    metadata = json.loads(package_json.read_bytes())
    metadata["bin"]["pi"] = "dist/bundle/cli.js"
    package_json.write_bytes(_json_bytes(metadata))
    (dist / "package.json").write_bytes(_json_bytes({"type": "module"}))
    work.target.write_bytes(b"{}\n")

    assert PiAdapter().verify_write_window(str(work.repo), _A, dict(work.env.env))
    committed = run_sheba_subprocess(
        ["sync", "--host", "pi", "--yes", "--json"], work.env.env, cwd=work.repo, stdin_text=""
    )

    _assert_exit(committed, ExitCode.SUCCESS)
    assert json.loads(committed.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))


@pytest.mark.usefixtures("pinned_codex_target")
@pytest.mark.parametrize("host", ["pi", "codex"])
def test_package_metadata_read_error_exits_six(
    work: _Workspace, production_pi_cli: CLI, monkeypatch: pytest.MonkeyPatch, host: str
) -> None:
    work.select(None)
    monkeypatch.setattr(codex_host, "_SYSTEM_POLICY_DIR", str(work.env.root / "system-codex"))
    package = (work.env.root / "tools" / host).resolve().with_name("package.json")
    package_info = package.stat()
    args = ("sync", "--yes", "--json") if host == "pi" else ("check", "--json")
    before = work.snapshot(work.env.xdg_state)
    assert not work.target.exists()

    control = production_pi_cli(*args, host=host)

    _assert_exit(control, ExitCode.SUCCESS)
    report = json.loads(control.stdout)
    if host == "pi":
        assert report["status"] == "noop"
    else:
        assert report["readiness"]["host_binary"] == {
            "status": "available",
            "version": get_adapter("codex").capability().pinned_version,
        }
    assert work.snapshot(work.env.xdg_state) == before

    read = os.read
    failures = 0

    def read_with_fault(fd: int, size: int) -> bytes:
        nonlocal failures
        if os.path.samestat(os.fstat(fd), package_info):
            failures += 1
            raise OSError(errno.EIO, "injected package metadata read failure")
        return read(fd, size)

    with monkeypatch.context() as fault:
        fault.setattr(os, "read", read_with_fault)
        result = production_pi_cli(*args, host=host)

    assert failures == 1
    assert result.returncode == ExitCode.IO_OR_CORRUPT_STATE, result
    assert not result.stdout
    assert json.loads(result.stderr)["error"]["code"] == "unsafe_path"
    assert work.snapshot(work.env.xdg_state) == before


@pytest.mark.parametrize("plan", ["create", "update"])
def test_non_tty_planned_writes_require_yes(work: _Workspace, cli: CLI, plan: str) -> None:
    if plan == "update":
        work.seed_owned()
    before = work.snapshot()

    _assert_exit(cli("sync"), 4)
    assert not work.adapter.window_requests
    assert work.snapshot() == before

    _assert_exit(cli("sync", "--yes"), 0)
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))


@pytest.mark.skipif(os.name != "posix", reason="requires a POSIX terminal")
@pytest.mark.usefixtures("pinned_pi_binary")
@pytest.mark.parametrize(
    ("terminal_errno", "exit_code", "error_code"),
    [
        pytest.param(errno.EIO, ExitCode.IO_OR_CORRUPT_STATE, "input_io_error", id="eio"),
        pytest.param(
            errno.ENOTTY, ExitCode.CONFLICT_OR_DENIED, "confirmation_required", id="enotty"
        ),
    ],
)
def test_sync_classifies_terminal_ioctl_error(
    work: _Workspace,
    capsys: pytest.CaptureFixture[str],
    terminal_errno: int,
    exit_code: ExitCode,
    error_code: str,
) -> None:
    before = work.snapshot(work.env.xdg_state)
    stdin = SimpleNamespace(fileno=lambda: 0, isatty=lambda: False)
    error = termios.error(terminal_errno, os.strerror(terminal_errno))
    with (
        patch.dict(os.environ, work.env.env, clear=True),
        patch.object(sys, "stdin", stdin),
        patch.object(termios, "tcgetattr", side_effect=error) as tcgetattr,
    ):
        code = main(["sync", "--host", "pi", "--cwd", str(work.repo), "--json"])
    captured = capsys.readouterr()

    tcgetattr.assert_called_once_with(0)
    assert code == exit_code, captured
    assert not captured.out
    assert json.loads(captured.err)["error"]["code"] == error_code
    assert not work.target.exists() and not work.ledger.exists()
    assert work.snapshot(work.env.xdg_state) == before


@pytest.mark.usefixtures("pinned_pi_binary")
@pytest.mark.parametrize("close_stdin", [False, True], ids=["devnull", "closed-fd"])
def test_sync_requires_confirmation_with_unavailable_interactive_stdin(
    work: _Workspace, close_stdin: bool
) -> None:
    before = work.snapshot(work.env.xdg_state)
    args = ["sync", "--host", "pi", "--cwd", str(work.repo), "--json"]

    result = subprocess.run(
        [sys.executable, "-m", "sheba", *args],
        cwd=work.repo,
        env=work.env.env,
        stdin=subprocess.DEVNULL,
        # Close fd 0 in the child after subprocess has connected /dev/null.
        preexec_fn=(lambda: os.close(0)) if close_stdin else None,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )

    assert result.returncode == ExitCode.CONFLICT_OR_DENIED, result
    assert json.loads(result.stderr)["error"]["code"] == "confirmation_required"
    assert not result.stdout
    assert not work.target.exists()
    assert work.snapshot(work.env.xdg_state) == before


@pytest.mark.skipif(os.name != "posix", reason="requires a nonblocking POSIX PTY")
@pytest.mark.usefixtures("pinned_pi_binary")
@pytest.mark.parametrize("unbuffered", [False, True], ids=["buffered", "unbuffered"])
@pytest.mark.parametrize(
    ("encoding", "reply", "exit_code", "error_code"),
    [
        pytest.param("utf-8", b"y", ExitCode.IO_OR_CORRUPT_STATE, "input_io_error", id="partial"),
        pytest.param(
            "utf-8",
            b"yesterday\n",
            ExitCode.CONFLICT_OR_DENIED,
            "confirmation_declined",
            id="declined",
        ),
        pytest.param("utf-8", b"y\n", ExitCode.SUCCESS, None, id="confirmed"),
        pytest.param("utf-16-le", "y\n".encode("utf-16-le"), ExitCode.SUCCESS, None, id="utf16"),
        pytest.param("utf-32-le", "y\n".encode("utf-32-le"), ExitCode.SUCCESS, None, id="utf32"),
        pytest.param(
            "utf-16-le",
            b"\x79\x00\x0a",
            ExitCode.IO_OR_CORRUPT_STATE,
            "input_io_error",
            id="partial-utf16-newline",
        ),
    ],
)
def test_sync_nonblocking_pty_requires_complete_confirmation_line(
    work: _Workspace,
    unbuffered: bool,
    encoding: str,
    reply: bytes,
    exit_code: ExitCode,
    error_code: str | None,
) -> None:
    assert not work.target.exists() and not work.ledger.exists()
    before = work.snapshot(work.env.xdg_state)
    args = ["sync", "--host", "pi", "--cwd", str(work.repo), "--json"]
    env = work.env.env | {"PYTHONIOENCODING": encoding}
    if unbuffered:
        env["PYTHONUNBUFFERED"] = "1"

    with ExitStack() as fds:
        master, slave = pty.openpty()
        fds.callback(os.close, master)
        fds.callback(os.close, slave)
        attributes = termios.tcgetattr(slave)
        attributes[3] &= ~(termios.ICANON | termios.ECHO)
        attributes[6][termios.VMIN] = 1
        attributes[6][termios.VTIME] = 0
        termios.tcsetattr(slave, termios.TCSANOW, attributes)
        os.set_blocking(slave, False)
        assert os.write(master, reply) == len(reply)
        assert select.select([slave], [], [], 5)[0]

        result = subprocess.run(
            [sys.executable, "-m", "sheba", *args],
            cwd=work.repo,
            env=env,
            stdin=slave,
            capture_output=True,
            timeout=10,
            check=False,
        )

        assert result.returncode == exit_code, result
        if reply == b"y":
            suffix = b"esterday\n"
            assert os.write(master, suffix) == len(suffix)
            assert select.select([slave], [], [], 5)[0]
            assert os.read(slave, 16) == suffix

    _, prompt, error = result.stderr.decode(encoding).partition(
        "Apply native settings changes? [y/N] "
    )
    assert prompt
    if error_code is not None:
        assert not result.stdout
        assert json.loads(error)["error"]["code"] == error_code
        assert not work.target.exists() and not work.ledger.exists()
        assert work.snapshot(work.env.xdg_state) == before
    else:
        assert not error
        assert json.loads(result.stdout.decode(encoding))["status"] == "committed"
        assert json.loads(work.target.read_bytes()) == _settings(_NEW)
        _assert_committed(work, _settings(_NEW))


@pytest.mark.skipif(os.name != "posix", reason="requires a POSIX PTY")
@pytest.mark.usefixtures("pinned_pi_binary")
@pytest.mark.parametrize("encoding", ["utf-8", "utf-16-le", "utf-32-le"])
@pytest.mark.parametrize(
    ("blocking", "reply", "exit_code", "error_code"),
    [
        pytest.param(True, "y\n", ExitCode.SUCCESS, None, id="blocking-confirmed"),
        pytest.param(False, "y\n", ExitCode.SUCCESS, None, id="nonblocking-confirmed"),
        pytest.param(
            True,
            "yesterday\n",
            ExitCode.CONFLICT_OR_DENIED,
            "confirmation_declined",
            id="blocking-declined",
        ),
        pytest.param(
            False,
            "yesterday\n",
            ExitCode.CONFLICT_OR_DENIED,
            "confirmation_declined",
            id="nonblocking-declined",
        ),
        pytest.param(
            False, None, ExitCode.IO_OR_CORRUPT_STATE, "input_io_error", id="nonblocking-partial"
        ),
    ],
)
def test_sync_canonical_pty_handles_encoded_confirmation_line(
    work: _Workspace,
    encoding: str,
    blocking: bool,
    reply: str | None,
    exit_code: ExitCode,
    error_code: str | None,
) -> None:
    before = work.snapshot(work.env.xdg_state, work.env.pi_agent_dir)
    data = reply.encode(encoding) if reply is not None else "y\n".encode(encoding)[:-1]
    with ExitStack() as fds:
        master, slave = pty.openpty()
        fds.callback(os.close, master)
        fds.callback(os.close, slave)
        attributes = termios.tcgetattr(slave)
        assert attributes[3] & termios.ICANON
        os.set_blocking(slave, blocking)
        assert os.write(master, data) == len(data)
        if b"\n" in data:
            assert select.select([slave], [], [], 5)[0]

        # Keep the master open after the single reply so the child never receives EOF.
        result = subprocess.run(
            [sys.executable, "-m", "sheba", "sync", "--host", "pi", "--json"],
            cwd=work.repo,
            env=work.env.env | {"PYTHONIOENCODING": encoding},
            stdin=slave,
            capture_output=True,
            timeout=10,
            check=False,
        )

        assert result.returncode == exit_code, result
        assert termios.tcgetattr(slave) == attributes

    _, prompt, error = result.stderr.decode(encoding).partition(
        "Apply native settings changes? [y/N] "
    )
    assert prompt
    if error_code is not None:
        assert not result.stdout
        assert json.loads(error)["error"]["code"] == error_code
        assert not work.target.exists() and not work.ledger.exists()
        assert work.snapshot(work.env.xdg_state, work.env.pi_agent_dir) == before
    else:
        assert not error
        assert json.loads(result.stdout.decode(encoding))["status"] == "committed"
        assert json.loads(work.target.read_bytes()) == _settings(_NEW)
        _assert_committed(work, _settings(_NEW))


@pytest.mark.skipif(os.name != "posix", reason="requires a POSIX PTY")
@pytest.mark.usefixtures("pinned_pi_binary")
@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-32-le"])
def test_sync_restores_canonical_pty_on_sigterm(work: _Workspace, encoding: str) -> None:
    assert not work.target.exists() and not work.ledger.exists()
    with ExitStack() as fds:
        master, slave = pty.openpty()
        fds.callback(os.close, master)
        fds.callback(os.close, slave)
        attributes = termios.tcgetattr(slave)
        assert attributes[3] & termios.ICANON
        assert os.get_blocking(slave)

        process = fds.enter_context(
            subprocess.Popen(
                [sys.executable, "-m", "sheba", "sync", "--host", "pi", "--json"],
                cwd=work.repo,
                env=work.env.env | {"PYTHONIOENCODING": encoding},
                stdin=slave,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        )
        try:
            deadline = time.monotonic() + 10
            while termios.tcgetattr(slave)[3] & termios.ICANON:
                assert process.poll() is None, process.communicate(timeout=10)
                assert time.monotonic() < deadline, "sync did not clear ICANON"
                time.sleep(0.01)
            process.terminate()
            stdout, stderr = process.communicate(timeout=10)
        finally:
            if process.poll() is None:
                process.kill()

        assert process.returncode == -signal.SIGTERM, (stdout, stderr)
        assert termios.tcgetattr(slave) == attributes

    assert "Apply native settings changes? [y/N] " in stderr.decode(encoding)
    assert not work.target.exists() and not work.ledger.exists()


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX byte paths")
@pytest.mark.usefixtures("pinned_pi_binary")
@pytest.mark.parametrize(
    "non_utf8_path", [None, "repo", "global-config"], ids=["ascii", "repo", "global-config"]
)
def test_sync_commits_with_non_utf8_snapshot_paths(
    work: _Workspace, non_utf8_path: str | None
) -> None:
    if non_utf8_path == "repo":
        work.repo = work.repo.rename(work.repo.with_name(os.fsdecode(b"repo-\xff")))
    elif non_utf8_path == "global-config":
        original = work.env.sheba_global_dir / "config.toml"
        config = original.rename(original.with_name(os.fsdecode(b"global-\xff.toml")))
        work.env.env["SHEBA_GLOBAL_CONFIG"] = str(config)
    assert not work.target.exists() and not work.ledger.exists()

    result = run_sheba_subprocess(
        ["sync", "--yes", "--host", "pi", "--json"], work.env.env, cwd=work.repo
    )

    assert result.returncode == ExitCode.SUCCESS, result
    assert json.loads(result.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))


@pytest.mark.usefixtures("pinned_pi_binary")
@pytest.mark.parametrize("stderr_mode", ["writable", "full-buffered", "full-unbuffered", "closed"])
def test_interactive_sync_requires_writable_stderr(work: _Workspace, stderr_mode: str) -> None:
    assert not work.target.exists()
    assert not work.ledger.exists()
    args = ["sync", "--host", "pi", "--cwd", str(work.repo), "--json"]
    argv = [sys.executable, "-m", "sheba", *args]
    env = work.env.env.copy()
    stderr = subprocess.PIPE
    with ExitStack() as fds:
        master, slave = pty.openpty()
        fds.callback(os.close, master)
        fds.callback(os.close, slave)
        assert os.write(master, b"y\n") == 2

        if stderr_mode == "closed":
            argv = ["/bin/sh", "-c", 'exec "$@" 2<&-', "sh", *argv]
        if stderr_mode == "full-unbuffered":
            env["PYTHONUNBUFFERED"] = "1"
        if stderr_mode.startswith("full"):
            reader, stderr = os.pipe()
            read_pipe = fds.enter_context(os.fdopen(reader, "rb"))
            write_pipe = fds.enter_context(os.fdopen(stderr, "wb", buffering=0))
            os.set_blocking(stderr, False)
            padding = bytearray()
            # Even a short prompt must fail without transferring any bytes.
            for chunk in (b"x" * 4096, b"x"):
                with pytest.raises(BlockingIOError):
                    while True:
                        padding.extend(chunk[: os.write(stderr, chunk)])
            assert padding

        result = subprocess.run(
            argv,
            cwd=work.repo,
            env=env,
            stdin=slave,
            stdout=subprocess.PIPE,
            stderr=stderr,
            timeout=10,
            check=False,
        )

        if stderr_mode.startswith("full"):
            write_pipe.close()
            assert read_pipe.read() == padding
        if stderr_mode != "writable":
            assert result.returncode == ExitCode.IO_OR_CORRUPT_STATE, result
            os.set_blocking(slave, False)
            assert os.read(slave, 16) == b"y\n"
            assert result.stdout == b""
            assert not work.target.exists()
            assert not work.ledger.exists()
            return

    assert result.returncode == ExitCode.SUCCESS, result
    assert json.loads(result.stdout)["status"] == "committed"
    assert b"Apply native settings changes? [y/N] " in result.stderr
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))


@pytest.mark.parametrize(
    ("missing", "exit_code", "error_code"),
    [
        pytest.param(
            ("target_ino",), ExitCode.IO_OR_CORRUPT_STATE, "corrupt_ledger", id="dev-only"
        ),
        pytest.param(
            ("target_dev",), ExitCode.IO_OR_CORRUPT_STATE, "corrupt_ledger", id="ino-only"
        ),
        pytest.param(
            ("target_dev", "target_ino"), ExitCode.CONFLICT_OR_DENIED, "needs_claim", id="null"
        ),
    ],
)
def test_sync_requires_complete_ledger_identity(
    work: _Workspace,
    production_pi_cli: CLI,
    missing: tuple[str, ...],
    exit_code: ExitCode,
    error_code: str,
) -> None:
    entry = work.seed_owned()
    work.save(replace(entry, **dict.fromkeys(missing)))
    before = work.snapshot(work.env.xdg_state)

    result = production_pi_cli("sync", "--yes", "--json")

    assert result.returncode == exit_code, result
    assert not result.stdout
    assert json.loads(result.stderr)["error"]["code"] == error_code
    assert work.snapshot(work.env.xdg_state) == before

    work.save(entry)
    control = production_pi_cli("sync", "--yes", "--json")

    _assert_exit(control, ExitCode.SUCCESS)
    assert json.loads(control.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))


@pytest.mark.parametrize("same_content", [True, False], ids=["same-content", "missing-owned-model"])
def test_inode_replacement_invalidates_claim_and_check(
    work: _Workspace, cli: CLI, same_content: bool
) -> None:
    # A sole managed model leaves no sibling field that could independently block creation.
    fields = {"defaultModel": _OLD}
    work.target.write_bytes(_json_bytes(fields))
    work.save(work.entry(fields))
    _replace_inode(work.target, work.target.read_bytes() if same_content else _json_bytes({}))
    before = work.snapshot()

    check = cli("check", "--json")

    _assert_exit(check, 0)
    on_disk = json.loads(check.stdout)["on_disk"]
    assert on_disk["baseline_status"] == "invalidated"
    assert on_disk["drifted"] is True
    assert work.snapshot() == before

    result = cli("sync", "--yes", "--json")

    _assert_exit(result, 4)
    assert json.loads(result.stderr)["error"]["code"] == "needs_claim"
    assert not result.stdout
    assert not work.adapter.window_requests
    assert work.snapshot() == before


def test_plain_claim_without_managed_fields_preserves_invalidated_baseline(
    work: _Workspace, cli: CLI
) -> None:
    old = work.seed_owned()
    _replace_inode(work.target, _json_bytes({"untouched": True}))
    before = work.snapshot()

    result = cli("claim", "--json")

    _assert_exit(result, 4)
    assert json.loads(result.stderr)["error"]["code"] == "no_claimable_fields"
    assert work.read() == {old.target_key: old}
    assert work.snapshot() == before


def test_claim_rejects_unadmitted_codex_target(work: _Workspace, cli: CLI) -> None:
    (work.env.codex_home / "config.toml").write_text(
        'model_provider = "native-provider"\nmodel = "native-model"\n', encoding="utf-8"
    )
    before = work.snapshot(work.env.xdg_state, work.env.codex_home)

    result = cli("claim", "--json", host="codex")

    _assert_exit(result, 4)
    assert json.loads(result.stderr)["error"]["code"] == "target_not_admitted"
    assert not work.lock.exists()
    assert work.snapshot(work.env.xdg_state, work.env.codex_home) == before


def test_claim_rejects_unverified_pi_version_before_state_lock(
    work: _Workspace, production_pi_cli: CLI
) -> None:
    assert get_adapter("pi").capability().write_targets[_A].admitted
    work.target.write_bytes(_json_bytes(_settings()))
    work.save(work.entry({}))
    work.env.write_host_toml(_MACHINE_CONFIG + '\n[hosts.pi]\nbinary = "/bin/true"\n')
    before = work.snapshot(work.env.xdg_state)

    result = production_pi_cli("claim", "--json")

    _assert_exit(result, 4)
    assert json.loads(result.stderr)["error"]["code"] == "target_not_admitted"
    assert not work.lock.exists()
    assert work.snapshot(work.env.xdg_state) == before


def test_sync_reports_configured_pi_binary_lstat_io_error(
    work: _Workspace,
    production_pi_cli: CLI,
    pinned_pi_binary: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    work.env.write_host_toml(
        _MACHINE_CONFIG + f"\n[hosts.pi]\nbinary = {json.dumps(str(pinned_pi_binary))}\n"
    )
    before = work.snapshot(work.env.xdg_state)
    lstat = os.lstat
    failures = 0

    def lstat_with_fault(path: str | bytes | Path, *, dir_fd: int | None = None) -> os.stat_result:
        nonlocal failures
        if dir_fd is None and os.fsdecode(path) == str(pinned_pi_binary):
            failures += 1
            raise OSError(errno.EIO, "I/O error")
        return lstat(path, dir_fd=dir_fd)

    with monkeypatch.context() as fault:
        fault.setattr(os, "lstat", lstat_with_fault)
        result = production_pi_cli("sync", "--yes", "--json")

    assert failures == 1
    assert result.returncode == ExitCode.IO_OR_CORRUPT_STATE, result
    assert not result.stdout
    assert not work.target.exists()
    assert work.snapshot(work.env.xdg_state) == before

    control = production_pi_cli("sync", "--yes", "--json")

    _assert_exit(control, ExitCode.SUCCESS)
    assert json.loads(control.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))


@pytest.mark.parametrize(
    "fault",
    [
        "missing-ledger",
        "invalid-json",
        "bad-schema",
        "oversized",
        "protected-path",
        "surrogate-pointer",
    ],
)
def test_claim_invalidation_vs_corrupt_ledger(work: _Workspace, cli: CLI, fault: str) -> None:
    work.seed_owned()
    if fault == "missing-ledger":
        work.ledger.unlink()
    elif fault == "oversized":
        work.ledger.write_bytes(work.ledger.read_bytes().ljust(4 * 1024 * 1024 + 1))
    elif fault == "protected-path":
        work.save(work.entry({}, ".pi/credentials/models.json"))
    elif fault == "surrogate-pointer":
        # Keep the field key and its baseline pointer equal to exercise pointer validation.
        work.ledger.write_bytes(
            work.ledger.read_bytes().replace(b'"/defaultModel"', rb'"/defaultModel\uD800"')
        )
    else:
        bad_schema = b'{"schema_version":2,"targets":{}}'
        work.ledger.write_bytes(b"{" if fault == "invalid-json" else bad_schema)
    before = work.snapshot(work.env.xdg_state)

    if fault == "surrogate-pointer":
        with pytest.raises(StateIOError) as error:
            work.read()
        assert error.value.code == "corrupt_ledger"
    result = cli("sync", "--yes", "--json")

    if fault == "missing-ledger":
        _assert_exit(result, 4)
        assert "claim" in _output(result).lower()
    else:
        for corrupt in (result, cli("recover", "--json", host=None)):
            _assert_exit(corrupt, 6)
            assert json.loads(corrupt.stderr)["error"]["code"] == "corrupt_ledger"
        assert not work.lock.exists()
    assert work.snapshot(work.env.xdg_state) == before


@pytest.mark.usefixtures("pinned_pi_binary")
def test_pi_sync_and_recover_reject_nan_ledger(work: _Workspace) -> None:
    entry = work.seed_owned()
    ledger = json.loads(work.ledger.read_bytes())
    ledger["targets"][entry.target_key]["target_ino"] = float("nan")
    work.ledger.write_bytes(_json_bytes(ledger))
    before = work.snapshot(work.env.xdg_state)

    # Schema validation would also reject an inode of the wrong type.
    with (
        patch.object(state, "_parse_target", wraps=state._parse_target) as parse_target,
        pytest.raises(StateIOError) as error,
    ):
        work.read()
    assert error.value.code == "corrupt_ledger"
    parse_target.assert_not_called()

    for command in ("sync", "recover"):
        result = run_sheba_subprocess(
            [command, "--host", "pi", "--json"], work.env.env, cwd=work.repo, stdin_text=""
        )

        _assert_exit(result, ExitCode.IO_OR_CORRUPT_STATE)
        assert not result.stdout
        assert json.loads(result.stderr)["error"]["code"] == "corrupt_ledger"
        assert work.snapshot(work.env.xdg_state) == before


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX byte paths")
@pytest.mark.usefixtures("pinned_pi_binary")
@pytest.mark.parametrize(
    ("first_locale", "second_locale"),
    [
        pytest.param("C", "C.UTF-8", id="ascii-to-utf8"),
        pytest.param("C.UTF-8", "C", id="utf8-to-ascii"),
    ],
)
def test_recover_pending_transaction_across_filesystem_locales(
    work: _Workspace, first_locale: str, second_locale: str
) -> None:
    work.repo = work.repo.rename(work.repo.with_name("café"))
    first_env = work.env.env | {
        "LC_ALL": first_locale,
        "PYTHONUTF8": "0",
        "PYTHONCOERCECLOCALE": "0",
    }
    second_env = first_env | {"LC_ALL": second_locale}
    # The real sync has persisted its intent and staged the file when publication starts.
    interrupt_sync = """
import errno
from unittest.mock import patch
from sheba.cli import main

with patch("sheba.state.replace_staged_file", side_effect=OSError(errno.EIO, "injected failure")):
    raise SystemExit(main())
"""
    interrupted = subprocess.run(
        [sys.executable, "-c", interrupt_sync, "sync", "--host", "pi", "--yes", "--json"],
        cwd=work.repo,
        env=first_env,
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert interrupted.returncode == ExitCode.IO_OR_CORRUPT_STATE, interrupted
    assert json.loads(interrupted.stderr)["error"]["code"] == "filesystem_error"
    ((target_key, record),) = json.loads(work.ledger.read_bytes())["targets"].items()
    staged = work.target.with_name(record["pending"]["temp_name"])
    assert staged.name.startswith(".sheba-tmp-")
    assert json.loads(staged.read_bytes()) == _settings(_NEW)
    assert not work.target.exists()

    before = work.snapshot(work.env.xdg_state)
    for env in (first_env, second_env):
        report = run_sheba_subprocess(["check", "--host", "pi", "--json"], env, cwd=work.repo)
        assert report.returncode == ExitCode.SUCCESS, report
        assert json.loads(report.stdout)["on_disk"]["baseline_status"] == "pending", env["LC_ALL"]
        assert work.snapshot(work.env.xdg_state) == before

    recovered = run_sheba_subprocess(
        ["recover", "--host", "pi", "--json"], second_env, cwd=work.repo
    )
    assert recovered.returncode == ExitCode.SUCCESS, recovered
    assert json.loads(recovered.stdout)["status"] == "rolled_back"
    assert not work.target.exists() and not staged.exists()
    assert json.loads(work.ledger.read_bytes())["targets"] == {
        target_key: record | {"pending": None}
    }


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX byte paths")
@pytest.mark.parametrize(
    ("suffix", "exit_code"),
    [
        pytest.param("\ud800", ExitCode.IO_OR_CORRUPT_STATE, id="unrepresentable"),
        pytest.param("\udcff", ExitCode.SUCCESS, id="surrogateescape"),
    ],
)
def test_recover_validates_persisted_path_encoding(
    work: _Workspace, suffix: str, exit_code: ExitCode
) -> None:
    worktree_root = str(work.repo.with_name("previous-worktree" + suffix))
    git_dir = str(Path(worktree_root) / ".git")
    # Build the persisted key directly so even an unrepresentable path reaches the reader.
    identity = json.dumps([worktree_root, git_dir, _A], separators=(",", ":"))
    work.save(
        replace(
            work.entry({}),
            worktree_root=worktree_root,
            git_dir=git_dir,
            target_key=_sha256(identity.encode("utf-8")),
        )
    )
    before = work.snapshot(work.env.xdg_state)

    result = run_sheba_subprocess(["recover", "--json"], work.env.env, cwd=work.repo)

    assert result.returncode == exit_code, result
    if exit_code == ExitCode.SUCCESS:
        assert json.loads(result.stdout)["status"] == "noop"
    else:
        assert not result.stdout
        assert json.loads(result.stderr)["error"]["code"] == "corrupt_ledger"
    assert work.snapshot(work.env.xdg_state) == before


def _temp_path(target: Path, entry: LedgerTarget, txid: str) -> Path:
    return target.with_name(f".sheba-tmp-{entry.target_key[:8]}-{txid}")


def _intent(entry: LedgerTarget) -> PendingIntent:
    assert entry.pending is not None
    return entry.pending


def _stage(
    target: Path,
    entry: LedgerTarget,
    txid: str = _TXID,
    *,
    data: bytes | None = None,
    desired_fields: dict[str, object] | None = None,
) -> LedgerTarget:
    """Build the persisted Boundary 2 state using the documented v1 ledger schema."""
    parent_dev, parent_ino = _identity(target.parent.stat())
    pre_exists = target.exists()
    pre_dev, pre_ino = _identity(target.stat()) if pre_exists else (None, None)
    pre_digest = _sha256(target.read_bytes()) if pre_exists else None
    staged = _temp_path(target, entry, txid)
    fields = _settings(_NEW) if desired_fields is None else desired_fields
    data = _json_bytes(fields) if data is None else data
    staged.write_bytes(data)
    staged.chmod(0o600)
    staged_dev, staged_ino = _identity(staged.stat())
    return replace(
        entry,
        pending=PendingIntent(
            txid=txid,
            parent_dev=parent_dev,
            parent_ino=parent_ino,
            pre_exists=pre_exists,
            pre_dev=pre_dev,
            pre_ino=pre_ino,
            pre_digest=pre_digest,
            expected_digest=_sha256(data),
            staged_dev=staged_dev,
            staged_ino=staged_ino,
            temp_name=staged.name,
            next_fields=_baselines(fields),
        ),
    )


def _interrupted_write(work: _Workspace, *, published: bool = False) -> LedgerTarget:
    entry = _stage(work.target, work.seed_owned())
    if published:
        _temp_path(work.target, entry, _TXID).replace(work.target)
    work.save(entry)
    return entry


def _committed(entry: LedgerTarget) -> LedgerTarget:
    intent = _intent(entry)
    return replace(
        entry,
        fields=intent.next_fields,
        target_dev=intent.staged_dev,
        target_ino=intent.staged_ino,
        pending=None,
    )


def _unknown_temp(work: _Workspace, entry: LedgerTarget) -> Path:
    path = _temp_path(work.target, entry, "f" * 16)
    path.write_bytes(b"unrelated temporary data\n")
    return path


def test_sync_persists_intent_before_publishing_target(
    work: _Workspace, cli: CLI, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = work.seed_owned()
    native_before = _fingerprint(work.target)
    publish = os.replace
    observed: list[LedgerTarget] = []

    def inspect_replace(source: str | Path, destination: str | Path, **dir_fds: int) -> None:
        if Path(destination).name != work.target.name:
            publish(source, destination, **dir_fds)
            return

        entry = work.read()[old.target_key]
        intent = _intent(entry)
        staged = work.target.with_name(Path(source).name)
        assert replace(entry, pending=None) == old
        assert _fingerprint(work.target) == native_before
        assert intent.pre_exists
        assert intent.pre_digest == _sha256(work.target.read_bytes())
        assert (intent.pre_dev, intent.pre_ino) == _identity(work.target.stat())
        assert (intent.parent_dev, intent.parent_ino) == _identity(work.target.parent.stat())
        assert staged.name == intent.temp_name
        assert (intent.staged_dev, intent.staged_ino) == _identity(staged.stat())
        assert stat.S_IMODE(staged.stat().st_mode) == 0o600
        assert intent.expected_digest == _sha256(staged.read_bytes())
        assert intent.next_fields == _baselines(_settings(_NEW))

        publish(source, destination, **dir_fds)
        assert work.read()[old.target_key] == entry
        assert _identity(work.target.stat()) == (intent.staged_dev, intent.staged_ino)
        observed.append(_committed(entry))

    monkeypatch.setattr(os, "replace", inspect_replace)
    _assert_exit(cli("sync", "--yes"), 0)

    assert observed == [work.read()[old.target_key]]
    _assert_committed(work, _settings(_NEW))


@pytest.mark.parametrize("published", [False, True], ids=["before-replace", "after-replace"])
def test_sync_retains_intent_if_pi_lease_is_lost_at_publication(
    work: _Workspace, production_pi_cli: CLI, monkeypatch: pytest.MonkeyPatch, published: bool
) -> None:
    old = work.seed_owned()
    native_before = _fingerprint(work.target)
    native_lock = work.target.with_name("settings.json.lock")
    persisted: list[bytes] = []
    publish = state.replace_staged_file
    check_target = _safe_write._check_target_at

    def lose_lease_after_target_check(dir_fd: int, name: str, **kwargs: object) -> None:
        check_target(dir_fd, name, **kwargs)
        assert name == work.target.name
        native_lock.rmdir()

    def lose_lease_at_publication(*args: object, **kwargs: object) -> None:
        persisted.append(work.ledger.read_bytes())
        with monkeypatch.context() as publishing:
            if not published:
                publishing.setattr(_safe_write, "_check_target_at", lose_lease_after_target_check)
            publish(*args, **kwargs)
        if published:
            native_lock.rmdir()

    with monkeypatch.context() as scoped:
        scoped.setattr(state, "replace_staged_file", lose_lease_at_publication)
        denied = production_pi_cli("sync", "--yes", "--json")

    _assert_exit(denied, 4)
    assert json.loads(denied.stderr)["error"]["code"] == "write_window_unavailable"
    assert persisted == [work.ledger.read_bytes()]
    entry = work.read()[old.target_key]
    assert replace(entry, pending=None) == old
    pending = _intent(entry)
    assert pending.next_fields == _baselines(_settings(_NEW))
    staged = work.target.with_name(pending.temp_name)
    assert not native_lock.exists()
    if published:
        assert not staged.exists()
        assert _identity(work.target.stat()) == (pending.staged_dev, pending.staged_ino)
        assert _sha256(work.target.read_bytes()) == pending.expected_digest
    else:
        assert _fingerprint(work.target) == native_before
        assert _identity(staged.stat()) == (pending.staged_dev, pending.staged_ino)
        assert _sha256(staged.read_bytes()) == pending.expected_digest
    before_recover = _fingerprint(work.target)

    recovered = production_pi_cli("recover", "--json")

    _assert_exit(recovered, 0)
    assert json.loads(recovered.stdout)["status"] == ("committed" if published else "rolled_back")
    assert work.read() == {old.target_key: _committed(entry) if published else old}
    assert _fingerprint(work.target) == before_recover
    assert not staged.exists()
    assert not native_lock.exists()


@pytest.mark.parametrize(
    ("boundary", "cleanup_eio"),
    [
        pytest.param("native-staging", False, id="native-staging"),
        pytest.param("initial-ledger-replace", False, id="initial-ledger-replace"),
        pytest.param("initial-ledger-replace", True, id="initial-ledger-replace-cleanup-eio"),
    ],
)
def test_sync_leaves_no_pending_write_if_pi_lease_expires_before_intent(
    work: _Workspace,
    production_pi_cli: CLI,
    monkeypatch: pytest.MonkeyPatch,
    boundary: str,
    cleanup_eio: bool,
) -> None:
    initial = work.seed_owned()
    native_before = _fingerprint(work.target)
    ledger_before = _fingerprint(work.ledger)
    native_parent = work.target.parent.stat()
    native_lock = work.target.with_name("settings.json.lock")
    start_ns = now_ns = time.monotonic_ns()
    temp_creates: list[str] = []
    cleanup_attempts: list[str] = []
    stage_temp = state.stage_temp_file
    check_target = _safe_write._check_target_at
    open_file = os.open
    unlink_file = os.unlink

    def expire_lease() -> None:
        nonlocal now_ns
        assert now_ns == start_ns
        assert native_lock.is_dir()
        now_ns += pi_host._LEASE_BUDGET_NS

    def expire_before_stage(
        *args: object, **kwargs: object
    ) -> tuple[os.stat_result, os.stat_result]:
        expire_lease()
        return stage_temp(*args, **kwargs)

    def expire_before_ledger_replace(dir_fd: int, name: str, **kwargs: object) -> None:
        check_target(dir_fd, name, **kwargs)
        if name == work.ledger.name:
            # The ledger temp file is synchronized, but before_replace has yet to run.
            (ledger_temp,) = work.ledger.parent.glob(".sheba-tmp-*")
            staged_ledger = state.parse_ledger_json(ledger_temp.read_text(encoding="utf-8"))
            intent = _intent(staged_ledger[initial.target_key])
            (staged,) = work.target.parent.glob(".sheba-tmp-*")
            assert temp_creates == [intent.temp_name]
            assert staged.name == intent.temp_name
            assert _identity(staged.stat()) == (intent.staged_dev, intent.staged_ino)
            assert _sha256(staged.read_bytes()) == intent.expected_digest
            assert _fingerprint(work.ledger) == ledger_before
            expire_lease()

    def observe_temp_creates(
        path: str | Path, flags: int, mode: int = 0o777, *, dir_fd: int | None = None
    ) -> int:
        if (
            flags & os.O_CREAT
            and dir_fd is not None
            and Path(path).name.startswith(".sheba-tmp-")
            and os.path.samestat(os.fstat(dir_fd), native_parent)
        ):
            temp_creates.append(Path(path).name)
        return open_file(path, flags, mode, dir_fd=dir_fd)

    def fail_first_native_temp_unlink(name: str | Path, *, dir_fd: int | None = None) -> None:
        name = os.fspath(name)
        if name in temp_creates and dir_fd is not None:
            assert os.path.samestat(os.fstat(dir_fd), native_parent)
            cleanup_attempts.append(name)
            if len(cleanup_attempts) == 1:
                raise OSError(errno.EIO, "injected native staging cleanup failure")
        unlink_file(name, dir_fd=dir_fd)

    with monkeypatch.context() as scoped:
        scoped.setattr(
            pi_host, "time", SimpleNamespace(monotonic_ns=lambda: now_ns, time_ns=time.time_ns)
        )
        scoped.setattr(os, "open", observe_temp_creates)
        if boundary == "native-staging":
            scoped.setattr(state, "stage_temp_file", expire_before_stage)
        else:
            scoped.setattr(_safe_write, "_check_target_at", expire_before_ledger_replace)
        if cleanup_eio:
            scoped.setattr(os, "unlink", fail_first_native_temp_unlink)
        denied = production_pi_cli("sync", "--yes", "--json")

    _assert_exit(denied, 4)
    assert json.loads(denied.stderr)["error"]["code"] == "write_window_unavailable"
    assert now_ns == start_ns + pi_host._LEASE_BUDGET_NS
    if boundary == "native-staging":
        assert not temp_creates
    if cleanup_eio:
        assert cleanup_attempts == temp_creates * 2
    assert not list(work.target.parent.glob(".sheba-tmp-*"))
    assert not list(work.ledger.parent.glob(".sheba-tmp-*"))
    assert work.read() == {initial.target_key: initial}
    assert _fingerprint(work.ledger) == ledger_before
    assert _fingerprint(work.target) == native_before

    # Age the abandoned lock so the next sync can reclaim it and acquire a fresh lease.
    stale_ns = time.time_ns() - pi_host._LOCK_STALE_NS
    os.utime(native_lock, ns=(stale_ns, stale_ns))
    retried = production_pi_cli("sync", "--yes", "--json")

    _assert_exit(retried, 0)
    assert json.loads(retried.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))
    assert not list(work.ledger.parent.glob(".sheba-tmp-*"))
    assert not native_lock.exists()


@pytest.mark.parametrize("existing", [False, True], ids=["new-target", "existing-target"])
@pytest.mark.parametrize("boundary", ["stage-return", "staged-digest"])
def test_sync_cleans_staged_file_on_interrupt_before_intent(
    work: _Workspace,
    production_pi_cli: CLI,
    monkeypatch: pytest.MonkeyPatch,
    existing: bool,
    boundary: str,
) -> None:
    if existing:
        work.seed_owned()
    native_before = _fingerprint(work.target)
    ledger_before = _fingerprint(work.ledger)
    digest = state.sha256_bytes
    stage_temp = state.stage_temp_file
    interrupt_message = "interrupted before publishing intent"
    digest_interrupted = False

    def interrupt_after_stage(parent: Path, temp_name: str, data: bytes, **kwargs: object) -> None:
        _, staged_info = stage_temp(parent, temp_name, data, **kwargs)
        staged = parent / temp_name
        assert os.path.samestat(staged.stat(), staged_info)
        assert staged.read_bytes() == data
        assert _fingerprint(work.ledger) == ledger_before
        raise KeyboardInterrupt(interrupt_message)

    def interrupt_staged_digest(data: bytes) -> str:
        nonlocal digest_interrupted
        if digest_interrupted:
            return digest(data)
        staged = list(work.target.parent.glob(".sheba-tmp-*"))
        if not staged:
            return digest(data)
        (temp,) = staged
        assert temp.read_bytes() == data
        assert _fingerprint(work.ledger) == ledger_before
        digest_interrupted = True
        raise KeyboardInterrupt(interrupt_message)

    with (
        monkeypatch.context() as scoped,
        pytest.raises(KeyboardInterrupt, match=interrupt_message),
    ):
        if boundary == "stage-return":
            scoped.setattr(state, "stage_temp_file", interrupt_after_stage)
        else:
            scoped.setattr(state, "sha256_bytes", interrupt_staged_digest)
        production_pi_cli("sync", "--yes", "--json")

    assert _fingerprint(work.target) == native_before
    assert _fingerprint(work.ledger) == ledger_before
    assert not list(work.target.parent.glob(".sheba-tmp-*"))

    recovered = production_pi_cli("recover", "--json")

    _assert_exit(recovered, 0)
    assert json.loads(recovered.stdout)["status"] == "noop"

    retried = production_pi_cli("sync", "--yes", "--json")

    _assert_exit(retried, 0)
    assert json.loads(retried.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))


def test_sync_cleans_staged_fd_on_interrupt_after_exclusive_open(
    work: _Workspace, production_pi_cli: CLI
) -> None:
    stage_code = safeio._staged_file.__wrapped__.__code__
    native_parent = work.target.parent.stat()
    staged_fd = None
    interrupt_message = "interrupted after opening native staging file"

    def interrupt_after_open(frame: FrameType, event: str, _arg: object) -> object:
        nonlocal staged_fd
        if frame.f_code is not stage_code:
            return None
        if event == "call":
            parent = os.fstat(frame.f_locals["dir_fd"])
            if not os.path.samestat(parent, native_parent):
                return None
        elif event == "line" and (fd := frame.f_locals.get("fd")) is not None:
            # The next line event sees the returned fd before _staged_file can stat it.
            name = frame.f_locals["name"]
            assert name.startswith(".sheba-tmp-")
            assert frame.f_locals["flags"] & os.O_EXCL
            assert (work.target.parent / name).is_file()
            staged_fd = fd
            raise KeyboardInterrupt(interrupt_message)
        return interrupt_after_open

    previous_trace = sys.gettrace()
    try:
        sys.settrace(interrupt_after_open)
        with pytest.raises(KeyboardInterrupt, match=interrupt_message):
            production_pi_cli("sync", "--yes", "--json")
    finally:
        sys.settrace(previous_trace)

    assert staged_fd is not None
    with pytest.raises(OSError) as closed:
        os.fstat(staged_fd)
        os.close(staged_fd)  # Clean up if the descriptor leaked.
    assert closed.value.errno == errno.EBADF
    assert not list(work.target.parent.glob(".sheba-tmp-*"))
    assert not work.target.exists()
    assert not work.ledger.exists()

    recovered = production_pi_cli("recover", "--json")
    _assert_exit(recovered, 0)
    assert json.loads(recovered.stdout)["status"] == "noop"

    retried = production_pi_cli("sync", "--yes", "--json")
    _assert_exit(retried, 0)
    assert json.loads(retried.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))
    assert not list(work.ledger.parent.glob(".sheba-tmp-*"))


def test_sync_cleans_staged_fd_on_sigint_at_open_c_return(
    work: _Workspace, production_pi_cli: CLI
) -> None:
    stage_code = safeio._staged_file.__wrapped__.__code__
    native_parent = work.target.parent.stat()
    interrupted = False

    def interrupt_at_open_return(frame: FrameType, event: str, arg: object) -> None:
        nonlocal interrupted
        if (
            interrupted
            or event != "c_return"
            or arg is not os.open
            or frame.f_code is not stage_code
        ):
            return
        if not os.path.samestat(os.fstat(frame.f_locals["dir_fd"]), native_parent):
            return
        # os.open has created the staging file, but Python has not assigned its fd.
        assert frame.f_locals["fd"] is None
        assert frame.f_locals["flags"] & os.O_EXCL
        assert (work.target.parent / frame.f_locals["name"]).is_file()
        interrupted = True
        os.kill(os.getpid(), signal.SIGINT)

    fd_count = len(os.listdir("/proc/self/fd"))
    previous_profile = sys.getprofile()
    try:
        # CPython exposes C-return events through the profiling hook.
        sys.setprofile(interrupt_at_open_return)
        with pytest.raises(KeyboardInterrupt):
            production_pi_cli("sync", "--yes", "--json")
    finally:
        sys.setprofile(previous_profile)

    assert interrupted
    assert len(os.listdir("/proc/self/fd")) == fd_count
    assert not list(work.target.parent.glob(".sheba-tmp-*"))
    assert not work.target.exists()
    assert not work.ledger.exists()

    recovered = production_pi_cli("recover", "--json")
    _assert_exit(recovered, 0)
    assert json.loads(recovered.stdout)["status"] == "noop"

    retried = production_pi_cli("sync", "--yes", "--json")
    _assert_exit(retried, 0)
    assert json.loads(retried.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))
    assert not list(work.ledger.parent.glob(".sheba-tmp-*"))


@pytest.mark.parametrize("boundary", ["ledger-replace", "ledger-fsync", "after-ledger-replace"])
def test_sync_reconciles_initial_intent_publication_failure(
    work: _Workspace, production_pi_cli: CLI, monkeypatch: pytest.MonkeyPatch, boundary: str
) -> None:
    published = boundary != "ledger-replace"
    old = work.seed_owned()
    native_before = _fingerprint(work.target)
    ledger_before = _fingerprint(work.ledger)
    ledger_parent = work.ledger.parent.stat()
    staged_at_failure: list[tuple[Path, tuple[object, ...]]] = []
    replace_file = os.replace
    fsync_directory = safeio._fsync_directory
    interrupt_message = "interrupted after publishing initial ledger"

    def record_staged_file() -> None:
        (staged,) = work.target.parent.glob(".sheba-tmp-*")
        fingerprint = _fingerprint(staged)
        assert fingerprint is not None
        staged_at_failure.append((staged, fingerprint))

    def fail_ledger_replace(source: str | Path, destination: str | Path, **dir_fds: int) -> None:
        if Path(destination).name != work.ledger.name:
            replace_file(source, destination, **dir_fds)
            return
        assert os.path.samestat(os.fstat(dir_fds["dst_dir_fd"]), ledger_parent)
        assert _fingerprint(work.ledger) == ledger_before
        record_staged_file()
        if not published:
            raise OSError(errno.EIO, "injected initial ledger rename failure")
        replace_file(source, destination, **dir_fds)
        assert work.read()[old.target_key].pending is not None
        raise KeyboardInterrupt(interrupt_message)

    def fail_ledger_fsync(dir_fd: int) -> None:
        if os.path.samestat(os.fstat(dir_fd), ledger_parent):
            assert work.read()[old.target_key].pending is not None
            record_staged_file()
            raise OSError(errno.EIO, "injected ledger directory fsync failure")
        fsync_directory(dir_fd)

    with monkeypatch.context() as scoped:
        if boundary == "ledger-fsync":
            scoped.setattr(_safe_write, "_fsync_directory", fail_ledger_fsync)
        else:
            scoped.setattr(os, "replace", fail_ledger_replace)
        if boundary == "after-ledger-replace":
            with pytest.raises(KeyboardInterrupt, match=interrupt_message):
                production_pi_cli("sync", "--yes", "--json")
        else:
            _assert_exit(production_pi_cli("sync", "--yes", "--json"), 6)

    [(staged, staged_before)] = staged_at_failure
    assert _fingerprint(work.target) == native_before
    assert not list(work.ledger.parent.glob(".sheba-tmp-*"))
    if published:
        entry = work.read()[old.target_key]
        assert replace(entry, pending=None) == old
        pending = _intent(entry)
        assert staged.name == pending.temp_name
        assert _identity(staged.stat()) == (pending.staged_dev, pending.staged_ino)
        assert _sha256(staged.read_bytes()) == pending.expected_digest
        assert _fingerprint(staged) == staged_before
        assert list(work.target.parent.glob(".sheba-tmp-*")) == [staged]
    else:
        assert _fingerprint(work.ledger) == ledger_before
        assert not list(work.target.parent.glob(".sheba-tmp-*"))

    recovered = production_pi_cli("recover", "--json")

    _assert_exit(recovered, 0)
    assert json.loads(recovered.stdout)["status"] == ("rolled_back" if published else "noop")
    assert work.read() == {old.target_key: old}
    assert _fingerprint(work.target) == native_before
    assert not list(work.target.parent.glob(".sheba-tmp-*"))

    retried = production_pi_cli("sync", "--yes", "--json")

    _assert_exit(retried, 0)
    assert json.loads(retried.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))
    assert not list(work.ledger.parent.glob(".sheba-tmp-*"))


@pytest.mark.parametrize("command", ["sync", "recover"])
def test_final_ledger_replace_requires_active_pi_lease(
    work: _Workspace, production_pi_cli: CLI, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    initial = (
        _interrupted_write(work, published=True) if command == "recover" else work.seed_owned()
    )
    now_ns = time.monotonic_ns()
    persisted: list[bytes] = []
    check_target = _safe_write._check_target_at

    def expire_before_ledger_replace(dir_fd: int, name: str, **kwargs: object) -> None:
        nonlocal now_ns
        check_target(dir_fd, name, **kwargs)
        if name != work.ledger.name:
            return
        entry = work.read()[initial.target_key]
        if entry.pending is None:
            return  # Sync is still persisting its initial intent.

        pending = _intent(entry)
        assert _identity(work.target.stat()) == (pending.staged_dev, pending.staged_ino)
        assert _sha256(work.target.read_bytes()) == pending.expected_digest
        assert not work.target.with_name(pending.temp_name).exists()
        # This target check follows the ledger temp file's fsync and precedes before_replace.
        (staged,) = work.ledger.parent.glob(".sheba-tmp-*")
        assert state.parse_ledger_json(staged.read_text(encoding="utf-8")) == {
            entry.target_key: _committed(entry)
        }
        persisted.append(work.ledger.read_bytes())
        now_ns += pi_host._LEASE_BUDGET_NS

    with monkeypatch.context() as scoped:
        scoped.setattr(
            pi_host, "time", SimpleNamespace(monotonic_ns=lambda: now_ns, time_ns=time.time_ns)
        )
        scoped.setattr(_safe_write, "_check_target_at", expire_before_ledger_replace)
        args = ("sync", "--yes") if command == "sync" else ("recover",)
        denied = production_pi_cli(*args, "--json")

    _assert_exit(denied, 4)
    assert json.loads(denied.stderr)["error"]["code"] == "write_window_unavailable"
    assert persisted == [work.ledger.read_bytes()]
    entry = work.read()[initial.target_key]
    assert replace(entry, pending=None) == replace(initial, pending=None)
    assert not list(work.ledger.parent.glob(".sheba-tmp-*"))
    native_before = _fingerprint(work.target)
    native_lock = work.target.with_name("settings.json.lock")
    assert native_lock.is_dir()
    stale_time = time.time_ns() - 30_000_000_000
    os.utime(native_lock, ns=(stale_time, stale_time))

    recovered = production_pi_cli("recover", "--json")

    _assert_exit(recovered, 0)
    assert json.loads(recovered.stdout)["status"] == "committed"
    assert work.read() == {entry.target_key: _committed(entry)}
    assert _fingerprint(work.target) == native_before
    assert not native_lock.exists()


@pytest.mark.parametrize(
    ("boundary", "command"),
    [
        (boundary, command)
        for boundary in (2, 3)
        for command in [("claim",), ("claim", "--accept-current"), ("release",)]
    ]
    + [(2, ("sync", "--yes"))],
)
def test_pending_blocks_ledger_mutations_and_sync_retry(
    work: _Workspace, cli: CLI, boundary: int, command: tuple[str, ...]
) -> None:
    _interrupted_write(work, published=boundary == 3)
    if command[0] == "release":
        work.select(None)
    before = work.snapshot()

    result = cli(*command)

    _assert_exit(result, 4)
    assert "recover" in _output(result).lower()
    assert work.snapshot() == before
    if command[0] == "sync":
        assert not work.adapter.window_requests


@pytest.mark.parametrize(
    "boundary", ["missing-ledger", "before-intent", "after-commit", "other-host-pending"]
)
def test_recover_no_pending_is_read_only_without_write_window(
    work: _Workspace, cli: CLI, monkeypatch: pytest.MonkeyPatch, boundary: str
) -> None:
    host = "codex" if boundary == "other-host-pending" else "pi"
    if boundary == "missing-ledger":
        work.target.write_bytes(_json_bytes(_settings()))
        entry = work.entry({})
    elif boundary == "before-intent":
        entry = work.seed_owned()
        _stage(work.target, entry)  # Crash before persisting the intent.
    elif boundary == "after-commit":
        entry = _committed(_interrupted_write(work, published=True))
        work.save(entry)
    else:
        entry = _interrupted_write(work)
    _unknown_temp(work, entry)
    work.adapter.window_available = False
    before = work.snapshot()
    state_before = _fingerprint(work.env.sheba_state_dir)
    assert not work.lock.exists()

    def reject_lock(*args: object) -> None:
        pytest.fail("recover tried to lock with no pending transaction")

    monkeypatch.setattr(fcntl, "flock", reject_lock)
    result = cli("recover", "--json", host=host)

    _assert_exit(result, 0)
    assert json.loads(result.stdout)["status"] == "noop"
    assert not work.adapter.window_requests
    assert not work.lock.exists()
    assert _fingerprint(work.env.sheba_state_dir) == state_before
    assert work.snapshot() == before


@pytest.mark.parametrize("remove_project_config", [False, True], ids=["host-changed", "removed"])
def test_unqualified_recover_uses_ledger_instead_of_default_host(
    work: _Workspace, cli: CLI, remove_project_config: bool
) -> None:
    entry = _interrupted_write(work, published=True)
    native_before = _fingerprint(work.target)
    if remove_project_config:
        work.env.write_global_config(_PUBLIC_CONFIG + '\n[defaults]\nhost = "codex"\n')
        work.project.unlink()
    else:
        work.project.write_text('schema_version = 1\ndefault_host = "codex"\n', encoding="utf-8")

    result = cli("recover", "--json", host=None)

    _assert_exit(result, 0)
    assert json.loads(result.stdout)["status"] == "committed"
    assert work.read() == {entry.target_key: _committed(entry)}
    assert _fingerprint(work.target) == native_before


def test_unqualified_recover_refuses_pending_targets_for_two_hosts(
    work: _Workspace, cli: CLI
) -> None:
    pi = _interrupted_write(work, published=True)
    codex_config = work.env.codex_home / "config.toml"
    codex = _stage(
        codex_config,
        work.entry({}, codex_config.name),
        _OTHER_TXID,
        data=b'model = "native-staged"\n',
        desired_fields={"model": "native-staged"},
    )
    work.save(pi, codex)
    before = work.snapshot(work.env.xdg_state, work.env.codex_home)

    result = cli("recover", "--json", host=None)

    _assert_exit(result, 4)
    error = json.loads(result.stderr)["error"]
    assert error["code"] == "ambiguous_pending_host"
    assert "--host" in error["message"]
    assert not result.stdout
    assert not work.adapter.window_requests
    assert not work.lock.exists()
    assert work.snapshot(work.env.xdg_state, work.env.codex_home) == before

    selected = cli("recover", "--json", host="pi")

    _assert_exit(selected, 0)
    assert json.loads(selected.stdout)["status"] == "committed"
    assert work.read() == {pi.target_key: _committed(pi), codex.target_key: codex}
    staged = codex_config.with_name(_intent(codex).temp_name)
    assert not codex_config.exists()
    assert _fingerprint(staged) == before[staged]


@pytest.mark.parametrize("pre_state", ["existing", "absent", "replaced-temp"])
def test_recover_boundary_2_cleans_only_matching_staged_file(
    work: _Workspace, cli: CLI, pre_state: str
) -> None:
    if pre_state == "absent":
        entry = _stage(work.target, work.entry({}))
        work.save(entry)
    else:
        entry = _interrupted_write(work)
    staged = _temp_path(work.target, entry, _TXID)
    if pre_state == "replaced-temp":
        _replace_inode(staged, staged.read_bytes())
    unknown = _unknown_temp(work, entry)
    native_before = _fingerprint(work.target)
    unknown_before = _fingerprint(unknown)
    staged_before = _fingerprint(staged)

    _assert_exit(cli("recover"), 0)

    assert _fingerprint(staged) == (staged_before if pre_state == "replaced-temp" else None)
    assert _fingerprint(unknown) == unknown_before
    assert _fingerprint(work.target) == native_before
    remaining = work.read()
    if pre_state == "absent" and not remaining:
        return
    assert remaining == {entry.target_key: replace(entry, pending=None)}


@pytest.mark.parametrize("operation", ["unlink", "stat"])
def test_recover_rule_1_propagates_staged_file_io_error(
    work: _Workspace, production_pi_cli: CLI, monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    original = work.seed_owned()
    native_before = _fingerprint(work.target)

    def interrupt_before_native_replace(*_args: object, **_options: object) -> None:
        raise KeyboardInterrupt("interrupted after pending intent publication")

    with (
        monkeypatch.context() as scoped,
        pytest.raises(KeyboardInterrupt, match="after pending intent publication"),
    ):
        scoped.setattr(state, "replace_staged_file", interrupt_before_native_replace)
        production_pi_cli("sync", "--yes", "--json")

    entry = work.read()[original.target_key]
    assert replace(entry, pending=None) == original
    assert _fingerprint(work.target) == native_before
    pending = _intent(entry)
    staged = work.target.with_name(pending.temp_name)
    assert _identity(staged.stat()) == (pending.staged_dev, pending.staged_ino)
    assert _sha256(staged.read_bytes()) == pending.expected_digest
    ledger_before = _fingerprint(work.ledger)
    staged_before = _fingerprint(staged)
    native_parent = work.target.parent.stat()
    native_lock = work.target.with_name("settings.json.lock")
    original_operation = getattr(os, operation)
    failures = 0

    def fail_staged_operation(path: str | Path | int, **options: object) -> object:
        nonlocal failures
        dir_fd = options.get("dir_fd")
        if path == pending.temp_name and isinstance(dir_fd, int):
            assert os.path.samestat(os.fstat(dir_fd), native_parent)
            if operation == "stat":
                assert options["follow_symlinks"] is False
            failures += 1
            raise OSError(errno.EIO, "injected recovery staging operation failure")
        return original_operation(path, **options)

    with monkeypatch.context() as scoped:
        scoped.setattr(os, operation, fail_staged_operation)
        failed = production_pi_cli("recover", "--json")

    _assert_exit(failed, ExitCode.IO_OR_CORRUPT_STATE)
    assert not failed.stdout
    assert json.loads(failed.stderr)["error"]["code"] == "unsafe_path"
    assert failures == 1
    assert _fingerprint(work.target) == native_before
    assert _fingerprint(work.ledger) == ledger_before
    assert _fingerprint(staged) == staged_before
    assert work.read() == {original.target_key: entry}
    assert not native_lock.exists()

    retried = production_pi_cli("recover", "--json")

    _assert_exit(retried, 0)
    assert json.loads(retried.stdout)["status"] == "rolled_back"
    assert work.read() == {original.target_key: original}
    assert _fingerprint(work.target) == native_before
    assert not staged.exists()
    assert not native_lock.exists()


def test_recover_boundary_3_commits_baseline_and_staged_identity(
    work: _Workspace, cli: CLI
) -> None:
    entry = _interrupted_write(work, published=True)
    unknown = _unknown_temp(work, entry)
    native_before = _fingerprint(work.target)
    unknown_before = _fingerprint(unknown)
    assert _identity(work.target.stat()) != (entry.target_dev, entry.target_ino)

    _assert_exit(cli("recover"), 0)

    assert _fingerprint(work.target) == native_before
    assert _fingerprint(unknown) == unknown_before
    assert not _temp_path(work.target, entry, _TXID).exists()
    assert work.read() == {entry.target_key: _committed(entry)}


def _interrupt_create_after_link(
    work: _Workspace, cli: CLI, monkeypatch: pytest.MonkeyPatch
) -> LedgerTarget:
    unlink = os.unlink
    native_parent = work.target.parent.stat()

    def interrupt_after_link(name: str | Path, *, dir_fd: int | None = None) -> None:
        if (
            dir_fd is not None
            and Path(name).name.startswith(".sheba-tmp-")
            and os.path.samestat(os.fstat(dir_fd), native_parent)
            and os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_nlink == 2
        ):
            raise SystemExit(99)
        unlink(name, dir_fd=dir_fd)

    with monkeypatch.context() as crash:
        crash.setattr(_safe_write, "_load_rename_function", lambda _name: None)
        crash.setattr(os, "unlink", interrupt_after_link)
        _assert_exit(cli("sync", "--yes"), 99)

    (entry,) = work.read().values()
    return entry


@pytest.mark.parametrize("locked_read", [False, True], ids=["preflight", "under-lock"])
def test_recover_propagates_io_error_reading_interrupted_staged_link(
    work: _Workspace, production_pi_cli: CLI, monkeypatch: pytest.MonkeyPatch, locked_read: bool
) -> None:
    entry = _interrupt_create_after_link(work, production_pi_cli, monkeypatch)
    pending = _intent(entry)
    assert not pending.pre_exists
    staged = work.target.with_name(pending.temp_name)
    staged_identity = (pending.staged_dev, pending.staged_ino)
    for path in (work.target, staged):
        info = path.stat()
        assert _identity(info) == staged_identity
        assert info.st_nlink == 2
    native_bytes = work.target.read_bytes()
    assert _sha256(native_bytes) == pending.expected_digest

    before = {path: _fingerprint(path) for path in (work.ledger, work.target, staged)}
    native_parent = work.target.parent.stat()
    native_lock = work.target.with_name("settings.json.lock")
    stat_file = os.stat
    inspections: list[bool] = []
    injected = False

    def stat_with_fault(
        path: str | Path | int, *, dir_fd: int | None = None, follow_symlinks: bool = True
    ) -> os.stat_result:
        nonlocal injected
        if path == staged.name and dir_fd is not None:
            assert not follow_symlinks
            assert os.path.samestat(os.fstat(dir_fd), native_parent)
            lock_held = native_lock.is_dir()
            inspections.append(lock_held)
            if lock_held == locked_read and not injected:
                injected = True
                raise OSError(errno.EIO, "injected recovery staged link stat failure")
        return stat_file(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    with monkeypatch.context() as fault:
        fault.setattr(os, "stat", stat_with_fault)
        failed = production_pi_cli("recover", "--json")

    _assert_exit(failed, ExitCode.IO_OR_CORRUPT_STATE)
    assert not failed.stdout
    assert json.loads(failed.stderr)["error"]["code"] == "unsafe_path"
    assert injected
    assert inspections == ([False, True] if locked_read else [False])
    assert {path: _fingerprint(path) for path in before} == before
    assert work.read() == {entry.target_key: entry}
    assert work.target.stat().st_nlink == staged.stat().st_nlink == 2
    assert not native_lock.exists()

    retried = production_pi_cli("recover", "--json")

    _assert_exit(retried, 0)
    assert json.loads(retried.stdout)["status"] == "committed"
    assert work.read() == {entry.target_key: _committed(entry)}
    assert not staged.exists()
    recovered = work.target.stat()
    assert _identity(recovered) == staged_identity
    assert recovered.st_nlink == 1
    assert work.target.read_bytes() == native_bytes
    assert not native_lock.exists()


@pytest.mark.parametrize("fault", [None, "wrong-temp", "extra-link", "wrong-inode", "wrong-digest"])
def test_recover_interrupted_no_overwrite_fallback(
    work: _Workspace, cli: CLI, monkeypatch: pytest.MonkeyPatch, fault: str | None
) -> None:
    entry = _interrupt_create_after_link(work, cli, monkeypatch)
    pending = _intent(entry)
    assert not pending.pre_exists
    staged = work.target.with_name(pending.temp_name)
    data = staged.read_bytes()
    assert _sha256(data) == pending.expected_digest
    for path in (staged, work.target):
        info = path.stat()
        assert _identity(info) == (pending.staged_dev, pending.staged_ino)
        assert info.st_nlink == 2

    unrelated = work.target.with_name("unrelated-link")
    if fault == "wrong-temp":
        staged.rename(unrelated)
    elif fault == "extra-link":
        os.link(staged, unrelated)
    elif fault == "wrong-inode":
        staged.unlink()
        _replace_inode(work.target, data)
        os.link(work.target, staged)
    elif fault == "wrong-digest":
        work.target.write_bytes(data + b"\n")

    before = work.snapshot()
    if fault is not None:
        result = cli("recover", "--json")
        _assert_exit(result, 4)
        assert work.read() == {entry.target_key: entry}
        if fault == "wrong-digest":
            assert json.loads(result.stderr)["error"]["code"] == "recovery_conflict"
            assert not staged.exists()
            assert work.target.stat().st_nlink == 1
            assert _identity(work.target.stat()) == (pending.staged_dev, pending.staged_ino)
            assert work.target.read_bytes() == data + b"\n"
            after = work.snapshot(work.env.xdg_state)
            _assert_exit(cli("recover"), 4)
            assert work.snapshot(work.env.xdg_state) == after
        else:
            assert work.snapshot() == before
        return

    work.adapter.window_available = False
    blocked = cli("recover", "--json")
    _assert_exit(blocked, 4)
    assert json.loads(blocked.stderr)["error"]["code"] == "write_window_unavailable"
    assert work.snapshot() == before

    work.adapter.window_available = True
    _assert_exit(cli("recover"), 0)
    assert not staged.exists()
    assert work.target.stat().st_nlink == 1
    assert work.target.read_bytes() == data
    assert work.read() == {entry.target_key: _committed(entry)}


@pytest.mark.parametrize("o_path_available", [True, False], ids=["native-flags", "no-o-path"])
def test_two_link_recovery_only_opens_single_link_files_for_reading(
    work: _Workspace,
    production_pi_cli: CLI,
    monkeypatch: pytest.MonkeyPatch,
    o_path_available: bool,
) -> None:
    entry = _stage(work.target, work.entry({}))
    pending = _intent(entry)
    staged = work.target.with_name(pending.temp_name)
    staged_identity = (pending.staged_dev, pending.staged_ino)
    os.link(staged, work.target)
    assert staged.stat().st_nlink == 2
    work.save(entry)
    readable_opens: list[os.stat_result] = []
    os_open = os.open
    file_open = builtins.open
    metadata_flags = os.O_DIRECTORY | (getattr(os, "O_PATH", 0) if o_path_available else 0)

    def audit_fd(fd: int) -> None:
        info = os.fstat(fd)
        if stat.S_ISREG(info.st_mode):
            readable_opens.append(info)

    def audit_os_open(path: str | Path, flags: int, *args: object, **kwargs: object) -> int:
        fd = os_open(path, flags, *args, **kwargs)
        if not flags & metadata_flags and flags & os.O_ACCMODE != os.O_WRONLY:
            audit_fd(fd)
        return fd

    def audit_file_open(*args: object, **kwargs: object) -> io.IOBase:
        stream = file_open(*args, **kwargs)
        if stream.readable():
            audit_fd(stream.fileno())
        return stream

    with monkeypatch.context() as audited:
        if not o_path_available:
            audited.delattr(os, "O_PATH", raising=False)
        audited.setattr(os, "open", audit_os_open)
        audited.setattr(builtins, "open", audit_file_open)
        audited.setattr(io, "open", audit_file_open)
        result = production_pi_cli("recover", "--json")

    _assert_exit(result, 0)
    assert json.loads(result.stdout)["status"] == "committed"
    assert any(_identity(info) == staged_identity for info in readable_opens)
    assert all(info.st_nlink == 1 for info in readable_opens)
    assert not staged.exists()
    assert work.target.stat().st_nlink == 1
    assert work.read() == {entry.target_key: _committed(entry)}


@pytest.mark.parametrize("exists", [False, True], ids=["new-target", "existing-target"])
def test_darwin_no_overwrite_rename_uses_renameatx_np(exists: bool) -> None:
    with (
        patch.object(_safe_write, "sys", SimpleNamespace(platform="darwin")),
        patch.object(_safe_write, "_load_rename_function") as load,
        patch("ctypes.get_errno", return_value=errno.EEXIST),
    ):
        rename = load.return_value
        rename.return_value = -1 if exists else 0
        if exists:
            with pytest.raises(FileExistsError) as conflict:
                safeio._rename_noreplace_at(17, "staged", "settings.json")
            assert conflict.value.errno == errno.EEXIST
        else:
            assert safeio._rename_noreplace_at(17, "staged", "settings.json")
        load.assert_called_once_with("renameatx_np")
        rename.assert_called_once_with(17, b"staged", 17, b"settings.json", 4)  # RENAME_EXCL


@pytest.mark.parametrize("conflict", ["third-state", "recreated-parent", "same-digest-new-inode"])
def test_recover_rule_3_preserves_disk_old_baseline_and_intent(
    work: _Workspace, cli: CLI, conflict: str
) -> None:
    entry = _interrupted_write(work, published=conflict != "recreated-parent")
    _unknown_temp(work, entry)
    intent = _intent(entry)
    if conflict == "third-state":
        work.target.write_bytes(_json_bytes(_settings("external")))
    elif conflict == "recreated-parent":
        parent = work.target.parent
        original = parent.rename(parent.with_name("original-pi"))
        parent.mkdir()
        for path in original.iterdir():
            path.rename(parent / path.name)
        assert _identity(parent.stat()) != (intent.parent_dev, intent.parent_ino)
        assert _identity(work.target.stat()) == (intent.pre_dev, intent.pre_ino)
        assert _sha256(work.target.read_bytes()) == intent.pre_digest
    else:
        _replace_inode(work.target, work.target.read_bytes())
        assert _sha256(work.target.read_bytes()) == intent.expected_digest
        assert _identity(work.target.stat()) != (intent.staged_dev, intent.staged_ino)
    before = work.snapshot()

    _assert_exit(cli("recover"), 4)

    assert work.snapshot() == before
    assert work.read() == {entry.target_key: entry}


def test_recover_does_not_recreate_missing_pi_parent(
    work: _Workspace, production_pi_cli: CLI
) -> None:
    entry = _interrupted_write(work)
    shutil.rmtree(work.target.parent)
    before = work.snapshot()
    repo_before = _fingerprint(work.repo)

    result = production_pi_cli("recover", "--json")

    _assert_exit(result, 4)
    assert not result.stdout
    assert not work.target.parent.exists()
    assert _fingerprint(work.repo) == repo_before
    assert work.snapshot() == before
    assert work.read() == {entry.target_key: entry}


def _configure_private_pi_binary(work: _Workspace) -> Path:
    root = work.env.root / "pi-package"
    binary = root / "pi"
    binary.symlink_to("cli.js")
    work.env.write_host_toml(
        _MACHINE_CONFIG
        + f"""
[hosts.pi]
binary = {json.dumps(str(binary))}

[hosts.pi.instances.dev]
root_dir = {json.dumps(str(root))}
visibility = "granted-projects"

[profiles.dev]
host = "pi"
instance_id = "dev"
"""
    )
    with work.project.open("a", encoding="utf-8") as stream:
        stream.write('default_profile = "dev"\n')
    return root


def test_granted_pi_binary_inside_instance_passes_write_window_verification(
    work: _Workspace, production_pi_cli: CLI, monkeypatch: pytest.MonkeyPatch
) -> None:
    private_root = _configure_private_pi_binary(work)
    grant = production_pi_cli("grant", "--scope", "instance:dev", "--json", host=None)
    assert grant.returncode == 0, _output(grant)
    assert json.loads(grant.stdout)["scopes"] == ["instance:dev"]
    work.target.write_bytes(_json_bytes(_settings()))
    native_before = _fingerprint(work.target)

    claim = production_pi_cli("claim", "--json")

    assert claim.returncode == 0, _output(claim)
    assert json.loads(claim.stdout)["status"] == "claimed"
    assert _fingerprint(work.target) == native_before
    _assert_committed(work, _settings())

    before = work.snapshot(work.env.xdg_state, private_root)
    fenced = production_pi_cli("sync", "--yes", "--json")
    assert fenced.returncode == 4, _output(fenced)
    assert json.loads(fenced.stderr)["error"]["code"] == "private_write_fenced"
    assert work.snapshot(work.env.xdg_state, private_root) == before

    # A Sheba-owned target permits the update and still uses Pi's real settings lease.
    capability = get_adapter("pi").capability()
    owned_targets = capability.write_targets | {
        _A: replace(capability.write_targets[_A], purpose=TargetPurpose.SHEBA_OWNED)
    }
    with monkeypatch.context() as owned:
        owned.setattr(
            PiAdapter, "capability", lambda _: replace(capability, write_targets=owned_targets)
        )
        updated = production_pi_cli("sync", "--yes", "--json")

    assert updated.returncode == 0, _output(updated)
    assert json.loads(updated.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))

    files_before = (_fingerprint(work.target), _fingerprint(work.ledger))
    noop = production_pi_cli("sync", "--yes", "--json")
    assert noop.returncode == 0, _output(noop)
    assert json.loads(noop.stdout)["status"] == "noop"
    assert (_fingerprint(work.target), _fingerprint(work.ledger)) == files_before

    pending = _stage(work.target, work.entry(_settings(_NEW)), desired_fields=_settings())
    _temp_path(work.target, pending, _TXID).replace(work.target)
    work.save(pending)
    native_before = _fingerprint(work.target)

    recovered = production_pi_cli("recover", "--json")

    assert recovered.returncode == 0, _output(recovered)
    assert json.loads(recovered.stdout)["status"] == "committed"
    assert _fingerprint(work.target) == native_before
    assert work.read() == {pending.target_key: _committed(pending)}
    assert not work.target.with_name("settings.json.lock").exists()


@pytest.mark.parametrize("command", ["sync", "recover"])
def test_ungranted_pi_binary_inside_instance_is_denied_before_open(
    work: _Workspace, production_pi_cli: CLI, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    private_root = _configure_private_pi_binary(work)
    if command == "recover":
        _interrupted_write(work, published=True)
    else:
        work.seed_owned()
    before = work.snapshot(work.env.xdg_state, private_root)
    options = ("--yes",) if command == "sync" else ()

    with monkeypatch.context() as guarded:
        # Trusted binary resolution may inspect metadata to identify recursive shims.
        _guard_private_pi_root(guarded, private_root, check_metadata=False)
        result = production_pi_cli(command, *options, "--json")

    assert result.returncode == 4, _output(result)
    assert json.loads(result.stderr)["error"]["code"] == "private_instance_denied"
    assert not result.stdout
    assert not work.lock.exists()
    assert work.snapshot(work.env.xdg_state, private_root) == before


@pytest.mark.parametrize("published", [False, True], ids=["boundary-2", "boundary-3"])
@pytest.mark.parametrize("lock_state", ["fresh-lock", "stale-lock", "replaced-lock"])
def test_recover_with_production_pi_lock(
    work: _Workspace,
    production_pi_cli: CLI,
    monkeypatch: pytest.MonkeyPatch,
    published: bool,
    lock_state: str,
) -> None:
    entry = _interrupted_write(work, published=published)
    native_lock = work.target.with_name("settings.json.lock")
    native_lock.mkdir(mode=0o700)
    if lock_state != "fresh-lock":
        stale_time = time.time_ns() - 30_000_000_000
        os.utime(native_lock, ns=(stale_time, stale_time))
    before = work.snapshot()
    checked_locks: list[tuple[int, int]] = []
    after_swap = None
    check_window = PiAdapter.require_active_write_window

    def check_then_replace(adapter: PiAdapter) -> None:
        nonlocal after_swap
        check_window(adapter)
        if checked_locks:
            return
        checked_locks.append(_identity(native_lock.stat()))
        if lock_state == "replaced-lock":
            # Simulate another writer taking the path after the first verification.
            native_lock.rename(native_lock.with_name("displaced-lock"))
            native_lock.mkdir(mode=0o700)
            assert _identity(native_lock.stat()) != checked_locks[0]
            after_swap = work.snapshot()

    monkeypatch.setattr(PiAdapter, "require_active_write_window", check_then_replace)
    # Pin the original inode so removing and recreating the lock cannot reuse it.
    lock_fd = os.open(native_lock, os.O_RDONLY | os.O_DIRECTORY)
    try:
        original_lock = _identity(os.fstat(lock_fd))
        result = production_pi_cli("recover", "--json")
    finally:
        os.close(lock_fd)

    if lock_state == "fresh-lock":
        _assert_exit(result, 4)
        assert json.loads(result.stderr)["error"]["code"] == "write_window_unavailable"
        assert not checked_locks
        assert not work.lock.exists()
        assert work.snapshot() == before
    elif lock_state == "replaced-lock":
        _assert_exit(result, 4)
        assert json.loads(result.stderr)["error"]["code"] == "write_window_unavailable"
        assert checked_locks == [original_lock]
        assert native_lock.is_dir()
        assert after_swap is not None
        assert work.snapshot() == after_swap
        assert work.read() == {entry.target_key: entry}
    else:
        _assert_exit(result, 0)
        assert checked_locks == [original_lock]
        assert json.loads(result.stdout)["status"] == ("committed" if published else "rolled_back")
        expected = _committed(entry) if published else replace(entry, pending=None)
        assert work.read() == {entry.target_key: expected}
        assert _fingerprint(work.target) == before[work.target]
        assert not native_lock.exists()
        assert not _temp_path(work.target, entry, _TXID).exists()


@pytest.mark.parametrize("replaced", [False, True], ids=["original-lock", "replaced-lock"])
def test_sync_reconciles_new_pi_lock_after_open_eio(
    work: _Workspace,
    production_pi_cli: CLI,
    monkeypatch: pytest.MonkeyPatch,
    replaced: bool,
) -> None:
    work.seed_owned()
    native_before = _fingerprint(work.target)
    ledger_before = _fingerprint(work.ledger)
    native_parent = work.target.parent.stat()
    native_lock = work.target.with_name("settings.json.lock")
    assert not native_lock.exists()
    open_file = os.open
    original_lock: os.stat_result | None = None
    replacement_before = None

    def fail_new_lock_open(
        path: str | Path, flags: int, mode: int = 0o777, *, dir_fd: int | None = None
    ) -> int:
        nonlocal original_lock, replacement_before
        if (
            original_lock is None
            and path == native_lock.name
            and flags & os.O_DIRECTORY
            and dir_fd is not None
            and os.path.samestat(os.fstat(dir_fd), native_parent)
        ):
            original_lock = native_lock.stat()
            assert stat.S_ISDIR(original_lock.st_mode)
            if replaced:
                native_lock.rename(native_lock.with_name("displaced-lock"))
                native_lock.mkdir(mode=0o700)
                # Match the lease timestamp so cleanup must distinguish the inodes.
                os.utime(native_lock, ns=(original_lock.st_atime_ns, original_lock.st_mtime_ns))
                assert not os.path.samestat(native_lock.stat(), original_lock)
                replacement_before = _fingerprint(native_lock)
            raise OSError(errno.EIO, "injected new Pi lock open failure")
        return open_file(path, flags, mode, dir_fd=dir_fd)

    with monkeypatch.context() as scoped:
        scoped.setattr(os, "open", fail_new_lock_open)
        denied = production_pi_cli("sync", "--yes", "--json")

    assert original_lock is not None
    _assert_exit(denied, 4)
    assert json.loads(denied.stderr)["error"]["code"] == "write_window_unavailable"
    assert _fingerprint(work.target) == native_before
    assert _fingerprint(work.ledger) == ledger_before
    assert _fingerprint(native_lock) == replacement_before

    recovered = production_pi_cli("recover", "--json")

    _assert_exit(recovered, 0)
    assert json.loads(recovered.stdout)["status"] == "noop"
    assert _fingerprint(native_lock) == replacement_before
    if replaced:
        assert native_lock.is_dir()
        return

    retried = production_pi_cli("sync", "--yes", "--json")

    _assert_exit(retried, 0)
    assert json.loads(retried.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))
    assert not native_lock.exists()


@pytest.mark.parametrize("replaced", [False, True], ids=["renewed-lock", "replaced-lock"])
def test_sync_reconciles_renewed_pi_lock_after_fstat_eio(
    work: _Workspace,
    production_pi_cli: CLI,
    monkeypatch: pytest.MonkeyPatch,
    replaced: bool,
) -> None:
    work.seed_owned()
    native_before = _fingerprint(work.target)
    ledger_before = _fingerprint(work.ledger)
    native_lock = work.target.with_name("settings.json.lock")
    native_lock.mkdir(mode=0o700)
    stale_time = time.time_ns() - 30_000_000_000
    os.utime(native_lock, ns=(stale_time, stale_time))
    stale_lock = native_lock.stat()
    fstat = os.fstat
    injected = False
    replacement_before = None

    def fail_renewed_lock_fstat(fd: int) -> os.stat_result:
        nonlocal injected, replacement_before
        info = fstat(fd)
        if (
            not injected
            and os.path.samestat(info, stale_lock)
            and info.st_mtime_ns > stale_lock.st_mtime_ns
        ):
            injected = True
            if replaced:
                native_lock.rename(native_lock.with_name("displaced-lock"))
                native_lock.mkdir(mode=0o700)
                # Match the renewed lease so cleanup must distinguish the inodes.
                os.utime(native_lock, ns=(info.st_atime_ns, info.st_mtime_ns))
                assert not os.path.samestat(native_lock.stat(), info)
                replacement_before = _fingerprint(native_lock)
            raise OSError(errno.EIO, "injected renewed Pi lock fstat failure")
        return info

    with monkeypatch.context() as scoped:
        scoped.setattr(os, "fstat", fail_renewed_lock_fstat)
        denied = production_pi_cli("sync", "--yes", "--json")

    assert injected
    _assert_exit(denied, 4)
    assert json.loads(denied.stderr)["error"]["code"] == "write_window_unavailable"
    assert _fingerprint(work.target) == native_before
    assert _fingerprint(work.ledger) == ledger_before
    if replaced:
        assert replacement_before is not None
        assert _fingerprint(native_lock) == replacement_before
        return

    assert not native_lock.exists()
    retried = production_pi_cli("sync", "--yes", "--json")
    _assert_exit(retried, 0)
    assert json.loads(retried.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))
    assert not native_lock.exists()


def test_sync_cleans_fresh_pi_lock_on_sigint_after_mkdir(
    work: _Workspace, production_pi_cli: CLI, monkeypatch: pytest.MonkeyPatch
) -> None:
    work.seed_owned()
    native_before = _fingerprint(work.target)
    ledger_before = _fingerprint(work.ledger)
    native_parent = work.target.parent.stat()
    native_lock = work.target.with_name("settings.json.lock")
    mkdir = os.mkdir
    interrupted = False

    def interrupt_after_mkdir(
        path: str | Path, mode: int = 0o777, *, dir_fd: int | None = None
    ) -> None:
        nonlocal interrupted
        mkdir(path, mode, dir_fd=dir_fd)
        if path == native_lock.name and dir_fd is not None:
            assert os.path.samestat(os.fstat(dir_fd), native_parent)
            assert native_lock.is_dir()
            interrupted = True
            # Deliver SIGINT through the adapter's signal mask.
            signal.raise_signal(signal.SIGINT)

    with monkeypatch.context() as scoped, pytest.raises(KeyboardInterrupt):
        scoped.setattr(os, "mkdir", interrupt_after_mkdir)
        production_pi_cli("sync", "--yes", "--json")

    assert interrupted
    assert not native_lock.exists()
    assert _fingerprint(work.target) == native_before
    assert _fingerprint(work.ledger) == ledger_before

    retried = production_pi_cli("sync", "--yes", "--json")
    _assert_exit(retried, 0)
    assert json.loads(retried.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))
    assert not native_lock.exists()


@pytest.mark.parametrize("stale", [False, True], ids=["fresh-lock", "renewed-lock"])
def test_sync_cleans_pi_lock_on_sigint_at_acquisition_handoff(
    work: _Workspace, production_pi_cli: CLI, stale: bool
) -> None:
    work.seed_owned()
    native_before = _fingerprint(work.target)
    ledger_before = _fingerprint(work.ledger)
    native_lock = work.target.with_name("settings.json.lock")
    stale_info = None
    if stale:
        native_lock.mkdir(mode=0o700)
        stale_time = time.time_ns() - 30_000_000_000
        os.utime(native_lock, ns=(stale_time, stale_time))
        stale_info = native_lock.stat()
    window_code = PiAdapter.acquire_write_window.__wrapped__.__code__
    interrupted = False

    def interrupt_at_handoff(frame: FrameType, event: str, _arg: object) -> object:
        nonlocal interrupted
        if frame.f_code is not window_code:
            return None
        if event == "line" and not interrupted and frame.f_locals.get("acquired"):
            info = native_lock.stat()
            assert stat.S_ISDIR(info.st_mode)
            if stale_info is not None:
                assert os.path.samestat(info, stale_info)
                assert info.st_mtime_ns > stale_info.st_mtime_ns
            interrupted = True
            signal.raise_signal(signal.SIGINT)
        return interrupt_at_handoff

    previous_trace = sys.gettrace()
    try:
        sys.settrace(interrupt_at_handoff)
        with pytest.raises(KeyboardInterrupt):
            production_pi_cli("sync", "--yes", "--json")
    finally:
        sys.settrace(previous_trace)

    assert interrupted
    assert not native_lock.exists()
    assert _fingerprint(work.target) == native_before
    assert _fingerprint(work.ledger) == ledger_before

    recovered = production_pi_cli("recover", "--json")
    _assert_exit(recovered, 0)
    assert json.loads(recovered.stdout)["status"] == "noop"

    retried = production_pi_cli("sync", "--yes", "--json")
    _assert_exit(retried, 0)
    assert json.loads(retried.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))
    assert not native_lock.exists()


@pytest.mark.parametrize("lock_state", ["fresh", "stale", "replaced"])
@pytest.mark.parametrize("boundary", ["finally", "finalize_lock"])
def test_sync_releases_pi_lock_on_sigint_at_cleanup_entry(
    work: _Workspace, production_pi_cli: CLI, lock_state: str, boundary: str
) -> None:
    work.seed_owned()
    native_lock = work.target.with_name("settings.json.lock")
    stale_info = None
    if lock_state == "stale":
        native_lock.mkdir(mode=0o700)
        stale_ns = time.time_ns() - 30_000_000_000
        os.utime(native_lock, ns=(stale_ns, stale_ns))
        stale_info = native_lock.stat()

    window_code = PiAdapter.acquire_write_window.__wrapped__.__code__
    # The last load of finalize_lock is the call at the start of the inner finally.
    cleanup_line = max(
        instruction.positions.lineno
        for instruction in get_instructions(window_code)
        if instruction.opname.startswith("LOAD_")
        and instruction.argval == "finalize_lock"
        and instruction.positions.lineno is not None
    )
    interrupted = False
    replacement_before = None

    def interrupt_cleanup(frame: FrameType, event: str, _arg: object) -> object:
        nonlocal interrupted, replacement_before
        in_finalize = (
            frame.f_code.co_name == "finalize_lock"
            and frame.f_back is not None
            and frame.f_back.f_code is window_code
        )
        if frame.f_code is not window_code and not in_finalize:
            return None
        at_boundary = (
            in_finalize
            if boundary == "finalize_lock"
            else frame.f_code is window_code and frame.f_lineno == cleanup_line
        )
        if event == "line" and at_boundary and not interrupted:
            info = native_lock.stat()
            assert stat.S_ISDIR(info.st_mode)
            if stale_info is not None:
                assert os.path.samestat(info, stale_info)
                assert info.st_mtime_ns > stale_info.st_mtime_ns
            if lock_state == "replaced":
                native_lock.rename(native_lock.with_name("displaced-lock"))
                native_lock.mkdir(mode=0o700)
                os.utime(native_lock, ns=(info.st_atime_ns, info.st_mtime_ns))
                replacement = native_lock.stat()
                assert replacement.st_mtime_ns == info.st_mtime_ns
                assert not os.path.samestat(replacement, info)
                replacement_before = _fingerprint(native_lock)
            interrupted = True
            os.kill(os.getpid(), signal.SIGINT)
        return interrupt_cleanup

    previous_trace = sys.gettrace()
    try:
        sys.settrace(interrupt_cleanup)
        with pytest.raises(KeyboardInterrupt):
            production_pi_cli("sync", "--yes", "--json")
    finally:
        sys.settrace(previous_trace)

    assert interrupted
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))
    assert (replacement_before is not None) is (lock_state == "replaced")
    assert _fingerprint(native_lock) == replacement_before

    recovered = production_pi_cli("recover", "--json")
    _assert_exit(recovered, 0)
    assert json.loads(recovered.stdout)["status"] == "noop"
    assert _fingerprint(native_lock) == replacement_before
    if lock_state == "replaced":
        return

    work.select(_OLD)
    retried = production_pi_cli("sync", "--yes", "--json")
    _assert_exit(retried, 0)
    assert json.loads(retried.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_OLD)
    _assert_committed(work, _settings(_OLD))
    assert not native_lock.exists()


@pytest.mark.parametrize("fault", ["active-check", "cleanup-stat", "replaced-lock"])
def test_sync_reconciles_pi_lock_after_first_active_check_eio(
    work: _Workspace, production_pi_cli: CLI, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    work.seed_owned()
    native_before = _fingerprint(work.target)
    ledger_before = _fingerprint(work.ledger)
    native_parent = work.target.parent.stat()
    native_lock = work.target.with_name("settings.json.lock")
    assert not native_lock.exists()
    check_window = PiAdapter.require_active_write_window
    real_stat = os.stat
    checking = False
    lock_stats = 0
    replacement_before = None

    def check_active(adapter: PiAdapter) -> None:
        nonlocal checking
        checking = True
        check_window(adapter)

    def fail_lock_stat(
        path: str | Path | int, *, dir_fd: int | None = None, follow_symlinks: bool = True
    ) -> os.stat_result:
        nonlocal lock_stats, replacement_before
        if (
            checking
            and path == native_lock.name
            and dir_fd is not None
            and os.path.samestat(os.fstat(dir_fd), native_parent)
        ):
            lock_stats += 1
            if lock_stats == 1:
                if fault == "replaced-lock":
                    original = native_lock.stat()
                    native_lock.rename(native_lock.with_name("displaced-lock"))
                    native_lock.mkdir(mode=0o700)
                    os.utime(native_lock, ns=(original.st_atime_ns, original.st_mtime_ns))
                    replacement = native_lock.stat()
                    assert replacement.st_mtime_ns == original.st_mtime_ns
                    assert not os.path.samestat(replacement, original)
                    replacement_before = _fingerprint(native_lock)
                raise OSError(errno.EIO, "injected first Pi active-lock check failure")
            if lock_stats == 2 and fault == "cleanup-stat":
                raise OSError(errno.EIO, "injected Pi lock cleanup stat failure")
        return real_stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    with monkeypatch.context() as scoped:
        scoped.setattr(PiAdapter, "require_active_write_window", check_active)
        scoped.setattr(os, "stat", fail_lock_stat)
        denied = production_pi_cli("sync", "--yes", "--json")

    assert lock_stats == (3 if fault == "cleanup-stat" else 2)
    _assert_exit(denied, 4)
    assert json.loads(denied.stderr)["error"]["code"] == "write_window_unavailable"
    assert _fingerprint(work.target) == native_before
    assert _fingerprint(work.ledger) == ledger_before
    assert (replacement_before is not None) is (fault == "replaced-lock")
    assert _fingerprint(native_lock) == replacement_before

    recovered = production_pi_cli("recover", "--json")
    _assert_exit(recovered, 0)
    assert json.loads(recovered.stdout)["status"] == "noop"
    assert _fingerprint(native_lock) == replacement_before
    if fault != "replaced-lock":
        retried = production_pi_cli("sync", "--yes", "--json")
        _assert_exit(retried, 0)
        assert json.loads(retried.stdout)["status"] == "committed"
        assert json.loads(work.target.read_bytes()) == _settings(_NEW)
        _assert_committed(work, _settings(_NEW))
        assert not native_lock.exists()


def test_confirmed_sync_reclaims_stale_pi_lock_after_noop_recover(
    work: _Workspace, production_pi_cli: CLI, monkeypatch: pytest.MonkeyPatch
) -> None:
    work.seed_owned()
    native_lock = work.target.with_name("settings.json.lock")
    native_lock.mkdir(mode=0o700)
    stale_time = time.time_ns() - 30_000_000_000
    os.utime(native_lock, ns=(stale_time, stale_time))
    before = work.snapshot(work.env.xdg_state)

    def reject_lock(*args: object) -> None:
        pytest.fail("recover tried to lock with no pending transaction")

    with monkeypatch.context() as scoped:
        scoped.setattr(fcntl, "flock", reject_lock)
        recovered = production_pi_cli("recover", "--json")

    _assert_exit(recovered, 0)
    assert json.loads(recovered.stdout)["status"] == "noop"
    assert not work.lock.exists()
    assert work.snapshot(work.env.xdg_state) == before

    synced = production_pi_cli("sync", "--yes", "--json")

    _assert_exit(synced, 0)
    assert json.loads(synced.stdout)["status"] == "committed"
    assert json.loads(work.target.read_bytes()) == _settings(_NEW)
    _assert_committed(work, _settings(_NEW))
    assert not native_lock.exists()

    work.select(_OLD)  # The fresh lock must block a state-changing sync.
    native_lock.mkdir(mode=0o700)
    before = work.snapshot(work.env.xdg_state)

    denied = production_pi_cli("sync", "--yes", "--json")

    _assert_exit(denied, 4)
    assert json.loads(denied.stderr)["error"]["code"] == "write_window_unavailable"
    assert work.snapshot(work.env.xdg_state) == before


@pytest.mark.usefixtures("production_pi_cli")
@pytest.mark.parametrize("configured", [True, False], ids=["configured", "path"])
def test_pi_write_window_rejects_symlink_in_registered_shim_dir(
    work: _Workspace, configured: bool
) -> None:
    env = work.env.env
    adapter = get_adapter("pi")
    assert adapter.verify_write_window(str(work.repo), _A, env)
    registered = work.env.root / "registered-shims"
    _assert_exit(
        run_sheba_subprocess(["export-bin", "--bin-dir", str(registered)], env, work.repo), 0
    )
    pi_link = registered / "pi"
    pi_link.symlink_to((Path(env["PATH"]) / "pi").resolve())
    if configured:
        work.env.write_host_toml(
            _MACHINE_CONFIG + f"\n[hosts.pi]\nbinary = {json.dumps(str(pi_link))}\n"
        )
    else:
        env["PATH"] = os.pathsep.join((str(registered), env["PATH"]))

    assert not adapter.verify_write_window(str(work.repo), _A, env)
    denied = run_sheba_subprocess(["_launch", "--host", "pi", "--", "--version"], env, work.repo)
    _assert_exit(denied, 2)
    assert "shim recursion loop detected" in denied.stderr


@pytest.mark.parametrize(
    ("active_offset_ns", "expired_offset_ns"),
    [
        pytest.param(0, 5_000_000_000, id="at-deadline"),
        pytest.param(2_700_000_000, 5_400_000_000, id="checked-before-deadline"),
    ],
)
def test_expired_pi_write_window_preserves_native_lock(
    work: _Workspace,
    monkeypatch: pytest.MonkeyPatch,
    active_offset_ns: int,
    expired_offset_ns: int,
) -> None:
    adapter = PiAdapter()
    monkeypatch.setattr(adapter, "verify_write_window", lambda *_args: True)
    now_ns = time.monotonic_ns()
    monkeypatch.setattr(
        pi_host, "time", SimpleNamespace(monotonic_ns=lambda: now_ns, time_ns=time.time_ns)
    )
    native_lock = work.target.with_name("settings.json.lock")

    with (
        patch.object(pi_host.os, "rmdir", wraps=os.rmdir) as rmdir,
        adapter.acquire_write_window(str(work.repo), _A, work.env.env),
    ):
        acquired = native_lock.stat()
        now_ns += active_offset_ns
        adapter.require_active_write_window()
        now_ns += expired_offset_ns - active_offset_ns
        with pytest.raises(ConflictOrDeniedError) as denied:
            adapter.require_active_write_window()

    assert denied.value.code == "write_window_unavailable"
    assert denied.value.exit_code == 4
    rmdir.assert_not_called()
    assert native_lock.is_dir()
    preserved = native_lock.stat()
    assert os.path.samestat(acquired, preserved)
    assert preserved.st_mtime_ns == acquired.st_mtime_ns


@pytest.mark.parametrize("command", ["sync", "recover"])
def test_mutation_requires_live_host_write_window(work: _Workspace, cli: CLI, command: str) -> None:
    if command == "recover":
        _interrupted_write(work, published=True)
    else:
        work.seed_owned()
    work.adapter.window_available = False
    before = work.snapshot()

    _assert_exit(cli(command, *(("--yes",) if command == "sync" else ())), 4)

    assert _A in work.adapter.window_requests
    assert work.snapshot() == before


@pytest.mark.parametrize(
    ("command", "change"),
    [
        (command, change)
        for command in ("sync", "recover")
        for change in (
            "sibling-ledger",
            "raw-ledger-bytes",
            "pending-cleared",
            "pending-replaced",
            "grants",
            "verified-grant",
            "project-input",
            "secondary-models",
            "target",
        )
    ]
    + [("sync", "pending-appeared")],
)
def test_preflight_snapshot_is_revalidated_under_lock(
    work: _Workspace, cli: CLI, monkeypatch: pytest.MonkeyPatch, command: str, change: str
) -> None:
    if change in ("grants", "verified-grant"):
        work.grant()
    primary, secondary = _affected_models(work)
    host_toml = work.env.sheba_config_dir / "host.toml"
    if command == "recover":
        entry = _interrupted_write(work, published=change != "target")
    else:
        entry = work.seed_owned()
    sibling = work.sibling_entry()
    work.save(entry, sibling)
    assert work.read() == {entry.target_key: entry, sibling.target_key: sibling}

    def change_state() -> None:
        if change == "sibling-ledger":
            other = replace(sibling, fields=_baselines(_settings(_NEW)))
            work.save(entry, other)  # The active target and txid stay identical.
        elif change == "raw-ledger-bytes":
            work.ledger.write_bytes(work.ledger.read_bytes() + b"\n")
        elif change.startswith("pending-"):
            # Sync starts with zero pending. A competitor may stage and then
            # replace or clear its intent before sync acquires the state lock.
            active = entry if entry.pending is not None else _stage(work.target, entry)
            work.save(active, sibling)
            if change == "pending-cleared":
                _temp_path(work.target, active, _TXID).unlink(missing_ok=True)
                work.save(replace(active, pending=None), sibling)
                work.ledger.write_bytes(work.ledger.read_bytes() + b"\n")
            elif change == "pending-replaced":
                temp = _temp_path(work.target, active, _OTHER_TXID)
                if command == "sync":
                    _temp_path(work.target, active, _TXID).rename(temp)
                new_intent = replace(_intent(active), txid=_OTHER_TXID, temp_name=temp.name)
                work.save(replace(active, pending=new_intent), sibling)
        elif change == "grants":
            text = host_toml.read_text(encoding="utf-8")
            assert 'scopes = ["*"]' in text
            host_toml.write_text(
                text.replace('scopes = ["*"]', 'scopes = ["model:fast-v2"]'), encoding="utf-8"
            )
        elif change == "verified-grant":
            # Lose the verified clone grant without changing host.toml.
            (work.repo / ".git" / "sheba-clone-id").unlink()
        elif change == "project-input":
            work.select(_OLD)
        elif change == "secondary-models":
            models = json.loads(secondary.read_bytes())
            models["providers"][_PROVIDER]["models"][1]["name"] = "new display name"
            secondary.write_bytes(_json_bytes(models))
        elif command == "recover":
            # Both layouts can be recovered in isolation. Rule 2 must halt
            # here because the pre-lock target was still the Rule 1 pre-state.
            _temp_path(work.target, entry, _TXID).replace(work.target)
        else:
            # Keep the inode and managed values. Only the raw target digest changes.
            work.target.write_bytes(work.target.read_bytes() + b"\n")

    def snapshot() -> dict[Path, tuple[object, ...] | None]:
        return work.snapshot() | {path: _fingerprint(path) for path in (primary, secondary)}

    before = snapshot()
    concurrent: list[dict[Path, tuple[object, ...] | None]] = []
    flock = fcntl.flock

    def mutate_at_lock(fd: int, operation: int) -> None:
        if (
            operation & fcntl.LOCK_EX
            and not concurrent
            and work.lock.exists()
            and _identity(os.fstat(fd)) == _identity(work.lock.stat())
        ):
            change_state()
            concurrent.append(snapshot())
        flock(fd, operation)

    monkeypatch.setattr(fcntl, "flock", mutate_at_lock)

    _assert_exit(cli(command, *(("--yes",) if command == "sync" else ())), 4)

    assert len(concurrent) == 1, "the concurrent edit must occur at state.lock acquisition"
    assert concurrent[0] != before
    assert snapshot() == concurrent[0]


def _run_admitted_audit(
    work: _Workspace, monkeypatch: pytest.MonkeyPatch, args: list[str]
) -> DualAuditResult:
    # Keep the shared audit hook and strace runner intact. Inject registration
    # after the hook is installed, before invoking main in either child path.
    run = subprocess.run
    marker = "from sheba.cli import main\n"
    setup = (
        f"sys.path.insert(0, {str(Path(__file__).resolve().parent)!r})\n"
        "from test_sync_recover import _TestPiAdapter, register_adapter\n"
        "register_adapter(_TestPiAdapter())\n"
    )

    def run_with_test_adapter(
        argv: list[str], **kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        command = argv.copy()
        pos = command.index(sys.executable) + 1
        assert command[pos] == "-c" and marker in command[pos + 1]
        command[pos + 1] = command[pos + 1].replace(marker, setup + marker, 1)
        return run(command, **kwargs)

    with monkeypatch.context() as scoped:
        scoped.setattr(conftest, "subprocess", SimpleNamespace(run=run_with_test_adapter))
        return run_cli_with_dual_audit(args, work.env.env, cwd=work.repo, stdin_text="")


@pytest.mark.parametrize("command", ["claim", "release", "sync", "recover"])
def test_admitted_write_has_zero_secret_opens_and_no_canary_leaks(
    work: _Workspace,
    monkeypatch: pytest.MonkeyPatch,
    record_property: Callable[[str, str], None],
    command: str,
) -> None:
    canaries = create_canary_files(work.env)
    work.target.write_bytes(_json_bytes(_settings()))
    entry = work.entry(_settings())
    if command == "release":
        work.select(None)
        sibling = work.sibling_entry()
        work.save(entry, sibling)
    elif command == "sync":
        work.save(entry)
    elif command == "recover":
        entry = _interrupted_write(work, published=True)
    native_before = _fingerprint(work.target)
    ledger_before = _fingerprint(work.ledger)
    argv = [command, "--host", "pi", "--cwd", str(work.repo)]
    if command == "sync":
        argv.append("--yes")

    result = _run_admitted_audit(work, monkeypatch, argv)

    _assert_no_echo(_output(result), *canaries.all_tokens)
    _assert_exit(result, 0)
    _assert_no_canary_opens(result, canaries)
    observed_paths = {str(path.resolve()) for path in (work.target, work.ledger)}
    for layer, events in (("Python", result.audit_events), ("strace", result.strace_events)):
        if layer == "strace" and not result.strace_available:
            continue
        assert any(event.resolved_path in observed_paths for event in events), (
            f"{layer} missed native/state opens"
        )

    if result.strace_available:
        trace = work.env.xdg_state / ".sheba-test-strace.log"
        assert ".bak." not in trace.read_text(encoding="utf-8", errors="replace")

    assert _fingerprint(work.ledger) != ledger_before
    for path in (work.target, work.ledger):
        _assert_no_echo(path.read_text(encoding="utf-8"), *canaries.all_tokens)
    if command != "sync":
        assert _fingerprint(work.target) == native_before
    if command == "release":
        remaining = work.read()
        if entry.target_key in remaining:
            assert remaining.pop(entry.target_key) == replace(entry, fields={})
        assert remaining == {sibling.target_key: sibling}
    else:
        expected = _settings() if command == "claim" else _settings(_NEW)
        assert json.loads(work.target.read_bytes()) == expected
        _assert_committed(work, expected)

    if not result.strace_available:
        reason = result.strace_blocked_reason
        assert reason is not None
        record_property("strace_execution_status", "BLOCKED")
        record_property("strace_capability_state", "unverified")
        pytest.skip(f"BLOCKED/unverified: {reason}")


def test_projection_empty_index_codec() -> None:
    raw = b'{"generations":[],"retired_writable_generations":[],"schema_version":1}\n'
    assert projections.serialize_projection_index(ProjectionIndex()) == raw
    assert projections.decode_projection_index(raw) == ProjectionIndex()


def test_projection_pristine_state_uses_no_lock(tmp_path: Path) -> None:
    state_dir = tmp_path / "sheba"
    with projections.projection_state_lock(state_dir) as lock:
        assert lock is None
    assert list(tmp_path.iterdir()) == []


_PROJECTION_CLONE = "0123456789abcdef0123456789abcdef"
_PROJECTION_VERSION = "0.179.0"
_PROJECTION_LIMIT = 4_194_304


def _projection_config(**values: object) -> LoadedConfig:
    return replace(
        LoadedConfig(None, None, None, None, None, None, {}, {}, {}, {}, {}, {}, {}),
        **values,
    )


def _projection_identity(tmp_path: Path, clone_id: str = _PROJECTION_CLONE) -> WorktreeIdentity:
    worktree = tmp_path / f"repo-{clone_id[:4]}"
    return WorktreeIdentity(
        str(worktree), False, str(worktree / ".git"), 11, 23, True, clone_id=clone_id
    )


def _projection_grant(identity: WorktreeIdentity, *scopes: str) -> CloneGrant:
    return CloneGrant(
        identity.clone_id,
        identity.common_dir_realpath,
        identity.common_dir_dev,
        identity.common_dir_ino,
        "2026-01-01T00:00:00Z",
        scopes,
    )


def _projection_rule(key: int, *, private: bool = False) -> ResourceRenderInput:
    name = f"rule-{key}"
    rule = RuleResource(
        id=name,
        text=f"{name} café\n",
        visibility=Visibility.GRANTED_PROJECTS if private else Visibility.PUBLIC,
        source_layer=SourceLayer.MACHINE if private else SourceLayer.GLOBAL,
        asset_root=None,
    )
    return projections.collect_projection_input(
        rule, _projection_config(), (f"rule:{name}",) if private else (), item_key=f"it_{key:016x}"
    )


def _projection_generation(
    scope: Path,
    key: int,
    inputs: tuple[ResourceRenderInput, ...],
    *,
    identity: WorktreeIdentity | None = None,
    writable: bool = False,
    host: HostId = HostId.CODEX,
    mode: str = "standalone",
    profile: str | None = None,
) -> ProjectionGeneration:
    return projections.build_projection_generation(
        host=host,
        host_version=_PROJECTION_VERSION,
        entry_mode=mode,
        renderer_format_version=1,
        profile_name=profile,
        scope_dir=scope,
        items=tuple(item.item for item in inputs),
        host_writable_native=writable,
        identity=identity,
        generation_id=f"gen_{key:016x}",
    )


def _projection_plan(
    inputs: tuple[ResourceRenderInput, ...], path: str = "native/config.toml"
) -> ResourceRenderPlan:
    return ResourceRenderPlan(
        item_outputs=tuple(out for item in inputs for out in item.files),
        native_outputs=(
            ResourceRenderOutput(
                path, "café\n".encode(), tuple(item.item.item_key for item in inputs)
            ),
        ),
    )


def _projection_publish(
    state_dir: Path, gen: ProjectionGeneration, plan: ResourceRenderPlan
) -> ProjectionGeneration:
    with safeio.acquire_state_lock(state_dir):
        return projections.publish_projection_locked(
            state_dir, gen, plan, effective_uid_fn=lambda: 1001
        )


def _projection_root(state_dir: Path, gen: ProjectionGeneration) -> Path:
    return state_dir / "projected" / projections.canonical_rel_gen_dir(gen)


def _projection_reconcile(
    state_dir: Path, *grants: CloneGrant, **options: object
) -> projections.ProjectionReconciliation:
    with projections.projection_state_lock(state_dir) as lock:
        if lock is None:
            return projections.ProjectionReconciliation(ProjectionIndex())
        return projections.reconcile_projections_locked(
            state_dir, lambda: {grant.clone_id: grant for grant in grants}, **options
        )


def _projection_verify(state_dir: Path) -> projections.ProjectionDiskState:
    with safeio.acquire_state_lock(state_dir):
        return projections.verify_projection_index_locked(state_dir)


def _projection_pending(
    gen: ProjectionGeneration, retained: tuple[str, ...]
) -> ProjectionGeneration:
    removed = tuple(item.item_key for item in gen.items if item.item_key not in retained)
    return replace(
        gen,
        state=ProjectionGenerationState.NARROWING,
        pending_narrow=PendingNarrowIntent(
            retained,
            removed,
            tuple(out.relative_path for out in gen.outputs if set(out.contributors) & set(removed)),
        ),
    )


def _golden_projection_bytes() -> bytes:
    schema = (
        Path(__file__).resolve().parents[1]
        / "specs/002-v02-resources-hosts/contracts/config-schema.md"
    ).read_text(encoding="utf-8")
    return schema.split("## 5.", 1)[1].split("```json\n", 1)[1].split("```", 1)[0].encode()


def test_projection_canonical_golden_index(tmp_path: Path) -> None:
    raw = _golden_projection_bytes()
    index = projections.decode_projection_index(raw)
    (gen,) = index.generations
    assert (
        gen.worktree_key
        == projections.worktree_key("/home/user/repos/my-repo")
        == "wt-e7b56b237c1d6a9c"
    )
    assert gen.profile_key == projections.profile_key("codex-work") == "prof-8ba94df433282cb8"
    assert (
        gen.namespace_dir
        == projections.grant_namespace_dir(
            _PROJECTION_CLONE, "/home/user/repos/my-repo/.git", 2049, 12345678
        )
        == "g-abdbb2c07470ba2b"
    )
    assert (
        gen.selection_digest == "038d5f2172a4f6a005c6a4a4c4b42f2f3e2c9044171dcd302acf202dc8fe5f17"
    )
    assert (
        gen.host_version,
        gen.entry_mode,
        gen.renderer_format_version,
        gen.host_writable_native,
    ) == (
        "0.179.0",
        "standalone",
        1,
        True,
    )

    compact = (
        json.dumps(json.loads(raw), ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        + "\n"
    ).encode()
    assert projections.serialize_projection_index(index) == compact
    assert "notes/résumé.md".encode() in compact
    assert projections.decode_projection_index(compact) == index
    assert index.retired_writable_generations == ()

    skill_files = {
        "LICENSE": b"MIT License\n",
        "SKILL.md": (
            b"---\nname: corp-runbook\ndescription: Internal ops runbook\n---\n"
            b"# Corp Runbook\nFollow standard procedures.\n"
        ),
        "notes/résumé.md": "Summary: café\n".encode(),
        "scripts/check.sh": b"#!/bin/sh\nexit 0\n",
    }
    for relpath, content in skill_files.items():
        path = tmp_path / "runbook" / relpath
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        path.chmod(0o755 if relpath.endswith(".sh") else 0o644)
    skill_item = next(item for item in gen.items if item.kind is ResourceKind.SKILL)
    collected = projections.collect_projection_input(
        SkillResource(
            id="corp-runbook",
            source_layer=SourceLayer.MACHINE,
            visibility=Visibility.GRANTED_PROJECTS,
            asset_root=str(tmp_path),
            path="runbook",
        ),
        _projection_config(),
        skill_item.required_scopes * 2,
        item_key=skill_item.item_key,
    )
    assert collected.item == skill_item
    assert (
        skill_item.content_digest
        == "d0e011703aeacebd2732896eda1be515e1c6b410b61a20ce682cb296b3c838f2"
    )
    native = (
        b'[mcp_servers.corp-tickets]\nurl = "https://mcp.corp.example.invalid/mcp"\n'
        b'bearer_token_env_var = "CORP_JIRA_TOKEN"\n'
    )
    assert len(native) == 113
    by_path = (
        {out.relative_path: out.content for out in collected.files}
        | {f"native/skills/corp-runbook/{name}": content for name, content in skill_files.items()}
        | {"native/config.toml": native}
    )
    assert {out.relative_path: out.sha256 for out in gen.outputs} == {
        name: hashlib.sha256(content).hexdigest() for name, content in by_path.items()
    }
    mcp, skill = gen.items
    assert (
        projections.selection_digest(
            gen.host,
            gen.profile_key,
            gen.namespace_kind,
            (skill, replace(mcp, required_scopes=mcp.required_scopes[::-1] + mcp.required_scopes)),
        )
        == gen.selection_digest
    )


@pytest.mark.parametrize(
    ("preimage", "digest"),
    [
        (
            {
                "args": ["--readonly"],
                "command": "/home/user/.config/sheba/global/bin/docs-mcp",
                "credential_env_var": None,
                "transport": "stdio",
            },
            "f89cf0ac11a22a24368fb59a249fad01dc338704620ebc7d5705ff4ac1522c03",
        ),
        (
            {
                "args": ["--mode", "readonly"],
                "command": "/home/user/.local/bin/corp-mcp",
                "credential_env_var": "CORP_TOOL_TOKEN",
                "transport": "stdio",
            },
            "f11b87bb8d2708c2848af67bedef1d0132e25a983707d7e3ad739e2eb5a4bfe1",
        ),
        (
            {
                "allowed_origins": ["https://mcp.corp.example.invalid"] * 2,
                "auth_kind": "none",
                "base_url": "https://mcp.corp.example.invalid/mcp",
                "credential_env_var": "CORP_JIRA_TOKEN",
                "protocol": "openai-compatible",
                "transport": "streamable-http",
            },
            "8459cf8ccbc84244a4624b3d7740023aec801c164cea25bc2f4492a37375217e",
        ),
    ],
)
def test_projection_mcp_content_digest(preimage: dict, digest: str) -> None:
    assert projections.mcp_content_digest(preimage) == digest


def test_projection_non_utf8_posix_path_hashes() -> None:
    index = projections.decode_projection_index(_golden_projection_bytes())
    (gen,) = index.generations
    root = os.fsdecode(b"/home/user/repos/my-repo\xff")
    path = root + "/.git"
    assert projections.worktree_key(root) == "wt-5fa85f4e10e1d71b"
    assert (
        projections.grant_namespace_dir(gen.clone_id, path, 2049, 12345678) == "g-ac2fe998f306206e"
    )
    record = replace(
        gen,
        worktree_key=projections.worktree_key(root),
        common_dir_realpath=safeio.path_to_utf8_surrogateescape(path),
        namespace_dir="g-ac2fe998f306206e",
    )
    changed = replace(index, generations=(record,))
    raw = projections.serialize_projection_index(changed)
    assert b"my-repo\\udcff/.git" in raw
    assert projections.decode_projection_index(raw) == changed


@pytest.mark.parametrize(
    ("origin", "kind", "visibility", "scopes"),
    [
        ("cli", "rule", "public", ()),
        ("profile", "rule", "public", ()),
        ("machine_clone", "rule", "public", ()),
        ("project", "mcp", "public", ()),
        ("project", "skill", "public", ()),
        ("project", "rule", "granted-projects", ("rule:corp-runbook",)),
        ("bundled", "mcp", "public", ()),
        ("bundled", "skill", "granted-projects", ("skill:corp-runbook",)),
        ("global", "skill", "public", ("mcp_env:x",)),
        ("machine", "mcp", "public", ("mcp:other",)),
        ("machine", "mcp", "public", ("mcp:corp-runbook",)),
        ("global", "mcp", "public", ("provider:a", "provider:b")),
        ("global", "mcp", "public", ("mcp_env:a", "mcp_env:b")),
        ("global", "mcp", "public", ("mcp_env:",)),
        ("global", "mcp", "public", ("*",)),
        ("global", "mcp", "public", ("provider:a", "mcp_env:b")),
        ("global", "mcp", "public", ("provider:a", "provider:a")),
        ("machine", "skill", "granted-projects", ()),
    ],
)
def test_projection_rejects_invalid_origins_and_scopes(
    origin: str, kind: str, visibility: str, scopes: tuple[str, ...]
) -> None:
    (gen,) = projections.decode_projection_index(_golden_projection_bytes()).generations
    items = (
        gen.items[0],
        replace(
            gen.items[1],
            source_layer=origin,
            kind=kind,
            visibility=visibility,
            required_scopes=scopes,
        ),
    )
    candidate = replace(
        gen,
        items=items,
        selection_digest=projections.selection_digest(
            gen.host, gen.profile_key, gen.namespace_kind, items
        ),
    )
    raw = projections.serialize_projection_index(ProjectionIndex(generations=(candidate,)))
    with pytest.raises(projections.ProjectionIndexError, match="projection index") as exc:
        projections.decode_projection_index(raw)
    assert exc.value.exit_code is ExitCode.IO_OR_CORRUPT_STATE
    assert exc.value.reason in ("invalid_item_scope_or_origin", "invalid_required_scopes")


@pytest.mark.parametrize(
    ("host", "mode", "public"),
    [
        (HostId.PI, "standalone", False),
        (HostId.PI, "rpc", False),
        (HostId.CODEX, "standalone", False),
        (HostId.CODEX, "app-server", True),
        (HostId.AGY, "standalone", False),
        (HostId.AGY, "acp", True),
        (HostId.DSH, "standalone", False),
    ],
)
def test_projection_closed_entry_mode_partition(
    tmp_path: Path, host: HostId, mode: str, public: bool
) -> None:
    gen = _projection_generation(tmp_path, 1, (_projection_rule(1),), host=host, mode=mode)
    raw = json.loads(projections.serialize_projection_index(ProjectionIndex(generations=(gen,))))
    assert projections.decode_projection_index(json.dumps(raw).encode()).generations == (gen,)
    assert (gen.namespace_kind is ProjectionNamespaceKind.PUBLIC) is public
    raw["generations"][0]["entry_mode"] = (
        "standalone" if public else ("acp" if host is HostId.AGY else "app-server")
    )
    with pytest.raises(projections.ProjectionIndexError) as exc:
        projections.decode_projection_index(json.dumps(raw).encode())
    assert exc.value.reason == "invalid_projection_entry_mode"


@pytest.mark.parametrize("fault", ["output-path", "intent-path", "mismatch"])
def test_projection_protected_segments_precede_stage1_and_set_equality(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fault: str,
) -> None:
    (gen,) = projections.decode_projection_index(_golden_projection_bytes()).generations
    gen = _projection_pending(replace(gen, host_writable_native=False), (gen.items[0].item_key,))
    raw = json.loads(projections.serialize_projection_index(ProjectionIndex(generations=(gen,))))
    entry = raw["generations"][0]
    if fault == "output-path":
        entry["outputs"][0]["relative_path"] = "native/sessions/entry.jsonl"
    else:
        entry["pending_narrow"]["affected_outputs"] = [
            "native/sessions/entry.jsonl" if fault == "intent-path" else "native/other.toml"
        ]

    original = safeio._directory_fd
    protected = safeio.is_protected_segment
    seen = []

    def inspect_segment(segment: str) -> bool:
        seen.append(segment)
        return protected(segment)

    def inspect_dir(root: str | Path, *args: object, **kwargs: object):
        assert Path(root).name != "projected"
        return original(root, *args, **kwargs)

    state_dir = tmp_path / "sheba"
    with safeio.acquire_state_lock(state_dir):
        safeio.atomic_write_bytes(
            state_dir, "v1/projections.json", json.dumps(raw).encode(), create_parents=True
        )
        monkeypatch.setattr(safeio, "is_protected_segment", inspect_segment)
        monkeypatch.setattr(safeio, "_directory_fd", inspect_dir)
        with pytest.raises(projections.ProjectionIndexError) as exc:
            projections.verify_projection_index_locked(state_dir)
    assert exc.value.code == "corrupt_projection_index"
    if fault == "mismatch":
        assert exc.value.reason == "affected_outputs_mismatch"
    else:
        assert "sessions" in seen
        assert exc.value.reason == "protected_output_path_segment"


@pytest.mark.parametrize(
    "fault",
    [
        "bad-version",
        "bad-renderer",
        "bool-renderer",
        "bad-writable",
        "item-owner",
        "missing-owner",
        "multi-owner",
        "duplicate-output",
        "duplicate-contributor",
        "duplicate-generation",
        "bad-selection",
        "bad-namespace",
        "staging-tombstone",
        "overlapping-tombstone",
        "duplicate-tombstone",
        "unsorted-tombstones",
        "too-many-tombstones",
        "too-many-writable",
    ],
)
def test_projection_decode_integrity_guards(fault: str) -> None:
    raw = json.loads(_golden_projection_bytes())
    gen = raw["generations"][0]
    first = gen["outputs"][0]
    mcp, skill = gen["items"]
    path = "w-1111111111111111/codex/prof-default/gen_"
    match fault:
        case "bad-version":
            gen["host_version"] = "\n"
        case "bad-renderer":
            gen["renderer_format_version"] = 0
        case "bool-renderer":
            gen["renderer_format_version"] = True
        case "bad-writable":
            gen["host_writable_native"] = 1
        case "item-owner":
            first["contributors"] = [mcp["item_key"]]
        case "missing-owner":
            first["relative_path"] = "items/it_0000000000000000/LICENSE"
        case "multi-owner":
            first["contributors"].append(mcp["item_key"])
        case "duplicate-output":
            gen["outputs"].append(first)
        case "duplicate-contributor":
            first["contributors"].append(skill["item_key"])
        case "duplicate-generation":
            raw["generations"].append(gen)
        case "bad-selection":
            gen["selection_digest"] = "0" * 64
        case "bad-namespace":
            gen["namespace_dir"] = "g-1111111111111111"
        case "staging-tombstone":
            raw["retired_writable_generations"] = [path + "0" * 16 + ".staging"]
        case "overlapping-tombstone":
            raw["retired_writable_generations"] = [
                f"{gen['namespace_dir']}/{gen['worktree_key']}/codex/{gen['profile_key']}/{gen['generation']}"
            ]
        case "duplicate-tombstone":
            raw["retired_writable_generations"] = [path + "0" * 16] * 2
        case "unsorted-tombstones":
            raw["retired_writable_generations"] = [path + "1" * 16, path + "0" * 16]
        case "too-many-tombstones" | "too-many-writable":
            count = 4097 if fault == "too-many-tombstones" else 4096
            raw["retired_writable_generations"] = [f"{path}{n:016x}" for n in range(count)]
            if fault == "too-many-tombstones":
                raw["generations"] = []
    with pytest.raises(projections.ProjectionIndexError) as exc:
        projections.decode_projection_index(json.dumps(raw).encode())
    assert exc.value.exit_code is ExitCode.IO_OR_CORRUPT_STATE


@pytest.mark.parametrize(
    ("record", "key"),
    [
        ("generation", "host_version"),
        ("item", "item_key"),
        ("output", "relative_path"),
        ("intent", "affected_outputs"),
    ],
)
@pytest.mark.parametrize("fault", ["missing", "extra", "replaced"])
def test_projection_closed_nested_records(record: str, key: str, fault: str) -> None:
    (gen,) = projections.decode_projection_index(_golden_projection_bytes()).generations
    gen = _projection_pending(replace(gen, host_writable_native=False), (gen.items[0].item_key,))
    index = ProjectionIndex(generations=(gen,))
    raw = asdict(index)
    canonical = (
        json.dumps(raw, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n"
    ).encode()
    entry = raw["generations"][0]
    nested = {
        "generation": entry,
        "item": entry["items"][0],
        "output": entry["outputs"][0],
        "intent": entry["pending_narrow"],
    }[record]
    value = nested[key]
    if fault != "extra":
        del nested[key]
    if fault != "missing":
        nested["extra"] = value
    malformed = json.dumps(raw).encode()

    for _ in range(2):
        with pytest.raises(projections.ProjectionIndexError) as exc:
            projections.decode_projection_index(malformed)
        assert exc.value.exit_code is ExitCode.IO_OR_CORRUPT_STATE
        assert exc.value.reason == "invalid_projection_schema"
        assert projections.decode_projection_index(canonical) == index
    assert projections.serialize_projection_index(index) == canonical


@pytest.mark.parametrize(
    "fault", ["writable", "non-grant", "unscoped", "still-covered", "empty", "overlap", "state"]
)
def test_projection_narrowing_intent_decode_guards(tmp_path: Path, fault: str) -> None:
    public = _projection_rule(1).item
    private = _projection_rule(2, private=True).item
    identity = _projection_identity(tmp_path)
    retained, removed = public, private
    if fault == "unscoped":
        retained, removed = private, public
    elif fault == "non-grant":
        removed = replace(private, visibility=Visibility.PUBLIC, required_scopes=())
    elif fault == "still-covered":
        scopes = ("mcp_env:shared",)
        retained = replace(public, kind=ResourceKind.MCP, required_scopes=scopes)
        removed = replace(
            private, kind=ResourceKind.MCP, visibility=Visibility.PUBLIC, required_scopes=scopes
        )
    inputs = tuple(ResourceRenderInput(item) for item in (retained, removed))
    gen = _projection_generation(
        tmp_path, 1, inputs, identity=identity, writable=fault == "writable"
    )
    gen = _projection_pending(gen, () if fault == "empty" else (retained.item_key,))
    if fault == "overlap":
        gen = replace(
            gen,
            pending_narrow=replace(
                gen.pending_narrow, removed_item_keys=(retained.item_key, removed.item_key)
            ),
        )
    elif fault == "state":
        gen = replace(gen, state=ProjectionGenerationState.LIVE)
    with pytest.raises(projections.ProjectionIndexError) as exc:
        projections.decode_projection_index(
            projections.serialize_projection_index(ProjectionIndex(generations=(gen,)))
        )
    assert exc.value.reason in (
        "invalid_narrowing_state",
        "invalid_narrowing_scope_withdrawal",
        "invalid_narrowing_partition",
    )


def _projection_budget_index(count: int, effective_size: int) -> ProjectionIndex:
    (gen,) = projections.decode_projection_index(_golden_projection_bytes()).generations
    index = ProjectionIndex(
        generations=tuple(replace(gen, generation=f"gen_{n:016x}") for n in range(count))
    )
    padding = effective_size - projections.effective_retirement_bytes(index)
    assert padding >= 0
    first = index.generations[0]
    out = replace(first.outputs[-1], relative_path=first.outputs[-1].relative_path + "z" * padding)
    return replace(
        index,
        generations=(replace(first, outputs=(*first.outputs[:-1], out)), *index.generations[1:]),
    )


@pytest.mark.parametrize(("count", "headroom"), [(1, 3), (1, 2), (1, 1), (1, 0), (1553, 0)])
def test_projection_conserved_retirement_boundary(count: int, headroom: int) -> None:
    size = _PROJECTION_LIMIT - headroom
    initial = _projection_budget_index(count, size)
    raw = projections.serialize_projection_index(initial)
    assert len(raw) == size - 4 * count
    assert projections.decode_projection_index(raw) == initial
    retiring = replace(
        initial,
        generations=tuple(
            replace(gen, state=ProjectionGenerationState.RETIRING) for gen in initial.generations
        ),
    )
    assert (
        projections.effective_retirement_bytes(retiring)
        == projections.effective_retirement_bytes(initial)
        == size
    )
    reencoded = projections.serialize_projection_index(retiring)
    assert len(reencoded) == size
    assert projections.decode_projection_index(reencoded) == retiring


def test_projection_rejects_budget_overflow_on_decode_and_write(tmp_path: Path) -> None:
    state_dir = tmp_path / "sheba"
    allowed = _projection_budget_index(1, _PROJECTION_LIMIT)
    with safeio.acquire_state_lock(state_dir):
        projections.save_projection_index_locked(state_dir, allowed)
        raw = (state_dir / "v1/projections.json").read_bytes()
        for count, excess in ((1, 1), (1553, 4 * 1553)):
            rejected = _projection_budget_index(count, _PROJECTION_LIMIT + excess)
            encoded = projections.serialize_projection_index(rejected)
            assert len(encoded) <= _PROJECTION_LIMIT
            with pytest.raises(projections.ProjectionIndexError, match="projection index") as exc:
                projections.decode_projection_index(encoded)
            assert exc.value.reason == "projection_retirement_budget"
            with pytest.raises(projections.ProjectionIndexError):
                projections.save_projection_index_locked(state_dir, rejected)
            assert (state_dir / "v1/projections.json").read_bytes() == raw
        with pytest.raises(projections.ProjectionIndexError) as exc:
            projections.decode_projection_index(raw + b" " * 5)
        assert exc.value.reason == "projection_index_size"


@pytest.mark.parametrize("existing_lock", [False, True])
@pytest.mark.parametrize(
    "case", ["P0", "P1", "P2", "P3-generation", "P3-prefix", "P3-symlink", "P3-mode"]
)
def test_projection_stage1_absent_index_classification(
    tmp_path: Path,
    existing_lock: bool,
    case: str,
) -> None:
    state_dir = tmp_path / "sheba"
    if existing_lock:
        with safeio.acquire_state_lock(state_dir):
            pass
    root = state_dir / "projected"
    profile = root / "public" / "codex" / "prof-default"
    if case != "P0":
        state_dir.mkdir(mode=0o700, exist_ok=True)
        if case == "P3-symlink":
            root.symlink_to(tmp_path / "missing")
        else:
            root.mkdir(mode=0o700)
            if case == "P3-mode":
                # A restrictive umask would turn mkdir(0755) into a valid private root.
                root.chmod(0o755)
    if case in ("P2", "P3-generation"):
        for path in (root / "public", root / "public/codex", profile):
            path.mkdir(mode=0o700)
        if case == "P3-generation":
            (profile / "gen_0000000000000001").mkdir(mode=0o700)
    elif case == "P3-prefix":
        (root / "alien").mkdir(mode=0o700)

    if case.startswith("P3"):
        with pytest.raises(StateIOError) as exc:
            _projection_reconcile(state_dir)
        assert exc.value.code == "corrupt_projection_index"
        assert os.path.lexists(root)
    else:
        assert _projection_reconcile(state_dir).index == ProjectionIndex()
        if case == "P2":
            for path in (root / "public", root / "public/codex", profile):
                assert stat.S_IMODE(path.stat().st_mode) == 0o500
            assert list(profile.iterdir()) == []
    assert (state_dir / "state.lock").exists() == (existing_lock or case != "P0")
    assert not (state_dir / "v1/projections.json").exists()


def test_projection_pristine_reconcile_respects_existing_lock(tmp_path: Path) -> None:
    state_dir = tmp_path / "sheba"
    with safeio.acquire_state_lock(state_dir), pytest.raises(ConflictOrDeniedError) as exc:
        _projection_reconcile(state_dir)
    assert exc.value.code == "lock_busy"
    assert [path.name for path in state_dir.iterdir()] == ["state.lock"]


@pytest.mark.parametrize("writable", [False, True])
def test_projection_publication_private_creation_and_seal_before_rename(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    writable: bool,
) -> None:
    state_dir = tmp_path / "sheba"
    item = _projection_rule(1)
    item = replace(item, files=(replace(item.files[0], exec_bits=0o100),))
    gen = _projection_generation(tmp_path, 1, (item,), writable=writable)
    original_rename = os.rename
    observed_modes = []

    def inspect_rename(src: str, dst: str, **kwargs: int) -> None:
        if src == f"{gen.generation}.staging":
            stage_fd = os.open(src, os.O_RDONLY | os.O_DIRECTORY, dir_fd=kwargs["src_dir_fd"])
            try:
                observed_modes.append(
                    (
                        stat.S_IMODE(os.fstat(stage_fd).st_mode),
                        stat.S_IMODE(os.lstat("native/config.toml", dir_fd=stage_fd).st_mode),
                        stat.S_IMODE(
                            os.lstat(item.files[0].relative_path, dir_fd=stage_fd).st_mode
                        ),
                    )
                )
            finally:
                os.close(stage_fd)
        original_rename(src, dst, **kwargs)

    monkeypatch.setattr(os, "rename", inspect_rename)
    inherited = os.umask(0o777)
    try:
        live = _projection_publish(state_dir, gen, _projection_plan((item,)))
    finally:
        after = os.umask(inherited)
    assert after == 0o777
    assert observed_modes == ([(0o700, 0o600, 0o700)] if writable else [(0o500, 0o400, 0o500)])
    assert stat.S_IMODE((state_dir / "v1").stat().st_mode) == 0o700
    assert stat.S_IMODE((state_dir / "v1/projections.json").stat().st_mode) == 0o600
    current = _projection_root(state_dir, gen).parent
    while current.name != "projected":
        assert stat.S_IMODE(current.stat().st_mode) == 0o500
        current = current.parent
    assert stat.S_IMODE(current.stat().st_mode) == 0o700
    assert _projection_verify(state_dir).index.generations == (live,)


@pytest.mark.parametrize("fault", ["root", "git", "live-bytes", "worst-case-bytes"])
def test_projection_publication_admission_precedes_preparing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fault: str,
) -> None:
    state_dir = tmp_path / "sheba"
    item = _projection_rule(1)
    gen = _projection_generation(tmp_path, 1, (item,), writable=fault == "root")
    expected = "projection_index_capacity_reached"
    if fault == "root":
        expected = "root_execution_unsupported_for_writable_projection"
    elif fault == "git":
        expected = "projection_destination_inside_git_worktree"
    elif fault == "live-bytes":
        monkeypatch.setattr(projections, "MAX_PROJECTION_INDEX_PUBLISH_BYTES", 1)
    else:
        monkeypatch.setattr(projections, "MAX_PROJECTION_INDEX_WORST_CASE_BYTES", 1)

    with safeio.acquire_state_lock(state_dir):
        if fault == "git":
            subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
        with pytest.raises(ConflictOrDeniedError) as exc:
            projections.publish_projection_locked(
                state_dir, gen, _projection_plan((item,)), effective_uid_fn=lambda: 0
            )
    assert exc.value.code == expected
    assert not (state_dir / "v1").exists()
    assert not (state_dir / "projected").exists()


def test_projection_publication_reuses_verified_records_and_writes_canonical_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_dir = tmp_path / "sheba"
    inputs = (_projection_rule(1),)
    path = 'native/café-\udcff"],"retired_writable_generations":.toml'
    plan = _projection_plan(inputs, path)
    old = tuple(
        _projection_publish(state_dir, _projection_generation(tmp_path, key, inputs), plan)
        for key in (1, 2)
    )
    tombstone = projections.canonical_rel_gen_dir(replace(old[0], generation="gen_" + "0" * 16))
    before = ProjectionIndex(generations=old, retired_writable_generations=(tombstone,))
    canonical = projections.serialize_projection_index(before)
    noncanonical = json.dumps(json.loads(canonical), indent=2).encode()
    with safeio.acquire_state_lock(state_dir):
        safeio.atomic_write_bytes(state_dir, "v1/projections.json", noncanonical)

    decoded = []
    writes = []
    decode = projections._decode_generation
    write = projections._write_projection_index_locked

    def count_decode(raw: object) -> ProjectionGeneration:
        gen = decode(raw)
        decoded.append((gen.generation, gen.state))
        return gen

    def capture_write(root: Path, raw: bytes) -> None:
        writes.append(raw)
        write(root, raw)

    new = _projection_generation(tmp_path, 3, inputs)
    with monkeypatch.context() as patcher:
        patcher.setattr(projections, "_decode_generation", count_decode)
        patcher.setattr(projections, "_write_projection_index_locked", capture_write)
        live = _projection_publish(state_dir, new, plan)

    preparing = replace(live, state=ProjectionGenerationState.PREPARING)
    assert decoded == [(gen.generation, gen.state) for gen in (*old, preparing, live)]
    assert writes == [
        projections.serialize_projection_index(replace(before, generations=(*old, appended)))
        for appended in (preparing, live)
    ]
    assert b"caf\xc3\xa9-\\udcff" in writes[1]
    assert _projection_verify(state_dir).index == replace(before, generations=(*old, live))


@pytest.mark.parametrize(
    ("fault", "reason"),
    [
        ("index", "invalid_projection_schema"),
        ("tree", "missing_projection_output"),
        ("new-record", "invalid_projection_schema"),
        ("duplicate-id", "duplicate_generation"),
        ("tombstoned-path", "invalid_retired_writable_generations"),
    ],
)
def test_projection_append_rejects_corruption_and_collisions(
    tmp_path: Path, fault: str, reason: str
) -> None:
    state_dir = tmp_path / "sheba"
    index_path = state_dir / "v1/projections.json"
    inputs = (_projection_rule(1),)
    plan = _projection_plan(inputs)
    old = _projection_publish(state_dir, _projection_generation(tmp_path, 1, inputs), plan)
    new = _projection_generation(tmp_path, 2, inputs)
    with safeio.acquire_state_lock(state_dir):
        if fault == "index":
            raw = json.loads(index_path.read_bytes())
            raw["generations"][0]["renderer_format_version"] = True
            safeio.atomic_write_bytes(state_dir, "v1/projections.json", json.dumps(raw).encode())
        elif fault == "tree":
            native = _projection_root(state_dir, old) / "native"
            native.chmod(0o700)
            (native / "config.toml").unlink()
            native.chmod(0o500)
        elif fault == "new-record":
            new = replace(new, renderer_format_version=True)
        elif fault == "duplicate-id":
            new = replace(
                _projection_generation(tmp_path, 2, inputs, profile="another"),
                generation=old.generation,
            )
        else:
            projections.save_projection_index_locked(
                state_dir,
                ProjectionIndex(
                    generations=(old,),
                    retired_writable_generations=(projections.canonical_rel_gen_dir(new),),
                ),
            )

    before = index_path.read_bytes()
    with pytest.raises(projections.ProjectionIndexError) as exc:
        _projection_publish(state_dir, new, plan)
    assert exc.value.reason == reason
    assert index_path.read_bytes() == before
    assert not _projection_root(state_dir, new).exists()


@pytest.mark.parametrize(
    ("offset", "reason"), [(-1, "projection_index_size"), (0, "projection_retirement_budget")]
)
def test_projection_append_enforces_raw_and_retirement_limits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, offset: int, reason: str
) -> None:
    state_dir = tmp_path / "sheba"
    inputs = (_projection_rule(1),)
    plan = _projection_plan(inputs)
    old = _projection_publish(state_dir, _projection_generation(tmp_path, 1, inputs), plan)
    new = replace(old, generation="gen_0000000000000002", state=ProjectionGenerationState.PREPARING)
    preparing = projections.serialize_projection_index(ProjectionIndex(generations=(old, new)))
    monkeypatch.setattr(safeio, "MAX_DATA_FILE_BYTES", len(preparing) + offset)
    with pytest.raises(projections.ProjectionIndexError) as full_decode:
        projections.decode_projection_index(preparing)
    with pytest.raises(projections.ProjectionIndexError) as append:
        _projection_publish(state_dir, new, plan)
    assert full_decode.value.reason == append.value.reason == reason
    assert _projection_verify(state_dir).index.generations == (old,)
    assert not _projection_root(state_dir, new).exists()


def test_projection_destination_guard_precedes_lock_creation(tmp_path: Path) -> None:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    state_dir = tmp_path / "sheba"
    with pytest.raises(ConflictOrDeniedError) as exc:
        projections.guard_projection_destination(state_dir)
    assert exc.value.code == "projection_destination_inside_git_worktree"
    assert not state_dir.exists()


@pytest.mark.parametrize("lifecycle", ["live", "narrowing", "preparing", "retiring"])
def test_projection_stage1_accepts_nested_directories(
    tmp_path: Path,
    lifecycle: str,
) -> None:
    state_dir = tmp_path / "sheba"
    keep = _projection_rule(1)
    keep = replace(
        keep,
        files=(
            replace(keep.files[0], relative_path=f"items/{keep.item.item_key}/notes/deep/RULE.md"),
        ),
    )
    items = (keep, _projection_rule(2, private=True))
    gen = _projection_generation(tmp_path, 1, items, identity=_projection_identity(tmp_path))
    live = _projection_publish(state_dir, gen, _projection_plan(items))
    root = _projection_root(state_dir, gen)
    if lifecycle == "preparing":
        root.parent.chmod(0o700)
        root.rename(root.with_suffix(".staging"))
        root.parent.chmod(0o500)
        root = root.with_suffix(".staging")
    assert (root / f"items/{keep.item.item_key}").stat().st_nlink >= 2
    current = (
        _projection_pending(live, (keep.item.item_key,))
        if lifecycle == "narrowing"
        else replace(live, state=ProjectionGenerationState(lifecycle))
    )
    with safeio.acquire_state_lock(state_dir):
        projections.save_projection_index_locked(state_dir, ProjectionIndex(generations=(current,)))
    assert _projection_verify(state_dir).index.generations == (current,)


@pytest.mark.parametrize(
    "fault",
    [
        "missing-root",
        "missing-indexed-gen",
        "missing-output",
        "orphan-generation",
        "orphan-staging",
        "foreign-item",
        "extra-file",
        "hardlink",
        "symlink",
        "wrong-file-mode",
        "wrong-dir-mode",
        "wrong-owner",
        "live-narrowing-dir",
        "preparing-narrowing-dir",
        "writable-retiring-narrowing-dir",
    ],
)
def test_projection_stage1_fails_closed_before_removal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fault: str,
) -> None:
    state_dir = tmp_path / "sheba"
    inputs = (_projection_rule(1),)
    gen = _projection_generation(
        tmp_path, 1, inputs, writable=fault == "writable-retiring-narrowing-dir"
    )
    live = _projection_publish(state_dir, gen, _projection_plan(inputs))
    root = _projection_root(state_dir, gen)
    leaf = root / inputs[0].files[0].relative_path
    index_path = state_dir / "v1/projections.json"
    match fault:
        case "missing-root":
            (state_dir / "projected").rename(state_dir / "detached")
        case "missing-indexed-gen":
            root.parent.chmod(0o700)
            root.chmod(0o700)
            root.rename(state_dir / "detached")
        case "missing-output":
            leaf.parent.chmod(0o700)
            leaf.unlink()
            leaf.parent.chmod(0o500)
        case "orphan-generation" | "orphan-staging":
            root.parent.chmod(0o700)
            name = (
                "gen_0000000000000011" if fault == "orphan-generation" else root.name + ".staging"
            )
            (root.parent / name).mkdir(mode=0o500)
        case "foreign-item":
            (root / "items").chmod(0o700)
            (root / "items/it_aaaaaaaaaaaaaaaa").mkdir(mode=0o500)
            (root / "items").chmod(0o500)
        case "extra-file" | "hardlink" | "symlink":
            leaf.parent.chmod(0o700)
            outside = tmp_path / "outside"
            outside.write_bytes(b"outside")
            outside.chmod(0o400)
            if fault == "extra-file":
                (leaf.parent / "foreign").write_bytes(b"foreign")
            else:
                leaf.unlink()
                if fault == "symlink":
                    leaf.symlink_to(outside)
                else:
                    os.link(outside, leaf)
            leaf.parent.chmod(0o500)
        case "wrong-file-mode":
            leaf.chmod(0o600)
        case "wrong-dir-mode":
            leaf.parent.chmod(0o700)
        case "wrong-owner":
            original = os.lstat

            def misowned(path: str | Path, **kwargs: int) -> os.stat_result:
                info = original(path, **kwargs)
                if path == leaf.name:
                    values = list(info)
                    values[4] = os.geteuid() + 1
                    return os.stat_result(values)
                return info

            monkeypatch.setattr(os, "lstat", misowned)
        case _:
            if fault != "live-narrowing-dir":
                state = (
                    ProjectionGenerationState.PREPARING
                    if fault == "preparing-narrowing-dir"
                    else ProjectionGenerationState.RETIRING
                )
                with safeio.acquire_state_lock(state_dir):
                    projections.save_projection_index_locked(
                        state_dir,
                        ProjectionIndex(generations=(replace(live, state=state),)),
                    )
            root.chmod(0o700)
            (root / "native.narrowing").mkdir(mode=0o500)
            root.chmod(0o700 if gen.host_writable_native else 0o500)
    original_index = index_path.read_bytes()

    def unexpected_remove(*args: object, **kwargs: object) -> None:
        pytest.fail("Stage 1 must finish before any removal")

    monkeypatch.setattr(safeio, "safe_remove_owned_projection_tree", unexpected_remove)
    with pytest.raises(StateIOError) as exc:
        _projection_reconcile(state_dir)
    assert exc.value.code == "corrupt_projection_index"
    assert index_path.read_bytes() == original_index


@pytest.mark.parametrize("fault", ["none", "missing", "symlink", "hardlink", "wrong-owner"])
def test_projection_stage1_writable_native_is_indexed_metadata_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fault: str,
) -> None:
    state_dir = tmp_path / "sheba"
    items = (_projection_rule(1),)
    gen = _projection_generation(tmp_path, 1, items, writable=True)
    live = _projection_publish(state_dir, gen, _projection_plan(items, "native/conf/config.toml"))
    native = _projection_root(state_dir, gen) / "native"
    (native / "sessions").mkdir()
    (native / "sessions/transcript.jsonl").write_bytes(b"host-owned data")
    native_stat = native.stat()
    leaf = native / "conf/config.toml"
    leaf.chmod(0o644)

    if fault in ("missing", "symlink", "hardlink"):
        leaf.unlink()
        outside = tmp_path / "unmanaged"
        outside.touch()
        if fault == "symlink":
            leaf.symlink_to(outside)
        elif fault == "hardlink":
            os.link(outside, leaf)
    elif fault == "wrong-owner":
        original_lstat = os.lstat

        def lstat(path: str, **kwargs: int) -> os.stat_result:
            info = original_lstat(path, **kwargs)
            if path == "config.toml":
                values = list(info)
                values[4] = os.geteuid() + 1
                return os.stat_result(values)
            return info

        monkeypatch.setattr(os, "lstat", lstat)

    original_open, original_scan = os.open, os.scandir

    def audit_open(path: str | Path, flags: int, *args: int, **kwargs: int) -> int:
        assert Path(path).name not in {"sessions", "transcript.jsonl", "config.toml", "RULE.md"}
        return original_open(path, flags, *args, **kwargs)

    def audit_scan(path: int):
        assert not os.path.samestat(os.fstat(path), native_stat)
        return original_scan(path)

    monkeypatch.setattr(os, "open", audit_open)
    monkeypatch.setattr(os, "scandir", audit_scan)
    if fault == "none":
        assert _projection_verify(state_dir).index.generations == (live,)
        assert projections.live_projection_complete_readonly(state_dir, live)
    else:
        with pytest.raises(StateIOError) as exc:
            _projection_verify(state_dir)
        assert exc.value.code == "corrupt_projection_index"
        assert not projections.live_projection_complete_readonly(state_dir, live)


def test_projection_readonly_index_load_never_repairs_filesystem(tmp_path: Path) -> None:
    state_dir = tmp_path / "sheba"
    inputs = (_projection_rule(1),)
    gen = _projection_publish(
        state_dir, _projection_generation(tmp_path, 1, inputs), _projection_plan(inputs)
    )
    profile = _projection_root(state_dir, gen).parent
    profile.chmod(0o700)
    assert projections.load_projection_index_readonly(state_dir).generations == (gen,)
    assert projections.live_projection_complete_readonly(state_dir, gen)
    assert stat.S_IMODE(profile.stat().st_mode) == 0o700
    _projection_verify(state_dir)
    assert stat.S_IMODE(profile.stat().st_mode) == 0o500


def _projection_recreate_home(profile: Path, leaf: str, mode: int = 0o700) -> Path:
    initial_mode = stat.S_IMODE(profile.stat().st_mode)
    profile.chmod(0o700)
    try:
        gen_dir = profile / leaf
        gen_dir.mkdir(mode=0o700)
        native = gen_dir / "native"
        native.mkdir(mode=0o700)
        (native / "sessions").mkdir(mode=0o755)
        (native / "sessions/late.jsonl").write_bytes(b"disposable session")
        native.chmod(mode)
        gen_dir.chmod(mode)
    finally:
        profile.chmod(initial_mode)
    return gen_dir


def test_projection_full_writable_slots_still_admit_readonly(tmp_path: Path) -> None:
    state_dir = tmp_path / "sheba"
    inputs = (_projection_rule(1), _projection_rule(2, private=True))
    identity = _projection_identity(tmp_path)
    plan = _projection_plan(inputs)
    first = _projection_publish(
        state_dir,
        _projection_generation(tmp_path, 1, inputs, identity=identity, writable=True),
        plan,
    )
    # These tombstones are absent under the same sealed profile as the active projection.
    prefix, _, _ = projections.canonical_rel_gen_dir(first).rpartition("/")
    reserved = tuple(f"{prefix}/gen_{n:016x}" for n in range(10000, 14095))
    with safeio.acquire_state_lock(state_dir):
        projections.save_projection_index_locked(
            state_dir, ProjectionIndex(generations=(first,), retired_writable_generations=reserved)
        )
        raw = (state_dir / "v1/projections.json").read_bytes()
        new = replace(first, generation="gen_0000000000000002")
        with pytest.raises(ConflictOrDeniedError) as exc:
            projections.publish_projection_locked(
                state_dir, new, plan, effective_uid_fn=lambda: 1001
            )
        assert exc.value.code == "projection_index_capacity_reached"
        assert (state_dir / "v1/projections.json").read_bytes() == raw
        assert not _projection_root(state_dir, new).exists()
        new = projections.publish_projection_locked(
            state_dir,
            replace(new, host_writable_native=False),
            plan,
            effective_uid_fn=lambda: 1001,
        )
        retired = projections.retire_projection_locked(state_dir, first.generation)
    assert len(retired.retired_writable_generations) == 4096
    assert retired.generations == (new,)

    grant = _projection_grant(identity)
    reconciled = _projection_reconcile(state_dir, grant, effective_uid_fn=lambda: 0)
    assert reconciled.index.retired_writable_generations == retired.retired_writable_generations
    assert reconciled.removed_generations == 1
    assert not _projection_root(state_dir, new).exists()

    compacted = _projection_reconcile(state_dir, grant, prune_retired_tombstones=True)
    assert compacted.pruned_tombstones == 4096
    assert compacted.index == ProjectionIndex()


@pytest.mark.parametrize("mode", [0o755, 0o000])
def test_projection_owned_writable_retirement_normalizes_and_unlinks_without_file_opens(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mode: int,
) -> None:
    state_dir = tmp_path / "sheba"
    inputs = (_projection_rule(1),)
    gen = _projection_publish(
        state_dir,
        _projection_generation(tmp_path, 1, inputs, writable=True),
        _projection_plan(inputs),
    )
    path = _projection_root(state_dir, gen)
    native = path / "native"
    (native / "sessions").mkdir(mode=0o755)
    (native / "sessions/transcript.jsonl").write_bytes(b"host data")
    native.chmod(mode)
    path.chmod(mode)
    with safeio.acquire_state_lock(state_dir):
        projections.save_projection_index_locked(
            state_dir,
            ProjectionIndex(generations=(replace(gen, state=ProjectionGenerationState.RETIRING),)),
        )
    if mode == 0 and not (hasattr(os, "O_PATH") and Path("/proc/self/fd").is_dir()):
        path.chmod(0o700)
        native.chmod(0o700)
        pytest.skip("identity-bound normalization requires Linux O_PATH and /proc/self/fd")
    original_open = os.open

    def audit_open(path: str | Path, flags: int, *args: int, **kwargs: int) -> int:
        assert Path(path).name not in {"transcript.jsonl", "config.toml", "RULE.md"}
        if Path(path).name == "sessions":
            assert flags & os.O_DIRECTORY
        return original_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", audit_open)
    result = _projection_reconcile(state_dir)
    assert result.removed_generations == 1
    assert result.index.retired_writable_generations == (projections.canonical_rel_gen_dir(gen),)
    assert not path.exists()
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o500


def test_projection_unreadable_tombstone_without_o_path_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state_dir = tmp_path / "sheba"
    inputs = (_projection_rule(1),)
    live = _projection_publish(
        state_dir,
        _projection_generation(tmp_path, 1, inputs, writable=True),
        _projection_plan(inputs),
    )
    root = _projection_root(state_dir, live)
    with safeio.acquire_state_lock(state_dir):
        projections.retire_projection_locked(state_dir, live.generation)
    _projection_recreate_home(root.parent, root.name, 0o000)
    original_open = os.open

    def deny_open(path: str | Path, flags: int, *args: int, **kwargs: int) -> int:
        if path == root.name:
            raise PermissionError(errno.EACCES, "unreadable owned generation")
        return original_open(path, flags, *args, **kwargs)

    def reject_mutation(*args: object, **kwargs: object) -> None:
        pytest.fail("unreadable generation must fail closed without chmod or unlink")

    with monkeypatch.context() as patcher:
        patcher.delattr(os, "O_PATH", raising=False)
        patcher.setattr(os, "open", deny_open)
        patcher.setattr(os, "chmod", reject_mutation)
        patcher.setattr(os, "unlink", reject_mutation)
        with pytest.raises(StateIOError) as exc:
            _projection_reconcile(state_dir)
        assert exc.value.code == "corrupt_projection_index"
    assert stat.S_IMODE(root.stat().st_mode) == 0o000
    root.chmod(0o700)
    (root / "native").chmod(0o700)


def test_projection_preparing_cleanup_preserves_preparing_authorization_and_order(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state_dir = tmp_path / "sheba"
    inputs = (_projection_rule(1, private=True),)
    identity = _projection_identity(tmp_path)
    first, second = (
        _projection_publish(
            state_dir,
            _projection_generation(
                tmp_path, key, inputs, identity=identity, writable=True, profile=f"p{key}"
            ),
            _projection_plan(inputs),
        )
        for key in (1, 2)
    )
    partial = _projection_root(state_dir, second)
    partial.parent.chmod(0o700)
    (partial.parent / f"{partial.name}.staging").mkdir(mode=0o700)
    partial.parent.chmod(0o500)
    preparing = replace(second, state=ProjectionGenerationState.PREPARING)
    seen = []
    original = safeio.safe_remove_owned_projection_tree

    def remove(
        *args: object, generation: ProjectionGeneration | None = None, **kwargs: object
    ) -> None:
        seen.append((args[1], generation.state))
        original(*args, generation=generation, **kwargs)

    def grant_commit() -> dict:
        assert not partial.exists()
        assert not partial.with_suffix(".staging").exists()
        assert projections.load_projection_index_readonly(state_dir).generations == (first,)
        return {}

    monkeypatch.setattr(safeio, "safe_remove_owned_projection_tree", remove)
    with safeio.acquire_state_lock(state_dir):
        projections.save_projection_index_locked(
            state_dir, ProjectionIndex(generations=(first, preparing))
        )
        result = projections.reconcile_projections_locked(state_dir, grant_commit)
    assert [state for _, state in seen] == [
        ProjectionGenerationState.PREPARING,
        ProjectionGenerationState.PREPARING,
        ProjectionGenerationState.RETIRING,
    ]
    assert result.removed_generations == 2
    assert result.index.retired_writable_generations == (projections.canonical_rel_gen_dir(first),)


def test_projection_bulk_retirement_pass_zero_across_profiles(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state_dir = tmp_path / "sheba"
    identity = _projection_identity(tmp_path)
    inputs = (_projection_rule(1, private=True),)
    generations = tuple(
        _projection_publish(
            state_dir,
            _projection_generation(
                tmp_path, i, inputs, identity=identity, profile=f"p{i % 5}", writable=True
            ),
            _projection_plan(inputs),
        )
        for i in range(10)
    )
    calls = []
    original = safeio.safe_remove_owned_projection_tree

    def remove(root: Path, path: str, **kwargs: object) -> None:
        calls.append(path)
        original(root, path, **kwargs)

    monkeypatch.setattr(safeio, "safe_remove_owned_projection_tree", remove)
    result = _projection_reconcile(state_dir)
    paths = sorted(projections.canonical_rel_gen_dir(gen) for gen in generations)
    assert result.removed_generations == len(generations)
    assert calls == paths
    assert result.index.retired_writable_generations == tuple(paths)
    assert all(
        stat.S_IMODE(_projection_root(state_dir, gen).parent.stat().st_mode) == 0o500
        for gen in generations
    )


def test_projection_sweep_rescans_for_second_recreation_and_compaction_retains_observed_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state_dir = tmp_path / "sheba"
    items = (_projection_rule(1),)
    records = tuple(
        _projection_publish(
            state_dir,
            _projection_generation(tmp_path, i, items, writable=True),
            _projection_plan(items),
        )
        for i in range(1, 4)
    )
    with safeio.acquire_state_lock(state_dir):
        for gen in records:
            projections.retire_projection_locked(state_dir, gen.generation)
    roots = tuple(_projection_root(state_dir, gen) for gen in records)
    _projection_recreate_home(roots[0].parent, roots[0].name, 0o755)
    original = safeio.safe_remove_owned_projection_tree
    observed = []

    def recreate_during_removal(root: Path, relpath: str, **kwargs: object) -> None:
        observed.append(relpath)
        original(root, relpath, **kwargs)
        if len(observed) == 1:
            _projection_recreate_home(roots[1].parent, roots[1].name, 0o755)

    monkeypatch.setattr(safeio, "safe_remove_owned_projection_tree", recreate_during_removal)
    result = _projection_reconcile(state_dir, prune_retired_tombstones=True)
    expected = [projections.canonical_rel_gen_dir(gen) for gen in records[:2]]
    assert observed == expected
    assert result.pruned_tombstones == 1
    assert result.index.retired_writable_generations == tuple(expected)
    assert all(not path.exists() for path in roots)
    assert stat.S_IMODE(roots[0].parent.stat().st_mode) == 0o500


def test_projection_publication_sweeps_tombstone_recreated_in_same_profile(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state_dir = tmp_path / "sheba"
    items = (_projection_rule(1),)
    gone = _projection_publish(
        state_dir,
        _projection_generation(tmp_path, 1, items, writable=True),
        _projection_plan(items),
    )
    with safeio.acquire_state_lock(state_dir):
        projections.retire_projection_locked(state_dir, gone.generation)
    old_path = _projection_root(state_dir, gone)
    original = os.rename

    def rename(src: str, dst: str, **kwargs: int) -> None:
        original(src, dst, **kwargs)
        if src.endswith(".staging"):
            assert stat.S_IMODE(os.fstat(kwargs["dst_dir_fd"]).st_mode) == 0o700
            _projection_recreate_home(old_path.parent, old_path.name, 0o755)

    monkeypatch.setattr(os, "rename", rename)
    new = _projection_publish(
        state_dir, _projection_generation(tmp_path, 2, items), _projection_plan(items)
    )
    assert not old_path.exists()
    assert _projection_verify(state_dir).index.generations == (new,)


@pytest.mark.parametrize("failure", [errno.ENOTEMPTY, errno.EEXIST, None])
def test_projection_bounded_sweep_contention_keeps_retiring_intent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure: int | None,
) -> None:
    state_dir = tmp_path / "sheba"
    identity = _projection_identity(tmp_path)
    items = (_projection_rule(1, private=True),)
    gen = _projection_publish(
        state_dir,
        _projection_generation(tmp_path, 1, items, writable=True, identity=identity),
        _projection_plan(items),
    )
    path = _projection_root(state_dir, gen)
    calls = []
    original_rmdir = os.rmdir
    original_remove = safeio.safe_remove_owned_projection_tree

    def active_rmdir(name: str, **kwargs: object) -> None:
        if name == gen.generation and failure is not None:
            raise OSError(failure, "writer raced")
        original_rmdir(name, **kwargs)

    def remove(root: Path, relpath: str, **kwargs: object) -> None:
        calls.append(relpath)
        try:
            original_remove(root, relpath, **kwargs)
        finally:
            assert stat.S_IMODE(path.parent.stat().st_mode) == 0o500
        if failure is None:
            _projection_recreate_home(path.parent, path.name, 0o755)

    with monkeypatch.context() as patcher:
        patcher.setattr(os, "rmdir", active_rmdir)
        patcher.setattr(safeio, "safe_remove_owned_projection_tree", remove)
        with pytest.raises(ConflictOrDeniedError) as exc:
            _projection_reconcile(state_dir)
        assert exc.value.code == "active_host_writer_contention"
        assert len(calls) == 4
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o500

    before_retry = projections.load_projection_index_readonly(state_dir)
    assert before_retry.generations == (replace(gen, state=ProjectionGenerationState.RETIRING),)
    assert before_retry.retired_writable_generations == ()
    completed = _projection_reconcile(state_dir)
    assert completed.removed_generations == 1
    assert completed.index.retired_writable_generations == (projections.canonical_rel_gen_dir(gen),)
    assert not path.exists()


class _ProjectionRenderer(codex_host.CodexAdapter):
    def __init__(
        self,
        paths: tuple[str, ...] = ("native/config.toml",),
        *,
        read_only: bool = True,
        renderer_format: int = 1,
    ) -> None:
        self.paths = paths
        self.read_only = read_only
        self.renderer_format = renderer_format
        self.inputs: list[tuple[ResourceRenderInput, ...]] = []

    def capability(self) -> HostAdapterCapability:
        return replace(
            super().capability(),
            discovery_tree_read_only={(_PROJECTION_VERSION, "standalone"): self.read_only},
            renderer_format_version=self.renderer_format,
        )

    def render_retained_projection(
        self,
        generation: ProjectionGeneration,
        generation_root: str,
        retained_items: tuple[ResourceRenderInput, ...],
    ) -> ResourceRenderPlan:
        self.inputs.append(retained_items)
        contributors = tuple(item.item.item_key for item in retained_items)
        content = "\n".join(item.item.id for item in retained_items).encode()
        return ResourceRenderPlan(
            native_outputs=tuple(
                ResourceRenderOutput(path, content, contributors) for path in self.paths
            )
        )


class _ProjectionCrash(BaseException):
    """Inject termination between durable publication and filesystem boundaries."""


@pytest.mark.parametrize("boundary", ["preparing", "staging", "renamed", "live-invalid"])
def test_projection_publication_crash_replay_discards_preparing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    boundary: str,
) -> None:
    state_dir = tmp_path / "sheba"
    inputs = (_projection_rule(1),)
    old = _projection_publish(
        state_dir, _projection_generation(tmp_path, 1, inputs), _projection_plan(inputs)
    )
    gen = _projection_generation(tmp_path, 2, inputs, writable=True)
    plan = _projection_plan(inputs)
    original_write = projections._write_projection_index_locked
    original_encode = projections._encode_projection_json
    original_rename = os.rename

    def write(root: Path, raw: bytes) -> None:
        original_write(root, raw)
        if boundary == "preparing":
            raise _ProjectionCrash()

    def encode(value: object) -> bytes:
        if (
            isinstance(value, ProjectionGeneration)
            and value.generation == gen.generation
            and value.state is ProjectionGenerationState.LIVE
        ):
            value = replace(value, renderer_format_version=True)
        return original_encode(value)

    def rename(src: str, dst: str, **kwargs: int) -> None:
        if boundary != "staging":
            original_rename(src, dst, **kwargs)
        raise _ProjectionCrash()

    with monkeypatch.context() as patcher:
        if boundary == "live-invalid":
            patcher.setattr(projections, "_encode_projection_json", encode)
            with pytest.raises(projections.ProjectionIndexError) as exc:
                _projection_publish(state_dir, gen, plan)
            assert exc.value.reason == "invalid_projection_schema"
        else:
            patcher.setattr(projections, "_write_projection_index_locked", write)
            patcher.setattr(os, "rename", rename)
            with pytest.raises(_ProjectionCrash):
                _projection_publish(state_dir, gen, plan)
    durable = projections.load_projection_index_readonly(state_dir)
    assert durable.generations[0] == old
    assert durable.generations[1].state is ProjectionGenerationState.PREPARING
    path = _projection_root(state_dir, gen)
    assert path.with_suffix(".staging").exists() is (boundary == "staging")
    assert path.exists() is (boundary in ("renamed", "live-invalid"))
    result = _projection_reconcile(state_dir)
    assert result.index == ProjectionIndex(generations=(old,))
    assert result.removed_generations == 1
    assert not path.exists() and not path.with_suffix(".staging").exists()
    assert _projection_verify(state_dir).index == result.index
    assert _projection_reconcile(state_dir).removed_generations == 0


@pytest.mark.parametrize("boundary", ["retiring", "deleted"])
def test_projection_retirement_crash_replay_preserves_writable_reservation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    boundary: str,
) -> None:
    state_dir = tmp_path / "sheba"
    identity = _projection_identity(tmp_path)
    inputs = (_projection_rule(1, private=True),)
    live = _projection_publish(
        state_dir,
        _projection_generation(tmp_path, 1, inputs, identity=identity, writable=True),
        _projection_plan(inputs),
    )
    original = safeio.safe_remove_owned_projection_tree

    def remove(*args: object, **kwargs: object) -> None:
        durable = projections.load_projection_index_readonly(state_dir)
        assert durable.generations == (replace(live, state=ProjectionGenerationState.RETIRING),)
        assert durable.retired_writable_generations == ()
        if boundary == "deleted":
            original(*args, **kwargs)
        raise _ProjectionCrash()

    with monkeypatch.context() as patcher:
        patcher.setattr(safeio, "safe_remove_owned_projection_tree", remove)
        with pytest.raises(_ProjectionCrash):
            _projection_reconcile(state_dir)
    path = _projection_root(state_dir, live)
    assert path.exists() is (boundary == "retiring")
    result = _projection_reconcile(state_dir)
    assert result.removed_generations == 1
    assert result.index.retired_writable_generations == (projections.canonical_rel_gen_dir(live),)
    assert not path.exists()


@pytest.mark.parametrize("boundary", ["intent", "staged", "swapped", "item-removed", "final-live"])
def test_projection_narrowing_crash_replays_and_never_reads_old_native(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    boundary: str,
) -> None:
    state_dir = tmp_path / "sheba"
    identity = _projection_identity(tmp_path)
    first, second = _projection_rule(1), _projection_rule(2, private=True)
    items = (first, second)
    gen = _projection_publish(
        state_dir,
        _projection_generation(tmp_path, 1, items, identity=identity),
        _projection_plan(items),
    )
    native_path = _projection_root(state_dir, gen) / "native/config.toml"
    renderer = _ProjectionRenderer()
    context = projections.RetainedProjectionRenderer(renderer, _PROJECTION_VERSION)
    options = {"renderer_for_generation": lambda _: context, "effective_uid_fn": lambda: 1001}
    original_save, original_rename = projections.save_projection_index_locked, os.rename
    original_remove = safeio.safe_remove_owned_projection_subtree
    original_open = os.open

    def save(root: Path, next_index: ProjectionIndex) -> None:
        original_save(root, next_index)
        (current,) = next_index.generations
        if (boundary == "intent" and current.state is ProjectionGenerationState.NARROWING) or (
            boundary == "final-live" and current.state is ProjectionGenerationState.LIVE
        ):
            raise _ProjectionCrash()

    def rename(src: str, dst: str, **kwargs: int) -> None:
        assert src == "native.narrowing"
        staged = os.lstat(src, dir_fd=kwargs["src_dir_fd"])
        staged_file = os.lstat(f"{src}/config.toml", dir_fd=kwargs["src_dir_fd"])
        assert stat.S_IMODE(staged.st_mode) == 0o500
        assert stat.S_IMODE(staged_file.st_mode) == 0o400
        if boundary == "staged":
            raise _ProjectionCrash()
        original_rename(src, dst, **kwargs)
        if boundary == "swapped":
            raise _ProjectionCrash()

    def remove(root: Path, current: ProjectionGeneration, subtree: str) -> None:
        original_remove(root, current, subtree)
        if boundary == "item-removed" and subtree == f"items/{second.item.item_key}":
            raise _ProjectionCrash()

    def audit_open(path: str | Path, flags: int, *args: int, **kwargs: int) -> int:
        if path == "config.toml":
            assert flags & os.O_ACCMODE == os.O_WRONLY
        return original_open(path, flags, *args, **kwargs)

    with monkeypatch.context() as patcher:
        patcher.setattr(os, "open", audit_open)
        patcher.setattr(os, "rename", rename)
        with monkeypatch.context() as interrupt:
            interrupt.setattr(projections, "save_projection_index_locked", save)
            interrupt.setattr(safeio, "safe_remove_owned_projection_subtree", remove)
            with pytest.raises(_ProjectionCrash):
                _projection_reconcile(state_dir, _projection_grant(identity), **options)
        if boundary in ("staged", "swapped"):
            patcher.setattr(os, "rename", original_rename)
        durable = projections.load_projection_index_readonly(state_dir)
        expected_state = (
            ProjectionGenerationState.LIVE
            if boundary == "final-live"
            else ProjectionGenerationState.NARROWING
        )
        assert durable.generations[0].state is expected_state
        # A re-granted scope cannot resurrect the removed item from the durable intent.
        result = _projection_reconcile(state_dir, _projection_grant(identity, "*"), **options)

    assert (
        result.rewritten_generations
        == result.removed_items
        == (0 if boundary == "final-live" else 1)
    )
    assert result.removed_generations == 0
    (current,) = result.index.generations
    assert current.items == (first.item,)
    assert current.state is ProjectionGenerationState.LIVE
    assert current.pending_narrow is None
    assert current.selection_digest != gen.selection_digest
    assert current.namespace_dir == gen.namespace_dir
    assert native_path.read_text() == first.item.id
    assert not (_projection_root(state_dir, gen) / second.files[0].relative_path).exists()
    assert _projection_verify(state_dir).index == result.index


def test_projection_narrowing_replay_persists_further_shrink_before_deleting(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state_dir = tmp_path / "sheba"
    identity = _projection_identity(tmp_path)
    items = (
        _projection_rule(1),
        _projection_rule(2, private=True),
        _projection_rule(3, private=True),
    )
    gen = _projection_publish(
        state_dir,
        _projection_generation(tmp_path, 1, items, identity=identity),
        _projection_plan(items),
    )
    original = _projection_pending(gen, (items[0].item.item_key, items[1].item.item_key))
    with safeio.acquire_state_lock(state_dir):
        projections.save_projection_index_locked(
            state_dir, ProjectionIndex(generations=(original,))
        )
    context = projections.RetainedProjectionRenderer(_ProjectionRenderer(), _PROJECTION_VERSION)

    def remove(root: Path, current: ProjectionGeneration, subtree: str) -> None:
        (durable,) = projections.load_projection_index_readonly(state_dir).generations
        assert current == durable
        assert durable.pending_narrow.retained_item_keys == (items[0].item.item_key,)
        assert durable.pending_narrow.removed_item_keys == (
            items[1].item.item_key,
            items[2].item.item_key,
        )
        raise _ProjectionCrash()

    with monkeypatch.context() as patcher:
        patcher.setattr(safeio, "safe_remove_owned_projection_subtree", remove)
        with pytest.raises(_ProjectionCrash):
            _projection_reconcile(
                state_dir,
                _projection_grant(identity, "rule:rule-3"),
                renderer_for_generation=lambda _: context,
                effective_uid_fn=lambda: 1001,
            )
    result = _projection_reconcile(
        state_dir,
        _projection_grant(identity, "*"),
        renderer_for_generation=lambda _: context,
        effective_uid_fn=lambda: 1001,
    )
    assert result.removed_items == 2
    assert result.index.generations[0].items == (items[0].item,)


@pytest.mark.parametrize("writable,root", [(True, False), (False, True)])
def test_projection_mixed_generation_without_writer_isolation_retires_without_renderer(
    tmp_path: Path,
    writable: bool,
    root: bool,
) -> None:
    state_dir = tmp_path / "sheba"
    identity = _projection_identity(tmp_path)
    items = (_projection_rule(1), _projection_rule(2, private=True))
    gen = _projection_publish(
        state_dir,
        _projection_generation(tmp_path, 1, items, identity=identity, writable=writable),
        _projection_plan(items),
    )

    def unsupported(generation: ProjectionGeneration) -> None:
        pytest.fail("writer isolation must be established before loading a renderer")

    result = _projection_reconcile(
        state_dir,
        _projection_grant(identity),
        renderer_for_generation=unsupported,
        effective_uid_fn=lambda: 0 if root else 1001,
    )
    assert result.removed_generations == 1
    assert result.rewritten_generations == 0
    assert result.index.retired_writable_generations == (
        (projections.canonical_rel_gen_dir(gen),) if writable else ()
    )


@pytest.mark.parametrize("state", ["live", "narrowing"])
@pytest.mark.parametrize(
    "failure", ["version", "format", "read-only", "layout", "leaf-digest", "item-digest", "git"]
)
def test_projection_stage2_gate_failure_retires_durably_before_deletion(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    state: str,
    failure: str,
) -> None:
    state_dir = tmp_path / "sheba"
    identity = _projection_identity(tmp_path)
    keep, remove = _projection_rule(1), _projection_rule(2, private=True)
    items = (keep, remove)
    gen = _projection_publish(
        state_dir,
        _projection_generation(tmp_path, 1, items, identity=identity),
        _projection_plan(items),
    )
    gen_path = _projection_root(state_dir, gen)
    if failure == "leaf-digest":
        out = gen.outputs[0]
        gen = replace(gen, outputs=(replace(out, sha256="0" * 64), *gen.outputs[1:]))
    elif failure == "item-digest":
        leaf = gen_path / keep.files[0].relative_path
        leaf.chmod(0o600)
        leaf.write_bytes(b"changed")
        leaf.chmod(0o400)
        gen = replace(
            gen,
            outputs=(
                replace(gen.outputs[0], sha256=safeio.sha256_bytes(b"changed")),
                *gen.outputs[1:],
            ),
        )
    elif failure == "git":
        subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    if state == "narrowing":
        gen = _projection_pending(gen, (keep.item.item_key,))
    with safeio.acquire_state_lock(state_dir):
        projections.save_projection_index_locked(state_dir, ProjectionIndex(generations=(gen,)))

    renderer = _ProjectionRenderer(
        ("native/new.toml",) if failure == "layout" else ("native/config.toml",),
        read_only=failure != "read-only",
        renderer_format=2 if failure == "format" else 1,
    )
    context = projections.RetainedProjectionRenderer(
        renderer,
        "0.175.0" if failure == "version" else _PROJECTION_VERSION,
    )
    original_save, original_remove = (
        projections.save_projection_index_locked,
        safeio.safe_remove_owned_projection_tree,
    )

    def save(root: Path, index: ProjectionIndex) -> None:
        assert (
            not index.generations
            or index.generations[0].state is ProjectionGenerationState.RETIRING
        )
        original_save(root, index)

    def remove_generation(*args: object, **kwargs: object) -> None:
        (durable,) = projections.load_projection_index_readonly(state_dir).generations
        assert durable.state is ProjectionGenerationState.RETIRING
        assert durable.pending_narrow is None
        assert not (gen_path / "native.narrowing").exists()
        original_remove(*args, **kwargs)

    monkeypatch.setattr(projections, "save_projection_index_locked", save)
    monkeypatch.setattr(safeio, "safe_remove_owned_projection_tree", remove_generation)
    result = _projection_reconcile(
        state_dir,
        _projection_grant(identity),
        renderer_for_generation=lambda _: context,
        effective_uid_fn=lambda: 1001,
    )
    assert result.removed_generations == 1 and result.index == ProjectionIndex()
    assert not gen_path.exists()


@pytest.mark.parametrize("replay", [False, True])
def test_projection_final_live_budget_is_checked_even_when_raw_size_fits(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    replay: bool,
) -> None:
    state_dir = tmp_path / "sheba"
    identity = _projection_identity(tmp_path)
    items = tuple(_projection_rule(i, private=i == 16) for i in range(1, 17))
    retained = tuple(item.item for item in items[:-1])
    native_paths = tuple(f"native/render-{i}.toml" for i in range(5))
    initial_outputs = tuple(
        ResourceRenderOutput(path, b"initial", (items[-1].item.item_key,)) for path in native_paths
    )
    plan = replace(_projection_plan(items), native_outputs=initial_outputs)
    gen = _projection_publish(
        state_dir, _projection_generation(tmp_path, 1, items, identity=identity), plan
    )
    intent = _projection_pending(gen, tuple(item.item_key for item in retained))
    final = replace(
        gen,
        items=retained,
        outputs=tuple(
            out
            for out in gen.outputs
            if out.relative_path.startswith("items/")
            and out.contributors[0] != items[-1].item.item_key
        )
        + tuple(
            ProjectionOutputRecord(path, tuple(item.item_key for item in retained), "0" * 64)
            for path in native_paths
        ),
        selection_digest=projections.selection_digest(
            gen.host, gen.profile_key, gen.namespace_kind, retained
        ),
    )
    final_index = ProjectionIndex(generations=(final,))
    cap = len(projections.serialize_projection_index(final_index))
    initial_index = ProjectionIndex(generations=(intent if replay else gen,))
    assert projections.effective_retirement_bytes(initial_index) <= cap
    assert projections.effective_retirement_bytes(ProjectionIndex(generations=(intent,))) <= cap
    assert projections.effective_retirement_bytes(final_index) == cap + 4

    with safeio.acquire_state_lock(state_dir):
        projections.save_projection_index_locked(state_dir, initial_index)
    context = projections.RetainedProjectionRenderer(
        _ProjectionRenderer(native_paths), _PROJECTION_VERSION
    )
    original_save = projections.save_projection_index_locked

    def save(root: Path, index: ProjectionIndex) -> None:
        assert (
            not index.generations
            or index.generations[0].state is ProjectionGenerationState.RETIRING
        )
        original_save(root, index)

    monkeypatch.setattr(safeio, "MAX_DATA_FILE_BYTES", cap)
    monkeypatch.setattr(projections, "save_projection_index_locked", save)
    result = _projection_reconcile(
        state_dir,
        _projection_grant(identity),
        renderer_for_generation=lambda _: context,
        effective_uid_fn=lambda: 1001,
    )
    assert result.removed_generations == 1 and result.index == ProjectionIndex()
    assert projections.load_projection_index_readonly(state_dir) == ProjectionIndex()


@pytest.mark.parametrize("replay", [False, True])
def test_projection_narrowing_intent_budget_overflow_retires_instead(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    replay: bool,
) -> None:
    state_dir = tmp_path / "sheba"
    identity = _projection_identity(tmp_path)
    keep, first, second = (
        _projection_rule(1),
        _projection_rule(2, private=True),
        _projection_rule(3, private=True),
    )
    items = (keep, first, second)
    gen = _projection_publish(
        state_dir,
        _projection_generation(tmp_path, 1, items, identity=identity),
        _projection_plan(items),
    )
    initial = _projection_pending(gen, (keep.item.item_key, first.item.item_key)) if replay else gen
    index = ProjectionIndex(generations=(initial,))
    narrowed = _projection_pending(gen, (keep.item.item_key,))
    limit = projections.effective_retirement_bytes(index)
    assert projections.effective_retirement_bytes(ProjectionIndex(generations=(narrowed,))) > limit
    with safeio.acquire_state_lock(state_dir):
        projections.save_projection_index_locked(state_dir, index)
    monkeypatch.setattr(safeio, "MAX_DATA_FILE_BYTES", limit)
    original_save = projections.save_projection_index_locked

    def save(root: Path, index: ProjectionIndex) -> None:
        assert (
            not index.generations
            or index.generations[0].state is ProjectionGenerationState.RETIRING
        )
        original_save(root, index)

    monkeypatch.setattr(projections, "save_projection_index_locked", save)
    context = projections.RetainedProjectionRenderer(_ProjectionRenderer(), _PROJECTION_VERSION)
    result = _projection_reconcile(
        state_dir,
        _projection_grant(identity),
        renderer_for_generation=lambda _: context,
        effective_uid_fn=lambda: 1001,
    )
    assert result.removed_generations == 1 and result.index == ProjectionIndex()


@pytest.mark.parametrize(
    "variant",
    ["absent-items", "empty-items", "changed-binding", "unauthorized-binding", "wrong-worktree"],
)
def test_projection_native_only_retained_item_reverified_under_current_phase2(
    tmp_path: Path,
    variant: str,
) -> None:
    state_dir = tmp_path / "sheba"
    repo = tmp_path / "repo"
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    identity = replace(resolve_worktree_identity(repo), clone_id=_PROJECTION_CLONE)
    write_clone_id(identity, _PROJECTION_CLONE)
    provider = ProviderRoute(
        "tool",
        "openai-compatible",
        "none",
        "https://tool.example.invalid/mcp",
        visibility=Visibility.GRANTED_PROJECTS,
    )
    mcp = McpResource(
        id="tool",
        source_layer=SourceLayer.GLOBAL,
        asset_root=None,
        visibility=Visibility.PUBLIC,
        transport=McpTransport.STREAMABLE_HTTP,
        endpoint_ref="tool",
        enabled_by_default=True,
    )
    grant = _projection_grant(identity, "provider:tool")
    locked_config = _projection_config(
        providers={provider.id: provider},
        mcps={mcp.id: mcp},
        machine_config=MachineConfig(grants={grant.clone_id: grant}),
    )
    retained = projections.collect_projection_input(
        mcp,
        locked_config,
        ("provider:tool",),
        item_key="it_0000000000000001",
    )
    removed = _projection_rule(2, private=True)
    inputs = (retained, removed)
    gen = _projection_publish(
        state_dir,
        _projection_generation(repo, 1, inputs, identity=identity),
        _projection_plan(inputs),
    )
    # A crash after Step C leaves no materialized payloads when the only survivor is native-only.
    pending = _projection_pending(gen, (retained.item.item_key,))
    with safeio.acquire_state_lock(state_dir):
        projections.save_projection_index_locked(state_dir, ProjectionIndex(generations=(pending,)))
        path = _projection_root(state_dir, gen)
        path.chmod(0o700)
        safeio.safe_remove_owned_projection_subtree(
            state_dir / "projected", pending, f"items/{removed.item.item_key}"
        )
        if variant != "empty-items":
            (path / "items").rmdir()
        path.chmod(0o500)
    assert _projection_verify(state_dir).index.generations == (pending,)

    if variant == "changed-binding":
        drift = replace(provider, base_url="https://new-tool.example.invalid/mcp")
        locked_config = replace(locked_config, providers={provider.id: drift})
    elif variant == "unauthorized-binding":
        locked_config = replace(
            locked_config,
            machine_config=MachineConfig(grants={grant.clone_id: replace(grant, scopes=())}),
        )
    renderer = _ProjectionRenderer()
    context = projections.RetainedProjectionRenderer(
        renderer,
        _PROJECTION_VERSION,
        locked_config,
        str(tmp_path if variant == "wrong-worktree" else repo),
    )
    result = _projection_reconcile(
        state_dir,
        grant,
        renderer_for_generation=lambda _: context,
        effective_uid_fn=lambda: 1001,
    )
    if variant in ("absent-items", "empty-items"):
        assert result.rewritten_generations == 1
        assert result.index.generations[0].items == (retained.item,)
        assert renderer.inputs == [(retained,)]
        assert not (path / "items").exists()
    else:
        assert not renderer.inputs
        assert result.removed_generations == 1
        assert not path.exists()
    assert _projection_verify(state_dir).index == result.index


@pytest.mark.parametrize("interrupted", [False, True])
def test_projection_clone_rebind_reconciles_all_clones_and_preserves_siblings(
    tmp_path: Path,
    interrupted: bool,
) -> None:
    state_dir = tmp_path / "sheba"
    a, b = _projection_identity(tmp_path), _projection_identity(tmp_path, "2" * 32)
    inputs = (_projection_rule(1), _projection_rule(2, private=True))
    first, second = (
        _projection_publish(
            state_dir,
            _projection_generation(tmp_path, key, inputs, identity=identity),
            _projection_plan(inputs),
        )
        for key, identity in enumerate((a, b), 1)
    )
    if interrupted:
        with safeio.acquire_state_lock(state_dir):
            pending = _projection_pending(first, (inputs[0].item.item_key,))
            projections.save_projection_index_locked(
                state_dir, ProjectionIndex(generations=(pending, second))
            )
    grant_a = replace(_projection_grant(a, "*"), common_dir_ino=a.common_dir_ino + 1)
    grant_b = _projection_grant(b, "*")
    sibling = _projection_root(state_dir, second) / "native/config.toml"
    sibling_stat = sibling.stat()
    result = _projection_reconcile(state_dir, grant_a, grant_b)
    assert result.index.generations == (second,)
    assert result.removed_generations == 1
    assert sibling.stat() == sibling_stat
    assert not _projection_root(state_dir, first).exists()


@pytest.mark.parametrize("selection", ["grant", "worktree", "empty"])
def test_projection_prune_superseded_across_grant_and_worktree_namespaces(
    tmp_path: Path,
    selection: str,
) -> None:
    state_dir = tmp_path / "sheba"
    identity = _projection_identity(tmp_path)
    scope = Path(identity.worktree_root)
    scope.mkdir()
    worktree_items = (_projection_rule(1),)
    private_items = (_projection_rule(2, private=True),)
    generations = []
    for key, items in enumerate((worktree_items, private_items, worktree_items, private_items), 1):
        generations.append(
            _projection_publish(
                state_dir,
                _projection_generation(scope, key, items, identity=identity, profile="active"),
                _projection_plan(items),
            )
        )
    others = [
        _projection_publish(
            state_dir,
            _projection_generation(other_scope, key, worktree_items, profile=profile),
            _projection_plan(worktree_items),
        )
        for key, (other_scope, profile) in enumerate(
            ((scope, "sibling"), (scope, "deleted"), (scope, "reassigned"), (tmp_path, "active")),
            5,
        )
    ]
    target = {"grant": generations[3], "worktree": generations[2], "empty": None}[selection]
    cfg = _projection_config(
        profiles={
            "active": ProfileConfig("active", HostId.CODEX, "active-shim"),
            "sibling": ProfileConfig("sibling", HostId.CODEX, "sibling-shim"),
            "reassigned": ProfileConfig("reassigned", HostId.PI, "reassigned-shim"),
        }
    )
    pruning = projections.ProjectionPruning(
        HostId.CODEX,
        str(scope),
        "active",
        cfg,
        (target.namespace_dir, target.selection_digest) if target is not None else None,
    )
    result = _projection_reconcile(
        state_dir,
        _projection_grant(identity, "*"),
        prune_superseded=True,
        pruning=pruning,
    )
    expected = (target, others[0], others[3]) if target is not None else (others[0], others[3])
    assert result.index.generations == expected
    assert result.removed_generations == len(generations) + len(others) - len(expected)
    assert not any(
        _projection_root(state_dir, gen).exists()
        for gen in (*generations, *others)
        if gen not in expected
    )


def test_projection_public_daemon_pruning_is_uniform_across_default_and_named_profiles(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "sheba"
    host = HostId.CODEX
    rule = RuleResource(
        id="public-rule",
        source_layer=SourceLayer.GLOBAL,
        visibility=Visibility.PUBLIC,
        asset_root=None,
        text="public rule",
        enabled_by_default=True,
    )
    route = ProviderRoute(
        "provider", "openai-compatible", "none", "https://public.example.invalid/v1"
    )
    public_model = ModelBinding("public-model", None, "public-model", route.id)
    private_model = replace(
        public_model, id="private-model", visibility=Visibility.GRANTED_PROJECTS
    )
    profiles = {
        "active": ProfileConfig("active", host, "active-shim", default_model=public_model.id),
        "sibling": ProfileConfig("sibling", host, "sibling-shim", default_model=public_model.id),
        "private": ProfileConfig("private", host, "private-shim", default_model=private_model.id),
        "empty": ProfileConfig(
            "empty", host, "empty-shim", default_model=public_model.id, rules_disable=(rule.id,)
        ),
        "reassigned": ProfileConfig("reassigned", HostId.PI, "reassigned-shim"),
    }
    cfg = _projection_config(
        global_config=GlobalConfig(default_model=private_model.id),
        project_config=ProjectConfig(rules_disable=(rule.id,)),
        providers={route.id: route},
        models={public_model.id: public_model, private_model.id: private_model},
        profiles=profiles,
        rules={rule.id: rule},
    )
    assert {
        name
        for name in (None, *profiles)
        if projections.has_active_public_daemon_projection(cfg, host, name, str(tmp_path))
    } == {"active", "sibling"}

    items = (projections.collect_projection_input(rule, cfg, (), item_key="it_0000000000000001"),)
    published = tuple(
        _projection_publish(
            state_dir,
            _projection_generation(
                tmp_path, key, items, host=host, mode="app-server", profile=name
            ),
            _projection_plan(items),
        )
        for key, name in enumerate(
            ("active", "active", None, "sibling", "empty", "private", "deleted", "reassigned"), 1
        )
    )
    pruning = projections.ProjectionPruning(host, str(tmp_path), "active", cfg)
    result = _projection_reconcile(state_dir, prune_superseded=True, pruning=pruning)
    assert result.index.generations == (published[1], published[3])
    assert result.removed_generations == 6
    # An ineligible active profile is swept too, while both eligible siblings survive.
    private_again = _projection_publish(
        state_dir,
        _projection_generation(
            tmp_path, 50, items, host=host, mode="app-server", profile="private"
        ),
        _projection_plan(items),
    )
    result = _projection_reconcile(
        state_dir,
        prune_superseded=True,
        pruning=replace(pruning, profile_name="private"),
    )
    assert result.index.generations == (published[1], published[3])
    assert not _projection_root(state_dir, private_again).exists()


def test_projection_retiring_index_at_exact_limit_replays_without_publication_caps(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "sheba"
    index = _projection_budget_index(1, _PROJECTION_LIMIT)
    retiring = replace(index.generations[0], state=ProjectionGenerationState.RETIRING)
    with safeio.acquire_state_lock(state_dir):
        projections.save_projection_index_locked(state_dir, replace(index, generations=(retiring,)))
    assert (state_dir / "v1/projections.json").stat().st_size == _PROJECTION_LIMIT
    result = _projection_reconcile(state_dir)
    assert result.removed_generations == 1
    assert result.index.retired_writable_generations == (
        projections.canonical_rel_gen_dir(retiring),
    )


@pytest.mark.parametrize("credentialed", [False, True])
def test_projection_collect_stdio_mcp_resolves_bound_command_and_credential_name(
    tmp_path: Path,
    credentialed: bool,
) -> None:
    catalog = tmp_path / os.fsdecode(b"catalog-\xff")
    catalog.mkdir()
    command = catalog / "tool"
    command.write_bytes(b"#!/bin/sh\nexit 0\n")
    command.chmod(0o700)
    env_name = "TOOL_TOKEN" if credentialed else None
    mcp = McpResource(
        id="tool",
        source_layer=SourceLayer.GLOBAL,
        asset_root=str(catalog),
        visibility=Visibility.PUBLIC,
        transport=McpTransport.STDIO,
        command="tool",
        args=("--readonly",),
        env_ref="tool-env" if credentialed else None,
    )
    config = _projection_config(
        mcp_env={"tool-env": McpEnvBinding("tool-env", env_name)} if credentialed else {},
    )
    scopes = ("mcp_env:tool-env",) if credentialed else ()
    collected = projections.collect_projection_input(mcp, config, scopes)
    expected = {
        "args": ["--readonly"],
        "command": safeio.path_to_utf8_surrogateescape(command),
        "credential_env_var": env_name,
        "transport": "stdio",
    }
    assert collected.mcp == expected
    preimage = json.dumps(
        expected, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode()
    assert collected.item.content_digest == hashlib.sha256(preimage).hexdigest()
    assert collected.item.required_scopes == scopes


@pytest.mark.parametrize("tampered", [False, True])
def test_projection_retained_skill_rechecks_tree_digest_and_exec_bits(
    tmp_path: Path,
    tampered: bool,
) -> None:
    state_dir = tmp_path / "sheba"
    identity = _projection_identity(tmp_path)
    skill_path = tmp_path / "source"
    (skill_path / "scripts").mkdir(parents=True)
    (skill_path / "SKILL.md").write_bytes(b"# Skill\n")
    (skill_path / "scripts/check").write_bytes(b"#!/bin/sh\nexit 0\n")
    (skill_path / "scripts/check").chmod(0o700)
    keep = projections.collect_projection_input(
        SkillResource(
            id="skill",
            source_layer=SourceLayer.GLOBAL,
            visibility=Visibility.PUBLIC,
            asset_root=str(tmp_path),
            path="source",
        ),
        _projection_config(),
        (),
        item_key="it_0000000000000001",
    )
    remove = _projection_rule(2, private=True)
    items = (keep, remove)
    live = _projection_publish(
        state_dir,
        _projection_generation(tmp_path, 1, items, identity=identity),
        _projection_plan(items),
    )
    projected_script = (
        _projection_root(state_dir, live) / f"items/{keep.item.item_key}/scripts/check"
    )
    if tampered:
        projected_script.chmod(0o400)
    assert _projection_verify(state_dir).index.generations == (live,)
    renderer = _ProjectionRenderer()
    context = projections.RetainedProjectionRenderer(renderer, _PROJECTION_VERSION)
    result = _projection_reconcile(
        state_dir,
        _projection_grant(identity),
        renderer_for_generation=lambda _: context,
        effective_uid_fn=lambda: 1001,
    )
    if tampered:
        assert result.removed_generations == 1 and result.index == ProjectionIndex()
        assert renderer.inputs == []
    else:
        assert result.rewritten_generations == 1
        assert renderer.inputs == [(keep,)]
        assert stat.S_IMODE(projected_script.stat().st_mode) == 0o500


class _WritableCodex(codex_host.CodexAdapter):
    def __init__(self, version: str = "0.179.0"):
        self.version = version
        self.windows: list[str] = []

    def capability(self) -> HostAdapterCapability:
        cap = super().capability()
        target = "config.toml"
        return replace(
            cap,
            pinned_version=self.version,
            accepted_launch_versions=(self.version,),
            write_targets={
                target: WriteTargetAdmission(
                    target,
                    TargetPurpose.SHARED_HOST_CONFIG,
                    CapabilityState.PASSED,
                    CapabilityState.PASSED,
                )
            },
        )

    def check_multi_instance_models(self, *args, **kwargs):
        from sheba.hosts.base import MultiInstanceModelsCheck

        return MultiInstanceModelsCheck(True, None, {})

    def verify_write_window(self, cwd, target_relpath, env, **kwargs) -> bool:
        self.windows.append(target_relpath)
        return True


def _cli_in_env(env, repo, capsys, *args):
    with patch.dict(os.environ, env, clear=True):
        rc = main(list(args) + ["--cwd", str(repo), "--json"])
    captured = capsys.readouterr()
    return subprocess.CompletedProcess(args, rc, captured.out, captured.err)


@pytest.fixture
def grouped_codex(v02_env, worktree_fixtures, fake_hosts, monkeypatch):
    env, repo = v02_env, worktree_fixtures.main
    host = fake_hosts["codex"]
    adapter = _WritableCodex(host.version)
    from sheba.hosts import _ADAPTERS

    monkeypatch.setitem(_ADAPTERS, HostId.CODEX, adapter)
    global_file = env.write_global_config("""
[defaults]
host = "codex"
model = "demo"

[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"

[providers.docs]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://docs.example.invalid/mcp"

[models.demo]
remote_id = "next"
provider = "openai"

[mcps.docs]
transport = "streamable-http"
endpoint_ref = "docs"
enabled_by_default = true
""")
    env.write_host_toml('[hosts.codex.shared_resources.user_config]\nmcps = ["docs"]\n')
    target = env.codex_home / "config.toml"
    unaffected = (
        b"# keep BOM, comments, escaped values, and line endings\r\n"
        b'model_provider = "openai"\r\n'
        b'model  =  "old" # legacy model\r\n'
        b"\r\n[mcp_servers.docs] # keep table comment\r\n"
        b'url = "https://old.example.invalid/mcp" # keep URL comment\r\n'
        b"http_headers = {\r\n"
        b'  X-Trace = "request\\x34", # keep unrelated bytes\r\n'
        b"}\r\n"
        b"\r\n[features]\r\n"
        b'untouched = """foo\r\nbar"""\r\n'
    )
    target.write_bytes(b"\xef\xbb\xbf" + unaffected)
    return env, repo, host, adapter, target, global_file


def test_sync_grouped_codex_toml11_and_projection_pruning(grouped_codex, monkeypatch, capsys):
    env, repo, host, adapter, target, _ = grouped_codex
    from test_resources import _fixture_codex_cli, _generation_directory, _projection_index

    result = _cli_in_env(env.env, repo, capsys, "claim", "--target", "user_config")
    _assert_exit(result, 0)
    old_input = target.read_bytes()
    for _ in range(2):
        launched = _fixture_codex_cli(
            env.env, repo, host.version, "_launch", "--host", "codex", "--"
        )
        _assert_exit(launched, 0)
    redundant, newest = _projection_index(env).generations

    reads = []
    real_read = state.safe_read_bytes

    def record_target_read(root, relpath, *args, **kwargs):
        if (Path(root) / relpath) == target:
            reads.append((root, relpath))
        return real_read(root, relpath, *args, **kwargs)

    real_window = adapter.verify_write_window

    def check_step_zero_completed(cwd, target_relpath, env, **options):
        if not adapter.windows:
            assert not _generation_directory(v02, redundant).exists()
            with safeio.try_acquire_existing_state_lock(v02.sheba_state_dir) as fd:
                assert fd is not None
        return real_window(cwd, target_relpath, env, **options)

    v02 = env
    monkeypatch.setattr(state, "safe_read_bytes", record_target_read)
    monkeypatch.setattr(adapter, "verify_write_window", check_step_zero_completed)
    result = _cli_in_env(env.env, repo, capsys, "sync", "--target", "user_config", "--yes")
    _assert_exit(result, 0)
    payload = json.loads(result.stdout)
    assert payload["projections_reconciled"]["removed_generations"] == 1
    assert payload["shared_resource_results"][0]["status"] == "committed"
    assert [row["target"] for row in payload["target_results"]] == ["user_config"]
    assert _projection_index(env).generations == (newest,)
    assert len(reads) == 2
    assert target.read_bytes() == (
        old_input.replace(b'"old" # legacy', b'"next" # legacy').replace(
            b"https://old.example.invalid/mcp", b"https://docs.example.invalid/mcp"
        )
    )
    ledger = load_ledger_readonly(env.sheba_state_dir)
    assert set(next(iter(ledger.values())).fields) == {
        "/model",
        "/model_provider",
        "/mcp_servers/docs/url",
    }


def test_sync_grouped_codex_rejects_uneditable_inline_parent(grouped_codex, capsys):
    env, repo, _, adapter, native, _ = grouped_codex
    raw = b'model_provider = "openai"\nmodel = "old"\nmcp_servers = { docs = { url = "old" } }\n'
    native.write_bytes(raw)
    _assert_exit(_cli_in_env(env.env, repo, capsys, "claim"), 0)
    ledger = env.sheba_state_dir / "v1/ledger.json"
    before = ledger.read_bytes()
    result = _cli_in_env(env.env, repo, capsys, "sync", "--yes")
    _assert_exit(result, 4)
    assert json.loads(result.stderr)["error"]["code"] == "unsupported_native_toml_layout"
    assert native.read_bytes() == raw
    assert ledger.read_bytes() == before
    assert not adapter.windows


def test_sync_grouped_codex_exact_version_is_independent_of_launch_pins(grouped_codex, capsys):
    env, repo, host, adapter, native, _ = grouped_codex
    _assert_exit(_cli_in_env(env.env, repo, capsys, "claim"), 0)
    metadata = host.binary.with_name("codex-package.json")
    metadata.write_bytes(metadata.read_bytes().replace(host.version.encode(), b"0.174.0"))
    old = native.read_bytes()
    path = env.sheba_state_dir / "v1/ledger.json"
    ledger = path.read_bytes()
    result = _cli_in_env(env.env, repo, capsys, "sync", "--yes")
    _assert_exit(result, 4)
    report = json.loads(result.stdout)
    assert report["status"] == "preview"
    assert report["projections_reconciled"]["removed_generations"] == 0
    assert "https://" not in result.stdout
    assert not adapter.windows
    assert native.read_bytes() == old
    assert path.read_bytes() == ledger


def test_sync_grouped_codex_same_inode_change_then_rule3_and_rule1(
    grouped_codex, capsys, monkeypatch
):
    env, repo, _, _, native, _ = grouped_codex
    _assert_exit(_cli_in_env(env.env, repo, capsys, "claim"), 0)
    before = native.read_bytes()
    inode = native.stat().st_ino
    injected = before + b"\r\n# external writer\r\n"
    original = safeio._verify_target_pre_state_at

    def edit_after_intent(*args, **kwargs):
        native.write_bytes(injected)
        return original(*args, **kwargs)

    with monkeypatch.context() as scoped:
        scoped.setattr(safeio, "_verify_target_pre_state_at", edit_after_intent)
        _assert_exit(_cli_in_env(env.env, repo, capsys, "sync", "--yes"), 4)
    pending_ledger = load_ledger_readonly(env.sheba_state_dir)
    (entry,) = pending_ledger.values()
    pending = _intent(entry)
    assert pending.physical_path == str(native)
    assert pending.pre_digest == _sha256(before)
    assert native.stat().st_ino == inode and native.read_bytes() == injected
    expected_staging = native.with_name(pending.temp_name)
    assert expected_staging.is_file()
    conflict = _cli_in_env(env.env, repo, capsys, "recover", "--target", "user_config")
    _assert_exit(conflict, 4)
    assert json.loads(conflict.stderr)["error"]["code"] == "recovery_conflict"
    assert load_ledger_readonly(env.sheba_state_dir) == pending_ledger
    native.write_bytes(before)
    recovered = _cli_in_env(env.env, repo, capsys, "recover", "--target", "user_config")
    _assert_exit(recovered, 0)
    assert json.loads(recovered.stdout)["status"] == "rolled_back"
    assert not expected_staging.exists()
    assert load_ledger_readonly(env.sheba_state_dir) == {
        entry.target_key: replace(entry, pending=None),
    }


@pytest.mark.parametrize("operation", ["claim", "release", "sync"])
def test_pending_same_worktree_slot_survives_codex_home_switch(grouped_codex, capsys, operation):
    env, repo, _, _, target, _ = grouped_codex
    original = state._target_for_path(resolve_worktree_identity(repo), "config.toml")
    pending = _stage(target, original, data=target.read_bytes(), desired_fields={})
    pending = replace(pending, pending=replace(_intent(pending), physical_path=str(target)))
    with safeio.acquire_state_lock(env.sheba_state_dir):
        state.save_ledger_locked(env.sheba_state_dir, {pending.target_key: pending})
    alternate = env.root / "alternate"
    alternate.mkdir(mode=0o700)
    alternate_target = alternate / target.name
    alternate_target.write_bytes(target.read_bytes())
    before = alternate_target.read_bytes()
    result = _cli_in_env(
        env.env | {"CODEX_HOME": str(alternate)},
        repo,
        capsys,
        operation,
        "--target",
        "user_config",
        *(("--yes",) if operation == "sync" else ()),
    )
    _assert_exit(result, 4)
    assert json.loads(result.stderr)["error"]["code"] == "pending_write"
    assert alternate_target.read_bytes() == before
    assert load_ledger_readonly(env.sheba_state_dir) == {pending.target_key: pending}


@pytest.mark.parametrize("relationship", ["new-parent", "distinct-root", "legacy"])
def test_pending_cross_worktree_checks_path_or_verified_parent(
    grouped_codex, worktree_fixtures, capsys, relationship
):
    env, repo, _, _, target, _ = grouped_codex
    original = state._target_for_path(resolve_worktree_identity(repo), "config.toml")
    pending = _stage(target, original, data=target.read_bytes(), desired_fields={})
    if relationship != "legacy":
        pending = replace(pending, pending=replace(_intent(pending), physical_path=str(target)))
    with safeio.acquire_state_lock(env.sheba_state_dir):
        state.save_ledger_locked(env.sheba_state_dir, {pending.target_key: pending})
    copy = target.read_bytes()
    if relationship == "new-parent":
        target.parent.rename(target.parent.with_name("old-home"))
        target.parent.mkdir(mode=0o700)
        current = target
    else:
        target_root = env.root / "distinct-home"
        target_root.mkdir(mode=0o700)
        current = target_root / target.name
    current.write_bytes(copy)
    result = _cli_in_env(
        env.env | {"CODEX_HOME": str(current.parent)},
        worktree_fixtures.unrelated,
        capsys,
        "claim",
    )
    if relationship == "distinct-root":
        _assert_exit(result, 0)
        assert len(load_ledger_readonly(env.sheba_state_dir)) == 2
    else:
        _assert_exit(result, 4)
        assert json.loads(result.stderr)["error"]["code"] == "pending_write"
        assert load_ledger_readonly(env.sheba_state_dir) == {pending.target_key: pending}
    assert current.read_bytes() == copy


class _TwoNativeTargets(_WritableCodex):
    host_id = HostId.AGY
    binary_name = "agy"
    paths = ("config/mcp_config.json", "config/config.json")

    def __init__(self, root: Path):
        super().__init__(version="1.6.2")
        self.root = root
        self.admission = True
        self.before_window: Callable[[str], None] | None = None

    def capability(self) -> HostAdapterCapability:
        evidence = CapabilityState.PASSED if self.admission else CapabilityState.UNVERIFIED
        return HostAdapterCapability(
            self.host_id,
            self.version,
            {},
            write_targets={
                path: WriteTargetAdmission(
                    path,
                    TargetPurpose.SHARED_HOST_CONFIG,
                    evidence,
                    evidence,
                    covers_plugin_packages=True,
                )
                for path in self.paths
            },
        )

    def native_config_root(self, *args, **kwargs) -> str:
        return str(self.root)

    def observe_native_write_version(self, *args, **kwargs) -> NativeObservation:
        return NativeObservation(host_binary_status="available", host_binary_version=self.version)

    def managed_fields(self, target_relpath: str) -> tuple[ManagedFieldSpec, ...]:
        from sheba.types import JsonValueType

        return (ManagedFieldSpec("/model", JsonValueType.STRING),)

    def native_auth_fields(self, target_relpath, **kwargs):
        return (NativeAuthFieldSpec(target_relpath, "/apiKey"),)

    def verify_write_window(self, cwd, target_relpath, env, **kwargs) -> bool:
        if target_relpath not in self.windows and self.before_window is not None:
            self.before_window(target_relpath)
        return super().verify_write_window(cwd, target_relpath, env, **kwargs)


@pytest.fixture
def multi_target(v02_env, worktree_fixtures, monkeypatch):
    from sheba.hosts import _ADAPTERS

    env, repo = v02_env, worktree_fixtures.main
    adapter = _TwoNativeTargets(env.root / "agy")
    monkeypatch.setitem(_ADAPTERS, HostId.AGY, adapter)
    (adapter.root / "config").mkdir(parents=True)
    for path in adapter.paths:
        (adapter.root / path).write_bytes(b'{ "model": "old" }\n')
    global_file = env.write_global_config("""
[defaults]
host = "agy"
model = "demo"

[providers.demo]
protocol = "openai-compatible"
auth_kind = "none"

[models.demo]
remote_id = "next"
provider = "demo"
""")
    env.write_host_toml("""
[hosts.agy.shared_resources.user_mcp_config]

[hosts.agy.shared_resources.user_plugins]
""")
    return env, repo, adapter, global_file


def test_two_target_claim_sync_and_admission_free_release(multi_target, capsys, monkeypatch):
    env, repo, adapter, global_config = multi_target
    _assert_exit(_cli_in_env(env.env, repo, capsys, "claim"), 0)
    ledger_before = load_ledger_readonly(env.sheba_state_dir)
    assert len(ledger_before) == 2
    synced = _cli_in_env(env.env, repo, capsys, "sync", "--yes")
    _assert_exit(synced, 0)
    targets = json.loads(synced.stdout)["target_results"]
    assert [(entry["target"], entry["status"]) for entry in targets] == [
        ("user_mcp_config", "committed"),
        ("user_plugins", "committed"),
    ]
    for path in adapter.paths:
        target = adapter.root / path
        assert target.read_bytes() == b'{ "model": "next" }\n'
        target.unlink()
    global_config.write_text('[defaults]\nhost = "agy"\n', encoding="utf-8")
    adapter.admission = False

    def admission_not_allowed():
        pytest.fail("ledger-only release consulted write admission")

    monkeypatch.setattr(adapter, "capability", admission_not_allowed)
    _assert_exit(_cli_in_env(env.env, repo, capsys, "release"), 0)
    assert load_ledger_readonly(env.sheba_state_dir) == {}


@pytest.mark.parametrize("command", ["claim", "release", "sync"])
def test_later_pending_target_prevents_any_earlier_native_or_ledger_write(
    multi_target, capsys, command
):
    env, repo, adapter, global_config = multi_target
    first_path, second_path = adapter.paths
    first, second = (adapter.root / path for path in adapter.paths)
    identity = resolve_worktree_identity(repo)
    one = state._target_for_path(identity, first_path)
    if command in {"release", "sync"}:
        one = replace(
            one,
            target_dev=first.stat().st_dev,
            target_ino=first.stat().st_ino,
            fields=_baselines({"model": "old"}),
        )
    two = _stage(second, state._target_for_path(identity, second_path))
    with safeio.acquire_state_lock(env.sheba_state_dir):
        state.save_ledger_locked(env.sheba_state_dir, {one.target_key: one, two.target_key: two})
    if command == "release":
        global_config.write_text('[defaults]\nhost = "agy"\n', encoding="utf-8")
    state_dir = env.sheba_state_dir
    projected = _projection_publish(
        state_dir,
        _projection_generation(repo, 1, (_projection_rule(1),), host=HostId.AGY),
        _projection_plan((_projection_rule(1),)),
    )
    before = (state_dir / "v1/ledger.json").read_bytes()
    result = _cli_in_env(
        env.env,
        repo,
        capsys,
        command,
        *(("--yes",) if command == "sync" else ()),
    )
    _assert_exit(result, 4)
    error = json.loads(result.stderr)
    assert error["error"]["code"] == "pending_write"
    assert (state_dir / "v1/ledger.json").read_bytes() == before
    assert first.read_bytes() == b'{ "model": "old" }\n'
    assert second.read_bytes() == b'{ "model": "old" }\n'
    assert not adapter.windows
    if command == "sync":
        assert error["projections_reconciled"]["removed_generations"] == 1
        assert not _projection_root(state_dir, projected).exists()
    else:
        assert _projection_root(state_dir, projected).exists()


def test_sync_rolling_digest_distinguishes_external_second_target_write(multi_target, capsys):
    env, repo, adapter, _ = multi_target
    _assert_exit(_cli_in_env(env.env, repo, capsys, "claim"), 0)
    second_path = adapter.paths[1]
    identity = resolve_worktree_identity(repo)
    second_key = state._target_for_path(identity, second_path).target_key

    def change_ledger(relative_path):
        if relative_path == second_path:
            with safeio.acquire_state_lock(env.sheba_state_dir):
                ledger = load_ledger_readonly(env.sheba_state_dir)
                staged = _stage(adapter.root / second_path, ledger[second_key])
                ledger[second_key] = staged
                state.save_ledger_locked(env.sheba_state_dir, ledger)

    adapter.before_window = change_ledger
    result = _cli_in_env(env.env, repo, capsys, "sync", "--yes")
    _assert_exit(result, 4)
    error = json.loads(result.stderr)
    assert error["error"]["code"] == "write_snapshot_changed"
    assert [(entry["target"], entry["status"]) for entry in error["target_results"]] == [
        ("user_mcp_config", "committed"),
        ("user_plugins", "error"),
    ]
    assert load_ledger_readonly(env.sheba_state_dir)[second_key].pending is not None
    assert (adapter.root / adapter.paths[0]).read_bytes() == b'{ "model": "next" }\n'
    assert (adapter.root / second_path).read_bytes() == b'{ "model": "old" }\n'


@pytest.mark.parametrize(
    ("selectors", "code"),
    [
        (("--target", "no_such_target"), 2),
        (("--host", "codex", "--target", "user_plugins"), 2),
        (("--target", "user_plugins"), 2),
        (("--profile", "nonexistent"), 3),
        (("--host", "codex", "--profile", "pi-only"), 2),
    ],
)
def test_sync_validates_selectors_before_step_zero(
    grouped_codex, capsys, monkeypatch, selectors, code
):
    env, repo, _, _, _, global_config = grouped_codex
    with global_config.open("a", encoding="utf-8") as config:
        config.write('\n[profiles.pi-only]\nhost = "pi"\nshim_name = "sheba-special-pi"\n')
    inputs = (_projection_rule(1),)
    gen = _projection_publish(
        env.sheba_state_dir, _projection_generation(repo, 1, inputs), _projection_plan(inputs)
    )
    with safeio.acquire_state_lock(env.sheba_state_dir):
        projections.save_projection_index_locked(
            env.sheba_state_dir,
            ProjectionIndex(generations=(replace(gen, state=ProjectionGenerationState.RETIRING),)),
        )
    index_path = env.sheba_state_dir / "v1/projections.json"
    before = index_path.read_bytes()

    def unexpected_lock(*args):
        pytest.fail("invalid CLI selection attempted to lock state")

    monkeypatch.setattr(fcntl, "flock", unexpected_lock)
    _assert_exit(_cli_in_env(env.env, repo, capsys, "sync", "--yes", *selectors), code)
    assert index_path.read_bytes() == before
    assert _projection_root(env.sheba_state_dir, gen).exists()


@pytest.mark.parametrize("command", ["claim", "claim-current", "release", "recover", "export-bin"])
def test_projection_intent_is_unchanged_by_ledger_only_commands(
    work,
    cli,
    production_pi_cli,
    command,
):
    state_dir = work.env.sheba_state_dir
    inputs = (_projection_rule(1),)
    gen = _projection_publish(
        state_dir, _projection_generation(work.repo, 1, inputs), _projection_plan(inputs)
    )
    with safeio.acquire_state_lock(state_dir):
        projections.save_projection_index_locked(
            state_dir,
            ProjectionIndex(generations=(replace(gen, state=ProjectionGenerationState.RETIRING),)),
        )
    index_path = state_dir / "v1/projections.json"
    tree = _projection_root(state_dir, gen)
    before = (index_path.read_bytes(), {p: _fingerprint(p) for p in (tree, *tree.rglob("*"))})
    if command == "claim":
        work.target.write_bytes(_json_bytes(_settings()))
        result = cli("claim")
    elif command == "claim-current":
        work.seed_owned()
        work.target.write_bytes(_json_bytes(_settings(_NEW)))
        result = cli("claim", "--accept-current")
    elif command == "release":
        work.seed_owned()
        work.select(None)
        result = cli("release")
    elif command == "recover":
        _interrupted_write(work)
        result = cli("recover")
    else:
        launcher = conftest.install_fixture_sheba_launcher(work.env.root / "export-tool")
        export_env = work.env.env | {"PATH": f"{launcher.parent}{os.pathsep}{work.env.env['PATH']}"}
        result = run_sheba_subprocess(["export-bin"], export_env, cwd=work.repo)
    _assert_exit(result, 0)
    assert index_path.read_bytes() == before[0]
    assert {p: _fingerprint(p) for p in (tree, *tree.rglob("*"))} == before[1]


def test_pi_explicit_targets_and_ledger_first_ambiguous_recover(
    work, production_pi_cli, monkeypatch
):
    from sheba.hosts.base import MultiInstanceModelsCheck

    work.target.write_bytes(_json_bytes(_settings()))
    model_target = work.repo / ".pi/models.json"
    model_target.write_bytes(_json_bytes({"providers": {_PROVIDER: {"baseUrl": _PUBLIC_URL}}}))
    _assert_exit(production_pi_cli("claim", "--target", "project_settings", "--json"), 0)
    unadmitted = production_pi_cli("sync", "--target", "project_models", "--yes", "--json")
    _assert_exit(unadmitted, 4)
    assert json.loads(unadmitted.stdout)["status"] == "preview"
    settings = next(iter(work.read().values()))
    model = work.entry({}, ".pi/models.json")
    pending_model = _stage(model_target, model, data=model_target.read_bytes(), desired_fields={})
    work.save(settings, pending_model)
    unqualified = production_pi_cli("recover", "--json", host=None)
    _assert_exit(unqualified, 4)
    assert json.loads(unqualified.stderr)["error"]["code"] == "write_window_unavailable"
    # If dispatch had chosen settings instead, it would have returned a no-op.
    two_pending = _stage(work.target, settings, txid=_OTHER_TXID)
    work.save(two_pending, pending_model)
    refused = production_pi_cli("recover", "--host", "pi", "--json", host=None)
    _assert_exit(refused, 4)
    assert json.loads(refused.stderr)["error"]["code"] == "ambiguous_pending_target"
    adapter = get_adapter(HostId.PI)
    capability = adapter.capability()
    targets = capability.write_targets | {
        ".pi/models.json": WriteTargetAdmission(
            ".pi/models.json",
            TargetPurpose.SHARED_HOST_CONFIG,
            CapabilityState.PASSED,
            CapabilityState.PASSED,
        )
    }

    @contextmanager
    def fixture_write_window(*args, **kwargs):
        yield

    monkeypatch.setattr(adapter, "capability", lambda: replace(capability, write_targets=targets))
    monkeypatch.setattr(adapter, "acquire_write_window", fixture_write_window)
    monkeypatch.setattr(adapter, "require_active_write_window", lambda: None)
    monkeypatch.setattr(
        adapter,
        "check_multi_instance_models",
        lambda *a, **kw: MultiInstanceModelsCheck(True, None, {}),
    )
    selected = production_pi_cli("recover", "--target", "project_settings", "--json")
    _assert_exit(selected, 0)
    assert json.loads(selected.stdout)["status"] == "rolled_back"
    assert work.read()[pending_model.target_key] == pending_model
    ledger_first = production_pi_cli("recover", "--json", host=None)
    _assert_exit(ledger_first, 0)
    assert json.loads(ledger_first.stdout)["status"] == "rolled_back"
    assert work.read()[pending_model.target_key].pending is None


@pytest.mark.parametrize("prefix", ["P0", "P1", "P2", "P3"])
def test_sync_cli_projection_scaffolding_without_index(v02_env, capsys, prefix):
    env = v02_env
    state_dir = env.sheba_state_dir
    projected = state_dir / "projected"
    profile = projected / "public/codex/prof-default"
    if prefix == "P1":
        projected.mkdir(parents=True, mode=0o700)
    elif prefix in {"P2", "P3"}:
        profile.mkdir(parents=True, mode=0o700)
        if prefix == "P3":
            (profile / "gen_0000000000000001").mkdir(mode=0o700)
    if prefix != "P0":
        for directory in (state_dir, projected, *(() if prefix == "P1" else profile.parents[:2])):
            directory.chmod(0o700)
    before = set(projected.rglob("*"))
    result = _cli_in_env(env.env, env.root, capsys, "sync", "--host", "dsh", "--yes")
    _assert_exit(result, 6 if prefix == "P3" else 0)
    assert (state_dir / "state.lock").exists() == (prefix != "P0")
    assert not (state_dir / "v1/projections.json").exists()
    assert set(projected.rglob("*")) == before
    if prefix == "P2":
        assert stat.S_IMODE(profile.stat().st_mode) == 0o500


def test_cli_sync_tombstone_prune_is_index_wide_and_reports_recreated_paths(v02_env, capsys):
    env, state_dir = v02_env, v02_env.sheba_state_dir
    inputs = (_projection_rule(1),)
    gens = tuple(
        _projection_publish(
            state_dir,
            _projection_generation(env.root, i, inputs, writable=True, host=host),
            _projection_plan(inputs),
        )
        for i, host in enumerate((HostId.CODEX, HostId.PI), start=1)
    )
    with safeio.acquire_state_lock(state_dir):
        for gen in gens:
            projections.retire_projection_locked(state_dir, gen.generation)
    path = _projection_root(state_dir, gens[0])
    _projection_recreate_home(path.parent, path.name)
    result = _cli_in_env(
        env.env,
        env.root,
        capsys,
        "sync",
        "--host",
        "dsh",
        "--prune-retired-tombstones",
    )
    _assert_exit(result, 0)
    report = json.loads(result.stdout)
    assert report["status"] == "projections_pruned"
    assert report["projections_reconciled"]["pruned_tombstones"] == 1
    assert not path.exists()
    current = projections.load_projection_index_readonly(state_dir)
    assert current.retired_writable_generations == (projections.canonical_rel_gen_dir(gens[0]),)
    help_text = run_sheba_subprocess(["sync", "--help"], env.env, cwd=env.root)
    _assert_exit(help_text, 0)
    normalized = " ".join(help_text.stdout.lower().split())
    assert "index-wide across all hosts and profiles" in normalized
    assert "restart old host processes first" in normalized


@pytest.mark.parametrize(
    "classification", ["git-synced-public", "machine-public", "opt-in", "private", "untrusted"]
)
def test_shared_target_fence_runs_before_mcp_preview_and_credentials(
    grouped_codex,
    capsys,
    classification,
):
    env, repo, _, adapter, target, global_config = grouped_codex
    adapter.version = "0.174.0"  # The fake binary remains at the supported version.
    host_file = env.sheba_config_dir / "host.toml"
    if classification in {"git-synced-public", "untrusted"}:
        root = (
            init_git_repo(env.root / "catalog", env=env.env)
            if classification.startswith("git")
            else repo
        )
        cmd = root / "server"
        cmd.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        cmd.chmod(0o700)
        definition = '[mcps.docs]\ntransport = "stdio"\nenabled_by_default = true\n'
        if classification.startswith("git"):
            (root / "config.toml").write_text(definition + 'command = "server"\n', encoding="utf-8")
            env = replace(env, env=env.env | {"SHEBA_GLOBAL_CONFIG": str(root / "config.toml")})
        else:
            source = global_config.read_text(encoding="utf-8")
            global_config.write_text(source.split("[mcps.docs]")[0], encoding="utf-8")
            with host_file.open("a", encoding="utf-8") as stream:
                stream.write(
                    definition + f'command = {json.dumps(str(cmd))}\nvisibility = "public"\n'
                )
    else:
        visibility = {
            "machine-public": "public",
            "private": "granted-projects",
            "opt-in": "project-opt-in",
        }[classification]
        with host_file.open("a", encoding="utf-8") as stream:
            stream.write(f'\n[mcps.docs]\nvisibility = "{visibility}"\n')
    allowed = classification in {"git-synced-public", "machine-public"}
    if not allowed:
        # The fence must win over a plaintext credential on the same target.
        target.write_text(
            '[mcp_servers.docs.http_headers]\nAuthorization = "dummy-value"\n', encoding="utf-8"
        )
    before = target.read_bytes()
    result = _cli_in_env(env.env, repo, capsys, "sync", "--host", "codex", "--yes")
    _assert_exit(result, 4)
    assert target.read_bytes() == before
    assert not (env.sheba_state_dir / "v1/ledger.json").exists()
    assert not adapter.windows
    if allowed:
        report = json.loads(result.stdout)
        assert report["status"] == "preview"
        assert report["diff_lines"][0] == "Redacted diff"
        assert "native command" in report["guidance"]
    else:
        assert not result.stdout
        error = json.loads(result.stderr)
        assert error["error"]["code"] == "shared_resource_write_fenced"
        assert "diff_lines" not in error


@pytest.mark.parametrize(
    "package_status", ["missing", "unowned", "extra", "changed", "before-replace"]
)
def test_user_plugins_fences_manifest_and_payload_at_every_write_boundary(
    multi_target,
    capsys,
    monkeypatch,
    package_status,
):
    env, repo, adapter, global_config = multi_target
    with global_config.open("a", encoding="utf-8") as source:
        source.write('\n[rules.notes]\ntext = "Trusted public rule"\nenabled_by_default = true\n')
    with (env.sheba_config_dir / "host.toml").open("a", encoding="utf-8") as machine:
        machine.write('rules = ["notes"]\n')
    package = adapter.root / "config/plugins/sheba-rule-notes"
    expected = b"Trusted public rule"
    if package_status != "missing":
        (package / "rules").mkdir(parents=True)
        manifest = {
            "name": package.name,
            "x-sheba-managed": True,
            "x-sheba-resource-kind": "rule",
            "x-sheba-resource-id": "notes",
            "x-sheba-content-digest": _sha256(expected),
        }
        if package_status == "unowned":
            manifest.pop("x-sheba-managed")
        (package / "plugin.json").write_bytes(_json_bytes(manifest))
        (package / "rules/AGENTS.md").write_bytes(
            b"modified payload" if package_status == "changed" else expected
        )
        if package_status == "extra":
            (package / "commands").mkdir()
    target = adapter.root / adapter.paths[1]
    original = target.read_bytes()
    results = {
        "missing": "missing_managed_plugin_package",
        "unowned": "unowned_native_plugin_collision",
        "extra": "plugin_package_payload_mismatch",
        "changed": "plugin_package_payload_mismatch",
        "before-replace": "plugin_package_payload_mismatch",
    }
    if package_status == "before-replace":
        _assert_exit(_cli_in_env(env.env, repo, capsys, "claim", "--target", "user_plugins"), 0)
        real_replace = state.replace_staged_file

        def replace_after_package_edit(*args, **kwargs):
            (package / "rules/AGENTS.md").write_bytes(b"external package edit")
            return real_replace(*args, **kwargs)

        monkeypatch.setattr(state, "replace_staged_file", replace_after_package_edit)
    else:
        target.write_bytes(b'{ "model": "old", "apiKey": "dummy-value" }\n')
        original = target.read_bytes()
        adapter.admission = False
    result = _cli_in_env(env.env, repo, capsys, "sync", "--target", "user_plugins", "--yes")
    _assert_exit(result, 4)
    assert not result.stdout
    assert json.loads(result.stderr)["error"]["code"] == results[package_status]
    assert target.read_bytes() == original
    if package_status == "before-replace":
        rolled_back = _cli_in_env(env.env, repo, capsys, "recover", "--target", "user_plugins")
        _assert_exit(rolled_back, 0)
        assert json.loads(rolled_back.stdout)["status"] == "rolled_back"
    else:
        assert not adapter.windows
        assert not (env.sheba_state_dir / "v1/ledger.json").exists()


def _crash_after_mkdir(name: str) -> str:
    return f"""
os.umask(0o777)
original_mkdir = os.mkdir

def interrupted_mkdir(path, mode=0o777, *, dir_fd=None):
    original_mkdir(path, mode, dir_fd=dir_fd)
    if {name!r} == os.fspath(path):
        os._exit(86)

os.mkdir = interrupted_mkdir
"""


@pytest.mark.parametrize("setgid", [False, True], ids=["ordinary-parent", "setgid-parent"])
def test_cli_projection_recovers_umask_bootstrap_crash(v02_env, fake_hosts, setgid):
    from test_resources import _fixture_codex_cli, _projection_index

    env = v02_env
    host = fake_hosts["codex"]
    env.write_global_config('[rules.fixture]\ntext = "Fixture rule"\nenabled_by_default = true\n')
    args = ("_launch", "--host", "codex", "--")
    if setgid:
        env.xdg_state.chmod(0o2700)
        if stat.S_IMODE(env.xdg_state.stat().st_mode) != 0o2700:
            pytest.skip("setgid parent mode is unavailable")
    crashed = _fixture_codex_cli(
        env.env,
        env.root,
        host.version,
        *args,
        extra_setup=_crash_after_mkdir("sheba"),
    )
    _assert_exit(crashed, 86)
    state_dir = env.sheba_state_dir
    assert stat.S_IMODE(state_dir.stat().st_mode) == (0o2700 if setgid else 0o700)
    assert not list(state_dir.iterdir())
    readonly = run_sheba_subprocess(["sync", "--host", "dsh", "--json"], env.env, cwd=env.root)
    _assert_exit(readonly, 0)
    assert not list(state_dir.iterdir())
    before_exec = env.root / "handoff-umask"
    setup = f"""
os.umask(0o777)
original_exec = os.execve

def verify_umask(binary, argv, environment):
    mode = os.umask(0o777)
    os.umask(mode)
    from pathlib import Path
    assert mode == 0o777
    os.umask(0o077)
    Path({str(before_exec)!r}).touch()
    os.umask(mode)
    original_exec(binary, argv, environment)

os.execve = verify_umask
"""
    result = _fixture_codex_cli(env.env, env.root, host.version, *args, extra_setup=setup)
    _assert_exit(result, 0)
    assert before_exec.exists()
    assert stat.S_IMODE(state_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((state_dir / "state.lock").stat().st_mode) == 0o600
    assert stat.S_IMODE((state_dir / "v1").stat().st_mode) == 0o700
    assert len(_projection_index(env).generations) == 1


@pytest.mark.parametrize("writer", ["claim", "export-bin"])
def test_other_cli_state_writers_bootstrap_v1_under_restrictive_umask(work, writer):
    from test_resources import _fixture_codex_cli

    env, repo = work.env, work.repo
    setup = (
        _crash_after_mkdir("v1")
        + """
from sheba.hosts import register_adapter
from test_sync_recover import _TestPiAdapter
register_adapter(_TestPiAdapter())
"""
    )
    if writer == "claim":
        work.target.write_bytes(_json_bytes(_settings()))
    launcher = conftest.install_fixture_sheba_launcher(
        env.root / "bootstrap-launcher",
        codex_version="0.179.0",
        extra_setup=setup,
    )
    result = subprocess.run(
        [str(launcher), writer],
        cwd=repo,
        env=env.env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    _assert_exit(result, 86)
    state_dir = env.sheba_state_dir
    assert stat.S_IMODE((state_dir / "state.lock").stat().st_mode) == 0o600
    assert stat.S_IMODE((state_dir / "v1").stat().st_mode) == 0o700
    assert not list((state_dir / "v1").iterdir())
    _assert_exit(
        _fixture_codex_cli(env.env, repo, "0.179.0", "sync", "--host", "dsh", "--json"),
        0,
    )


@pytest.mark.parametrize("boundary", ["staging-dir", "first-file", "renamed"])
def test_cli_projection_replays_publication_crash_before_new_grant_edit(
    v02_env,
    worktree_fixtures,
    fake_hosts,
    boundary,
):
    from test_resources import _fixture_codex_cli, _projection_index, _projection_selection

    env, repos = v02_env, worktree_fixtures
    env.write_global_config('[rules.project-notes]\ntext = "Fixture rule"\n')
    _projection_selection(repos.main, "rule")
    setup = """
os.umask(0o777)
original_mkdir, original_open, original_rename = os.mkdir, os.open, os.rename
"""
    if boundary == "staging-dir":
        setup += """
def crash(path, mode=0o777, *, dir_fd=None):
    original_mkdir(path, mode, dir_fd=dir_fd)
    if os.fspath(path).endswith(".staging"):
        os._exit(86)
os.mkdir = crash
"""
    elif boundary == "first-file":
        setup += """
def crash(path, flags, mode=0o777, *, dir_fd=None):
    fd = original_open(path, flags, mode, dir_fd=dir_fd)
    if os.fspath(path) == "RULE.md" and flags & os.O_CREAT:
        os._exit(86)
    return fd
os.open = crash
"""
    else:
        setup += """
def crash(src, dst, **kwargs):
    original_rename(src, dst, **kwargs)
    if os.fspath(src).endswith(".staging"):
        os._exit(86)
os.rename = crash
"""
    crashed = _fixture_codex_cli(
        env.env,
        repos.main,
        fake_hosts["codex"].version,
        "_launch",
        "--host",
        "codex",
        "--",
        extra_setup=setup,
    )
    _assert_exit(crashed, 86)
    (gen,) = _projection_index(env).generations
    assert gen.state is ProjectionGenerationState.PREPARING
    expected = _projection_root(env.sheba_state_dir, gen)
    staging = expected.with_name(expected.name + ".staging")
    on_disk = expected if boundary == "renamed" else staging
    assert stat.S_IMODE(on_disk.stat().st_mode) == 0o700
    if boundary == "first-file":
        (payload,) = on_disk.rglob("RULE.md")
        assert stat.S_IMODE(payload.stat().st_mode) == 0o600

    other = repos.unrelated
    retried = run_sheba_subprocess(["grant", "--json"], env.env, cwd=other)
    _assert_exit(retried, 0)
    assert json.loads(retried.stdout)["projections_reconciled"]["removed_generations"] == 1
    assert not on_disk.exists()
    assert _projection_index(env).generations == ()


@pytest.mark.parametrize("bad_surface", ["outputs", "pending"])
def test_cli_corrupt_projection_record_is_rejected_before_projection_tree_open(
    v02_env,
    worktree_fixtures,
    bad_surface,
):
    env, repo = v02_env, worktree_fixtures.main
    identity = _projection_identity(repo)
    inputs = (_projection_rule(1, private=True), _projection_rule(2, private=True))
    gen = _projection_generation(repo, 1, inputs, identity=identity)
    gen = _projection_publish(env.sheba_state_dir, gen, _projection_plan(inputs))
    rel = _projection_root(env.sheba_state_dir, gen)
    gen = _projection_pending(gen, (inputs[0].item.item_key,)) if bad_surface == "pending" else gen
    raw = json.loads(projections.serialize_projection_index(ProjectionIndex(generations=(gen,))))
    entry = raw["generations"][0]
    if bad_surface == "pending":
        entry["pending_narrow"]["affected_outputs"].append("native/sessions/session.jsonl")
    else:
        entry["outputs"][0]["relative_path"] = "native/sessions/session.jsonl"
    index_file = env.sheba_state_dir / "v1/projections.json"
    index_file.write_bytes(_json_bytes(raw))
    before = _fingerprint(index_file)
    result = run_cli_with_dual_audit(
        ["sync", "--host", "dsh", "--json"],
        env.env,
        cwd=repo,
        log_dir=env.root,
    )
    _assert_exit(result, 6)
    assert json.loads(result.stderr)["error"]["code"] == "corrupt_projection_index"
    projected = env.sheba_state_dir / "projected"
    assert not any(
        event.resolved_path and Path(event.resolved_path).is_relative_to(projected)
        for event in (*result.audit_events, *result.strace_events)
    )
    assert _fingerprint(index_file) == before
    assert rel.exists()


def test_cli_narrowing_replays_after_private_umask_directory_bootstrap(
    v02_env,
    worktree_fixtures,
    skill_tree_factory,
    read_only_discovery_adapter,
):
    from test_resources import (
        _fixture_codex_cli,
        _projection_index,
        _projection_resource_catalog,
        _projection_selection,
    )

    env, repo = v02_env, worktree_fixtures.main
    fixture = read_only_discovery_adapter
    _projection_resource_catalog(env, skill_tree_factory.corp_runbook())
    _projection_selection(repo, "skill", "mcp")
    settings = fixture.env | {"CORP_JIRA_TOKEN": "fixture-value"}

    def cli(*args, setup=""):
        return _fixture_codex_cli(
            settings,
            repo,
            fixture.host.version,
            *args,
            read_only=True,
            extra_setup=setup,
        )

    _assert_exit(cli("grant", "--scope", "skill:corp-runbook", "mcp_env:corp_jira"), 0)
    _assert_exit(cli("_launch", "--host", "codex", "--"), 0)
    original = _projection_index(env).generations[0]
    root = _projection_root(env.sheba_state_dir, original)
    crash = cli(
        "grant", "--scope", "skill:corp-runbook", setup=_crash_after_mkdir("native.narrowing")
    )
    _assert_exit(crash, 86)
    partial = _projection_index(env).generations[0]
    assert partial.state is ProjectionGenerationState.NARROWING
    assert stat.S_IMODE((root / "native.narrowing").stat().st_mode) == 0o700
    retry = cli("grant", "--scope", "skill:corp-runbook", "--json")
    _assert_exit(retry, 0)
    report = json.loads(retry.stdout)
    assert report["status"] == "unchanged"
    assert report["projections_reconciled"]["rewritten_generations"] == 1
    (live,) = _projection_index(env).generations
    assert live.generation == original.generation and live.state is ProjectionGenerationState.LIVE
    assert not (root / "native.narrowing").exists()
    assert stat.S_IMODE((root / "native").stat().st_mode) == 0o500
    assert not (root / "native/config.toml").exists()


@pytest.mark.parametrize("command", ["claim", "sync", "release", "recover"])
def test_explicit_second_native_target_leaves_first_target_alone(multi_target, capsys, command):
    env, repo, adapter, global_config = multi_target
    first, second = (adapter.root / path for path in adapter.paths)
    old_first = first.read_bytes()
    if command != "claim":
        _assert_exit(_cli_in_env(env.env, repo, capsys, "claim", "--target", "user_plugins"), 0)
    if command == "release":
        global_config.write_text('[defaults]\nhost = "agy"\n', encoding="utf-8")
        second.unlink()
    elif command == "recover":
        ledger = load_ledger_readonly(env.sheba_state_dir)
        (entry,) = ledger.values()
        ledger[entry.target_key] = _stage(second, entry)
        with safeio.acquire_state_lock(env.sheba_state_dir):
            state.save_ledger_locked(env.sheba_state_dir, ledger)

    extra = ("--yes",) if command == "sync" else ()
    result = _cli_in_env(env.env, repo, capsys, command, "--target", "user_plugins", *extra)
    _assert_exit(result, 0)
    assert first.read_bytes() == old_first
    if command == "sync":
        report = json.loads(result.stdout)
        assert report["target_results"][0]["target"] == "user_plugins"
        assert second.read_bytes() == b'{ "model": "next" }\n'
    elif command == "recover":
        assert json.loads(result.stdout)["status"] == "rolled_back"
    assert all(
        e.relative_path == adapter.paths[1]
        for e in load_ledger_readonly(env.sheba_state_dir).values()
    )


def test_sync_highest_status_wins_without_committing_the_earlier_preview(
    multi_target,
    capsys,
    monkeypatch,
):
    env, repo, adapter, _ = multi_target
    adapter.admission = False
    original = state.safe_read_bytes

    def fail_later(root, relpath, *args, **kwargs):
        if relpath == adapter.paths[1]:
            raise OSError(errno.EIO, "later target failed")
        return original(root, relpath, *args, **kwargs)

    monkeypatch.setattr(state, "safe_read_bytes", fail_later)
    result = _cli_in_env(env.env, repo, capsys, "sync", "--yes")
    _assert_exit(result, 6)
    report = json.loads(result.stderr)
    assert [target["status"] for target in report["target_results"]] == ["preview", "error"]
    assert not adapter.windows
    assert not (env.sheba_state_dir / "v1/ledger.json").exists()


def test_shared_target_rejects_project_rule_before_inspecting_native_package(multi_target, capsys):
    env, repo, adapter, _ = multi_target
    (repo / "local.md").write_text("Repo-local rule", encoding="utf-8")
    (repo / "sheba.toml").write_text(
        'schema_version = 1\n[rules.local]\npath = "local.md"\n', encoding="utf-8"
    )
    with (env.sheba_config_dir / "host.toml").open("a", encoding="utf-8") as source:
        source.write('rules = ["local"]\n')
    result = _cli_in_env(env.env, repo, capsys, "sync", "--target", "user_plugins", "--yes")
    _assert_exit(result, 4)
    assert json.loads(result.stderr)["error"]["code"] == "shared_resource_write_fenced"
    assert not result.stdout and not adapter.windows
    assert not env.sheba_state_dir.exists()


def test_projected_cli_enforces_capacity_before_recording_preparing(v02_env, fake_hosts):
    from test_resources import _fixture_codex_cli, _projection_index

    env = v02_env
    host = fake_hosts["codex"]
    env.write_global_config('[rules.fixture]\ntext = "Fixture rule"\nenabled_by_default = true\n')
    args = ("_launch", "--host", "codex", "--")
    _assert_exit(_fixture_codex_cli(env.env, env.root, host.version, *args), 0)
    (live,) = _projection_index(env).generations
    profile = _projection_root(env.sheba_state_dir, live).parent
    prefix = projections.canonical_rel_gen_dir(live).rsplit("/", 1)[0]
    reserved = tuple(f"{prefix}/gen_{n:016x}" for n in range(10000, 14095))
    with safeio.acquire_state_lock(env.sheba_state_dir):
        projections.save_projection_index_locked(
            env.sheba_state_dir,
            ProjectionIndex(generations=(live,), retired_writable_generations=reserved),
        )
    index = env.sheba_state_dir / "v1/projections.json"
    before, listing = index.read_bytes(), set(profile.iterdir())
    refused = _fixture_codex_cli(env.env, env.root, host.version, *args)
    _assert_exit(refused, 4)
    assert refused.stdout == ""
    assert refused.stderr.startswith("sheba: projection_index_capacity_reached.")
    assert "sheba sync --help" in refused.stderr
    assert index.read_bytes() == before
    assert set(profile.iterdir()) == listing
    _assert_exit(_fixture_codex_cli(env.env, env.root, host.version, *args, read_only=True), 0)
    current = _projection_index(env)
    assert current.retired_writable_generations == reserved
    assert current.generations[0] == live
    assert not current.generations[1].host_writable_native


@pytest.fixture
def shared_preset_grant(preset_lab):
    from sheba import policy
    from sheba.config import load_machine_config
    from sheba.presets import consent

    lab = preset_lab
    active = lab.workstation
    result = policy.grant_clone(lab.worktrees.main, active.env, raw_scopes=["model:fixture"])
    machine, _ = load_machine_config(active.env)
    grant = machine.grants[result.clone_id]
    with (
        safeio.acquire_state_lock(active.sheba_state_dir),
        safeio.machine_guard(lab.shared_machine.parent),
    ):
        generation = consent.current_generation(
            active.sheba_state_dir, lab.shared_machine, grant, create=True
        )
    assert generation
    return lab, grant, generation


def test_preset_projection_free_sync_preserves_live_shared_grant_with_missing_owner(
    shared_preset_grant,
):
    from sheba import policy
    from sheba.presets import consent

    lab, grant, generation = shared_preset_grant
    active, alternate = lab.workstation, lab.alternate_state
    machine = lab.shared_machine
    witness = machine.parent / "preset-grants" / f"{grant.clone_id}.json"
    before = (machine.read_bytes(), witness.read_bytes(), witness.stat().st_mtime_ns)
    unchanged = policy.grant_clone(lab.worktrees.main, active.env, raw_scopes=list(grant.scopes))
    assert unchanged.status == "unchanged" and unchanged.preset_retirement is None
    assert consent.current_generation(active.sheba_state_dir, machine, grant) == generation
    unrelated = policy.grant_clone(
        lab.worktrees.unrelated, alternate.env, raw_scopes=["model:unrelated"]
    )
    assert unrelated.status == "granted" and unrelated.preset_retirement is None
    assert consent.current_generation(active.sheba_state_dir, machine, grant) == generation
    shutil.rmtree(active.sheba_state_dir)
    state.sync_target(lab.worktrees.main, alternate.env, host="pi")
    assert not active.sheba_state_dir.exists()
    assert (witness.read_bytes(), witness.stat().st_mtime_ns) == before[1:]
    with safeio.acquire_state_lock(alternate.sheba_state_dir), safeio.machine_guard(machine.parent):
        assert (
            consent.current_generation(alternate.sheba_state_dir, machine, grant, create=True)
            is None
        )
    revoked = policy.revoke_clone(lab.worktrees.main, alternate.env)
    assert revoked.status == "revoked" and revoked.preset_retirement == "retired"
    assert not witness.exists() and not active.sheba_state_dir.exists()


def test_preset_revoke_commits_before_broken_projection_cleanup(shared_preset_grant, monkeypatch):
    from sheba import policy
    from sheba.config import load_machine_config
    from sheba.presets import store

    lab, grant, _ = shared_preset_grant
    active = lab.workstation
    malformed_entry = store.entry_path(active.sheba_state_dir, "pi-lite")
    malformed_entry.parent.mkdir(mode=0o700)
    malformed_entry.write_bytes(b"invalid preset entry")

    def projection_error(*_args, **_kwargs):
        raise projections.ProjectionIndexError("fixture damaged index")

    monkeypatch.setattr(projections, "reconcile_projections_locked", projection_error)
    result = policy.revoke_clone(lab.worktrees.main, active.env)
    assert result.status == "revoked"
    assert result.preset_retirement == "retired" and result.projection_cleanup == "incomplete"
    config, _ = load_machine_config(active.env)
    assert grant.clone_id not in config.grants
    assert malformed_entry.read_bytes() == b"invalid preset entry"


def test_preset_unsafe_shared_witness_blocks_regrant_and_projection_free_sync(shared_preset_grant):
    from sheba import policy
    from sheba.presets import consent
    from sheba.types import ConflictOrDeniedError

    lab, grant, _ = shared_preset_grant
    active, alternate = lab.workstation, lab.alternate_state
    machine = lab.shared_machine
    witness = machine.parent / "preset-grants" / f"{grant.clone_id}.json"
    foreign = lab.root / "foreign-witness"
    witness.rename(foreign)
    witness.symlink_to(foreign)
    assert consent.current_generation(active.sheba_state_dir, machine, grant) is None

    result = policy.revoke_clone(lab.worktrees.main, alternate.env)
    assert result.status == "revoked" and result.preset_retirement == "incomplete"
    assert witness.is_symlink() and witness.readlink() == foreign
    for attempt in (
        lambda: state.sync_target(lab.worktrees.main, alternate.env, host="pi"),
        lambda: policy.grant_clone(
            lab.worktrees.main, alternate.env, raw_scopes=list(grant.scopes)
        ),
    ):
        with pytest.raises(ConflictOrDeniedError, match="retirement is incomplete"):
            attempt()
    assert witness.is_symlink() and not (alternate.sheba_state_dir / "projected").exists()


def test_preset_unsupported_machine_coordination_preserves_ordinary_grants_and_withdrawal(
    shared_preset_grant, monkeypatch
):
    from sheba import policy
    from sheba.config import load_machine_config
    from sheba.types import ConflictOrDeniedError

    lab, grant, _ = shared_preset_grant
    env = lab.alternate_state.env

    @contextmanager
    def unavailable(_parent, *, required=True):
        if required:
            raise ConflictOrDeniedError(
                "Machine coordination unavailable", code="machine_lock_unavailable"
            )
        yield False

    monkeypatch.setattr(safeio, "machine_guard", unavailable)
    unrelated = policy.grant_clone(lab.worktrees.unrelated, env, raw_scopes=["model:unrelated"])
    assert unrelated.status == "granted" and unrelated.preset_retirement is None
    removed = policy.revoke_clone(lab.worktrees.main, env)
    assert removed.status == "revoked" and removed.preset_retirement == "incomplete"
    config, _ = load_machine_config(env)
    assert grant.clone_id not in config.grants and unrelated.clone_id in config.grants
    with pytest.raises(ConflictOrDeniedError, match="retirement is incomplete"):
        policy.grant_clone(lab.worktrees.main, env, raw_scopes=list(grant.scopes))
    with pytest.raises(ConflictOrDeniedError, match="coordination unavailable"):
        state.sync_target(lab.worktrees.main, env, host="pi")


def test_preset_regrant_requires_completed_fence_cleanup(shared_preset_grant, monkeypatch):
    from sheba import policy
    from sheba.config import load_machine_config
    from sheba.presets import consent
    from sheba.types import ConflictOrDeniedError

    lab, grant, _ = shared_preset_grant
    env = lab.alternate_state.env
    repo = lab.worktrees.main
    fence = lab.shared_machine.parent / f".sheba-retired-{grant.clone_id}"
    unlink = consent._unlink_record

    def fail_cleanup(path, *args, **kwargs):
        if path == fence:
            raise OSError("fixture fence cleanup failure")
        return unlink(path, *args, **kwargs)

    with monkeypatch.context() as fault:
        fault.setattr(consent, "_unlink_record", fail_cleanup)
        removed = policy.revoke_clone(repo, env)
        assert removed.status == "revoked" and removed.preset_retirement == "incomplete"
        assert fence.exists()
        with pytest.raises(ConflictOrDeniedError, match="retirement is incomplete"):
            policy.grant_clone(repo, env, raw_scopes=list(grant.scopes))
        config, _ = load_machine_config(env)
        assert grant.clone_id not in config.grants and fence.exists()
    restored = policy.grant_clone(repo, env, raw_scopes=list(grant.scopes))
    assert restored.status == "granted" and restored.preset_retirement == "retired"
    assert not fence.exists()
