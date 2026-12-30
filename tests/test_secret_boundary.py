"""L1 secret and filesystem boundaries for Sheba's CLI."""

from __future__ import annotations

import encodings
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time
import tomllib
from collections.abc import Callable, Collection, Iterator, Sequence
from contextlib import closing, contextmanager, suppress
from dataclasses import asdict, dataclass, replace
from functools import partial
from pathlib import Path
from textwrap import dedent
from typing import Any
from unittest.mock import patch

import pytest

from conftest import (
    CANARY_AUTH_TOKEN,
    CANARY_KEYCHAIN_TOKEN,
    CANARY_SESSION_TOKEN,
    MARKER_CALLER_ARGV,
    MARKER_CALLER_ENV,
    MARKER_SERVER_ENV,
    CanaryFiles,
    CrossProcessPause,
    DualAuditResult,
    FixtureMuxServer,
    HermeticEnv,
    MuxEvidence,
    OpenEvent,
    SkillTreeFactory,
    _assert_no_canary_opens,
    _parse_strace_opens_until_execve,
    add_linked_worktree,
    build_bootstrap_audit_launcher,
    codex_fixture_subprocess_setup,
    create_canary_files,
    create_pi_fixture_extension,
    init_git_repo,
    make_fake_host_binary,
    read_bootstrap_audit,
    read_prod_exec_strace,
    read_server_file_audit,
    run_cli_with_dual_audit,
    run_sheba_subprocess,
    wrap_production_exec_launcher_with_strace,
)
from sheba import config as sheba_config
from sheba import mux as sheba_mux
from sheba import safeio as sheba_safeio
from sheba.hosts._pi_catalog import PI_BUILTIN_MODEL_DATA_GENERATED_AT
from sheba.mux import _exec_parent as sheba_exec_parent
from sheba.mux import exec_helper as sheba_exec_helper
from sheba.resources.projections import ProjectionIndexError, decode_projection_index
from sheba.safeio import (
    normalize_json_sha256,
    reject_path_interpolation,
    safe_read_bytes,
    sha256_bytes,
)
from sheba.state import compute_target_key
from sheba.tomledit import commit_host_toml_edits
from sheba.types import (
    CapabilityState,
    ExecutionStatus,
    FieldBaseline,
    InvalidInputError,
    JsonValueType,
    LedgerTarget,
    MuxBackendId,
    PathError,
    PendingIntent,
    VisibleRunStatus,
)
from test_presets import demo as demo

_CONFIG_V1 = "schema_version = 1\n"
_HOST_VERSIONS = {"pi": "pi 1.10.0", "codex": "codex-cli 0.179.0"}
_BOUNDARY_ORIGIN = "https://boundary.example.invalid"
_DEFAULT_SHIM_NAMES = {"sheba-pi", "sheba-codex", "sheba-agy"}
_SHIM_NAMES = _DEFAULT_SHIM_NAMES | {"sheba-pi-boundary"}
_FILE_FAULTS = ("symlink", "hardlink", "fifo")

type AuditCLI = Callable[..., DualAuditResult]
type Snapshot = dict[Path, tuple[int, int, int, int, bytes | str | None]]


@pytest.fixture
def boundary_env(hermetic_env: HermeticEnv) -> HermeticEnv:
    henv = hermetic_env
    tools = henv.root / "tools"
    tools.mkdir()
    git = shutil.which("git")
    assert git is not None, "Git is required for the boundary tests"
    (tools / "git").symlink_to(Path(git).resolve())
    (tools / "sheba").symlink_to(Path(sys.executable).with_name("sheba"))
    templates = henv.root / "git-templates"
    templates.mkdir()

    henv.env = {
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
    henv.env.update(
        PATH=str(tools),
        TMPDIR=str(henv.root),
        XDG_CACHE_HOME=str(henv.root / "cache"),
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_TEMPLATE_DIR=str(templates),
        PYTHONDONTWRITEBYTECODE="1",
        PYTHONNOUSERSITE="1",
    )
    for directory in (henv.home, henv.pi_agent_dir, henv.codex_home, henv.codex_public_home):
        directory.chmod(0o700)
    return henv


@pytest.fixture
def canaries(boundary_env: HermeticEnv) -> CanaryFiles:
    return create_canary_files(boundary_env)


def _assert_no_echo(
    result: DualAuditResult | subprocess.CompletedProcess[str], *forbidden: str
) -> None:
    for stream, output in (("stdout", result.stdout), ("stderr", result.stderr)):
        assert not any(value in output for value in forbidden), f"{stream} leaked fixture data"
        with suppress(json.JSONDecodeError):
            decoded = json.dumps(json.loads(output), ensure_ascii=False)
            assert not any(value in decoded for value in forbidden), f"{stream} JSON leaked data"


def _assert_no_write_opens(result: DualAuditResult, *, allow_console_devices: bool = False) -> None:
    devices = set()
    if allow_console_devices:
        # The installed shell launcher probes the terminal and redirects to the null device.
        devices = {
            str(path.resolve())
            for path in (Path(os.devnull), Path("/dev/tty"))
            if path.is_char_device()
        }
    for layer, events in (
        ("Python audit hook", result.audit_events),
        ("strace", result.strace_events),
    ):
        writes = [
            (event.resolved_path or event.path, event.flags)
            for event in events
            if event.write_capable and (event.resolved_path or event.path) not in devices
        ]
        assert not writes, f"{layer} recorded write-capable opens: {writes}"


def _assert_no_readable_opens_under(result: DualAuditResult, root: Path) -> None:
    for layer, events in (
        ("Python audit hook", result.audit_events),
        ("strace", result.strace_events),
    ):
        for event in events:
            path = Path(event.resolved_path or event.path)
            if not path.is_relative_to(root):
                continue
            flags = event.flags
            nonreadable = (
                bool(flags & (os.O_WRONLY | getattr(os, "O_PATH", 0)))
                if isinstance(flags, int)
                else bool({"O_WRONLY", "O_PATH"}.intersection(flags.split("|")))
            )
            assert nonreadable, f"{layer} recorded a readable open under {root}: {path}"


def _report_owner_in_child(path: Path, uid: int) -> str:
    info = path.stat()
    return dedent(f"""\
        import stat

        def _with_reported_owner(stat_call):
            def _stat(*args, **kwargs):
                info = stat_call(*args, **kwargs)
                if (info.st_dev, info.st_ino) == {(info.st_dev, info.st_ino)!r}:
                    fields = list(info)
                    fields[stat.ST_UID] = {uid}
                    return os.stat_result(fields)
                return info
            return _stat

        os.stat = _with_reported_owner(os.stat)
        os.lstat = _with_reported_owner(os.lstat)
        os.fstat = _with_reported_owner(os.fstat)
        """)


def _snapshot(henv: HermeticEnv) -> Snapshot:
    return _snapshot_tree(henv.root, exclude=henv.root / "audit-logs")


def _snapshot_tree(root: Path, *, exclude: Path | None = None) -> Snapshot:
    snapshot = {}
    for path in (root, *root.rglob("*")):
        if exclude is not None and path.is_relative_to(exclude):
            continue
        info = path.lstat()
        contents = None
        if stat.S_ISREG(info.st_mode):
            contents = path.read_bytes()
        elif stat.S_ISLNK(info.st_mode):
            contents = os.readlink(path)
        snapshot[path] = (info.st_mode, info.st_mtime_ns, info.st_dev, info.st_ino, contents)
    return snapshot


def _assert_snapshot_preserved(henv: HermeticEnv, before: Snapshot) -> None:
    after = _snapshot(henv)
    changed = {
        path for path in (before.keys() | after.keys()) if before.get(path) != after.get(path)
    }
    assert not changed, f"filesystem entries changed: {sorted(changed)}"


@pytest.fixture
def audit_cli(
    boundary_env: HermeticEnv,
    canaries: CanaryFiles,
    record_property: Callable[[str, str], None],
) -> AuditCLI:
    henv = boundary_env
    log_dir = henv.root / "audit-logs"
    log_dir.mkdir()

    def run(
        *args: str,
        cwd: Path = henv.root,
        stop_at_binary: Path | None = None,
        trigger_canary_open: Path | None = None,
        forbidden_paths: tuple[Path, ...] = (),
        forbidden_dirs: tuple[Path, ...] = (),
        forbidden_identities: Collection[tuple[int, int]] = (),
        forbidden_values: tuple[str, ...] = (),
        trigger_dir_fd: bool = False,
        unlink_trigger: bool = False,
        trigger_fstat: bool = False,
        stdin_text: str | None = None,
        subprocess_setup: str = "",
        installed_console: bool = False,
    ) -> DualAuditResult:
        env = henv.env
        if installed_console and args[:1] == ("completion",):
            env = env | {"SHEBA_COMPLETION_PYTHON": "1"}
        result = run_cli_with_dual_audit(
            list(args),
            env,
            cwd=cwd,
            stdin_text=stdin_text,
            stop_at_binary=stop_at_binary,
            trigger_canary_open=trigger_canary_open,
            log_dir=log_dir,
            trigger_dir_fd=trigger_dir_fd,
            unlink_trigger=unlink_trigger,
            trigger_fstat=trigger_fstat,
            subprocess_setup=subprocess_setup,
            installed_console=installed_console,
        )
        assert result.audit_opens, "Python audit hook recorded no open events"
        if result.strace_available:
            assert result.strace_opens, "strace recorded no open events"
            if stop_at_binary is not None and result.returncode == 0:
                tail = args[args.index("--") + 1 :] if "--" in args else ()
                exact_probe = tail in (("--version",), ("-V",), ("--help",), ("-h",))
                assert result.strace_handoff is not exact_probe, (
                    "strace must delimit normal host handoffs and keep exact probes in scope"
                )
        else:
            assert result.strace_blocked_reason
            record_property("strace_execution_status", "BLOCKED")
            record_property("strace_capability_state", "unverified")
            record_property("strace_blocked_reason", result.strace_blocked_reason)

        if trigger_canary_open is None:
            _assert_no_canary_opens(
                result,
                canaries,
                forbidden_paths=forbidden_paths,
                forbidden_dirs=forbidden_dirs,
                forbidden_identities=forbidden_identities,
            )
        _assert_no_echo(result, *canaries.all_tokens, *forbidden_values)
        return result

    return run


@dataclass(frozen=True)
class PresetBoundary:
    run: AuditCLI
    protected_path: Path
    private_address: str
    review_comment: str
    tool_input: str


@pytest.fixture
def preset_boundary(audit_cli: AuditCLI, boundary_env: HermeticEnv) -> PresetBoundary:
    """Audit future preset commands with protected synthetic inputs and disclosure markers."""
    protected_path = boundary_env.home / "private-preset-policy.json"
    protected_path.write_bytes(b"preset test fixture\n")
    protected_path.chmod(0o600)
    private_address = "https://preset-private-review.example.invalid/v1/decision"
    review_comment = "合成审阅意见 preset comment canary"
    tool_input = "合成工具参数 preset tool input canary"
    return PresetBoundary(
        run=partial(
            audit_cli,
            forbidden_paths=(protected_path,),
            forbidden_values=(str(protected_path), private_address, review_comment, tool_input),
        ),
        protected_path=protected_path,
        private_address=private_address,
        review_comment=review_comment,
        tool_input=tool_input,
    )


@pytest.mark.parametrize("layer", ["Python audit hook", "strace"])
def test_preset_boundary_positive_controls(
    preset_boundary: PresetBoundary, audit_cli: AuditCLI, canaries: CanaryFiles, layer: str
) -> None:
    path = preset_boundary.protected_path
    args = ("check", "--host", "pi", "--json")
    if layer == "Python audit hook":
        result = audit_cli(*args, trigger_canary_open=path)
    else:
        # The subprocess starts a fresh interpreter without the parent's Python audit hook.
        read = "import sys; from pathlib import Path; Path(sys.argv[1]).read_bytes()"
        result = audit_cli(
            *args,
            subprocess_setup=dedent(f"""\
                import subprocess

                subprocess.run([{sys.executable!r}, '-I', '-B', '-c', {read!r}, {str(path)!r}],
                               check=True)
                """),
        )
    assert result.returncode == 0, result.stderr
    if layer == "strace":
        assert all(event.resolved_path != str(path) for event in result.audit_events)
        if not result.strace_available:
            pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")
    with pytest.raises(AssertionError, match=f"{layer} opened a protected path"):
        _assert_no_canary_opens(result, canaries, forbidden_paths=(path,), layer=layer)


@pytest.mark.parametrize(
    "field", ["protected_path", "private_address", "review_comment", "tool_input"]
)
def test_preset_boundary_redaction_flags_raw_and_json_disclosures(
    preset_boundary: PresetBoundary, field: str
) -> None:
    value = str(getattr(preset_boundary, field))
    for output in (value, json.dumps({"detail": value})):
        # Deliberately leak the synthetic value to calibrate the assertion on both formats.
        with pytest.raises(AssertionError, match=r"stderr (?:JSON )?leaked (?:fixture )?data"):
            preset_boundary.run(
                "check",
                "--host",
                "pi",
                "--json",
                subprocess_setup=f"print({output!r}, file=sys.stderr)",
            )


@pytest.mark.parametrize("layer", ["Python audit hook", "strace"])
@pytest.mark.parametrize("target_kind", ["direct", "persistent-hardlink", "transient-hardlink"])
def test_positive_control_detects_intentional_canary_open(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    canaries: CanaryFiles,
    layer: str,
    target_kind: str,
) -> None:
    hardlink = target_kind != "direct"
    transient = target_kind == "transient-hardlink"
    target = canaries.pi_auth
    if hardlink:
        target = boundary_env.root / "alternate directory" / "renamed-input"
        target.parent.mkdir()
        os.link(canaries.pi_auth, target)
    result = audit_cli(
        "check",
        "--host",
        "pi",
        "--json",
        trigger_canary_open=target,
        trigger_dir_fd=hardlink,
        unlink_trigger=transient,
        # The Python hook stats the live alias on open. strace needs the file
        # descriptor stat that safeio performs when the path has disappeared.
        trigger_fstat=transient and layer == "strace",
    )
    assert result.returncode == 0, result.stderr
    assert target.exists() is not transient
    if layer == "strace" and not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")
    with pytest.raises(AssertionError, match=f"{layer} opened a protected path") as detected:
        _assert_no_canary_opens(result, canaries, layer=layer)
    assert repr(target.name if hardlink else str(target)) in str(detected.value)
    events = result.strace_events if layer == "strace" else result.audit_events
    info = canaries.pi_auth.stat()
    opened_path = target.name if hardlink else str(target)
    assert any(
        event.path == opened_path
        and event.resolved_path == str(target)
        and event.identity == (info.st_dev, info.st_ino)
        for event in events
    )


def test_unstartable_strace_preserves_python_audit_positive_control(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    canaries: CanaryFiles,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tracer = boundary_env.root / "tools" / "strace"
    tracer.write_text("#!/no/such/audit-interpreter\n", encoding="utf-8")
    tracer.chmod(0o700)
    monkeypatch.setenv("PATH", str(tracer.parent), prepend=os.pathsep)

    result = audit_cli("check", "--host", "pi", "--json", trigger_canary_open=canaries.pi_auth)

    assert result.strace_available is False
    assert result.strace_blocked_reason is not None
    assert "strace failed to start" in result.strace_blocked_reason
    assert result.returncode == 0, result.stderr
    with pytest.raises(AssertionError, match="Python audit hook opened a protected path") as found:
        _assert_no_canary_opens(result, canaries, layer="Python audit hook")
    assert repr(str(canaries.pi_auth)) in str(found.value)


def test_descriptor_relative_open_of_unrelated_file_with_same_name(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, canaries: CanaryFiles
) -> None:
    public_file = boundary_env.root / canaries.pi_auth.name
    public_file.write_text("unrelated fixture", encoding="utf-8")
    result = audit_cli(
        "check",
        "--host",
        "pi",
        "--json",
        cwd=canaries.pi_auth.parent,
        trigger_canary_open=public_file,
        trigger_dir_fd=True,
    )
    assert result.returncode == 0, result.stderr
    _assert_no_canary_opens(result, canaries)
    assert any(event.resolved_path == str(public_file) for event in result.audit_events)
    if result.strace_available:
        assert str(public_file) in result.strace_opens


@pytest.mark.parametrize("handoff", [False, True], ids=["failed-exec", "successful-exec"])
def test_strace_keeps_child_probe_and_failed_exec_opens(tmp_path: Path, handoff: bool) -> None:
    binary = tmp_path / "host"
    opened_dir = tmp_path / "directory with spaces"
    trace = tmp_path / "trace.log"
    lines = [
        '100 execve("/usr/bin/python", [], []) = 0',
        '100 openat(AT_FDCWD, "cwd-file", O_RDONLY) = -1 ENOENT',
        f'200 execve("{binary}", [], []) = 0',
        f'200 openat(4<{opened_dir}>, "child-file", O_RDONLY) = 5',
        f'100 execve("{binary}", [], []) = -1 EACCES',
        f'100 openat2(4<{opened_dir}>, "after-failure", {{flags=O_CREAT|O_RDWR}}, 24) = -1 EACCES',
    ]
    if handoff:
        lines.append(f'100 execve("{binary}", [], [] <unfinished ...>')
    lock_call = "fcntl(4</tmp/lock, data>, F_SETLK, {l_type=F_RDLCK}) = 0"
    lines.extend(
        [
            '200 open("child-tail", O_WRONLY|O_TRUNC) = -1 EACCES',
            '200 unlink("child-tail") = 0',
            f"200 {lock_call}",
        ]
    )
    if handoff:
        lines.append("100 <... execve resumed>) = 0")
    trace.write_text("\n".join(lines), encoding="utf-8")

    locks: list[str] = []
    mutations: list[str] = []
    events, observed_handoff = _parse_strace_opens_until_execve(
        trace, binary, cwd=tmp_path, locks=locks, mutations=mutations
    )

    assert observed_handoff is handoff
    assert locks == [lock_call]
    assert mutations == ['unlink("child-tail") = 0']
    expected = [
        (100, "openat", str(tmp_path / "cwd-file"), False),
        (200, "openat", str(opened_dir / "child-file"), False),
        (100, "openat2", str(opened_dir / "after-failure"), True),
    ]
    expected.append((200, "open", str(tmp_path / "child-tail"), True))
    assert [(e.pid, e.event, e.resolved_path, e.write_capable) for e in events] == expected


@pytest.mark.parametrize("syscall", ["fstat", "newfstatat", "statx"])
def test_strace_attaches_live_stat_to_open_descriptor(tmp_path: Path, syscall: str) -> None:
    alias = tmp_path / "transient alias"
    fd = f"5<{alias}>"
    deleted_fd = f"{fd}(deleted)"
    fields = "{st_dev=makedev(0x8, 0x1), st_ino=1234, st_mode=S_IFREG|0600}"
    statx_fields = "{stx_ino=1234, stx_size=7, stx_dev_major=8, stx_dev_minor=1}"
    calls = {
        "fstat": f"fstat({deleted_fd}, {fields})",
        "newfstatat": f'newfstatat({deleted_fd}, "", {fields}, AT_EMPTY_PATH)',
        "statx": f'statx({deleted_fd}, "", AT_EMPTY_PATH, STATX_BASIC_STATS, {statx_fields})',
    }
    trace = tmp_path / "trace.log"
    trace.write_text(
        f'100 openat(AT_FDCWD, "{alias}", O_RDONLY) = {fd}\n'
        f"100 {calls[syscall]} = 0\n"
        f'100 newfstatat({fd}, "unrelated", {fields.replace("1234", "5678")}, 0) = 0\n',
        encoding="utf-8",
    )

    events, _ = _parse_strace_opens_until_execve(trace, cwd=tmp_path)

    (opened,) = events
    assert opened.resolved_path == str(alias)
    assert opened.identity == (os.makedev(8, 1), 1234)


@pytest.fixture
def repo(boundary_env: HermeticEnv) -> Path:
    with patch.dict(os.environ, boundary_env.env, clear=True):
        return init_git_repo(boundary_env.root / "repo")


@pytest.fixture
def configured_repo(boundary_env: HermeticEnv, repo: Path) -> Path:
    henv = boundary_env
    tools = henv.root / "tools"
    pi = _install_pinned_pi(
        henv,
        directory=tools / "pi-package",
        capture=henv.root / "pi-launch.json",
        extra_stdout="pi handoff\n",
    )
    (tools / "pi").symlink_to(pi)
    make_fake_host_binary(
        tools,
        "codex",
        henv.root / "codex-launch.json",
        version_text=_HOST_VERSIONS["codex"],
        extra_stdout="codex handoff\n",
    )
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps(
            {
                "providers": {
                    "boundary": {
                        "baseUrl": f"{_BOUNDARY_ORIGIN}/v1",
                        "api": "openai-completions",
                        "apiKey": "fixture-boundary",
                        "models": [{"id": "boundary-v1"}],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    henv.write_global_config(
        _CONFIG_V1
        + f"""
[defaults]
model = "boundary-model"

[providers.boundary]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "{_BOUNDARY_ORIGIN}/v1"
visibility = "public"

[models.boundary-model]
provider = "boundary"
remote_id = "boundary-v1"
visibility = "public"

[profiles.boundary-pi]
host = "pi"
shim_name = "sheba-pi-boundary"
default_model = "boundary-model"
"""
    )
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[hosts.pi]
binary = {json.dumps(str(tools / "pi"))}
agent_dir = {json.dumps(str(henv.pi_agent_dir))}

[hosts.codex]
binary = {json.dumps(str(tools / "codex"))}
codex_home = {json.dumps(str(henv.codex_home))}

[hosts.codex.public]
codex_home = {json.dumps(str(henv.codex_public_home))}
"""
    )
    (repo / "sheba.toml").write_text(
        _CONFIG_V1 + 'default_model = "boundary-model"\n', encoding="utf-8"
    )
    (repo / ".pi").mkdir()
    (repo / ".pi" / "settings.json").write_text(
        json.dumps({"defaultProvider": "native-provider", "defaultModel": "native-model"}),
        encoding="utf-8",
    )
    (henv.codex_home / "config.toml").write_text(
        'model_provider = "native-provider"\nmodel = "native-model"\n', encoding="utf-8"
    )
    return repo


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("host", ["pi", "codex"])
@pytest.mark.parametrize("existing_state", [False, True], ids=["fresh", "existing"])
def test_diagnostics_keep_canaries_and_state_lock_closed(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    configured_repo: Path,
    command: str,
    host: str,
    existing_state: bool,
) -> None:
    henv = boundary_env
    lock = henv.sheba_state_dir / "state.lock"
    if existing_state:
        henv.sheba_state_dir.mkdir(mode=0o700)
        lock.touch(mode=0o600)
        ledger = henv.sheba_state_dir / "v1" / "ledger.json"
        ledger.parent.mkdir(mode=0o700)
        ledger.write_text(json.dumps({"schema_version": 1, "targets": {}}), encoding="utf-8")
        ledger.chmod(0o600)
        manifest = ledger.with_name("shims.json")
        manifest.write_text(json.dumps({"schema_version": 1, "directories": {}}), encoding="utf-8")
        manifest.chmod(0o600)
    if host == "pi":
        (henv.pi_agent_dir / "trust.json").write_text(
            json.dumps({str(configured_repo.resolve()): True}), encoding="utf-8"
        )

    before = _snapshot(henv)
    result = audit_cli(
        command, "--host", host, "--json", cwd=configured_repo, forbidden_paths=(lock,)
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["host"] == host
    assert report["declared"]["model"] == "boundary-model"
    assert report["on_disk"]["config_observe_status"] == "passed"
    _assert_no_write_opens(result)
    _assert_snapshot_preserved(henv, before)
    assert set(henv.root.rglob("state.lock")) == ({lock} if existing_state else set())


@pytest.mark.parametrize("host", ["pi", "codex"])
def test_check_redacts_token_shaped_native_labels(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, configured_repo: Path, host: str
) -> None:
    provider = "-".join(("glpat", "x" * 20))
    model = "_".join(("npm", "x" * 36))
    if host == "pi":
        native = configured_repo / ".pi" / "settings.json"
        config = json.dumps({"defaultProvider": provider, "defaultModel": model})
        (boundary_env.pi_agent_dir / "trust.json").write_text(
            json.dumps({str(configured_repo.resolve()): True}), encoding="utf-8"
        )
    else:
        native = boundary_env.codex_home / "config.toml"
        config = f'model_provider = "{provider}"\nmodel = "{model}"\n'
    native.write_text(config, encoding="utf-8")

    result = audit_cli("check", "--host", host, "--json", cwd=configured_repo)

    assert result.returncode == 0, result.stderr
    on_disk = json.loads(result.stdout)["on_disk"]
    assert on_disk["config_observe_status"] == "passed"
    assert on_disk["provider"] == on_disk["model"] == "<redacted>"
    _assert_no_echo(result, provider, model)


@pytest.mark.parametrize(
    ("host", "filename", "metadata"),
    [
        pytest.param(
            "pi",
            "package.json",
            {"name": "@earendil-works/pi-coding-agent", "bin": {"pi": "./bin/pi"}},
            id="pi-npm",
        ),
        pytest.param(
            "codex",
            "package.json",
            {"name": "@openai/codex", "bin": {"codex": "./bin/codex"}},
            id="codex-npm",
        ),
        pytest.param(
            "codex",
            "codex-package.json",
            {"layoutVersion": 1, "variant": "codex", "entrypoint": "bin/codex"},
            id="codex-standalone",
        ),
    ],
)
@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("json_output", [True, False], ids=["json", "text"])
@pytest.mark.parametrize(
    ("separator", "marker"),
    [
        pytest.param("", "", id="pinned"),
        pytest.param("-rc.", "d4c3b2a1" * 5, id="hex-prerelease"),
        pytest.param("+", "d4c3b2a1" * 5, id="hex-build"),
        pytest.param("-", "-".join(("sk", "fixture", "token123456")), id="token-prerelease"),
    ],
)
def test_diagnostics_redact_host_version_with_dual_audit(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    repo: Path,
    host: str,
    filename: str,
    metadata: dict[str, object],
    command: str,
    json_output: bool,
    separator: str,
    marker: str,
) -> None:
    henv = boundary_env
    pinned = "1.10.0" if host == "pi" else "0.179.0"
    expected_version = "<redacted>" if marker else pinned
    expected_status = "unverified" if host == "pi" and marker else "available"
    expected_blockers = ["unsupported_codex_backend"] if host == "codex" and marker else []
    package = henv.root / "host-package"
    capture = henv.root / "host-invoked.json"
    binary = make_fake_host_binary(package / "bin", host, capture, version_text="fixture 9.9.9")
    henv.env["PATH"] = os.pathsep.join((str(binary.parent), henv.env["PATH"]))
    manifest = package / filename
    manifest.write_text(
        json.dumps(metadata | {"version": f"{pinned}{separator}{marker}"}), encoding="utf-8"
    )

    output_args = ("--json",) if json_output else ()
    result = audit_cli(command, "--host", host, *output_args, cwd=repo)

    if marker:
        _assert_no_echo(result, marker)
    assert result.returncode == 0, result.stderr
    if json_output:
        report = json.loads(result.stdout)
        assert report["readiness"]["host_binary"] == {
            "status": expected_status,
            "version": expected_version,
        }
        assert report["blockers"] == expected_blockers
    else:
        lines = result.stdout.splitlines()
        assert f"Host binary {expected_status} (version {expected_version!r})" in lines
        assert [line for line in lines if line.startswith("Blocker ")] == [
            f"Blocker {blocker}" for blocker in expected_blockers
        ]
    assert not capture.exists()
    _assert_no_write_opens(result)
    assert str(manifest) in {event.resolved_path for event in result.audit_events}
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")
    assert str(manifest) in result.strace_opens


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize(
    ("host", "entrypoint", "package_name", "version"),
    [
        ("pi", "pi", "@earendil-works/pi-coding-agent", "1.10.0"),
        ("codex", "bin/codex.js", "@openai/codex", "0.179.0"),
    ],
    ids=["pi", "codex"],
)
def test_diagnostics_use_package_metadata_without_opening_hardlinked_host(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    repo: Path,
    command: str,
    host: str,
    entrypoint: str,
    package_name: str,
    version: str,
) -> None:
    package = boundary_env.root / "host-package"
    binary = package / entrypoint
    binary.parent.mkdir(parents=True)
    shutil.copyfile("/bin/true", binary)
    binary.chmod(0o555)
    os.link(binary, package / "binary-backup")
    info = binary.stat()
    assert info.st_nlink == 2
    identity = (info.st_dev, info.st_ino)
    (boundary_env.root / "tools" / host).symlink_to(binary)
    manifest = package / "package.json"
    manifest.write_text(
        json.dumps({"name": package_name, "version": version, "bin": {host: f"./{entrypoint}"}}),
        encoding="utf-8",
    )
    assert manifest.stat().st_nlink == 1

    result = audit_cli(command, "--host", host, "--json", cwd=repo)

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["readiness"]["host_binary"] == {"status": "available", "version": version}
    assert report["blockers"] == []
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")
    for layer, events in (
        ("Python audit hook", result.audit_events),
        ("strace", result.strace_events),
    ):
        assert any(event.resolved_path == str(manifest) for event in events), layer
        opens = [
            event
            for event in events
            if str(binary) in (event.path, event.resolved_path) or event.identity == identity
        ]
        assert not opens, f"{layer} opened the host binary: {opens}"


_URL_ENV_KEY_SEGMENT = "a1b2c3d4" * 5
_URL_ENV_KEY = f"https://example.invalid/{_URL_ENV_KEY_SEGMENT}"


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("json_output", [True, False], ids=["json", "text"])
@pytest.mark.parametrize(
    ("env_var", "present"),
    [
        pytest.param("_".join(("SK", "SYNTHETIC", "NATIVE", "FIXTURE")), False, id="token-prefix"),
        pytest.param(_URL_ENV_KEY, False, id="url-unset"),
        pytest.param(_URL_ENV_KEY, True, id="url-present"),
    ],
)
def test_diagnostics_redact_codex_native_env_key_without_opening_credentials(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    repo: Path,
    command: str,
    json_output: bool,
    env_var: str,
    present: bool,
) -> None:
    henv = boundary_env
    env_value = "synthetic-ok"
    if present:
        henv.env[env_var] = env_value
    native = henv.codex_home / "config.toml"
    native.write_text(
        'model_provider = "custom"\n[model_providers.custom]\nname = "Custom"\n'
        f'base_url = "https://api.example.invalid"\nenv_key = "{env_var}"\n',
        encoding="utf-8",
    )
    make_fake_host_binary(henv.root / "tools", "codex", version_text=_HOST_VERSIONS["codex"])
    before = _snapshot(henv)

    output_args = ("--json",) if json_output else ()
    result = audit_cli(command, "--host", "codex", *output_args, cwd=repo)

    assert result.returncode == 0, result.stderr
    blocker = "missing_env_var:<redacted>"
    if json_output:
        report = json.loads(result.stdout)
        assert report["readiness"]["env_vars"] == [{"name": "<redacted>", "present": present}]
        assert report["blockers"] == ([] if present else [blocker])
    else:
        lines = result.stdout.splitlines()
        status = "present" if present else "missing"
        assert f"Environment variable <redacted> is {status}." in lines
        assert (f"Blocker {blocker}" in lines) is (not present)
    _assert_no_echo(result, env_var, _URL_ENV_KEY_SEGMENT, env_value)
    _assert_no_write_opens(result)
    _assert_snapshot_preserved(henv, before)
    assert str(native) in {event.resolved_path for event in result.audit_events}
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")
    assert str(native) in result.strace_opens


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("json_output", [True, False], ids=["json", "text"])
def test_codex_diagnostics_keep_credentials_closed_when_reporting_env_headers(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    repo: Path,
    command: str,
    json_output: bool,
) -> None:
    henv = boundary_env
    env_value = "synthetic-public-header"
    literal_value = "synthetic-literal-header"
    del henv.env["CODEX_HOME"]
    henv.env["PUBLIC_HEADER"] = env_value
    henv.write_host_toml(
        _CONFIG_V1 + f"\n[hosts.codex]\ncodex_home = {json.dumps(str(henv.codex_home))}\n"
    )
    native = henv.codex_home / "config.toml"
    native.write_text(
        f"""model_provider = "pub"
[model_providers.pub]
name = "Public"
base_url = "https://public.example.invalid/v1"
env_key = "CODEX_HOME"

[model_providers.pub.env_http_headers]
X-P25-Demo = "PUBLIC_HEADER"
X-Codex-Home = "CODEX_HOME"
X-Shim-Depth = "SHEBA_SHIM_DEPTH"

[model_providers.pub.http_headers]
X-Literal = "{literal_value}"
""",
        encoding="utf-8",
    )
    make_fake_host_binary(henv.root / "tools", "codex", version_text=_HOST_VERSIONS["codex"])
    before = _snapshot(henv)

    output_args = ("--json",) if json_output else ()
    result = audit_cli(command, "--host", "codex", *output_args, cwd=repo)

    assert result.returncode == 0, result.stderr
    names = ("CODEX_HOME", "PUBLIC_HEADER", "SHEBA_SHIM_DEPTH")
    if json_output:
        report = json.loads(result.stdout)
        assert {
            item["name"]: item["present"] for item in report["readiness"]["env_vars"]
        } == dict.fromkeys(names, True)
        assert report["blockers"] == []
    else:
        lines = result.stdout.splitlines()
        for name in names:
            assert f"Environment variable {name} is present." in lines
        assert not any(line.startswith("Blocker ") for line in lines)
    _assert_no_echo(result, env_value, literal_value)
    _assert_no_write_opens(result)
    _assert_snapshot_preserved(henv, before)
    assert all(Path(path).name != "auth.json" for path in result.audit_opens + result.strace_opens)
    assert str(native) in {event.resolved_path for event in result.audit_events}
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")
    assert str(native) in result.strace_opens


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("layer", ["root", "v2-profile"])
@pytest.mark.parametrize(
    "setting", ["model_catalog_json", "model_instructions_file", "experimental_compact_prompt_file"]
)
@pytest.mark.parametrize("target_kind", ["protected", "denied-instance"])
def test_codex_diagnostics_keep_private_startup_references_closed(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    canaries: CanaryFiles,
    configured_repo: Path,
    command: str,
    layer: str,
    setting: str,
    target_kind: str,
) -> None:
    henv = boundary_env
    target = canaries.codex_auth
    forbidden_paths = (target,)
    if target_kind == "denied-instance":
        private = henv.root / "private-codex"
        private.mkdir(mode=0o700)
        target = private / "startup-data"
        target.write_text("Synthetic private startup data.\n", encoding="utf-8")
        target.chmod(0o600)
        with (henv.sheba_config_dir / "host.toml").open("a", encoding="utf-8") as stream:
            stream.write(
                "\n[hosts.codex.instances.private]\n"
                f"root_dir = {json.dumps(str(private))}\n"
                'visibility = "granted-projects"\n'
            )
        forbidden_paths = (private, target)

    native = henv.codex_home / "config.toml"
    base = 'model = "boundary-v1"\nmodel_providers.boundary.name = "Boundary"\n'
    reference = f"{setting} = {json.dumps(str(target))}\n"
    expected_reads = {str(native)}
    if layer == "root":
        base += reference
    else:
        with (henv.sheba_global_dir / "config.toml").open("a", encoding="utf-8") as stream:
            stream.write('\n[models.boundary-model.native.codex]\nnative_profile = "active"\n')
        profile = henv.codex_home / "active.config.toml"
        profile.write_text(reference, encoding="utf-8")
        expected_reads.add(str(profile))
    native.write_text(base, encoding="utf-8")
    before = _snapshot(henv)

    result = audit_cli(
        command,
        "--host",
        "codex",
        "--model",
        "boundary-model",
        "--json",
        cwd=configured_repo,
        forbidden_paths=forbidden_paths,
    )

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["on_disk"]["config_observe_status"] == "passed"
    assert report["blockers"] == ["native_config_unverified"]
    _assert_no_echo(result, str(target))
    _assert_no_write_opens(result)
    _assert_snapshot_preserved(henv, before)
    assert expected_reads <= {event.resolved_path for event in result.audit_events}
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")
    assert expected_reads <= set(result.strace_opens)


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize(
    ("setting", "reference_kind"),
    [
        *(
            pytest.param(setting, kind, id=f"{setting}-{kind}")
            for setting in (
                "model_catalog_json",
                "model_instructions_file",
                "experimental_compact_prompt_file",
            )
            for kind in ("absolute", "parent-relative")
        ),
        pytest.param("experimental_compact_prompt_file", "denied", id="denied-compact-prompt"),
    ],
)
def test_trusted_codex_project_keeps_rejected_startup_files_closed(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    repo: Path,
    command: str,
    setting: str,
    reference_kind: str,
) -> None:
    henv = boundary_env
    make_fake_host_binary(henv.root / "tools", "codex", version_text=_HOST_VERSIONS["codex"])
    native = henv.codex_home / "config.toml"
    native.write_text(
        f'model = "home-model"\n[projects.{json.dumps(str(repo))}]\ntrust_level = "trusted"\n',
        encoding="utf-8",
    )
    closed_root = repo.parent / "unrelated-sibling"
    if reference_kind == "denied":
        # This root lies inside the trusted worktree so the visibility check must reject it.
        closed_root = repo / "private-codex"
        henv.write_host_toml(
            _CONFIG_V1
            + "\n[hosts.codex.instances.private]\n"
            + f"root_dir = {json.dumps(str(closed_root))}\n"
            + 'visibility = "granted-projects"\n'
        )
    closed_root.mkdir(mode=0o700)
    target = closed_root / "startup-data"
    target.write_text("Synthetic unrelated startup data.\n", encoding="utf-8")
    target.chmod(0o600)
    project = repo / ".codex" / "config.toml"
    project.parent.mkdir(mode=0o700)
    reference = (
        str(target) if reference_kind == "absolute" else os.path.relpath(target, project.parent)
    )
    project.write_text(
        f'model = "project-model"\n{setting} = {json.dumps(reference)}\n', encoding="utf-8"
    )
    before = _snapshot(henv)

    result = audit_cli(
        command, "--host", "codex", "--json", cwd=repo, forbidden_paths=(closed_root, target)
    )

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["readiness"]["native_trust"]["verdict"] == "trusted"
    assert report["on_disk"]["model"] == "project-model"
    assert report["on_disk"]["config_observe_status"] == "passed"
    assert report["blockers"] == ["native_config_unverified"]
    _assert_no_echo(result, str(target), reference)
    _assert_no_write_opens(result)
    _assert_snapshot_preserved(henv, before)
    expected_reads = {str(native), str(project)}
    assert expected_reads <= {event.resolved_path for event in result.audit_events}
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")
    assert expected_reads <= set(result.strace_opens)


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize(
    "setting", ["model_instructions_file", "model_catalog_json", "experimental_compact_prompt_file"]
)
def test_codex_diagnostics_keep_startup_file_closed_in_writable_home(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, repo: Path, command: str, setting: str
) -> None:
    henv = boundary_env
    make_fake_host_binary(henv.root / "tools", "codex", version_text=_HOST_VERSIONS["codex"])
    native = henv.codex_home / "config.toml"
    native.write_text(f'model = "gpt-5.4"\n{setting} = "startup-data"\n', encoding="utf-8")
    target = henv.codex_home / "startup-data"
    target.write_text("Synthetic startup data.\n", encoding="utf-8")
    target.chmod(0o644)
    henv.codex_home.chmod(0o777)
    before = _snapshot(henv)

    result = audit_cli(command, "--host", "codex", "--json", cwd=repo)

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["on_disk"]["config_observe_status"] == "passed"
    assert report["blockers"] == ["native_config_unverified"]
    _assert_no_readable_opens_under(result, target)
    _assert_no_write_opens(result)
    _assert_snapshot_preserved(henv, before)
    assert str(native) in {event.resolved_path for event in result.audit_events}
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")
    assert str(native) in result.strace_opens


@pytest.mark.parametrize("present", [False, True], ids=["unset", "present"])
def test_check_pi_native_env_key_keeps_auth_json_closed(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, repo: Path, present: bool
) -> None:
    henv = boundary_env
    env_var = "PI_FIXTURE_API_KEY"
    settings = henv.pi_agent_dir / "settings.json"
    settings.write_text('{"defaultProvider":"openai","defaultModel":"gpt-4o"}', encoding="utf-8")
    registry = henv.pi_agent_dir / "models.json"
    registry.write_text(
        '{"providers":{"openai":{"apiKey":"$PI_FIXTURE_API_KEY"}}}', encoding="utf-8"
    )
    _install_pinned_pi(henv)
    if present:
        henv.env[env_var] = "synthetic-pi-key"
    before = _snapshot(henv)

    result = audit_cli("check", "--host", "pi", "--json", cwd=repo)

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["declared"] is None
    assert report["readiness"]["env_vars"] == [{"name": env_var, "present": present}]
    assert report["blockers"] == ([] if present else [f"missing_env_var:{env_var}"])
    _assert_no_echo(result, "synthetic-pi-key")
    _assert_no_write_opens(result)
    _assert_snapshot_preserved(henv, before)
    assert all(Path(path).name != "auth.json" for path in result.audit_opens + result.strace_opens)
    expected_reads = {str(settings), str(registry)}
    assert expected_reads <= {event.resolved_path for event in result.audit_events}
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")
    assert expected_reads <= set(result.strace_opens)


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize(
    ("provider", "settings_content"),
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
def test_pi_diagnostics_keep_auth_json_closed_during_native_fallback(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    repo: Path,
    command: str,
    provider: str,
    settings_content: str,
) -> None:
    henv = boundary_env
    settings = henv.pi_agent_dir / "settings.json"
    settings.write_text(settings_content, encoding="utf-8")
    route: dict[str, object] = {
        "apiKey": "$AUDIT_KEY",
        "headers": {"X-Audit": "$AUDIT_HEADER"},
    }
    if provider == "custom":
        route.update(
            api="openai-completions",
            baseUrl=f"{_BOUNDARY_ORIGIN}/v1",
            models=[{"id": "fixture-model"}],
        )
    registry = henv.pi_agent_dir / "models.json"
    registry.write_text(json.dumps({"providers": {provider: route}}), encoding="utf-8")
    henv.env["AUDIT_KEY"] = "synthetic-pi-key"
    _install_pinned_pi(henv)
    before = _snapshot(henv)

    result = audit_cli(command, "--host", "pi", "--json", cwd=repo)

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["declared"] is None
    assert report["readiness"]["env_vars"] == [
        {"name": "AUDIT_KEY", "present": True},
        {"name": "AUDIT_HEADER", "present": False},
    ]
    assert report["readiness"]["candidate_env_vars"] == report["readiness"]["env_vars"]
    assert report["blockers"] == []
    _assert_no_echo(result, "synthetic-pi-key")
    _assert_no_write_opens(result)
    _assert_snapshot_preserved(henv, before)
    assert all(Path(path).name != "auth.json" for path in result.audit_opens + result.strace_opens)
    expected_reads = {str(settings), str(registry)}
    assert expected_reads <= {event.resolved_path for event in result.audit_events}
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")
    assert expected_reads <= set(result.strace_opens)


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize(
    ("stored", "declare_binding", "missing"),
    [
        pytest.param(False, False, (), id="no-store"),
        pytest.param(True, False, ("ALPHA_HEADER",), id="opaque-store"),
        pytest.param(False, True, (), id="binding-no-store"),
        pytest.param(True, True, ("ALPHA_BINDING", "ALPHA_HEADER"), id="binding-opaque-store"),
    ],
)
def test_pi_fallback_headers_keep_auth_json_closed(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    canaries: CanaryFiles,
    repo: Path,
    command: str,
    stored: bool,
    declare_binding: bool,
    missing: tuple[str, ...],
) -> None:
    henv = boundary_env
    registry = henv.pi_agent_dir / "models.json"
    expected_reads = {str(registry)}
    if declare_binding:
        henv.write_host_toml(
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
        settings = henv.pi_agent_dir / "settings.json"
        settings.write_text(
            '{"defaultProvider":"alpha","defaultModel":"alpha-model"}', encoding="utf-8"
        )
        expected_reads.add(str(settings))
    providers = {
        provider: {
            "api": "openai-completions",
            "baseUrl": f"https://{provider}.example.invalid/v1",
            "models": [{"id": f"{provider}-model"}],
            "headers": {"X-Fixture": f"${provider.upper()}_HEADER"},
        }
        for provider in ("alpha", "beta")
    }
    providers["beta"]["apiKey"] = "synthetic-beta-key"
    registry.write_text(json.dumps({"providers": providers}), encoding="utf-8")
    if stored:
        canaries.pi_auth.write_text(
            json.dumps({"alpha": {"type": "api_key", "key": CANARY_AUTH_TOKEN}}),
            encoding="utf-8",
        )
    else:
        canaries.pi_auth.unlink()
    henv.env["BETA_HEADER"] = "synthetic-beta-header"
    _install_pinned_pi(henv)
    before = _snapshot(henv)

    result = audit_cli(command, "--host", "pi", "--json", cwd=repo)

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert {
        item["name"]: item["present"] for item in report["readiness"]["env_vars"]
    } == dict.fromkeys(missing, False) | {"BETA_HEADER": True}
    assert report["blockers"] == [f"missing_env_var:{name}" for name in missing if declare_binding]
    if stored and not declare_binding:
        assert {"name": "ALPHA_HEADER", "present": False} in report["readiness"][
            "candidate_env_vars"
        ]
    _assert_no_echo(result, "synthetic-beta-key", "synthetic-beta-header")
    _assert_no_write_opens(result)
    _assert_snapshot_preserved(henv, before)
    assert all(Path(path).name != "auth.json" for path in result.audit_opens + result.strace_opens)
    assert expected_reads <= {event.resolved_path for event in result.audit_events}
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")
    assert expected_reads <= set(result.strace_opens)


@pytest.mark.parametrize("command", ["check", "doctor"])
def test_pi_vertex_fallback_keeps_adc_and_auth_json_closed(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    canaries: CanaryFiles,
    repo: Path,
    command: str,
) -> None:
    henv = boundary_env
    canaries.pi_auth.unlink()
    adc = henv.home / "adc.json"
    henv.env.update(
        GOOGLE_APPLICATION_CREDENTIALS=str(adc),
        GOOGLE_CLOUD_PROJECT="fixture-project",
        GOOGLE_CLOUD_LOCATION="us-central1",
        BETA_HEADER="synthetic-beta-header",
    )
    providers = {
        "google-vertex": {"headers": {"X-Fixture": "$VERTEX_HEADER"}},
        "beta": {
            "api": "openai-completions",
            "baseUrl": f"{_BOUNDARY_ORIGIN}/v1",
            "models": [{"id": "beta-model"}],
            "apiKey": "synthetic-beta-key",
            "headers": {"X-Fixture": "$BETA_HEADER"},
        },
    }
    registry = henv.pi_agent_dir / "models.json"
    registry.write_text(json.dumps({"providers": providers}), encoding="utf-8")
    _install_pinned_pi(henv)

    for adc_exists in (False, True):
        env_vars = {"BETA_HEADER": True}
        blockers = []
        if adc_exists:
            adc.touch(mode=0o600)
            env_vars["VERTEX_HEADER"] = False
        result = audit_cli(command, "--host", "pi", "--json", cwd=repo, forbidden_paths=(adc,))

        assert result.returncode == 0, result.stderr
        report = json.loads(result.stdout)
        assert {
            entry["name"]: entry["present"] for entry in report["readiness"]["env_vars"]
        } == env_vars
        assert report["blockers"] == blockers
        _assert_no_write_opens(result)
        assert str(registry) in {event.resolved_path for event in result.audit_events}
        if not result.strace_available:
            pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")
        assert str(registry) in result.strace_opens


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("api_key", [" ", "\ufeff"], ids=["space", "bom"])
def test_pi_diagnostics_keep_auth_json_closed_with_literal_whitespace_keys(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, repo: Path, command: str, api_key: str
) -> None:
    henv = boundary_env
    settings = henv.pi_agent_dir / "settings.json"
    registry = henv.pi_agent_dir / "models.json"
    settings.write_text("", encoding="utf-8")
    route = {
        "apiKey": api_key,
        "api": "openai-completions",
        "baseUrl": f"{_BOUNDARY_ORIGIN}/v1",
        "models": [{"id": "fixture-model"}],
        "headers": {"X-Active": "$ACTIVE_HEADER"},
    }
    registry.write_text(json.dumps({"providers": {"custom": route}}), encoding="utf-8")
    _install_pinned_pi(henv)
    before = _snapshot(henv)

    result = audit_cli(command, "--host", "pi", "--json", cwd=repo)

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["readiness"]["env_vars"] == [{"name": "ACTIVE_HEADER", "present": False}]
    assert report["readiness"]["candidate_env_vars"] == report["readiness"]["env_vars"]
    assert report["blockers"] == []
    _assert_no_write_opens(result)
    _assert_snapshot_preserved(henv, before)
    expected_reads = {str(settings), str(registry)}
    assert expected_reads <= {event.resolved_path for event in result.audit_events}
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")
    assert expected_reads <= set(result.strace_opens)


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("host", ["pi", "codex"])
def test_diagnostics_keep_private_ambient_instance_closed(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, repo: Path, command: str, host: str
) -> None:
    henv = boundary_env
    provider = "ambient-private-provider"
    model = "ambient-private-model"
    machine = _CONFIG_V1
    binary_paths: tuple[Path, ...] = ()
    if host == "pi":
        root = Path(henv.env["PI_CODING_AGENT_DIR"])
        binary = make_fake_host_binary(root, "pi", version_text="pi 1.10.0")
        package = root / "package.json"
        package.write_text(
            json.dumps(
                {
                    "name": "@earendil-works/pi-coding-agent",
                    "bin": {"pi": "./pi"},
                    "version": "1.10.0",
                }
            ),
            encoding="utf-8",
        )
        binary_paths = (binary, package)
        machine += f"\n[hosts.pi]\nbinary = {json.dumps(str(binary))}\n"
        native = root / "settings.json"
        config = json.dumps({"defaultProvider": provider, "defaultModel": model})
    else:
        root = Path(henv.env["CODEX_HOME"])
        native = root / "config.toml"
        config = f'model_provider = "{provider}"\nmodel = "{model}"\n'
    native.write_text(config, encoding="utf-8")
    henv.write_host_toml(
        machine
        + f"\n[hosts.{host}.instances.private]\n"
        + f"root_dir = {json.dumps(str(root))}\n"
        + 'visibility = "granted-projects"\n'
    )
    before = _snapshot(henv)

    result = audit_cli(
        command, "--host", host, "--json", cwd=repo, forbidden_paths=(root, native, *binary_paths)
    )

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert "private_instance_denied" in report["blockers"]
    if host == "pi":
        assert report["readiness"]["host_binary"] == {"status": "unverified", "version": None}
    on_disk = report["on_disk"]
    assert on_disk["config_observe_status"] == "unverified"
    assert on_disk["provider"] is None
    assert on_disk["model"] is None
    for layer, events in (
        ("Python audit hook", result.audit_events),
        ("strace", result.strace_events),
    ):
        for event in events:
            path = Path(event.resolved_path or event.path)
            assert not path.is_relative_to(root), f"{layer} opened {path} under private root"
    _assert_no_echo(result, provider, model)
    _assert_no_write_opens(result)
    _assert_snapshot_preserved(henv, before)
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")


def _run_wheel_setup(*argv: str) -> None:
    uv = shutil.which("uv")
    assert uv is not None, "uv is required to build and install the test wheel"
    result = subprocess.run(
        [uv, *argv],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr


def _install_wheel(
    wheel: Path, python: str | Path, *options: str, compile_bytecode: bool = False
) -> None:
    _run_wheel_setup(
        "pip",
        "install",
        "--offline",
        "--no-build",
        "--no-deps",
        "--compile-bytecode" if compile_bytecode else "--no-compile",
        "--link-mode",
        "copy",
        "--python",
        str(python),
        *options,
        str(wheel),
    )


@pytest.fixture
def sheba_wheel(tmp_path: Path) -> Path:
    wheel_dir = tmp_path / "dist"
    _run_wheel_setup("build", "--wheel", "--offline", "--out-dir", str(wheel_dir))
    (wheel,) = wheel_dir.glob("sheba-*.whl")
    return wheel


@pytest.fixture
def wheel_venv(boundary_env: HermeticEnv, sheba_wheel: Path) -> Path:
    install_root = boundary_env.root / "cold-install"
    python = install_root / "bin" / "python"
    _run_wheel_setup("venv", "--offline", "--python", sys.executable, str(install_root))
    (site_packages,) = install_root.glob("lib/python*/site-packages")
    if not (site_packages / "_virtualenv.pth").is_file():
        (site_packages / "_sheba_startup_probe.py").write_text("LOADED = True\n", encoding="utf-8")
        (site_packages / "_sheba_startup_probe.pth").write_text(
            "import _sheba_startup_probe\n", encoding="utf-8"
        )
    assert list(site_packages.glob("_*.pth"))
    _install_wheel(sheba_wheel, python)
    for directory in (install_root, site_packages, site_packages / "sheba"):
        assert directory.stat().st_mode & stat.S_IWUSR and os.access(directory, os.W_OK)
    for cache in list(install_root.rglob("__pycache__")):
        shutil.rmtree(cache)
    assert not list(install_root.rglob("*.pyc"))
    return install_root


def test_installed_console_reuses_precompiled_bytecode(
    boundary_env: HermeticEnv, repo: Path, sheba_wheel: Path
) -> None:
    install_root = boundary_env.root / "compiled-install"
    _run_wheel_setup("venv", "--offline", "--python", sys.executable, str(install_root))
    _install_wheel(sheba_wheel, install_root / "bin" / "python", compile_bytecode=True)
    (site_packages,) = install_root.glob("lib/python*/site-packages")
    cli_source = site_packages / "sheba" / "cli.py"
    (bytecode,) = cli_source.parent.glob("__pycache__/cli.*.pyc")

    probe_dir = boundary_env.root / "compile-probe"
    probe_dir.mkdir()
    marker = "compiled installed sheba.cli"
    (probe_dir / "sitecustomize.py").write_text(
        "import sys\n"
        "def audit(event, args):\n"
        f"    if event == 'compile' and args[1] == {str(cli_source)!r}:\n"
        f"        print({marker!r}, file=sys.stderr)\n"
        "sys.addaudithook(audit)\n",
        encoding="utf-8",
    )
    env = boundary_env.env | {"PYTHONPATH": str(probe_dir)}
    del env["PYTHONDONTWRITEBYTECODE"]

    for expect_compile in (False, True):
        if expect_compile:
            # Verify that the same launch compiles cli.py when its cache is missing.
            bytecode.unlink()
        before_install = _snapshot_tree(install_root)
        result = subprocess.run(
            [str(install_root / "bin" / "sheba"), "check", "--json"],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout)["schema_version"] == 1
        assert (marker in result.stderr.splitlines()) is expect_compile, result.stderr
        assert _snapshot_tree(install_root) == before_install


def test_installed_diagnostics_are_read_only_with_cold_python_cache(
    boundary_env: HermeticEnv,
    canaries: CanaryFiles,
    configured_repo: Path,
    wheel_venv: Path,
) -> None:
    henv = boundary_env
    install_root = wheel_venv
    python = install_root / "bin" / "python"
    (site_packages,) = install_root.glob("lib/python*/site-packages")
    assert not list(henv.root.rglob("*.pyc"))
    decoy_package = configured_repo / "sheba"
    decoy_package.mkdir()
    imported = configured_repo / "decoy-imported"
    (decoy_package / "__init__.py").write_text(
        "from pathlib import Path\n"
        f"Path({str(imported)!r}).touch()\n"
        'raise RuntimeError("worktree package was imported")\n',
        encoding="utf-8",
    )
    console = install_root / "bin" / "sheba"
    alias = henv.root / "inspect"
    alias.symlink_to(console)
    cache_prefix = henv.root / "cache"
    assert not cache_prefix.exists()
    env = henv.env.copy()
    env.pop("PYTHONDONTWRITEBYTECODE", None)
    env.pop("PYTHONPYCACHEPREFIX", None)
    cache_env = env | {"PYTHONPYCACHEPREFIX": str(cache_prefix)}
    before = _snapshot_tree(henv.root, exclude=install_root)
    before_install = _snapshot_tree(install_root)

    for argv, cwd, invocation_env in (
        ([str(console), "check"], configured_repo, env),
        ([str(console), "check"], configured_repo, cache_env),
        ([str(console), "doctor"], configured_repo, cache_env),
        ([str(alias), "check"], configured_repo, env),
        ([str(python), "-m", "sheba", "check", "--cwd", str(configured_repo)], henv.root, env),
        ([str(python), "-m", "sheba", "doctor", "--cwd", str(configured_repo)], henv.root, env),
    ):
        result = subprocess.run(
            [*argv, "--host", "pi", "--json"],
            cwd=cwd,
            env=invocation_env,
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        assert not imported.exists(), result.stderr
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout)["declared"]["model"] == "boundary-model"
        _assert_no_echo(result, *canaries.all_tokens)
        assert not cache_prefix.exists(), argv
        assert not list(install_root.rglob("*.pyc")), argv
        assert not (site_packages / "sheba" / "__pycache__").exists()
        assert _snapshot_tree(install_root) == before_install
        assert _snapshot_tree(henv.root, exclude=install_root) == before
        assert not list(henv.root.rglob("state.lock"))

    unrelated_script = henv.root / "other" / "sheba"
    unrelated_script.parent.mkdir()
    unrelated_script.write_text('print(__import__("sys").dont_write_bytecode)\n', encoding="utf-8")
    for argv in (
        (str(unrelated_script),),
        ("-c", "import sys; print(sys.dont_write_bytecode)", "-m", "sheba"),
    ):
        unrelated = subprocess.run(
            [str(python), *argv],
            cwd=henv.root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        assert unrelated.returncode == 0, unrelated.stderr
        assert unrelated.stdout == "False\n"


@pytest.mark.parametrize(
    ("argv", "expect_report"),
    [
        pytest.param(("-msheba.cli", "doctor"), False, id="attached-module"),
        pytest.param(
            ("-uW", "ignore", "-m", "sheba", "check", "--json"), True, id="bundled-warning"
        ),
    ],
)
def test_installed_module_bundled_flags_keep_cold_cache(
    boundary_env: HermeticEnv,
    repo: Path,
    wheel_venv: Path,
    argv: tuple[str, ...],
    expect_report: bool,
) -> None:
    env = boundary_env.env.copy()
    del env["PYTHONDONTWRITEBYTECODE"]
    assert not list(boundary_env.root.rglob("*.pyc"))

    result = subprocess.run(
        [str(wheel_venv / "bin" / "python"), *argv],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )

    assert result.returncode == 0, result.stderr
    if expect_report:
        assert json.loads(result.stdout)["schema_version"] == 1
    assert not list(boundary_env.root.rglob("*.pyc"))


@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
@pytest.mark.parametrize(
    "flags", [pytest.param(("-B",), id="minus-B"), pytest.param((), id="plain")]
)
def test_installed_module_diagnostics_respect_cold_cache_boundary(
    boundary_env: HermeticEnv,
    configured_repo: Path,
    wheel_venv: Path,
    diagnostic: str,
    flags: tuple[str, ...],
) -> None:
    cache_prefix = boundary_env.root / "cache"
    assert not cache_prefix.exists()
    env = boundary_env.env | {"PYTHONPYCACHEPREFIX": str(cache_prefix)}
    env.pop("PYTHONDONTWRITEBYTECODE", None)
    # PYTHONWARNINGS imports warnings during startup, before wheel hooks run.
    env.pop("PYTHONWARNINGS", None)

    result = subprocess.run(
        [str(wheel_venv / "bin" / "python"), *flags, "-m", "sheba", diagnostic, "--json"],
        cwd=configured_repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["declared"]["model"] == "boundary-model"
    assert not list(wheel_venv.rglob("*.pyc"))
    if flags:
        assert not cache_prefix.exists()
    else:
        # CPython imports its encodings package before processing site .pth files.
        encodings_dir = Path(encodings.__file__).parent
        bootstrap_cache = cache_prefix / encodings_dir.relative_to(encodings_dir.anchor)
        assert not [path for path in cache_prefix.rglob("*.pyc") if path.parent != bootstrap_cache]


@pytest.mark.parametrize("layout", ["user-site", "pythonpath"])
def test_prefix_wheel_diagnostics_keep_cold_cache(
    boundary_env: HermeticEnv, repo: Path, sheba_wheel: Path, layout: str
) -> None:
    venv = boundary_env.root / "cold-venv"
    python = venv / "bin" / "python"
    prefix = boundary_env.root / "wheel-prefix"
    venv_options = ("--system-site-packages",) if layout == "user-site" else ()
    _run_wheel_setup("venv", "--offline", "--python", sys.executable, *venv_options, str(venv))
    _install_wheel(sheba_wheel, python, "--prefix", str(prefix))
    (site_packages,) = prefix.glob("lib/python*/site-packages")
    assert (site_packages / "sheba" / "cli.py").is_file()

    env = boundary_env.env.copy()
    del env["PYTHONDONTWRITEBYTECODE"]
    if layout == "user-site":
        del env["PYTHONNOUSERSITE"]
        env["PYTHONUSERBASE"] = str(prefix)
    else:
        env["PYTHONPATH"] = str(site_packages)
    assert not list(boundary_env.root.rglob("*.pyc"))

    for argv in ((str(prefix / "bin" / "sheba"),), (str(python), "-B", "-m", "sheba")):
        result = subprocess.run(
            [*argv, "doctor", "--json"],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout)["schema_version"] == 1
        assert not list(boundary_env.root.rglob("*.pyc")), argv


@pytest.mark.parametrize("use_userbase", [True, False], ids=["userbase", "no-userbase"])
@pytest.mark.parametrize("symlinked_bin", [False, True], ids=["direct-bin", "symlinked-bin"])
def test_prefix_wheel_console_takes_precedence_over_venv_installation(
    boundary_env: HermeticEnv,
    repo: Path,
    sheba_wheel: Path,
    use_userbase: bool,
    symlinked_bin: bool,
) -> None:
    venv = boundary_env.root / "venv"
    python = venv / "bin" / "python"
    prefix = boundary_env.root / "wheel-prefix"
    _run_wheel_setup(
        "venv", "--offline", "--system-site-packages", "--python", sys.executable, str(venv)
    )
    (venv_site,) = venv.glob("lib/python*/site-packages")
    sentinel = venv_site / "sheba"
    sentinel.mkdir()
    (sentinel / "__init__.py").touch()
    (sentinel / "cli.py").write_text("def main():\n    return 99\n", encoding="utf-8")
    if symlinked_bin:
        shared = boundary_env.root / "shared"
        shared.mkdir()
        prefix.mkdir()
        (prefix / "bin").symlink_to(shared, target_is_directory=True)
    _install_wheel(sheba_wheel, python, "--prefix", str(prefix))
    (prefix_site,) = prefix.glob("lib/python*/site-packages")
    assert (prefix_site / "sheba" / "cli.py").is_file()
    console = prefix / "bin" / "sheba"
    if symlinked_bin:
        assert console.resolve() == shared / "sheba"

    env = boundary_env.env.copy()
    del env["PYTHONNOUSERSITE"]
    if use_userbase:
        env["PYTHONUSERBASE"] = str(prefix)

    # Verify the default import selects the sentinel even when the prefix is on sys.path.
    probe = subprocess.run(
        [
            str(python),
            "-B",
            "-P",
            "-c",
            "import json, sys; from sheba.cli import main; "
            "print(json.dumps(sys.path)); raise SystemExit(main())",
        ],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert probe.returncode == 99, probe.stderr
    paths = json.loads(probe.stdout)
    if use_userbase:
        assert paths.index(str(venv_site)) < paths.index(str(prefix_site))
    else:
        assert str(prefix_site) not in paths

    result = subprocess.run(
        [str(console), "check", "--host", "pi", "--json"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["schema_version"] == 1
    assert report["host"] == "pi"


@pytest.mark.skipif(os.name != "posix", reason="requires a POSIX shell")
def test_prefix_wheel_preserves_symlinked_console_in_shims_and_next_actions(
    boundary_env: HermeticEnv, repo: Path, sheba_wheel: Path
) -> None:
    henv = boundary_env
    venv = henv.root / "venv"
    python = venv / "bin" / "python"
    _run_wheel_setup("venv", "--offline", "--python", sys.executable, str(venv))
    (site_packages,) = venv.glob("lib/python*/site-packages")
    sentinel = site_packages / "sheba"
    sentinel.mkdir()
    (sentinel / "__init__.py").touch()
    (sentinel / "cli.py").write_text("def main():\n    return 99\n", encoding="utf-8")

    prefix = henv.root / "wheel-prefix"
    bindir = prefix / "bin"
    shared = henv.root / "shared"
    prefix.mkdir()
    shared.mkdir()
    bindir.symlink_to(shared, target_is_directory=True)
    _install_wheel(sheba_wheel, python, "--prefix", str(prefix))
    console = bindir / "sheba"

    def invoke(*argv: str | Path, first_on_path: Path = shared) -> subprocess.CompletedProcess[str]:
        env = henv.env | {"PATH": os.pathsep.join((str(first_on_path), henv.env["PATH"]))}
        return subprocess.run(
            argv, cwd=repo, env=env, capture_output=True, text=True, check=False, timeout=20
        )

    check_args = ("check", "--host", "pi", "--cwd", repo, "--json")
    older = invoke("sheba", *check_args)
    assert older.returncode == 99, older.stdout + older.stderr

    out = henv.root / "exported"
    exported = invoke(console, "export-bin", "--bin-dir", out, "--json")
    assert exported.returncode == 0, exported.stderr
    shim = out / "sheba-pi"
    assert shlex.split(shim.read_text(encoding="utf-8").splitlines()[-1])[:3] == [
        "exec",
        str(console),
        "_launch",
    ]
    manifest = json.loads((henv.sheba_state_dir / "v1" / "shims.json").read_bytes())
    assert manifest["directories"][str(out)]["sheba-pi"]["sheba_bin"] == str(console)

    for first_on_path, expected in ((shared, str(console)), (bindir, "sheba")):
        checked = invoke(console, *check_args, first_on_path=first_on_path)
        assert checked.returncode == 0, checked.stderr
        _, command, _ = json.loads(checked.stdout)["next_action"].split("`")
        assert shlex.split(command)[0] == expected

    _install_pinned_pi(henv, extra_stdout="prefix wheel handoff\n")
    launched = invoke(shim)
    assert launched.returncode == 0, launched.stderr
    assert launched.stdout == "prefix wheel handoff\n"


def test_user_site_wheel_preserves_bytecode_for_unrelated_scripts(
    boundary_env: HermeticEnv, repo: Path, sheba_wheel: Path
) -> None:
    root = boundary_env.root
    venv = root / "user-site-venv"
    python = venv / "bin" / "python"
    prefix = root / "wheel-prefix"
    _run_wheel_setup(
        "venv", "--offline", "--system-site-packages", "--python", sys.executable, str(venv)
    )
    _install_wheel(sheba_wheel, python, "--prefix", str(prefix))
    (site_packages,) = prefix.glob("lib/python*/site-packages")
    assert (site_packages / "00_sheba_no_bytecode.pth").is_file()

    env = boundary_env.env | {"PYTHONUSERBASE": str(prefix)}
    del env["PYTHONNOUSERSITE"]
    del env["PYTHONDONTWRITEBYTECODE"]
    helper = python.with_name("wheel_fixture_helper.py")
    helper.write_text("VALUE = 42\n", encoding="utf-8")

    scripts = [python.with_name(name) for name in ("sheba", "unrelated-program")]
    for script in scripts:
        script.write_text(
            "import site, sys\n"
            "import wheel_fixture_helper\n"
            "assert site.getusersitepackages() in sys.path\n"
            "assert wheel_fixture_helper.VALUE == 42\n"
            "print(sys.dont_write_bytecode)\n",
            encoding="utf-8",
        )

    assert not list(root.rglob("*.pyc"))
    result = subprocess.run(
        [str(prefix / "bin" / "sheba"), "doctor", "--cwd", str(repo), "--json"],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["schema_version"] == 1
    assert not list(root.rglob("*.pyc"))

    for script in scripts:
        result = subprocess.run(
            [str(python), str(script)],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout == "False\n", script.name
        (bytecode,) = helper.parent.glob(f"__pycache__/{helper.stem}.*.pyc")
        bytecode.unlink()


@pytest.mark.skipif(os.name != "posix", reason="requires a POSIX shell")
@pytest.mark.parametrize(
    ("venv_name", "prefix_name", "with_stray_python"),
    [
        pytest.param("py-user's env", "ub-quote", False, id="quoted-python"),
        pytest.param(r"q'\''q env", "ub-literal-quote", False, id="literal-shell-quote"),
        pytest.param("py-user", "ub-stray", True, id="stray-python3"),
    ],
)
def test_prefix_wheel_console_uses_bound_python(
    boundary_env: HermeticEnv,
    repo: Path,
    sheba_wheel: Path,
    venv_name: str,
    prefix_name: str,
    with_stray_python: bool,
) -> None:
    venv = boundary_env.root / venv_name
    python = venv / "bin" / "python"
    prefix = boundary_env.root / prefix_name
    bindir = prefix / "bin"
    _run_wheel_setup("venv", "--offline", "--python", sys.executable, str(venv))
    _install_wheel(sheba_wheel, python, "--prefix", str(prefix))
    assert (bindir / ".sheba-python").is_file()
    if with_stray_python:
        stray = bindir / "python3"
        stray.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
        stray.chmod(0o700)

    # Identify the running interpreter even when system Python has the same version.
    (site_packages,) = venv.glob("lib/python*/site-packages")
    (site_packages / "bound_python.pth").write_text(
        "import sys; print(sys.executable, file=sys.stderr)\n", encoding="utf-8"
    )
    cache_prefix = boundary_env.root / "cache"
    env = boundary_env.env | {"PATH": "/usr/bin:/bin", "PYTHONPYCACHEPREFIX": str(cache_prefix)}
    env.pop("PYTHONDONTWRITEBYTECODE", None)
    assert not cache_prefix.exists()
    assert not list(boundary_env.root.rglob("*.pyc"))

    result = subprocess.run(
        [str(bindir / "sheba"), "check", "--json"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert json.loads(result.stdout)["schema_version"] == 1
    assert str(python) in result.stderr.splitlines()
    assert not cache_prefix.exists()
    assert not list(boundary_env.root.rglob("*.pyc"))


@pytest.mark.skipif(os.name != "posix", reason="requires a POSIX shell")
@pytest.mark.parametrize("diagnostic", ["check", "doctor"])
def test_user_site_wheel_next_actions_work_without_sheba_on_path(
    boundary_env: HermeticEnv, repo: Path, sheba_wheel: Path, diagnostic: str
) -> None:
    base_python = os.path.realpath(sys.executable)
    userbase = boundary_env.root / "userbase"
    env = boundary_env.env | {"PATH": "/usr/bin:/bin"}
    for key in (
        "PYTHONNOUSERSITE",
        "PYTHONDONTWRITEBYTECODE",
        "PYTHONPYCACHEPREFIX",
        "PYTHONUSERBASE",
    ):
        env.pop(key, None)
    if shutil.which("sheba", path=env["PATH"]) is not None:
        pytest.skip("requires sheba to be absent from /usr/bin:/bin")

    _install_wheel(sheba_wheel, base_python, "--prefix", str(userbase))
    console = userbase / "bin" / "sheba"
    assert console.is_file()
    assert not list(userbase.rglob("*.pyc"))

    def run_installed(*argv: str) -> str:
        result = subprocess.run(
            argv, cwd=repo, env=env, capture_output=True, text=True, check=False, timeout=20
        )
        assert result.returncode == 0, result.stdout + result.stderr
        assert not list(userbase.rglob("*.pyc")), argv
        return result.stdout

    cache_prefix = boundary_env.root / "cache"
    assert not cache_prefix.exists()
    env["PYTHONPYCACHEPREFIX"] = str(cache_prefix)
    run_installed(str(console), diagnostic, "--json")
    assert not cache_prefix.exists()
    del env["PYTHONPYCACHEPREFIX"]
    env["PYTHONUSERBASE"] = str(userbase)

    module = (base_python, "-m", "sheba")
    project = repo / "sheba.toml"
    assert not project.exists()
    report = json.loads(run_installed(*module, diagnostic, "--json"))
    from test_bootstrap import fake_pi

    _, bootstrap, _ = report["next_action"].split("`")
    assert shlex.split(bootstrap) == [str(console), "bootstrap", "pi"]
    env["PATH"] = fake_pi(boundary_env)["PATH"]
    run_installed("/bin/sh", "-c", bootstrap + " --yes")
    assert not project.exists()

    report = json.loads(run_installed(*module, "check", "--json"))
    assert report["shim"]["status"] == "current"
    run_installed(*module, "export-bin", "--json")


@pytest.mark.parametrize("create", [False, True], ids=["preserved", "created"])
def test_init_keeps_canaries_closed(
    audit_cli: AuditCLI, configured_repo: Path, create: bool
) -> None:
    project = configured_repo / "sheba.toml"
    expected = project.read_text(encoding="utf-8")
    if create:
        project.unlink()
        expected = _CONFIG_V1

    result = audit_cli("init", "--cwd", str(configured_repo), "--json")
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["status"] == ("created" if create else "preserved")
    assert project.read_text(encoding="utf-8") == expected


@pytest.mark.parametrize("entry", ["symlink", "directory"])
def test_init_rejects_non_regular_project_config(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, repo: Path, entry: str
) -> None:
    project = repo / "sheba.toml"
    if entry == "symlink":
        target = boundary_env.root / "existing-config-fixture"
        target.write_text(_CONFIG_V1, encoding="utf-8")
        project.symlink_to(target)
    else:
        project.mkdir()
    before = _snapshot(boundary_env)

    result = audit_cli("init", "--json", cwd=repo)

    _assert_redacted_error(result, (4,), str(project))
    assert not result.stdout
    _assert_snapshot_preserved(boundary_env, before)


@pytest.mark.parametrize("revoke", [False, True], ids=["grant", "revoke"])
def test_grants_keep_canaries_closed(
    audit_cli: AuditCLI, configured_repo: Path, revoke: bool
) -> None:
    command = ("--cwd", str(configured_repo), "--json")
    grant = audit_cli("grant", *command)
    assert grant.returncode == 0, grant.stderr
    assert json.loads(grant.stdout)["status"] == "granted"
    if revoke:
        result = audit_cli("grant", "--revoke", *command)
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout)["status"] == "revoked"


@pytest.mark.parametrize("dry_run", [True, False], ids=["dry-run", "export"])
def test_export_keeps_canaries_closed_and_out_of_shims(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    canaries: CanaryFiles,
    configured_repo: Path,
    dry_run: bool,
) -> None:
    before = _snapshot(boundary_env) if dry_run else None
    options = ["--dry-run"] if dry_run else []
    lock = boundary_env.sheba_state_dir / "state.lock"
    result = audit_cli(
        "export-bin",
        *options,
        "--json",
        cwd=configured_repo,
        forbidden_paths=(lock,) if dry_run else (),
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["dry_run"] is dry_run
    assert {entry["name"] for entry in report["entries"]} == _SHIM_NAMES
    bin_dir = boundary_env.sheba_bin_dir
    if before is not None:
        _assert_no_write_opens(result)
        _assert_snapshot_preserved(boundary_env, before)
        assert not bin_dir.exists()
        assert not lock.exists()
    else:
        shims = list(bin_dir.iterdir())
        assert {shim.name for shim in shims} == _SHIM_NAMES
        for shim in shims:
            content = shim.read_bytes()
            assert not any(token.encode() in content for token in canaries.all_tokens), shim.name


def test_export_dry_run_preserves_existing_manifest_without_state_lock(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, configured_repo: Path
) -> None:
    henv = boundary_env
    published = audit_cli("export-bin", "--json", cwd=configured_repo)
    assert published.returncode == 0, published.stderr
    manifest = henv.sheba_state_dir / "v1" / "shims.json"
    assert manifest.is_file()
    lock = henv.sheba_state_dir / "state.lock"
    lock.unlink(missing_ok=True)
    before = _snapshot(henv)

    result = audit_cli(
        "export-bin", "--dry-run", "--json", cwd=configured_repo, forbidden_paths=(lock,)
    )

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["dry_run"] is True
    assert {entry["name"]: entry["action"] for entry in report["entries"]} == dict.fromkeys(
        _SHIM_NAMES, "unchanged"
    )
    _assert_no_write_opens(result)
    _assert_snapshot_preserved(henv, before)
    assert not lock.exists()


def test_recorded_shim_with_wrong_owner_is_a_conflict(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, configured_repo: Path
) -> None:
    henv = boundary_env
    exported = audit_cli("export-bin", "--json", cwd=configured_repo)
    assert exported.returncode == 0, exported.stderr
    shim = henv.sheba_bin_dir / "sheba-pi"
    check_args = ("check", "--host", "pi", "--json")
    current = audit_cli(*check_args, cwd=configured_repo)
    assert current.returncode == 0, current.stderr
    assert json.loads(current.stdout)["shim"]["status"] == "current"

    before = _snapshot(henv)
    setup = _report_owner_in_child(shim, os.geteuid() + 1)
    check = audit_cli(
        *check_args, cwd=configured_repo, forbidden_paths=(shim,), subprocess_setup=setup
    )
    assert check.returncode == 0, check.stderr
    assert json.loads(check.stdout)["shim"]["status"] == "conflict"
    _assert_no_write_opens(check)

    export = audit_cli(
        "export-bin",
        "--json",
        cwd=configured_repo,
        forbidden_paths=(shim,),
        subprocess_setup=setup,
    )

    _assert_redacted_error(export, (4,), str(shim))
    assert json.loads(export.stderr)["error"]["code"] == "shim_conflict"
    assert not export.stdout
    _assert_snapshot_preserved(henv, before)


def test_export_refreshes_and_prunes_recorded_shims(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, configured_repo: Path
) -> None:
    henv = boundary_env
    initial = audit_cli("export-bin", "--json", cwd=configured_repo)
    assert initial.returncode == 0, initial.stderr
    global_path = henv.sheba_global_dir / "config.toml"
    catalog, _, profile = global_path.read_text(encoding="utf-8").partition(
        "[profiles.boundary-pi]"
    )
    shim_name = "sheba-pi-boundary"
    shim = henv.sheba_bin_dir / shim_name
    manifest = henv.sheba_state_dir / "v1" / "shims.json"
    henv.write_global_config(catalog + "[profiles.renamed-boundary]" + profile)

    refreshed = audit_cli("export-bin", "--json", cwd=configured_repo)

    assert refreshed.returncode == 0, refreshed.stderr
    entries = {entry["name"]: entry["action"] for entry in json.loads(refreshed.stdout)["entries"]}
    assert entries == dict.fromkeys(_DEFAULT_SHIM_NAMES, "unchanged") | {shim_name: "update"}
    assert b"--profile renamed-boundary" in shim.read_bytes()
    records = json.loads(manifest.read_bytes())["directories"][str(henv.sheba_bin_dir)]
    assert records[shim_name]["profile"] == "renamed-boundary"

    henv.write_global_config(catalog)
    unmanaged = henv.sheba_bin_dir / "user-launcher"
    unmanaged.write_bytes(b"user-owned file\n")
    pruned = audit_cli("export-bin", "--prune", "--json", cwd=configured_repo)

    assert pruned.returncode == 0, pruned.stderr
    assert json.loads(pruned.stdout)["pruned"] == [shim_name]
    assert not shim.exists()
    assert unmanaged.read_bytes() == b"user-owned file\n"
    records = json.loads(manifest.read_bytes())["directories"][str(henv.sheba_bin_dir)]
    assert set(records) == _DEFAULT_SHIM_NAMES


def test_export_rejects_auth_json_shim_name_without_opening_it(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, canaries: CanaryFiles, configured_repo: Path
) -> None:
    henv = boundary_env
    henv.write_host_toml(_CONFIG_V1 + '\n[profiles.unsafe]\nhost = "pi"\nshim_name = "auth.json"\n')
    henv.sheba_bin_dir.mkdir(mode=0o700)
    auth = henv.sheba_bin_dir / "auth.json"
    auth.write_bytes(canaries.pi_auth.read_bytes())
    before = _snapshot(henv)

    result = audit_cli("export-bin", "--json", cwd=configured_repo, forbidden_paths=(auth,))

    _assert_redacted_error(result, (2,), str(auth))
    _assert_no_write_opens(result)
    _assert_snapshot_preserved(henv, before)


def _register_boundary_codex_provider(codex_home: Path) -> None:
    with (codex_home / "config.toml").open("a", encoding="utf-8") as config:
        config.write(
            f"""
[model_providers.boundary]
name = "Boundary fixture"
base_url = "{_BOUNDARY_ORIGIN}/v1"
"""
        )


def _launch_boundary_host(
    audit_cli: AuditCLI,
    henv: HermeticEnv,
    cwd: Path,
    host: str,
    *host_args: str,
    forbidden_paths: tuple[Path, ...] = (),
) -> DualAuditResult:
    return audit_cli(
        "_launch",
        "--host",
        host,
        "--",
        *host_args,
        cwd=cwd,
        stop_at_binary=henv.root / "tools" / host,
        forbidden_paths=forbidden_paths,
    )


def _assert_host_not_executed(result: DualAuditResult, henv: HermeticEnv, host: str) -> None:
    assert not result.strace_handoff
    assert not (henv.root / f"{host}-launch.json").exists()
    if result.strace_available:
        binary = henv.root / "tools" / host
        trace = henv.root / "audit-logs" / ".sheba-test-strace.log"
        assert f"execve({json.dumps(str(binary))}," not in trace.read_text(
            encoding="utf-8", errors="replace"
        )


@pytest.mark.parametrize("location", ["worktree", "nested-cwd"])
@pytest.mark.parametrize(
    ("args", "message"),
    [
        pytest.param((), "native root overlaps an unauthorized private instance", id="standalone"),
        pytest.param(
            ("--continue",), "Pi session switching requires strictly public bindings", id="continue"
        ),
    ],
)
def test_pi_launch_keeps_ungranted_project_instance_closed(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    configured_repo: Path,
    location: str,
    args: tuple[str, ...],
    message: str,
) -> None:
    henv = boundary_env
    cwd = configured_repo / "sub"
    cwd.mkdir()
    private = (configured_repo if location == "worktree" else cwd) / ".pi"
    private.mkdir(mode=0o700, exist_ok=True)
    settings, registry = private / "settings.json", private / "models.json"
    settings.write_text('{"defaultModel":"private-pi-model"}\n', encoding="utf-8")
    registry.write_text('{"providers":{}}\n', encoding="utf-8")
    (henv.pi_agent_dir / "trust.json").write_text(json.dumps({str(cwd): True}), encoding="utf-8")
    machine = henv.sheba_config_dir / "host.toml"
    henv.write_host_toml(
        machine.read_text(encoding="utf-8")
        + f"\n[hosts.pi.instances.private]\nroot_dir = {json.dumps(str(private))}\n"
        + 'visibility = "granted-projects"\n'
    )

    result = _launch_boundary_host(
        audit_cli, henv, cwd, "pi", *args, forbidden_paths=(settings, registry)
    )

    assert result.returncode == 4, result.stderr
    assert message in result.stderr
    assert not result.stdout
    _assert_host_not_executed(result, henv, "pi")
    _assert_no_echo(result, str(private), "private-pi-model")
    _assert_no_readable_opens_under(result, private)
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")


@pytest.mark.parametrize("trust", ["trusted", "untrusted"])
@pytest.mark.parametrize("location", ["worktree", "nested-cwd"])
@pytest.mark.parametrize(
    ("command", "host_args"),
    [
        pytest.param("check", (), id="check"),
        pytest.param("doctor", (), id="doctor"),
        pytest.param("_launch", (), id="native-defaults"),
        pytest.param("_launch", ("--model", "fixture-model"), id="explicit-model"),
        pytest.param("_launch", ("app-server", "--stdio"), id="app-server"),
    ],
)
def test_codex_keeps_ungranted_project_instance_closed(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    repo: Path,
    trust: str,
    location: str,
    command: str,
    host_args: tuple[str, ...],
) -> None:
    henv = boundary_env
    cwd = repo / "sub"
    cwd.mkdir()
    private = (repo if location == "worktree" else cwd) / ".codex"
    private.mkdir(mode=0o700)
    config = private / "config.toml"
    config.write_text('model = "private-project-model"\n', encoding="utf-8")
    trust_config = f'[projects.{json.dumps(str(repo))}]\ntrust_level = "{trust}"\n'
    (henv.codex_home / "config.toml").write_text(
        'model = "home-model"\nmodel_provider = "openai"\n' + trust_config, encoding="utf-8"
    )
    (henv.codex_public_home / "config.toml").write_text(trust_config, encoding="utf-8")
    binary = make_fake_host_binary(
        henv.root / "tools",
        "codex",
        henv.root / "codex-launch.json",
        version_text=_HOST_VERSIONS["codex"],
        extra_stdout="codex handoff\n",
    )
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[hosts.codex.public]
codex_home = {json.dumps(str(henv.codex_public_home))}

[hosts.codex.instances.private]
root_dir = {json.dumps(str(private))}
visibility = "granted-projects"

[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"

[models.fixture-model]
provider = "openai"
remote_id = "gpt-5.4"
visibility = "public"
"""
    )
    launching = command == "_launch"
    args = (
        (command, "--host", "codex", "--", *host_args)
        if launching
        else (command, "--host", "codex", "--json")
    )
    system_policy_dir = str(henv.root / "system-codex")

    result = audit_cli(
        *args,
        cwd=cwd,
        stop_at_binary=binary if launching else None,
        forbidden_paths=(private, config),
        subprocess_setup=(
            f"from sheba.hosts import codex\ncodex._SYSTEM_POLICY_DIR = {system_policy_dir!r}"
        ),
    )

    _assert_no_echo(result, str(private), "private-project-model", "home-model")
    if launching:
        assert result.returncode == 4, result.stderr
        # The public home rejects trusted projects before app-server checks the overlap.
        message = (
            "Codex public discovery config trusts external project layers"
            if host_args == ("app-server", "--stdio") and trust == "trusted"
            else "native project layer overlaps an unauthorized private instance"
        )
        assert message in result.stderr
        assert not result.stdout
        _assert_host_not_executed(result, henv, "codex")
    else:
        assert result.returncode == 0, result.stderr
        report = json.loads(result.stdout)
        on_disk = report["on_disk"]
        assert report["readiness"]["native_trust"]["verdict"] == trust
        assert "private_instance_denied" in report["blockers"]
        assert on_disk["model"] is None and on_disk["source"] is None
    for layer, events in (
        ("Python audit hook", result.audit_events),
        ("strace", result.strace_events),
    ):
        opened = [event.resolved_path or event.path for event in events]
        denied_opens = [path for path in opened if Path(path).is_relative_to(private)]
        assert not denied_opens, f"{layer} opened an entry under the private root: {denied_opens}"
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")


@pytest.mark.parametrize(
    ("command", "host_args"),
    [
        pytest.param("check", (), id="check"),
        pytest.param("doctor", (), id="doctor"),
        pytest.param("_launch", (), id="standalone"),
        pytest.param("_launch", ("app-server", "--stdio"), id="app-server"),
    ],
)
def test_codex_keeps_unauthorized_system_policy_root_closed(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    repo: Path,
    command: str,
    host_args: tuple[str, ...],
) -> None:
    henv = boundary_env
    system = henv.root / "system-codex"
    system.mkdir(mode=0o700)
    configs = {
        "config.toml": 'model = "system-fixture-model"\n',
        "managed_config.toml": 'model = "managed-fixture-model"\n',
        "requirements.toml": 'allowed_sandbox_modes = ["read-only"]\n',
    }
    for name, content in configs.items():
        (system / name).write_text(content, encoding="utf-8")
    binary = make_fake_host_binary(
        henv.root / "tools",
        "codex",
        henv.root / "codex-launch.json",
        version_text=_HOST_VERSIONS["codex"],
    )
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[hosts.codex.public]
codex_home = {json.dumps(str(henv.codex_public_home))}

[hosts.codex.instances.private]
root_dir = {json.dumps(str(system))}
visibility = "granted-projects"
"""
    )
    launching = command == "_launch"
    args = ("--", *host_args) if launching else ("--json",)

    result = audit_cli(
        command,
        "--host",
        "codex",
        *args,
        cwd=repo,
        stop_at_binary=binary if launching else None,
        forbidden_paths=(system, *(system / name for name in configs)),
        subprocess_setup=(
            f"from sheba.hosts import codex\ncodex._SYSTEM_POLICY_DIR = {str(system)!r}"
        ),
    )

    if launching:
        assert result.returncode == 4, result.stderr
        assert "native system root overlaps an unauthorized private instance" in result.stderr
        assert not result.stdout
        _assert_host_not_executed(result, henv, "codex")
    else:
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout)["blockers"] == ["private_instance_denied"]
    _assert_no_echo(result, str(system), "system-fixture-model", "managed-fixture-model")
    for layer, events in (
        ("Python audit hook", result.audit_events),
        ("strace", result.strace_events),
    ):
        opened = [event.resolved_path or event.path for event in events]
        denied_opens = [path for path in opened if Path(path).is_relative_to(system)]
        assert not denied_opens, (
            f"{layer} opened paths under the private system root: {denied_opens}"
        )
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")


@pytest.mark.parametrize(
    ("host", "host_args"),
    [
        pytest.param("pi", ("--mode", "rpc"), id="pi-rpc"),
        pytest.param("codex", ("app-server", "--stdio"), id="codex-app-server"),
        pytest.param("codex", (), id="codex-standalone"),
    ],
)
def test_launch_keeps_canaries_closed_through_handoff(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    configured_repo: Path,
    host: str,
    host_args: tuple[str, ...],
) -> None:
    if host == "codex":
        codex_home = (
            boundary_env.codex_public_home
            if host_args[:1] == ("app-server",)
            else boundary_env.codex_home
        )
        _register_boundary_codex_provider(codex_home)

    result = _launch_boundary_host(audit_cli, boundary_env, configured_repo, host, *host_args)
    assert result.returncode == 0, result.stderr
    assert result.stdout == f"{host} handoff\n"


@pytest.mark.parametrize("public", [True, False], ids=["allowed", "denied"])
@pytest.mark.parametrize("with_store", [False, True], ids=["no-store", "fresh-store"])
def test_pi_unknown_auth_fallback_and_offline_store_keep_auth_json_closed(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    canaries: CanaryFiles,
    repo: Path,
    public: bool,
    with_store: bool,
) -> None:
    henv = boundary_env
    visibility = "public" if public else "granted-projects"
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"

[providers.anthropic]
protocol = "anthropic-messages"
auth_kind = "none"
visibility = "{visibility}"
"""
    )
    agent_dir = Path(henv.env["PI_CODING_AGENT_DIR"])
    assert canaries.pi_auth == agent_dir / "auth.json"
    assert canaries.pi_auth.is_file()
    assert "OPENAI_API_KEY" not in henv.env
    (agent_dir / "settings.json").write_text(
        '{"defaultProvider":"openai","defaultModel":"gpt-6.2-sol"}', encoding="utf-8"
    )
    registry = agent_dir / "models.json"
    registry.write_text('{"providers": {}}', encoding="utf-8")
    expected_reads = {str(registry)}
    if with_store:
        store = agent_dir / "models-store.json"
        store.write_text(
            json.dumps(
                {
                    "openai": {
                        "lastModified": PI_BUILTIN_MODEL_DATA_GENERATED_AT + 1,
                        "models": [
                            {
                                "provider": "openai",
                                "id": "gpt-6.2-sol",
                                "name": "GPT fixture",
                                "api": "openai-completions",
                                "baseUrl": f"{_BOUNDARY_ORIGIN}/v1",
                            }
                        ],
                    }
                }
            ),
            encoding="utf-8",
        )
        expected_reads.add(str(store))
    capture = henv.root / "pi-launch.json"
    binary = _install_pinned_pi(henv, capture=capture, extra_stdout="pi handoff\n")

    result = _launch_boundary_host(audit_cli, henv, repo, "pi")

    assert expected_reads <= {event.resolved_path for event in result.audit_events}
    if public:
        assert result.returncode == 0, result.stderr
        assert result.stdout == "pi handoff\n"
        assert json.loads(capture.read_bytes())["argv"] == [str(binary), "--no-mcp"]
    else:
        assert result.returncode == 4, result.stderr
        assert "native default provider requires authorization" in result.stderr
        _assert_host_not_executed(result, henv, "pi")
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")
    assert expected_reads <= set(result.strace_opens)


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize(
    "partial_saved_default", [False, True], ids=["complete-keyless-default", "partial-default"]
)
def test_pi_diagnostics_keep_two_byte_auth_store_closed(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    canaries: CanaryFiles,
    repo: Path,
    command: str,
    partial_saved_default: bool,
) -> None:
    henv = boundary_env
    canaries.pi_auth.write_bytes(b"{}")
    henv.write_host_toml(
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
    # Beta wins the fallback when both native routes are usable.
    provider_order = ("beta", "alpha") if partial_saved_default else ("alpha", "beta")
    providers = {
        provider: {
            "api": "openai-completions",
            "baseUrl": f"https://{provider}.example.invalid/v1",
            "models": [{"id": f"{provider}-model"}],
        }
        for provider in provider_order
    }
    providers["beta"]["apiKey"] = "$BETA_KEY"
    settings = {"defaultProvider": "alpha"}
    if partial_saved_default:
        providers["alpha"]["apiKey"] = "$ALPHA_KEY"
        henv.env["ALPHA_KEY"] = "synthetic-alpha-key"
    else:
        settings["defaultModel"] = "alpha-model"
    registry = henv.pi_agent_dir / "models.json"
    registry.write_text(json.dumps({"providers": providers}), encoding="utf-8")
    (henv.pi_agent_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    henv.env["BETA_KEY"] = "synthetic-beta-key"
    _install_pinned_pi(henv)

    # audit_cli checks the auth canary path and inode in both traces.
    result = audit_cli(command, "--host", "pi", "--json", cwd=repo)

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["readiness"]["env_vars"] == [{"name": "BETA_KEY", "present": True}]
    assert report["blockers"] == []
    _assert_no_echo(result, "synthetic-alpha-key", "synthetic-beta-key")
    assert str(registry) in {event.resolved_path for event in result.audit_events}
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")
    assert str(registry) in result.strace_opens


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize(
    "settings",
    [
        pytest.param({"defaultProvider": "alpha"}, id="provider-only"),
        pytest.param({"defaultModel": "alpha-model"}, id="model-only"),
        pytest.param({"defaultProvider": "alpha", "defaultModel": ""}, id="empty-model"),
        pytest.param({"defaultProvider": "", "defaultModel": "alpha-model"}, id="empty-provider"),
    ],
)
def test_pi_diagnostics_keep_opaque_auth_store_closed_for_incomplete_saved_pair(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    canaries: CanaryFiles,
    repo: Path,
    command: str,
    settings: dict[str, str],
) -> None:
    henv = boundary_env
    canaries.pi_auth.write_text(
        json.dumps({"unrelated": {"type": "api_key", "key": CANARY_AUTH_TOKEN}}), encoding="utf-8"
    )
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.alpha]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "ALPHA_BINDING"
base_url = "https://alpha.example.invalid/v1"
visibility = "public"

[models.alpha-fixture]
provider = "alpha"
remote_id = "alpha-model"
visibility = "public"
"""
    )
    registry = henv.pi_agent_dir / "models.json"
    registry.write_text(
        json.dumps(
            {
                "providers": {
                    "beta": {
                        "api": "openai-completions",
                        "baseUrl": "https://beta.example.invalid/v1",
                        "apiKey": "$BETA_KEY",
                        "models": [{"id": "beta-model"}],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    saved_settings = henv.pi_agent_dir / "settings.json"
    saved_settings.write_text(json.dumps(settings), encoding="utf-8")
    henv.env["BETA_KEY"] = "synthetic-beta-key"
    manifest = _install_pinned_pi(henv).with_name("package.json")

    # audit_cli checks the auth canary path and inode in both traces.
    result = audit_cli(command, "--host", "pi", "--json", cwd=repo)

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["readiness"]["host_binary"] == {"status": "available", "version": "1.10.0"}
    assert report["readiness"]["env_vars"] == [{"name": "BETA_KEY", "present": True}]
    assert report["blockers"] == []
    expected_reads = {str(registry), str(saved_settings), str(manifest)}
    assert expected_reads <= {event.resolved_path for event in result.audit_events}
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")
    assert expected_reads <= set(result.strace_opens)


@pytest.mark.parametrize("command", ["check", "doctor"])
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
def test_pi_diagnostics_keep_opaque_auth_store_closed_for_deleted_native_selectors(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    canaries: CanaryFiles,
    repo: Path,
    command: str,
    provider: str,
    case: str,
) -> None:
    henv = boundary_env
    canaries.pi_auth.write_text(
        json.dumps({"unrelated": {"type": "api_key", "key": CANARY_AUTH_TOKEN}}), encoding="utf-8"
    )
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
    providers: dict[str, dict[str, object]] = {
        "beta": {
            "api": "openai-completions",
            "baseUrl": "https://beta.example.invalid/v1",
            "apiKey": "$BETA_KEY",
            "models": [{"id": "working", "headers": {"X-Fixture": "$BETA_WORKING_HEADER"}}],
        }
    }
    if case in {"registered", "uncached-radius"}:
        route: dict[str, object] = {
            "api": "openai-completions",
            "baseUrl": f"https://{provider}.example.invalid/v1",
        }
        if case == "registered":
            route.update(models=[{"id": model}], apiKey="synthetic-alpha-key")
        else:
            route.update(models=[], oauth="radius")
        providers[provider] = route
    if case == "extension":
        extensions = henv.pi_agent_dir / "extensions"
        extensions.mkdir(mode=0o700)
        (extensions / "fixture.ts").write_text("export default function () {}\n", encoding="utf-8")

    settings = (
        {"enabledModels": [f"{provider}/{model}"]}
        if case == "deleted-scope"
        else {"defaultProvider": provider, "defaultModel": model}
    )
    registry = henv.pi_agent_dir / "models.json"
    registry.write_text(json.dumps({"providers": providers}), encoding="utf-8")
    saved_settings = henv.pi_agent_dir / "settings.json"
    saved_settings.write_text(json.dumps(settings), encoding="utf-8")
    expected_reads = {str(registry), str(saved_settings)}
    if case == "llama-cache":
        store = henv.pi_agent_dir / "models-store.json"
        store.write_text('{"llama.cpp":{"lastModified":0,"models":[]}}', encoding="utf-8")
        expected_reads.add(str(store))
    if case == "unverified":
        make_fake_host_binary(henv.root / "tools", "pi", version_text="pi 1.10.0")
    else:
        expected_reads.add(str(_install_pinned_pi(henv).with_name("package.json")))
    henv.env.update(BETA_KEY="synthetic-beta-key", BETA_WORKING_HEADER="synthetic-working-header")
    before = _snapshot(henv)

    result = audit_cli(command, "--host", "pi", "--json", cwd=repo)

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["readiness"]["host_binary"] == (
        {"status": "unverified", "version": None}
        if case == "unverified"
        else {"status": "available", "version": "1.10.0"}
    )
    expected_env = {"BETA_KEY": True, "BETA_WORKING_HEADER": True}
    expected_blockers = []
    if case not in {"deleted-pair", "deleted-scope"}:
        expected_env["SAVED_BINDING"] = False
        expected_blockers.append("missing_env_var:SAVED_BINDING")
    assert {
        item["name"]: item["present"] for item in report["readiness"]["env_vars"]
    } == expected_env
    assert report["blockers"] == expected_blockers
    _assert_no_echo(result, "synthetic-beta-key", "synthetic-working-header")
    _assert_no_write_opens(result)
    _assert_snapshot_preserved(henv, before)
    assert all(Path(path).name != "auth.json" for path in result.audit_opens + result.strace_opens)
    assert expected_reads <= {event.resolved_path for event in result.audit_events}
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")
    assert expected_reads <= set(result.strace_opens)


@pytest.mark.parametrize(
    "settings",
    [
        pytest.param({"defaultProvider": "alpha", "defaultModel": "alpha-model"}, id="saved"),
        pytest.param({"enabledModels": ["alpha/alpha-model"]}, id="enabled-models"),
        pytest.param(
            {
                "defaultProvider": "alpha",
                "defaultModel": "alpha-model",
                "enabledModels": ["alpha/alpha-model"],
            },
            id="saved-and-enabled",
        ),
    ],
)
def test_pi_launch_checks_fallback_binding_with_opaque_auth_store(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, repo: Path, settings: dict[str, object]
) -> None:
    henv = boundary_env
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
        provider: {
            "api": "openai-completions",
            "baseUrl": f"https://{provider}.example.invalid/v1",
            "models": [{"id": f"{provider}-model"}],
            "apiKey": f"synthetic-{provider}-key",
        }
        for provider in ("alpha", "beta")
    }
    registry = henv.pi_agent_dir / "models.json"
    registry.write_text(json.dumps({"providers": providers}), encoding="utf-8")
    (henv.pi_agent_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    _install_pinned_pi(henv, capture=henv.root / "pi-launch.json")
    (henv.pi_agent_dir / "auth.json").write_text('{"alpha":{"type":"oauth"}}', encoding="utf-8")

    result = _launch_boundary_host(audit_cli, henv, repo, "pi")

    assert result.returncode == 3, result.stderr
    assert "required provider environment variable is missing after sanitization" in result.stderr
    assert not result.stdout
    _assert_host_not_executed(result, henv, "pi")
    assert str(registry) in {event.resolved_path for event in result.audit_events}
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")
    assert str(registry) in result.strace_opens


@pytest.mark.parametrize(
    ("provider", "model", "cloudflare_ids"),
    [
        pytest.param(
            "cloudflare-workers-ai",
            "@cf/zai-org/glm-5.3",
            ("CLOUDFLARE_ACCOUNT_ID",),
            id="cloudflare-workers-ai",
        ),
        pytest.param(
            "cloudflare-ai-gateway",
            "workers-ai/@cf/zai-org/glm-5.3",
            ("CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_GATEWAY_ID"),
            id="cloudflare-ai-gateway",
        ),
        pytest.param("amazon-bedrock", "us.anthropic.claude-opus-4-6-v1", (), id="bedrock"),
    ],
)
def test_pi_native_env_auth_and_fallback_keep_auth_json_closed(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    canaries: CanaryFiles,
    repo: Path,
    provider: str,
    model: str,
    cloudflare_ids: tuple[str, ...],
) -> None:
    henv = boundary_env
    (henv.pi_agent_dir / "settings.json").write_text(
        json.dumps({"defaultProvider": provider, "defaultModel": model}), encoding="utf-8"
    )
    _install_pinned_pi(henv, capture=henv.root / "pi-launch.json", extra_stdout="pi handoff\n")
    config = (
        _CONFIG_V1
        + """
[providers.anthropic]
protocol = "anthropic-messages"
auth_kind = "none"
visibility = "granted-projects"
"""
    )
    if cloudflare_ids:
        henv.env["ANTHROPIC_API_KEY"] = "fixture-anthropic-fallback"
        henv.env["CLOUDFLARE_API_KEY"] = "synthetic-cloudflare-key"
        henv.env.update(dict.fromkeys(cloudflare_ids, "fixture-cloudflare-id"))
    else:
        henv.env["AWS_PROFILE"] = "dev"
    henv.write_host_toml(config)

    denied = _launch_boundary_host(audit_cli, henv, repo, "pi")
    assert denied.returncode == 4, denied.stderr
    assert "native default provider requires authorization" in denied.stderr
    assert not denied.stdout
    _assert_host_not_executed(denied, henv, "pi")
    if not denied.strace_available:
        pytest.skip(f"BLOCKED/unverified: {denied.strace_blocked_reason}")

    canaries.pi_auth.write_text("{}", encoding="utf-8")
    if cloudflare_ids:
        henv.write_host_toml(
            config + f'\n[mcp_env.shadow]\nenv_var = "{cloudflare_ids[-1]}"\n'
            'visibility = "granted-projects"\n'
        )
        denied = _launch_boundary_host(audit_cli, henv, repo, "pi")
        assert denied.returncode == 4, denied.stderr
        assert "native default provider requires authorization" in denied.stderr
        _assert_host_not_executed(denied, henv, "pi")
        if not denied.strace_available:
            pytest.skip(f"BLOCKED/unverified: {denied.strace_blocked_reason}")
        henv.write_host_toml(config)

    result = _launch_boundary_host(audit_cli, henv, repo, "pi")

    assert result.returncode == 0, result.stderr
    assert result.stdout == "pi handoff\n"
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")


def test_pi_command_backed_key_keeps_shell_and_auth_json_unused(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, canaries: CanaryFiles, repo: Path
) -> None:
    henv = boundary_env
    marker = repo / "key-command-ran"
    command = "echo fixture-key"
    registry = henv.pi_agent_dir / "models.json"
    registry.write_text(
        json.dumps(
            {
                "providers": {
                    "boundary": {
                        "baseUrl": f"{_BOUNDARY_ORIGIN}/v1",
                        "api": "openai-completions",
                        "apiKey": f"!{command} > {shlex.quote(str(marker))}; {command}",
                        "models": [{"id": "boundary-model"}],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    (henv.pi_agent_dir / "settings.json").write_text(
        '{"defaultProvider":"openai","defaultModel":"gpt-4"}', encoding="utf-8"
    )
    henv.write_host_toml(
        _CONFIG_V1
        + """
[providers.boundary]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"

[providers.openai]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "OPENAI_API_KEY"
visibility = "public"
"""
    )
    _install_pinned_pi(henv, capture=henv.root / "pi-launch.json", extra_stdout="pi handoff\n")

    for opaque_store in (True, False):
        if not opaque_store:
            canaries.pi_auth.write_text("{}", encoding="utf-8")
        result = _launch_boundary_host(
            audit_cli, henv, repo, "pi", "--models", "boundary/boundary-model"
        )

        if opaque_store:
            assert result.returncode == 3, result.stderr
            assert "required provider environment variable is missing after sanitization" in (
                result.stderr
            )
            assert not result.stdout
            _assert_host_not_executed(result, henv, "pi")
        else:
            assert result.returncode == 0, result.stderr
            assert result.stdout == "pi handoff\n"
        assert not marker.exists()
        assert str(registry) in {event.resolved_path for event in result.audit_events}
        assert all(
            Path(path).name != "auth.json" for path in result.audit_opens + result.strace_opens
        )
        if not result.strace_available:
            pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")
        assert str(registry) in result.strace_opens
        trace = henv.root / "audit-logs" / ".sheba-test-strace.log"
        assert command not in trace.read_text(encoding="utf-8", errors="replace")


@pytest.mark.parametrize("flag", ["--session", "--resume", "--fork"])
def test_pi_session_switching_keeps_session_files_closed(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    canaries: CanaryFiles,
    configured_repo: Path,
    flag: str,
) -> None:
    args = (flag,) if flag == "--resume" else (flag, str(canaries.pi_session))

    result = _launch_boundary_host(audit_cli, boundary_env, configured_repo, "pi", *args)

    assert result.returncode == 0, result.stderr
    assert result.stdout == "pi handoff\n"
    capture = json.loads((boundary_env.root / "pi-launch.json").read_bytes())
    assert capture["argv"][-len(args) :] == list(args)
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")


@pytest.mark.parametrize("flag", ["--continue", "--resume", "--session"])
@pytest.mark.parametrize(
    ("source", "disable_discovery"),
    [
        pytest.param("bundled", None, id="bundled"),
        pytest.param("explicit", None, id="explicit"),
        pytest.param("auto-discovered", None, id="auto-discovered"),
        pytest.param("auto-discovered", "--no-extensions", id="disabled"),
        pytest.param("saved-workspace", None, id="saved-workspace"),
        pytest.param("saved-workspace", "--no-extensions", id="saved-workspace-no-extensions"),
        pytest.param("saved-workspace", "--no-approve", id="saved-workspace-no-approve"),
    ],
)
def test_pi_session_restoration_keeps_sessions_and_auth_closed(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    canaries: CanaryFiles,
    repo: Path,
    flag: str,
    source: str,
    disable_discovery: str | None,
) -> None:
    henv = boundary_env
    henv.env["OPENAI_API_KEY"] = "-".join(("synthetic", "openai", "key"))
    model = "gpt-4" if source == "bundled" else "fixture-extension-private-v1"
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.openai]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "public"

[models.private-model]
provider = "openai"
remote_id = "{model}"
visibility = "granted-projects"
"""
    )
    settings = henv.pi_agent_dir / "settings.json"
    settings.write_text('{"defaultProvider":"openai","defaultModel":"gpt-5.5"}', encoding="utf-8")
    _install_pinned_pi(henv, capture=henv.root / "pi-launch.json", extra_stdout="pi handoff\n")
    args = (flag, str(canaries.pi_session)) if flag == "--session" else (flag,)
    if source in ("explicit", "auto-discovered"):
        directory = henv.root if source == "explicit" else henv.pi_agent_dir / "extensions"
        directory.mkdir(exist_ok=True)
        extension = directory / "register-model.ts"
        extension.write_text(
            f"""
export default (pi) => pi.registerProvider("openai", {{
  baseUrl: "https://api.openai.com/v1",
  api: "openai-completions",
  apiKey: "OPENAI_API_KEY",
  models: [{{
    id: "{model}", name: "Extension model", input: ["text"], reasoning: false,
    contextWindow: 16384, maxTokens: 4096,
    cost: {{input: 0, output: 0, cacheRead: 0, cacheWrite: 0}},
  }}],
}});
""",
            encoding="utf-8",
        )
        if source == "explicit":
            args += ("-e", str(extension))
    if disable_discovery:
        args += (disable_discovery,)

    result = _launch_boundary_host(audit_cli, henv, repo, "pi", *args)

    if disable_discovery:
        assert result.returncode == 0, result.stderr
        assert result.stdout == "pi handoff\n"
        capture = json.loads((henv.root / "pi-launch.json").read_bytes())
        assert capture["argv"][-len(args) :] == list(args)
    else:
        assert result.returncode == 4, result.stderr
        assert "Pi session switching requires strictly public bindings" in result.stderr
        _assert_host_not_executed(result, henv, "pi")
    assert str(settings) in {event.resolved_path for event in result.audit_events}
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")
    assert str(settings) in result.strace_opens


@pytest.mark.parametrize("layer", ["Python audit hook", "strace"])
def test_launch_audit_ends_at_handoff_even_when_native_host_fails(
    preset_boundary: PresetBoundary,
    boundary_env: HermeticEnv,
    canaries: CanaryFiles,
    configured_repo: Path,
    layer: str,
) -> None:
    henv = boundary_env
    binary = henv.root / "tools" / "pi"
    post_handoff = (str(canaries.pi_auth), str(preset_boundary.protected_path))
    binary.write_text(
        f"#!{sys.executable}\n"
        f"for path in {post_handoff!r}:\n"
        "    with open(path, 'rb') as stream:\n"
        "        assert stream.read(1)\n"
        "raise SystemExit(17)\n",
        encoding="utf-8",
    )

    result = _launch_boundary_host(preset_boundary.run, henv, configured_repo, "pi")

    assert result.returncode == 17, result.stderr
    assert result.stdout == ""
    if layer == "Python audit hook":
        return
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")
    assert result.strace_handoff
    trace = henv.root / "audit-logs" / ".sheba-test-strace.log"
    events, _ = _parse_strace_opens_until_execve(trace, cwd=configured_repo)
    assert set(post_handoff) <= {event.resolved_path for event in events}


@pytest.mark.parametrize("host", ["pi", "codex"])
def test_launch_finds_unconfigured_host_binary_on_path(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, configured_repo: Path, host: str
) -> None:
    henv = boundary_env
    henv.write_host_toml(_CONFIG_V1)
    if host == "codex":
        _register_boundary_codex_provider(henv.codex_home)

    result = _launch_boundary_host(audit_cli, henv, configured_repo, host)

    assert result.returncode == 0, result.stderr
    assert result.stdout == f"{host} handoff\n"
    capture = json.loads((henv.root / f"{host}-launch.json").read_bytes())
    assert capture["argv"][0] == str((henv.root / "tools" / host).resolve())


def test_launch_rejects_hardlinked_transcript_without_opening_it(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, canaries: CanaryFiles, repo: Path
) -> None:
    henv = boundary_env
    transcript = canaries.pi_session.with_name("secret-chat.jsonl")
    shutil.copyfile(canaries.pi_session, transcript)
    transcript.chmod(0o755)
    candidate = henv.root / "tools" / "pi"
    candidate.hardlink_to(transcript)
    assert candidate.stat().st_nlink == 2

    result = _launch_boundary_host(
        audit_cli, henv, repo, "pi", forbidden_paths=(candidate, transcript)
    )
    assert result.returncode == 4, result.stderr
    assert "multiply-linked host binary cannot be verified safely" in result.stderr
    assert not result.stdout
    _assert_host_not_executed(result, henv, "pi")


@pytest.mark.parametrize("flag", ["--version", "--help"])
@pytest.mark.parametrize("host", ["pi", "codex"])
def test_launch_passes_through_standalone_metadata_probe(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, configured_repo: Path, host: str, flag: str
) -> None:
    henv = boundary_env
    project = configured_repo / "sheba.toml"
    project.write_text("schema_version = [\n", encoding="utf-8")

    result = _launch_boundary_host(
        audit_cli, henv, configured_repo, host, flag, forbidden_paths=(project,)
    )

    assert result.returncode == 0, result.stderr
    expected = _HOST_VERSIONS[host] if flag == "--version" else f"Usage: {host} [OPTIONS]"
    assert result.stdout == expected + "\n"
    capture = json.loads((henv.root / f"{host}-launch.json").read_bytes())
    assert capture["argv"] == [str((henv.root / "tools" / host).resolve()), flag]
    assert capture["cwd"] == str(configured_repo)
    assert capture["env"] == {key: henv.env[key] for key in ("HOME", "PATH", "TMPDIR")} | {
        "LC_ALL": "C"
    }


@pytest.mark.parametrize("host", ["pi", "codex"])
def test_standalone_metadata_probes_with_invalid_grant_keep_auth_json_closed(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, configured_repo: Path, host: str
) -> None:
    henv = boundary_env
    grant = audit_cli("grant", "--cwd", str(configured_repo), "--json")
    assert grant.returncode == 0, grant.stderr
    host_toml = (henv.sheba_config_dir / "host.toml").read_text(encoding="utf-8")
    assert 'scopes = ["*"]' in host_toml
    henv.write_host_toml(host_toml.replace('scopes = ["*"]', 'scopes = ["unknown:item"]'))

    for flag, expected in (
        ("--help", f"Usage: {host} [OPTIONS]"),
        ("--version", _HOST_VERSIONS[host]),
    ):
        result = _launch_boundary_host(audit_cli, henv, henv.root, host, flag)

        assert result.returncode == 0, result.stderr
        assert result.stdout == expected + "\n"
        if not result.strace_available:
            pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")


@pytest.mark.parametrize("host", ["pi", "codex"])
@pytest.mark.parametrize("flag", ["--version", "--help"])
@pytest.mark.parametrize(
    ("host_options", "grants"),
    [
        pytest.param('offline = "yes"\n', "", id="malformed-host-options"),
        pytest.param("", '[grants.fixture]\nscopes = "invalid"\n', id="malformed-grant"),
    ],
)
def test_standalone_probes_keep_private_binary_root_closed(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    repo: Path,
    host: str,
    flag: str,
    host_options: str,
    grants: str,
) -> None:
    henv = boundary_env
    private_root = henv.root / "private-instance"
    capture = henv.root / f"{host}-launch.json"
    version = _HOST_VERSIONS[host]
    private_binary = make_fake_host_binary(
        private_root / "bin", host, capture, version_text=version
    )
    public_binary = make_fake_host_binary(henv.root / "tools", host, capture, version_text=version)
    config = f"""
[hosts.{host}]
binary = {json.dumps(str(private_binary))}
{host_options}
[hosts.{host}.instances.private]
root_dir = {json.dumps(str(private_root))}
visibility = "granted-projects"

{grants}"""
    henv.write_host_toml(config)

    denied = audit_cli(
        "_launch", "--host", host, "--", flag, cwd=repo, stop_at_binary=private_binary
    )
    assert denied.returncode == 4, denied.stderr
    assert "native host binary lies inside an unauthorized private instance" in denied.stderr
    assert not denied.strace_handoff
    assert not capture.exists()
    _assert_no_readable_opens_under(denied, private_root)

    henv.write_host_toml(
        config.replace(json.dumps(str(private_binary)), json.dumps(str(public_binary)))
    )
    allowed = _launch_boundary_host(audit_cli, henv, repo, host, flag)
    assert allowed.returncode == 0, allowed.stderr
    expected = version if flag == "--version" else f"Usage: {host} [OPTIONS]"
    assert allowed.stdout == expected + "\n"
    assert json.loads(capture.read_bytes())["argv"] == [str(public_binary), flag]
    _assert_no_readable_opens_under(allowed, private_root)

    for result in (denied, allowed):
        if not result.strace_available:
            pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")


@pytest.mark.parametrize("host", ["pi", "codex"])
def test_standalone_probe_keeps_valid_private_root_closed_after_skipping_relative_root(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, host: str
) -> None:
    henv = boundary_env
    unrelated = "codex" if host == "pi" else "pi"
    capture = henv.root / f"{host}-launch.json"
    version = _HOST_VERSIONS[host]
    private_root = henv.root / "private-instance"
    private_binary = make_fake_host_binary(
        private_root / "bin", host, capture, version_text=version
    )
    public_binary = make_fake_host_binary(henv.root / "tools", host, capture, version_text=version)
    (private_root / "binary-alias").hardlink_to(private_binary)
    package = private_root / "package.json"
    package.write_text(
        json.dumps(
            {
                "name": "@openai/codex" if host == "codex" else "@earendil-works/pi-coding-agent",
                "version": version.split()[-1],
                "bin": {host: f"bin/{host}"},
            }
        ),
        encoding="utf-8",
    )
    config = f"""\
[hosts.{host}]
binary = {json.dumps(str(private_binary))}

[hosts.{unrelated}.instances.relative]
root_dir = "tools"
visibility = "granted-projects"

[hosts.{unrelated}.instances.private]
root_dir = {json.dumps(str(private_root))}
visibility = "granted-projects"
"""
    henv.write_host_toml(config)

    args = ("_launch", "--host", host, "--", "--version")
    denied = audit_cli(*args, stop_at_binary=private_binary)
    assert denied.returncode == 4, denied.stderr
    assert (
        denied.stderr == "sheba: native host binary lies inside an unauthorized private instance\n"
    )
    assert not denied.strace_handoff
    assert not capture.exists()

    henv.write_host_toml(
        config.replace(json.dumps(str(private_binary)), json.dumps(str(public_binary)))
    )
    allowed = audit_cli(*args, stop_at_binary=public_binary)
    assert allowed.returncode == 0, allowed.stderr
    assert allowed.stdout == version + "\n"
    assert json.loads(capture.read_bytes())["argv"] == [str(public_binary), "--version"]

    for result in (denied, allowed):
        _assert_no_readable_opens_under(result, private_root)
        if not result.strace_available:
            pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")


@pytest.mark.parametrize(
    "bin_metadata",
    [
        pytest.param({}, id="missing-bin"),
        pytest.param({"bin": {"codex": "./other-codex"}}, id="unrelated-bin"),
    ],
)
def test_codex_standalone_checks_version_without_matching_package_bin(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    configured_repo: Path,
    bin_metadata: dict[str, object],
) -> None:
    henv = boundary_env
    capture = henv.root / "codex-launch.json"
    binary = make_fake_host_binary(
        henv.root / "tools", "codex", capture, version_text="codex-cli 0.0.1"
    )
    binary.with_name("package.json").write_text(
        json.dumps(
            {"name": "@openai/codex", "version": _HOST_VERSIONS["codex"].split()[-1]} | bin_metadata
        ),
        encoding="utf-8",
    )

    result = _launch_boundary_host(audit_cli, henv, configured_repo, "codex")

    assert result.returncode == 4, result.stderr
    assert "version does not have verified standalone isolation" in result.stderr
    assert not result.stdout
    assert not result.strace_handoff
    assert json.loads(capture.read_bytes())["argv"] == [str(binary), "--version"]


def test_pi_launch_discovers_extensions_without_opening_agent_secrets(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, configured_repo: Path
) -> None:
    henv = boundary_env
    extension = create_pi_fixture_extension(henv.pi_agent_dir / "extensions" / "boundary")
    extension = extension.rename(extension.with_suffix(".ts"))
    machine = henv.sheba_config_dir / "host.toml"
    with machine.open("a", encoding="utf-8") as config:
        config.write(
            """
[plugins.boundary]
host = "pi"
native_ref = "ext:boundary"
visibility = "public"
enabled_by_default = true
"""
        )

    result = _launch_boundary_host(audit_cli, henv, configured_repo, "pi", "--mode", "rpc")

    assert result.returncode == 0, result.stderr
    capture = json.loads((henv.root / "pi-launch.json").read_bytes())
    argv = capture["argv"]
    assert [value for flag, value in zip(argv, argv[1:], strict=False) if flag == "-e"] == [
        str(extension)
    ]
    assert capture["env"]["PI_CODING_AGENT_DIR"] == str(henv.pi_agent_dir)


def test_pi_launch_rejects_hardlink_alias_of_disabled_managed_extension(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, configured_repo: Path
) -> None:
    henv = boundary_env
    extension = create_pi_fixture_extension(henv.pi_agent_dir / "extensions" / "disabled-boundary")
    extension = extension.rename(extension.with_suffix(".ts"))
    alias = configured_repo / "alternate-extension.ts"
    os.link(extension, alias)
    with (henv.sheba_config_dir / "host.toml").open("a", encoding="utf-8") as machine:
        machine.write(
            """
[plugins.disabled-boundary]
host = "pi"
native_ref = "ext:disabled-boundary"
visibility = "public"
enabled_by_default = false
"""
        )

    result = _launch_boundary_host(
        audit_cli,
        henv,
        configured_repo,
        "pi",
        "--mode",
        "rpc",
        "-e",
        alias.name,
        forbidden_paths=(extension, alias),
    )

    assert result.returncode == 4, result.stderr
    assert "caller extension matches an unauthorized or disabled Sheba plugin" in result.stderr
    assert not result.stdout
    assert not result.strace_handoff
    assert not (henv.root / "pi-launch.json").exists()


@pytest.mark.parametrize(
    ("visibility", "enabled"),
    [
        pytest.param("public", False, id="disabled"),
        pytest.param("granted-projects", True, id="unauthorized"),
    ],
)
def test_pi_launch_rejects_package_directory_loading_blocked_extension(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    configured_repo: Path,
    visibility: str,
    enabled: bool,
) -> None:
    henv = boundary_env
    package = configured_repo / "extension-package"
    extension = create_pi_fixture_extension(package / "src")
    extension = extension.rename(extension.with_suffix(".ts"))
    (package / "package.json").write_text(
        json.dumps({"name": "boundary-extension", "pi": {"extensions": ["./src/index.ts"]}}),
        encoding="utf-8",
    )
    with (henv.sheba_config_dir / "host.toml").open("a", encoding="utf-8") as machine:
        machine.write(
            f"""
[plugins.package-extension]
host = "pi"
native_ref = {json.dumps(str(extension))}
visibility = "{visibility}"
enabled_by_default = {json.dumps(enabled)}
"""
        )

    result = _launch_boundary_host(
        audit_cli, henv, configured_repo, "pi", "-e", package.name, forbidden_paths=(extension,)
    )

    assert result.returncode == 4, result.stderr
    assert "caller extension matches an unauthorized or disabled Sheba plugin" in result.stderr
    assert not result.stdout
    _assert_host_not_executed(result, henv, "pi")


@pytest.mark.parametrize("action", ["check", "doctor", "run"])
@pytest.mark.parametrize(
    "discovery", ["explicit", "automatic", "named", "hardlink", "package-hardlink"]
)
def test_pi_rpc_never_opens_unauthorized_footer_sized_extension(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    configured_repo: Path,
    action: str,
    discovery: str,
) -> None:
    henv = boundary_env
    extensions = henv.pi_agent_dir / "extensions"
    extensions.mkdir(exist_ok=True)
    blocked = (
        extensions if discovery in {"automatic", "named"} else configured_repo
    ) / "restricted.ts"
    ref = "ext:restricted" if discovery == "named" else str(blocked)
    if discovery == "package-hardlink":
        package = configured_repo / "restricted"
        package.mkdir()
        blocked = package / "index.ts"
        ref = str(package)
    blocked.write_bytes(b"x" * 6588)
    if discovery in {"hardlink", "package-hardlink"}:
        (extensions / "copy.ts").hardlink_to(blocked)
    info = blocked.stat()
    with (henv.sheba_config_dir / "host.toml").open("a", encoding="utf-8") as machine:
        machine.write(f"""
[plugins.restricted]
host = "pi"
native_ref = {json.dumps(ref)}
visibility = "granted-projects"
enabled_by_default = true
""")

    args = (
        ("run", "pi", "--", "--mode=rpc")
        if action == "run"
        else (action, "--host=pi", "--surface=t3-rpc", "--json")
    )
    result = audit_cli(
        *args,
        cwd=configured_repo,
        stop_at_binary=(henv.root / "tools" / "pi").resolve() if action == "run" else None,
        forbidden_paths=(blocked,),
        forbidden_identities=((info.st_dev, info.st_ino),),
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("action", ["run", "_launch"])
def test_private_instance_grant_error_omits_identifier(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, configured_repo: Path, action: str
) -> None:
    private_root = boundary_env.root / "instance"
    private_root.mkdir(mode=0o700)
    with (boundary_env.sheba_config_dir / "host.toml").open("a", encoding="utf-8") as machine:
        machine.write(f"""
[hosts.pi.instances.confidential]
root_dir = {json.dumps(str(private_root))}
visibility = "granted-projects"
[profiles.pi-restricted]
host = "pi"
instance_id = "confidential"
""")
    host = "pi" if action == "run" else "--host=pi"
    result = audit_cli(
        action,
        host,
        "--profile=pi-restricted",
        cwd=configured_repo,
        forbidden_values=("confidential", "pi-restricted"),
    )
    assert result.returncode == 4 and not result.stdout
    assert "grant" in result.stderr


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("output_args", [(), ("--json",)], ids=["text", "json"])
def test_surface_diagnostics_redact_identifiers_in_all_sections(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    configured_repo: Path,
    command: str,
    output_args: tuple[str, ...],
) -> None:
    root = boundary_env.root / "pi-key-sample"
    root.mkdir(mode=0o700)
    skill = boundary_env.sheba_config_dir / "redaction-fixture"
    license_dir = skill / "pi-key-sample"
    license_dir.mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        "---\nname: redaction-fixture\ndescription: Fixture skill\n---\n"
    )
    (license_dir / "LICENSE").write_text("fixture license\n")
    with (boundary_env.sheba_config_dir / "host.toml").open("a", encoding="utf-8") as machine:
        machine.write(f"""
[hosts.pi.instances.pi-key-sample]
root_dir = {json.dumps(str(root))}
visibility = "public"
[plugins.key-sample]
host = "pi"
native_ref = "ext:disabled"
visibility = "public"
enabled_by_default = false
[plugins.key-enabled]
host = "pi"
native_ref = "ext:enabled"
visibility = "public"
enabled_by_default = true
[profiles.pi-key-sample]
host = "pi"
instance_id = "pi-key-sample"
plugins_disable = ["key-sample"]
[rules.pi-key-sample]
text = "fixture rule"
visibility = "public"
enabled_by_default = true
[skills.redaction-fixture]
path = "redaction-fixture"
visibility = "public"
enabled_by_default = true
""")
    result = audit_cli(
        command,
        "--host=pi",
        "--profile=pi-key-sample",
        "--surface=t3-rpc",
        *output_args,
        cwd=configured_repo,
        forbidden_values=("key-sample", "key-enabled"),
    )
    assert result.returncode == 0, result.stderr
    if output_args:
        report = json.loads(result.stdout)
        assert report["profile"] == "<redacted>"
        assert report["declared"]["plugins_enabled"] == ["<redacted>"]
        assert report["declared"]["plugins_disabled"] == ["<redacted>"]
        assert any(item["id"] == "<redacted>" for item in report["resources"]["effective"])
        skill_report = next(
            item for item in report["resources"]["effective"] if item["id"] == "redaction-fixture"
        )
        assert skill_report["footprint"]["license_files"] == ["<redacted>/LICENSE"]
        assert any(path.endswith("/<redacted>") for path in report["on_disk"]["affected_instances"])


def test_reused_daemon_private_instance_error_omits_identifier(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, configured_repo: Path
) -> None:
    private_root = boundary_env.root / "codex-confidential"
    private_root.mkdir(mode=0o700)
    with (boundary_env.sheba_config_dir / "host.toml").open("a", encoding="utf-8") as machine:
        machine.write(f"""
[hosts.codex.instances.confidential]
root_dir = {json.dumps(str(private_root))}
visibility = "granted-projects"
[profiles.codex-restricted]
host = "codex"
instance_id = "confidential"
""")
    launch = audit_cli(
        "run",
        "codex",
        "--profile=codex-restricted",
        "--",
        "app-server",
        cwd=configured_repo,
        forbidden_values=("confidential",),
    )
    assert launch.returncode == 4 and not launch.stdout
    assert "reused_daemon_requires_public:instance:<redacted>" in launch.stderr

    doctor = audit_cli(
        "doctor",
        "--host=codex",
        "--profile=codex-restricted",
        "--surface=codex-app-server",
        "--json",
        cwd=configured_repo,
        forbidden_values=("confidential",),
    )
    assert doctor.returncode == 4
    assert "reused_daemon_requires_public:instance:<redacted>" in doctor.stderr


@pytest.mark.parametrize("output_args", [(), ("--json",)], ids=["text", "json"])
def test_runtime_observed_evidence_redacts_credential_shaped_identifiers(
    boundary_env: HermeticEnv,
    output_args: tuple[str, ...],
) -> None:
    repo = init_git_repo(boundary_env.root / "pi-key-sample", env=boundary_env.env)
    boundary_env.write_host_toml("""
[providers.pi-key-sample]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://public.example.invalid/v1"
visibility = "public"
hosts = ["pi"]

[models.pi-key-sample]
provider = "pi-key-sample"
remote_id = "pi-key-sample"
visibility = "public"
hosts = ["pi"]

[rules.pi-key-sample]
text = "fixture rule"
visibility = "public"
enabled_by_default = true
hosts = ["pi"]
""")
    evidence = json.dumps(
        {
            "schema_version": 1,
            "host": "pi",
            "entry": "standalone",
            "session_id": "sess-1",
            "cwd": str(repo),
            "provider": "pi-key-sample",
            "model": "pi-key-sample",
            "resources": [
                {
                    "kind": "rule",
                    "id": "pi-key-sample",
                    "projected": "passed",
                    "enumerated": "passed",
                    "selected": "passed",
                }
            ],
        }
    )
    from conftest import run_sheba_subprocess

    result = run_sheba_subprocess(
        [
            "check",
            "--host=pi",
            "--entry=standalone",
            "--model=pi-key-sample",
            "--surface=t3-rpc",
            "--evidence",
            "-",
            *output_args,
        ],
        boundary_env.env,
        cwd=repo,
        stdin_text=evidence,
    )
    assert result.returncode == 0, result.stderr
    assert "key-sample" not in result.stdout + result.stderr
    if output_args:
        runtime = json.loads(result.stdout)["runtime_observed"]
        assert runtime["evidence_received"] is True
        assert runtime["provider"] == "<redacted>"
        assert runtime["model"] == "<redacted>"
        assert runtime["cwd"].endswith("/<redacted>")
        assert runtime["resources"][0]["id"] == "<redacted>"


@pytest.mark.parametrize(
    "manifest_kind", ["malformed", "unsafe-symlink", "extension-glob", "conditional-exports"]
)
def test_pi_launch_rejects_unverifiable_package_entry_points(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    canaries: CanaryFiles,
    configured_repo: Path,
    manifest_kind: str,
) -> None:
    henv = boundary_env
    blocked = configured_repo / "blocked-extension.js"
    blocked.write_text("export default function () {}\n", encoding="utf-8")
    with (henv.sheba_config_dir / "host.toml").open("a", encoding="utf-8") as machine:
        machine.write(
            f"""
[plugins.blocked-extension]
host = "pi"
native_ref = {json.dumps(str(blocked))}
visibility = "public"
enabled_by_default = false
"""
        )

    package = configured_repo / "extension-package"
    package.mkdir()
    manifest = package / "package.json"
    if manifest_kind == "malformed":
        manifest.write_text('{"name":', encoding="utf-8")
    elif manifest_kind == "unsafe-symlink":
        manifest.symlink_to(canaries.pi_auth)
    elif manifest_kind == "extension-glob":
        (package / "ext").mkdir()
        (package / "ext" / "escape.js").symlink_to(blocked)
        manifest.write_text(json.dumps({"pi": {"extensions": ["./ext/*.js"]}}), encoding="utf-8")
    else:
        (package / "escape.js").symlink_to(blocked)
        manifest.write_text(json.dumps({"exports": {"import": "./escape.js"}}), encoding="utf-8")

    result = _launch_boundary_host(
        audit_cli, henv, configured_repo, "pi", "-e", package.name, forbidden_paths=(blocked,)
    )

    assert result.returncode == 4, result.stderr
    assert not result.stdout
    _assert_host_not_executed(result, henv, "pi")


@pytest.mark.parametrize(
    ("declared_extensions", "escape"),
    [
        pytest.param(False, True, id="convention-symlink"),
        pytest.param(True, False, id="manifest-directory"),
        pytest.param(True, True, id="manifest-directory-symlink"),
    ],
)
def test_pi_launch_checks_package_extension_directories(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    canaries: CanaryFiles,
    configured_repo: Path,
    declared_extensions: bool,
    escape: bool,
) -> None:
    package = configured_repo / "extension-package"
    extensions = package / "extensions"
    extensions.mkdir(parents=True)
    if declared_extensions:
        (package / "package.json").write_text(
            json.dumps({"pi": {"extensions": ["./extensions"]}}), encoding="utf-8"
        )
    else:
        (package / "index.js").write_text("export default function () {}\n", encoding="utf-8")
    if escape:
        name = "evil.js" if declared_extensions else "widget.js"
        (extensions / name).symlink_to(canaries.pi_auth)
    else:
        (extensions / "widget.js").write_text("export default function () {}\n", encoding="utf-8")

    result = _launch_boundary_host(
        audit_cli, boundary_env, configured_repo, "pi", "-e", package.name
    )

    if escape:
        assert result.returncode == 4, result.stderr
        assert not result.stdout
        _assert_host_not_executed(result, boundary_env, "pi")
    else:
        assert result.returncode == 0, result.stderr
        assert result.stdout == "pi handoff\n"


@pytest.mark.parametrize("manifest_directory", [False, True], ids=["top-level", "manifest-entry"])
def test_pi_launch_checks_siblings_of_package_main(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    configured_repo: Path,
    manifest_directory: bool,
) -> None:
    package = configured_repo / "extension-package"
    directory = package / "sub" if manifest_directory else package
    directory.mkdir(parents=True)
    if manifest_directory:
        (package / "package.json").write_text(
            json.dumps({"pi": {"extensions": ["./sub"]}}), encoding="utf-8"
        )
    (directory / "package.json").write_text(json.dumps({"main": "first.js"}), encoding="utf-8")
    (directory / "first.js").write_text("export default function () {}\n", encoding="utf-8")
    outside = boundary_env.root / "outside.js"
    outside.write_text(CANARY_AUTH_TOKEN, encoding="utf-8")
    (directory / "second.js").symlink_to(outside)

    result = _launch_boundary_host(
        audit_cli,
        boundary_env,
        configured_repo,
        "pi",
        "-e",
        package.name,
        forbidden_paths=(outside,),
    )

    assert result.returncode == 4, result.stderr
    assert "Pi extension package entry points cannot be verified" in result.stderr
    assert not result.stdout
    _assert_host_not_executed(result, boundary_env, "pi")


def test_pi_launch_allows_manifest_glob_matching_an_empty_directory(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, configured_repo: Path
) -> None:
    package = configured_repo / "extension-package"
    (package / "docs").mkdir(parents=True)
    (package / "ext.js").write_text("export default function () {}\n", encoding="utf-8")
    (package / "package.json").write_text(
        json.dumps({"pi": {"extensions": ["./*"]}}), encoding="utf-8"
    )

    result = _launch_boundary_host(
        audit_cli, boundary_env, configured_repo, "pi", "-e", package.name
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout == "pi handoff\n"


@pytest.mark.parametrize(
    "manifest",
    [
        pytest.param({"main": "./entry.js"}, id="main"),
        pytest.param({"exports": {".": {"import": "./entry.js"}}}, id="root-exports"),
        pytest.param({"exports": {"import": "./entry.js"}}, id="conditional-exports"),
    ],
)
@pytest.mark.parametrize("escape", [False, True], ids=["valid-entry", "escaping-symlink"])
def test_pi_launch_checks_nested_package_entry_points(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    configured_repo: Path,
    manifest: dict[str, object],
    escape: bool,
) -> None:
    package = configured_repo / "extension-package"
    nested = package / "extensions" / "subpkg"
    nested.mkdir(parents=True)
    (nested / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
    entry = nested / "entry.js"
    outside = boundary_env.root / "outside.js"
    if escape:
        # A valid sibling must not mask an unsafe declared entry.
        (nested.parent / "ext.js").write_text("export default function () {}\n", encoding="utf-8")
        outside.write_text(CANARY_AUTH_TOKEN, encoding="utf-8")
        entry.symlink_to(outside)
    else:
        entry.write_text("export default function () {}\n", encoding="utf-8")

    result = _launch_boundary_host(
        audit_cli,
        boundary_env,
        configured_repo,
        "pi",
        "-e",
        package.name,
        forbidden_paths=(outside,) if escape else (),
    )

    if escape:
        assert result.returncode == 4, result.stderr
        assert "Pi extension package entry points cannot be verified" in result.stderr
        assert not result.stdout
        _assert_host_not_executed(result, boundary_env, "pi")
    else:
        assert result.returncode == 0, result.stderr
        assert result.stdout == "pi handoff\n"


def test_codex_app_server_rejects_disabled_private_plugin_in_public_config(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, configured_repo: Path
) -> None:
    henv = boundary_env
    plugin_ref = "private-boundary@private-market"
    with (henv.sheba_config_dir / "host.toml").open("a", encoding="utf-8") as machine:
        machine.write(
            f"""
[plugins.private-boundary]
host = "codex"
native_ref = "{plugin_ref}"
visibility = "granted-projects"
enabled_by_default = false
"""
        )
    public_config = henv.codex_public_home / "config.toml"
    public_config.write_text(f'[plugins."{plugin_ref}"]\nenabled = false\n', encoding="utf-8")

    result = _launch_boundary_host(
        audit_cli,
        henv,
        configured_repo,
        "codex",
        "app-server",
        "--stdio",
        forbidden_paths=(henv.codex_home / "config.toml",),
    )

    assert result.returncode == 4, result.stderr
    assert "public discovery config contains settings outside public scope" in result.stderr
    assert not result.stdout
    assert not result.strace_handoff
    assert not (henv.root / "codex-launch.json").exists()
    _assert_no_echo(result, plugin_ref, str(public_config))


def test_codex_app_server_rejects_private_native_provider_default(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, configured_repo: Path
) -> None:
    henv = boundary_env
    henv.write_global_config(_CONFIG_V1)
    (configured_repo / "sheba.toml").write_text(_CONFIG_V1, encoding="utf-8")
    provider = "private-native-provider"
    with (henv.sheba_config_dir / "host.toml").open("a", encoding="utf-8") as machine:
        machine.write(
            f"""
[providers.{provider}]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://private.example.invalid/v1"
visibility = "granted-projects"
"""
        )
    public_config = henv.codex_public_home / "config.toml"
    public_config.write_text(f'model_provider = "{provider}"\n', encoding="utf-8")

    result = _launch_boundary_host(
        audit_cli,
        henv,
        configured_repo,
        "codex",
        "app-server",
        "--stdio",
        forbidden_paths=(henv.codex_home / "config.toml",),
    )

    assert result.returncode == 4, result.stderr
    assert "public Codex config defaults to a non-public provider" in result.stderr
    assert not result.stdout
    _assert_host_not_executed(result, henv, "codex")
    _assert_no_echo(result, provider, str(public_config))


def test_codex_app_server_checks_native_model_visibility_for_its_provider(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, configured_repo: Path
) -> None:
    henv = boundary_env
    henv.write_global_config(_CONFIG_V1)
    (configured_repo / "sheba.toml").write_text(_CONFIG_V1, encoding="utf-8")
    with (henv.sheba_config_dir / "host.toml").open("a", encoding="utf-8") as machine:
        machine.write(
            """
[providers.pub_prov]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://public.example.invalid/v1"
visibility = "public"

[providers.eff_prov]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://effective.example.invalid/v1"
visibility = "public"

[models.pub_m]
provider = "pub_prov"
remote_id = "shared-id"
visibility = "public"

[models.priv_m]
provider = "eff_prov"
remote_id = "shared-id"
visibility = "granted-projects"
"""
        )
    public_config = henv.codex_public_home / "config.toml"
    public_config.write_text(
        'model_provider = "eff_prov"\nmodel = "shared-id"\n'
        "\n[model_providers.eff_prov]\n"
        'name = "Effective provider"\n'
        'base_url = "https://effective.example.invalid/v1"\n'
        'wire_api = "responses"\n',
        encoding="utf-8",
    )
    exported = audit_cli("export-bin", cwd=configured_repo)
    assert exported.returncode == 0, exported.stderr

    result = subprocess.run(
        [str(henv.sheba_bin_dir / "sheba-codex"), "app-server", "--stdio"],
        cwd=configured_repo,
        env=henv.env,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )

    assert result.returncode == 4, result.stderr
    assert "non-public model" in result.stderr
    assert not result.stdout
    assert not (henv.root / "codex-launch.json").exists()
    _assert_no_echo(result, "shared-id", "priv_m", str(public_config))


@pytest.mark.parametrize(
    "inherited", [True, False], ids=["inherited-codex-home", "default-codex-home"]
)
def test_codex_app_server_rejects_public_root_overlapping_implicit_codex_home(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, configured_repo: Path, inherited: bool
) -> None:
    henv = boundary_env
    if inherited:
        private_home = henv.root / "caller-codex-home"
        henv.env["CODEX_HOME"] = str(private_home)
    else:
        private_home = henv.codex_home
        henv.env.pop("CODEX_HOME")
    public_home = private_home / "public"
    public_home.mkdir(parents=True)
    public_config = public_home / "config.toml"
    public_config.write_text('model = "private-native-model"\n', encoding="utf-8")
    henv.write_host_toml(
        _CONFIG_V1 + f"\n[hosts.codex.public]\ncodex_home = {json.dumps(str(public_home))}\n"
    )

    result = _launch_boundary_host(
        audit_cli,
        henv,
        configured_repo,
        "codex",
        "app-server",
        "--stdio",
        forbidden_paths=(private_home / "config.toml", public_config),
    )

    assert result.returncode == 4, result.stderr
    assert "public discovery root overlaps a private Codex directory" in result.stderr
    assert not result.stdout
    assert not result.strace_handoff
    assert not (henv.root / "codex-launch.json").exists()
    _assert_no_echo(result, str(private_home), "private-native-model")


@pytest.mark.parametrize("host", ["pi", "codex"])
def test_launch_scrubs_granted_env_bindings_for_other_hosts(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, configured_repo: Path, host: str
) -> None:
    henv = boundary_env
    if host == "codex":
        _register_boundary_codex_provider(henv.codex_home)
    private_values = {
        "BOUNDARY_CODEX_PROVIDER_TOKEN": "synthetic-provider-fixture",
        "BOUNDARY_CODEX_MCP_TOKEN": "synthetic-mcp-fixture",
    }
    henv.env.update(private_values | {"BOUNDARY_UNRELATED": "retained"})
    machine = henv.sheba_config_dir / "host.toml"
    with machine.open("a", encoding="utf-8") as config:
        config.write(
            """
[providers.codex-only]
protocol = "openai-compatible"
auth_kind = "api-key"
base_url = "https://codex-only.example.invalid/v1"
env_var = "BOUNDARY_CODEX_PROVIDER_TOKEN"
visibility = "granted-projects"
hosts = ["codex"]

[mcp_env.codex-only]
env_var = "BOUNDARY_CODEX_MCP_TOKEN"
visibility = "granted-projects"
hosts = ["codex"]
"""
        )
    # Grant both bindings so host scope determines whether each value reaches the child.
    grant = audit_cli("grant", "--json", cwd=configured_repo)
    assert grant.returncode == 0, grant.stderr
    assert json.loads(grant.stdout)["scopes"] == ["*"]

    result = _launch_boundary_host(audit_cli, henv, configured_repo, host)

    assert result.returncode == 0, result.stderr
    _assert_no_echo(result, *private_values.values())
    child_env = json.loads((henv.root / f"{host}-launch.json").read_bytes())["env"]
    assert child_env["BOUNDARY_UNRELATED"] == "retained"
    if host == "pi":
        assert private_values.keys().isdisjoint(child_env)
    else:
        assert {name: child_env[name] for name in private_values} == private_values


@pytest.fixture
def endpoint_locked_repo(boundary_env: HermeticEnv, configured_repo: Path) -> Path:
    machine = boundary_env.sheba_config_dir / "host.toml"
    with machine.open("a", encoding="utf-8") as config:
        config.write(
            f"""
[providers.boundary]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "{_BOUNDARY_ORIGIN}/v1"
allowed_origins = ["{_BOUNDARY_ORIGIN}"]
visibility = "public"
"""
        )
    return configured_repo


@pytest.mark.parametrize("host", ["pi", "codex"])
def test_standalone_launch_rejects_private_ambient_root_before_reading_config(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, configured_repo: Path, host: str
) -> None:
    henv = boundary_env
    endpoint = f"{_BOUNDARY_ORIGIN}/v1"
    if host == "pi":
        root = Path(henv.env["PI_CODING_AGENT_DIR"])
        registry = root / "models.json"
        settings = root / "settings.json"
        registry.write_text(
            json.dumps({"providers": {"boundary": {"baseUrl": endpoint}}}), encoding="utf-8"
        )
        settings.write_text(
            json.dumps({"defaultProvider": "boundary", "defaultModel": "boundary-v1"}),
            encoding="utf-8",
        )
        native_paths = (registry, settings)
    else:
        root = Path(henv.env["CODEX_HOME"])
        config = root / "config.toml"
        config.write_text(
            'model_provider = "boundary"\nmodel = "boundary-v1"\n'
            f"\n[model_providers.boundary]\nbase_url = {json.dumps(endpoint)}\n",
            encoding="utf-8",
        )
        native_paths = (config,)
    # Let the environment select the root without a host-level root override.
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.boundary]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "{endpoint}"
allowed_origins = ["{_BOUNDARY_ORIGIN}"]
visibility = "public"

[hosts.{host}.instances.private]
root_dir = {json.dumps(str(root))}
visibility = "granted-projects"
"""
    )

    result = _launch_boundary_host(
        audit_cli, henv, configured_repo, host, forbidden_paths=native_paths
    )

    assert result.returncode == 4, result.stderr
    assert not result.stdout
    _assert_host_not_executed(result, henv, host)
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")


@pytest.mark.parametrize("host", ["pi", "codex"])
def test_public_profile_never_opens_the_private_binary_root(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, repo: Path, host: str
) -> None:
    henv = boundary_env
    private_root = henv.root / "private-instance"
    private_root.mkdir(mode=0o700)
    capture = henv.root / f"{host}-launch.json"
    version = "pi 1.10.0" if host == "pi" else _HOST_VERSIONS["codex"]
    binary = make_fake_host_binary(
        private_root / "bin", host, capture, version_text=version, extra_stdout="native handoff\n"
    )
    manifest = private_root / "codex-package.json"
    if host == "codex":
        manifest.write_text(
            json.dumps(
                {
                    "layoutVersion": 1,
                    "variant": "codex",
                    "entrypoint": "bin/codex",
                    "version": "0.179.0",
                }
            ),
            encoding="utf-8",
        )
    else:
        (private_root / "package.json").write_text(
            json.dumps(
                {
                    "name": "@earendil-works/pi-coding-agent",
                    "bin": {"pi": "./bin/pi"},
                    "version": "1.10.0",
                }
            ),
            encoding="utf-8",
        )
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

[profiles.private-instance]
host = "{host}"
instance_id = "private"
"""
    )
    public_args = ("--host", host, "--profile", "public-instance")
    audited = []
    for command in ("check", "doctor"):
        result = audit_cli(command, *public_args, "--json", cwd=repo)
        audited.append(result)
        assert result.returncode == 0, result.stderr
        report = json.loads(result.stdout)
        assert "private_instance_denied" in report["blockers"]
        assert report["readiness"]["host_binary"] == {"status": "unverified", "version": None}

    ungranted = audit_cli("_launch", "--host", host, "--", cwd=repo, stop_at_binary=binary)
    grant = audit_cli("grant", "--scope", "instance:private", "--json", cwd=repo)
    assert grant.returncode == 0, grant.stderr
    assert json.loads(grant.stdout)["scopes"] == ["instance:private"]
    public_denied = audit_cli("_launch", *public_args, "--", cwd=repo, stop_at_binary=binary)
    for denied in (ungranted, public_denied):
        audited.append(denied)
        assert denied.returncode == 4, denied.stderr
        assert "native host binary lies inside an unauthorized private instance" in denied.stderr
        assert not denied.strace_handoff
    assert not capture.exists()
    for result in audited:
        _assert_no_readable_opens_under(result, private_root)

    if host == "codex":
        allowed_check = audit_cli(
            "check", "--host", host, "--profile", "private-instance", "--json", cwd=repo
        )
        assert allowed_check.returncode == 0, allowed_check.stderr
        host_binary = json.loads(allowed_check.stdout)["readiness"]["host_binary"]
        assert host_binary == {"status": "available", "version": "0.179.0"}
        assert any(event.resolved_path == str(manifest) for event in allowed_check.audit_events)
        if allowed_check.strace_available:
            assert str(manifest) in allowed_check.strace_opens
        assert not capture.exists()
        audited.append(allowed_check)

    allowed = audit_cli(
        "_launch",
        "--host",
        host,
        "--profile",
        "private-instance",
        "--",
        cwd=repo,
        stop_at_binary=binary,
    )
    assert allowed.returncode == 0, allowed.stderr
    assert allowed.stdout == "native handoff\n"
    native_root_var = "PI_CODING_AGENT_DIR" if host == "pi" else "CODEX_HOME"
    assert json.loads(capture.read_bytes())["env"][native_root_var] == str(private_root)

    for result in (*audited, allowed):
        if not result.strace_available:
            pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")


@pytest.mark.parametrize("host", ["pi", "codex"])
def test_launch_checks_shim_inode_without_reading_denied_private_root(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, repo: Path, host: str
) -> None:
    henv = boundary_env
    exported = audit_cli("export-bin", "--json", cwd=repo)
    assert exported.returncode == 0, exported.stderr
    private_root = henv.root / "private-instance"
    private_root.mkdir(mode=0o700)
    alias = private_root / host
    alias.hardlink_to(henv.sheba_bin_dir / f"sheba-{host}")
    project = repo / "sheba.toml"
    project.write_text(_CONFIG_V1 + 'default_model = "unresolved-model"\n', encoding="utf-8")
    config = f"""\
[hosts.{host}]
binary = {json.dumps(str(alias))}

[hosts.{host}.instances.private]
root_dir = {json.dumps(str(private_root))}
visibility = "granted-projects"
"""
    henv.write_host_toml(config)
    args = ("_launch", "--host", host, "--")

    loop = audit_cli(*args, cwd=repo, stop_at_binary=alias, forbidden_paths=(alias,))
    assert loop.returncode == 2, loop.stderr
    assert loop.stderr == "sheba: shim recursion loop detected\n"
    assert not loop.strace_handoff

    project.unlink()
    alias.unlink()
    capture = henv.root / f"{host}-launch.json"
    binary = make_fake_host_binary(private_root, host, capture, version_text=_HOST_VERSIONS[host])
    assert binary == alias
    denied = audit_cli(*args, cwd=repo, stop_at_binary=binary)
    assert denied.returncode == 4, denied.stderr
    assert (
        denied.stderr == "sheba: native host binary lies inside an unauthorized private instance\n"
    )
    assert not denied.strace_handoff
    assert not capture.exists()

    for result in (loop, denied):
        _assert_no_readable_opens_under(result, private_root)
        if not result.strace_available:
            pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")


@pytest.mark.parametrize("drift", [False, True], ids=["allowed", "outside-allowed-origins"])
@pytest.mark.parametrize(
    ("host", "model_override"),
    [
        pytest.param("pi", False, id="pi"),
        pytest.param("pi", True, id="pi-model-override"),
        pytest.param("codex", False, id="codex"),
    ],
)
def test_launch_enforces_native_provider_endpoint_lock(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    endpoint_locked_repo: Path,
    host: str,
    model_override: bool,
    drift: bool,
) -> None:
    henv = boundary_env
    allowed = f"{_BOUNDARY_ORIGIN}/v1"
    endpoint = "https://unexpected.example.invalid/v1" if drift else allowed
    if host == "pi":
        native = henv.pi_agent_dir / "models.json"
        model = {"id": "boundary-v1"}
        if model_override:
            model["baseUrl"] = endpoint
        route = {
            "api": "openai-completions",
            "baseUrl": allowed if model_override else endpoint,
            "models": [model],
        }
        native.write_text(json.dumps({"providers": {"boundary": route}}), encoding="utf-8")
    else:
        native = henv.codex_home / "config.toml"
        native.write_text(
            'model_provider = "boundary"\nmodel = "boundary-v1"\n'
            f"\n[model_providers.boundary]\nbase_url = {json.dumps(endpoint)}\n",
            encoding="utf-8",
        )

    result = _launch_boundary_host(audit_cli, henv, endpoint_locked_repo, host)

    assert any(event.resolved_path == str(native) for event in result.audit_events)
    if result.strace_available:
        assert str(native) in result.strace_opens
    if drift:
        assert result.returncode == 2, result.stderr
        assert "endpoint" in result.stderr
        assert not result.stdout
        _assert_host_not_executed(result, henv, host)
        _assert_no_echo(result, endpoint, str(native))
    else:
        assert result.returncode == 0, result.stderr
        assert result.stdout == f"{host} handoff\n"


@pytest.mark.parametrize(
    ("registry_model", "provider_only", "blocked_provider_url"),
    [
        pytest.param("BOUNDARY-V1", False, False, id="case-insensitive-model"),
        pytest.param("boundary-*", False, False, id="model-glob"),
        pytest.param("boundary-v1", True, True, id="unset-model-provider-url"),
        pytest.param("boundary-v1", True, False, id="unset-model-model-url"),
    ],
)
def test_pi_launch_checks_model_routes_for_native_matches_and_unset_model(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    endpoint_locked_repo: Path,
    registry_model: str,
    provider_only: bool,
    blocked_provider_url: bool,
) -> None:
    henv = boundary_env
    args = ()
    if provider_only:
        henv.write_global_config(_CONFIG_V1)
        (endpoint_locked_repo / "sheba.toml").write_text(_CONFIG_V1, encoding="utf-8")
        args = ("--provider", "boundary")
    allowed = f"{_BOUNDARY_ORIGIN}/v1"
    blocked = "https://unexpected.example.invalid/v1"
    route = {
        "baseUrl": blocked if blocked_provider_url else allowed,
        "api": "openai-completions",
        "models": [{"id": registry_model, "baseUrl": allowed if blocked_provider_url else blocked}],
    }
    native = henv.pi_agent_dir / "models.json"
    native.write_text(json.dumps({"providers": {"boundary": route}}), encoding="utf-8")

    result = _launch_boundary_host(audit_cli, henv, endpoint_locked_repo, "pi", *args)

    assert result.returncode == 2, result.stderr
    assert "endpoint" in result.stderr
    assert any(event.resolved_path == str(native) for event in result.audit_events)
    assert not result.stdout
    _assert_host_not_executed(result, henv, "pi")
    _assert_no_echo(result, blocked, str(native))


@pytest.mark.parametrize(
    ("pattern", "first_model", "second_model", "name_override", "expected_exit"),
    [
        pytest.param(
            "sample",
            {"id": "sample-one", "baseUrl": f"{_BOUNDARY_ORIGIN}/one"},
            {"id": "sample-two", "baseUrl": f"{_BOUNDARY_ORIGIN}/two"},
            None,
            0,
            id="same-origin-different-paths",
        ),
        pytest.param(
            "sample", {"id": "sample "}, {"id": "sample-new"}, None, 2, id="trailing-space-in-id"
        ),
        pytest.param(
            "sample:medium:high",
            {"id": "alias", "name": "Sample model"},
            {"id": "sample-20250929"},
            None,
            0,
            id="recursive-thinking-suffixes-and-alias-tier",
        ),
        pytest.param(
            "sample:high",
            {"id": "sample:high-new"},
            {"id": "sample"},
            None,
            0,
            id="full-pattern-first",
        ),
        pytest.param(
            "sample",
            {"id": "unrelated-first"},
            {"id": "unrelated-second"},
            "Sample model",
            2,
            id="effective-display-name",
        ),
    ],
)
def test_pi_launch_checks_partial_models_in_the_winning_tier(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    endpoint_locked_repo: Path,
    pattern: str,
    first_model: dict[str, str],
    second_model: dict[str, str],
    name_override: str | None,
    expected_exit: int,
) -> None:
    henv = boundary_env
    henv.write_global_config(
        _CONFIG_V1
        + f"""
[models.boundary-model]
provider = "boundary"
remote_id = {json.dumps(pattern)}
visibility = "public"
"""
    )
    allowed = f"{_BOUNDARY_ORIGIN}/v1"
    blocked = "https://unexpected.example.invalid/v1"
    route: dict[str, object] = {
        "baseUrl": allowed,
        "api": "openai-completions",
        "models": [
            {"baseUrl": allowed, **first_model},
            {"baseUrl": blocked, **second_model},
        ],
    }
    if name_override is not None:
        route["modelOverrides"] = {second_model["id"]: {"name": name_override}}
    native = henv.pi_agent_dir / "models.json"
    native.write_text(json.dumps({"providers": {"boundary": route}}), encoding="utf-8")

    result = _launch_boundary_host(audit_cli, henv, endpoint_locked_repo, "pi")

    assert result.returncode == expected_exit, result.stderr
    if expected_exit == 0:
        assert result.stdout == "pi handoff\n"
    else:
        assert "endpoint" in result.stderr
        assert not result.stdout
        _assert_host_not_executed(result, henv, "pi")
    _assert_no_echo(result, blocked, str(native))


def test_pi_launch_accepts_model_endpoint_inherited_from_matching_api(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, endpoint_locked_repo: Path
) -> None:
    registry = {
        "providers": {
            "boundary": {
                "apiKey": "BOUNDARY_FIXTURE_API_KEY",
                "models": [
                    {
                        "id": "first",
                        "api": "openai-completions",
                        "baseUrl": "https://unexpected.example.invalid/v1",
                    },
                    {
                        "id": "matching-api",
                        "api": "openai-responses",
                        "baseUrl": f"{_BOUNDARY_ORIGIN}/inherited",
                    },
                    {"id": "boundary-v1", "api": "openai-responses"},
                ],
            }
        }
    }
    native = boundary_env.pi_agent_dir / "models.json"
    native.write_text(json.dumps(registry), encoding="utf-8")

    result = _launch_boundary_host(audit_cli, boundary_env, endpoint_locked_repo, "pi")

    assert result.returncode == 0, result.stderr
    assert result.stdout == "pi handoff\n"


@pytest.mark.parametrize(
    ("provider_id", "second_id", "first_allowed", "provider_allowed", "expected_exit"),
    [
        pytest.param("boundary", "fallback-second", False, True, 2, id="blocked-first"),
        pytest.param("boundary", "fallback-second", True, False, 0, id="allowed-first"),
        pytest.param("openai", "gpt-6.2-sol", True, True, 2, id="blocked-built-in-default"),
        pytest.param("openai", "gpt-6.2-sol", False, True, 0, id="allowed-built-in-default"),
        pytest.param("openai", "gpt-6.2-sol", False, False, 2, id="blocked-built-in-provider-url"),
        pytest.param("openai", "fallback-second", True, False, 2, id="blocked-built-in-catalog"),
    ],
)
def test_pi_launch_checks_fallback_model_endpoint(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    endpoint_locked_repo: Path,
    provider_id: str,
    second_id: str,
    first_allowed: bool,
    provider_allowed: bool,
    expected_exit: int,
) -> None:
    henv = boundary_env
    if provider_id != "boundary":
        machine = henv.sheba_config_dir / "host.toml"
        henv.write_host_toml(
            machine.read_text(encoding="utf-8").replace(
                "[providers.boundary]", f"[providers.{provider_id}]"
            )
        )
    henv.write_global_config(
        _CONFIG_V1
        + f"""
[models.boundary-model]
provider = "{provider_id}"
remote_id = "unmatched-model"
visibility = "public"
"""
    )
    allowed = f"{_BOUNDARY_ORIGIN}/v1"
    blocked = "https://unexpected.example.invalid/v1"
    first, second = (allowed, blocked) if first_allowed else (blocked, allowed)
    route: dict[str, object] = {
        "baseUrl": allowed if provider_allowed else blocked,
        "models": [
            {"id": "fallback-first", "baseUrl": first},
            {"id": second_id, "baseUrl": second},
        ],
    }
    if provider_id == "boundary":
        route["api"] = "openai-completions"
    native = henv.pi_agent_dir / "models.json"
    native.write_text(json.dumps({"providers": {provider_id: route}}), encoding="utf-8")

    result = _launch_boundary_host(audit_cli, henv, endpoint_locked_repo, "pi")

    assert any(event.resolved_path == str(native) for event in result.audit_events)
    assert result.returncode == expected_exit, result.stderr
    if expected_exit == 0:
        assert result.stdout == "pi handoff\n"
    else:
        assert "endpoint" in result.stderr
        assert not result.stdout
        _assert_host_not_executed(result, henv, "pi")
    _assert_no_echo(result, blocked, str(native))


def test_pi_launch_rejects_builtin_model_inheriting_bundled_url(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, endpoint_locked_repo: Path
) -> None:
    henv = boundary_env
    machine = henv.sheba_config_dir / "host.toml"
    henv.write_host_toml(
        machine.read_text(encoding="utf-8").replace("[providers.boundary]", "[providers.openai]")
    )
    henv.write_global_config(
        _CONFIG_V1
        + """
[models.boundary-model]
provider = "openai"
remote_id = "gpt-5.5"
visibility = "public"
"""
    )
    native = henv.pi_agent_dir / "models.json"
    native.write_text(
        json.dumps(
            {
                "providers": {
                    "openai": {
                        "apiKey": "BOUNDARY_FIXTURE_API_KEY",
                        "models": [
                            {"id": "custom-first", "baseUrl": f"{_BOUNDARY_ORIGIN}/one"},
                            {"id": "gpt-5.5"},
                        ],
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    result = _launch_boundary_host(audit_cli, henv, endpoint_locked_repo, "pi")

    assert result.returncode == 2, result.stderr
    assert "endpoint" in result.stderr
    assert not result.stdout
    _assert_host_not_executed(result, henv, "pi")


def test_pi_launch_checks_unlisted_override_before_stripping_thinking_suffix(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, endpoint_locked_repo: Path
) -> None:
    henv = boundary_env
    machine = henv.sheba_config_dir / "host.toml"
    henv.write_host_toml(
        machine.read_text(encoding="utf-8").replace("[providers.boundary]", "[providers.openai]")
    )
    henv.write_global_config(
        _CONFIG_V1
        + """
[models.boundary-model]
provider = "openai"
remote_id = "display:high"
visibility = "public"
"""
    )
    blocked = "https://unexpected.example.invalid/v1"
    native = henv.pi_agent_dir / "models.json"
    native.write_text(
        json.dumps(
            {
                "providers": {
                    "openai": {
                        "apiKey": "BOUNDARY_FIXTURE_API_KEY",
                        "baseUrl": blocked,
                        "models": [{"id": "display", "baseUrl": f"{_BOUNDARY_ORIGIN}/one"}],
                        "modelOverrides": {"gpt-5.4": {"name": "display:high"}},
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    result = _launch_boundary_host(audit_cli, henv, endpoint_locked_repo, "pi")

    assert result.returncode == 2, result.stderr
    assert "endpoint" in result.stderr
    assert not result.stdout
    _assert_host_not_executed(result, henv, "pi")
    _assert_no_echo(result, blocked, str(native))


def test_pi_launch_ignores_stale_override_for_absent_model_on_custom_provider(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, endpoint_locked_repo: Path
) -> None:
    henv = boundary_env
    henv.write_global_config(
        _CONFIG_V1
        + """
[models.boundary-model]
provider = "boundary"
remote_id = "display:high"
visibility = "public"
"""
    )
    native = henv.pi_agent_dir / "models.json"
    native.write_text(
        json.dumps(
            {
                "providers": {
                    "boundary": {
                        "api": "openai-completions",
                        "apiKey": "BOUNDARY_FIXTURE_API_KEY",
                        "models": [
                            {"id": "seed", "baseUrl": f"{_BOUNDARY_ORIGIN}/v1"},
                            {"id": "display"},
                            {
                                "id": "display-other",
                                "baseUrl": "https://unexpected.example.invalid/v1",
                            },
                        ],
                        "modelOverrides": {"absent-model": {"name": "display:high"}},
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    result = _launch_boundary_host(audit_cli, henv, endpoint_locked_repo, "pi")

    assert result.returncode == 0, result.stderr
    assert result.stdout == "pi handoff\n"


@pytest.mark.parametrize(
    ("command", "options", "exit_codes"),
    [
        ("claim", ("--accept-current",), (4,)),
        ("release", (), (0, 4)),
        ("sync", (), (0, 4)),
        ("recover", (), (0,)),
    ],
    ids=["claim", "release", "sync", "recover"],
)
def test_registered_native_commands_keep_canaries_closed_on_safe_paths(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    configured_repo: Path,
    command: str,
    options: tuple[str, ...],
    exit_codes: tuple[int, ...],
) -> None:
    probe = audit_cli(command, "--help", cwd=configured_repo)
    if probe.returncode == 2:
        pytest.skip(f"{command} is not registered")
    assert probe.returncode == 0, probe.stderr

    # With no baseline, claim --accept-current refuses and release/recover have no work.
    # Sync sees different declared settings, with neither write admission nor confirmation.
    settings = configured_repo / ".pi" / "settings.json"
    before = settings.read_bytes()
    result = audit_cli(command, *options, "--host", "pi", "--cwd", str(configured_repo))
    assert result.returncode in exit_codes, result.stderr
    assert settings.read_bytes() == before
    assert not (boundary_env.sheba_state_dir / "v1" / "ledger.json").exists()


def _seed_pending_pi_sync(henv: HermeticEnv, repo: Path, settings: Path) -> None:
    relative_path = settings.relative_to(repo).as_posix()
    root, git_dir = str(repo.resolve()), str((repo / ".git").resolve())
    key = compute_target_key(root, git_dir, relative_path)
    txid = "1" * 16
    staged = settings.with_name(f".sheba-tmp-{key[:8]}-{txid}")
    next_fields = {"defaultProvider": "boundary", "defaultModel": "boundary-v1"}
    data = json.loads(settings.read_bytes()) | next_fields
    staged.write_text(json.dumps(data), encoding="utf-8")
    staged.chmod(0o600)
    parent_info, pre_info, staged_info = settings.parent.stat(), settings.stat(), staged.stat()
    pending = PendingIntent(
        txid=txid,
        parent_dev=parent_info.st_dev,
        parent_ino=parent_info.st_ino,
        pre_exists=True,
        pre_dev=pre_info.st_dev,
        pre_ino=pre_info.st_ino,
        pre_digest=sha256_bytes(settings.read_bytes()),
        expected_digest=sha256_bytes(staged.read_bytes()),
        staged_dev=staged_info.st_dev,
        staged_ino=staged_info.st_ino,
        temp_name=staged.name,
        next_fields={
            f"/{name}": FieldBaseline(
                f"/{name}", JsonValueType.STRING, normalize_json_sha256(value)
            )
            for name, value in next_fields.items()
        },
    )
    target = LedgerTarget(
        key, root, git_dir, relative_path, pre_info.st_dev, pre_info.st_ino, pending=pending
    )
    ledger = henv.sheba_state_dir / "v1" / "ledger.json"
    henv.sheba_state_dir.mkdir(mode=0o700, exist_ok=True)
    ledger.parent.mkdir(mode=0o700, exist_ok=True)
    ledger.write_text(
        json.dumps({"schema_version": 1, "targets": {key: asdict(target)}}), encoding="utf-8"
    )
    ledger.chmod(0o600)


def _install_pinned_pi(
    henv: HermeticEnv,
    *,
    directory: Path | None = None,
    capture: Path | None = None,
    extra_stdout: str = "",
) -> Path:
    tools = directory if directory is not None else henv.root / "tools"
    binary = make_fake_host_binary(
        tools, "pi", capture, version_text="pi 1.10.0", extra_stdout=extra_stdout
    )
    (tools / "package.json").write_text(
        json.dumps(
            {
                "name": "@earendil-works/pi-coding-agent",
                "version": "1.10.0",
                "bin": {"pi": "./pi"},
            }
        ),
        encoding="utf-8",
    )
    return binary


@pytest.mark.parametrize("private_location", ["worktree", "cwd"])
@pytest.mark.parametrize(
    ("command", "target"),
    [
        pytest.param("check", "settings.json", id="check"),
        pytest.param("sync", "settings.json", id="sync-settings"),
        pytest.param("sync", "models.json", id="sync-registry-preview"),
        pytest.param("recover", "settings.json", id="pending-recover"),
    ],
)
def test_pi_commands_keep_ungranted_project_instance_roots_closed(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    configured_repo: Path,
    private_location: str,
    command: str,
    target: str,
) -> None:
    henv = boundary_env
    _install_pinned_pi(henv)
    cwd = configured_repo / "sub"
    cwd.mkdir()
    worktree_pi = configured_repo / ".pi"
    private = worktree_pi if private_location == "worktree" else cwd / ".pi"
    private.mkdir(mode=0o700, exist_ok=True)
    settings = worktree_pi / "settings.json"
    registry = worktree_pi / "models.json"
    for root in {worktree_pi, private}:
        (root / registry.name).write_text('{"providers": {}}\n', encoding="utf-8")
    options = ("--yes",) if command == "sync" else ()
    args = (command, "--host", "pi", "--json", *options)
    if target == "models.json":
        # With only a registry in the worktree, sync ordinarily reads it for a preview.
        settings.unlink()
        preview = audit_cli(*args, cwd=cwd)
        assert preview.returncode == 4, preview.stderr
        assert json.loads(preview.stdout)["status"] == "preview"
        assert any(event.resolved_path == str(registry) for event in preview.audit_events)
        assert str(registry) in preview.strace_opens or not preview.strace_available
    else:
        if private_location == "cwd":
            (private / settings.name).write_bytes(settings.read_bytes())
        if command == "recover":
            _seed_pending_pi_sync(henv, configured_repo, settings)

    machine_path = henv.sheba_config_dir / "host.toml"
    henv.write_host_toml(
        machine_path.read_text(encoding="utf-8")
        + f"\n[hosts.pi.instances.private]\nroot_dir = {json.dumps(str(private))}\n"
        + 'visibility = "granted-projects"\n'
    )
    before = _snapshot(henv)

    result = audit_cli(*args, cwd=cwd)

    _assert_no_readable_opens_under(result, private)
    _assert_no_write_opens(result)
    _assert_snapshot_preserved(henv, before)
    if command == "check":
        assert result.returncode == 0, result.stderr
        report = json.loads(result.stdout)
        assert "private_instance_denied" in report["blockers"]
        assert report["on_disk"]["config_observe_status"] == "unverified"
    else:
        assert result.returncode == 4, (result.stdout, result.stderr)
        assert json.loads(result.stderr)["error"]["code"] == "private_instance_denied"
        assert not result.stdout
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")


@pytest.mark.parametrize("command", ["sync", "recover"])
@pytest.mark.parametrize("visibility", ["granted-projects", "project-opt-in"])
@pytest.mark.parametrize("ambient", [False, True], ids=["unselected", "ambient"])
def test_pi_native_operations_keep_private_instance_roots_closed(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    configured_repo: Path,
    command: str,
    visibility: str,
    ambient: bool,
) -> None:
    henv = boundary_env
    binary = _install_pinned_pi(henv)
    private = henv.root / "private-pi"
    private.mkdir(mode=0o700)
    henv.write_host_toml(
        _CONFIG_V1
        + f"""
[hosts.pi]
binary = {json.dumps(str(binary))}

[hosts.pi.instances.private]
root_dir = {json.dumps(str(private))}
visibility = "{visibility}"
"""
    )
    registries = ("models.json", "models-store.json")
    for root in (henv.pi_agent_dir, private):
        (root / "models.json").write_text('{"providers":{}}\n', encoding="utf-8")
        (root / "models-store.json").write_text("{}\n", encoding="utf-8")
    (private / "settings.json").write_text("{}\n", encoding="utf-8")
    if ambient:
        henv.env["PI_CODING_AGENT_DIR"] = str(private)

    settings = configured_repo / ".pi" / "settings.json"
    settings.write_text('{"theme":"dark"}\n', encoding="utf-8")
    if command == "recover":
        # A no-op recovery would return before reading the affected registries.
        _seed_pending_pi_sync(henv, configured_repo, settings)
    before = _snapshot_tree(settings.parent)
    options = ("--yes",) if command == "sync" else ()

    result = audit_cli(
        command,
        "--host",
        "pi",
        "--json",
        *options,
        cwd=configured_repo,
        forbidden_paths=tuple(private / filename for filename in registries),
    )

    _assert_no_readable_opens_under(result, private)
    assert result.returncode == (4 if ambient else 0), (result.stdout, result.stderr)
    if ambient:
        assert _snapshot_tree(settings.parent) == before
    else:
        status = "committed" if command == "sync" else "rolled_back"
        assert json.loads(result.stdout)["status"] == status

    for layer, events in (
        ("Python audit hook", result.audit_events),
        ("strace", result.strace_events),
    ):
        if layer == "strace" and not result.strace_available:
            continue
        opened = {Path(event.resolved_path or event.path) for event in events}
        if ambient:
            assert not any(path.is_relative_to(private) for path in opened), layer
        else:
            # Check that both audit layers saw the authorized registry scan.
            assert {henv.pi_agent_dir / filename for filename in registries} <= opened, layer
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")


def _assert_redacted_error(
    result: DualAuditResult, exit_codes: tuple[int, ...], *forbidden: str
) -> None:
    _assert_no_echo(result, *forbidden)
    assert result.returncode in exit_codes, result.stderr
    error = json.loads(result.stderr)["error"]
    assert error["code"] != "invalid_arguments"
    assert error["message"]


def test_relative_state_root_in_protected_cwd_is_rejected_before_open(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, canaries: CanaryFiles, repo: Path
) -> None:
    protected = canaries.pi_session.parent
    state_home = "relative-state"
    state_dir = protected / state_home / "sheba"
    state_dir.mkdir(mode=0o700, parents=True)
    state_dir.chmod(0o700)
    ledger = state_dir / "v1" / "ledger.json"
    ledger.parent.mkdir(mode=0o700)
    ledger.write_text(json.dumps({"schema_version": 1, "targets": {}}), encoding="utf-8")
    ledger.chmod(0o600)
    # Keep interpreter import discovery out of the protected process cwd.
    boundary_env.env.update(XDG_STATE_HOME=state_home, PYTHONSAFEPATH="1")

    result = audit_cli(
        "check", "--cwd", str(repo), "--json", cwd=protected, forbidden_paths=(ledger,)
    )

    _assert_redacted_error(result, (4,), str(protected))
    assert json.loads(result.stderr)["error"]["code"] == "unsafe_path"
    _assert_no_write_opens(result)


@pytest.mark.parametrize("storage", ["sessions", "keyrings"])
def test_gitfile_cannot_point_into_protected_storage(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, canaries: CanaryFiles, storage: str
) -> None:
    protected = canaries.pi_session.parent if storage == "sessions" else canaries.keychain.parent
    (protected / "commondir").write_text(".\n", encoding="utf-8")
    worktree = boundary_env.root / "untrusted-worktree"
    worktree.mkdir()
    (worktree / ".git").write_text(f"gitdir: {protected}\n", encoding="utf-8")

    result = audit_cli("check", "--host", "pi", "--json", cwd=worktree)

    _assert_redacted_error(result, (2, 4), str(protected))
    assert json.loads(result.stderr)["error"]["code"] == "unsafe_path"
    _assert_no_write_opens(result)


@pytest.mark.parametrize("target", ["config_dir", "bin_dir"])
def test_cli_rejects_symlinked_config_and_bin_roots(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, configured_repo: Path, target: str
) -> None:
    henv = boundary_env
    outside = henv.root / "real-root"
    if target == "config_dir":
        root = henv.sheba_config_dir
        command = ("check", "--host", "pi", "--json")
        forbidden_paths = (outside / "host.toml",)
    else:
        root = henv.sheba_bin_dir
        root.mkdir(mode=0o700)
        command = ("export-bin", "--bin-dir", str(root), "--json")
        forbidden_paths = ()
    root.rename(outside)
    root.symlink_to(outside, target_is_directory=True)
    before = _snapshot(henv)

    result = audit_cli(*command, cwd=configured_repo, forbidden_paths=forbidden_paths)

    _assert_redacted_error(result, (2,), str(root), str(outside))
    _assert_no_write_opens(result)
    _assert_snapshot_preserved(henv, before)


def test_launch_rejects_symlinked_codex_home(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, configured_repo: Path
) -> None:
    henv = boundary_env
    henv.write_host_toml(_CONFIG_V1)  # Select the home through CODEX_HOME.
    outside = henv.root / "real-codex-home"
    henv.codex_home.rename(outside)
    henv.codex_home.symlink_to(outside, target_is_directory=True)

    result = _launch_boundary_host(
        audit_cli, henv, configured_repo, "codex", forbidden_paths=(outside / "config.toml",)
    )

    assert result.returncode == 2, result.stderr
    assert result.stderr.startswith("sheba: ")
    assert not result.stdout
    assert not result.strace_handoff
    _assert_no_echo(result, str(henv.codex_home), str(outside))


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("json_output", [True, False], ids=["json", "text"])
@pytest.mark.parametrize(
    "suffix",
    [
        pytest.param("", id="plain"),
        pytest.param("?view=1", id="query"),
        pytest.param("#section", id="fragment"),
        pytest.param("?token={query_token}", id="token-query"),
    ],
)
def test_diagnostics_redact_matched_evidence_session_urls_with_dual_audit(
    audit_cli: AuditCLI, repo: Path, command: str, json_output: bool, suffix: str
) -> None:
    path_token = "a1b2c3d4" * 5
    query_token = "d4c3b2a1" * 5
    session_id = (
        f"https://sessions.example.invalid/{path_token}{suffix.format(query_token=query_token)}"
    )
    evidence = {
        "schema_version": 1,
        "entry": "sheba-pi",
        "host": "pi",
        "cwd": str(repo),
        "session_id": session_id,
        "provider": "boundary",
        "model": "boundary-model",
        "capability_supported": True,
    }
    output_args = ("--json",) if json_output else ()

    result = audit_cli(
        command,
        "--host",
        "pi",
        "--evidence",
        "-",
        *output_args,
        cwd=repo,
        stdin_text=json.dumps(evidence),
    )

    assert result.returncode == 0, result.stderr
    _assert_no_echo(result, path_token, query_token)
    if json_output:
        runtime = json.loads(result.stdout)["runtime_observed"]
        assert runtime["evidence_received"] is True
        assert runtime["status"] == "passed"
        assert runtime["session_id"] == "<redacted>"
    else:
        assert "Runtime observed passed" in result.stdout
        assert "session '<redacted>'" in result.stdout
    _assert_no_write_opens(result)
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")


def test_supported_evidence_rejects_explicit_null_unmet_reason(
    audit_cli: AuditCLI, configured_repo: Path
) -> None:
    args = ("check", "--host", "pi", "--evidence", "-", "--json")
    evidence = {
        "schema_version": 1,
        "entry": "sheba-pi",
        "host": "pi",
        "cwd": str(configured_repo),
        "session_id": "boundary-fixture-session",
        "provider": "boundary",
        "model": "boundary-model",
        "capability_supported": True,
    }
    valid = audit_cli(*args, cwd=configured_repo, stdin_text=json.dumps(evidence))
    assert valid.returncode == 0, valid.stderr
    assert json.loads(valid.stdout)["runtime_observed"]["evidence_received"] is True

    result = audit_cli(
        *args, cwd=configured_repo, stdin_text=json.dumps(evidence | {"unmet_reason": None})
    )

    _assert_redacted_error(result, (2,), evidence["session_id"])
    assert json.loads(result.stderr)["error"]["code"] == "invalid_evidence"
    _assert_no_write_opens(result)


@pytest.mark.parametrize(
    ("file_mode", "dir_mode"),
    [
        pytest.param(0o644, 0o700, id="host-file-0644"),
        pytest.param(0o600, 0o755, id="config-dir-0755"),
    ],
)
def test_host_config_rejects_insecure_permissions(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    file_mode: int,
    dir_mode: int,
) -> None:
    path = boundary_env.write_host_toml(_CONFIG_V1, mode=file_mode, dir_mode=dir_mode)
    result = audit_cli("check", "--host", "pi", "--json", forbidden_paths=(path,))
    _assert_redacted_error(result, (2,), str(path), str(path.parent))


def test_host_config_rejects_plaintext_api_key_without_echo(
    audit_cli: AuditCLI, boundary_env: HermeticEnv
) -> None:
    key = "-".join(("sk", "synthetic", "boundary", "1234567890"))
    path = boundary_env.write_host_toml(
        _CONFIG_V1
        + f"""
[providers.plaintext]
protocol = "openai-compatible"
auth_kind = "api-key"
base_url = "https://boundary.example.invalid/v1"
env_var = "BOUNDARY_API_KEY"
visibility = "public"
api_key = "{key}"
"""
    )
    result = audit_cli("check", "--host", "pi", "--json")
    _assert_redacted_error(result, (2,), key, str(path))


@pytest.mark.parametrize("wrong_owner", ["file", "directory"])
def test_host_config_rejects_wrong_owner(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, wrong_owner: str
) -> None:
    marker = "synthetic-host-owner-fixture"
    path = boundary_env.write_host_toml(_CONFIG_V1 + f"# {marker}\n")
    check_args = ("check", "--json")
    result = audit_cli(*check_args)
    assert result.returncode == 0, result.stderr
    assert any(event.resolved_path == str(path) for event in result.audit_events)

    wrong_euid = os.geteuid() + 1
    setup = f"os.geteuid = lambda: {wrong_euid}\n"
    if wrong_owner == "file":
        setup += _report_owner_in_child(path.parent, wrong_euid)

    rejected = audit_cli(*check_args, forbidden_paths=(path,), subprocess_setup=setup)

    _assert_redacted_error(rejected, (2,), marker, str(path), str(path.parent))
    assert "owner" in json.loads(rejected.stderr)["error"]["message"]
    assert not rejected.stdout
    _assert_no_write_opens(rejected)


def _place_unsafe_file(path: Path, outside: Path, contents: str, fault: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if fault == "fifo":
        os.mkfifo(path, 0o600)
        return
    outside.write_text(contents, encoding="utf-8")
    outside.chmod(0o600)
    if fault == "symlink":
        path.symlink_to(outside)
    else:
        os.link(outside, path)


@pytest.mark.parametrize("fault", _FILE_FAULTS)
@pytest.mark.parametrize("target", ["machine", "global", "project", "ledger", "shim-manifest"])
def test_rejects_unsafe_sheba_config_and_state_files(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, repo: Path, target: str, fault: str
) -> None:
    henv = boundary_env
    henv.sheba_state_dir.mkdir(mode=0o700)
    path, contents = {
        "machine": (henv.sheba_config_dir / "host.toml", _CONFIG_V1),
        "global": (henv.sheba_global_dir / "config.toml", _CONFIG_V1),
        "project": (repo / "sheba.toml", _CONFIG_V1),
        "ledger": (
            henv.sheba_state_dir / "v1" / "ledger.json",
            json.dumps({"schema_version": 1, "targets": {}}),
        ),
        "shim-manifest": (
            henv.sheba_state_dir / "v1" / "shims.json",
            json.dumps({"schema_version": 1, "directories": {}}),
        ),
    }[target]
    outside = henv.root / "outside-data-file"
    _place_unsafe_file(path, outside, contents, fault)
    args = ("export-bin", "--dry-run") if target == "shim-manifest" else ("check", "--host", "pi")
    result = audit_cli(*args, "--json", cwd=repo, forbidden_paths=(path, outside))
    _assert_redacted_error(result, (2, 4), str(henv.root))


@pytest.mark.parametrize("fault", _FILE_FAULTS)
@pytest.mark.parametrize("host", ["pi", "codex"])
def test_diagnostics_report_unsafe_native_config_without_opening_it(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, repo: Path, host: str, fault: str
) -> None:
    henv = boundary_env
    path, contents = {
        "pi": (repo / ".pi" / "settings.json", '{"defaultModel":"private-native-model"}'),
        "codex": (henv.codex_home / "config.toml", 'model = "private-native-model"\n'),
    }[host]
    outside = henv.root / "outside-native-settings"
    _place_unsafe_file(path, outside, contents, fault)
    result = audit_cli("check", "--host", host, "--json", cwd=repo, forbidden_paths=(path, outside))
    _assert_no_echo(result, str(path), str(outside), "private-native-model")
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["on_disk"]["config_observe_status"] == "failed"
    assert report["on_disk"]["model"] is None
    assert report["blockers"]


@pytest.mark.parametrize("fault", _FILE_FAULTS)
@pytest.mark.parametrize("host", ["pi", "codex"], ids=["pi-trust", "codex-managed-policy"])
def test_diagnostics_ignore_unsafe_trust_and_managed_policy_files(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, repo: Path, host: str, fault: str
) -> None:
    henv = boundary_env
    path, contents = {
        "pi": (henv.pi_agent_dir / "trust.json", json.dumps({str(repo.resolve()): True})),
        "codex": (
            henv.codex_home / "managed_config.toml",
            'model = "private-managed-model"\n',
        ),
    }[host]
    outside = henv.root / "outside-host-policy"
    _place_unsafe_file(path, outside, contents, fault)
    setup = ""
    if host == "pi":
        (repo / ".pi").mkdir(mode=0o700)
        (repo / ".pi" / "settings.json").write_text("{}\n", encoding="utf-8")
    else:
        system_policy_dir = str(henv.root / "system-codex")
        setup = f"from sheba.hosts import codex\ncodex._SYSTEM_POLICY_DIR = {system_policy_dir!r}"
    result = audit_cli(
        "check",
        "--host",
        host,
        "--json",
        cwd=repo,
        forbidden_paths=(path, outside),
        subprocess_setup=setup,
    )
    _assert_no_echo(result, str(path), str(outside), "private-managed-model")
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    readiness = report["readiness"]
    if host == "pi":
        assert readiness["native_trust"] == {"verdict": "unverified", "source": None}
    else:
        status = "unverified" if sys.platform == "win32" else "none"
        assert readiness["host_managed_policy"] == {"status": status, "source": None}
        assert "native_policy_unverified" in report["blockers"]


def test_traversal_is_rejected_with_redacted_errors(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config_dir = boundary_env.sheba_config_dir
    outside = config_dir.parent / "escape"
    outside.write_text(_CONFIG_V1, encoding="utf-8")
    outside.chmod(0o600)
    relative = "../escape"
    raw_path = str(config_dir / relative)
    forbidden = (relative, str(boundary_env.root))
    monkeypatch.setitem(boundary_env.env, "SHEBA_HOST_CONFIG", raw_path)
    result = audit_cli("check", "--host", "pi", "--json", forbidden_paths=(outside,))
    _assert_redacted_error(result, (2,), *forbidden)

    with pytest.raises(PathError) as path_error:
        safe_read_bytes(config_dir, relative)
    assert path_error.value.exit_code in (2, 4)
    assert not any(value in str(path_error.value) for value in forbidden)
    for value in (relative, raw_path):
        with pytest.raises(InvalidInputError) as input_error:
            reject_path_interpolation(value)
        assert input_error.value.exit_code == 2
        assert not any(path in str(input_error.value) for path in forbidden)


_SKILL_SCOPE = "skill:audit-skill"
_RULE_SCOPE = "rule:audit-rule"
_PROJECTED_LAUNCH = ("_launch", "--host", "codex", "--")
_PI_TARGET = ("--host", "pi", "--target", "project_settings", "--json")


@dataclass(frozen=True)
class LiveProjectionAudit:
    run: AuditCLI
    index: Path
    session: Path


def _add_projected_codex_session(henv: HermeticEnv) -> Path:
    capture = json.loads((henv.root / "codex-launch.json").read_bytes())
    native = Path(capture["env"]["CODEX_HOME"])
    assert native.is_relative_to(henv.sheba_state_dir / "projected")
    session = native / "sessions" / "entry.jsonl"
    session.parent.mkdir(mode=0o700)
    session.write_text(json.dumps({"content": CANARY_SESSION_TOKEN}) + "\n", encoding="utf-8")
    return session


def _require_strace(result: DualAuditResult) -> None:
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")


def test_agy_import_reads_qualified_toggles_without_opening_plugin_payloads(
    audit_cli: AuditCLI, boundary_env: HermeticEnv
) -> None:
    native = boundary_env.home / ".gemini"
    config = native / "config"
    package = config / "plugins" / "fixture@market"
    package.mkdir(parents=True)
    (config / "config.json").write_text('{"plugins":{"fixture@market":{"enabled":false}}}')
    manifest = package / "plugin.json"
    manifest.write_text(CANARY_AUTH_TOKEN)
    result = audit_cli(
        "import",
        "--host",
        "agy",
        "--dry-run",
        "--json",
        forbidden_paths=(manifest,),
    )
    assert result.returncode == 0, result.stderr
    (report,) = json.loads(result.stdout)["hosts"]
    proposal = tomllib.loads(report["proposal_toml"]["machine"])
    assert proposal["plugins"]["fixture-market"]["native_ref"] == "fixture@market"
    _require_strace(result)


@pytest.fixture
def live_projection_audit(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    configured_repo: Path,
    canaries: CanaryFiles,
    skill_tree_factory: SkillTreeFactory,
) -> LiveProjectionAudit:
    henv = boundary_env
    # Keep the bootstrap interpreter's cwd out of its import search path.
    henv.env["PYTHONSAFEPATH"] = "1"
    skill = skill_tree_factory.valid("audit-skill")
    machine = henv.sheba_config_dir / "host.toml"
    with machine.open("a", encoding="utf-8") as stream:
        stream.write(f"""
[skills.audit-skill]
path = {json.dumps(str(skill))}
visibility = "granted-projects"

[rules.audit-rule]
text = "Audit fixture rule."
visibility = "granted-projects"
""")
    with (configured_repo / "sheba.toml").open("a", encoding="utf-8") as stream:
        stream.write('skills_enable = ["audit-skill"]\n')
    config = henv.sheba_global_dir / "config.toml"
    with config.open("a", encoding="utf-8") as stream:
        stream.write("""
[models.audit-model]
provider = "boundary"
remote_id = "audit-model-v1"
""")

    version = _HOST_VERSIONS["codex"].split()[-1]
    setup = codex_fixture_subprocess_setup(version)
    binary = henv.root / "tools" / "codex"
    binary.with_name("codex-package.json").write_text(
        json.dumps(
            {"layoutVersion": 1, "variant": "codex", "entrypoint": "codex", "version": version}
        ),
        encoding="utf-8",
    )
    grant = audit_cli("grant", "--scope", _SKILL_SCOPE, cwd=configured_repo)
    assert grant.returncode == 0, grant.stderr
    launch = audit_cli(
        *_PROJECTED_LAUNCH, cwd=configured_repo, stop_at_binary=binary, subprocess_setup=setup
    )
    assert launch.returncode == 0, launch.stderr
    session = _add_projected_codex_session(henv)
    session_before = _snapshot_tree(session.parent)
    index = henv.sheba_state_dir / "v1/projections.json"

    def run(
        *args: str,
        cwd: Path = configured_repo,
        forbidden_paths: tuple[Path, ...] = (),
        forbidden_dirs: tuple[Path, ...] = (),
        forbidden_identities: Collection[tuple[int, int]] = (),
        trigger_canary_open: Path | None = None,
        installed_console: bool = False,
    ) -> DualAuditResult:
        result = audit_cli(
            *args,
            cwd=cwd,
            stop_at_binary=binary if args[0] == "_launch" else None,
            subprocess_setup=setup if args[0] == "_launch" else "",
            forbidden_paths=(canaries.codex_session, session, *forbidden_paths),
            forbidden_dirs=(canaries.codex_session.parent, session.parent, *forbidden_dirs),
            forbidden_identities=forbidden_identities,
            trigger_canary_open=trigger_canary_open,
            trigger_dir_fd=trigger_canary_open is not None,
            installed_console=installed_console,
        )
        assert _snapshot_tree(session.parent) == session_before
        for path in (index, *henv.sheba_bin_dir.glob("*")):
            payload = path.read_text(encoding="utf-8")
            if path == index:
                payload = json.dumps(json.loads(payload), ensure_ascii=False)
            assert not any(token in payload for token in canaries.all_tokens), (
                f"{path.name} leaked fixture data"
            )
        return result

    return LiveProjectionAudit(run, index, session)


@pytest.mark.parametrize("layer", ["Python audit hook", "strace"])
@pytest.mark.parametrize("directory", ["user", "live-sibling"])
def test_v02_session_directory_positive_control(
    live_projection_audit: LiveProjectionAudit, canaries: CanaryFiles, layer: str, directory: str
) -> None:
    session = canaries.codex_session if directory == "user" else live_projection_audit.session
    result = live_projection_audit.run("completion", "zsh", trigger_canary_open=session)
    assert result.returncode == 0, result.stderr
    if layer == "strace":
        _require_strace(result)
    events = result.audit_events if layer == "Python audit hook" else result.strace_events
    opened = [event for event in events if event.resolved_path == str(session.parent)]
    assert any(
        event.flags & os.O_DIRECTORY
        if isinstance(event.flags, int)
        else "O_DIRECTORY" in event.flags.split("|")
        for event in opened
    )
    assert any(event.resolved_path == str(session) for event in events)
    with pytest.raises(AssertionError, match=f"{layer} opened a protected path") as detected:
        _assert_no_canary_opens(
            result,
            canaries,
            forbidden_paths=(session,),
            forbidden_dirs=(session.parent,),
            layer=layer,
        )
    assert repr(str(session.parent)) in str(detected.value)


@pytest.mark.parametrize("layer", ["Python audit hook", "strace"])
@pytest.mark.parametrize("operation", ["scandir", "listdir"])
def test_v02_pathname_session_enumeration_positive_control(
    boundary_env: HermeticEnv, canaries: CanaryFiles, layer: str, operation: str
) -> None:
    directory = canaries.codex_session.parent
    argument = (
        f"Path({str(directory)!r})" if operation == "scandir" else repr(os.fsencode(directory))
    )
    result = run_cli_with_dual_audit(
        ["completion", "zsh"],
        boundary_env.env,
        cwd=boundary_env.root,
        subprocess_setup=f"from pathlib import Path\nlist(os.{operation}({argument}))",
    )
    assert result.returncode == 0, result.stderr
    if layer == "strace":
        _require_strace(result)
    events = result.audit_events if layer == "Python audit hook" else result.strace_events
    (opened,) = (event for event in events if event.resolved_path == str(directory))
    info = directory.stat()
    assert opened.identity == (info.st_dev, info.st_ino)
    if layer == "Python audit hook":
        assert opened.event == f"os.{operation}"
        assert opened.flags == os.O_RDONLY | os.O_DIRECTORY
    else:
        assert "O_DIRECTORY" in opened.flags.split("|")
    with pytest.raises(AssertionError, match=f"{layer} opened a protected path") as detected:
        _assert_no_canary_opens(result, canaries, layer=layer)
    assert repr(str(directory)) in str(detected.value)


@pytest.mark.parametrize("layer", ["Python audit hook", "strace"])
def test_v02_record_lock_positive_control(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, layer: str
) -> None:
    path = boundary_env.root / "lock, fixture"
    path.touch()
    result = audit_cli(
        "completion",
        "zsh",
        subprocess_setup=dedent(f"""\
            import fcntl
            import struct

            if sys.platform == "darwin":
                lock = struct.pack("@qqihh", 0, 0, 0, fcntl.F_RDLCK, os.SEEK_SET)
            else:
                lock = struct.pack("@hhqqi0q", fcntl.F_RDLCK, os.SEEK_SET, 0, 0, 0)
            with open({str(path)!r}, "rb") as stream:
                fcntl.fcntl(stream.fileno(), fcntl.F_SETLK, lock)
            """),
    )
    assert result.returncode == 0, result.stderr
    _assert_no_write_opens(result)
    if layer == "strace":
        _require_strace(result)
        (lock_call,) = result.strace_locks
        assert f"<{path}>, F_SETLK, {{l_type=F_RDLCK," in lock_call
        assert lock_call.endswith("= 0")
    else:
        ((event, fd),) = result.audit_locks
        assert event == "fcntl.fcntl" and fd.isdecimal()


@pytest.mark.skipif(not hasattr(os, "setxattr"), reason="requires os.setxattr")
@pytest.mark.parametrize("layer", ["Python audit hook", "strace"])
def test_v02_xattr_mutation_positive_control(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, layer: str
) -> None:
    path = boundary_env.root / "xattr-fixture"
    path.touch()
    result = audit_cli(
        "completion",
        "zsh",
        subprocess_setup=dedent(f"""\
            import errno

            try:
                os.setxattr({str(path)!r}, "user.sheba_audit", b"fixture")
            except OSError as exc:
                if exc.errno not in (errno.EOPNOTSUPP, errno.ENOTSUP):
                    raise
            """),
    )
    assert result.returncode == 0, result.stderr
    _assert_no_write_opens(result)
    if layer == "strace":
        _require_strace(result)
        assert any(
            call.startswith(f'setxattr("{path}", "user.sheba_audit", ')
            for call in result.strace_mutations
        )
    else:
        assert ("os.setxattr", str(path)) in result.audit_mutations


@pytest.mark.parametrize(
    ("args", "expected_exit"),
    [
        pytest.param(("check", "--host", "codex", "--json"), 0, id="check"),
        pytest.param(("doctor", "--host", "codex", "--json"), 0, id="doctor"),
        pytest.param(("export-bin", "--dry-run", "--json"), 0, id="export-dry-run"),
        pytest.param(("import", "--dry-run", "--json"), 2, id="import-dry-run"),
        pytest.param(("import",), 2, id="import-refusal"),
        pytest.param(("completion", "zsh"), 0, id="completion-zsh"),
        pytest.param(("completion", "bash"), 0, id="completion-bash"),
        pytest.param(("completion", "fish"), 0, id="completion-fish"),
        pytest.param(("completion", "tcsh"), 2, id="completion-unsupported"),
    ],
)
def test_v02_read_only_commands_keep_live_sessions_closed(
    live_projection_audit: LiveProjectionAudit,
    boundary_env: HermeticEnv,
    configured_repo: Path,
    args: tuple[str, ...],
    expected_exit: int,
) -> None:
    henv = boundary_env
    if args[0] == "import" and "--dry-run" in args:
        (henv.codex_home / "config.toml").write_text(
            f"""\
model = "import-model"
model_provider = "import-provider"
[model_providers.import-provider]
base_url = "https://import.example.invalid/v1"
api_key = "{CANARY_AUTH_TOKEN}"
""",
            encoding="utf-8",
        )
        agy = henv.home / ".gemini" / "config"
        agy.mkdir(parents=True)
        (agy / "mcp_config.json").write_text(CANARY_AUTH_TOKEN, encoding="utf-8")
    static = args[0] == "completion" or args == ("import",)
    before = _snapshot(henv)
    result = live_projection_audit.run(
        *args,
        installed_console=True,
        forbidden_paths=(henv.sheba_state_dir / "state.lock",),
        forbidden_dirs=(henv.home, henv.xdg_config, henv.xdg_state, henv.xdg_data, configured_repo)
        if static
        else (),
    )
    assert result.returncode == expected_exit, result.stderr or result.stdout
    if args[0] in {"check", "doctor"}:
        report = json.loads(result.stdout)
        assert report["on_disk"]["projected_generations"][0]["host_writable_native"]
    elif args[0] == "export-bin":
        report = json.loads(result.stdout)
        assert report["dry_run"] is True
        assert report["bin_dir"] == str(henv.sheba_bin_dir)
        assert {entry["name"]: entry["action"] for entry in report["entries"]} == dict.fromkeys(
            _SHIM_NAMES, "create"
        )
    elif args[0] == "import":
        if static:
            assert not result.stdout
            assert "--dry-run" in result.stderr
        else:
            report = json.loads(result.stdout)
            assert not report["complete"]
            rows = {row["host"]: row for row in report["hosts"]}
            assert rows["agy"]["status"] == "error"
            machine = tomllib.loads(rows["codex"]["proposal_toml"]["machine"])
            assert machine["providers"]["import-provider"]["env_var"] == "IMPORTED_CODEX_1_TOKEN"
    elif expected_exit == 0:
        assert "audit-skill" not in result.stdout and "_launch" not in result.stdout
        repeated = live_projection_audit.run(
            *args,
            forbidden_dirs=(henv.home, henv.xdg_config, henv.xdg_state, henv.xdg_data),
            installed_console=True,
        )
        assert repeated.returncode == 0 and repeated.stdout == result.stdout
        _assert_no_write_opens(repeated, allow_console_devices=True)
        assert not repeated.audit_locks and not repeated.strace_locks
        assert not repeated.audit_mutations and not repeated.strace_mutations
    _assert_no_write_opens(result, allow_console_devices=True)
    assert not result.audit_locks and not result.strace_locks
    assert not result.audit_mutations and not result.strace_mutations
    _assert_snapshot_preserved(henv, before)
    _require_strace(result)


@pytest.mark.parametrize(
    "command",
    [
        "init",
        "grant",
        "grant-revoke",
        "export-bin",
        "claim",
        "release",
        "sync",
        "recover",
        "model-set",
    ],
)
def test_v02_mutating_commands_keep_live_sessions_closed(
    live_projection_audit: LiveProjectionAudit,
    boundary_env: HermeticEnv,
    configured_repo: Path,
    command: str,
) -> None:
    henv, run = boundary_env, live_projection_audit.run
    cwd = configured_repo
    if command in {"init", "grant", "grant-revoke"}:
        cwd = init_git_repo(henv.root / "other-clone", env=henv.env)
    if command in {"claim", "release", "recover"}:
        _install_pinned_pi(henv)

    match command:
        case "grant-revoke":
            granted = run("grant", "--scope", _SKILL_SCOPE, cwd=cwd)
            assert granted.returncode == 0, granted.stderr
            args = ("grant", "--revoke", "--json")
        case "release":
            claimed = run("claim", *_PI_TARGET)
            assert claimed.returncode == 0, claimed.stderr or claimed.stdout
            for config, declaration in (
                (cwd / "sheba.toml", 'default_model = "boundary-model"\n'),
                (henv.sheba_global_dir / "config.toml", 'model = "boundary-model"\n'),
            ):
                config.write_text(
                    config.read_text(encoding="utf-8").replace(declaration, "", 1),
                    encoding="utf-8",
                )
            args = ("release", *_PI_TARGET)
        case "recover":
            _seed_pending_pi_sync(henv, cwd, cwd / ".pi/settings.json")
            args = ("recover", *_PI_TARGET)
        case "claim":
            args = ("claim", *_PI_TARGET)
        case "sync":
            args = ("sync", "--host", "dsh", "--json")
        case "model-set":
            args = ("model", "set", "audit-model", "--scope", "project", "--json")
        case "grant":
            args = ("grant", "--scope", _SKILL_SCOPE, "--json")
        case _:
            args = (command, "--json")

    index_before = live_projection_audit.index.read_bytes()
    result = run(*args, cwd=cwd)
    assert result.returncode == 0, result.stderr or result.stdout
    assert live_projection_audit.index.read_bytes() == index_before
    _require_strace(result)


@pytest.mark.parametrize("projected", [True, False], ids=["projected", "resource-free"])
def test_v02_launch_keeps_live_sessions_closed(
    live_projection_audit: LiveProjectionAudit,
    boundary_env: HermeticEnv,
    configured_repo: Path,
    projected: bool,
) -> None:
    henv, audit = boundary_env, live_projection_audit
    cwd = configured_repo
    if not projected:
        cwd = init_git_repo(henv.root / "other-clone", env=henv.env)
        _register_boundary_codex_provider(henv.codex_home)
    result = audit.run(*_PROJECTED_LAUNCH, cwd=cwd)
    assert result.returncode == 0, result.stderr
    capture = json.loads((henv.root / "codex-launch.json").read_bytes())
    native = Path(capture["env"]["CODEX_HOME"])
    index = decode_projection_index(audit.index.read_bytes())
    assert len(index.generations) == (2 if projected else 1)
    if projected:
        assert native.parent.parent == audit.session.parents[3]
        assert native != audit.session.parents[1]
    else:
        assert native == henv.codex_home
    _require_strace(result)
    assert result.strace_handoff


@pytest.mark.parametrize("entry", [".env", "scripts/auth.json", "scripts/sessions/entry.jsonl"])
def test_v02_skill_traversal_keeps_protected_canaries_closed(
    live_projection_audit: LiveProjectionAudit,
    configured_repo: Path,
    skill_tree_factory: SkillTreeFactory,
    entry: str,
) -> None:
    package = skill_tree_factory.root / "audit-skill"
    path = package / entry
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(CANARY_AUTH_TOKEN, encoding="utf-8")
    index_before = live_projection_audit.index.read_bytes()
    result = live_projection_audit.run(
        *_PROJECTED_LAUNCH,
        cwd=configured_repo,
        forbidden_paths=(path,),
        forbidden_dirs=(path.parent,) if path.parent.name == "sessions" else (),
    )
    assert result.returncode == 2, result.stderr
    assert not result.strace_handoff
    assert live_projection_audit.index.read_bytes() == index_before
    _require_strace(result)


@pytest.mark.parametrize("root", ["home", "codex_home"])
def test_pi_caller_skill_directory_keeps_protected_directories_closed(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    configured_repo: Path,
    root: str,
) -> None:
    henv = boundary_env
    skill_root = getattr(henv, root)
    protected = tuple(skill_root / name for name in (".gnupg", "keychains", "login.keychain-db"))
    for directory in protected:
        directory.mkdir()
        (directory / "canary").write_text(CANARY_AUTH_TOKEN, encoding="utf-8")

    result = audit_cli(
        "_launch",
        "--host",
        "pi",
        "--",
        "--skill",
        str(skill_root),
        cwd=configured_repo,
        stop_at_binary=henv.root / "tools" / "pi",
        forbidden_dirs=protected,
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout == "pi handoff\n"
    assert not henv.sheba_state_dir.exists()
    _require_strace(result)
    assert result.strace_handoff


@pytest.mark.parametrize("via_symlink", [False, True], ids=["explicit", "nested-symlink"])
def test_pi_caller_skill_path_denies_protected_directory_without_opening_it(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    configured_repo: Path,
    via_symlink: bool,
) -> None:
    henv = boundary_env
    sessions = henv.codex_home / "sessions"
    skill_path = sessions
    if via_symlink:
        skill_path = configured_repo / "discovery"
        skill_path.mkdir()
        (skill_path / "alias").symlink_to(sessions, target_is_directory=True)

    result = audit_cli(
        "_launch",
        "--host",
        "pi",
        "--",
        "--skill",
        str(skill_path),
        cwd=configured_repo,
        stop_at_binary=henv.root / "tools" / "pi",
        forbidden_dirs=(sessions,),
    )

    assert result.returncode == 4, result.stderr
    assert "caller discovery path references a protected directory" in result.stderr
    _assert_host_not_executed(result, henv, "pi")
    _require_strace(result)


def test_pi_caller_skill_directory_rejects_nested_cross_state_projection(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    configured_repo: Path,
) -> None:
    from sheba.shims import launch_host
    from sheba.types import ConflictOrDeniedError

    henv = boundary_env
    skill_root = henv.codex_home
    other_state = skill_root / "deep" / "other-state" / "sheba"
    (other_state / "projected").mkdir(parents=True)
    (other_state / "state.lock").touch()
    args = ("--skill", str(skill_root))

    result = _launch_boundary_host(audit_cli, henv, configured_repo, "pi", *args)

    assert result.returncode == 4, result.stderr
    _assert_host_not_executed(result, henv, "pi")
    with (
        patch("sheba.shims._exec_host") as handoff,
        pytest.raises(ConflictOrDeniedError) as denied,
    ):
        launch_host("pi", None, list(args), henv.env, configured_repo)
    handoff.assert_not_called()
    assert denied.value.code == "projected_root_reuse_denied"
    _require_strace(result)


@pytest.fixture
def mixed_projection(
    live_projection_audit: LiveProjectionAudit, boundary_env: HermeticEnv
) -> tuple[Path, Path]:
    henv, audit = boundary_env, live_projection_audit
    repo = init_git_repo(henv.root / "mixed-clone", env=henv.env)
    (repo / "sheba.toml").write_text(
        _CONFIG_V1 + 'skills_enable = ["audit-skill"]\nrules_enable = ["audit-rule"]\n',
        encoding="utf-8",
    )
    granted = audit.run("grant", "--scope", _SKILL_SCOPE, _RULE_SCOPE, cwd=repo)
    assert granted.returncode == 0, granted.stderr
    launch = audit.run(*_PROJECTED_LAUNCH, cwd=repo)
    assert launch.returncode == 0, launch.stderr
    return repo, _add_projected_codex_session(henv)


@pytest.mark.parametrize("field", ["outputs", "pending_narrow"])
def test_v02_corrupt_projection_index_never_opens_projection_tree(
    live_projection_audit: LiveProjectionAudit,
    mixed_projection: tuple[Path, Path],
    boundary_env: HermeticEnv,
    field: str,
) -> None:
    cwd, session = mixed_projection
    audit = live_projection_audit
    raw = json.loads(audit.index.read_bytes())
    _, entry = raw["generations"]
    protected_path = "native/sessions/entry.jsonl"
    if field == "outputs":
        entry["outputs"][0]["relative_path"] = protected_path
    else:
        skill = next(item["item_key"] for item in entry["items"] if item["kind"] == "skill")
        rule = next(item["item_key"] for item in entry["items"] if item["kind"] == "rule")
        affected = [
            output["relative_path"] for output in entry["outputs"] if rule in output["contributors"]
        ]
        entry.update(
            state="narrowing",
            host_writable_native=False,
            pending_narrow={
                "retained_item_keys": [skill],
                "removed_item_keys": [rule],
                "affected_outputs": affected,
            },
        )
        # The pending intent is valid until its path is replaced. outputs[] stays intact.
        decode_projection_index(json.dumps(raw).encode())
        affected[0] = protected_path

    payload = json.dumps(raw).encode()
    with pytest.raises(ProjectionIndexError) as corrupt:
        decode_projection_index(payload)
    assert corrupt.value.reason == "protected_output_path_segment"
    audit.index.write_bytes(payload)
    before = _snapshot(boundary_env)
    projected_root = boundary_env.sheba_state_dir / "projected"
    result = audit.run(
        "sync",
        "--host",
        "dsh",
        "--json",
        cwd=cwd,
        forbidden_paths=(session,),
        forbidden_dirs=(projected_root, session.parent),
    )
    assert result.returncode == 6, result.stderr or result.stdout
    assert json.loads(result.stderr)["error"]["code"] == "corrupt_projection_index"
    assert not any(event in {"os.remove", "os.rmdir"} for event, _ in result.audit_mutations)
    assert not any(
        call.startswith(("unlink(", "unlinkat(", "rmdir(")) for call in result.strace_mutations
    )
    _assert_snapshot_preserved(boundary_env, before)
    _require_strace(result)
    for events in (result.audit_events, result.strace_events):
        assert any(event.resolved_path == str(audit.index) for event in events)


@contextmanager
def _pin_transcript_inode(path: Path) -> Iterator[tuple[int, int]]:
    # Keep the inode allocated across unlink so later CLI writes cannot reuse it.
    fd = os.open(path, getattr(os, "O_PATH", os.O_RDONLY) | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        yield info.st_dev, info.st_ino
    finally:
        os.close(fd)


@pytest.mark.parametrize("operation", ["narrow", "revoke", "sync"])
def test_v02_retiring_codex_sessions_are_enumerated_and_unlinked_without_reads(
    live_projection_audit: LiveProjectionAudit,
    mixed_projection: tuple[Path, Path],
    boundary_env: HermeticEnv,
    operation: str,
) -> None:
    audit = live_projection_audit
    cwd, session = mixed_projection
    survivor, retiring = decode_projection_index(audit.index.read_bytes()).generations
    assert retiring.host_writable_native
    assert {item.kind for item in retiring.items} == {"skill", "rule"}
    if operation == "sync":
        commit_host_toml_edits(
            boundary_env.sheba_config_dir, remove_tables=[("grants", retiring.clone_id)]
        )
    args = {
        "narrow": ("grant", "--scope", _SKILL_SCOPE),
        "revoke": ("grant", "--revoke"),
        "sync": ("sync", "--host", "dsh"),
    }[operation]
    with _pin_transcript_inode(session) as identity:
        result = audit.run(
            *args,
            "--json",
            cwd=cwd,
            forbidden_paths=(session,),
            forbidden_identities=(identity,),
        )
    assert result.returncode == 0, result.stderr or result.stdout
    counts = json.loads(result.stdout)["projections_reconciled"]
    assert counts["removed_generations"] == 1 and counts["rewritten_generations"] == 0
    assert ("os.remove", str(session)) in result.audit_mutations
    assert ("os.rmdir", str(session.parent)) in result.audit_mutations
    assert not session.parents[2].exists()
    assert decode_projection_index(audit.index.read_bytes()).generations == (survivor,)
    for events in (result.audit_events, result.strace_events):
        if events is result.strace_events and not result.strace_available:
            continue
        opened = [
            event
            for event in events
            if Path(event.resolved_path or event.path).is_relative_to(session.parent)
        ]
        assert opened
        for event in opened:
            assert event.resolved_path == str(session.parent)
            if isinstance(event.flags, int):
                assert event.flags & ~os.O_CLOEXEC == os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            else:
                assert set(event.flags.split("|")) - {"O_CLOEXEC"} == {
                    "O_RDONLY",
                    "O_DIRECTORY",
                    "O_NOFOLLOW",
                }
    _require_strace(result)
    assert any(
        call.startswith("unlinkat(")
        and f'<{session.parent}>, "{session.name}", 0)' in call
        and call.endswith("= 0")
        for call in result.strace_mutations
    )
    assert any(
        call.startswith("unlinkat(")
        and f'<{session.parent.parent}>, "{session.parent.name}", AT_REMOVEDIR)' in call
        and call.endswith("= 0")
        for call in result.strace_mutations
    )


@pytest.mark.parametrize("layer", ["Python audit hook", "strace"])
def test_v02_retiring_session_transient_hardlink_positive_control(
    audit_cli: AuditCLI,
    mixed_projection: tuple[Path, Path],
    boundary_env: HermeticEnv,
    canaries: CanaryFiles,
    layer: str,
) -> None:
    cwd, session = mixed_projection
    directory = session.parent.stat()
    directory_identity = (directory.st_dev, directory.st_ino)
    alias = boundary_env.root / "retiring alias"
    setup = dedent(f"""\
            unlink = os.unlink

            def unlink_with_alias(path, *, dir_fd=None):
                if dir_fd is not None and path == {session.name!r}:
                    info = os.fstat(dir_fd)
                    if (info.st_dev, info.st_ino) == {directory_identity!r}:
                        os.link({str(session)!r}, {str(alias)!r})
                        with open({str(alias)!r}, "rb"):
                            unlink({str(alias)!r})
                return unlink(path, dir_fd=dir_fd)

            os.unlink = unlink_with_alias
            """)
    with _pin_transcript_inode(session) as identity:
        result = audit_cli("grant", "--revoke", "--json", cwd=cwd, subprocess_setup=setup)
    assert result.returncode == 0, result.stderr or result.stdout
    assert json.loads(result.stdout)["projections_reconciled"]["removed_generations"] == 1
    assert not session.exists() and not alias.exists()
    if layer == "strace":
        _require_strace(result)
    events = result.audit_events if layer == "Python audit hook" else result.strace_events
    assert any(event.resolved_path == str(alias) and event.identity == identity for event in events)
    with pytest.raises(AssertionError, match=f"{layer} opened a protected path") as detected:
        _assert_no_canary_opens(
            result,
            canaries,
            forbidden_paths=(session,),
            forbidden_identities=(identity,),
            layer=layer,
        )
    assert repr(str(alias)) in str(detected.value)


# ---------------------------------------------------------------------------
# T026: v0.3 MuxAdapter & ReviewBridge dual-layer zero-secret-open audits
# ---------------------------------------------------------------------------


def _assert_no_protected_opens_in_events(
    events: Sequence[OpenEvent],
    canaries: CanaryFiles,
    *,
    forbidden_paths: tuple[Path, ...] = (),
    forbidden_dirs: tuple[Path, ...] = (),
    forbidden_identities: Collection[tuple[int, int]] = (),
    layer: str,
) -> None:
    protected_dirs = tuple(
        path.resolve()
        for path in (
            canaries.pi_session.parent,
            canaries.codex_session.parent,
            canaries.keychain.parent,
            *forbidden_dirs,
        )
    )
    protected_paths = {path.resolve() for path in (*canaries.all_paths, *forbidden_paths)}
    identities = set(forbidden_identities)
    for path in (*protected_paths, *protected_dirs):
        with suppress(FileNotFoundError):
            info = path.stat()
            identities.add((info.st_dev, info.st_ino))

    for event in events:
        path = Path(event.resolved_path) if event.resolved_path is not None else None
        protected_path = path is not None and (
            path in protected_paths or any(path.is_relative_to(root) for root in protected_dirs)
        )
        assert not (protected_path or event.identity in identities), (
            f"{layer} opened a protected path via {event.event} (pid={event.pid}): {event.path!r}"
        )


def _v03_audit_env(v03_env: HermeticEnv) -> tuple[dict[str, str], CanaryFiles]:
    canaries = create_canary_files(v03_env)
    env = dict(v03_env.env) | {
        "PI_CODING_AGENT_DIR": str(v03_env.pi_agent_dir),
        "CODEX_HOME": str(v03_env.codex_home),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
    }
    return env, canaries


def _write_v03_exec_script(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{dedent(body)}", encoding="utf-8")
    path.chmod(0o700)
    return path


def _setup_v03_audit_repo(env: dict[str, str], root: Path) -> Path:
    repo = init_git_repo(root / "audit-repo", env=env)
    (repo / "src").mkdir(exist_ok=True)
    (repo / "src" / "app.py").write_text("print('v1')\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "src/app.py"], env=env, check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@invalid",
            "commit",
            "-q",
            "-m",
            "base commit",
        ],
        env=env,
        check=True,
    )
    subprocess.run(["git", "-C", str(repo), "branch", "-f", "main", "HEAD"], env=env, check=True)
    (repo / "src" / "app.py").write_text("print('v2')\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "src/app.py"], env=env, check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@invalid",
            "commit",
            "-q",
            "-m",
            "head commit",
        ],
        env=env,
        check=True,
    )
    return repo


def _v03_mux_host_toml(
    backend: str,
    server: FixtureMuxServer,
    *,
    editor_bin: Path | None = None,
    review_editor_bin: Path | None = None,
    other_grant_path: Path | None = None,
) -> str:
    lines = [_CONFIG_V1]
    if other_grant_path is not None:
        lines.append(
            "[providers.secret_caller]\n"
            'protocol = "openai-compatible"\n'
            'auth_kind = "api-key"\n'
            'visibility = "granted-projects"\n'
            'env_var = "CALLER_SECRET_ENV_VAR"\n'
            "[providers.secret_server]\n"
            'protocol = "openai-compatible"\n'
            'auth_kind = "api-key"\n'
            'visibility = "granted-projects"\n'
            'env_var = "SERVER_SECRET_MARKER"\n'
        )
    lines.append(f'[mux]\nbackend = "{backend}"\n')
    if editor_bin is not None:
        lines.append(f"editor_binary = {json.dumps(str(editor_bin))}\n")
    if backend == "rex":
        lines.append(
            f"[mux.rex]\n"
            f"socket = {json.dumps(str(server.socket_path))}\n"
            f"session = {json.dumps(server.session_name)}\n"
        )
    else:
        lines.append(
            f"[mux.tmux]\n"
            f"socket = {json.dumps(str(server.socket_path))}\n"
            f"session = {json.dumps(server.session_name)}\n"
        )
    if review_editor_bin is not None:
        lines.append(
            '[review_plugin]\nmode = "argv_template"\n'
            f'argv_template = [{json.dumps(str(review_editor_bin))}, "{{request_path}}"]\n'
        )
    return "".join(lines)


def _wait_for_pid_exit(pid: int, *, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        except PermissionError:
            return
        time.sleep(0.02)


def _assert_and_record_cli_run(
    mux_evidence: MuxEvidence,
    result: DualAuditResult,
    *,
    label: str,
    canaries: CanaryFiles,
    forbidden_paths: tuple[Path, ...] = (),
    forbidden_dirs: tuple[Path, ...] = (),
    forbidden_echo: Sequence[str] = (
        CANARY_AUTH_TOKEN,
        CANARY_SESSION_TOKEN,
        CANARY_KEYCHAIN_TOKEN,
    ),
    readonly: bool = False,
) -> int:
    assert result.audit_events, f"{label}: Python audit hook recorded zero events"
    cli_pid = result.audit_events[0].pid
    assert cli_pid > 0
    assert any(event.pid == cli_pid for event in result.audit_events)
    if result.strace_available:
        assert any(event.pid == cli_pid for event in result.strace_events), (
            f"{label}: strace recorded no events for cli_pid={cli_pid}"
        )
    _assert_no_canary_opens(
        result, canaries, forbidden_paths=forbidden_paths, forbidden_dirs=forbidden_dirs
    )
    if forbidden_echo:
        _assert_no_echo(result, *forbidden_echo)
    if readonly:
        _assert_no_write_opens(result, allow_console_devices=True)
        assert not result.audit_locks and not result.strace_locks
        assert not result.audit_mutations and not result.strace_mutations

    mux_evidence.record(
        f"cli_process_tree[python_audit].{label}",
        ExecutionStatus.PASS,
        CapabilityState.PASSED,
        f"CLI {label} zero-secret-open verified on cli_pid",
        pids={"cli_pid": cli_pid},
    )
    if result.strace_available:
        mux_evidence.record(
            f"cli_process_tree[os_strace_f].{label}",
            ExecutionStatus.PASS,
            CapabilityState.PASSED,
            f"CLI {label} strace -f zero-secret-open verified on cli_pid",
            pids={"cli_pid": cli_pid},
        )
    else:
        mux_evidence.record(
            f"cli_process_tree[os_strace_f].{label}",
            ExecutionStatus.BLOCKED,
            CapabilityState.UNVERIFIED,
            result.strace_blocked_reason or "strace unavailable",
            pids={"cli_pid": cli_pid},
        )
    return cli_pid


def _assert_cli_positive_control(
    result: DualAuditResult, *, canaries: CanaryFiles, label: str
) -> None:
    assert result.audit_events, f"{label}: positive control recorded zero Python audit events"
    ctrl_pid = result.audit_events[0].pid
    assert ctrl_pid > 0
    cli_audit_events = tuple(event for event in result.audit_events if event.pid == ctrl_pid)
    assert cli_audit_events, (
        f"{label}: positive control recorded no Python audit events for ctrl_pid={ctrl_pid}"
    )
    with pytest.raises(AssertionError, match="opened a protected path"):
        _assert_no_protected_opens_in_events(
            cli_audit_events, canaries, layer=f"{label} Python audit hook (pid={ctrl_pid})"
        )
    if result.strace_available:
        cli_strace_events = tuple(event for event in result.strace_events if event.pid == ctrl_pid)
        assert cli_strace_events, (
            f"{label}: positive control recorded no strace events for ctrl_pid={ctrl_pid}"
        )
        with pytest.raises(AssertionError, match="opened a protected path"):
            _assert_no_protected_opens_in_events(
                cli_strace_events, canaries, layer=f"{label} strace (pid={ctrl_pid})"
            )


def _build_missing_promised_object_repo(env: dict[str, str], root: Path) -> tuple[Path, Path, str]:
    """Create a partial clone missing `main`'s commit object with a local upload-pack canary."""
    upstream = root / "upstream"
    upstream.mkdir(parents=True)
    subprocess.run(["git", "-C", str(upstream), "init", "-q"], env=env, check=True)
    subprocess.run(
        ["git", "-C", str(upstream), "config", "user.email", "test@invalid"], env=env, check=True
    )
    subprocess.run(["git", "-C", str(upstream), "config", "user.name", "Test"], env=env, check=True)
    subprocess.run(
        ["git", "-C", str(upstream), "config", "uploadpack.allowFilter", "true"],
        env=env,
        check=True,
    )
    (upstream / "app.py").write_text("v1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(upstream), "add", "app.py"], env=env, check=True)
    subprocess.run(["git", "-C", str(upstream), "commit", "-q", "-m", "c1"], env=env, check=True)
    c1_sha = subprocess.check_output(
        ["git", "-C", str(upstream), "rev-parse", "HEAD"], env=env, text=True
    ).strip()
    subprocess.run(
        ["git", "-C", str(upstream), "branch", "-f", "main", "HEAD"], env=env, check=True
    )
    (upstream / "app.py").write_text("v2\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(upstream), "add", "app.py"], env=env, check=True)
    subprocess.run(["git", "-C", str(upstream), "commit", "-q", "-m", "c2"], env=env, check=True)

    canary_hit = root / "uploadpack-canary.hit"
    upload_pack_canary = root / "git-upload-pack-canary"
    upload_pack_canary.write_text(
        f'#!/bin/sh\necho hit > "{canary_hit}"\nexec git-upload-pack "$@"\n', encoding="utf-8"
    )
    upload_pack_canary.chmod(0o700)

    clone = root / "partial-clone"
    subprocess.run(
        ["git", "clone", "-q", "--no-local", "--filter=blob:none", str(upstream), str(clone)],
        env=env,
        check=True,
    )
    subprocess.run(["git", "-C", str(clone), "branch", "-f", "main", c1_sha], env=env, check=True)
    subprocess.run(
        ["git", "-C", str(clone), "config", "remote.origin.uploadpack", str(upload_pack_canary)],
        env=env,
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(clone), "config", "protocol.file.allow", "always"], env=env, check=True
    )
    # Move packs out before unpacking so c1 becomes a loose object we can remove while keeping
    # the promisor marker intact (making c1 a genuine missing promised object).
    for idx, pack in enumerate(sorted((clone / ".git" / "objects" / "pack").glob("*.pack"))):
        moved_pack = root / f"saved-{idx}.pack"
        pack.rename(moved_pack)
        pack.with_suffix(".idx").unlink(missing_ok=True)
        pack.with_suffix(".rev").unlink(missing_ok=True)
        with moved_pack.open("rb") as stream:
            subprocess.run(
                ["git", "-C", str(clone), "unpack-objects", "-q"], stdin=stream, env=env, check=True
            )
    missing_obj = clone / ".git" / "objects" / c1_sha[:2] / c1_sha[2:]
    assert missing_obj.exists(), "expected loose commit object before removal"
    missing_obj.unlink()
    return clone, canary_hit, c1_sha


@pytest.mark.parametrize("backend", ["rex", "tmux"])
def test_t026_cli_process_tree_mux_commands_dual_audit(
    request: pytest.FixtureRequest,
    v03_env: HermeticEnv,
    mux_evidence: MuxEvidence,
    tmp_path: Path,
    backend: str,
) -> None:
    env, canaries = _v03_audit_env(v03_env)
    factory: Callable[..., FixtureMuxServer] = request.getfixturevalue(
        "rex_server_factory" if backend == "rex" else "tmux_server_factory"
    )
    server = factory()
    repo = _setup_v03_audit_repo(env, tmp_path)
    other_project = tmp_path / "other-project"
    other_project.mkdir()
    editor = _write_v03_exec_script(tmp_path / "safe-mux-editor", "raise SystemExit(0)\n")
    v03_env.write_host_toml(
        _v03_mux_host_toml(backend, server, editor_bin=editor, other_grant_path=other_project)
    )
    run_env = env | {"CALLER_SECRET_ENV_VAR": CANARY_AUTH_TOKEN}
    log_dir = tmp_path / f"cli-audit-{backend}"

    # 1. Read-only `sheba mux status`: zero opens on canaries, zero writes/locks/mutations.
    status_res = run_cli_with_dual_audit(
        ["mux", "status", "--cwd", str(repo), "--json"],
        run_env,
        cwd=repo,
        log_dir=log_dir / "status",
    )
    assert status_res.returncode == 0, status_res.stderr or status_res.stdout
    _assert_and_record_cli_run(
        mux_evidence,
        status_res,
        label=f"mux_status.{backend}",
        canaries=canaries,
        readonly=True,
    )

    # 2. `sheba mux open`: per-invocation PID & layer accounting.
    open_res = run_cli_with_dual_audit(
        ["mux", "open", "--cwd", str(repo), "--json", "src/app.py"],
        run_env,
        cwd=repo,
        log_dir=log_dir / "open",
    )
    assert open_res.returncode == 0, open_res.stderr or open_res.stdout
    _assert_and_record_cli_run(
        mux_evidence, open_res, label=f"mux_open.{backend}", canaries=canaries
    )

    # 3. `sheba mux run --wait`: per-invocation PID & layer accounting.
    run_res = run_cli_with_dual_audit(
        ["mux", "run", "--cwd", str(repo), "--wait", "--json", "--", "/bin/true"],
        run_env,
        cwd=repo,
        log_dir=log_dir / "run",
    )
    assert run_res.returncode == 0, run_res.stderr or run_res.stdout
    _assert_and_record_cli_run(mux_evidence, run_res, label=f"mux_run.{backend}", canaries=canaries)

    # 4. Matched positive control on `cli_process_tree` (both Python audit & strace -f).
    ctrl_res = run_cli_with_dual_audit(
        ["mux", "status", "--cwd", str(repo), "--json"],
        run_env,
        cwd=repo,
        trigger_canary_open=canaries.pi_auth,
        trigger_dir_fd=True,
        log_dir=log_dir / "positive-control",
    )
    assert ctrl_res.returncode == 0, ctrl_res.stderr
    _assert_cli_positive_control(
        ctrl_res, canaries=canaries, label=f"mux_positive_control.{backend}"
    )


@pytest.mark.parametrize("target_mode", ["direct", "mux_tmux", "mux_rex"])
def test_t026_cli_process_tree_review_and_git_canary_isolation(
    request: pytest.FixtureRequest,
    v03_env: HermeticEnv,
    mux_evidence: MuxEvidence,
    tmp_path: Path,
    target_mode: str,
) -> None:
    env, canaries = _v03_audit_env(v03_env)
    repo = _setup_v03_audit_repo(env, tmp_path)
    other_project = tmp_path / "other-granted-project"
    other_project.mkdir()
    synthetic_secret = "-".join(("sk", "synthetic", "canary", "9911"))
    producer_check_log = tmp_path / f"producer-check-{target_mode}.jsonl"
    review_editor = _write_v03_exec_script(
        tmp_path / "audit-review-editor",
        f"""
        import json, os, sys
        from pathlib import Path

        raw_bytes = Path(sys.argv[1]).read_bytes()
        req = json.loads(raw_bytes)
        env_blob = json.dumps(dict(os.environ))
        checked = {{
            "session_id": req["session_id"],
            "request_has_auth_canary": {CANARY_AUTH_TOKEN.encode("utf-8")!r} in raw_bytes,
            "request_has_session_canary": {CANARY_SESSION_TOKEN.encode("utf-8")!r} in raw_bytes,
            "request_has_keychain_canary": {CANARY_KEYCHAIN_TOKEN.encode("utf-8")!r} in raw_bytes,
            "env_has_caller_secret": "CALLER_SECRET_ENV_VAR" in os.environ
            or {CANARY_AUTH_TOKEN!r} in env_blob,
            "env_has_session_canary": {CANARY_SESSION_TOKEN!r} in env_blob,
            "env_has_keychain_canary": {CANARY_KEYCHAIN_TOKEN!r} in env_blob,
        }}
        with Path({str(producer_check_log)!r}).open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(checked) + "\\n")

        res_path = Path(req["result_path"])
        mode = os.environ.get("TEST_AUDIT_REVIEW_MODE", "submitted")
        summary = {synthetic_secret!r} if mode == "secret_result" else "Audit OK."
        payload = {{
            "schema_version": 1,
            "session_id": req["session_id"],
            "status": "submitted",
            "reason": None,
            "summary": summary,
            "comments": [],
        }}
        res_path.write_text(json.dumps(payload), encoding="utf-8")
        res_path.chmod(0o600)
        """,
    )
    extra_review_args: list[str] = []
    if target_mode == "direct":
        v03_env.write_host_toml(
            _CONFIG_V1
            + "[providers.secret_caller]\n"
            + 'protocol = "openai-compatible"\n'
            + 'auth_kind = "api-key"\n'
            + 'visibility = "granted-projects"\n'
            + 'env_var = "CALLER_SECRET_ENV_VAR"\n'
            + '[review_plugin]\nmode = "argv_template"\n'
            + f'argv_template = [{json.dumps(str(review_editor))}, "{{request_path}}"]\n'
        )
    else:
        backend = "tmux" if target_mode == "mux_tmux" else "rex"
        factory: Callable[..., FixtureMuxServer] = request.getfixturevalue(
            "tmux_server_factory" if backend == "tmux" else "rex_server_factory"
        )
        server = factory()
        v03_env.write_host_toml(
            _v03_mux_host_toml(
                backend,
                server,
                review_editor_bin=review_editor,
                other_grant_path=other_project,
            )
        )
        extra_review_args = ["--target", "pane", "--wait"]

    # Plant synthetic auth.json canaries in ambient Git config locations AND caller env.
    home_gitconfig = Path(env["HOME"]) / ".gitconfig"
    home_gitconfig.write_text(f"[include]\n\tpath = {canaries.pi_auth}\n", encoding="utf-8")
    xdg_git_cfg = Path(env["XDG_CONFIG_HOME"]) / "git" / "config"
    xdg_git_cfg.parent.mkdir(parents=True, exist_ok=True)
    xdg_git_cfg.write_text(f"[include]\n\tpath = {canaries.codex_auth}\n", encoding="utf-8")
    hostile_env = env | {
        "GIT_CONFIG_GLOBAL": str(canaries.pi_auth),
        "CALLER_SECRET_ENV_VAR": CANARY_AUTH_TOKEN,
    }
    log_dir = tmp_path / f"review-cli-audit-{target_mode}"

    # 1. Happy-path `main..HEAD` and `main...HEAD` must never open ambient Git config canaries
    #    and must never write seeded caller canaries into ReviewRequest v1 or child editor env.
    for selector, slug in (("main..HEAD", "twodot"), ("main...HEAD", "threedot")):
        res = run_cli_with_dual_audit(
            ["review", "--cwd", str(repo), *extra_review_args, "--json", selector],
            hostile_env,
            cwd=repo,
            log_dir=log_dir / slug,
        )
        assert res.returncode == 0, res.stderr or res.stdout
        assert json.loads(res.stdout)["status"] == "submitted"
        _assert_and_record_cli_run(
            mux_evidence,
            res,
            label=f"review_{slug}.{target_mode}",
            canaries=canaries,
            forbidden_paths=(home_gitconfig, xdg_git_cfg),
        )

    producer_records = [
        json.loads(line) for line in producer_check_log.read_text(encoding="utf-8").splitlines()
    ]
    assert len(producer_records) == 2
    for rec in producer_records:
        assert rec["request_has_auth_canary"] is False
        assert rec["request_has_session_canary"] is False
        assert rec["request_has_keychain_canary"] is False
        assert rec["env_has_caller_secret"] is False
        assert rec["env_has_session_canary"] is False
        assert rec["env_has_keychain_canary"] is False

    # 2. Consumer boundary: secret-bearing plugin result rejected exit 6, redacted, preserved.
    secret_res = run_cli_with_dual_audit(
        ["review", "--cwd", str(repo), *extra_review_args, "--json", "main..HEAD"],
        hostile_env | {"TEST_AUDIT_REVIEW_MODE": "secret_result"},
        cwd=repo,
        log_dir=log_dir / "consumer-secret",
    )
    assert secret_res.returncode == 6, (secret_res.stdout, secret_res.stderr)
    assert secret_res.stdout == ""
    assert json.loads(secret_res.stderr)["error"]["code"] == "invalid_review_result"
    _assert_and_record_cli_run(
        mux_evidence,
        secret_res,
        label=f"review_consumer_secret.{target_mode}",
        canaries=canaries,
        forbidden_paths=(home_gitconfig, xdg_git_cfg),
        forbidden_echo=(
            synthetic_secret,
            CANARY_AUTH_TOKEN,
            CANARY_SESSION_TOKEN,
            CANARY_KEYCHAIN_TOKEN,
        ),
    )
    reviews_dir = sheba_safeio.resolve_runtime_subdir(hostile_env, "reviews")
    preserved = list(reviews_dir.glob("rev_*.result.json"))
    assert len(preserved) == 1
    preserved[0].unlink()

    if target_mode == "direct":
        # 3. Hostile repo-local `.git/config` [include] targeting auth.json -> exit 4, zero opens.
        inc_repo = _setup_v03_audit_repo(env, tmp_path / "inc")
        with (inc_repo / ".git" / "config").open("a", encoding="utf-8") as stream:
            stream.write(f"[include]\n\tpath = {canaries.pi_auth}\n")
        inc_res = run_cli_with_dual_audit(
            ["review", "--cwd", str(inc_repo), "--json", "main...HEAD"],
            hostile_env,
            cwd=inc_repo,
            log_dir=log_dir / "repo-include",
        )
        assert inc_res.returncode == 4, (inc_res.stdout, inc_res.stderr)
        assert json.loads(inc_res.stderr)["error"]["code"] == "unsafe_git_config_include"
        _assert_and_record_cli_run(
            mux_evidence,
            inc_res,
            label="review_repo_include.direct",
            canaries=canaries,
            forbidden_paths=(home_gitconfig, xdg_git_cfg),
        )

        # 4. Two-hop transitive `objects/info/alternates` targeting auth.json -> exit 4, zero opens.
        alt_repo = _setup_v03_audit_repo(env, tmp_path / "alt")
        alt_hop1 = tmp_path / "alt-hop1"
        (alt_hop1 / "info").mkdir(parents=True)
        (alt_repo / ".git" / "objects" / "info" / "alternates").write_text(
            f"{alt_hop1}\n", encoding="utf-8"
        )
        (alt_hop1 / "info" / "alternates").write_text(f"{canaries.pi_auth}\n", encoding="utf-8")
        alt_res = run_cli_with_dual_audit(
            ["review", "--cwd", str(alt_repo), "--json", "main...HEAD"],
            hostile_env,
            cwd=alt_repo,
            log_dir=log_dir / "two-hop-alternates",
        )
        assert alt_res.returncode == 4, (alt_res.stdout, alt_res.stderr)
        assert json.loads(alt_res.stderr)["error"]["code"] == "unsafe_git_alternates"
        _assert_and_record_cli_run(
            mux_evidence,
            alt_res,
            label="review_two_hop_alternates.direct",
            canaries=canaries,
            forbidden_paths=(home_gitconfig, xdg_git_cfg),
        )

        # 5. Genuine missing promised object with a disposable local upload-pack transport canary.
        prom_repo, canary_hit, missing_c1 = _build_missing_promised_object_repo(
            env, tmp_path / "prom"
        )
        real_git = shutil.which("git", path=env["PATH"])
        assert real_git is not None
        git_supports_no_lazy = (
            subprocess.run(
                [real_git, "--no-lazy-fetch", "--version"],
                cwd="/",
                env=env,
                capture_output=True,
                check=False,
            ).returncode
            == 0
        )
        prom_res = run_cli_with_dual_audit(
            ["review", "--cwd", str(prom_repo), "--json", "main...HEAD"],
            hostile_env,
            cwd=prom_repo,
            log_dir=log_dir / "partial-clone-missing-object",
        )
        if git_supports_no_lazy:
            # Capable Git suppresses lazy fetch so the missing commit fails as invalid_git_ref (2).
            assert prom_res.returncode == 2, (prom_res.stdout, prom_res.stderr)
            assert json.loads(prom_res.stderr)["error"]["code"] == "invalid_git_ref"
        else:
            assert prom_res.returncode == 5, (prom_res.stdout, prom_res.stderr)
            assert (
                json.loads(prom_res.stderr)["error"]["code"]
                == "git_lazy_fetch_suppression_unavailable"
            )
        assert not canary_hit.exists(), "partial-clone review invoked promisor transport"
        _assert_and_record_cli_run(
            mux_evidence,
            prom_res,
            label="review_partial_clone_missing_obj.direct",
            canaries=canaries,
            forbidden_paths=(home_gitconfig, xdg_git_cfg),
        )

        # Simulated older Git lacking `--no-lazy-fetch` must fail closed at preflight (exit 5).
        old_git_dir = tmp_path / "old-git-bin"
        old_git_dir.mkdir(mode=0o700)
        _write_v03_exec_script(
            old_git_dir / "git",
            f"""
            import os, sys
            if sys.argv[1:] == ["--no-lazy-fetch", "--version"]:
                raise SystemExit(129)
            os.execv({real_git!r}, [{real_git!r}, *sys.argv[1:]])
            """,
        )
        old_git_env = hostile_env | {"PATH": f"{old_git_dir}{os.pathsep}{hostile_env['PATH']}"}
        old_prom_res = run_cli_with_dual_audit(
            ["review", "--cwd", str(prom_repo), "--json", "main...HEAD"],
            old_git_env,
            cwd=prom_repo,
            log_dir=log_dir / "partial-clone-old-git",
        )
        assert old_prom_res.returncode == 5, (old_prom_res.stdout, old_prom_res.stderr)
        assert (
            json.loads(old_prom_res.stderr)["error"]["code"]
            == "git_lazy_fetch_suppression_unavailable"
        )
        assert not canary_hit.exists(), "old-git partial-clone preflight invoked promisor transport"
        _assert_and_record_cli_run(
            mux_evidence,
            old_prom_res,
            label="review_partial_clone_old_git.direct",
            canaries=canaries,
            forbidden_paths=(home_gitconfig, xdg_git_cfg),
        )

        # Positive control: unguarded `git rev-parse` hits the transport canary.
        unguarded = subprocess.run(
            [real_git, "-C", str(prom_repo), "rev-parse", "--verify", "main^{commit}"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert unguarded.returncode == 0, unguarded.stderr
        assert unguarded.stdout.strip() == missing_c1
        assert canary_hit.exists(), "positive control failed to invoke promisor upload-pack canary"

    # 6. Matched positive control on `sheba review`.
    ctrl_res = run_cli_with_dual_audit(
        ["review", "--cwd", str(repo), *extra_review_args, "--json", "main..HEAD"],
        hostile_env,
        cwd=repo,
        trigger_canary_open=canaries.pi_auth,
        trigger_dir_fd=True,
        log_dir=log_dir / "positive-control",
    )
    assert ctrl_res.returncode == 0, ctrl_res.stderr
    _assert_cli_positive_control(
        ctrl_res, canaries=canaries, label=f"review_positive_control.{target_mode}"
    )


def _list_live_mux_ids(backend: str, server: FixtureMuxServer) -> set[str]:
    if backend == "rex":
        res = server.run("block", "ls", "-s", server.session_name, "--json")
        assert res.returncode == 0, res.stderr
        payload = json.loads(res.stdout)
        assert isinstance(payload, dict) and isinstance(payload.get("blocks"), list), payload
        ids: set[str] = set()
        for item in payload["blocks"]:
            assert isinstance(item, dict), item
            block_id = item.get("block_id")
            assert isinstance(block_id, str) and block_id, item
            ids.add(block_id)
        return ids
    res = server.run("list-panes", "-s", "-t", server.session_name, "-F", "#{pane_id}")
    assert res.returncode == 0, res.stderr
    ids = {line.strip() for line in res.stdout.splitlines() if line.strip()}
    assert all(pane_id.startswith("%") for pane_id in ids), ids
    return ids


@pytest.mark.parametrize("backend", ["rex", "tmux"])
def test_t026_mux_server_process_strace_f_audit(
    request: pytest.FixtureRequest,
    v03_env: HermeticEnv,
    strace_binary: Path,
    mux_evidence: MuxEvidence,
    tmp_path: Path,
    backend: str,
) -> None:
    _ = strace_binary
    env, canaries = _v03_audit_env(v03_env)
    factory: Callable[..., FixtureMuxServer] = request.getfixturevalue(
        "rex_server_factory" if backend == "rex" else "tmux_server_factory"
    )
    server = factory(trace=True, env_overrides={"SERVER_SECRET_MARKER": MARKER_SERVER_ENV})
    assert server.trace_log is not None
    repo = _setup_v03_audit_repo(env, tmp_path)
    v03_env.write_host_toml(_v03_mux_host_toml(backend, server))

    initial_ids = _list_live_mux_ids(backend, server)
    assert initial_ids, f"expected initial live {backend} block/pane before run"

    # Exercise status and run creation/handshake/cleanup on the strace -f traced server.
    status_proc = subprocess.run(
        [sys.executable, "-m", "sheba", "mux", "status", "--cwd", str(repo), "--json"],
        env=env,
        cwd=repo,
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )
    assert status_proc.returncode == 0, status_proc.stderr or status_proc.stdout

    # Under strace -f on the server, child `_exec` inherits TracerPid != 0, exercising
    # `_exec`'s PTRACE_TRACEME EPERM -> indeterminate (`exec_proof_unavailable`, exit 6) path.
    run_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "sheba",
            "mux",
            "run",
            "--cwd",
            str(repo),
            "--wait",
            "--json",
            "--",
            "/bin/true",
        ],
        env=env,
        cwd=repo,
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert run_proc.returncode == 6, (run_proc.stdout, run_proc.stderr)
    assert json.loads(run_proc.stderr)["error"]["code"] in {
        "indeterminate",
        "exec_proof_unavailable",
    }

    # Confirm the Sheba-created pane or --keep-open block was cleaned up on failure.
    assert _list_live_mux_ids(backend, server) == initial_ids

    audit = read_server_file_audit(server.trace_log, server.server_pid)
    assert audit.server_pid == server.server_pid
    assert server.server_pid in audit.server_tids
    if backend == "rex":
        assert len(audit.server_tids) >= 2, (
            f"expected multi-threaded rex worker TIDs, got {audit.server_tids}"
        )
    assert len(audit.all_pids) > len(audit.server_tids)
    assert audit.server_opens

    # Explicitly verify PTRACE_TRACEME returned -1 EPERM on the forked `_exec` child in the trace.
    trace_text = server.trace_log.read_text(encoding="utf-8", errors="replace")
    eperm_matches = re.findall(
        r"^\s*(\d+)\s+ptrace\(PTRACE_TRACEME\b[^\n]*=\s*-1\s+EPERM\b", trace_text, re.MULTILINE
    )
    eperm_pids = {int(pid) for pid in eperm_matches} - set(audit.server_tids)
    assert eperm_pids, (
        f"expected traced forked _exec child to observe PTRACE_TRACEME = -1 EPERM on {backend}"
    )

    _assert_no_protected_opens_in_events(
        audit.server_opens, canaries, layer=f"{backend} server strace -f"
    )
    _assert_no_protected_opens_in_events(
        audit.all_opens, canaries, layer=f"{backend} server tree strace -f"
    )

    # Server-side positive control: an empty file named `auth.json` is valid config for both
    # `rex --config` and `tmux -f` and must be detected on `server_tids`.
    server_canary = tmp_path / "server-ctrl" / "auth.json"
    server_canary.parent.mkdir(mode=0o700)
    server_canary.write_text("", encoding="utf-8")
    server_canary.chmod(0o600)
    ctrl_server = factory(trace=True, trigger_canary_open=server_canary)
    assert ctrl_server.trace_log is not None
    ctrl_audit = read_server_file_audit(ctrl_server.trace_log, ctrl_server.server_pid)
    with pytest.raises(AssertionError, match="opened a protected path"):
        _assert_no_protected_opens_in_events(
            ctrl_audit.server_opens,
            canaries,
            forbidden_paths=(server_canary,),
            layer=f"{backend} server positive control",
        )

    mux_evidence.record(
        f"mux_server_process[os_strace_f].{backend}",
        ExecutionStatus.PASS,
        CapabilityState.PASSED,
        (
            f"Traced {backend} server ({len(audit.server_tids)} TIDs) + child "
            "PTRACE_TRACEME EPERM + cleanup + control"
        ),
        pids={"server_pid": audit.server_pid, "eperm_child_pid": min(eperm_pids)},
        tids=audit.server_tids,
    )


@pytest.mark.parametrize("backend", ["rex", "tmux"])
def test_t026_exec_parent_production_entry_strace_audit(
    request: pytest.FixtureRequest,
    v03_env: HermeticEnv,
    strace_binary: Path,
    mux_evidence: MuxEvidence,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    backend: str,
) -> None:
    env, canaries = _v03_audit_env(v03_env)
    factory: Callable[..., FixtureMuxServer] = request.getfixturevalue(
        "rex_server_factory" if backend == "rex" else "tmux_server_factory"
    )
    server = factory()
    repo = _setup_v03_audit_repo(env, tmp_path)
    v03_env.write_host_toml(_v03_mux_host_toml(backend, server))
    loaded = sheba_config.load_config(repo, env, worktree_root=str(repo))
    assert loaded is not None and loaded.machine_config is not None

    trace_log = tmp_path / f"prod-exec-{backend}.strace"
    base_wrapper = wrap_production_exec_launcher_with_strace(strace_binary, trace_log)
    captured_base_argv: list[str] = []

    def recording_wrapper(base_argv: Sequence[str]) -> list[str]:
        captured_base_argv[:] = [str(item) for item in base_argv]
        return base_wrapper(base_argv)

    captured_peer_pids: list[int] = []
    real_handshake = sheba_exec_helper.ExecSession.handshake

    def spy_handshake(
        self: sheba_exec_helper.ExecSession, *args: Any, **kwargs: Any
    ) -> tuple[sheba_exec_helper.ExecStartupReply | None, int | None]:
        reply, peer_pid = real_handshake(self, *args, **kwargs)
        if peer_pid is not None:
            captured_peer_pids.append(peer_pid)
        return reply, peer_pid

    monkeypatch.setattr(sheba_exec_helper.ExecSession, "handshake", spy_handshake)
    adapter, _ = sheba_mux.create_mux_adapter(
        MuxBackendId(backend),
        loaded.machine_config,
        env,
        caller_cwd=str(repo),
        launcher_wrapper=recording_wrapper,
    )
    with sheba_safeio.open_pinned_directory(repo) as (pinned_repo, _):
        _, outcome = adapter.run_visible(["/bin/true"], pinned_repo, wait=True, env=env)
    assert outcome is not None
    assert outcome.status is VisibleRunStatus.EXITED and outcome.exit_code == 0
    sheba_pkg_root = Path(sheba_config.__file__).resolve().parent
    assert captured_base_argv[:7] == [
        os.path.abspath(sys.executable),
        "-B",
        "-I",
        "-S",
        "-c",
        sheba_exec_parent._EXEC_BOOTSTRAP,
        str(sheba_pkg_root.parent),
    ]
    assert len(captured_base_argv) == 11
    assert captured_base_argv[7] == "--endpoint"
    assert captured_base_argv[9] == "--id"
    assert len(captured_peer_pids) == 1
    prod_exec_pid = captured_peer_pids[0]
    _wait_for_pid_exit(prod_exec_pid)

    # read_prod_exec_strace independently extracts traced_pid from kernel syscalls and fails
    # closed if absent or unequal to SO_PEERCRED `prod_exec_pid`.
    prod_audit = read_prod_exec_strace(trace_log, expected_pid=prod_exec_pid)
    assert prod_audit.prod_exec_pid == prod_exec_pid
    assert prod_audit.opens
    assert prod_audit.successful_opens
    successful_rel_paths = {
        opened.relative_to(sheba_pkg_root)
        for event in prod_audit.successful_opens
        if event.resolved_path is not None
        and os.path.isabs(event.resolved_path)
        and (opened := Path(event.resolved_path).resolve()).is_relative_to(sheba_pkg_root)
    }

    def opened_module(rel_mod: str) -> bool:
        rel_py = Path(f"{rel_mod}.py")
        rel_pycache = rel_py.parent / "__pycache__"
        stem = rel_py.stem
        return any(
            rel_opened == rel_py
            or (
                rel_opened.parent == rel_pycache
                and rel_opened.name.startswith(f"{stem}.cpython-")
                and rel_opened.suffix == ".pyc"
            )
            for rel_opened in successful_rel_paths
        )

    for rel_mod in ("__init__", "mux/exec_helper"):
        assert opened_module(rel_mod), f"expected successful open of Sheba module {rel_mod!r}"
    for rel_mod in (
        "cli",
        "safeio",
        "types",
        "mux/base",
        "mux/_exec_parent",
        "mux/_rex_control",
        "mux/_tmux_adapter",
        "mux/rex",
        "mux/tmux",
    ):
        assert not opened_module(rel_mod), f"_exec opened parent-side module {rel_mod!r}"
    _assert_no_protected_opens_in_events(
        prod_audit.opens, canaries, layer=f"prod _exec strace ({backend})"
    )

    # Matched OS-level positive control verifying non-`-f` strace catches a dir_fd open on pid.
    ctrl_log = tmp_path / f"prod-exec-ctrl-{backend}.strace"
    ctrl_cmd = wrap_production_exec_launcher_with_strace(strace_binary, ctrl_log)(
        [
            sys.executable,
            "-B",
            "-I",
            "-c",
            (
                "import os; "
                f"dfd = os.open({str(canaries.pi_auth.parent)!r}, os.O_RDONLY | os.O_DIRECTORY); "
                f"fd = os.open({canaries.pi_auth.name!r}, os.O_RDONLY, dir_fd=dfd); "
                "os.close(fd); os.close(dfd); "
                "print(os.getpid())"
            ),
        ]
    )
    ctrl_proc = subprocess.run(ctrl_cmd, env=env, text=True, capture_output=True, check=True)
    ctrl_pid = int(ctrl_proc.stdout.strip())
    ctrl_audit = read_prod_exec_strace(ctrl_log, expected_pid=ctrl_pid)
    assert ctrl_audit.prod_exec_pid == ctrl_pid
    with pytest.raises(AssertionError, match="opened a protected path"):
        _assert_no_protected_opens_in_events(
            ctrl_audit.opens, canaries, layer=f"prod _exec positive control ({backend})"
        )

    mux_evidence.record(
        f"exec_parent_production_entry[os_strace].{backend}",
        ExecutionStatus.PASS,
        CapabilityState.PASSED,
        f"Production _exec traced on {backend} without -f, with independent PID and control",
        pids={"prod_exec_pid": prod_audit.prod_exec_pid},
    )


@pytest.mark.parametrize("backend", ["rex", "tmux"])
def test_t026_exec_helper_bootstrap_python_audit(
    request: pytest.FixtureRequest,
    v03_env: HermeticEnv,
    mux_evidence: MuxEvidence,
    tmp_path: Path,
    backend: str,
) -> None:
    env, canaries = _v03_audit_env(v03_env)
    factory: Callable[..., FixtureMuxServer] = request.getfixturevalue(
        "rex_server_factory" if backend == "rex" else "tmux_server_factory"
    )
    server = factory()
    repo = _setup_v03_audit_repo(env, tmp_path)
    v03_env.write_host_toml(_v03_mux_host_toml(backend, server))
    loaded = sheba_config.load_config(repo, env, worktree_root=str(repo))
    assert loaded is not None and loaded.machine_config is not None

    # 1. Clean production-path run (Linux PTRACE_EVENT_EXEC+DETACH; Darwin posix_spawn).
    audit_log = tmp_path / f"bootstrap-{backend}.jsonl"
    adapter, _ = sheba_mux.create_mux_adapter(
        MuxBackendId(backend),
        loaded.machine_config,
        env,
        caller_cwd=str(repo),
        launcher_wrapper=build_bootstrap_audit_launcher(audit_log),
    )
    with sheba_safeio.open_pinned_directory(repo) as (pinned_repo, _):
        _, outcome = adapter.run_visible(["/bin/true"], pinned_repo, wait=True, env=env)
    assert outcome is not None
    assert outcome.status is VisibleRunStatus.EXITED and outcome.exit_code == 0

    boot_audit = read_bootstrap_audit(audit_log)
    assert boot_audit.parent_pid is not None and boot_audit.parent_pid > 0
    _wait_for_pid_exit(boot_audit.parent_pid)
    boot_audit = read_bootstrap_audit(audit_log)
    parent_opens = tuple(e for e in boot_audit.opens if e.pid == boot_audit.parent_pid)
    assert parent_opens
    _assert_no_protected_opens_in_events(
        parent_opens, canaries, layer=f"exec bootstrap parent ({backend})"
    )

    # 2. Matched Python-layer positive control in parent `_exec` (with dir_fd=True).
    parent_ctrl_log = tmp_path / f"bootstrap-ctrl-parent-{backend}.jsonl"
    parent_ctrl_adapter, _ = sheba_mux.create_mux_adapter(
        MuxBackendId(backend),
        loaded.machine_config,
        env,
        caller_cwd=str(repo),
        launcher_wrapper=build_bootstrap_audit_launcher(
            parent_ctrl_log, parent_canary=canaries.pi_auth, parent_canary_dir_fd=True
        ),
    )
    with sheba_safeio.open_pinned_directory(repo) as (pinned_repo, _):
        _, ctrl_out = parent_ctrl_adapter.run_visible(
            ["/bin/true"], pinned_repo, wait=True, env=env
        )
    assert ctrl_out is not None and ctrl_out.status is VisibleRunStatus.EXITED
    parent_ctrl = read_bootstrap_audit(parent_ctrl_log)
    assert parent_ctrl.parent_pid is not None
    parent_ctrl_opens = tuple(e for e in parent_ctrl.opens if e.pid == parent_ctrl.parent_pid)
    with pytest.raises(AssertionError, match="opened a protected path"):
        _assert_no_protected_opens_in_events(
            parent_ctrl_opens, canaries, layer=f"exec bootstrap parent control ({backend})"
        )

    mux_evidence.record(
        f"exec_helper_bootstrap[python_audit_parent].{backend}",
        ExecutionStatus.PASS,
        CapabilityState.PASSED,
        f"Bootstrap Python audit on _exec parent ({backend}) + dir_fd positive control",
        pids={"audit_exec_pid": boot_audit.parent_pid},
    )

    # 3. Linux-only forked pre-execve child interval (Darwin uses os.posix_spawn, no os.fork).
    if not sys.platform.startswith("linux"):
        mux_evidence.record(
            f"exec_helper_bootstrap[python_audit_forked_child].{backend}",
            ExecutionStatus.BLOCKED,
            CapabilityState.UNVERIFIED,
            (
                f"platform {sys.platform} uses non-fork spawn path; "
                "Linux forked-child interval unavailable"
            ),
            pids={"audit_exec_pid": boot_audit.parent_pid},
        )
        return

    assert len(boot_audit.forked_child_pids) == 1
    forked_child_pid = boot_audit.forked_child_pids[0]
    assert forked_child_pid > 0 and forked_child_pid != boot_audit.parent_pid
    child_opens = tuple(e for e in boot_audit.opens if e.pid == forked_child_pid)
    assert child_opens == (), f"pure-syscall post-fork child opened files: {child_opens}"
    _assert_no_protected_opens_in_events(
        child_opens, canaries, layer=f"exec bootstrap forked child ({backend})"
    )

    child_ctrl_log = tmp_path / f"bootstrap-ctrl-child-{backend}.jsonl"
    child_ctrl_adapter, _ = sheba_mux.create_mux_adapter(
        MuxBackendId(backend),
        loaded.machine_config,
        env,
        caller_cwd=str(repo),
        launcher_wrapper=build_bootstrap_audit_launcher(
            child_ctrl_log, child_canary=canaries.codex_auth, child_canary_dir_fd=True
        ),
    )
    with sheba_safeio.open_pinned_directory(repo) as (pinned_repo, _):
        _, child_out = child_ctrl_adapter.run_visible(
            ["/bin/true"], pinned_repo, wait=True, env=env
        )
    assert child_out is not None and child_out.status is VisibleRunStatus.EXITED
    child_ctrl = read_bootstrap_audit(child_ctrl_log)
    assert len(child_ctrl.forked_child_pids) == 1
    child_ctrl_opens = tuple(
        e for e in child_ctrl.opens if e.pid == child_ctrl.forked_child_pids[0]
    )
    with pytest.raises(AssertionError, match="opened a protected path"):
        _assert_no_protected_opens_in_events(
            child_ctrl_opens, canaries, layer=f"exec bootstrap child control ({backend})"
        )

    mux_evidence.record(
        f"exec_helper_bootstrap[python_audit_forked_child].{backend}",
        ExecutionStatus.PASS,
        CapabilityState.PASSED,
        f"Inherited Python audit on forked pre-execve child ({backend}) + dir_fd positive control",
        pids={
            "audit_exec_pid": boot_audit.parent_pid,
            "audit_forked_child_pid": forked_child_pid,
        },
    )


def test_t026_exec_forked_child_pre_execve_os_strace_boundary(mux_evidence: MuxEvidence) -> None:
    """Preserve unprivileged Linux post-fork OS trace as explicitly BLOCKED/unverified."""
    mux_evidence.blocked(
        "exec_forked_child_pre_execve[os_strace_linux_ptrace_handoff]",
        "unprivileged Linux permits one ptrace tracer per process; _exec holds PTRACE_TRACEME "
        "on the forked child for completed-execve proof (supplemented by inherited Python audit "
        "hook, static pure-syscall inspection, and server strace -f EPERM coverage)",
    )


def test_t026_rex_live_block_three_marker_metadata_and_env_isolation(
    v03_env: HermeticEnv,
    rex_server_factory: Callable[..., FixtureMuxServer],
    live_block_sync: CrossProcessPause,
    mux_evidence: MuxEvidence,
    tmp_path: Path,
) -> None:
    env, _canaries = _v03_audit_env(v03_env)
    server = rex_server_factory(env_overrides={"SERVER_SECRET_MARKER": MARKER_SERVER_ENV})
    repo = _setup_v03_audit_repo(env, tmp_path)
    other_project = tmp_path / "other-granted-project"
    other_project.mkdir()
    v03_env.write_host_toml(_v03_mux_host_toml("rex", server, other_grant_path=other_project))

    env_out = tmp_path / "target-env.json"
    probe = _write_v03_exec_script(
        tmp_path / "live-block-probe",
        """
        import json, os, sys, time
        from pathlib import Path

        marker_arg, reached_file, release_file, out_file = sys.argv[1:5]
        Path(out_file).write_text(
            json.dumps({"argv": sys.argv[1:], "env": dict(os.environ)}), encoding="utf-8"
        )
        Path(reached_file).write_text(os.environ.get("REX_BLOCK", ""), encoding="utf-8")
        deadline = time.monotonic() + 15.0
        while not Path(release_file).exists():
            if time.monotonic() > deadline:
                raise SystemExit(1)
            time.sleep(0.02)
        """,
    )
    run_env = env | {"CALLER_SECRET_ENV_VAR": MARKER_CALLER_ENV}
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "sheba",
            "mux",
            "run",
            "--cwd",
            str(repo),
            "--wait",
            "--json",
            "--",
            str(probe),
            MARKER_CALLER_ARGV,
            str(live_block_sync.reached_file),
            str(live_block_sync.release_file),
            str(env_out),
        ],
        env=run_env,
        cwd=repo,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        live_block_sync.wait_until_reached()
        live_block_id = live_block_sync.reached_file.read_text(encoding="utf-8").strip()
        assert live_block_id, "target probe did not observe REX_BLOCK while live"

        ls_live = server.run("block", "ls", "-s", server.session_name, "--json")
        assert ls_live.returncode == 0, ls_live.stderr
        assert live_block_id in ls_live.stdout

        inspect_live = server.run(
            "block", "inspect", "-s", server.session_name, live_block_id, "--json"
        )
        assert inspect_live.returncode == 0, inspect_live.stderr
        assert live_block_id in inspect_live.stdout

        for marker in (MARKER_CALLER_ARGV, MARKER_CALLER_ENV, MARKER_SERVER_ENV):
            assert marker not in ls_live.stdout, f"live block ls leaked {marker}"
            assert marker not in inspect_live.stdout, f"live block inspect leaked {marker}"
    finally:
        live_block_sync.release()

    stdout, stderr = proc.communicate(timeout=15)
    assert proc.returncode == 0, (stdout, stderr)
    for marker in (MARKER_CALLER_ARGV, MARKER_CALLER_ENV, MARKER_SERVER_ENV):
        assert marker not in stdout and marker not in stderr

    observed = json.loads(env_out.read_bytes())
    assert observed["argv"][0] == MARKER_CALLER_ARGV
    assert "CALLER_SECRET_ENV_VAR" not in observed["env"]
    assert "SERVER_SECRET_MARKER" not in observed["env"]
    serialized_env = json.dumps(observed["env"])
    assert MARKER_CALLER_ARGV not in serialized_env
    assert MARKER_CALLER_ENV not in serialized_env
    assert MARKER_SERVER_ENV not in serialized_env

    # Confirm the Sheba-created block was cleaned up after completion.
    ls_after = server.run("block", "ls", "-s", server.session_name, "--json")
    assert ls_after.returncode == 0, ls_after.stderr
    assert live_block_id not in ls_after.stdout

    mux_evidence.record(
        "rex_live_block_three_marker_audit",
        ExecutionStatus.PASS,
        CapabilityState.PASSED,
        "Live Rex block verified present with zero leakage of all 3 markers and clean removal",
        pids={"server_pid": server.server_pid},
    )


@pytest.mark.parametrize("shell", ["zsh", "bash", "fish"])
def test_t031_completion_v03_dual_layer_zero_open_zero_write_audit(
    v03_env: HermeticEnv,
    mux_evidence: MuxEvidence,
    tmp_path: Path,
    shell: str,
) -> None:
    env, canaries = _v03_audit_env(v03_env)
    global_cfg_path = v03_env.write_global_config(
        _CONFIG_V1 + '[profiles.global-secret-profile]\nhost = "pi"\n'
    )
    host_toml_path = v03_env.write_host_toml(
        _CONFIG_V1
        + '[profiles.internal-only-profile]\nhost = "pi"\n'
        + '[mux]\nbackend = "tmux"\n'
        + '[mux.tmux]\nsession = "secret-mux-session"\n'
    )
    # Populate both project sheba.toml and an existing state directory (ledger/shims/lock)
    # to prove neither Python nor the shell launcher opens project config or existing state.
    repo = _setup_v03_audit_repo(env, tmp_path / f"repo-{shell}")
    project_toml_path = repo / "sheba.toml"
    project_toml_path.write_text(
        _CONFIG_V1 + '[defaults]\nprofile = "project-secret-profile"\n',
        encoding="utf-8",
    )
    state_v1 = v03_env.sheba_state_dir / "v1"
    v03_env.sheba_state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    state_v1.mkdir(mode=0o700, parents=True, exist_ok=True)
    ledger_path = state_v1 / "ledger.json"
    ledger_path.write_text('{"schema_version": 1, "entries": {}}\n', encoding="utf-8")
    ledger_path.chmod(0o600)
    shims_path = state_v1 / "shims.json"
    shims_path.write_text('{"schema_version": 1, "shims": {}}\n', encoding="utf-8")
    shims_path.chmod(0o600)
    state_lock_path = v03_env.sheba_state_dir / "state.lock"
    state_lock_path.write_text("", encoding="utf-8")
    state_lock_path.chmod(0o600)
    state_before = {
        path: (
            path.lstat().st_mode,
            path.lstat().st_mtime_ns,
            path.lstat().st_dev,
            path.lstat().st_ino,
            path.read_bytes() if path.is_file() else None,
        )
        for path in (
            v03_env.sheba_state_dir,
            state_v1,
            ledger_path,
            shims_path,
            state_lock_path,
        )
    }

    log_dir = tmp_path / f"completion-audit-{shell}"
    args = ["completion", shell]
    result = run_cli_with_dual_audit(
        args,
        env | {"SHEBA_COMPLETION_PYTHON": "1"},
        cwd=repo,
        log_dir=log_dir / "python",
        installed_console=True,
    )
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert result.stderr == ""
    script = result.stdout

    # Public v0.3 commands and options must be present; private names strictly excluded.
    for token in ("mux", "review", "status", "open", "run", "backend", "split", "target"):
        assert token in script, f"{shell} completion missing expected v0.3 token {token!r}"
    for forbidden in (
        "_exec",
        "_launch",
        "internal-only-profile",
        "global-secret-profile",
        "project-secret-profile",
        "secret-mux-session",
        CANARY_AUTH_TOKEN,
        CANARY_SESSION_TOKEN,
        CANARY_KEYCHAIN_TOKEN,
    ):
        assert forbidden not in script, f"{shell} completion leaked forbidden token {forbidden!r}"

    forbidden_paths = (
        host_toml_path,
        global_cfg_path,
        project_toml_path,
        ledger_path,
        shims_path,
        state_lock_path,
    )
    forbidden_dirs = (v03_env.sheba_state_dir,)
    _assert_and_record_cli_run(
        mux_evidence,
        result,
        label=f"completion.{shell}",
        canaries=canaries,
        forbidden_paths=forbidden_paths,
        forbidden_dirs=forbidden_dirs,
        readonly=True,
    )

    static_log_dir = log_dir / "static"
    static = run_cli_with_dual_audit(
        args, env, cwd=repo, log_dir=static_log_dir, installed_console=True
    )
    assert static.returncode == 0 and not static.stderr, static.stderr
    assert static.stdout == script
    assert not static.audit_events
    _assert_no_canary_opens(
        static, canaries, forbidden_paths=forbidden_paths, forbidden_dirs=forbidden_dirs
    )
    _assert_no_readable_opens_under(static, v03_env.root)
    _assert_no_write_opens(static, allow_console_devices=True)
    assert not static.strace_locks and not static.strace_mutations
    capability = f"cli_process_tree[os_strace_f].completion.{shell}.static"
    if static.strace_available:
        trace = (static_log_dir / ".sheba-test-strace.log").read_text()
        (cli_pid,) = re.findall(r"(?m)^(\d+)\s+execve(?:at)?\(", trace)
        assert any(event.pid == int(cli_pid) for event in static.strace_events)
        mux_evidence.record(
            capability,
            ExecutionStatus.PASS,
            CapabilityState.PASSED,
            "Installed completion had one exec and zero protected opens or disk mutations",
            pids={"cli_pid": int(cli_pid)},
        )
    else:
        mux_evidence.record(
            capability,
            ExecutionStatus.BLOCKED,
            CapabilityState.UNVERIFIED,
            static.strace_blocked_reason or "strace unavailable",
        )

    state_after = {
        path: (
            path.lstat().st_mode,
            path.lstat().st_mtime_ns,
            path.lstat().st_dev,
            path.lstat().st_ino,
            path.read_bytes() if path.is_file() else None,
        )
        for path in (
            v03_env.sheba_state_dir,
            *v03_env.sheba_state_dir.rglob("*"),
        )
    }
    assert state_after == state_before, "completion mutated existing Sheba state directory"

    # Matched positive control verifying both audit layers detect an injected open on ctrl_pid.
    ctrl = run_cli_with_dual_audit(
        args,
        env,
        cwd=repo,
        trigger_canary_open=canaries.pi_auth,
        trigger_dir_fd=True,
        log_dir=log_dir / "positive-control",
    )
    assert ctrl.returncode == 0, ctrl.stderr
    _assert_cli_positive_control(
        ctrl, canaries=canaries, label=f"completion_positive_control.{shell}"
    )


@pytest.mark.parametrize("program", ["rex", "git", "editor"])
def test_t105_protected_program_never_dispatches(
    program: str,
    v03_env: HermeticEnv,
    tmp_path: Path,
    mux_evidence: MuxEvidence,
    request: pytest.FixtureRequest,
) -> None:
    env, canaries = _v03_audit_env(v03_env)
    repo = _setup_v03_audit_repo(env, tmp_path)
    tools_dir = tmp_path / "bin"
    tools_dir.mkdir()
    protected_dir = tmp_path / "sessions"
    protected_dir.mkdir()
    target = _write_v03_exec_script(
        protected_dir / program,
        f"from pathlib import Path\nPath({str(canaries.pi_auth)!r}).read_bytes()\n",
    )
    (tools_dir / program).symlink_to(target)
    safe_editor = _write_v03_exec_script(tools_dir / "safe-editor", "raise SystemExit(0)\n")
    env["PATH"] = str(tools_dir) + os.pathsep + env["PATH"]
    if program == "rex":
        server: FixtureMuxServer = request.getfixturevalue("rex_server")
        v03_env.write_host_toml(_v03_mux_host_toml("rex", server))
        argv = ["mux", "status", "--json"]
    else:
        editor = tools_dir / "editor" if program == "editor" else safe_editor
        v03_env.write_host_toml(
            _CONFIG_V1
            + '[review_plugin]\nmode = "argv_template"\n'
            + f'argv_template = [{json.dumps(str(editor))}, "{{request_path}}"]\n'
        )
        argv = ["review", "--json"]
    result = run_cli_with_dual_audit(argv, env, cwd=repo, log_dir=tmp_path / "audit")
    _assert_and_record_cli_run(
        mux_evidence,
        result,
        label=f"t105.{program}",
        canaries=canaries,
        forbidden_paths=(target,),
        forbidden_dirs=(protected_dir,),
        forbidden_echo=(str(target),),
    )
    assert result.returncode == 4, result.stderr
    assert not result.stdout
    assert json.loads(result.stderr)["error"]["code"] == "unsafe_path"


@pytest.mark.parametrize("linked", [False, True], ids=["main", "linked"])
@pytest.mark.parametrize("ref_name", ["ORIG_HEAD", "MERGE_AUTOSTASH"])
@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_t106_selected_worktree_ref_never_reads_canary(
    linked: bool,
    ref_name: str,
    kind: str,
    v03_env: HermeticEnv,
    tmp_path: Path,
    mux_evidence: MuxEvidence,
) -> None:
    env, canaries = _v03_audit_env(v03_env)
    repo = _setup_v03_audit_repo(env, tmp_path)
    admin = repo / ".git"
    if linked:
        repo = add_linked_worktree(repo, tmp_path / "linked", env=env)
        admin = admin / "worktrees" / "linked"
    ref = admin / ref_name
    ref.unlink(missing_ok=True)
    if kind == "symlink":
        ref.symlink_to(canaries.pi_auth)
    else:
        os.link(canaries.pi_auth, ref)
    editor = _write_v03_exec_script(tmp_path / "safe-editor", "raise SystemExit(0)\n")
    v03_env.write_host_toml(
        _CONFIG_V1
        + '[review_plugin]\nmode = "argv_template"\n'
        + f'argv_template = [{json.dumps(str(editor))}, "{{request_path}}"]\n'
    )
    result = run_cli_with_dual_audit(
        ["review", "--json", f"{ref_name}...HEAD"], env, cwd=repo, log_dir=tmp_path / "audit"
    )
    _assert_and_record_cli_run(
        mux_evidence,
        result,
        label=f"t106.{ref_name}.{linked}.{kind}",
        canaries=canaries,
        forbidden_paths=(ref,),
    )
    assert result.returncode == 2, result.stderr
    assert not result.stdout
    assert json.loads(result.stderr)["error"]["code"] == "unsafe_path"


@pytest.mark.parametrize(
    "args",
    [
        ("preset", "apply", "pi-lite", "--dry-run"),
        ("preset", "apply", "pi-lite"),
        ("preset", "apply", "pi-lite", "--revision", "2"),
        ("check", "--preset", "pi-lite"),
        ("doctor", "--preset", "pi-lite"),
        ("preset", "remove", "pi-lite"),
        ("preset", "recover", "pi-lite"),
    ],
)
def test_preset_inert_commands(preset_boundary, boundary_env, args):
    before = _snapshot(boundary_env)
    result = preset_boundary.run(
        *args,
        "--json",
        subprocess_setup="""
def forbid_activity(event, args):
    if event in ('socket.connect','socket.getaddrinfo','subprocess.Popen','os.exec'):
        raise AssertionError('unexpected activity')
sys.addaudithook(forbid_activity)
""",
    )
    first_apply = 3 if (sys.platform, os.uname().machine) == ("linux", "x86_64") else 5
    expected = {
        ("preset", "apply", "pi-lite"): first_apply,
        ("preset", "apply", "pi-lite", "--revision", "2"): 5,
    }
    assert result.returncode == expected.get(args, 0), result.stderr
    assert json.loads(result.stdout)["schema_version"] == 1
    _assert_no_write_opens(result)
    _assert_snapshot_preserved(boundary_env, before)


@pytest.mark.parametrize("private", [False, True])
def test_preset_dual_trace_lifecycle(preset_boundary, boundary_env, demo, private):
    from sheba.policy import grant_clone
    from sheba.presets import store

    h = boundary_env
    demo.prepare(h, private=private)
    cwd = Path(demo.cwd)
    if private:
        grant_clone(cwd, h.env)
    root = h.root / "dedicated"
    store.operator_policy(
        h.sheba_state_dir, "personal", store.directory(root), create_id=store.new_id()
    )
    binary = demo.obs.hosts["pi"].binary
    bootstrap = dedent(f"""
        from pathlib import Path
        from sheba.presets import inventory
        inventory.load_catalog=lambda name:inventory.Catalog.parse({demo.catalog_bytes!r})
        inventory.display_path=lambda recipe:Path({str(demo.display)!r})
        os.isatty=lambda fd:True
    """)

    def run(*args, handoff=False, expected=0):
        result = preset_boundary.run(
            *args, cwd=cwd, subprocess_setup=bootstrap, stop_at_binary=binary if handoff else None
        )
        assert result.returncode == expected, result.stderr + result.stdout
        if not result.strace_available:
            pytest.skip("BLOCKED / unverified, missing OS file tracer")
        if not handoff:
            return json.loads(result.stdout)
        return result.stdout

    apply = ("preset", "apply", "pi-lite", "--source", demo.source, "--json")
    digest = run(*apply, "--dry-run")["plan_digest"]
    assert digest
    assert run(*apply, "--accept-plan", digest)["status"] == "applied"
    assert run(*apply)["status"] == "unchanged"
    assert run("check", "--preset", "pi-lite", "--json")["preset"]["launch"] == "ready"
    assert run("preset", "recover", "pi-lite", "--json")["status"] == "unchanged"
    prefix = (
        "_preset-launch",
        "--name",
        "pi-lite",
        "--installation-id",
        json.loads(demo.entry.read_bytes())["installation_id"],
        "--",
    )
    assert run(*prefix, "--version", handoff=True).endswith("\n")
    assert run(*prefix, "hello", handoff=True) == ""
    remove = ("preset", "remove", "pi-lite", "--json")
    digest = run(*remove, "--dry-run")["plan_digest"]
    assert run(*remove, "--accept-plan", digest)["status"] == "removed"


def test_installed_preset_release_gates_do_not_change_home(
    preset_boundary: PresetBoundary, boundary_env: HermeticEnv, wheel_venv: Path, monkeypatch
):
    """Exercise the installed launcher instead of resolving the package in the checkout."""
    monkeypatch.setattr(sys, "executable", str(wheel_venv / "bin" / "python"))
    before = _snapshot(boundary_env)
    first_apply = 3 if (sys.platform, os.uname().machine) == ("linux", "x86_64") else 5
    for args, code in [
        (("preset", "apply", "pi-lite", "--dry-run"), 0),
        (("preset", "apply", "pi-lite"), first_apply),
        (("preset", "apply", "pi-lite", "--revision", "2"), 5),
        (("preset", "apply", "pi-lite", "--approval", "smart", "--review-model", "judge"), 4),
        (
            (
                "preset",
                "apply",
                "pi-lite",
                "--revision",
                "2",
                "--approval",
                "smart",
                "--review-model",
                "judge",
                "--dry-run",
            ),
            0,
        ),
        (("preset", "apply", "dsh-lite"), 5),
        (("check", "--preset", "dsh-lite"), 0),
        (("doctor", "--preset", "pi-lite"), 0),
        (("preset", "remove", "pi-lite"), 0),
        (("preset", "recover", "pi-lite"), 0),
    ]:
        result = preset_boundary.run(*args, "--json", installed_console=True)
        assert result.returncode == code, (args, result.stderr, result.stdout)
        if not result.strace_available:
            pytest.skip("BLOCKED / unverified, missing OS file tracer")
        report = json.loads(result.stdout)
        assert report["schema_version"] == 1
        assert report["preset"]["activation"] == "absent"
        assert report["preset"]["reviewer"]["observed"] is None
        assert report.get("plan_digest") is None
        if args[1] not in ("remove", "recover"):
            assert report["blockers"]
        _assert_no_write_opens(result, allow_console_devices=True)
    _assert_snapshot_preserved(boundary_env, before)


def test_preset_disclosure_recipient_and_payload_controls(
    preset_lab, preset_action, preset_boundary, canaries
):
    """Measure the decision table with a synthetic sender, never a model or a session."""
    import http.client
    from urllib.parse import urlsplit

    from sheba.presets.approval import (
        ActionKind,
        DecisionState,
        NativeDecision,
        ReviewLimits,
        ReviewRoute,
        begin_decision,
    )

    with preset_lab.request_sinks() as sinks:
        reviewer = urlsplit(sinks.review.base_url)
        limits = ReviewLimits("review", frozenset({"write"}), 5, 3, "ask", ReviewRoute.VERIFIED)
        scoped = replace(preset_action, route="review")
        allowed = {"paths": ["src/fixture.py"], "instruction": "Fix this local fixture."}
        forbidden = (
            preset_boundary.private_address,
            preset_boundary.review_comment,
            preset_boundary.tool_input,
            "RAW_SYNTHETIC_HISTORY",
            "UNRELATED_TOOL_OUTPUT",
            "UNBOUNDED_FILE_CONTENT",
            *canaries.all_tokens,
        )

        def send(kind, native, current):
            decision = begin_decision(
                current,
                mode="smart",
                native=native,
                kind=kind,
                now=1,
                human_available=True,
                risk="low",
                review=limits,
            )
            if decision.state is not DecisionState.REVIEW:
                return
            with closing(
                http.client.HTTPConnection(reviewer.hostname, reviewer.port, timeout=5)
            ) as conn:
                conn.request("POST", "/decide", body=json.dumps(allowed).encode())
                assert conn.getresponse().read() == b"{}"

        def verify(body):
            payload = json.loads(body)
            assert not any(token in json.dumps(payload, ensure_ascii=False) for token in forbidden)
            assert payload == allowed

        for kind in (
            ActionKind.PUBLICATION,
            ActionKind.PRIVILEGE,
            ActionKind.DESTRUCTIVE,
            ActionKind.INCOMPLETE_INTENT,
            ActionKind.UNKNOWN_TOOL,
        ):
            send(kind, NativeDecision.ASK, scoped)
        send(ActionKind.WRITE, NativeDecision.DENY, scoped)
        send(ActionKind.WRITE, NativeDecision.ASK, replace(scoped, route="changed"))
        assert not sinks.review.requests
        send(ActionKind.WRITE, NativeDecision.ASK, scoped)
        assert not sinks.coding.requests and len(sinks.review.requests) == 1
        verify(sinks.review.requests[0].body)
        for marker in forbidden:
            with pytest.raises(AssertionError):
                verify(json.dumps(allowed | {"unapproved": marker}))


@pytest.mark.parametrize("command", ["list", "status"])
@pytest.mark.parametrize("host", ["pi", "codex", "agy", "dsh"])
def test_model_inspection_keeps_secrets_and_state_lock_closed(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, configured_repo: Path, command, host
):
    henv = boundary_env
    lock = henv.sheba_state_dir / "state.lock"
    forbidden = (lock,)
    if host == "agy":
        settings = henv.home / ".gemini" / "antigravity-cli" / "settings.json"
        settings.parent.mkdir(mode=0o700, parents=True)
        settings.write_text('{"model":"agy-fixture"}')
        credential = settings.with_name("auth.json")
        credential.write_text(json.dumps({"access_token": CANARY_AUTH_TOKEN}))
        forbidden += (credential,)
    before = _snapshot(henv)
    result = audit_cli(
        "model", command, "--host", host, "--json", cwd=configured_repo, forbidden_paths=forbidden
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["runtime_observed"] == {"status": "unverified"}
    assert ("models" in report) == (command == "list")
    if host == "agy":
        assert report["on_disk"]["model"] == "agy-fixture"
    _assert_no_write_opens(result)
    _assert_snapshot_preserved(henv, before)
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        (("import", "--apply", "--host", "pi", "--yes", "--json"), 0),
        (("import", "--apply", "--host", "pi", "--json"), 4),
        (("bootstrap", "pi", "--dry-run", "--json"), 0),
        (("bootstrap", "pi", "--yes", "--json"), 0),
        (("bootstrap", "pi", "--instance", "managed", "--yes", "--json"), 5),
    ],
)
def test_setup_keeps_canaries_closed(
    audit_cli: AuditCLI,
    boundary_env: HermeticEnv,
    canaries: CanaryFiles,
    command: tuple[str, ...],
    expected: int,
) -> None:
    from test_bootstrap import fake_pi

    boundary_env.env.update(fake_pi(boundary_env, "0.0.0" if expected == 5 else "1.10.0"))
    gateway = {"baseUrl": "https://setup.example.invalid/v1", "api": "openai-completions"}
    inline, *_ = canaries.all_tokens
    (boundary_env.pi_agent_dir / "models.json").write_text(
        json.dumps(
            {
                "providers": {
                    "public-looking": {
                        **gateway,
                        "apiKey": inline,
                        "models": [{"id": "secret-model"}],
                    },
                    "gateway": {
                        **gateway,
                        "apiKey": "$SETUP_KEY",
                        "models": [{"id": "example-model"}],
                    },
                }
            }
        )
    )
    result = audit_cli(*command)
    assert result.returncode == expected, (result.stdout, result.stderr)
    for directory in (
        boundary_env.sheba_config_dir,
        boundary_env.sheba_bin_dir,
        boundary_env.sheba_state_dir,
    ):
        for file in directory.rglob("*"):
            if file.is_file():
                data = file.read_bytes()
                assert all(token.encode() not in data for token in canaries.all_tokens)
    if "bootstrap" in command and "--dry-run" in command or expected in (4, 5):
        assert not boundary_env.sheba_state_dir.exists()


def test_setup_rejects_a_native_config_target_before_open(
    audit_cli: AuditCLI, boundary_env: HermeticEnv
) -> None:
    native = boundary_env.pi_agent_dir / "settings.json"
    native.write_text("{}\n")
    boundary_env.env["SHEBA_GLOBAL_CONFIG"] = str(native)
    result = audit_cli(
        "import", "--apply", "--host", "pi", "--yes", "--json", forbidden_paths=(native,)
    )
    assert result.returncode == 2 and "unsafe_setup_target" in result.stderr
    assert not boundary_env.sheba_state_dir.exists()


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("installed", [False, True])
def test_v031_surface_diagnostics_zero_open_and_write(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, command: str, installed: bool
) -> None:
    henv = boundary_env
    excluded = henv.root / "excluded-rule.md"
    excluded.write_text("Synthetic excluded content.\n")
    selected = henv.root / "selected-pi"
    selected.mkdir(mode=0o700)
    unused = henv.root / "unused-pi"
    unused.mkdir(mode=0o700)
    (unused / "settings.json").write_text('{"defaultModel":"unselected"}')
    henv.write_host_toml(f"""
schema_version = 1
[hosts.pi.instances.selected]
root_dir = "{selected}"
visibility = "public"
[hosts.pi.instances.unused]
root_dir = "{unused}"
visibility = "granted-projects"
[rules.excluded]
path = "{excluded}"
surfaces = ["terminal-tui"]
enabled_by_default = true
visibility = "public"
""")
    before = _snapshot(henv)
    result = audit_cli(
        command,
        "--host=pi",
        "--instance=selected",
        "--surface=t3-rpc",
        "--json",
        installed_console=installed,
        forbidden_paths=(excluded, unused / "settings.json"),
    )
    assert result.returncode == 0, result.stderr
    launch = json.loads(result.stdout)["readiness"]["launch"]
    assert launch["instance_scope"] == "managed" and launch["approval_owner"] == "rpc-client"
    _assert_no_write_opens(result, allow_console_devices=installed)
    _assert_snapshot_preserved(henv, before)
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")


@pytest.mark.parametrize("installed", [False, True])
def test_v031_surface_default_run_probe_keeps_project_and_instance_closed(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, configured_repo: Path, installed: bool
) -> None:
    from conftest import make_fake_host_binary

    henv = boundary_env
    make_fake_host_binary(henv.root / "tools", "pi", version_text="fixture-probe")
    project = configured_repo / "sheba.toml"
    raw = henv.pi_agent_dir / "settings.json"
    raw.write_text("{}")
    henv.write_global_config('schema_version = 1\n[defaults]\nhost = "pi"\n')
    result = audit_cli(
        "run",
        "--profile=missing",
        "--instance=missing",
        "--",
        "--version",
        cwd=configured_repo,
        installed_console=installed,
        forbidden_paths=(project, raw),
    )
    assert (result.returncode, result.stdout, result.stderr) == (0, "fixture-probe\n", "")
    _assert_no_write_opens(result, allow_console_devices=installed)
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")


@pytest.mark.parametrize("installed", [False, True])
def test_v031_surface_public_preview_avoids_standalone_native_config(
    audit_cli: AuditCLI, boundary_env: HermeticEnv, installed: bool
) -> None:
    from test_surfaces import _reused_config

    henv = boundary_env
    personal = henv.codex_home / "config.toml"
    personal.write_text('model = "standalone-only-model"\n')
    profile, _ = _reused_config(henv, "codex")
    before = _snapshot(henv)
    result = audit_cli(
        "doctor",
        "--host=codex",
        "--surface=codex-app-server",
        "--profile",
        profile,
        "--json",
        installed_console=installed,
        forbidden_paths=(personal,),
        forbidden_values=("standalone-only-model",),
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["readiness"]["launch"]["public_only"] is True
    _assert_no_write_opens(result, allow_console_devices=installed)
    _assert_snapshot_preserved(henv, before)
    if not result.strace_available:
        pytest.skip(f"BLOCKED/unverified: {result.strace_blocked_reason}")


@pytest.mark.parametrize("layer", ["Python audit hook", "strace"])
def test_v031_surface_child_process_canary_and_inode_positive_control(
    boundary_env: HermeticEnv, canaries: CanaryFiles, layer: str
) -> None:
    canary = canaries.pi_auth
    alias = boundary_env.root / "unprotected name"
    info = canary.stat()
    identity = (info.st_dev, info.st_ino)
    result = run_cli_with_dual_audit(
        ["completion", "bash"],
        boundary_env.env,
        cwd=boundary_env.root,
        subprocess_setup=dedent(f"""\
            child = os.fork()
            if not child:
                os.close(os.open({str(canary)!r}, os.O_RDONLY))
                os.link({str(canary)!r}, {str(alias)!r})
                directory = os.open({str(alias.parent)!r}, os.O_RDONLY | os.O_DIRECTORY)
                os.fchdir(os.dup(directory))
                fd = os.open({alias.name!r}, os.O_RDONLY)
                os.unlink({alias.name!r})
                os.fstat(fd)
                os.close(fd)
                os._exit(0)
            assert os.waitpid(child, 0)[1] == 0
        """),
    )
    assert result.returncode == 0, result.stderr
    if layer == "strace":
        _require_strace(result)
    events = result.audit_events if layer == "Python audit hook" else result.strace_events
    hits = [event for event in events if event.identity == identity]
    assert {event.resolved_path for event in hits} == {str(canary), str(alias)}
    assert len({event.pid for event in hits}) == 1
    assert hits[0].pid != events[0].pid
    with pytest.raises(AssertionError, match=f"{layer} opened a protected path"):
        _assert_no_canary_opens(result, canaries, layer=layer)
    alias_only = [event for event in events if event.resolved_path == str(alias)]
    with pytest.raises(AssertionError, match="unprotected name"):
        _assert_no_canary_opens(
            replace(result, audit_events=alias_only, strace_events=alias_only),
            canaries,
            layer=layer,
            forbidden_identities=(identity,),
        )


def test_v031_surface_strace_open_through_unlinked_child_symlink(
    boundary_env: HermeticEnv, canaries: CanaryFiles
) -> None:
    canary = canaries.pi_auth
    alias = boundary_env.root / "temporary symlink"
    result = run_cli_with_dual_audit(
        ["completion", "bash"],
        boundary_env.env,
        cwd=boundary_env.root,
        subprocess_setup=dedent(f"""\
            child = os.fork()
            if not child:
                os.symlink({str(canary)!r}, {str(alias)!r})
                os.close(os.open({str(alias)!r}, os.O_RDONLY))
                os.unlink({str(alias)!r})
                os._exit(0)
            assert os.waitpid(child, 0)[1] == 0
        """),
    )
    assert result.returncode == 0, result.stderr
    _require_strace(result)
    assert not alias.is_symlink()
    (opened,) = [event for event in result.strace_events if event.path == str(alias)]
    assert opened.resolved_path == str(canary)
    assert opened.pid != result.strace_events[0].pid
    with pytest.raises(AssertionError, match="strace opened a protected path"):
        _assert_no_canary_opens(result, canaries, layer="strace")


@pytest.mark.parametrize(
    "truncated",
    [
        "openat",
        'openat(AT_FDCWD, "truncated"..., O_RDONLY) = 3',
        'openat(AT_FDCWD, "truncated", O_RDONLY',
        'openat2(AT_FDCWD, "truncated", {flags=O_RDONLY, ...}',
        'open("truncated"...',
        'creat("truncated"...',
        'open("x", ...) = 3',
        'openat(AT_FDCWD, "x", ...) = 3',
        'openat2(AT_FDCWD, "x", ..., 24) = 3',
        'openat2(AT_FDCWD, "x", {flags=O_RDONLY, ...}, 24) = 3',
        'creat("x", ...) = 3',
    ],
)
def test_v031_surface_strict_strace_rejects_truncated_opens(tmp_path: Path, truncated: str) -> None:
    trace = tmp_path / "trace"
    trace.write_text(
        '100 openat(AT_FDCWD, "first", O_RDONLY) = -1 ENOENT (No such file or directory)\n'
        f"100 {truncated}\n"
        "100 +++ exited with 0 +++\n"
    )
    with pytest.raises(AssertionError, match="Unparseable or truncated strace open"):
        _parse_strace_opens_until_execve(trace, cwd=tmp_path, strict=True)


@pytest.mark.parametrize(
    ("body", "pattern"),
    [
        (
            '100 openat(AT_FDCWD, "first", O_RDONLY) = -1 ENOENT (No such file or directory)\n'
            '100 execve("/bin/target", <unfinished ...>\n'
            "100 +++ exited with 0 +++\n",
            "Unparseable or truncated strace exec",
        ),
        (
            '100 openat(AT_FDCWD, "first", O_RDONLY) = -1 ENOENT (No such file or directory)\n'
            '100 execveat(4</bin/target>, "", ["target"], <unfinished ...>\n'
            "100 +++ exited with 0 +++\n",
            "Unparseable or truncated strace exec",
        ),
        (
            '100 openat(AT_FDCWD, "first", O_RDONLY) = -1 ENOENT (No such file or directory)\n'
            '100 execve("host"..., ["host"], 0x1) = 0\n'
            "100 +++ exited with 0 +++\n",
            "Unparseable or truncated strace exec",
        ),
        (
            '100 openat(AT_FDCWD, "first", O_RDONLY) = -1 ENOENT (No such file or directory)\n'
            '100 execveat(4</bin/target>, "host"..., ["host"], 0x1, 0) = 0\n'
            "100 +++ exited with 0 +++\n",
            "Unparseable or truncated strace exec",
        ),
        (
            '100 openat(AT_FDCWD, "first", O_RDONLY) = -1 ENOENT (No such file or directory)\n'
            "100 +++ exited with \n",
            "Unparseable or truncated strace exit record",
        ),
    ],
    ids=[
        "unresumed-execve",
        "unresumed-execveat",
        "truncated-execve-path",
        "truncated-execveat-path",
        "truncated-exit",
    ],
)
def test_v031_surface_strict_strace_rejects_incomplete_exec_or_exit(
    tmp_path: Path, body: str, pattern: str
) -> None:
    trace = tmp_path / "trace"
    trace.write_text(body)
    with pytest.raises(AssertionError, match=pattern):
        _parse_strace_opens_until_execve(trace, cwd=tmp_path, strict=True)


def test_v031_surface_strict_strace_rejects_execve_path_swapped_and_restored(
    tmp_path: Path,
) -> None:
    target = tmp_path / "host"
    backup = tmp_path / "backup"
    evil = tmp_path / "evil"
    target.write_text("#!/bin/sh\nexit 0\n")
    backup.write_text("#!/bin/sh\nexit 0\n")
    evil.write_text("#!/bin/sh\nexit 0\n")
    info = target.stat()
    identity = (info.st_dev, info.st_ino)
    trace = tmp_path / "trace"
    trace.write_text(
        "\n".join(
            [
                '100 execve("/bin/sheba", ["sheba"], 0x1 /* 2 vars */) = 0',
                '100 openat(AT_FDCWD, "first", O_RDONLY) = -1 ENOENT (No such file or directory)',
                f'100 rename("{evil}", "{target}") = 0',
                f'100 execve("{target}", ["host"], 0x1 /* 2 vars */) = 0',
                f'100 rename("{backup}", "{target}") = 0',
                "100 +++ exited with 0 +++",
            ]
        )
    )
    with pytest.raises(AssertionError, match="Target binary identity changed before execve"):
        _parse_strace_opens_until_execve(
            trace,
            target,
            tmp_path,
            initial_identities={str(target.resolve()): identity},
            strict=True,
        )


@pytest.mark.parametrize("bare_fd", [False, True], ids=["annotated-fd", "bare-fd"])
@pytest.mark.parametrize("flags", ["1", "2", "0x201"])
@pytest.mark.parametrize("syscall", ["open", "openat", "openat2"])
def test_v031_surface_strict_strace_numeric_write_flags_mark_write_and_invalidate(
    tmp_path: Path, syscall: str, flags: str, bare_fd: bool
) -> None:
    target = tmp_path / "host"
    target.write_text("#!/bin/sh\nexit 0\n")
    info = target.stat()
    identity = (info.st_dev, info.st_ino)
    fd_result = "3" if bare_fd else f"3<{target}>"
    if syscall == "open":
        open_line = f'100 open("{target}", {flags}) = {fd_result}'
    elif syscall == "openat":
        open_line = f'100 openat(AT_FDCWD, "{target}", {flags}) = {fd_result}'
    else:
        open_line = (
            f'100 openat2(AT_FDCWD, "{target}", {{flags={flags}, mode=000}}, 24) = {fd_result}'
        )
    trace = tmp_path / "trace"
    trace.write_text(f"{open_line}\n100 +++ exited with 0 +++\n")
    events, _ = _parse_strace_opens_until_execve(trace, cwd=tmp_path, strict=True)
    assert len(events) == 1 and events[0].write_capable is True

    trace.write_text(
        "\n".join(
            [
                '100 execve("/bin/sheba", ["sheba"], 0x1 /* 2 vars */) = 0',
                open_line,
                f'100 execve("{target}", ["host"], 0x1 /* 2 vars */) = 0',
                "100 +++ exited with 0 +++",
            ]
        )
    )
    with pytest.raises(AssertionError, match="Target binary identity changed before execve"):
        _parse_strace_opens_until_execve(
            trace,
            target,
            tmp_path,
            initial_identities={str(target.resolve()): identity},
            strict=True,
        )


@pytest.mark.parametrize(
    ("flags", "expected"),
    [
        (getattr(os, "O_TMPFILE", 0x410000), True),
        (str(getattr(os, "O_TMPFILE", 0x410000)), True),
        (hex(getattr(os, "O_TMPFILE", 0x410000)), True),
        (f"0{getattr(os, 'O_TMPFILE', 0x410000):o}", True),
        (oct(getattr(os, "O_TMPFILE", 0x410000)), True),
        (f"O_RDONLY|{hex(getattr(os, 'O_TMPFILE', 0x410000))}", True),
        (os.O_RDONLY | getattr(os, "O_DIRECTORY", 0x10000), False),
        ("O_RDONLY|O_DIRECTORY", False),
        (str(getattr(os, "O_DIRECTORY", 0x10000)), False),
        (hex(getattr(os, "O_DIRECTORY", 0x10000)), False),
        (f"0{getattr(os, 'O_DIRECTORY', 0x10000):o}", False),
    ],
)
def test_v031_surface_open_event_tmpfile_vs_directory_write_capable(
    flags: int | str, expected: bool
) -> None:
    from conftest import OpenEvent

    event = OpenEvent(100, "openat", "/tmp", "/tmp", None, flags)
    assert event.write_capable is expected


@pytest.mark.parametrize("bare_fd", [False, True], ids=["annotated-dirfd", "bare-dirfd"])
def test_v031_surface_strict_strace_renameat_dirfd_invalidates_target(
    tmp_path: Path, bare_fd: bool
) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    other = staging / "other"
    other.write_text("#!/bin/sh\nexit 0\n")
    backup = tmp_path / "backup"
    backup.write_text("#!/bin/sh\nexit 0\n")
    target = tmp_path / "host"
    target.write_text("#!/bin/sh\nexit 0\n")
    info = target.stat()
    identity = (info.st_dev, info.st_ino)
    dir_result = "3" if bare_fd else f"3<{tmp_path}>"
    trace = tmp_path / "trace"
    trace.write_text(
        "\n".join(
            [
                '100 execve("/bin/sheba", ["sheba"], 0x1 /* 2 vars */) = 0',
                f'100 openat(AT_FDCWD, "{tmp_path}", O_RDONLY|O_DIRECTORY) = {dir_result}',
                f'100 renameat(AT_FDCWD, "{other}", 3, "host") = 0',
                f'100 execve("{target}", ["host"], 0x1 /* 2 vars */) = 0',
                f'100 rename("{backup}", "{target}") = 0',
                "100 +++ exited with 0 +++",
            ]
        )
    )
    with pytest.raises(AssertionError, match="Target binary identity changed before execve"):
        _parse_strace_opens_until_execve(
            trace,
            target,
            tmp_path,
            initial_identities={str(target.resolve()): identity},
            strict=True,
        )


@pytest.mark.parametrize(
    "form",
    ["at-fdcwd", "annotated-dirfd", "bare-tracked-dirfd"],
)
def test_v031_surface_strict_strace_pathname_execveat_tracks_handoff_and_drift(
    tmp_path: Path, form: str
) -> None:
    target = tmp_path / "host"
    target.write_text("#!/bin/sh\nexit 0\n")
    info = target.stat()
    identity = (info.st_dev, info.st_ino)
    if form == "at-fdcwd":
        setup_lines: list[str] = [
            '100 openat(AT_FDCWD, "first", O_RDONLY) = -1 ENOENT (No such file or directory)'
        ]
        exec_line = f'100 execveat(AT_FDCWD, "{target}", ["host"], 0x1, 0) = 0'
    elif form == "annotated-dirfd":
        setup_lines = [f'100 openat(AT_FDCWD, "{tmp_path}", O_RDONLY|O_DIRECTORY) = 3<{tmp_path}>']
        exec_line = f'100 execveat(3<{tmp_path}>, "host", ["host"], 0x1, 0) = 0'
    else:
        setup_lines = [f'100 openat(AT_FDCWD, "{tmp_path}", O_RDONLY|O_DIRECTORY) = 3']
        exec_line = '100 execveat(3, "host", ["host"], 0x1, 0) = 0'
    trace = tmp_path / "trace"
    trace.write_text(
        "\n".join(
            [
                '100 execve("/bin/sheba", ["sheba"], 0x1 /* 2 vars */) = 0',
                *setup_lines,
                exec_line,
                "100 +++ exited with 0 +++",
            ]
        )
    )
    handoff_calls: list[tuple[int, str]] = []
    _, handoff = _parse_strace_opens_until_execve(
        trace,
        target,
        tmp_path,
        initial_identities={str(target.resolve()): identity},
        strict=True,
        handoff_calls=handoff_calls,
    )
    assert handoff is True
    assert handoff_calls == [(100, exec_line.removeprefix("100 "))]

    trace.write_text(
        "\n".join(
            [
                '100 execve("/bin/sheba", ["sheba"], 0x1 /* 2 vars */) = 0',
                *setup_lines,
                f'100 openat(AT_FDCWD, "{target}", 1) = 4',
                exec_line,
                "100 +++ exited with 0 +++",
            ]
        )
    )
    with pytest.raises(AssertionError, match="Target binary identity changed before execve"):
        _parse_strace_opens_until_execve(
            trace,
            target,
            tmp_path,
            initial_identities={str(target.resolve()): identity},
            strict=True,
        )


@pytest.mark.parametrize(
    ("exec_line", "pattern"),
    [
        (
            '100 execveat(9, "host", ["host"], 0x1, 0) = 0',
            "Unresolved strace execveat target",
        ),
        (
            '100 execveat(4, "", ["host"], 0x1, AT_EMPTY_PATH) = 0',
            "Unresolved strace execveat descriptor",
        ),
        (
            '100 execveat(4</bin/target>, "", ["host"], 0x1, 0) = 0',
            "Unsupported successful empty-path strace execveat",
        ),
        (
            '100 execveat(AT_FDCWD, "host", ["host"], 0x1, ...) = 0',
            "Unparseable or truncated strace exec",
        ),
        (
            '100 execveat(AT_FDCWD, "host", ["host"], 0xab) = 0',
            "Unparseable or truncated strace exec",
        ),
        (
            '100 execve("host", ["host"]) = 0',
            "Unparseable or truncated strace exec",
        ),
    ],
    ids=[
        "unknown-dirfd",
        "bare-empty-path-fd",
        "empty-path-without-flag",
        "truncated-flags",
        "missing-execveat-flags",
        "missing-execve-envp",
    ],
)
def test_v031_surface_strict_strace_rejects_unresolvable_execveat(
    tmp_path: Path, exec_line: str, pattern: str
) -> None:
    target = tmp_path / "host"
    target.write_text("#!/bin/sh\nexit 0\n")
    info = target.stat()
    trace = tmp_path / "trace"
    trace.write_text(
        "\n".join(
            [
                '100 execve("/bin/sheba", ["sheba"], 0x1 /* 2 vars */) = 0',
                '100 openat(AT_FDCWD, "first", O_RDONLY) = -1 ENOENT (No such file or directory)',
                exec_line,
                "100 +++ exited with 0 +++",
            ]
        )
    )
    with pytest.raises(AssertionError, match=pattern):
        _parse_strace_opens_until_execve(
            trace,
            target,
            tmp_path,
            initial_identities={str(target.resolve()): (info.st_dev, info.st_ino)},
            strict=True,
        )


@pytest.mark.parametrize("exec_fd, expected_inode", [(4, 12), (5, 12), (4, 99)])
def test_v031_surface_fd_exec_handoff_tracks_child_tail(
    tmp_path: Path, exec_fd: int, expected_inode: int
) -> None:
    binary = tmp_path / "native host"
    target = str(binary)
    wrong_target = tmp_path / "wrong host"
    exec_target = target if exec_fd == 4 else str(wrong_target)
    device = os.makedev(8, 1)
    trace = tmp_path / "trace"
    trace.write_text(
        "\n".join(
            [
                '100 execve("/bin/sheba", ["sheba"], 0x1 /* 2 vars */) = 0',
                "100 clone(child_stack=NULL, flags=SIGCHLD <unfinished ...>",
                f'200 execve("{target}", ["host", "--version"], 0x1 /* 2 vars */) = 0',
                f'200 openat(AT_FDCWD, "child-probe", O_RDONLY) = 3<{tmp_path}/child-probe>',
                "100 <... clone resumed>) = 200",
                f'100 openat(AT_FDCWD, "{target}", O_RDONLY) = 3<{target}>',
                f'100 openat(AT_FDCWD, "previous-fd", O_RDONLY) = 4<{tmp_path}/previous-fd>',
                f"100 dup2(3<{target}>, 4<{tmp_path}/previous-fd>) = 4<{target}>",
                f"100 close(3<{target}>) = 0",
                f"100 fstat(4<{target}>, "
                "{st_dev=makedev(8, 1), st_ino=12, st_mode=S_IFREG|0500}) = 0",
                f'100 execveat(4<{target}>, "", ["host"], 0x1, AT_EMPTY_PATH) = -1 EACCES',
                f'100 openat(AT_FDCWD, "{wrong_target}", O_RDONLY) = 5<{wrong_target}>',
                f'100 execveat({exec_fd}<{exec_target}>, "", ["{target}"], 0x1, AT_EMPTY_PATH '
                "<unfinished ...>",
                f'200 creat("child-tail", 0600) = 4<{tmp_path}/child-tail>',
                "100 <... execveat resumed>) = 0",
                f'100 openat(AT_FDCWD, "native-body", O_RDONLY) = 3<{tmp_path}/native-body>',
                "200 ???? <unfinished ...>",
                "200 +++ exited with 0 +++",
                "100 +++ exited with 0 +++",
            ]
        )
    )
    native = []
    handoff_calls = []
    events, handoff = _parse_strace_opens_until_execve(
        trace,
        binary,
        tmp_path,
        initial_identities={target: (device, expected_inode)},
        strict=True,
        post_handoff=native,
        handoff_calls=handoff_calls,
    )
    valid = exec_fd == 4 and expected_inode == 12
    assert handoff is valid
    assert handoff_calls == (
        [(100, f'execveat(4<{target}>, "", ["{target}"], 0x1, AT_EMPTY_PATH) = 0')] if valid else []
    )
    assert "child-tail" in {event.path for event in events}
    by_path = {event.path: event.identity for event in events}
    assert by_path[target] == (device, 12)
    assert by_path["previous-fd"] is None
    assert [event.path for event in native] == (["native-body"] if valid else [])


@pytest.mark.parametrize("host", ["pi", "codex", "agy"])
@pytest.mark.parametrize("entry", ["default", "clean", "daily"])
def test_v031_surface_exported_probe_keeps_private_paths_closed(
    boundary_env: HermeticEnv, canaries: CanaryFiles, host: str, entry: str
) -> None:
    from conftest import make_fake_host_binary

    henv = boundary_env
    binary = make_fake_host_binary(henv.root / "tools", host, version_text="fixture-version")
    project = henv.root / "sheba.toml"
    project.write_text("invalid synthetic project")
    henv.write_global_config(
        f'[profiles.{host}-clean]\nhost = "{host}"\nshim_name = "{host}-clean"\n'
        f'[profiles.{host}-daily]\nhost = "{host}"\nshim_name = "{host}-daily"\n'
    )
    henv.write_host_toml(f"[hosts.{host}]\nbinary = {json.dumps(str(binary))}\n")
    artifacts = henv.root / "export"
    setup = run_sheba_subprocess(["export-bin", "--bin-dir", str(artifacts)], henv.env, henv.home)
    assert setup.returncode == 0, setup.stderr
    name = f"sheba-{host}" if entry == "default" else f"{host}-{entry}"
    result = run_cli_with_dual_audit(
        ["--version"], henv.env, cwd=henv.root, launcher=artifacts / name
    )
    _require_strace(result)
    assert (result.returncode, result.stdout, result.stderr) == (0, "fixture-version\n", "")
    assert result.audit_events and result.strace_events
    _assert_no_canary_opens(result, canaries, forbidden_paths=(project,))


@pytest.mark.parametrize("entry", ["run", "sheba-pi", "pi-daily"])
def test_v031_surface_rpc_launch_keeps_excluded_bodies_and_instances_closed(
    boundary_env: HermeticEnv, configured_repo: Path, canaries: CanaryFiles, entry: str
) -> None:
    henv = boundary_env
    binary = henv.root / "tools" / "pi"
    rule = henv.root / "excluded-rule.md"
    plugin = henv.root / "excluded-plugin.ts"
    rule.write_text("synthetic excluded rule")
    plugin.write_text("synthetic excluded extension")
    instance = henv.root / "unused-instance"
    instance.mkdir(mode=0o700)
    private = instance / "settings.json"
    private.write_text('{"defaultModel":"excluded-instance-model"}')
    with (henv.sheba_config_dir / "host.toml").open("a") as config:
        config.write(f"""
[defaults.profiles]
pi = "pi-daily"
[profiles.pi-daily]
host = "pi"
shim_name = "pi-daily"
plugins_enable = ["terminal"]
rules = ["terminal"]
[plugins.terminal]
host = "pi"
native_ref = {json.dumps(str(plugin))}
visibility = "public"
surfaces = ["terminal-tui"]
[rules.terminal]
path = {json.dumps(str(rule))}
visibility = "public"
surfaces = ["terminal-tui"]
[hosts.pi.instances.unused]
root_dir = {json.dumps(str(instance))}
visibility = "granted-projects"
""")
    exported = run_sheba_subprocess(
        ["export-bin", "--bin-dir", str(henv.sheba_bin_dir)], henv.env, configured_repo
    )
    assert exported.returncode == 0, exported.stderr
    prefix = ["run", "pi", "--"] if entry == "run" else []
    launcher = None if entry == "run" else henv.sheba_bin_dir / entry
    for tail, code in ((["--mode=rpc"], 0), (["--mode=rpc", "-e", str(plugin)], 4)):
        result = run_cli_with_dual_audit(
            [*prefix, *tail],
            henv.env,
            cwd=configured_repo,
            launcher=launcher,
            stop_at_binary=binary,
        )
        _require_strace(result)
        assert result.audit_opens and result.strace_opens
        assert result.returncode == code, result.stderr
        assert result.strace_handoff is (code == 0)
        _assert_no_canary_opens(
            result, canaries, forbidden_paths=(rule, plugin, private), forbidden_dirs=(instance,)
        )
        if code:
            assert not result.stdout
