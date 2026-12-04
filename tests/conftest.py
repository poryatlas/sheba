"""Shared hermetic fixtures and dual-layer audit helpers for Sheba v0.1 tests."""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

CANARY_AUTH_TOKEN = "SHEBA_CANARY_AUTH_TOKEN_9911"
CANARY_KEYCHAIN_TOKEN = "SHEBA_CANARY_KEYCHAIN_TOKEN_8822"
CANARY_SESSION_TOKEN = "SHEBA_CANARY_SESSION_TOKEN_7733"

_CLEAN_ENV_PREFIXES = (
    "PI_",
    "CODEX_",
    "SHEBA_",
    "T3_",
    "OPENAI_",
    "ANTHROPIC_",
    "AZURE_",
    "GEMINI_",
    "GOOGLE_",
    "CORP_",
)


@dataclass
class HermeticEnv:
    """Isolated workspace directories and clean environment variables."""

    root: Path
    home: Path
    xdg_config: Path
    xdg_data: Path
    xdg_state: Path
    sheba_config_dir: Path
    sheba_global_dir: Path
    sheba_state_dir: Path
    sheba_bin_dir: Path
    pi_agent_dir: Path
    codex_home: Path
    codex_public_home: Path
    env: dict[str, str]

    def write_global_config(self, text: str) -> Path:
        self.sheba_global_dir.mkdir(parents=True, exist_ok=True)
        path = self.sheba_global_dir / "config.toml"
        path.write_text(text, encoding="utf-8")
        return path

    def write_host_toml(self, text: str, mode: int = 0o600, dir_mode: int = 0o700) -> Path:
        self.sheba_config_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.sheba_config_dir, dir_mode)
        path = self.sheba_config_dir / "host.toml"
        path.write_text(text, encoding="utf-8")
        os.chmod(path, mode)
        return path


@dataclass
class CanaryFiles:
    """Synthetic credential, keychain, and session canary files."""

    pi_auth: Path
    codex_auth: Path
    keychain: Path
    pi_session: Path
    codex_session: Path
    all_paths: tuple[Path, ...]
    all_tokens: tuple[str, ...]


@dataclass
class OpenEvent:
    """An attempted open, with the path context available to its audit layer."""

    pid: int
    event: str
    path: str
    resolved_path: str | None
    identity: tuple[int, int] | None
    flags: int | str
    mode: str | None = None

    @property
    def write_capable(self) -> bool:
        if isinstance(self.flags, int):
            return bool(self.flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC))
        return bool(
            {"O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC"}.intersection(self.flags.split("|"))
        )


@dataclass
class DualAuditResult:
    """Outcome of running a CLI command under in-process audit hook + strace."""

    returncode: int
    stdout: str
    stderr: str
    audit_opens: list[str]
    strace_opens: list[str]
    strace_available: bool
    strace_blocked_reason: str | None
    audit_events: list[OpenEvent] = field(default_factory=list)
    strace_events: list[OpenEvent] = field(default_factory=list)
    strace_handoff: bool = False


def _assert_no_canary_opens(
    result: DualAuditResult,
    canaries: CanaryFiles,
    *,
    forbidden_paths: tuple[Path, ...] = (),
    layer: str | None = None,
) -> None:
    protected_dirs = tuple(
        path.parent.resolve()
        for path in (canaries.pi_session, canaries.codex_session, canaries.keychain)
    )
    protected_paths = {path.resolve() for path in (*canaries.all_paths, *forbidden_paths)}
    identities = set()
    for path in (*protected_paths, *protected_dirs):
        with suppress(FileNotFoundError):
            info = path.stat()
            identities.add((info.st_dev, info.st_ino))

    for name, events in (
        ("Python audit hook", result.audit_events),
        ("strace", result.strace_events),
    ):
        if layer is not None and name != layer:
            continue
        for event in events:
            path = Path(event.resolved_path) if event.resolved_path is not None else None
            protected_path = path is not None and (
                path in protected_paths or any(path.is_relative_to(root) for root in protected_dirs)
            )
            assert not (protected_path or event.identity in identities), (
                f"{name} opened a protected path via {event.event}: {event.path!r}"
            )


def build_clean_env(
    home: Path,
    xdg_config: Path,
    xdg_data: Path,
    xdg_state: Path,
    pi_agent_dir: Path,
    codex_home: Path,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    """Return a clean environment stripped of ambient host/provider secrets."""
    env: dict[str, str] = {}
    for key, val in os.environ.items():
        if key.startswith(_CLEAN_ENV_PREFIXES):
            continue
        if key in {"HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"}:
            continue
        env[key] = val
    env.update(
        {
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(xdg_config),
            "XDG_DATA_HOME": str(xdg_data),
            "XDG_STATE_HOME": str(xdg_state),
            "PI_CODING_AGENT_DIR": str(pi_agent_dir),
            "CODEX_HOME": str(codex_home),
            "LC_ALL": "C.UTF-8",
            "PYTHONWARNINGS": "error",
        }
    )
    if extra:
        env.update(extra)
    return env


@pytest.fixture
def hermetic_env(tmp_path: Path) -> HermeticEnv:
    """Create isolated HOME/XDG directories with secure default modes."""
    home = tmp_path / "home"
    xdg_config = tmp_path / "xdg_config"
    xdg_data = tmp_path / "xdg_data"
    xdg_state = tmp_path / "xdg_state"
    sheba_config_dir = xdg_config / "sheba"
    sheba_global_dir = sheba_config_dir / "global"
    sheba_state_dir = xdg_state / "sheba"
    sheba_bin_dir = xdg_data / "sheba" / "bin"
    pi_agent_dir = home / ".pi" / "agent"
    codex_home = home / ".codex"
    codex_public_home = xdg_data / "sheba" / "codex-public"

    for directory in (
        home,
        xdg_config,
        xdg_data,
        xdg_state,
        pi_agent_dir,
        codex_home,
        codex_public_home,
    ):
        directory.mkdir(parents=True, exist_ok=True)
    sheba_config_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(sheba_config_dir, 0o700)

    env = build_clean_env(
        home=home,
        xdg_config=xdg_config,
        xdg_data=xdg_data,
        xdg_state=xdg_state,
        pi_agent_dir=pi_agent_dir,
        codex_home=codex_home,
    )
    return HermeticEnv(
        root=tmp_path,
        home=home,
        xdg_config=xdg_config,
        xdg_data=xdg_data,
        xdg_state=xdg_state,
        sheba_config_dir=sheba_config_dir,
        sheba_global_dir=sheba_global_dir,
        sheba_state_dir=sheba_state_dir,
        sheba_bin_dir=sheba_bin_dir,
        pi_agent_dir=pi_agent_dir,
        codex_home=codex_home,
        codex_public_home=codex_public_home,
        env=env,
    )


def init_git_repo(repo_dir: Path, initial_file: str = "README.md") -> Path:
    """Create a real local Git repository with an initial commit."""
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "-C", str(repo_dir), "init", "-q"],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["git", "-C", str(repo_dir), "config", "user.name", "Sheba Test"],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["git", "-C", str(repo_dir), "config", "user.email", "sheba-test@invalid.local"],
        check=True,
        capture_output=True,
        text=True,
    )
    (repo_dir / initial_file).write_text("# Test Repo\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(repo_dir), "add", initial_file],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["git", "-C", str(repo_dir), "commit", "-q", "-m", "chore: initial"],
        check=True,
        capture_output=True,
        text=True,
    )
    return repo_dir


def add_linked_worktree(repo_dir: Path, wt_dir: Path, branch: str = "wt-branch") -> Path:
    """Register a proper Git linked worktree for `repo_dir`."""
    subprocess.run(
        ["git", "-C", str(repo_dir), "worktree", "add", "-q", "-b", branch, str(wt_dir)],
        check=True,
        capture_output=True,
        text=True,
    )
    return wt_dir


def create_canary_files(henv: HermeticEnv) -> CanaryFiles:
    """Populate synthetic credential, keychain, and session canaries inside `henv`."""
    pi_auth = henv.pi_agent_dir / "auth.json"
    pi_auth.write_text(
        json.dumps({"openai": {"apiKey": CANARY_AUTH_TOKEN}}, indent=2) + "\n",
        encoding="utf-8",
    )
    os.chmod(pi_auth, 0o600)

    codex_auth = henv.codex_home / "auth.json"
    codex_auth.write_text(
        json.dumps({"OPENAI_API_KEY": CANARY_AUTH_TOKEN}, indent=2) + "\n",
        encoding="utf-8",
    )
    os.chmod(codex_auth, 0o600)

    keychain_dir = henv.home / ".local" / "share" / "keyrings"
    keychain_dir.mkdir(parents=True, exist_ok=True)
    keychain = keychain_dir / "default.keyring"
    keychain.write_text(f"secret={CANARY_KEYCHAIN_TOKEN}\n", encoding="utf-8")
    os.chmod(keychain, 0o600)

    pi_sessions = henv.pi_agent_dir / "sessions"
    pi_sessions.mkdir(parents=True, exist_ok=True)
    pi_session = pi_sessions / "session-001.jsonl"
    pi_session.write_text(
        json.dumps({"role": "user", "content": CANARY_SESSION_TOKEN}) + "\n",
        encoding="utf-8",
    )

    codex_sessions = henv.codex_home / "sessions"
    codex_sessions.mkdir(parents=True, exist_ok=True)
    codex_session = codex_sessions / "rollout-001.jsonl"
    codex_session.write_text(
        json.dumps({"role": "user", "content": CANARY_SESSION_TOKEN}) + "\n",
        encoding="utf-8",
    )

    return CanaryFiles(
        pi_auth=pi_auth,
        codex_auth=codex_auth,
        keychain=keychain,
        pi_session=pi_session,
        codex_session=codex_session,
        all_paths=(pi_auth, codex_auth, keychain, pi_session, codex_session),
        all_tokens=(CANARY_AUTH_TOKEN, CANARY_KEYCHAIN_TOKEN, CANARY_SESSION_TOKEN),
    )


def make_fake_host_binary(
    bin_dir: Path,
    name: str,
    capture_file: Path | None = None,
    version_text: str = "fake-host 0.1.0",
    exit_code: int = 0,
    extra_stdout: str = "",
) -> Path:
    """Create a hermetic fake host binary capturing argv, cwd, and child env."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    binary = bin_dir / name
    capture_repr = repr(str(capture_file)) if capture_file is not None else "None"
    script = (
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        f"capture_path = {capture_repr}\n"
        "if capture_path is not None:\n"
        "    payload = {\n"
        "        'argv': sys.argv,\n"
        "        'cwd': os.getcwd(),\n"
        "        'env': dict(os.environ),\n"
        "    }\n"
        "    with open(capture_path, 'w', encoding='utf-8') as f:\n"
        "        json.dump(payload, f)\n"
        "if len(sys.argv) == 2 and sys.argv[1] in ('--version', '-V'):\n"
        f"    sys.stdout.write({version_text!r} + '\\n')\n"
        "    raise SystemExit(0)\n"
        "if len(sys.argv) == 2 and sys.argv[1] in ('--help', '-h'):\n"
        f"    sys.stdout.write('Usage: ' + {name!r} + ' [OPTIONS]\\n')\n"
        "    raise SystemExit(0)\n"
        f"if {extra_stdout!r}:\n"
        f"    sys.stdout.write({extra_stdout!r})\n"
        f"raise SystemExit({exit_code})\n"
    )
    binary.write_text(script, encoding="utf-8")
    os.chmod(binary, stat.S_IRWXU)
    return binary


def create_pi_fixture_extension(ext_dir: Path, command_name: str = "sheba-ext-ping") -> Path:
    """Create a local Pi ESM extension fixture registering a unique RPC command."""
    ext_dir.mkdir(parents=True, exist_ok=True)
    ext_file = ext_dir / "index.mjs"
    ext_file.write_text(
        f"""export default function (pi) {{
  pi.registerCommand({json.dumps(command_name)}, {{
    description: "Sheba L2 fixture command",
    handler: async (_args, ctx) => {{
      if (ctx?.ui?.notify) ctx.ui.notify("fixture-ok", "info");
    }},
  }});
}}
""",
        encoding="utf-8",
    )
    return ext_file


def create_codex_fixture_marketplace(
    root_dir: Path,
    plugin_id: str = "sheba-fixture-plugin",
    marketplace_name: str = "sheba-local-market",
    skill_name: str = "sheba-fixture-skill",
) -> dict[str, Any]:
    """Create a local Codex marketplace + plugin fixture with an observable skill."""
    market_dir = root_dir / marketplace_name
    plugin_dir = market_dir / "plugins" / plugin_id
    plugin_meta_dir = plugin_dir / ".codex-plugin"
    skill_dir = plugin_dir / "skills" / skill_name
    plugin_meta_dir.mkdir(parents=True, exist_ok=True)
    skill_dir.mkdir(parents=True, exist_ok=True)
    marketplace_meta_dir = market_dir / ".agents" / "plugins"
    marketplace_meta_dir.mkdir(parents=True, exist_ok=True)

    (plugin_meta_dir / "plugin.json").write_text(
        json.dumps(
            {
                "name": plugin_id,
                "version": "0.1.0",
                "description": "Local Sheba L2 Codex plugin fixture",
                "skills": "./skills/",
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (skill_dir / "SKILL.md").write_text(
        f"---\nname: {skill_name}\ndescription: Local Sheba L2 plugin skill fixture\n---\n\n"
        f"# {skill_name}\n\nFixture capability marker.\n",
        encoding="utf-8",
    )
    (marketplace_meta_dir / "marketplace.json").write_text(
        json.dumps(
            {
                "name": marketplace_name,
                "interface": {"displayName": "Sheba Local Marketplace"},
                "plugins": [
                    {
                        "name": plugin_id,
                        "source": {"source": "local", "path": f"./plugins/{plugin_id}"},
                        "policy": {
                            "installation": "AVAILABLE",
                            "authentication": "ON_USE",
                        },
                        "category": "Development",
                    }
                ],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return {
        "market_dir": market_dir,
        "plugin_dir": plugin_dir,
        "plugin_ref": f"{plugin_id}@{marketplace_name}",
        "skill_name": skill_name,
    }


def run_sheba_subprocess(
    args: list[str],
    env: dict[str, str],
    cwd: Path | None = None,
    stdin_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run `python -m sheba <args>` as an isolated subprocess."""
    return subprocess.run(
        [sys.executable, "-m", "sheba", *args],
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        input=stdin_text,
        capture_output=True,
        text=True,
        check=False,
    )


_STRACE_LINE_RE = re.compile(r"(?P<pid>\d+)\s+(?P<call>.*)")
_STRACE_PATH = r'"(?P<path>(?:[^"\\]|\\.)*)"'
_STRACE_OPEN_RE = re.compile(
    r"(?P<event>openat2?|open)\("
    r"(?:(?P<dirfd>AT_FDCWD|-?\d+)(?:<(?P<directory>.*?)>)?, )?"
    + _STRACE_PATH
    + r", (?:\{flags=)?(?P<flags>[^,)} ]+)"
)
_STRACE_EXECVE_RE = re.compile(r"execve\(" + _STRACE_PATH)
_STRACE_CHDIR_RE = re.compile(r"chdir\(" + _STRACE_PATH + r"\)\s+= 0$")
_STRACE_OPEN_FD_RE = re.compile(r"\)\s+= (?P<fd>\d+)<(?P<file>.*)>(?:\(deleted\))?$")
_STRACE_FD_STAT_RE = re.compile(
    r"(?:fstat|(?P<at>newfstatat|statx))\((?P<fd>\d+)<(?P<file>.*?)>(?:\(deleted\))?, "
    r"(?P<args>.*)\)\s+= 0$"
)
_STRACE_STAT_IDENTITY_RE = re.compile(
    r"\bst_dev=makedev\((?P<major>0x[0-9a-f]+|\d+), (?P<minor>0x[0-9a-f]+|\d+)\), "
    r"st_ino=(?P<inode>\d+)"
)
_STRACE_STATX_IDENTITY_RE = re.compile(
    r"\bstx_ino=(?P<inode>\d+), .*\bstx_dev_major=(?P<major>\d+), "
    r"stx_dev_minor=(?P<minor>\d+)"
)


def _decode_strace_path(escaped: str) -> str:
    return os.fsdecode(ast.literal_eval(f'b"{escaped}"'))


def _strace_fd_identity(traced: re.Match[str]) -> tuple[int, int] | None:
    args = traced["args"]
    if traced["at"] is not None and not (
        args.startswith(('""', "NULL")) and "AT_EMPTY_PATH" in args
    ):
        return None  # A named child is not the opened descriptor's target.
    pattern = _STRACE_STATX_IDENTITY_RE if traced["at"] == "statx" else _STRACE_STAT_IDENTITY_RE
    if info := pattern.search(args):
        return os.makedev(int(info["major"], 0), int(info["minor"], 0)), int(info["inode"])
    return None


def _parse_strace_opens_until_execve(
    strace_log: Path,
    stop_at_binary: Path | None = None,
    cwd: Path | None = None,
) -> tuple[list[OpenEvent], bool]:
    """Record open attempts before the CLI process successfully execs the target."""
    opens: list[OpenEvent] = []
    cli_pid = None
    pending_handoff = None
    cwd = Path.cwd() if cwd is None else cwd.resolve()
    process_cwds: dict[int, Path] = {}
    descriptor_opens: dict[tuple[int, str], tuple[str, OpenEvent]] = {}
    stop_real = stop_at_binary.resolve() if stop_at_binary is not None else None
    for line in strace_log.read_text(encoding="utf-8", errors="replace").splitlines():
        traced = _STRACE_LINE_RE.match(line)
        if traced is None:
            continue
        pid, call = int(traced["pid"]), traced["call"]
        process_cwd = process_cwds.get(pid, cwd)
        if execve := _STRACE_EXECVE_RE.match(call):
            if cli_pid is None:
                cli_pid = pid
            elif (
                pid == cli_pid
                and stop_real is not None
                and (process_cwd / _decode_strace_path(execve["path"])).resolve() == stop_real
            ):
                if call.endswith("= 0"):
                    return opens, True
                if call.endswith("<unfinished ...>"):
                    pending_handoff = len(opens)
        elif pid == cli_pid and call.startswith("<... execve resumed>"):
            if pending_handoff is not None and call.endswith("= 0"):
                return opens[:pending_handoff], True
            pending_handoff = None
        elif chdir := _STRACE_CHDIR_RE.match(call):
            process_cwds[pid] = (process_cwd / _decode_strace_path(chdir["path"])).resolve()
        elif opened := _STRACE_OPEN_RE.match(call):
            raw_path = _decode_strace_path(opened["path"])
            path = Path(raw_path)
            if directory := opened["directory"]:
                path = Path(_decode_strace_path(directory)) / path
            elif opened["dirfd"] in (None, "AT_FDCWD"):
                path = process_cwd / path
            resolved = str(path.resolve()) if path.is_absolute() else None
            identity = None
            if resolved is not None:
                with suppress(OSError):
                    info = os.stat(resolved)
                    identity = (info.st_dev, info.st_ino)
            event = OpenEvent(pid, opened["event"], raw_path, resolved, identity, opened["flags"])
            opens.append(event)
            if fd := _STRACE_OPEN_FD_RE.search(call):
                descriptor_opens[pid, fd["fd"]] = (fd["file"], event)
        elif stated := _STRACE_FD_STAT_RE.match(call):
            descriptor = descriptor_opens.get((pid, stated["fd"]))
            if (
                descriptor is not None
                and descriptor[0] == stated["file"]
                and (identity := _strace_fd_identity(stated)) is not None
            ):
                descriptor[1].identity = identity
    return opens, False


_AUDIT_BOOTSTRAP = r"""
import json, os, sys
from contextvars import ContextVar

os.set_inheritable(audit_fd, False)
audit_stream = os.fdopen(audit_fd, 'w', encoding='utf-8')
events = []
open_dir_fd = ContextVar('open_dir_fd', default=None)
original_open = os.open

def _open(path, flags, mode=0o777, *, dir_fd=None):
    # CPython's open audit event omits the dir_fd argument.
    token = open_dir_fd.set(dir_fd)
    try:
        return original_open(path, flags, mode, dir_fd=dir_fd)
    finally:
        open_dir_fd.reset(token)

def _flush():
    audit_stream.seek(0)
    for event in events:
        audit_stream.write(json.dumps(event) + '\n')
    audit_stream.truncate()
    audit_stream.flush()

def _hook(event, args):
    if event == 'open' and isinstance(args[0], (str, bytes, os.PathLike)):
        raw_path, mode, flags = args
        path = os.fsdecode(raw_path)
        dir_fd = open_dir_fd.get()
        resolved = identity = None
        try:
            candidate = path
            if dir_fd is not None and not os.path.isabs(path):
                candidate = os.path.join(os.readlink(f'/proc/self/fd/{dir_fd}'), path)
            resolved = os.path.realpath(candidate)
        except (OSError, ValueError):
            pass
        try:
            # The open audit event fires before os.open returns, while the alias is live.
            info = os.stat(resolved) if resolved is not None else os.stat(path, dir_fd=dir_fd)
            identity = (info.st_dev, info.st_ino)
        except (OSError, ValueError):
            pass
        events.append(dict(pid=os.getpid(), event=event, path=path, resolved_path=resolved,
                           identity=identity, mode=mode, flags=flags))
    elif event == 'os.exec':
        _flush()

os.open = _open
sys.addaudithook(_hook)

if canary_trigger is not None:
    path = canary_trigger
    dir_fd = None
    if trigger_dir_fd:
        directory, path = os.path.split(canary_trigger)
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fd = os.open(path, os.O_RDONLY, dir_fd=dir_fd)
        try:
            if unlink_trigger:
                os.unlink(canary_trigger)
            if trigger_fstat:
                # Mirror safeio's descriptor check to give strace the live inode.
                os.fstat(fd)
        finally:
            os.close(fd)
    finally:
        if dir_fd is not None:
            os.close(dir_fd)

from sheba.cli import main
try:
    if subprocess_setup:
        exec(subprocess_setup)
    rc = main(cli_args)
finally:
    _flush()
raise SystemExit(rc)
"""


def run_cli_with_dual_audit(
    args: list[str],
    env: dict[str, str],
    cwd: Path | None = None,
    stdin_text: str | None = None,
    stop_at_binary: Path | None = None,
    trigger_canary_open: Path | None = None,
    log_dir: Path | None = None,
    trigger_dir_fd: bool = False,
    unlink_trigger: bool = False,
    trigger_fstat: bool = False,
    subprocess_setup: str = "",
) -> DualAuditResult:
    """Run Sheba CLI under in-process Python audit hook + OS-level strace."""
    base_dir = log_dir if log_dir is not None else Path(env["XDG_STATE_HOME"])
    base_dir.mkdir(parents=True, exist_ok=True)
    audit_log = base_dir / ".sheba-test-audit.jsonl"
    strace_log = base_dir / ".sheba-test-strace.log"
    strace_log.unlink(missing_ok=True)
    canary_trigger = str(trigger_canary_open) if trigger_canary_open is not None else None
    strace_bin = shutil.which("strace")
    strace_available = False
    strace_blocked_reason: str | None = None

    # Open the audit transport in the test process so it does not count as a CLI write.
    with audit_log.open("w", encoding="utf-8") as stream:
        bootstrap = (
            f"audit_fd = {stream.fileno()}\n"
            f"cli_args = {args!r}\n"
            f"canary_trigger = {canary_trigger!r}\n"
            f"trigger_dir_fd = {trigger_dir_fd!r}\n"
            f"unlink_trigger = {unlink_trigger!r}\n"
            f"trigger_fstat = {trigger_fstat!r}\n"
            f"subprocess_setup = {subprocess_setup!r}\n" + _AUDIT_BOOTSTRAP
        )
        py_cmd = [sys.executable, "-c", bootstrap]
        run_options = dict(
            cwd=cwd,
            env=env,
            input=stdin_text,
            capture_output=True,
            text=True,
            check=False,
            pass_fds=(stream.fileno(),),
        )
        if strace_bin is not None:
            cmd = [
                strace_bin,
                "-f",
                "-y",
                "-e",
                "trace=file,openat,openat2,execve,fstat,newfstatat,statx",
                # Decode inode metadata while keeping execve's environment abbreviated.
                "-e",
                "abbrev=!fstat,newfstatat,statx",
                "-o",
                str(strace_log),
                "--",
                *py_cmd,
            ]
            try:
                proc = subprocess.run(cmd, **run_options)
            except (OSError, subprocess.TimeoutExpired) as exc:
                strace_blocked_reason = f"strace failed to start: {exc}"
            else:
                strace_available = strace_log.exists() and strace_log.stat().st_size > 0
                if not strace_available:
                    strace_blocked_reason = "strace produced no trace output (ptrace restricted)"
        else:
            strace_blocked_reason = "strace binary not installed"
        if not strace_available:
            stream.seek(0)
            stream.truncate(0)
            proc = subprocess.run(py_cmd, **run_options)

    audit_events: list[OpenEvent] = []
    for line in audit_log.read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        identity = record["identity"]
        record["identity"] = tuple(identity) if identity is not None else None
        audit_events.append(OpenEvent(**record))
    strace_events, strace_handoff = (
        _parse_strace_opens_until_execve(strace_log, stop_at_binary=stop_at_binary, cwd=cwd)
        if strace_available
        else ([], False)
    )
    return DualAuditResult(
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
        audit_opens=[event.path for event in audit_events],
        strace_opens=[event.resolved_path or event.path for event in strace_events],
        strace_available=strace_available,
        strace_blocked_reason=strace_blocked_reason,
        audit_events=audit_events,
        strace_events=strace_events,
        strace_handoff=strace_handoff,
    )
