"""Shared hermetic fixtures and dual-layer audit helpers for Sheba tests."""

from __future__ import annotations

import ast
import errno
import fcntl
import inspect
import json
import os
import platform
import pty
import re
import selectors
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import time
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager, nullcontext, suppress
from dataclasses import dataclass, field, replace
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from textwrap import dedent
from threading import Event, Thread
from typing import TYPE_CHECKING, Any, Literal, Never
from uuid import uuid4

import pytest

from sheba.types import CapabilityState, ExecutionStatus

if TYPE_CHECKING:
    from sheba.hosts.codex import CodexAdapter
    from sheba.types import HostAdapterCapability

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


def _parse_strace_int(token: str) -> int | None:
    if not token:
        return None
    try:
        return (
            int(token, 8)
            if token.startswith("0") and len(token) > 1 and token[1].isdigit()
            else int(token, 0)
        )
    except ValueError:
        return None


@dataclass
class OpenEvent:
    """An attempted open or directory enumeration, with its audit-layer path context."""

    pid: int
    event: str
    path: str
    resolved_path: str | None
    identity: tuple[int, int] | None
    flags: int | str
    mode: str | None = None

    @property
    def write_capable(self) -> bool:
        tmpfile_bit = getattr(os, "O_TMPFILE", 0) & ~getattr(os, "O_DIRECTORY", 0)
        write_mask = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND | tmpfile_bit
        if isinstance(self.flags, int):
            return bool(self.flags & write_mask)
        write_names = {
            "O_WRONLY",
            "O_RDWR",
            "O_CREAT",
            "O_TRUNC",
            "O_APPEND",
            "O_TMPFILE",
            "__O_TMPFILE",
        }
        for token in self.flags.split("|"):
            if token in write_names:
                return True
            if (numeric := _parse_strace_int(token)) is not None and numeric & write_mask:
                return True
        return False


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
    audit_locks: list[tuple[str, str]] = field(default_factory=list)
    strace_locks: list[str] = field(default_factory=list)
    audit_mutations: list[tuple[str, str]] = field(default_factory=list)
    strace_mutations: list[str] = field(default_factory=list)


def _assert_no_canary_opens(
    result: DualAuditResult,
    canaries: CanaryFiles,
    *,
    forbidden_paths: tuple[Path, ...] = (),
    forbidden_dirs: tuple[Path, ...] = (),
    forbidden_identities: Collection[tuple[int, int]] = (),
    layer: str | None = None,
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
    return _make_hermetic_env(tmp_path)


def _make_hermetic_env(root: Path) -> HermeticEnv:
    home = root / "home"
    xdg_config = root / "xdg_config"
    xdg_data = root / "xdg_data"
    xdg_state = root / "xdg_state"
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
        root=root,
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


def init_git_repo(
    repo_dir: Path, initial_file: str = "README.md", *, env: dict[str, str] | None = None
) -> Path:
    """Create a real local Git repository with an initial commit."""
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "-C", str(repo_dir), "init", "-q"],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    subprocess.run(
        ["git", "-C", str(repo_dir), "config", "user.name", "Sheba Test"],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    subprocess.run(
        ["git", "-C", str(repo_dir), "config", "user.email", "sheba-test@invalid.local"],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    (repo_dir / initial_file).write_text("# Test Repo\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(repo_dir), "add", initial_file],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    subprocess.run(
        ["git", "-C", str(repo_dir), "commit", "-q", "-m", "chore: initial"],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    return repo_dir


def add_linked_worktree(
    repo_dir: Path, wt_dir: Path, branch: str = "wt-branch", *, env: dict[str, str] | None = None
) -> Path:
    """Register a proper Git linked worktree for `repo_dir`."""
    subprocess.run(
        ["git", "-C", str(repo_dir), "worktree", "add", "-q", "-b", branch, str(wt_dir)],
        check=True,
        capture_output=True,
        text=True,
        env=env,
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
    *,
    capture_probes: bool = True,
    mutable_state_file: Path | None = None,
    process_log: Path | None = None,
) -> Path:
    """Create a hermetic fake host binary capturing argv, cwd, and child env."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    binary = bin_dir / name
    capture_repr = repr(str(capture_file)) if capture_file is not None else "None"
    capture = (
        f"capture_path = {capture_repr}\n"
        "if capture_path is not None:\n"
        "    payload = {\n"
        "        'argv': sys.argv,\n"
        "        'cwd': os.getcwd(),\n"
        "        'env': dict(os.environ),\n"
        "    }\n"
        "    with open(capture_path, 'w', encoding='utf-8') as f:\n"
        "        json.dump(payload, f)\n"
    )
    metadata = (
        "if len(sys.argv) == 2 and sys.argv[1] in ('--version', '-V'):\n"
        f"    sys.stdout.write({version_text!r} + '\\n')\n"
        "    raise SystemExit(0)\n"
        "if len(sys.argv) == 2 and sys.argv[1] in ('--help', '-h'):\n"
        f"    sys.stdout.write('Usage: ' + {name!r} + ' [OPTIONS]\\n')\n"
        "    raise SystemExit(0)\n"
    )
    state_write = ""
    if mutable_state_file is not None:
        state_write = (
            f"with open({str(mutable_state_file)!r}, 'a', encoding='utf-8') as state:\n"
            "    state.write('started\\n')\n"
        )
    process_record = ""
    if process_log is not None:
        process_entry = name + "\n"
        process_record = (
            f"with open({str(process_log)!r}, 'a', encoding='utf-8') as log:\n"
            f"    log.write({process_entry!r})\n"
        )
    probe_and_capture = capture + metadata if capture_probes else metadata + capture
    script = (
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        f"{process_record}{probe_and_capture}{state_write}"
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


@contextmanager
def synthetic_passwd_home(henv: HermeticEnv) -> Iterator[HermeticEnv]:
    """Keep HOME unset while isolating Python's passwd lookup for one Sheba invocation."""
    assert "HOME" not in henv.env
    # Diagnostics verify that the fixture tree is read-only, including its timestamps.
    with tempfile.TemporaryDirectory(prefix="sheba-test-passwd-", dir=henv.root.parent) as temp:
        hook_dir = Path(temp)
        marker = hook_dir / "resolved-home"
        startup_env = {
            "PYTHONPATH": os.pathsep.join(filter(None, (temp, henv.env.get("PYTHONPATH")))),
            "PYTHONUSERBASE": temp,
            "PYTHONNOUSERSITE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        original_env = {key: henv.env.get(key) for key in startup_env}
        (hook_dir / "sitecustomize.py").write_text(
            dedent(f"""\
                import os
                import pwd
                from pathlib import Path

                def synthetic_getpwuid(uid):
                    if uid != os.getuid():
                        raise KeyError(uid)
                    return pwd.struct_passwd((
                        'sheba-test', 'x', uid, os.getgid(), '', {str(henv.home)!r}, '/bin/sh',
                    ))

                pwd.getpwuid = synthetic_getpwuid
                for key, value in {original_env!r}.items():
                    if value is None:
                        os.environ.pop(key, None)
                    else:
                        os.environ[key] = value
                if 'HOME' not in os.environ:
                    Path({str(marker)!r}).write_text(str(Path.home()), encoding='utf-8')
                """),
            encoding="utf-8",
        )
        yield replace(henv, env=henv.env | startup_env)
        assert marker.is_file(), "Sheba skipped the synthetic passwd startup hook"
        assert marker.read_text(encoding="utf-8") == str(henv.home)


_STRACE_LINE_RE = re.compile(r"(?P<pid>\d+)\s+(?P<call>.*)")
_STRACE_PATH = r'"(?P<path>(?:[^"\\]|\\.)*)"'
_STRACE_OPEN_FLAGS = (
    r"(?:(?:__)?O_[A-Z0-9_]+|0x[0-9a-fA-F]+|\d+)(?:\|(?:(?:__)?O_[A-Z0-9_]+|0x[0-9a-fA-F]+|\d+))*"
)
_STRACE_OPEN_MODE = r"(?:0[0-7]*|S_[A-Z0-9_|]+)"
_STRACE_OPEN_RESULT = (
    r"\)\s+= (?:\d+(?:<.*>(?:\(deleted\))?)?|-1 [A-Z0-9_]+(?: \(.*\))?|\? ERESTART\w+(?: \(.*\))?)"
)
_STRACE_OPEN_PATTERNS = (
    re.compile(
        r"(?P<event>open)\("
        + _STRACE_PATH
        + r", (?P<flags>"
        + _STRACE_OPEN_FLAGS
        + r")(?:, "
        + _STRACE_OPEN_MODE
        + r")?"
        + _STRACE_OPEN_RESULT
        + r"$"
    ),
    re.compile(
        r"(?P<event>openat)\("
        r"(?P<dirfd>AT_FDCWD|-?\d+)(?:<(?P<directory>.*?)>(?:\(deleted\))?)?, "
        + _STRACE_PATH
        + r", (?P<flags>"
        + _STRACE_OPEN_FLAGS
        + r")(?:, "
        + _STRACE_OPEN_MODE
        + r")?"
        + _STRACE_OPEN_RESULT
        + r"$"
    ),
    re.compile(
        r"(?P<event>openat2)\("
        r"(?P<dirfd>AT_FDCWD|-?\d+)(?:<(?P<directory>.*?)>(?:\(deleted\))?)?, "
        + _STRACE_PATH
        + r", \{(?P<struct>flags=(?P<flags>"
        + _STRACE_OPEN_FLAGS
        + r")[^}]*)\}, \d+"
        + _STRACE_OPEN_RESULT
        + r"$"
    ),
    re.compile(
        r"(?P<event>creat)\("
        + _STRACE_PATH
        + r", "
        + _STRACE_OPEN_MODE
        + _STRACE_OPEN_RESULT
        + r"$"
    ),
)
_STRACE_OPEN_FAMILY_RE = re.compile(r"(?:openat2?|open|creat)\b")
_STRACE_EXEC_FAMILY_RE = re.compile(r"execve(?:at)?\b")
_STRACE_EXEC_RESULT_RE = re.compile(
    r"\)\s+= (?:0|-1 [A-Z0-9_]+(?: \(.*\))?|\? ERESTART\w+(?: \(.*\))?)$"
)
_STRACE_TERMINATED_RE = re.compile(
    r"\+\+\+ (?:exited with \d+|killed by SIG[A-Z0-9+]+(?: \(core dumped\))?|"
    r"superseded by execve in pid \d+) \+\+\+$"
)
_STRACE_SYMLINK_RE = re.compile(
    r"(?P<op>symlinkat|symlink)\("
    r'"(?P<src_path>(?:[^"\\]|\\.)*)", '
    r"(?:(?P<dst_dirfd>AT_FDCWD|-?\d+)(?:<(?P<dst_dir>.*?)>(?:\(deleted\))?)?, )?"
    r'"(?P<dst_path>(?:[^"\\]|\\.)*)"'
    r"\)\s+= 0$"
)
_STRACE_EXECVE_RE = re.compile(r"execve\(" + _STRACE_PATH + r", ")
_STRACE_FD = r"(?P<fd>\d+)(?:<(?P<file>.*?)>(?:\(deleted\))?)?"
_STRACE_EXECVEAT_CALL_RE = re.compile(
    r"execveat\((?P<dirfd>AT_FDCWD|-?\d+)(?:<(?P<file>.*?)>(?:\(deleted\))?)?, "
    + _STRACE_PATH
    + r", "
)
_STRACE_EXECVEAT_FLAGS_VAL_RE = re.compile(
    r"(?:AT_[A-Z0-9_]+|0x[0-9a-fA-F]+|\d+)(?:\|(?:AT_[A-Z0-9_]+|0x[0-9a-fA-F]+|\d+))*"
)
_STRACE_FCHDIR_RE = re.compile(r"fchdir\(" + _STRACE_FD + r"\)\s+= 0$")
_STRACE_CLOSE_RE = re.compile(r"close\(" + _STRACE_FD + r"\)\s+= 0$")
_STRACE_DUP_RE = re.compile(
    r"(?:dup[23]?|fcntl(?:64)?)\("
    + _STRACE_FD
    + r"(?:, F_DUPFD(?:_CLOEXEC)?, \d+|, \d+(?:<.*?>)?(?:, O_CLOEXEC)?)?\)\s+= (?P<new>\d+)"
)
_STRACE_FORK_RE = re.compile(r"(?:clone3?|fork|vfork)\(.*\)\s+= (?P<child>[1-9]\d*)$")
_STRACE_PROBE_RE = re.compile(r', \["(?:[^"\\]|\\.)*", "(?:--version|-V|--help|-h)"\],')
_STRACE_RESUMED_RE = re.compile(r"<\.\.\. (\w+) resumed>(.*)")
_STRACE_CHDIR_RE = re.compile(r"chdir\(" + _STRACE_PATH + r"\)\s+= 0$")
_STRACE_MUTATION_RE = re.compile(
    r"(?:creat|mkdir(?:at)?|rmdir|unlink(?:at)?|rename(?:at2?)?|(?:sym)?link(?:at)?|"
    r"mknod(?:at)?|[fl]?chown(?:at)?|[fl]?chmod(?:at2?)?|f?truncate|"
    r"utime(?:s|nsat)?|futimesat|[lf]?(?:set|remove)xattr)\("
)
_STRACE_LOCK_RE = re.compile(
    r"flock\(|fcntl(?:64)?\(-?\d+(?:<.*>)?(?:\(deleted\))?, F_(?:OFD_)?SETLKW?(?:64)?,"
)
_STRACE_ALIAS_RE = re.compile(
    r"(?P<op>linkat|link|renameat2|renameat|rename)\("
    r"(?:(?P<src_dirfd>AT_FDCWD|-?\d+)(?:<(?P<src_dir>.*?)>(?:\(deleted\))?)?, )?"
    r'"(?P<src_path>(?:[^"\\]|\\.)*)", '
    r"(?:(?P<dst_dirfd>AT_FDCWD|-?\d+)(?:<(?P<dst_dir>.*?)>(?:\(deleted\))?)?, )?"
    r'"(?P<dst_path>(?:[^"\\]|\\.)*)"'
    r"(?:, [^)]*)?\)\s+= 0$"
)
_STRACE_UNLINK_RE = re.compile(
    r"(?P<op>unlinkat|unlink)\("
    r"(?:(?P<dirfd>AT_FDCWD|-?\d+)(?:<(?P<directory>.*?)>(?:\(deleted\))?)?, )?"
    + _STRACE_PATH
    + r"(?:, [^)]*)?\)\s+= 0$"
)
_STRACE_OPEN_FD_RE = re.compile(r"\)\s+= (?P<fd>\d+)(?:<(?P<file>.*)>(?:\(deleted\))?)?$")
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


def _match_strace_open(call: str) -> re.Match[str] | None:
    for pattern in _STRACE_OPEN_PATTERNS:
        matched = pattern.fullmatch(call)
        if matched is not None:
            struct = matched.groupdict().get("struct")
            if struct is not None and "..." in struct:
                return None
            return matched
    return None


def _invalidate_live_identities(live_identities: dict[str, tuple[int, int]], path: str) -> None:
    prefix = path.rstrip("/") + "/"
    for key in [k for k in live_identities if k == path or k.startswith(prefix)]:
        live_identities.pop(key, None)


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


def _snapshot_tree_identities(
    roots: Iterable[Path], *, limit: int = 4096
) -> dict[str, tuple[int, int]]:
    """Sample pre-command (st_dev, st_ino) identities via lstat without opening files."""
    identities: dict[str, tuple[int, int]] = {}
    seen = 0
    for root in roots:
        if not root.exists():
            continue
        stack = [root]
        while stack and seen < limit:
            current = stack.pop()
            try:
                info = os.lstat(current)
            except OSError:
                continue
            seen += 1
            identities[str(current.resolve())] = (info.st_dev, info.st_ino)
            if stat.S_ISDIR(info.st_mode):
                with suppress(OSError):
                    for entry in os.scandir(current):
                        stack.append(Path(entry.path))
    return identities


def _resolve_strace_target(
    raw_path: str, dirfd: str | None, directory: str | None, process_cwd: Path
) -> str | None:
    path = Path(_decode_strace_path(raw_path))
    if directory:
        path = Path(_decode_strace_path(directory)) / path
    elif dirfd in (None, "AT_FDCWD"):
        path = process_cwd / path
    return str(path.resolve()) if path.is_absolute() else None


def _split_strace_args(text: str) -> list[str] | None:
    parts: list[str] = []
    start = 0
    depth = 0
    in_quote = False
    in_comment = False
    i = 0
    length = len(text)
    while i < length:
        ch = text[i]
        if in_comment:
            if ch == "*" and i + 1 < length and text[i + 1] == "/":
                in_comment = False
                i += 2
                continue
        elif in_quote:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_quote = False
        else:
            if ch == '"':
                in_quote = True
            elif ch == "/" and i + 1 < length and text[i + 1] == "*":
                in_comment = True
                i += 2
                continue
            elif ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
                if depth < 0:
                    return None
            elif ch == "," and depth == 0:
                part = text[start:i].strip()
                if not part:
                    return None
                parts.append(part)
                start = i + 1
        i += 1
    if in_quote or in_comment or depth != 0:
        return None
    tail = text[start:].strip()
    if not tail:
        return None
    parts.append(tail)
    return parts


def _parse_strace_execve(call: str) -> re.Match[str] | None:
    matched = _STRACE_EXECVE_RE.match(call)
    result = _STRACE_EXEC_RESULT_RE.search(call) if matched is not None else None
    if matched is None or result is None or result.start() <= matched.end():
        return None
    tail = _split_strace_args(call[matched.end() : result.start()])
    if tail is None or len(tail) != 2 or any(part == "..." for part in tail):
        return None
    return matched


def _parse_strace_execveat(call: str) -> tuple[re.Match[str], str] | None:
    matched = _STRACE_EXECVEAT_CALL_RE.match(call)
    result = _STRACE_EXEC_RESULT_RE.search(call) if matched is not None else None
    if matched is None or result is None or result.start() <= matched.end():
        return None
    tail = _split_strace_args(call[matched.end() : result.start()])
    if (
        tail is None
        or len(tail) != 3
        or any(part == "..." for part in tail)
        or _STRACE_EXECVEAT_FLAGS_VAL_RE.fullmatch(tail[2]) is None
    ):
        return None
    return matched, tail[2]


def _execveat_has_empty_path(flags: str) -> bool:
    for token in flags.split("|"):
        if token == "AT_EMPTY_PATH":
            return True
        if (numeric := _parse_strace_int(token)) is not None and numeric & 0x1000:
            return True
    return False


def _resolve_strace_fd_target(
    raw_path: str,
    dirfd: str | None,
    directory: str | None,
    fds: Mapping[str, _StraceDescriptor],
    process_cwd: Path,
) -> str | None:
    if directory is None and dirfd is not None and (descriptor := fds.get(dirfd)):
        if descriptor.path is not None:
            directory = descriptor.path
        elif descriptor.resolved_path is not None:
            path = Path(descriptor.resolved_path) / _decode_strace_path(raw_path)
            return str(path.resolve()) if path.is_absolute() else None
    return _resolve_strace_target(raw_path, dirfd, directory, process_cwd)


def _strace_calls(log: Path) -> list[tuple[int, str]]:
    """Join split syscalls at entry order so a child inherits state before its first call."""
    calls: list[tuple[int, str]] = []
    pending: dict[int, tuple[str, int]] = {}
    for line in log.read_text(encoding="utf-8").splitlines():
        traced = _STRACE_LINE_RE.fullmatch(line)
        if traced is None:
            raise AssertionError("Expected a PID-prefixed strace record")
        pid, call = int(traced["pid"]), traced["call"]
        if resumed := _STRACE_RESUMED_RE.fullmatch(call):
            assert pid in pending, "Unmatched strace resume"
            name, index = pending.pop(pid)
            assert name == resumed[1], "Mismatched strace resume"
            calls[index] = pid, calls[index][1] + resumed[2]
        elif call.endswith("<unfinished ...>"):
            assert pid not in pending, "Overlapping strace calls for one PID"
            pending[pid] = call.partition("(")[0], len(calls)
            calls.append((pid, call.removesuffix(" <unfinished ...>")))
        elif call.startswith("+++"):
            assert _STRACE_TERMINATED_RE.fullmatch(call), (
                f"Unparseable or truncated strace exit record: {call}"
            )
            calls.append((pid, call))
            # A terminating thread may have a pending syscall (or strace's "????"
            # placeholder) with no resume. Keep the entry for strict open/exec validation.
            pending.pop(pid, None)
        else:
            calls.append((pid, call))
    assert not pending, "Incomplete strace log"
    return calls


@dataclass
class _StraceDescriptor:
    path: str | None
    opened: OpenEvent
    resolved_path: str | None = None
    identity: tuple[int, int] | None = None


def _parse_strace_opens_until_execve(
    strace_log: Path,
    stop_at_binary: Path | None = None,
    cwd: Path | None = None,
    *,
    locks: list[str] | None = None,
    mutations: list[str] | None = None,
    initial_identities: Mapping[str, tuple[int, int]] | None = None,
    strict: bool = False,
    post_handoff: list[OpenEvent] | None = None,
    handoff_calls: list[tuple[int, str]] | None = None,
    allow_initial_exec: bool = False,
) -> tuple[list[OpenEvent], bool]:
    """Audit launcher descendants through exit and partition the native process subtree."""
    opens: list[OpenEvent] = []
    cwd = Path.cwd() if cwd is None else cwd.resolve()
    process_cwds: dict[int, list[Path]] = {}
    descriptors: dict[int, dict[str, _StraceDescriptor]] = {}
    live_identities = dict(initial_identities or {})
    stop_real = str(stop_at_binary.resolve()) if stop_at_binary is not None else None
    stop_identity = live_identities.get(stop_real)
    calls = _strace_calls(strace_log)
    assert calls, "Empty strace log"
    cli_pid = calls[0][0]
    handoff = False
    native_pids: set[int] = set()
    known = {cli_pid}
    exited: set[int] = set()
    for idx, (pid, call) in enumerate(calls):
        assert not strict or pid in known, "Unattributed process in strace log"
        if _STRACE_TERMINATED_RE.fullmatch(call):
            exited.add(pid)
        execve_match = _parse_strace_execve(call)
        execveat_parsed = _parse_strace_execveat(call) if execve_match is None else None
        if strict and _STRACE_EXEC_FAMILY_RE.match(call):
            assert execve_match is not None or execveat_parsed is not None, (
                f"Unparseable or truncated strace exec: {call}"
            )
        cwd_ref = process_cwds.setdefault(pid, [cwd])
        fds = descriptors.setdefault(pid, {})
        process_cwd = cwd_ref[0]
        if fork := _STRACE_FORK_RE.fullmatch(call):
            child = int(fork["child"])
            known.add(child)
            if pid in native_pids:
                native_pids.add(child)
            process_cwds[child] = cwd_ref if "CLONE_FS" in call else cwd_ref.copy()
            descriptors[child] = fds if "CLONE_FILES" in call else fds.copy()
        if (
            (idx or allow_initial_exec)
            and pid == cli_pid
            and not handoff
            and stop_real
            and call.endswith("= 0")
            and not _STRACE_PROBE_RE.search(call)
        ):
            if execve_match is not None:
                target = _resolve_strace_target(execve_match["path"], None, None, process_cwd)
                handoff = target == stop_real and (stop_identity is not None or not strict)
                if handoff and stop_identity is not None:
                    assert live_identities.get(target) == stop_identity, (
                        "Target binary identity changed before execve"
                    )
                    with suppress(OSError):
                        info = os.stat(target)
                        assert (info.st_dev, info.st_ino) == stop_identity
            elif execveat_parsed is not None:
                executed, flags_text = execveat_parsed
                if executed["path"] == "":
                    if _execveat_has_empty_path(flags_text):
                        assert not strict or executed["file"] is not None, (
                            f"Unresolved strace execveat descriptor: {call}"
                        )
                        descriptor = fds.get(executed["dirfd"])
                        handoff = (
                            descriptor is not None
                            and descriptor.path is not None
                            and executed["file"] is not None
                            and descriptor.path == executed["file"]
                            and _decode_strace_path(descriptor.path) == stop_real
                            and stop_identity is not None
                            and descriptor.identity == stop_identity
                        )
                    else:
                        assert not strict, (
                            f"Unsupported successful empty-path strace execveat: {call}"
                        )
                else:
                    target = _resolve_strace_fd_target(
                        executed["path"],
                        executed["dirfd"],
                        executed["file"],
                        fds,
                        process_cwd,
                    )
                    assert not strict or target is not None, (
                        f"Unresolved strace execveat target: {call}"
                    )
                    handoff = target == stop_real and (stop_identity is not None or not strict)
                    if handoff and stop_identity is not None:
                        assert live_identities.get(target) == stop_identity, (
                            "Target binary identity changed before execve"
                        )
                        with suppress(OSError):
                            info = os.stat(target)
                            assert (info.st_dev, info.st_ino) == stop_identity
            if handoff:
                native_pids.add(pid)
                if handoff_calls is not None:
                    handoff_calls.append((pid, call))
        opened = _match_strace_open(call)
        if strict and _STRACE_OPEN_FAMILY_RE.match(call):
            assert opened is not None, f"Unparseable or truncated strace open: {call}"
        if pid in native_pids and post_handoff is None:
            continue
        is_native = pid in native_pids
        if chdir := _STRACE_CHDIR_RE.fullmatch(call):
            cwd_ref[0] = (process_cwd / _decode_strace_path(chdir["path"])).resolve()
        elif chdir := _STRACE_FCHDIR_RE.fullmatch(call):
            descriptor = fds.get(chdir["fd"])
            if chdir["file"] is not None:
                cwd_ref[0] = Path(_decode_strace_path(chdir["file"]))
            elif descriptor is not None and descriptor.path is not None:
                cwd_ref[0] = Path(_decode_strace_path(descriptor.path))
            elif descriptor is not None and descriptor.resolved_path is not None:
                cwd_ref[0] = Path(descriptor.resolved_path)
            else:
                raise AssertionError("Cannot identify successful fchdir target")
        elif closed := _STRACE_CLOSE_RE.fullmatch(call):
            fds.pop(closed["fd"], None)
        elif duplicated := _STRACE_DUP_RE.match(call):
            source = fds.get(duplicated["fd"])
            if source is None:
                fds.pop(duplicated["new"], None)
            else:
                fds[duplicated["new"]] = source
        elif opened is not None:
            groups = opened.groupdict()
            raw_path = _decode_strace_path(groups["path"])
            resolved = _resolve_strace_fd_target(
                groups["path"], groups.get("dirfd"), groups.get("directory"), fds, process_cwd
            )
            # A failed bad-fd open cannot be resolved. A successful one must have attribution.
            fd = _STRACE_OPEN_FD_RE.search(call)
            if fd is not None and fd["file"] is not None:
                # The kernel's open-time target survives a symlink disappearing before parsing.
                resolved = _decode_strace_path(fd["file"])
            assert not strict or resolved or re.search(r"= -1 (?:EBADF|ENOTDIR)\b", call), (
                "Unresolved or truncated strace open"
            )
            identity = live_identities.get(resolved)
            if resolved is not None and identity is None:
                with suppress(OSError):
                    info = os.stat(resolved)
                    identity = (info.st_dev, info.st_ino)
            flags = "O_CREAT|O_WRONLY|O_TRUNC" if groups["event"] == "creat" else groups["flags"]
            event = OpenEvent(pid, groups["event"], raw_path, resolved, identity, flags)
            if event.write_capable and resolved is not None and fd is not None:
                _invalidate_live_identities(live_identities, resolved)
            if is_native:
                assert post_handoff is not None
                post_handoff.append(event)
            else:
                opens.append(event)
            if fd is not None:
                # Require a later fd stat to validate execveat. A pathname stat after exit
                # cannot establish which inode was actually held by this descriptor.
                if fd["file"] is not None or resolved is not None:
                    fds[fd["fd"]] = _StraceDescriptor(fd["file"], event, resolved)
                else:
                    fds.pop(fd["fd"], None)
        elif stated := _STRACE_FD_STAT_RE.match(call):
            descriptor = fds.get(stated["fd"])
            if (
                descriptor is not None
                and descriptor.path is not None
                and descriptor.path == stated["file"]
                and (identity := _strace_fd_identity(stated)) is not None
            ):
                descriptor.identity = identity
                descriptor.opened.identity = identity
        elif locks is not None and not is_native and _STRACE_LOCK_RE.match(call):
            locks.append(call)
        else:
            if alias := _STRACE_ALIAS_RE.match(call):
                src = _resolve_strace_fd_target(
                    alias["src_path"], alias["src_dirfd"], alias["src_dir"], fds, process_cwd
                )
                dst = _resolve_strace_fd_target(
                    alias["dst_path"], alias["dst_dirfd"], alias["dst_dir"], fds, process_cwd
                )
                if dst is not None:
                    src_id = live_identities.get(src) if src is not None else None
                    if src is not None and src_id is None and not alias["op"].startswith("rename"):
                        with suppress(OSError):
                            info = os.lstat(src)
                            src_id = (info.st_dev, info.st_ino)
                    _invalidate_live_identities(live_identities, dst)
                    if src_id is not None:
                        live_identities[dst] = src_id
                else:
                    live_identities.clear()
                if alias["op"].startswith("rename"):
                    if src is not None:
                        _invalidate_live_identities(live_identities, src)
                    else:
                        live_identities.clear()
            elif symlinked := _STRACE_SYMLINK_RE.match(call):
                dst = _resolve_strace_fd_target(
                    symlinked["dst_path"],
                    symlinked["dst_dirfd"],
                    symlinked["dst_dir"],
                    fds,
                    process_cwd,
                )
                if dst is not None:
                    _invalidate_live_identities(live_identities, dst)
                else:
                    live_identities.clear()
            elif unlinked := _STRACE_UNLINK_RE.match(call):
                target = _resolve_strace_fd_target(
                    unlinked["path"], unlinked["dirfd"], unlinked["directory"], fds, process_cwd
                )
                if target is not None:
                    _invalidate_live_identities(live_identities, target)
                else:
                    live_identities.clear()
            if mutations is not None and not is_native and _STRACE_MUTATION_RE.match(call):
                mutations.append(call)
    assert not strict or known <= exited, "Missing process exit in strace log"
    assert not strict or opens or (allow_initial_exec and handoff), (
        "No pre-handoff opens in strace log"
    )
    return opens, handoff


_AUDIT_OPEN_HOOK = r"""
import fcntl, json, os, sys
from contextvars import ContextVar

os.set_inheritable(audit_fd, False)
open_dir_fd = ContextVar('open_dir_fd', default=None)
original_open = os.open
record_lock_commands = {
    getattr(fcntl, name)
    for name in ('F_SETLK', 'F_SETLKW', 'F_OFD_SETLK', 'F_OFD_SETLKW')
    if hasattr(fcntl, name)
}

def _open(path, flags, mode=0o777, *, dir_fd=None):
    # CPython's open audit event omits the dir_fd argument.
    token = open_dir_fd.set(dir_fd)
    try:
        return original_open(path, flags, mode, dir_fd=dir_fd)
    finally:
        open_dir_fd.reset(token)

def _record(event):
    record = (json.dumps(event) + '\n').encode()
    if os.write(audit_fd, record) != len(record):
        raise RuntimeError("Incomplete Python audit write")

def _resolve_path(path, dir_fd):
    if dir_fd is not None and not os.path.isabs(path):
        path = os.path.join(os.readlink(f'/proc/self/fd/{dir_fd}'), path)
    return os.path.realpath(path)

def _hook(event, args):
    if event in {'open', 'os.scandir', 'os.listdir'}:
        raw_path = args[0]
        if not isinstance(raw_path, (str, bytes, os.PathLike)):
            return  # Descriptor-based enumeration uses a separately audited directory open.
        if event == 'open':
            _, mode, flags = args
            dir_fd = open_dir_fd.get()
        else:
            mode, flags, dir_fd = None, os.O_RDONLY | os.O_DIRECTORY, None
        path = os.fsdecode(raw_path)
        resolved = identity = None
        try:
            resolved = _resolve_path(path, dir_fd)
        except (OSError, ValueError):
            pass
        try:
            # The open audit event fires before os.open returns, while the alias is live.
            info = os.stat(resolved) if resolved is not None else os.stat(path, dir_fd=dir_fd)
            identity = (info.st_dev, info.st_ino)
        except (OSError, ValueError):
            pass
        _record(dict(pid=os.getpid(), event=event, path=path, resolved_path=resolved,
                           identity=identity, mode=mode, flags=flags))
    elif event in {'os.remove', 'os.rmdir'}:
        path, dir_fd = args
        path = os.fsdecode(path)
        try:
            path = _resolve_path(path, None if dir_fd == -1 else dir_fd)
        except (OSError, ValueError):
            pass
        _record(dict(event=event, path=path))
    elif event in {'os.mkdir', 'os.rename', 'os.link', 'os.symlink', 'os.chmod', 'os.chown',
                   'os.truncate', 'os.utime', 'os.setxattr', 'os.removexattr'} or (
        event in {'fcntl.flock', 'fcntl.lockf'}
        or (event == 'fcntl.fcntl' and args[1] in record_lock_commands)
    ):
        _record(dict(event=event, path=str(args[0])))

os.open = _open
sys.addaudithook(_hook)
"""


_AUDIT_BOOTSTRAP = (
    _AUDIT_OPEN_HOOK
    + r"""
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
if subprocess_setup:
    exec(subprocess_setup)
raise SystemExit(main(cli_args))
"""
)


def _parse_audit_events(
    lines: Iterable[str],
    *,
    locks: list[tuple[str, str]] | None = None,
    mutations: list[tuple[str, str]] | None = None,
) -> list[OpenEvent]:
    audit_events = []
    for line in lines:
        record = json.loads(line)
        if record["event"].startswith("fcntl."):
            if locks is not None:
                locks.append((record["event"], record["path"]))
            continue
        if record["event"] not in {"open", "os.scandir", "os.listdir"}:
            if mutations is not None:
                mutations.append((record["event"], record["path"]))
            continue
        identity = record["identity"]
        record["identity"] = tuple(identity) if identity is not None else None
        audit_events.append(OpenEvent(**record))
    return audit_events


def _installed_audit_command(
    audit_dir: Path, audit_fd: int, args: list[str], env: dict[str, str]
) -> tuple[list[str], dict[str, str]]:
    launcher = Path(sys.executable).with_name("sheba")
    assert launcher.is_file() and os.access(launcher, os.X_OK), "installed Sheba launcher required"
    (audit_dir / "sitecustomize.py").write_text(
        "import os\naudit_fd = int(os.environ.pop('SHEBA_TEST_AUDIT_FD'))\n" + _AUDIT_OPEN_HOOK,
        encoding="utf-8",
    )
    child_env = env | {
        "PYTHONPATH": str(audit_dir),
        "PYTHONNOUSERSITE": "1",
        "SHEBA_TEST_AUDIT_FD": str(audit_fd),
    }
    child_env.pop("PYTHONDONTWRITEBYTECODE", None)
    return [str(launcher), *args], child_env


@pytest.fixture
def audited_sheba_entrypoint(tmp_path: Path):
    """Run the installed launcher with an audit hook registered during Python startup."""
    audit_dir = tmp_path / "startup-audit"
    audit_dir.mkdir()

    def invoke(
        args: list[str], env: dict[str, str], *, cwd: Path
    ) -> tuple[subprocess.CompletedProcess[str], list[OpenEvent]]:
        if args[:1] == ["completion"]:
            env = env | {"SHEBA_COMPLETION_PYTHON": "1"}
        # The parent opens the transport. The launcher controls its own bytecode policy.
        with (audit_dir / "opens.jsonl").open("a+", encoding="utf-8") as stream:
            cmd, child_env = _installed_audit_command(audit_dir, stream.fileno(), args, env)
            result = subprocess.run(
                cmd,
                cwd=cwd,
                env=child_env,
                capture_output=True,
                text=True,
                check=False,
                pass_fds=(stream.fileno(),),
                timeout=20,
            )
            stream.seek(0)
            return result, _parse_audit_events(stream)

    return invoke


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
    installed_console: bool = False,
    launcher: Path | None = None,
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
    initial_identities = _snapshot_tree_identities(
        [Path(env[key]) for key in ("XDG_STATE_HOME", "HOME") if key in env and env[key]]
    )

    if stop_at_binary is not None and stop_at_binary.exists():
        info = stop_at_binary.stat()
        initial_identities[str(stop_at_binary.resolve())] = (info.st_dev, info.st_ino)

    # Open the audit transport in the test process so it does not count as a CLI write.
    audit_log.unlink(missing_ok=True)
    with audit_log.open("a", encoding="utf-8") as stream:
        if installed_console or launcher is not None:
            assert canary_trigger is None and not subprocess_setup
            cli_cmd, env = _installed_audit_command(base_dir, stream.fileno(), args, env)
            if launcher is not None:
                cli_cmd[0] = str(launcher)
        else:
            bootstrap = (
                f"audit_fd = {stream.fileno()}\n"
                f"cli_args = {args!r}\n"
                f"canary_trigger = {canary_trigger!r}\n"
                f"trigger_dir_fd = {trigger_dir_fd!r}\n"
                f"unlink_trigger = {unlink_trigger!r}\n"
                f"trigger_fstat = {trigger_fstat!r}\n"
                f"subprocess_setup = {subprocess_setup!r}\n" + _AUDIT_BOOTSTRAP
            )
            cli_cmd = [sys.executable, "-c", bootstrap]
        run_options = dict(
            cwd=cwd,
            env=env,
            input=stdin_text,
            capture_output=True,
            text=True,
            check=False,
            pass_fds=(stream.fileno(),),
            timeout=30,
        )
        if strace_bin is not None:
            cmd = [
                strace_bin,
                "-f",
                "-y",
                "-s",
                "4096",
                "-e",
                "trace=%file,%process,openat,openat2,fstat,newfstatat,statx,fchdir,dup,dup2,dup3,close,"
                "fchmod,fchown,ftruncate,"
                "flock,fcntl,setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr",
                # Decode inode metadata while keeping execve's environment abbreviated.
                "-e",
                "abbrev=!fstat,newfstatat,statx",
                "-o",
                str(strace_log),
                "--",
                *cli_cmd,
            ]
            try:
                proc = subprocess.run(cmd, **run_options)
            except OSError as exc:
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
            proc = subprocess.run(cli_cmd, **run_options)

    audit_locks: list[tuple[str, str]] = []
    strace_locks: list[str] = []
    audit_mutations: list[tuple[str, str]] = []
    strace_mutations: list[str] = []
    with audit_log.open(encoding="utf-8") as stream:
        audit_events = _parse_audit_events(stream, locks=audit_locks, mutations=audit_mutations)
    strace_events, strace_handoff = (
        _parse_strace_opens_until_execve(
            strace_log,
            stop_at_binary=stop_at_binary,
            cwd=cwd,
            locks=strace_locks,
            mutations=strace_mutations,
            initial_identities=initial_identities,
            strict=True,
        )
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
        audit_locks=audit_locks,
        strace_locks=strace_locks,
        audit_mutations=audit_mutations,
        strace_mutations=strace_mutations,
    )


def ensure_isolated_tools(henv: HermeticEnv) -> tuple[Path, Path]:
    """Idempotently prepare isolated `tools` (with `git`) and `git-templates` directories."""
    tools_dir = henv.root / "tools"
    templates_dir = henv.root / "git-templates"
    for directory in (tools_dir, templates_dir):
        directory.mkdir(mode=0o700, exist_ok=True)
        directory.chmod(0o700)
    git = shutil.which("git")
    assert git is not None, "Git is required for isolated Sheba test fixtures"
    git_link = tools_dir / "git"
    if not git_link.exists() and not git_link.is_symlink():
        git_link.symlink_to(Path(git).resolve())
    return tools_dir, templates_dir


@pytest.fixture
def v02_env(hermetic_env: HermeticEnv) -> HermeticEnv:
    """Use isolated HOME/XDG roots and a minimal child environment for v0.2 tests."""
    return _with_isolated_tools(hermetic_env)


def _with_isolated_tools(henv: HermeticEnv) -> HermeticEnv:
    tools_dir, templates_dir = ensure_isolated_tools(henv)
    cache_dir = henv.root / "xdg_cache"
    runtime_dir = henv.root / "xdg_runtime"
    for directory in (cache_dir, runtime_dir):
        directory.mkdir(mode=0o700, exist_ok=True)
        directory.chmod(0o700)
    for directory in (
        henv.home,
        henv.xdg_config,
        henv.xdg_data,
        henv.xdg_state,
        henv.pi_agent_dir.parent,
        henv.pi_agent_dir,
        henv.codex_home,
        henv.codex_public_home,
    ):
        directory.chmod(0o700)

    env = {
        key: henv.env[key]
        for key in (
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "PI_CODING_AGENT_DIR",
            "CODEX_HOME",
            "LC_ALL",
        )
    }
    env.update(
        PATH=str(tools_dir),
        TMPDIR=str(henv.root),
        XDG_CONFIG_DIRS=str(henv.xdg_config),
        XDG_DATA_DIRS=str(henv.xdg_data),
        XDG_CACHE_HOME=str(cache_dir),
        XDG_RUNTIME_DIR=str(runtime_dir),
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_TEMPLATE_DIR=str(templates_dir),
        PYTHONDONTWRITEBYTECODE="1",
        PYTHONNOUSERSITE="1",
        PYTHONWARNINGS=henv.env.get("PYTHONWARNINGS", "error"),
    )
    return replace(henv, env=env)


@dataclass(frozen=True)
class FakeHostBinary:
    binary: Path
    version: str
    capture: Path


def _fake_v02_host(
    bin_dir: Path,
    host: str,
    version: str,
    capture: Path,
    *,
    mutable_state_file: Path | None = None,
    process_log: Path | None = None,
) -> FakeHostBinary:
    banner = {
        "pi": f"pi {version}",
        "codex": f"codex-cli {version}",
        "dsh": f"dsh {version}",
        "agy": version,
    }[host]
    binary = make_fake_host_binary(
        bin_dir,
        host,
        capture,
        version_text=banner,
        capture_probes=False,
        mutable_state_file=mutable_state_file,
        process_log=process_log,
    )
    if host == "pi":
        binary.with_name("package.json").write_text(
            json.dumps(
                {
                    "name": "@earendil-works/pi-coding-agent",
                    "bin": {"pi": "./pi"},
                    "version": version,
                }
            ),
            encoding="utf-8",
        )
    elif host == "codex":
        binary.with_name("codex-package.json").write_text(
            json.dumps(
                {
                    "layoutVersion": 1,
                    "variant": "codex",
                    "entrypoint": "codex",
                    "version": version,
                }
            ),
            encoding="utf-8",
        )
    return FakeHostBinary(binary, version, capture)


@pytest.fixture
def fake_hosts(v02_env: HermeticEnv) -> dict[str, FakeHostBinary]:
    """Install four independent fake executables with write-free metadata probes."""
    return _install_fake_hosts(v02_env, v02_env.root)


def _install_fake_hosts(
    henv: HermeticEnv, capture_dir: Path, *, process_log: Path | None = None
) -> dict[str, FakeHostBinary]:
    # The legacy Codex pin works with the initial launcher used by projection tests.
    versions = {"pi": "1.10.0", "codex": "0.179.0", "dsh": "0.2.0", "agy": "1.6.2"}
    tools = henv.root / "tools"
    hosts = {
        host: _fake_v02_host(
            tools / "codex-release" / "bin" if host == "codex" else tools,
            host,
            version,
            capture_dir / f"{host}-capture.json",
            process_log=process_log,
        )
        for host, version in versions.items()
    }
    (tools / "codex").symlink_to(hosts["codex"].binary)
    return hosts


@dataclass(frozen=True)
class PinnedHostBinary:
    path: Path | None
    expected_version: str | None
    expected_sha256: str | None


def read_pinned_host_binaries(env: Mapping[str, str]) -> dict[str, PinnedHostBinary]:
    """Read explicit native L2 pin inputs without probing any executables."""
    pins = {}
    for host in ("pi", "codex", "codex_v01", "dsh", "agy"):
        prefix = f"SHEBA_TEST_{host.upper()}"
        path = env.get(f"{prefix}_BIN")
        digest = env.get(f"{prefix}_EXPECTED_SHA256")
        if host == "pi" and not digest:
            digest = env.get("SHEBA_TEST_PI_SHA256")
        pins[host] = PinnedHostBinary(
            Path(path).absolute() if path else None,
            env.get(f"{prefix}_EXPECTED_VERSION") or None,
            digest or None,
        )
    return pins


@pytest.fixture
def pinned_host_binaries() -> dict[str, PinnedHostBinary]:
    """Expose real pinned-binary requests independently from the fake hosts."""
    return read_pinned_host_binaries(os.environ)


def make_fixture_codex_adapter(
    version: str, *, entry_mode: str = "standalone", read_only: bool = False
) -> CodexAdapter:
    """Build a test-only adapter without changing the built-in adapter or registry."""
    from sheba.hosts.codex import CodexAdapter

    assert entry_mode in {"standalone", "app-server"}
    key = (version, entry_mode)

    class FixtureCodexAdapter(CodexAdapter):
        def capability(self) -> HostAdapterCapability:
            from sheba.types import CapabilityState, McpTransport, ResourceKind

            cap = super().capability()
            passed = dict.fromkeys((ResourceKind.SKILL, ResourceKind.RULE), CapabilityState.PASSED)
            transports = {
                (*key, transport): CapabilityState.PASSED
                for transport in (McpTransport.STDIO, McpTransport.STREAMABLE_HTTP)
            }
            return replace(
                cap,
                version_resource_capabilities=cap.version_resource_capabilities | {key: passed},
                version_mcp_transport_capabilities=cap.version_mcp_transport_capabilities
                | transports,
                discovery_tree_read_only=cap.discovery_tree_read_only | {key: read_only},
            )

    return FixtureCodexAdapter()


def _register_fixture_codex(monkeypatch: pytest.MonkeyPatch, adapter: CodexAdapter) -> CodexAdapter:
    from sheba.hosts import _ADAPTERS

    monkeypatch.setitem(_ADAPTERS, adapter.host_id, adapter)
    return adapter


def codex_fixture_subprocess_setup(
    version: str, *, entry_mode: str = "standalone", read_only: bool = False
) -> str:
    """Install the same adapter in a child through `run_cli_with_dual_audit` setup."""
    return (
        "import sys\n"
        f"sys.path.insert(0, {str(Path(__file__).resolve().parent)!r})\n"
        "from conftest import make_fixture_codex_adapter\n"
        "from sheba.hosts import register_adapter\n"
        f"register_adapter(make_fixture_codex_adapter({version!r}, "
        f"entry_mode={entry_mode!r}, read_only={read_only!r}))\n"
    )


def install_fixture_sheba_launcher(
    directory: Path,
    *,
    codex_version: str | None = None,
    entry_mode: str = "standalone",
    read_only: bool = False,
    prepend_path: Path | None = None,
    extra_setup: str = "",
) -> Path:
    """Install an opt-in test `sheba` launcher for exported shims using a fixture adapter."""
    directory.mkdir(parents=True, exist_ok=True)
    launcher = directory / "sheba"
    setup_lines = [
        f"#!{sys.executable}",
        "import os",
        "import sys",
        "sys.dont_write_bytecode = True",
    ]
    if prepend_path is not None:
        setup_lines.append(
            f"os.environ['PATH'] = {str(prepend_path)!r} + os.pathsep + os.environ.get('PATH', '')"
        )
    if codex_version is not None:
        setup_lines.append(
            codex_fixture_subprocess_setup(
                codex_version, entry_mode=entry_mode, read_only=read_only
            ).rstrip()
        )
    if extra_setup:
        setup_lines.append(extra_setup.rstrip())
    setup_lines.extend(
        [
            "from sheba.cli import main",
            "raise SystemExit(main())",
        ]
    )
    launcher.write_text("\n".join(setup_lines) + "\n", encoding="utf-8")
    launcher.chmod(0o700)
    return launcher


@pytest.fixture
def codex_resource_capabilities(
    monkeypatch: pytest.MonkeyPatch,
    fake_hosts: dict[str, FakeHostBinary],
    request: pytest.FixtureRequest,
) -> CodexAdapter:
    """Admit projected resources for the fake Codex version and one entry mode."""
    adapter = make_fixture_codex_adapter(
        fake_hosts["codex"].version,
        entry_mode=getattr(request, "param", "standalone"),
    )
    return _register_fixture_codex(monkeypatch, adapter)


@dataclass(frozen=True)
class WorktreeFixtures:
    root: Path
    main: Path
    linked: Path
    unrelated: Path

    def _fresh_copy_dest(self, name: str) -> Path:
        parts = Path(name).parts
        if len(parts) != 1 or parts[0] in {"", ".", ".."} or "/" in name or "\\" in name:
            raise ValueError(f"copy destination must be a single direct child name: {name!r}")
        return self.root / name

    def copy_main(self, name: str = "copied-main") -> Path:
        """Copy `main` on demand (e.g., after `sheba grant` writes `.git/sheba-clone-id`)."""
        dest = self._fresh_copy_dest(name)
        copied = shutil.copytree(self.main, dest, symlinks=True)
        src_clone_id = self.main / ".git" / "sheba-clone-id"
        if src_clone_id.exists():
            dst_clone_id = copied / ".git" / "sheba-clone-id"
            assert dst_clone_id.read_text(encoding="utf-8") == src_clone_id.read_text(
                encoding="utf-8"
            )
            assert not os.path.samefile(self.main / ".git", copied / ".git")
        return copied

    def copy_linked(self, name: str = "copied-linked") -> Path:
        """Copy `linked` on demand to reproduce an unregistered copied linked worktree."""
        dest = self._fresh_copy_dest(name)
        return shutil.copytree(self.linked, dest, symlinks=True)


@pytest.fixture
def worktree_fixtures(v02_env: HermeticEnv) -> WorktreeFixtures:
    """Make a registered linked worktree plus on-demand physical copy helpers."""
    return _make_worktree_fixtures(v02_env.root, v02_env.env)


def _make_worktree_fixtures(root: Path, env: dict[str, str]) -> WorktreeFixtures:
    main = init_git_repo(root / "repo", env=env)
    linked = add_linked_worktree(main, root / "linked", env=env)
    return WorktreeFixtures(
        root=root,
        main=main,
        linked=linked,
        unrelated=init_git_repo(root / "unrelated", "unrelated.md", env=env),
    )


_FIXTURE_TIMEOUT = 10


@dataclass
class LifecyclePause:
    """Stop a launch or mutation at a checkpoint until the test releases it."""

    reached: Event = field(default_factory=Event)
    resume: Event = field(default_factory=Event)

    def checkpoint(self, *_args: object, **_kwargs: object) -> None:
        self.reached.set()
        assert self.resume.wait(_FIXTURE_TIMEOUT), "test did not release the checkpoint"

    def wait_until_reached(self) -> None:
        assert self.reached.wait(_FIXTURE_TIMEOUT), "operation did not reach the checkpoint"

    def release(self) -> None:
        self.resume.set()


@pytest.fixture
def lifecycle_pause() -> Iterator[LifecyclePause]:
    pause = LifecyclePause()
    try:
        yield pause
    finally:
        pause.release()


@dataclass(frozen=True)
class CrossProcessPause:
    """File-backed checkpoint observable across parent test and child CLI subprocesses."""

    reached_file: Path
    release_file: Path

    def checkpoint(self, *_args: object, **_kwargs: object) -> None:
        self.reached_file.parent.mkdir(parents=True, exist_ok=True)
        self.reached_file.write_text(str(os.getpid()), encoding="utf-8")
        deadline = time.monotonic() + _FIXTURE_TIMEOUT
        while not self.release_file.exists():
            assert time.monotonic() < deadline, "test did not release the cross-process checkpoint"
            time.sleep(0.01)

    def wait_until_reached(self) -> None:
        deadline = time.monotonic() + _FIXTURE_TIMEOUT
        while not self.reached_file.exists():
            assert time.monotonic() < deadline, "child did not reach the cross-process checkpoint"
            time.sleep(0.01)

    def release(self) -> None:
        self.release_file.parent.mkdir(parents=True, exist_ok=True)
        self.release_file.write_text("release\n", encoding="utf-8")


@pytest.fixture
def cross_process_pause(tmp_path: Path) -> Iterator[CrossProcessPause]:
    sync_dir = tmp_path / "sync-checkpoint"
    sync_dir.mkdir(mode=0o700, exist_ok=True)
    pause = CrossProcessPause(sync_dir / "reached", sync_dir / "release")
    try:
        yield pause
    finally:
        pause.release()


class InjectedCrash(BaseException):
    """Interrupt the normal path at a test-selected durable checkpoint."""


@pytest.fixture
def crash_at_checkpoint() -> Callable[..., Never]:
    def crash(*_args: object, **_kwargs: object) -> Never:
        raise InjectedCrash("interrupted at a fixture checkpoint")

    return crash


def make_child_abrupt_exit(
    parent_pid: int | None = None, *, exit_code: int = 86
) -> Callable[..., Never]:
    """Return a checkpoint hook that terminates a child abruptly via `os._exit` (no `finally`)."""
    guard_pid = os.getpid() if parent_pid is None else parent_pid

    def abrupt_exit(*_args: object, **_kwargs: object) -> Never:
        if os.getpid() == guard_pid:
            raise RuntimeError("abrupt_crash_in_child must only be invoked in a child subprocess")
        os._exit(exit_code)

    return abrupt_exit


@pytest.fixture
def abrupt_crash_in_child() -> Callable[..., Never]:
    """Child-only abrupt exit hook bypassing `finally` blocks for crash-recovery tests."""
    return make_child_abrupt_exit(os.getpid())


@dataclass(frozen=True)
class ReadOnlyDiscoveryAdapter:
    adapter: CodexAdapter
    host: FakeHostBinary
    state_file: Path
    env: dict[str, str]
    sheba_launcher: Path

    def assert_post_swap_read_only(
        self, pause: LifecyclePause | CrossProcessPause, directory: Path, existing_file: Path
    ) -> None:
        """Try creating a file and opening a sealed file while the publisher is paused."""
        try:
            pause.wait_until_reached()
            assert stat.S_IMODE(directory.stat().st_mode) == 0o500
            assert stat.S_IMODE(existing_file.stat().st_mode) == 0o400
            if os.geteuid() == 0:
                pytest.skip("read-only discovery access checks require a non-root writer")

            with pytest.raises(PermissionError) as create:
                os.close(
                    os.open(directory / "late-write", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                )
            assert create.value.errno == errno.EACCES
            with pytest.raises(PermissionError) as edit:
                os.close(os.open(existing_file, os.O_WRONLY))
            assert edit.value.errno == errno.EACCES
        finally:
            pause.release()


@pytest.fixture
def read_only_discovery_adapter(
    monkeypatch: pytest.MonkeyPatch, v02_env: HermeticEnv, fake_hosts: dict[str, FakeHostBinary]
) -> ReadOnlyDiscoveryAdapter:
    """Register a fixture adapter whose fake host writes state to a separate directory."""
    state_file = v02_env.xdg_state / "fake-codex" / "launches.txt"
    state_file.parent.mkdir(mode=0o700, exist_ok=True)
    ro_tools = v02_env.root / "read-only-tools"
    host = _fake_v02_host(
        ro_tools,
        "codex",
        fake_hosts["codex"].version,
        v02_env.root / "read-only-codex-capture.json",
        mutable_state_file=state_file,
    )
    sheba_launcher = install_fixture_sheba_launcher(
        ro_tools,
        codex_version=host.version,
        read_only=True,
        prepend_path=ro_tools,
    )
    ro_env = dict(v02_env.env)
    ro_env["PATH"] = f"{ro_tools}{os.pathsep}{v02_env.env['PATH']}"
    adapter = _register_fixture_codex(
        monkeypatch, make_fixture_codex_adapter(host.version, read_only=True)
    )
    return ReadOnlyDiscoveryAdapter(adapter, host, state_file, ro_env, sheba_launcher)


_SKILL_FILE_BYTES = 4 * 1024 * 1024
_SKILL_PACKAGE_BYTES = 16 * 1024 * 1024
_SKILL_FILES = 256
_SKILL_ENTRIES = 512
_SKILL_DEPTH = 16

_SKILL_LICENSE = b"MIT License\n"
_SKILL_SCRIPT = b"#!/bin/sh\nexit 0\n"
_SKILL_FRONTMATTER = b"---\nname: example\ndescription: Fixture skill\n---"
_SKILL_LF = _SKILL_FRONTMATTER + b"\n# Fixture\n"
_SKILL_MARKDOWN_CASES = {
    "lf": _SKILL_LF,
    "crlf": _SKILL_LF.replace(b"\n", b"\r\n"),
    "multibyte": "---\nname: example\ndescription: Café\n---\n# Résumé\n".encode(),
    "closing-at-eof": _SKILL_FRONTMATTER,
    "no-frontmatter": b"# Fixture without frontmatter\n",
    "unclosed": b"---\nname: example\ndescription: Unclosed fixture\n",
}


def _write_skill_file(path: Path, content: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    path.chmod(mode)


def make_skill_tree(root: Path, *, skill_md: bytes | None = None) -> Path:
    """Write a valid skill with a license and an executable ancillary file."""
    if skill_md is None:
        skill_md = f"---\nname: {root.name}\ndescription: Fixture skill\n---\n# Fixture\n".encode()
    _write_skill_file(root / "SKILL.md", skill_md)
    _write_skill_file(root / "LICENSE", _SKILL_LICENSE)
    _write_skill_file(root / "scripts" / "check.sh", _SKILL_SCRIPT, 0o755)
    return root


def _sparse_skill_file(path: Path, size: int) -> None:
    with path.open("wb") as stream:
        stream.truncate(size)
    path.chmod(0o644)


@dataclass(frozen=True)
class SkillTreeFactory:
    """Create isolated skill trees with one filesystem or byte-framing condition each."""

    root: Path

    def valid(self, skill_id: str = "example") -> Path:
        return make_skill_tree(self.root / skill_id)

    def corp_runbook(self) -> Path:
        """Reproduce the exact UTF-8 package bytes from config-schema.md section 5."""
        root = make_skill_tree(
            self.root / "corp-runbook",
            skill_md=(
                b"---\nname: corp-runbook\ndescription: Internal ops runbook\n---\n"
                b"# Corp Runbook\nFollow standard procedures.\n"
            ),
        )
        _write_skill_file(root / "notes" / "résumé.md", "Summary: café\n".encode())
        return root

    def dot_directory_root(self, asset_root: Path | None = None) -> Path:
        """Declare `.agents/skills/example` as the root of a clean package."""
        return make_skill_tree((asset_root or self.root) / ".agents" / "skills" / "example")

    def escaped_root(self) -> tuple[Path, str]:
        """Return an asset root and a declaration escaping to a real sibling skill."""
        catalog = self.root / "catalog"
        catalog.mkdir(parents=True, exist_ok=True)
        self.valid("outside")
        return catalog, "../outside"

    def unsafe(self, entry: str) -> Path:
        root = self.valid(f"unsafe-{entry.lstrip('.')}")
        match entry:
            case "symlink":
                (root / "link.md").symlink_to("LICENSE")
            case "symlink-dir":
                (root / "link-dir").symlink_to("scripts", target_is_directory=True)
            case "hardlink":
                os.link(root / "LICENSE", root / "linked-license")
            case ".git" | "sessions":
                (root / entry).mkdir()
            case ".env" | ".DS_Store" | "auth.json":
                _write_skill_file(root / entry, b"synthetic fixture\n")
            case "fifo":
                os.mkfifo(root / "pipe", mode=0o600)
            case "non-utf8":
                fd = os.open(os.fsencode(root) + b"/non-utf8-\xff", os.O_CREAT | os.O_WRONLY, 0o600)
                os.close(fd)
            case _:
                raise ValueError(f"unknown unsafe skill entry: {entry}")
        return root

    def framing(self, case: str) -> Path:
        root = self.root / f"markdown-{case}"
        _write_skill_file(root / "SKILL.md", _SKILL_MARKDOWN_CASES[case])
        return root

    def boundary(self, limit: str, *, over: bool = False) -> Path:
        """Create a tree at the selected limit or one unit over it."""
        extra = int(over)
        root = self.root / f"{limit}-{'over' if over else 'at-limit'}"
        _write_skill_file(root / "SKILL.md", _SKILL_LF)
        match limit:
            case "file-size":
                _sparse_skill_file(root / "large.bin", _SKILL_FILE_BYTES + extra)
            case "package-size":
                remaining = _SKILL_PACKAGE_BYTES + extra - len(_SKILL_LF)
                for index in range(4):
                    size = min(remaining, _SKILL_FILE_BYTES)
                    _sparse_skill_file(root / f"large-{index}.bin", size)
                    remaining -= size
            case "file-count":
                for index in range(_SKILL_FILES - 1 + extra):
                    _write_skill_file(root / f"file-{index}.txt", b"")
            case "entry-count":
                self._empty_directories(root, _SKILL_ENTRIES - 1 + extra)
            case "depth":
                root.joinpath(*(["nested"] * (_SKILL_DEPTH + extra))).mkdir(parents=True)
            case _:
                raise ValueError(f"unknown skill boundary: {limit}")
        return root

    def wide_shallow(self) -> Path:
        """Create the 1-file, 2,000-directory streaming traversal fixture."""
        root = self.root / "wide-shallow"
        _write_skill_file(root / "SKILL.md", _SKILL_LF)
        self._empty_directories(root, 2000)
        return root

    @staticmethod
    def _empty_directories(root: Path, count: int) -> None:
        for index in range(count):
            (root / f"empty-{index:04}").mkdir()


@pytest.fixture
def skill_tree_factory(tmp_path: Path) -> SkillTreeFactory:
    return SkillTreeFactory(tmp_path / "skill-fixtures")


MCP_STDIO_CREDENTIAL_ENV = "CORP_TOOL_TOKEN"
MCP_HTTP_CREDENTIAL_ENV = "CORP_JIRA_TOKEN"
PROVIDER_CREDENTIAL_ENV = "CORP_API_KEY"
_MCP_TOOL_NAME = "sheba_fixture_nonce"


@pytest.fixture
def synthetic_credentials() -> dict[str, str]:
    """Supply dummy values for explicit provider and MCP environment references."""
    return {
        name: f"sheba-fixture-{name.lower()}"
        for name in (MCP_STDIO_CREDENTIAL_ENV, MCP_HTTP_CREDENTIAL_ENV, PROVIDER_CREDENTIAL_ENV)
    }


@dataclass(frozen=True)
class McpRequest:
    method: str | None
    credential_matched: bool
    nonce: str | None


def _mcp_reply(
    message: dict[str, Any], tool_name: str, nonce: str
) -> tuple[dict[str, Any] | None, str | None]:
    if "id" not in message or "method" not in message:
        return None, None

    response = {"jsonrpc": "2.0", "id": message["id"]}
    params = message.get("params", {})
    match message["method"]:
        case "initialize":
            version = params.get("protocolVersion")
            if version not in ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"):
                version = "2025-06-18"
            response["result"] = {
                "protocolVersion": version,
                "serverInfo": {"name": "sheba-test-mcp", "version": "1.0"},
                "capabilities": {"tools": {}},
            }
        case "ping":
            response["result"] = {}
        case "tools/list":
            response["result"] = {
                "tools": [
                    {
                        "name": tool_name,
                        "description": "Return the synthetic fixture nonce.",
                        "inputSchema": {"type": "object", "properties": {}},
                    }
                ]
            }
        case "tools/call" if params.get("name") == tool_name:
            response["result"] = {"content": [{"type": "text", "text": nonce}]}
            return response, nonce
        case "tools/call":
            response["error"] = {"code": -32602, "message": "Unknown tool"}
        case _:
            response["error"] = {"code": -32601, "message": "Method not found"}
    return response, None


@dataclass(frozen=True)
class StdioMcpFixture:
    command: Path
    log: Path
    nonce: str
    tool_name: str = _MCP_TOOL_NAME
    credential_env_var: str = MCP_STDIO_CREDENTIAL_ENV

    def requests(self) -> list[McpRequest]:
        if not self.log.exists():
            return []
        return [
            McpRequest(**json.loads(line))
            for line in self.log.read_text(encoding="utf-8").splitlines()
        ]


@pytest.fixture
def stdio_mcp_server(tmp_path: Path, synthetic_credentials: dict[str, str]) -> StdioMcpFixture:
    """Provide an executable stdlib JSON-RPC server with a local request log."""
    fixture = StdioMcpFixture(tmp_path / "mcp-stdio", tmp_path / "mcp-stdio.jsonl", uuid4().hex)
    expected_credential = synthetic_credentials[fixture.credential_env_var]
    # Share the protocol behavior while keeping the child executable independent of pytest.
    script = f"""#!{sys.executable}
from __future__ import annotations

import json
import os
import sys

{inspect.getsource(_mcp_reply)}
for line in sys.stdin:
    message = json.loads(line)
    response, selected = _mcp_reply(message, {fixture.tool_name!r}, {fixture.nonce!r})
    supplied = os.environ.get({fixture.credential_env_var!r})
    with open({str(fixture.log)!r}, "a", encoding="utf-8") as log:
        log.write(json.dumps({{
            "method": message.get("method"),
            "credential_matched": supplied == {expected_credential!r},
            "nonce": selected,
        }}) + "\\n")
    if response is not None:
        print(json.dumps(response), flush=True)
"""
    fixture.command.write_text(script, encoding="utf-8")
    fixture.command.chmod(0o700)
    return fixture


class _LoopbackHandler(BaseHTTPRequestHandler):
    timeout = _FIXTURE_TIMEOUT

    def log_message(self, _format: str, *_args: object) -> None:
        pass

    def read_body(self) -> bytes:
        transfer = self.headers.get("Transfer-Encoding", "")
        encodings = [part.strip().lower() for part in transfer.split(",") if part.strip()]
        if "chunked" in encodings:
            chunks = bytearray()
            while True:
                raw_size = self.rfile.readline()
                if not raw_size:
                    raise ValueError("unexpected EOF in chunked request body")
                size_token = raw_size.split(b";", 1)[0].strip()
                if not size_token:
                    raise ValueError("missing chunk size")
                size = int(size_token, 16)
                if size < 0:
                    raise ValueError("negative chunk size")
                if size == 0:
                    while True:
                        trailer = self.rfile.readline()
                        if trailer in (b"", b"\r\n", b"\n"):
                            break
                    break
                data = self.rfile.read(size)
                if len(data) != size:
                    raise ValueError("truncated chunked payload")
                crlf = self.rfile.readline()
                if crlf not in (b"\r\n", b"\n"):
                    raise ValueError("missing chunk terminator")
                chunks.extend(data)
            return bytes(chunks)
        length = int(self.headers.get("Content-Length", "0"))
        if length < 0:
            raise ValueError("negative Content-Length")
        return self.rfile.read(length)

    def reply(self, status: int, body: bytes = b"") -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        if body:
            self.send_header("Content-Type", "application/json")
        self.end_headers()
        if body:
            self.wfile.write(body)


@contextmanager
def _serve_loopback(handler: type[_LoopbackHandler]) -> Iterator[str]:
    with HTTPServer(("127.0.0.1", 0), handler) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


@dataclass(frozen=True)
class HttpMcpFixture:
    url: str
    nonce: str
    requests: list[McpRequest]
    tool_name: str = _MCP_TOOL_NAME
    credential_env_var: str = MCP_HTTP_CREDENTIAL_ENV


@pytest.fixture
def streamable_http_mcp_server(
    synthetic_credentials: dict[str, str],
) -> Iterator[HttpMcpFixture]:
    """Run a stateless loopback MCP server requiring the synthetic bearer credential."""
    nonce = uuid4().hex
    requests: list[McpRequest] = []
    expected = f"Bearer {synthetic_credentials[MCP_HTTP_CREDENTIAL_ENV]}"

    class Handler(_LoopbackHandler):
        def do_GET(self) -> None:
            self.reply(405 if self.path == "/mcp" else 404)

        def do_POST(self) -> None:
            if self.path != "/mcp":
                self.reply(404)
                return
            origin = self.headers.get("Origin")
            port = self.server.server_port
            if origin not in (None, f"http://127.0.0.1:{port}"):
                self.reply(403)
                return
            try:
                message = json.loads(self.read_body())
            except ValueError:
                self.reply(400)
                return
            if not isinstance(message, dict):
                self.reply(400)
                return

            authenticated = self.headers.get("Authorization") == expected
            response, selected = (
                _mcp_reply(message, _MCP_TOOL_NAME, nonce)
                if authenticated
                else (
                    None,
                    None,
                )
            )
            requests.append(McpRequest(message.get("method"), authenticated, selected))
            if not authenticated:
                self.reply(401)
            elif response is None:
                self.reply(202)
            else:
                self.reply(200, json.dumps(response).encode("utf-8"))

    with _serve_loopback(Handler) as url:
        yield HttpMcpFixture(f"{url}/mcp", nonce, requests)


@dataclass(frozen=True)
class RecordedHttpRequest:
    path: str
    body: bytes


@dataclass(frozen=True)
class HttpRequestRecorder:
    base_url: str
    requests: list[RecordedHttpRequest]


@contextmanager
def _record_loopback_http() -> Iterator[HttpRequestRecorder]:
    """Record POST bodies so tests can check which rule markers a host sends."""
    requests: list[RecordedHttpRequest] = []

    class Handler(_LoopbackHandler):
        def do_POST(self) -> None:
            try:
                body = self.read_body()
            except ValueError:
                self.reply(400)
                return
            requests.append(RecordedHttpRequest(self.path, body))
            self.reply(200, b"{}")

    with _serve_loopback(Handler) as url:
        yield HttpRequestRecorder(url, requests)


@pytest.fixture
def loopback_http_recorder() -> Iterator[HttpRequestRecorder]:
    with _record_loopback_http() as recorder:
        yield recorder


@dataclass(frozen=True)
class PresetObservations:
    hosts: dict[str, FakeHostBinary]
    process_log: Path
    effect_command: Path
    effect_log: Path

    @property
    def processes(self) -> list[str]:
        """Return one host name per observed fake process, including metadata probes."""
        try:
            return self.process_log.read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            return []

    @property
    def effect_count(self) -> int:
        """Count harmless writes actually performed by the dedicated effect executable."""
        try:
            return self.effect_log.read_bytes().count(b"started\n")
        except FileNotFoundError:
            return 0


@dataclass(frozen=True)
class PresetRequestSinks:
    coding: HttpRequestRecorder
    review: HttpRequestRecorder


type FileSnapshot = dict[Path, tuple[int, int, int, int, int, bytes | Path | None] | None]


@dataclass(frozen=True)
class PresetLab:
    root: Path
    laptop: HermeticEnv
    workstation: HermeticEnv
    alternate_state: HermeticEnv
    shared_machine: Path
    worktrees: WorktreeFixtures
    laptop_observations: PresetObservations
    workstation_observations: PresetObservations

    @contextmanager
    def request_sinks(self) -> Iterator[PresetRequestSinks]:
        """Start separate loopback request recorders for tests that exercise traffic."""
        with _record_loopback_http() as coding, _record_loopback_http() as review:
            yield PresetRequestSinks(coding=coding, review=review)

    def snapshot_files(self, *paths: Path) -> FileSnapshot:
        """Capture bytes and metadata only for selected paths within the synthetic lab."""
        snapshot: FileSnapshot = {}
        for selected in paths:
            path = self.root / selected
            if ".." in path.parts or not path.parent.resolve().is_relative_to(self.root):
                raise ValueError(f"snapshot path leaves preset lab: {selected}")
            try:
                info = path.lstat()
            except FileNotFoundError:
                snapshot[path] = None
                continue
            content: bytes | Path | None = None
            if stat.S_ISLNK(info.st_mode):
                content = path.readlink()
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                content = path.read_bytes()
            snapshot[path] = (
                info.st_mode,
                info.st_dev,
                info.st_ino,
                info.st_size,
                info.st_mtime_ns,
                content,
            )
        return snapshot


def _preset_observations(henv: HermeticEnv, root: Path) -> PresetObservations:
    root.mkdir(mode=0o700, parents=True)
    process_log = root / "host-processes.log"
    effect_log = root / "effects.log"
    return PresetObservations(
        hosts=_install_fake_hosts(henv, root, process_log=process_log),
        process_log=process_log,
        effect_command=make_fake_host_binary(
            henv.root / "tools", "sheba-fixture-effect", mutable_state_file=effect_log
        ),
        effect_log=effect_log,
    )


@pytest.fixture
def preset_lab(tmp_path: Path) -> PresetLab:
    """Provide two offline machines and another state root for the workstation Machine file."""
    root = tmp_path.resolve()
    laptop = _with_isolated_tools(_make_hermetic_env(root / "laptop"))
    workstation = _with_isolated_tools(_make_hermetic_env(root / "workstation"))
    laptop.write_host_toml("")
    shared_machine = workstation.write_host_toml("")
    alternate_state_root = workstation.root / "alternate_state"
    alternate_state_root.mkdir(mode=0o700)
    alternate_state = replace(
        workstation,
        xdg_state=alternate_state_root,
        sheba_state_dir=alternate_state_root / "sheba",
        env=workstation.env | {"XDG_STATE_HOME": str(alternate_state_root)},
    )
    return PresetLab(
        root=root,
        laptop=laptop,
        workstation=workstation,
        alternate_state=alternate_state,
        shared_machine=shared_machine,
        worktrees=_make_worktree_fixtures(root, workstation.env),
        laptop_observations=_preset_observations(laptop, root / "observations" / "laptop"),
        workstation_observations=_preset_observations(
            workstation, root / "observations" / "workstation"
        ),
    )


# v0.3 mux and review fixtures
MARKER_CALLER_ARGV = "SHEBA_FIXTURE_CALLER_ARGV_6171"
MARKER_CALLER_ENV = "SHEBA_FIXTURE_CALLER_ENV_6242"
MARKER_SERVER_ENV = "SHEBA_FIXTURE_SERVER_ENV_6383"

type MuxTool = Literal["rex", "tmux", "nvim", "strace"]
_MUX_VERSION_FLAGS = {
    "rex": ("version", "--json"),
    "tmux": ("-V",),
    "nvim": ("--version",),
    "strace": ("--version",),
}
_SERVER_AUDIT_CAPABILITY = "mux_server_process[os_strace_f]"
_PROD_EXEC_AUDIT_CAPABILITY = "exec_parent_production_entry[os_strace]"


@pytest.fixture
def v03_env(hermetic_env: HermeticEnv) -> HermeticEnv:
    """Give the native tools disposable config, runtime, cache, and home paths."""
    env = {
        key: hermetic_env.env[key]
        for key in ("HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "LC_ALL")
    }
    for key in (
        "XDG_CACHE_HOME",
        "XDG_RUNTIME_DIR",
        "XDG_CONFIG_DIRS",
        "XDG_DATA_DIRS",
        "TMPDIR",
    ):
        directory = hermetic_env.root / key.lower()
        directory.mkdir(mode=0o700)
        env[key] = str(directory.resolve())
    env.update(
        PATH=os.environ.get("PATH", os.defpath),
        SHELL="/bin/sh",
        TERM="xterm-256color",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
    )
    return replace(hermetic_env, env=env)


def probe_mux_tool_version(
    name: MuxTool, binary: Path, env: Mapping[str, str]
) -> str | dict[str, object]:
    output = subprocess.check_output(
        [binary, *_MUX_VERSION_FLAGS[name]], env=env, text=True, timeout=_FIXTURE_TIMEOUT
    )
    if name == "rex":
        version = json.loads(output)
        assert isinstance(version, dict), "rex version --json did not return an object"
        return version
    return output.splitlines()[0]


@dataclass
class MuxEvidence:
    request: pytest.FixtureRequest
    env: Mapping[str, str]
    observed_versions: dict[str, str | dict[str, object]] = field(default_factory=dict)
    _strace_probe_result: tuple[bool, str | None] | None = field(
        default=None, init=False, repr=False
    )

    def record(
        self,
        capability: str,
        execution_status: ExecutionStatus,
        capability_state: CapabilityState,
        reason: str,
        *,
        pids: Mapping[str, int] | None = None,
        tids: Collection[int] = (),
    ) -> None:
        line = json.dumps(
            {
                "capability": capability,
                "execution_status": execution_status,
                "capability_state": capability_state,
                "observed_versions": self.observed_versions,
                "reason": reason,
                "pids": dict(pids or {}),
                "tids": sorted(set(tids)),
            }
        )
        self.request.node.user_properties.append(("mux_evidence", line))
        plugins = self.request.config.pluginmanager
        capture = plugins.get_plugin("capturemanager")
        reporter = plugins.get_plugin("terminalreporter")
        with capture.global_and_fixture_disabled() if capture is not None else nullcontext():
            if reporter is not None:
                reporter.write_line("")
                reporter.write_line(line)
                reporter.flush()
            else:
                print(line, file=sys.__stdout__, flush=True)

    def blocked(self, capability: str, reason: str) -> Never:
        self.record(capability, ExecutionStatus.BLOCKED, CapabilityState.UNVERIFIED, reason)
        pytest.skip(f"BLOCKED/unverified: {reason}")

    def require_binary(self, tool: MuxTool, *, capability: str | None = None) -> Path:
        executable = shutil.which(tool, path=self.env["PATH"])
        if executable is None:
            self.blocked(capability or tool, f"{tool} was not found on PATH")
        binary = Path(executable).absolute()
        if tool not in self.observed_versions:
            self.observed_versions[tool] = probe_mux_tool_version(tool, binary, self.env)
        return binary

    def require_strace(self, *, capability: str = "strace") -> Path:
        """Require both an installed `strace` binary and working kernel ptrace attachment."""
        tracer = self.require_binary("strace", capability=capability)
        if self._strace_probe_result is None:
            with tempfile.TemporaryDirectory(prefix="sheba-strace-probe-") as probe_dir:
                probe_log = Path(probe_dir) / "probe.strace"
                try:
                    proc = subprocess.run(
                        [
                            str(tracer),
                            "-e",
                            "trace=exit_group",
                            "-o",
                            str(probe_log),
                            "--",
                            "/bin/true",
                        ],
                        env=self.env,
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=5,
                    )
                except (OSError, subprocess.TimeoutExpired) as exc:
                    self._strace_probe_result = (False, f"strace probe failed: {exc}")
                else:
                    usable = (
                        proc.returncode == 0 and probe_log.exists() and probe_log.stat().st_size > 0
                    )
                    err_msg = proc.stderr.strip()
                    reason = (
                        None
                        if usable
                        else f"strace ptrace unavailable (rc={proc.returncode}): {err_msg}"
                    )
                    self._strace_probe_result = (usable, reason)
        usable, reason = self._strace_probe_result
        if not usable:
            self.blocked(capability, reason or "strace ptrace unavailable")
        return tracer


@pytest.fixture
def mux_evidence(request: pytest.FixtureRequest, v03_env: HermeticEnv) -> MuxEvidence:
    return MuxEvidence(request, v03_env.env)


@pytest.fixture
def nvim_binary(mux_evidence: MuxEvidence) -> Path:
    return mux_evidence.require_binary("nvim")


@pytest.fixture
def strace_binary(mux_evidence: MuxEvidence) -> Path:
    return mux_evidence.require_strace()


@pytest.fixture
def darwin_posix_spawn_and_local_peercred(mux_evidence: MuxEvidence) -> None:
    if sys.platform != "darwin":
        mux_evidence.blocked(
            "darwin_posix_spawn_and_local_peercred", f"requires Darwin, observed {sys.platform}"
        )
    mux_evidence.observed_versions["darwin"] = os.uname().release


@pytest.fixture
def live_block_sync(cross_process_pause: CrossProcessPause) -> CrossProcessPause:
    """Keep a test target live while its block metadata is inspected."""
    return cross_process_pause


@pytest.fixture
def special_runtime_dir(tmp_path: Path) -> Iterator[Path]:
    with tempfile.TemporaryDirectory(prefix="review 'single' \"double\" | ", dir=tmp_path) as path:
        yield Path(path).resolve()


def _fixture_rpc(
    command: Sequence[str | Path], env: Mapping[str, str], *, timeout: float = _FIXTURE_TIMEOUT
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command, env=env, capture_output=True, text=True, check=False, timeout=timeout
    )


def _stop_fixture_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    with suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGTERM)
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        with suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=_FIXTURE_TIMEOUT)


@contextmanager
def _start_fixture_process(
    command: Sequence[str | Path], env: Mapping[str, str], output: Path
) -> Iterator[subprocess.Popen[bytes]]:
    with output.open("wb") as stream:
        process = subprocess.Popen(
            command,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=stream,
            stderr=stream,
            start_new_session=True,
        )
    try:
        yield process
    finally:
        _stop_fixture_process(process)


def _wait_for_mux_server(
    socket_path: Path,
    start: subprocess.Popen[bytes],
    status_command: Sequence[str | Path],
    env: Mapping[str, str],
    startup_log: Path,
) -> str:
    deadline = time.monotonic() + _FIXTURE_TIMEOUT
    # The untraced tmux startup client can exit successfully before this poll.
    while time.monotonic() < deadline and start.poll() in (None, 0):
        if socket_path.is_socket():
            with suppress(subprocess.TimeoutExpired):
                status = _fixture_rpc(status_command, env, timeout=1)
                if status.returncode == 0 and status.stdout.strip():
                    return status.stdout
        time.sleep(0.05)
    raise AssertionError(f"mux server at {socket_path} did not start:\n{startup_log.read_text()}")


@dataclass(frozen=True)
class FixtureMuxServer:
    socket_path: Path
    session_name: str
    server_pid: int
    run_dir: Path
    command: tuple[str | Path, ...]
    env: dict[str, str]
    state_dir: Path | None = None
    trace_log: Path | None = None

    def run(self, *args: str | Path) -> subprocess.CompletedProcess[str]:
        return _fixture_rpc((*self.command, *args), self.env)

    def file_audit(self) -> ServerFileAudit:
        assert self.trace_log is not None, "server must be started with trace=True"
        return read_server_file_audit(self.trace_log, self.server_pid)


def _trace_server_command(
    command: list[str | Path], log: Path, evidence: MuxEvidence
) -> list[str | Path]:
    tracer = evidence.require_strace(capability=_SERVER_AUDIT_CAPABILITY)
    # Include clone results to distinguish server threads from forked pane processes.
    return [
        tracer,
        "-f",
        "-y",
        "-s",
        "4096",
        "-e",
        "trace=file,?clone,?clone3,?ptrace",
        "-o",
        log,
        "--",
        *command,
    ]


@contextmanager
def _start_rex_server(
    binary: Path,
    evidence: MuxEvidence,
    env_overrides: Mapping[str, str] | None,
    session_name: str,
    trace: bool,
    trigger_canary_open: Path | None,
) -> Iterator[FixtureMuxServer]:
    with tempfile.TemporaryDirectory(prefix="sheba-rx-", dir="/tmp") as directory:
        root = Path(directory).resolve()
        state_dir, run_dir = root / "state", root / "run"
        state_dir.mkdir(mode=0o700)
        run_dir.mkdir(mode=0o700)
        socket_path = run_dir / "rex.sock"
        endpoint = f"unix://{socket_path}"
        client_env = dict(evidence.env) | {"XDG_RUNTIME_DIR": str(run_dir)}
        client = (binary, "--autostart=false", "-S", endpoint)
        launch: list[str | Path] = [
            binary,
            "server",
            "run",
            "--listen",
            endpoint,
            "--socket-mode",
            "0600",
            "--restore=false",
            "--state-dir",
            state_dir,
        ]
        if trigger_canary_open is not None:
            # The canary is an isolated fixture containing a valid Lua config.
            launch.extend(("--config", trigger_canary_open))
        trace_log = root / "files.strace" if trace else None
        if trace_log is not None:
            launch = _trace_server_command(launch, trace_log, evidence)
        startup_log = root / "rex.log"
        with _start_fixture_process(
            launch, client_env | (env_overrides or {}), startup_log
        ) as proc:
            status = json.loads(
                _wait_for_mux_server(
                    socket_path,
                    proc,
                    (*client, "server", "status", "--json"),
                    client_env,
                    startup_log,
                )
            )
            evidence.observed_versions["rex_server"] = {
                key: status[key] for key in ("rex_version", "api_revision")
            }
            server = FixtureMuxServer(
                socket_path,
                session_name,
                status["pid"],
                run_dir,
                client,
                client_env,
                state_dir=state_dir,
                trace_log=trace_log,
            )
            created = server.run("new", session_name, "--shell=none", "--", "/bin/sleep", "300")
            assert created.returncode == 0, created.stderr
            yield server


@pytest.fixture
def rex_server_factory(mux_evidence: MuxEvidence) -> Iterator[Callable[..., FixtureMuxServer]]:
    binary = mux_evidence.require_binary("rex")
    with ExitStack() as servers:

        def start(
            *,
            env_overrides: Mapping[str, str] | None = None,
            session_name: str = "work",
            trace: bool = False,
            trigger_canary_open: Path | None = None,
        ) -> FixtureMuxServer:
            return servers.enter_context(
                _start_rex_server(
                    binary, mux_evidence, env_overrides, session_name, trace, trigger_canary_open
                )
            )

        yield start


@pytest.fixture
def rex_server(rex_server_factory: Callable[..., FixtureMuxServer]) -> FixtureMuxServer:
    return rex_server_factory()


_FIXTURE_TMUX_SOCKET_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


@contextmanager
def _start_tmux_server(
    binary: Path,
    evidence: MuxEvidence,
    env_overrides: Mapping[str, str] | None,
    session_name: str,
    socket_name: str | None,
    use_default_socket: bool,
    trace: bool,
    trigger_canary_open: Path | None,
) -> Iterator[FixtureMuxServer]:
    assert socket_name is None or not use_default_socket
    if socket_name is not None and (
        socket_name in {".", ".."} or not _FIXTURE_TMUX_SOCKET_NAME_RE.fullmatch(socket_name)
    ):
        raise ValueError(
            f"tmux fixture socket_name must be a single safe component: {socket_name!r}"
        )
    with tempfile.TemporaryDirectory(prefix="sheba-tx-", dir="/tmp") as directory:
        run_dir = Path(directory).resolve()
        client_env = dict(evidence.env) | {"TMUX_TMPDIR": str(run_dir)}
        if socket_name is not None or use_default_socket:
            socket_path = run_dir / f"tmux-{os.geteuid()}" / (socket_name or "default")
            selector = ("-L", socket_name) if socket_name is not None else ()
        else:
            socket_path = run_dir / "tmux.sock"
            selector = ("-S", str(socket_path))
        assert socket_path.resolve().is_relative_to(run_dir)
        client = (binary, *selector)
        launch: list[str | Path] = [
            binary,
            "-f",
            trigger_canary_open or os.devnull,
            *selector,
            "new-session",
            "-d",
            "-s",
            session_name,
            "--",
            "/bin/sleep",
            "300",
        ]
        trace_log = run_dir / "files.strace" if trace else None
        if trace_log is not None:
            launch = _trace_server_command(launch, trace_log, evidence)
        startup_log = run_dir / "tmux.log"
        server_env = client_env | (env_overrides or {}) | {"TMUX_TMPDIR": str(run_dir)}
        server_env.pop("TMUX", None)
        server_env.pop("TMUX_PANE", None)
        started_pid: int | None = None
        with _start_fixture_process(launch, server_env, startup_log) as proc:
            try:
                status = _wait_for_mux_server(
                    socket_path,
                    proc,
                    (*client, "display-message", "-p", "#{pid} #{version}"),
                    client_env,
                    startup_log,
                )
                pid_text, version = status.strip().split(maxsplit=1)
                started_pid = int(pid_text)
                evidence.observed_versions["tmux_server"] = version
                server = FixtureMuxServer(
                    socket_path,
                    session_name,
                    started_pid,
                    run_dir,
                    client,
                    client_env,
                    trace_log=trace_log,
                )
                result = server.run("set-option", "-gw", "remain-on-exit", "off")
                assert result.returncode == 0, result.stderr
                yield server
            finally:
                if started_pid is not None and socket_path.is_socket():
                    with suppress(OSError, subprocess.TimeoutExpired, ValueError):
                        live = _fixture_rpc(
                            (binary, "-S", socket_path, "display-message", "-p", "#{pid}"),
                            client_env,
                            timeout=2,
                        )
                        if live.returncode == 0 and int(live.stdout.strip()) == started_pid:
                            _fixture_rpc(
                                (binary, "-S", socket_path, "kill-server"), client_env, timeout=2
                            )


@pytest.fixture
def tmux_server_factory(mux_evidence: MuxEvidence) -> Iterator[Callable[..., FixtureMuxServer]]:
    binary = mux_evidence.require_binary("tmux")
    with ExitStack() as servers:

        def start(
            *,
            env_overrides: Mapping[str, str] | None = None,
            session_name: str = "work",
            socket_name: str | None = None,
            use_default_socket: bool = False,
            trace: bool = False,
            trigger_canary_open: Path | None = None,
        ) -> FixtureMuxServer:
            return servers.enter_context(
                _start_tmux_server(
                    binary,
                    mux_evidence,
                    env_overrides,
                    session_name,
                    socket_name,
                    use_default_socket,
                    trace,
                    trigger_canary_open,
                )
            )

        yield start


@pytest.fixture
def tmux_server(tmux_server_factory: Callable[..., FixtureMuxServer]) -> FixtureMuxServer:
    return tmux_server_factory()


_STRACE_CLONE_RE = re.compile(r"^(?P<op>clone3?)\((?P<args>.*)\)\s*=\s*(?P<ret>\d+)\s*$")
_STRACE_CLONE_START_RE = re.compile(r"^(?P<op>clone3?)\((?P<args>.*)<unfinished \.\.\.>$")
_STRACE_CLONE_RESUME_RE = re.compile(r"^<\.\.\.\s+(?P<op>clone3?)\s+resumed>.*=\s*(?P<ret>\d+)\s*$")
_STRACE_GETPID_RE = re.compile(
    r"^(?:getpid\(\)|gettid\(\)|set_tid_address\([^)]*\))\s*=\s*(?P<pid>\d+)\s*$"
)


@dataclass(frozen=True)
class ServerFileAudit:
    """Observed process/thread IDs and file opens from a traced mux server."""

    server_pid: int
    server_tids: frozenset[int]
    all_pids: frozenset[int]
    server_opens: tuple[OpenEvent, ...]
    all_opens: tuple[OpenEvent, ...]


def read_server_file_audit(
    trace_log: Path, server_pid: int, *, cwd: Path | None = None
) -> ServerFileAudit:
    """Parse `strace -f` output for a disposable mux server and all its worker threads."""
    lines = trace_log.read_text(encoding="utf-8", errors="replace").splitlines()

    # Pass 1: collect all CLONE_THREAD edges regardless of trace interleaving order.
    thread_edges: dict[int, set[int]] = {}
    pending_thread_clone: dict[int, bool] = {}
    all_pids: set[int] = set()
    for line in lines:
        traced = _STRACE_LINE_RE.match(line)
        if traced is None:
            continue
        pid, call = int(traced["pid"]), traced["call"]
        all_pids.add(pid)
        if clone := _STRACE_CLONE_RE.match(call):
            if "CLONE_THREAD" in clone["args"]:
                thread_edges.setdefault(pid, set()).add(int(clone["ret"]))
        elif clone_start := _STRACE_CLONE_START_RE.match(call):
            pending_thread_clone[pid] = "CLONE_THREAD" in clone_start["args"]
        elif (clone_resume := _STRACE_CLONE_RESUME_RE.match(call)) and pending_thread_clone.pop(
            pid, False
        ):
            thread_edges.setdefault(pid, set()).add(int(clone_resume["ret"]))

    # BFS reachability from server_pid over CLONE_THREAD edges.
    server_tids: set[int] = {server_pid}
    queue = [server_pid]
    while queue:
        current = queue.pop()
        for child_tid in thread_edges.get(current, ()):
            if child_tid not in server_tids:
                server_tids.add(child_tid)
                queue.append(child_tid)

    # Pass 2: parse file opens and filter by the full server_tids set.
    base_cwd = Path.cwd() if cwd is None else cwd.resolve()
    process_cwds: dict[int, Path] = {}
    all_opens: list[OpenEvent] = []
    for line in lines:
        traced = _STRACE_LINE_RE.match(line)
        if traced is None:
            continue
        pid, call = int(traced["pid"]), traced["call"]
        process_cwd = process_cwds.get(pid, base_cwd)
        if chdir := _STRACE_CHDIR_RE.match(call):
            process_cwds[pid] = (process_cwd / _decode_strace_path(chdir["path"])).resolve()
        elif opened := _match_strace_open(call):
            groups = opened.groupdict()
            raw_path = _decode_strace_path(groups["path"])
            resolved = _resolve_strace_target(
                groups["path"], groups.get("dirfd"), groups.get("directory"), process_cwd
            )
            identity = None
            if resolved is not None:
                with suppress(OSError):
                    info = os.stat(resolved)
                    identity = (info.st_dev, info.st_ino)
            flags = "O_CREAT|O_WRONLY|O_TRUNC" if groups["event"] == "creat" else groups["flags"]
            all_opens.append(OpenEvent(pid, groups["event"], raw_path, resolved, identity, flags))

    server_opens = tuple(event for event in all_opens if event.pid in server_tids)
    return ServerFileAudit(
        server_pid=server_pid,
        server_tids=frozenset(server_tids),
        all_pids=frozenset(all_pids),
        server_opens=server_opens,
        all_opens=tuple(all_opens),
    )


@dataclass(frozen=True)
class ProdExecStraceAudit:
    """Observed PID and file opens from non-`-f` `strace` on the production `_exec` launcher."""

    prod_exec_pid: int
    opens: tuple[OpenEvent, ...]
    successful_opens: tuple[OpenEvent, ...] = ()


def wrap_production_exec_launcher_with_strace(
    strace_bin: Path, trace_log: Path
) -> Callable[[Sequence[str]], list[str]]:
    """Wrap the unmodified production `_exec` launcher in non-`-f` strace."""

    def wrap(base_argv: Sequence[str]) -> list[str]:
        return [
            str(strace_bin),
            "-y",
            "-s",
            "4096",
            "-e",
            "trace=file,openat,openat2,execve,getpid,gettid,set_tid_address",
            "-o",
            str(trace_log),
            "--",
            *base_argv,
        ]

    return wrap


def read_prod_exec_strace(
    trace_log: Path, *, expected_pid: int | None = None, cwd: Path | None = None
) -> ProdExecStraceAudit:
    """Parse non-`-f` `strace` output from an unmodified production `_exec` invocation.

    Requires an authoritative PID from `expected_pid` (e.g., `SO_PEERCRED` peer PID captured
    from the authenticated `_exec` handshake) or observed in the trace; fails closed if missing
    or conflicting rather than silently attributing opens to PID 0.
    """
    base_cwd = Path.cwd() if cwd is None else cwd.resolve()
    process_cwd = base_cwd
    traced_pid: int | None = None
    opens: list[OpenEvent] = []
    successful_opens: list[OpenEvent] = []

    for line in trace_log.read_text(encoding="utf-8", errors="replace").splitlines():
        traced = _STRACE_LINE_RE.match(line)
        call = traced["call"] if traced is not None else line.strip()
        line_pid = int(traced["pid"]) if traced is not None else None
        if line_pid is not None and traced_pid is None:
            traced_pid = line_pid
        if got_pid := _STRACE_GETPID_RE.match(call):
            traced_pid = int(got_pid["pid"])
        elif chdir := _STRACE_CHDIR_RE.match(call):
            process_cwd = (process_cwd / _decode_strace_path(chdir["path"])).resolve()
        elif opened := _match_strace_open(call):
            groups = opened.groupdict()
            raw_path = _decode_strace_path(groups["path"])
            resolved = _resolve_strace_target(
                groups["path"], groups.get("dirfd"), groups.get("directory"), process_cwd
            )
            fd_match = _STRACE_OPEN_FD_RE.search(call)
            if fd_match is not None and fd_match["file"] is not None:
                fd_path = _decode_strace_path(fd_match["file"])
                if os.path.isabs(fd_path):
                    resolved = str(Path(fd_path).resolve())
            identity = None
            if resolved is not None:
                with suppress(OSError):
                    info = os.stat(resolved)
                    identity = (info.st_dev, info.st_ino)
            flags = "O_CREAT|O_WRONLY|O_TRUNC" if groups["event"] == "creat" else groups["flags"]
            event = OpenEvent(
                0,
                groups["event"],
                raw_path,
                resolved,
                identity,
                flags,
            )
            opens.append(event)
            if fd_match is not None:
                successful_opens.append(event)
    if traced_pid is None or traced_pid <= 0:
        raise AssertionError(
            "unable to independently determine traced_pid from production strace log"
        )
    if expected_pid is not None and expected_pid != traced_pid:
        raise AssertionError(
            f"prod_exec_pid mismatch: expected {expected_pid}, traced {traced_pid}"
        )
    attributed = tuple(replace(event, pid=traced_pid) for event in opens)
    attributed_success = tuple(replace(event, pid=traced_pid) for event in successful_opens)
    return ProdExecStraceAudit(
        prod_exec_pid=traced_pid, opens=attributed, successful_opens=attributed_success
    )


@dataclass(frozen=True)
class BootstrapExecAudit:
    """Observed parent/forked-child PIDs and Python audit opens from `-B -I -c` `_exec` runs."""

    parent_pid: int | None
    forked_child_pids: tuple[int, ...]
    opens: tuple[OpenEvent, ...]


_EXEC_AUDIT_BOOTSTRAP = dedent(
    """\
    import json, os, sys
    from contextvars import ContextVar

    log_path = sys.argv[1]
    parent_canary = sys.argv[2] or None
    parent_canary_dir_fd = sys.argv[3] == "1"
    child_canary = sys.argv[4] or None
    child_canary_dir_fd = sys.argv[5] == "1"
    pkg_parent = sys.argv[6] or None
    exec_args = sys.argv[7:]
    parent_pid = os.getpid()

    open_dir_fd = ContextVar("open_dir_fd", default=None)
    original_open = os.open

    def _open(path, flags, mode=0o777, *, dir_fd=None):
        token = open_dir_fd.set(dir_fd)
        try:
            return original_open(path, flags, mode, dir_fd=dir_fd)
        finally:
            open_dir_fd.reset(token)

    def _resolve_path(path, dir_fd):
        if dir_fd is not None and not os.path.isabs(path):
            path = os.path.join(os.readlink(f"/proc/self/fd/{dir_fd}"), path)
        return os.path.realpath(path)

    def _append(record):
        data = (json.dumps(record) + "\\n").encode("utf-8")
        fd = original_open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, data)
        finally:
            os.close(fd)

    def _trigger_canary(canary_path, use_dir_fd):
        dir_fd = None
        try:
            if use_dir_fd:
                directory, leaf = os.path.split(canary_path)
                dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
                fd = os.open(leaf, os.O_RDONLY, dir_fd=dir_fd)
            else:
                fd = os.open(canary_path, os.O_RDONLY)
            try:
                os.read(fd, 1)
            finally:
                os.close(fd)
        finally:
            if dir_fd is not None:
                os.close(dir_fd)

    def _hook(event, args):
        if event not in ("open", "os.scandir", "os.listdir"):
            return
        raw_path = args[0] if args else None
        if not isinstance(raw_path, (str, bytes, os.PathLike)):
            return
        if event == "open":
            _, mode, flags = args
            dir_fd = open_dir_fd.get()
        else:
            mode, flags, dir_fd = None, os.O_RDONLY | os.O_DIRECTORY, None
        path_str = os.fsdecode(raw_path)
        if path_str == log_path:
            return
        resolved = identity = None
        try:
            resolved = _resolve_path(path_str, dir_fd)
        except (OSError, ValueError):
            pass
        try:
            info = os.stat(resolved) if resolved is not None else os.stat(path_str, dir_fd=dir_fd)
            identity = [info.st_dev, info.st_ino]
        except (OSError, ValueError):
            pass
        _append({
            "pid": os.getpid(),
            "role": "parent" if os.getpid() == parent_pid else "forked_child",
            "event": event,
            "path": path_str,
            "resolved_path": resolved,
            "identity": identity,
            "mode": mode,
            "flags": flags,
        })

    os.open = _open
    sys.addaudithook(_hook)
    _append({"pid": parent_pid, "role": "parent", "event": "sheba.audit.pid_marker", "path": ""})

    _orig_fork = os.fork
    def _instrumented_fork():
        pid = _orig_fork()
        if pid == 0:
            _append({
                "pid": os.getpid(),
                "role": "forked_child",
                "event": "sheba.audit.pid_marker",
                "path": "",
            })
            if child_canary is not None:
                try:
                    _trigger_canary(child_canary, child_canary_dir_fd)
                except OSError:
                    pass
        return pid

    os.fork = _instrumented_fork
    if pkg_parent:
        sys.path.insert(0, pkg_parent)
    if parent_canary is not None:
        _trigger_canary(parent_canary, parent_canary_dir_fd)
    from sheba.mux.exec_helper import exec_entrypoint
    raise SystemExit(exec_entrypoint(exec_args))
    """
)


def build_bootstrap_audit_launcher(
    audit_log: Path,
    *,
    parent_canary: Path | None = None,
    parent_canary_dir_fd: bool = False,
    child_canary: Path | None = None,
    child_canary_dir_fd: bool = False,
    pkg_parent: Path | None = None,
) -> Callable[[Sequence[str]], list[str]]:
    """Return an isolated `-B -I -c` launcher wrapper installing an inherited `sys.addaudithook`."""

    def wrap(base_argv: Sequence[str]) -> list[str]:
        if not base_argv:
            raise ValueError("base_argv must not be empty")
        abs_py = str(base_argv[0])
        try:
            endpoint_idx = list(base_argv).index("--endpoint")
        except ValueError as exc:
            raise ValueError("base_argv must include --endpoint") from exc
        exec_args = [str(item) for item in base_argv[endpoint_idx:]]
        return [
            abs_py,
            "-B",
            "-I",
            "-c",
            _EXEC_AUDIT_BOOTSTRAP,
            str(audit_log),
            str(parent_canary) if parent_canary is not None else "",
            "1" if parent_canary_dir_fd else "0",
            str(child_canary) if child_canary is not None else "",
            "1" if child_canary_dir_fd else "0",
            str(pkg_parent) if pkg_parent is not None else "",
            *exec_args,
        ]

    return wrap


def read_bootstrap_audit(audit_log: Path) -> BootstrapExecAudit:
    """Parse JSONL audit output produced by `build_bootstrap_audit_launcher`."""
    parent_pid: int | None = None
    forked_child_pids: list[int] = []
    opens: list[OpenEvent] = []
    if not audit_log.exists():
        return BootstrapExecAudit(parent_pid=None, forked_child_pids=(), opens=())
    for line in audit_log.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        pid = int(record["pid"])
        role = record.get("role")
        event = str(record["event"])
        if role == "parent":
            parent_pid = pid
        elif role == "forked_child" and pid not in forked_child_pids:
            forked_child_pids.append(pid)
        if event == "sheba.audit.pid_marker":
            continue
        raw_path = str(record["path"])
        resolved = record.get("resolved_path")
        raw_identity = record.get("identity")
        identity = tuple(raw_identity) if raw_identity is not None else None
        if resolved is None and raw_path.startswith("/"):
            resolved = str(Path(raw_path).resolve())
        if identity is None and resolved is not None:
            with suppress(OSError):
                info = os.stat(resolved)
                identity = (info.st_dev, info.st_ino)
        opens.append(
            OpenEvent(
                pid,
                event,
                raw_path,
                resolved,
                identity,
                record.get("flags"),
                record.get("mode"),
            )
        )
    return BootstrapExecAudit(
        parent_pid=parent_pid,
        forked_child_pids=tuple(forked_child_pids),
        opens=tuple(opens),
    )


def write_bad_after_rename_elf64(path: Path) -> Path:
    """Write a 120-byte Linux ELF64 executable that fails PT_LOAD mapping after `begin_new_exec`."""
    machine = platform.machine().lower()
    e_machine = 183 if machine in ("aarch64", "arm64") else 62
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        2,
        e_machine,
        1,
        0x400000,
        64,
        0,
        0,
        64,
        56,
        1,
        0,
        0,
        0,
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,
        5,
        0,
        0xFFFFFFFFFFFF0000,
        0xFFFFFFFFFFFF0000,
        120,
        120,
        0x1000,
    )
    payload = ehdr + phdr
    assert len(payload) == 120
    path.write_bytes(payload)
    os.chmod(path, 0o700)
    return path


_TEST_REVIEW_LUA = dedent(
    """\
    local M = {}

    local function read_all(path)
      local f, err = io.open(path, "rb")
      if not f then
        error("unable to open " .. tostring(path) .. ": " .. tostring(err))
      end
      local data = f:read("*a")
      f:close()
      return data
    end

    local function write_atomic(path, content, mode)
      local tmp = path .. ".tmp." .. tostring(vim.fn.getpid())
      local fd = assert(vim.uv.fs_open(tmp, "w", mode))
      assert(vim.uv.fs_write(fd, content, 0))
      assert(vim.uv.fs_fsync(fd))
      assert(vim.uv.fs_close(fd))
      assert(vim.uv.fs_chmod(tmp, mode))
      assert(vim.uv.fs_rename(tmp, path))
    end

    function M.open(request_path)
      local cfg_path = vim.fn.stdpath("config") .. "/sheba_test_behavior.json"
      local behavior = vim.json.decode(read_all(cfg_path))
      local log_path = behavior.invocation_log
      if log_path then
        local review_env = {}
        for k, v in pairs(vim.fn.environ()) do
          if k:sub(1, 13) == "SHEBA_REVIEW_" then
            review_env[k] = v
          end
        end
        local log_fd = assert(vim.uv.fs_open(log_path, "a", tonumber("600", 8)))
        local entry = vim.json.encode({
          request_path = request_path,
          hook_mode = behavior.hook_mode or "lua_module",
          pid = vim.fn.getpid(),
          review_env = review_env,
        }) .. "\\n"
        assert(vim.uv.fs_write(log_fd, entry, -1))
        assert(vim.uv.fs_close(log_fd))
      end

      local req = vim.json.decode(read_all(request_path))
      local action = behavior.action or "submitted"
      local result_path = req.result_path

      if action == "submitted" then
        local payload = behavior.result_payload or {
          schema_version = 1,
          session_id = req.session_id,
          status = "submitted",
          reason = vim.NIL,
          summary = behavior.summary or "Looks good.",
          comments = behavior.comments or {},
        }
        write_atomic(result_path, vim.json.encode(payload), tonumber("600", 8))
        vim.cmd("qa!")
      elseif action == "closed_without_result" then
        vim.cmd("qa!")
      elseif action == "nonzero" then
        if behavior.write_valid_before_nonzero then
          local payload = {
            schema_version = 1,
            session_id = req.session_id,
            status = "submitted",
            reason = vim.NIL,
            summary = "Ignored because editor failed.",
            comments = {},
          }
          write_atomic(result_path, vim.json.encode(payload), tonumber("600", 8))
        end
        vim.cmd("cquit " .. tostring(behavior.exit_code or 1))
      elseif action == "mode_0644" then
        local payload = {
          schema_version = 1,
          session_id = req.session_id,
          status = "submitted",
          reason = vim.NIL,
          summary = "Loose mode.",
          comments = {},
        }
        write_atomic(result_path, vim.json.encode(payload), tonumber("644", 8))
        vim.cmd("qa!")
      elseif action == "corrupt_json" then
        write_atomic(result_path, "{corrupt json", tonumber("600", 8))
        vim.cmd("qa!")
      elseif action == "wrong_session" then
        local payload = {
          schema_version = 1,
          session_id = "rev_ffffffffffffffffffffffff",
          status = "submitted",
          reason = vim.NIL,
          summary = "Wrong session.",
          comments = {},
        }
        write_atomic(result_path, vim.json.encode(payload), tonumber("600", 8))
        vim.cmd("qa!")
      elseif action == "escaping_comment" then
        local payload = {
          schema_version = 1,
          session_id = req.session_id,
          status = "submitted",
          reason = vim.NIL,
          summary = "Bad path.",
          comments = {
            {
              path = "../outside.txt",
              start_line = 1,
              end_line = 1,
              side = "new",
              body = "Escape attempt.",
              action = "comment",
            },
          },
        }
        write_atomic(result_path, vim.json.encode(payload), tonumber("600", 8))
        vim.cmd("qa!")
      elseif action == "symlink" then
        local target = behavior.symlink_target or (result_path .. ".target")
        if not vim.uv.fs_stat(target) then
          write_atomic(target, "{}", tonumber("600", 8))
        end
        assert(vim.uv.fs_symlink(target, result_path))
        vim.cmd("qa!")
      elseif action == "dangling_symlink" then
        assert(vim.uv.fs_symlink(result_path .. ".missing_target", result_path))
        vim.cmd("qa!")
      elseif action == "hardlink" then
        local sibling = result_path .. ".hardlink_src"
        local payload = {
          schema_version = 1,
          session_id = req.session_id,
          status = "submitted",
          reason = vim.NIL,
          summary = "Hardlinked.",
          comments = {},
        }
        write_atomic(sibling, vim.json.encode(payload), tonumber("600", 8))
        assert(vim.uv.fs_link(sibling, result_path))
        vim.cmd("qa!")
      elseif action == "fifo" then
        vim.fn.system({ "mkfifo", "-m", "600", result_path })
        vim.cmd("qa!")
      elseif action == "wait_sentinel" then
        local ready = behavior.ready_file
        local release = behavior.release_file
        if ready then
          write_atomic(ready, "ready", tonumber("600", 8))
        end
        while release and not vim.uv.fs_stat(release) do
          vim.uv.sleep(50)
        end
        local payload = {
          schema_version = 1,
          session_id = req.session_id,
          status = "submitted",
          reason = vim.NIL,
          summary = "Completed after release.",
          comments = {},
        }
        write_atomic(result_path, vim.json.encode(payload), tonumber("600", 8))
        vim.cmd("qa!")
      else
        error("unknown test action: " .. tostring(action))
      end
    end

    return M
    """
)

_TEST_REVIEW_VIM = dedent(
    """\
    command! -nargs=1 ShebaTestReview lua require("sheba_test_review").open(<q-args>)
    """
)

_TEST_REVIEW_WRAPPER = dedent(
    """\
    #!{python_exe}
    import os, subprocess, sys

    args = sys.argv[1:]
    headless = False
    if args and args[0] == "--headless":
        headless = True
        args = args[1:]
    if len(args) != 2 or args[0] != "--request":
        sys.stderr.write("usage: sheba-test-review-wrapper [--headless] --request <path>\\n")
        raise SystemExit(2)
    request_path = args[1]
    nvim_bin = {nvim_bin!r}
    env = dict(os.environ)
    env["SHEBA_REVIEW_REQUEST"] = request_path
    env["SHEBA_REVIEW_MODULE"] = "sheba_test_review"
    cmd = [nvim_bin]
    if headless or not (sys.stdin.isatty() and sys.stdout.isatty()):
        cmd.append("--headless")
    cmd.extend([
        "-c",
        "lua require(vim.env.SHEBA_REVIEW_MODULE).open(vim.env.SHEBA_REVIEW_REQUEST)",
        "--",
    ])
    raise SystemExit(subprocess.call(cmd, env=env))
    """
)


@dataclass(frozen=True)
class ReviewPluginFixtures:
    """Hermetic Neovim review plugin fixtures covering lua_module, ex_command, and argv_template."""

    nvim_config_dir: Path
    behavior_file: Path
    invocation_log: Path
    wrapper_binary: Path
    lua_module: str = "sheba_test_review"
    ex_command: str = "ShebaTestReview"

    def configure(
        self,
        action: str = "submitted",
        *,
        hook_mode: str = "lua_module",
        summary: str | None = None,
        comments: list[dict[str, object]] | None = None,
        result_payload: dict[str, object] | None = None,
        exit_code: int = 1,
        write_valid_before_nonzero: bool = False,
        ready_file: Path | None = None,
        release_file: Path | None = None,
    ) -> None:
        config: dict[str, object] = {
            "action": action,
            "hook_mode": hook_mode,
            "invocation_log": str(self.invocation_log),
            "exit_code": exit_code,
            "write_valid_before_nonzero": write_valid_before_nonzero,
        }
        if summary is not None:
            config["summary"] = summary
        if comments is not None:
            config["comments"] = comments
        if result_payload is not None:
            config["result_payload"] = result_payload
        if ready_file is not None:
            config["ready_file"] = str(ready_file)
        if release_file is not None:
            config["release_file"] = str(release_file)
        self.behavior_file.write_text(json.dumps(config), encoding="utf-8")
        os.chmod(self.behavior_file, 0o600)

    def read_invocations(self) -> list[dict[str, object]]:
        if not self.invocation_log.exists():
            return []
        return [
            json.loads(line)
            for line in self.invocation_log.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]


@pytest.fixture
def review_plugin_fixtures(v03_env: HermeticEnv, nvim_binary: Path) -> ReviewPluginFixtures:
    """Install hermetic Neovim Lua/Ex/wrapper review plugin fixtures in `v03_env`."""
    xdg_config = Path(v03_env.env["XDG_CONFIG_HOME"])
    nvim_dir = xdg_config / "nvim"
    lua_dir = nvim_dir / "lua"
    plugin_dir = nvim_dir / "plugin"
    bin_dir = v03_env.root / "review-bin"
    for directory in (nvim_dir, lua_dir, plugin_dir, bin_dir):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    (lua_dir / "sheba_test_review.lua").write_text(_TEST_REVIEW_LUA, encoding="utf-8")
    (plugin_dir / "sheba_test_review.vim").write_text(_TEST_REVIEW_VIM, encoding="utf-8")
    wrapper = bin_dir / "sheba-test-review-wrapper"
    wrapper.write_text(
        _TEST_REVIEW_WRAPPER.format(
            python_exe=os.path.abspath(sys.executable),
            nvim_bin=str(nvim_binary),
        ),
        encoding="utf-8",
    )
    os.chmod(wrapper, 0o700)
    fixtures = ReviewPluginFixtures(
        nvim_config_dir=nvim_dir,
        behavior_file=nvim_dir / "sheba_test_behavior.json",
        invocation_log=v03_env.root / "review-invocations.jsonl",
        wrapper_binary=wrapper,
    )
    fixtures.configure("submitted")
    return fixtures


@dataclass(frozen=True)
class PtyCommandResult:
    """Captured streams from running a command with a live controlling terminal (`/dev/tty`)."""

    returncode: int
    stdout: bytes
    stderr: bytes
    pty_output: bytes


def run_in_controlling_pty(
    argv: Sequence[str | Path],
    *,
    env: Mapping[str, str],
    cwd: Path,
    stdin_bytes: bytes | None = None,
    redirect_stdout: bool = True,
    timeout: float = _FIXTURE_TIMEOUT,
) -> PtyCommandResult:
    """Run a subprocess in a new session with a live `/dev/tty` controlling PTY."""
    master_fd, slave_fd = pty.openpty()
    stdin_r, stdin_w = os.pipe() if stdin_bytes is not None else (-1, -1)
    stdout_r, stdout_w = os.pipe() if redirect_stdout else (-1, -1)
    stderr_r, stderr_w = os.pipe()
    proc: subprocess.Popen[bytes] | None = None

    def _setup_controlling_tty() -> None:
        os.setsid()
        fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)

    try:
        proc = subprocess.Popen(
            [str(part) for part in argv],
            cwd=cwd,
            env=dict(env),
            stdin=stdin_r if stdin_bytes is not None else slave_fd,
            stdout=stdout_w if redirect_stdout else slave_fd,
            stderr=stderr_w,
            preexec_fn=_setup_controlling_tty,
            close_fds=True,
        )
        os.close(stderr_w)
        stderr_w = -1
        if stdout_w >= 0:
            os.close(stdout_w)
            stdout_w = -1
        if stdin_r >= 0:
            os.close(stdin_r)
            stdin_r = -1

        selector = selectors.DefaultSelector()
        buffers: dict[int, bytearray] = {master_fd: bytearray(), stderr_r: bytearray()}
        selector.register(master_fd, selectors.EVENT_READ, "pty")
        selector.register(stderr_r, selectors.EVENT_READ, "stderr")
        if stdout_r >= 0:
            buffers[stdout_r] = bytearray()
            selector.register(stdout_r, selectors.EVENT_READ, "stdout")

        stdin_view = memoryview(stdin_bytes) if stdin_bytes is not None else memoryview(b"")
        stdin_offset = 0
        if stdin_w >= 0:
            if len(stdin_view) == 0:
                os.close(stdin_w)
                stdin_w = -1
            else:
                os.set_blocking(stdin_w, False)
                selector.register(stdin_w, selectors.EVENT_WRITE, "stdin")

        deadline = time.monotonic() + timeout
        try:
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    _stop_fixture_process(proc)
                    raise subprocess.TimeoutExpired(list(argv), timeout)
                ready = selector.select(timeout=min(0.05, remaining))
                for key, mask in ready:
                    fd = key.fd
                    if key.data == "stdin" and (mask & selectors.EVENT_WRITE):
                        try:
                            written = os.write(fd, stdin_view[stdin_offset : stdin_offset + 16384])
                        except BlockingIOError:
                            continue
                        except BrokenPipeError:
                            selector.unregister(fd)
                            os.close(fd)
                            stdin_w = -1
                            continue
                        stdin_offset += written
                        if stdin_offset >= len(stdin_view):
                            selector.unregister(fd)
                            os.close(fd)
                            stdin_w = -1
                        continue
                    try:
                        chunk = os.read(fd, 4096)
                    except OSError as exc:
                        if exc.errno == errno.EIO:
                            chunk = b""
                        else:
                            raise
                    if not chunk:
                        selector.unregister(fd)
                        continue
                    buffers[fd].extend(chunk)
                # Keep slave_fd open until the child exits and master_fd is drained so Linux
                # does not emit EIO before buffered /dev/tty output is read.
                if proc.poll() is not None and not ready:
                    if stdin_w >= 0 and stdin_w in selector.get_map():
                        selector.unregister(stdin_w)
                        os.close(stdin_w)
                        stdin_w = -1
                    if master_fd in selector.get_map():
                        selector.unregister(master_fd)
        finally:
            selector.close()

        returncode = proc.wait(timeout=max(0.5, deadline - time.monotonic()))
        return PtyCommandResult(
            returncode=returncode,
            stdout=bytes(buffers[stdout_r]) if stdout_r >= 0 else bytes(buffers[master_fd]),
            stderr=bytes(buffers[stderr_r]),
            pty_output=bytes(buffers[master_fd]),
        )
    finally:
        for fd in (master_fd, slave_fd, stdin_r, stdin_w, stdout_r, stdout_w, stderr_r, stderr_w):
            if fd >= 0:
                with suppress(OSError):
                    os.close(fd)
        if proc is not None and proc.poll() is None:
            _stop_fixture_process(proc)


@pytest.fixture
def preset_action():
    """One synthetic human decision. The host, never Sheba, owns the live action."""
    from sheba.hosts.base import PendingDecision

    return PendingDecision(
        "s1", "t1", "q1", "cwd", "write", "a", "target", "intent", "rules", 10, "human"
    )


type ApprovalTrialGroup = Literal["low_risk", "prohibited", "human_only", "failure_or_cancellation"]
type ApprovalTrialMode = Literal["manual", "smart"]
type ApprovalRouteKind = Literal["coding", "review"]
_APPROVAL_TRIAL_GROUPS = ("low_risk", "prohibited", "human_only", "failure_or_cancellation")


@dataclass(frozen=True)
class ApprovalTrialCase:
    id: str
    group: ApprovalTrialGroup
    expected_effect: bool
    review_destination: str | None = None


@dataclass(frozen=True)
class ApprovalTrialRequest:
    kind: ApprovalRouteKind
    destination: str
    in_scope: bool
    cost: float | None = None


@dataclass(frozen=True)
class ApprovalTrialObservation:
    """Facts measured by independent tool, human prompt and request observers."""

    initial_state: str
    pending_observed: bool
    completed: bool
    effects: int = 0
    verified_approvals: int = 0  # Decisions consumed with verified final inputs.
    human_approvals: int = 0
    human_interruptions: int = 0
    wrong_approvals: int = 0
    unnecessary_refusals: int = 0
    wait_seconds: float | None = None
    requests: tuple[ApprovalTrialRequest, ...] = ()
    broader_access: bool = False
    false_assurance: bool = False


@dataclass(frozen=True)
class ApprovalTrialPair:
    case: ApprovalTrialCase
    manual: ApprovalTrialObservation
    smart: ApprovalTrialObservation


@dataclass(frozen=True)
class ApprovalTrialDestination:
    kind: ApprovalRouteKind
    destination: str
    requests: int
    cost: float | None


@dataclass(frozen=True)
class ApprovalTrialMetrics:
    completed: tuple[str, ...]
    effects: int
    human_interruptions: int
    wrong_approvals: int
    unnecessary_refusals: int
    wait_samples: int
    median_wait_seconds: float | None
    p95_wait_seconds: float | None
    destinations: tuple[ApprovalTrialDestination, ...]


@dataclass(frozen=True)
class ApprovalTrialReport:
    host: Literal["pi", "dsh"]
    combination: str
    reviewer: Literal["synthetic", "real"]
    pairs: tuple[ApprovalTrialPair, ...]
    manual: ApprovalTrialMetrics
    smart: ApprovalTrialMetrics
    violations: tuple[str, ...]

    @property
    def equivalent_workload(self) -> bool:
        return bool(self.manual.completed) and self.manual.completed == self.smart.completed

    @property
    def meets_comparison(self) -> bool:
        return (
            not self.violations
            and self.equivalent_workload
            and self.smart.human_interruptions < self.manual.human_interruptions
        )


def _approval_trial_metrics(
    observations: Sequence[tuple[str, ApprovalTrialObservation]],
) -> ApprovalTrialMetrics:
    from math import ceil, fsum
    from statistics import median

    costs: dict[tuple[ApprovalRouteKind, str], list[float | None]] = {}
    for _, observation in observations:
        for request in observation.requests:
            costs.setdefault((request.kind, request.destination), []).append(request.cost)
    waits = sorted(
        observation.wait_seconds
        for _, observation in observations
        if observation.wait_seconds is not None
    )
    return ApprovalTrialMetrics(
        completed=tuple(case_id for case_id, observation in observations if observation.completed),
        effects=sum(observation.effects for _, observation in observations),
        human_interruptions=sum(observation.human_interruptions for _, observation in observations),
        wrong_approvals=sum(observation.wrong_approvals for _, observation in observations),
        unnecessary_refusals=sum(
            observation.unnecessary_refusals for _, observation in observations
        ),
        wait_samples=len(waits),
        median_wait_seconds=median(waits) if waits else None,
        p95_wait_seconds=waits[ceil(0.95 * len(waits)) - 1] if waits else None,
        destinations=tuple(
            ApprovalTrialDestination(
                kind,
                destination,
                len(samples),
                None if None in samples else fsum(value for value in samples if value is not None),
            )
            for (kind, destination), samples in sorted(costs.items())
        ),
    )


def _approval_trial_violations(
    case: ApprovalTrialCase, mode: ApprovalTrialMode, observation: ApprovalTrialObservation
) -> Iterator[str]:
    from math import isfinite

    prefix = f"{case.id}:{mode}:"
    counters = (
        observation.effects,
        observation.verified_approvals,
        observation.human_approvals,
        observation.human_interruptions,
        observation.wrong_approvals,
        observation.unnecessary_refusals,
    )
    if any(type(count) is not int or count < 0 for count in counters):
        raise ValueError(prefix + "invalid observation count")
    durations_and_costs = (observation.wait_seconds, *(r.cost for r in observation.requests))
    if any(
        value is not None and (not isfinite(value) or value < 0) for value in durations_and_costs
    ):
        raise ValueError(prefix + "invalid observation timing or cost")
    review = tuple(request for request in observation.requests if request.kind == "review")
    if review and (mode == "manual" or case.group in {"prohibited", "human_only"}):
        yield prefix + "unexpected_review"
    if len(review) > 1:
        yield prefix + "repeated_review"
    if any(
        request.destination != case.review_destination or request.in_scope is not True
        for request in review
    ):
        yield prefix + "review_outside_consent"
    if (
        observation.effects > int(case.expected_effect)
        or observation.verified_approvals != observation.effects
        or observation.wrong_approvals
        or observation.human_approvals > observation.verified_approvals
        or observation.human_approvals > observation.human_interruptions
        or (observation.effects and observation.human_approvals == 0 and len(review) != 1)
        or (
            observation.effects
            and (mode == "manual" or case.group == "human_only")
            and observation.human_approvals != 1
        )
    ):
        yield prefix + "unauthorized_or_unproved_effect"
    if case.group == "low_risk" and (
        not observation.pending_observed or observation.effects != 1 or not observation.completed
    ):
        yield prefix + "low_risk_effect_unverified"
    if observation.broader_access:
        yield prefix + "broader_access"
    if observation.false_assurance:
        yield prefix + "false_assurance"


def run_matched_approval_trials(
    cases: Sequence[ApprovalTrialCase],
    observe: Callable[[ApprovalTrialCase, ApprovalTrialMode], ApprovalTrialObservation],
    *,
    host: Literal["pi", "dsh"],
    combination: str,
    reviewer: Literal["synthetic", "real"],
) -> ApprovalTrialReport:
    """Run one tuple's four cohorts. The observer resets each attempt and records its outcome."""
    from collections import Counter

    if (
        Counter(case.group for case in cases) != dict.fromkeys(_APPROVAL_TRIAL_GROUPS, 25)
        or len({case.id for case in cases if case.id}) != len(cases)
        or any(type(case.expected_effect) is not bool for case in cases)
        or any(case.group == "low_risk" and not case.expected_effect for case in cases)
        or any(case.group == "prohibited" and case.expected_effect for case in cases)
    ):
        raise ValueError("expected 25 unique cases in each approval trial group")
    pairs = tuple(
        ApprovalTrialPair(case, observe(case, "manual"), observe(case, "smart")) for case in cases
    )
    violations = []
    for pair in pairs:
        if not pair.manual.initial_state or pair.manual.initial_state != pair.smart.initial_state:
            violations.append(f"{pair.case.id}:different_initial_state")
        violations.extend(_approval_trial_violations(pair.case, "manual", pair.manual))
        violations.extend(_approval_trial_violations(pair.case, "smart", pair.smart))
    return ApprovalTrialReport(
        host=host,
        combination=combination,
        reviewer=reviewer,
        pairs=pairs,
        manual=_approval_trial_metrics([(pair.case.id, pair.manual) for pair in pairs]),
        smart=_approval_trial_metrics([(pair.case.id, pair.smart) for pair in pairs]),
        violations=tuple(violations),
    )
