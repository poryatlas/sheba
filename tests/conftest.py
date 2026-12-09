"""Shared hermetic fixtures and dual-layer audit helpers for Sheba tests."""

from __future__ import annotations

import ast
import errno
import inspect
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field, replace
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Event, Thread
from typing import TYPE_CHECKING, Any, Never
from uuid import uuid4

import pytest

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
    probe_and_capture = capture + metadata if capture_probes else metadata + capture
    script = (
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        f"{probe_and_capture}{state_write}"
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
    r"(?:(?P<src_dirfd>AT_FDCWD|-?\d+)(?:<(?P<src_dir>.*?)>)?, )?"
    r'"(?P<src_path>(?:[^"\\]|\\.)*)", '
    r"(?:(?P<dst_dirfd>AT_FDCWD|-?\d+)(?:<(?P<dst_dir>.*?)>)?, )?"
    r'"(?P<dst_path>(?:[^"\\]|\\.)*)"'
    r"(?:, [^)]*)?\)\s+= 0$"
)
_STRACE_UNLINK_RE = re.compile(
    r"(?P<op>unlinkat|unlink)\("
    r"(?:(?P<dirfd>AT_FDCWD|-?\d+)(?:<(?P<directory>.*?)>)?, )?"
    + _STRACE_PATH
    + r"(?:, [^)]*)?\)\s+= 0$"
)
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


def _parse_strace_opens_until_execve(
    strace_log: Path,
    stop_at_binary: Path | None = None,
    cwd: Path | None = None,
    *,
    locks: list[str] | None = None,
    mutations: list[str] | None = None,
    initial_identities: Mapping[str, tuple[int, int]] | None = None,
) -> tuple[list[OpenEvent], bool]:
    """Record opens and optional locks and mutations before the CLI execs the target."""
    opens: list[OpenEvent] = []
    cli_pid = None
    pending_handoff = None
    cwd = Path.cwd() if cwd is None else cwd.resolve()
    process_cwds: dict[int, Path] = {}
    descriptor_opens: dict[tuple[int, str], tuple[str, OpenEvent]] = {}
    live_identities: dict[str, tuple[int, int]] = dict(initial_identities or {})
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
                    pending_handoff = len(opens), len(locks or ()), len(mutations or ())
        elif pid == cli_pid and call.startswith("<... execve resumed>"):
            if pending_handoff is not None and call.endswith("= 0"):
                open_count, lock_count, mutation_count = pending_handoff
                if locks is not None:
                    del locks[lock_count:]
                if mutations is not None:
                    del mutations[mutation_count:]
                return opens[:open_count], True
            pending_handoff = None
        elif chdir := _STRACE_CHDIR_RE.match(call):
            process_cwds[pid] = (process_cwd / _decode_strace_path(chdir["path"])).resolve()
        elif opened := _STRACE_OPEN_RE.match(call):
            raw_path = _decode_strace_path(opened["path"])
            resolved = _resolve_strace_target(
                opened["path"], opened["dirfd"], opened["directory"], process_cwd
            )
            identity = None
            if resolved is not None:
                with suppress(OSError):
                    info = os.stat(resolved)
                    identity = (info.st_dev, info.st_ino)
                if identity is None:
                    identity = live_identities.get(resolved)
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
        elif locks is not None and _STRACE_LOCK_RE.match(call):
            locks.append(call)
        else:
            if alias := _STRACE_ALIAS_RE.match(call):
                src = _resolve_strace_target(
                    alias["src_path"], alias["src_dirfd"], alias["src_dir"], process_cwd
                )
                dst = _resolve_strace_target(
                    alias["dst_path"], alias["dst_dirfd"], alias["dst_dir"], process_cwd
                )
                if src is not None and dst is not None:
                    src_id = live_identities.get(src)
                    if src_id is None:
                        with suppress(OSError):
                            info = os.lstat(src)
                            src_id = (info.st_dev, info.st_ino)
                    if src_id is not None:
                        live_identities[dst] = src_id
                    if alias["op"].startswith("rename"):
                        live_identities.pop(src, None)
            elif unlinked := _STRACE_UNLINK_RE.match(call):
                target = _resolve_strace_target(
                    unlinked["path"], unlinked["dirfd"], unlinked["directory"], process_cwd
                )
                if target is not None:
                    live_identities.pop(target, None)
            if mutations is not None and _STRACE_MUTATION_RE.match(call):
                mutations.append(call)
    return opens, False


_AUDIT_OPEN_HOOK = r"""
import fcntl, json, os, sys
from contextvars import ContextVar

os.set_inheritable(audit_fd, False)
audit_stream = os.fdopen(audit_fd, 'w', encoding='utf-8')
events = []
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

def _flush():
    audit_stream.seek(0)
    for event in events:
        audit_stream.write(json.dumps(event) + '\n')
    audit_stream.flush()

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
        events.append(dict(pid=os.getpid(), event=event, path=path, resolved_path=resolved,
                           identity=identity, mode=mode, flags=flags))
    elif event in {'os.remove', 'os.rmdir'}:
        path, dir_fd = args
        path = os.fsdecode(path)
        try:
            path = _resolve_path(path, None if dir_fd == -1 else dir_fd)
        except (OSError, ValueError):
            pass
        events.append(dict(event=event, path=path))
    elif event in {'os.mkdir', 'os.rename', 'os.link', 'os.symlink', 'os.chmod', 'os.chown',
                   'os.truncate', 'os.utime', 'os.setxattr', 'os.removexattr'} or (
        event in {'fcntl.flock', 'fcntl.lockf'}
        or (event == 'fcntl.fcntl' and args[1] in record_lock_commands)
    ):
        events.append(dict(event=event, path=str(args[0])))
    elif event == 'os.exec':
        _flush()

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
try:
    if subprocess_setup:
        exec(subprocess_setup)
    rc = main(cli_args)
finally:
    _flush()
raise SystemExit(rc)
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
        "import atexit, os\n"
        "audit_fd = int(os.environ.pop('SHEBA_TEST_AUDIT_FD'))\n"
        + _AUDIT_OPEN_HOOK
        + "\natexit.register(_flush)\n",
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
        # The parent opens the transport. The launcher controls its own bytecode policy.
        with (audit_dir / "opens.jsonl").open("w+", encoding="utf-8") as stream:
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

    # Open the audit transport in the test process so it does not count as a CLI write.
    with audit_log.open("w", encoding="utf-8") as stream:
        if installed_console:
            assert canary_trigger is None and not subprocess_setup
            cli_cmd, env = _installed_audit_command(base_dir, stream.fileno(), args, env)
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
        )
        if strace_bin is not None:
            cmd = [
                strace_bin,
                "-f",
                "-y",
                "-e",
                "trace=file,openat,openat2,execve,fstat,newfstatat,statx,fchmod,fchown,ftruncate,"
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
    henv = hermetic_env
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
    # The legacy Codex pin works with the initial launcher used by projection tests.
    versions = {"pi": "0.85.1", "codex": "0.172.0", "dsh": "0.2.0", "agy": "1.5.25"}
    tools = v02_env.root / "tools"
    hosts = {
        host: _fake_v02_host(
            tools / "codex-release" / "bin" if host == "codex" else tools,
            host,
            version,
            v02_env.root / f"{host}-capture.json",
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
    root, env = v02_env.root, v02_env.env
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


@pytest.fixture
def loopback_http_recorder() -> Iterator[HttpRequestRecorder]:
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
