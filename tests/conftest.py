"""Shared hermetic fixtures and dual-layer audit helpers for Sheba v0.1 tests."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass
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
class DualAuditResult:
    """Outcome of running a CLI command under in-process audit hook + strace."""

    returncode: int
    stdout: str
    stderr: str
    audit_opens: list[str]
    strace_opens: list[str]
    strace_available: bool
    strace_blocked_reason: str | None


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


_STRACE_OPEN_RE = re.compile(
    r'^\d+\s+(?:openat2?|open)\([^"]*"([^"]+)"',
)
_STRACE_EXECVE_RE = re.compile(
    r'^\d+\s+execve\("([^"]+)"',
)


def _parse_strace_opens_until_execve(
    strace_log: Path,
    stop_at_binary: Path | None = None,
) -> list[str]:
    """Extract opened paths from strace output, stopping at target host execve."""
    opens: list[str] = []
    if not strace_log.exists():
        return opens
    stop_real = os.path.realpath(str(stop_at_binary)) if stop_at_binary is not None else None
    for line in strace_log.read_text(encoding="utf-8", errors="replace").splitlines():
        exec_match = _STRACE_EXECVE_RE.match(line)
        if exec_match and stop_real is not None:
            candidate = os.path.realpath(exec_match.group(1))
            if candidate == stop_real and "= 0" in line:
                break
        open_match = _STRACE_OPEN_RE.match(line)
        if open_match:
            opens.append(open_match.group(1))
    return opens


def run_cli_with_dual_audit(
    args: list[str],
    env: dict[str, str],
    cwd: Path | None = None,
    stdin_text: str | None = None,
    stop_at_binary: Path | None = None,
    trigger_canary_open: Path | None = None,
    log_dir: Path | None = None,
) -> DualAuditResult:
    """Run Sheba CLI under in-process Python audit hook + OS-level strace."""
    base_dir = log_dir if log_dir is not None else Path(env["XDG_STATE_HOME"])
    base_dir.mkdir(parents=True, exist_ok=True)
    audit_log = base_dir / ".sheba-test-audit.jsonl"
    strace_log = base_dir / ".sheba-test-strace.log"
    if audit_log.exists():
        audit_log.unlink()
    if strace_log.exists():
        strace_log.unlink()

    canary_repr = repr(str(trigger_canary_open)) if trigger_canary_open is not None else "None"
    bootstrap = (
        "import json, os, sys\n"
        f"audit_path = {str(audit_log)!r}\n"
        "events = []\n"
        "def _flush():\n"
        "    with open(audit_path, 'w', encoding='utf-8') as fh:\n"
        "        for ev in events:\n"
        "            fh.write(json.dumps(ev) + '\\n')\n"
        "def _hook(event, args):\n"
        "    if event == 'open':\n"
        "        path = args[0]\n"
        "        if isinstance(path, (str, bytes, os.PathLike)):\n"
        "            events.append({'event': 'open', 'path': os.fsdecode(path)})\n"
        "    elif event == 'os.exec':\n"
        "        _flush()\n"
        "sys.addaudithook(_hook)\n"
        f"canary_trigger = {canary_repr}\n"
        "if canary_trigger is not None:\n"
        "    with open(canary_trigger, 'r', encoding='utf-8') as _f:\n"
        "        _f.read(1)\n"
        "from sheba.cli import main\n"
        "try:\n"
        f"    rc = main({args!r})\n"
        "finally:\n"
        "    _flush()\n"
        "raise SystemExit(rc)\n"
    )

    py_cmd = [sys.executable, "-c", bootstrap]
    strace_bin = shutil.which("strace")
    strace_available = False
    strace_blocked_reason: str | None = None

    if strace_bin is not None:
        cmd = [
            strace_bin,
            "-f",
            "-e",
            "trace=file,openat,openat2,execve",
            "-o",
            str(strace_log),
            "--",
            *py_cmd,
        ]
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            input=stdin_text,
            capture_output=True,
            text=True,
            check=False,
        )
        if strace_log.exists() and strace_log.stat().st_size > 0:
            strace_available = True
        else:
            strace_blocked_reason = "strace produced no trace output (ptrace restricted)"
            proc = subprocess.run(
                py_cmd,
                cwd=str(cwd) if cwd is not None else None,
                env=env,
                input=stdin_text,
                capture_output=True,
                text=True,
                check=False,
            )
    else:
        strace_blocked_reason = "strace binary not installed"
        proc = subprocess.run(
            py_cmd,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            input=stdin_text,
            capture_output=True,
            text=True,
            check=False,
        )

    audit_opens: list[str] = []
    if audit_log.exists():
        for line in audit_log.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rec = json.loads(line)
                if rec.get("event") == "open":
                    audit_opens.append(rec["path"])

    strace_opens = (
        _parse_strace_opens_until_execve(strace_log, stop_at_binary=stop_at_binary)
        if strace_available
        else []
    )
    return DualAuditResult(
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
        audit_opens=audit_opens,
        strace_opens=strace_opens,
        strace_available=strace_available,
        strace_blocked_reason=strace_blocked_reason,
    )
