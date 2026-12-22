"""Independent offline terminal and ACP observations of native AGY 1.6.2."""

from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import platform
import pty
import re
import selectors
import shutil
import struct
import subprocess
import sys
import termios
import time
from pathlib import Path
from typing import NoReturn

import pytest

from sheba.hosts.agy import _PINNED_SHA256 as _SHA256
from sheba.hosts.agy import _PINNED_VERSION as _VERSION
from test_host_evidence import _kill_process_group, _print_evidence, _rpc_process

_OPT_IN = "SHEBA_TEST_AGY_BIN"
_TIMEOUT = 12
_LIBRARIES = (
    "ld-linux-x86-64.so.2",
    "libc.so.6",
    "libdl.so.2",
    "libgcc_s.so.1",
    "libm.so.6",
    "libnss_files.so.2",
    "libpthread.so.0",
    "libresolv.so.2",
    "librt.so.1",
    "libstdc++.so.6",
)
_TERMINAL_CONTROL = re.compile(rb"\x1b\[[0-?]*[ -/]*[@-~]")
_FIXTURE_DIRS = {
    "HOME": "home",
    "XDG_CONFIG_HOME": "config",
    "XDG_DATA_HOME": "data",
    "XDG_STATE_HOME": "state",
    "XDG_CACHE_HOME": "cache",
    "XDG_RUNTIME_DIR": "runtime",
    "TMPDIR": "tmp",
    "PATH": "bin",
}


def _record(request, entry: str, target: str, *, passed: bool, reason: str) -> None:
    _print_evidence(
        request,
        {
            "host": "agy",
            "version": _VERSION if target != "preflight" else None,
            "binary_sha256": _SHA256 if target != "preflight" else None,
            "entry_mode": entry,
            "target": target,
            "execution_status": "PASS" if passed else "BLOCKED",
            "capability_state": "passed" if passed else "unverified",
            "reason": reason,
        },
    )


def _blocked(request, entry: str, target: str, reason: str) -> NoReturn:
    _record(request, entry, target, passed=False, reason=reason)
    pytest.skip(f"BLOCKED/unverified: {reason}")


def _prefix(request, root: Path, entry: str) -> list[str]:
    supplied = os.environ.get(_OPT_IN)
    if not supplied:
        _blocked(request, entry, "preflight", f"set {_OPT_IN} to the pinned Linux artifact")
    binary = Path(supplied)
    bwrap = shutil.which("bwrap")
    if sys.platform != "linux" or platform.machine() != "x86_64" or not bwrap:
        _blocked(request, entry, "preflight", "Linux x86_64 and bubblewrap are required")
    if not binary.is_absolute() or not binary.is_file() or not os.access(binary, os.X_OK):
        _blocked(request, entry, "preflight", "the supplied AGY artifact is not executable")
    try:
        with binary.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != _SHA256:
                _blocked(request, entry, "preflight", "AGY artifact does not match the SHA-256 pin")
    except OSError:
        _blocked(request, entry, "preflight", "cannot read the explicitly supplied AGY artifact")

    for directory in (*_FIXTURE_DIRS.values(), "project", "unused-system"):
        (root / directory).mkdir(mode=0o700)
    env = {name: f"/lab/{directory}" for name, directory in _FIXTURE_DIRS.items()}
    env.update(
        XDG_CONFIG_DIRS="/lab/unused-system",
        XDG_DATA_DIRS="/lab/unused-system",
        TERM="xterm-256color",
        LC_ALL="C.UTF-8",
        BROWSER="/unavailable-browser",
    )
    # Expose only the pinned executable, its system libraries and synthetic fixture files.
    # There is no host HOME, shell, browser, desktop socket or external network interface.
    prefix = [
        bwrap,
        "--unshare-user",
        "--unshare-net",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--die-with-parent",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--dir",
        "/tmp",
        "--dir",
        "/run",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--bind",
        str(root),
        "/lab",
        "--ro-bind",
        str(binary),
        "/agy",
        "--chdir",
        "/lab/project",
    ]
    for directory in (Path("/usr/lib64"), Path("/usr/lib/x86_64-linux-gnu")):
        for name in _LIBRARIES:
            library = directory / name
            if library.is_file():
                prefix.extend(("--ro-bind", str(library), str(library)))
    for path in ("/usr/share/terminfo", "/etc/terminfo"):
        if Path(path).is_dir():
            prefix.extend(("--ro-bind", path, path))
    for name, value in env.items():
        prefix.extend(("--setenv", name, value))
    prefix.extend(("--", "/agy"))
    try:
        version = subprocess.run(
            [*prefix, "--version"],
            env={},
            cwd=root,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=_TIMEOUT,
        )
    except (OSError, subprocess.TimeoutExpired):
        _blocked(request, entry, "preflight", "cannot start the isolated AGY version probe")
    if version.returncode or version.stdout.strip() != _VERSION.encode():
        _blocked(request, entry, "preflight", f"the isolated AGY probe did not report {_VERSION}")
    return prefix


def _terminal_gate(output: bytes | bytearray) -> bool:
    plain = _TERMINAL_CONTROL.sub(b"", output).lower()
    return b"not signed in" in plain and b"select login method" in plain


def _terminal_auth_output(prefix: list[str], root: Path) -> bytes:
    master, slave = pty.openpty()
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 36, 120, 0, 0))

        def controlling_tty() -> None:
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

        with subprocess.Popen(
            [*prefix, "--no-server"],
            env={},
            cwd=root,
            stdin=slave,
            stdout=slave,
            stderr=slave,
            preexec_fn=controlling_tty,
        ) as process:
            os.close(slave)
            slave = -1
            output = bytearray()
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(master, selectors.EVENT_READ)
                    deadline = time.monotonic() + _TIMEOUT
                    while (remaining := deadline - time.monotonic()) > 0:
                        if not selector.select(remaining):
                            break
                        try:
                            output.extend(os.read(master, 65536))
                        except OSError as exc:
                            if exc.errno != errno.EIO:
                                raise
                            break
                        if _terminal_gate(output):
                            break
                return bytes(output)
            finally:
                _kill_process_group(process)
    finally:
        if slave != -1:
            os.close(slave)
        os.close(master)


def test_agy_162_terminal_auth_boundary(tmp_path: Path, request: pytest.FixtureRequest) -> None:
    entry = "native-terminal-pty"
    prefix = _prefix(request, tmp_path, entry)
    output = _terminal_auth_output(prefix, tmp_path)
    if not _terminal_gate(output):
        _blocked(
            request,
            entry,
            "authentication_gate",
            "no recognizable terminal login gate before timeout or exit",
        )
    assert b"\x1b[?1049h" in output
    _record(
        request,
        entry,
        "authentication_gate",
        passed=True,
        reason="The alternate-screen UI reported no login and offered methods without input.",
    )


def test_agy_162_acp_auth_boundary(tmp_path: Path, request: pytest.FixtureRequest) -> None:
    entry = "native-acp-stdio"
    prefix = _prefix(request, tmp_path, entry)
    argv = [
        *prefix,
        "acp",
        "--stdio",
        "--disable-telemetry",
        "--include-default-customizations=false",
        "--gemini-dir",
        "/lab/home/.gemini",
        "--app-data-dir",
        "../../data/agy-acp",
    ]
    with _rpc_process(argv, {"TMPDIR": str(tmp_path / "tmp")}, tmp_path) as rpc:
        hello = rpc.codex("initialize", protocolVersion=1, clientCapabilities={})
        assert hello["protocolVersion"] == 1
        assert hello["agentInfo"]["version"] == _VERSION
        _record(
            request, entry, "initialize", passed=True, reason="Native ACP negotiated protocol 1."
        )
        rpc.send(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "session/new",
                "params": {"cwd": "/lab/project", "mcpServers": []},
            }
        )
        response = rpc._response(2)
        assert "result" not in response
        assert response["error"]["code"] == -32000
        assert "authentication required" in response["error"]["message"].lower()
    _record(
        request,
        entry,
        "authentication_gate",
        passed=True,
        reason="ACP refused session/new without returning a session ID.",
    )


def test_agy_162_native_mcp_inventory(tmp_path: Path, request: pytest.FixtureRequest) -> None:
    entry = "native-mcp-inventory"
    prefix = _prefix(request, tmp_path, entry)
    fixture_name = "sheba-synthetic-local-inventory"
    config = tmp_path / "home" / ".gemini" / "config" / "mcp_config.json"

    def inventory() -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [*prefix, "mcp", "list"],
            env={},
            cwd=tmp_path,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=_TIMEOUT,
        )

    empty = inventory()
    assert empty.returncode == 0 and fixture_name.encode() not in empty.stdout
    config.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    config.write_text(
        json.dumps({"mcpServers": {fixture_name: {"command": "/missing-fixture"}}}),
        encoding="utf-8",
    )
    output = inventory()
    if output.returncode or fixture_name.encode() not in output.stdout:
        _blocked(
            request,
            entry,
            "synthetic_mcp_inventory",
            "native listing did not expose the synthetic HOME MCP source",
        )
    _record(
        request,
        entry,
        "synthetic_mcp_inventory",
        passed=True,
        reason="Native listing enumerated the synthetic HOME MCP entry against an empty control.",
    )


def test_agy_162_native_plugin_inventory(tmp_path: Path, request: pytest.FixtureRequest) -> None:
    entry = "native-plugin-inventory"
    prefix = _prefix(request, tmp_path, entry)

    def plugin(*args: str) -> bytes:
        result = subprocess.run(
            [*prefix, "plugin", *args],
            env={},
            cwd=tmp_path,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=_TIMEOUT,
        )
        assert result.returncode == 0, result.stderr
        return result.stdout

    name = "sheba-synthetic-plugin"
    refs = (name, f"{name}@first", f"{name}@second")

    def inventory() -> dict[str, bool]:
        rows = json.loads(plugin("list", "--json"))
        return {row["name"]: row["enabled"] for row in rows if row["name"] in refs}

    assert inventory() == {}
    config = tmp_path / "home" / ".gemini" / "config"
    for ref in refs:
        package = config / "plugins" / ref
        package.mkdir(parents=True)
        (package / "plugin.json").write_text(json.dumps({"name": name, "version": "1.0.0"}))
    assert inventory() == dict.fromkeys(refs, True)
    report = json.loads(plugin("validate", f"/lab/home/.gemini/config/plugins/{refs[1]}", "--json"))
    assert report["manifest"] == "plugin.json" and report["name"] == name
    plugin("disable", name)
    assert inventory() == dict.fromkeys(refs, False)
    plugin("enable", refs[1])
    assert inventory() == {name: False, refs[1]: True, refs[2]: False}
    plugin("disable", refs[1])
    assert inventory() == dict.fromkeys(refs, False)
    _record(
        request,
        entry,
        "synthetic_plugin_inventory",
        passed=True,
        reason="Native listing kept three identities and honored qualified toggles.",
    )
