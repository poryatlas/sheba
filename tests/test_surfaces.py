"""Launch-surface policy and native handoff contracts with synthetic host roots."""

from __future__ import annotations

from itertools import product

import pytest

from sheba.hosts import get_adapter
from sheba.surfaces import classify_surface
from sheba.types import (
    HostId,
    InvalidInputError,
    Surface,
)

_TTY = Surface.TERMINAL_TUI
_RPC = Surface.T3_RPC
_PRINT = Surface.HEADLESS_PRINT
_JSON = Surface.HEADLESS_JSON
_CODEX = Surface.CODEX_APP_SERVER
_ACP = Surface.AGY_ACP


@pytest.mark.parametrize(("stdin", "stdout"), tuple(product((False, True), repeat=2)))
@pytest.mark.parametrize(
    ("host", "args", "tty", "pipe", "mode", "public_only"),
    [
        ("pi", [], _TTY, _PRINT, "standalone", False),
        ("pi", ["-p", "request"], _PRINT, _PRINT, "standalone", False),
        ("pi", ["--print"], _PRINT, _PRINT, "standalone", False),
        ("pi", ["--mode=text", "--", "-p"], _TTY, _PRINT, "standalone", False),
        ("pi", ["--name=--print"], _TTY, _PRINT, "standalone", False),
        ("pi", ["--mode=rpc", "-p"], _RPC, _RPC, "rpc", False),
        ("pi", ["--mode", "rpc", "--mode", "invalid"], _RPC, _RPC, "rpc", False),
        ("pi", ["--mode=rpc", "--mode=text"], _TTY, _PRINT, "standalone", False),
        ("pi", ["--mode=json", "--no-session"], _JSON, _JSON, "standalone", False),
        ("pi", ["--mode", "rpc", "--session-id", "sample"], _RPC, _RPC, "rpc", True),
        ("pi", ["--mode", "rpc", "--resume", "--no-session"], _RPC, _RPC, "rpc", True),
        ("pi", ["list"], None, None, None, False),
        ("pi", ["--list-models"], None, None, None, False),
        ("codex", [], _TTY, None, "standalone", False),
        ("codex", ["-p", "app-server"], _TTY, None, "standalone", False),
        ("codex", ["-p", "codex-daily", "app-server"], _CODEX, _CODEX, "app-server", True),
        ("codex", ["--", "app-server"], _TTY, None, "standalone", False),
        ("codex", ["exec", "review this"], Surface.CODEX_EXEC, Surface.CODEX_EXEC, None, False),
        ("codex", ["e", "review this"], Surface.CODEX_EXEC, Surface.CODEX_EXEC, None, False),
        ("agy", [], _TTY, None, "standalone", False),
        ("agy", ["-i", "request"], _TTY, None, "standalone", False),
        ("agy", ["--prompt_interactive=--print"], _TTY, None, "standalone", False),
        ("agy", ["-p", "acp"], _PRINT, _PRINT, "standalone", False),
        ("agy", ["--prompt=request"], _PRINT, _PRINT, "standalone", False),
        ("agy", ["--print", "request"], _PRINT, _PRINT, "standalone", False),
        ("agy", ["acp", "--stdio"], _ACP, _ACP, "acp", True),
    ],
)
def test_v031_surface_classification(
    host, args, tty, pipe, mode, public_only, stdin, stdout, tmp_path
):
    parsed = get_adapter(host).parse_args(args, str(tmp_path))
    context = classify_surface(HostId(host), parsed, stdin_tty=stdin, stdout_tty=stdout)
    assert context.surface == (tty if stdin and stdout else pipe)
    assert context.entry_mode == mode
    assert context.public_only is public_only
    assert (context.stdin_tty, context.stdout_tty) == (stdin, stdout)


@pytest.mark.parametrize(
    ("host", "args"),
    [
        ("pi", ["--mode"]),
        ("pi", ["--mode=tui"]),
        ("agy", ["--print"]),
        ("agy", ["-p", "one", "--prompt_interactive=two"]),
    ],
)
def test_v031_surface_rejects_invalid_modes(host, args, tmp_path):
    with pytest.raises(InvalidInputError):
        get_adapter(host).parse_args(args, str(tmp_path))
