"""Mux and ReviewBridge contracts, fault injection, and live editor tests."""

from __future__ import annotations

import ast
import builtins
import errno
import getpass
import hashlib
import html
import io
import json
import os
import py_compile
import re
import secrets
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager, redirect_stdout
from dataclasses import FrozenInstanceError, replace
from enum import StrEnum
from importlib.util import cache_from_source, resolve_name
from inspect import getsource, signature
from pathlib import Path
from statistics import median
from typing import Any, Literal
from unittest.mock import MagicMock, Mock, patch
from urllib.parse import unquote

import pytest

from conftest import (
    MARKER_CALLER_ARGV,
    MARKER_CALLER_ENV,
    MARKER_SERVER_ENV,
    CrossProcessPause,
    FixtureMuxServer,
    HermeticEnv,
    MuxEvidence,
    ReviewPluginFixtures,
    add_linked_worktree,
    create_canary_files,
    init_git_repo,
    run_in_controlling_pty,
    run_sheba_subprocess,
    write_bad_after_rename_elf64,
)
from sheba import config, git_identity, policy, safeio, types
from sheba.mux import _exec_parent, exec_helper
from sheba.mux import base as mux_base
from sheba.mux import zellij as mux_zellij
from sheba.review import bridge as review_bridge
from sheba.review import protocol as review_protocol

_CONFIG_V1 = "schema_version = 1\n"
_SECRET_LABEL = "-".join(("sk", "synthetic", "mux", "8888"))
RELEASE_GATE_REX_VERSION = "1.0.1"
RELEASE_GATE_REX_API_REVISION = 31
# Simulated peers must import the same installation as the parent, including wheel installs.
_HELPER_IMPORT_ROOT = str(Path(exec_helper.__file__).resolve().parents[2])


def _machine(henv: HermeticEnv, contents: str) -> types.MachineConfig:
    henv.write_host_toml(_CONFIG_V1 + contents)
    loaded = config.load_config(henv.root, henv.env)
    assert loaded is not None and loaded.machine_config is not None
    return loaded.machine_config


@pytest.mark.parametrize(
    ("name", "values"),
    [
        ("MuxBackendId", "rex tmux zellij"),
        ("MuxSplitDirection", "right left above below"),
        ("MuxTargetMode", "pane window"),
        ("MuxSelectionSource", "cli machine_config active_context default"),
        (
            "VisibleRunStatus",
            "exited signaled spawn_failed closed_externally server_disconnected indeterminate",
        ),
        ("ReviewHookMode", "lua_module ex_command argv_template"),
        ("ReviewTargetMode", "pane window direct"),
        ("ReviewDiffMode", "working_tree range paths"),
        ("ReviewSide", "old new"),
        ("ReviewSeverity", "info warning error"),
        ("ReviewResultStatus", "submitted cancelled"),
        ("ReviewCommentAction", "comment request_change approve question"),
    ],
)
def test_foundation_enums_are_closed(name: str, values: str) -> None:
    enum = getattr(types, name)
    assert issubclass(enum, StrEnum)
    assert {member.value for member in enum} == set(values.split())


def test_machine_config_keeps_legacy_constructor_defaults(hermetic_env: HermeticEnv) -> None:
    machine = types.MachineConfig(1, types.HostId.PI, "existing")
    assert machine.schema_version == 1
    assert machine.default_host is types.HostId.PI
    assert machine.default_model == "existing"
    assert machine.mux is None and machine.review_plugin is None
    assert _machine(hermetic_env, "") == types.MachineConfig()


def test_machine_v03_dataclass_defaults_and_immutability() -> None:
    mux = types.MuxConfig()
    plugin = types.ReviewPluginConfig(types.ReviewHookMode.LUA_MODULE, module="reviews")
    assert mux.rex == types.RexBackendConfig(timeout_seconds=10)
    assert mux.tmux == types.TmuxBackendConfig()
    assert plugin.argv_template == ()
    assert plugin.target_mode is types.ReviewTargetMode.DIRECT
    for value, field in (
        (mux, "backend"),
        (mux.rex, "binary"),
        (mux.tmux, "socket"),
        (plugin, "module"),
    ):
        with pytest.raises(FrozenInstanceError):
            setattr(value, field, None)


def test_machine_mux_and_review_config(hermetic_env: HermeticEnv) -> None:
    machine = _machine(
        hermetic_env,
        """
[mux]
backend = "zellij"
editor_binary = "/usr/bin/nvim"
[mux.rex]
binary = "/usr/local/bin/rex"
socket = "unix:///run/user/1000/rex/server.sock"
session = "研发 build"
timeout_seconds = 300
[mux.tmux]
binary = "/usr/bin/tmux"
socket_name = "sheba-dev"
session = "$7"
[review_plugin]
module = "my-team.ai_review"
nvim_binary = "/opt/nvim/bin/nvim"
""",
    )
    assert machine.mux == types.MuxConfig(
        backend=types.MuxBackendId.ZELLIJ,
        editor_binary="/usr/bin/nvim",
        rex=types.RexBackendConfig(
            binary="/usr/local/bin/rex",
            socket="/run/user/1000/rex/server.sock",
            session="研发 build",
            timeout_seconds=300,
        ),
        tmux=types.TmuxBackendConfig(binary="/usr/bin/tmux", socket_name="sheba-dev", session="$7"),
    )
    assert machine.review_plugin == types.ReviewPluginConfig(
        mode=types.ReviewHookMode.LUA_MODULE,
        module="my-team.ai_review",
        nvim_binary="/opt/nvim/bin/nvim",
        target_mode=types.ReviewTargetMode.DIRECT,
    )


def test_machine_empty_mux_and_explicit_tmux_socket(hermetic_env: HermeticEnv) -> None:
    assert _machine(hermetic_env, "[mux]\n").mux == types.MuxConfig()
    machine = _machine(hermetic_env, '[mux.tmux]\nsocket = "/tmp/private.sock"\n')
    assert machine.mux is not None
    assert machine.mux.tmux.socket == "/tmp/private.sock"


@pytest.mark.parametrize(
    ("fields", "mode", "target_mode"),
    [
        ('mode = "lua_module"\nmodule = "reviews"', "lua_module", "direct"),
        (
            'mode = "ex_command"\ncommand = "AiDiffReview"\ntarget_mode = "pane"',
            "ex_command",
            "pane",
        ),
        (
            'mode = "argv_template"\n'
            'argv_template = ["review-wrapper", "{request_path}"]\n'
            'target_mode = "window"',
            "argv_template",
            "window",
        ),
        (
            'mode = "argv_template"\n'
            'argv_template = ["/opt/bin/review-wrapper", "--request", "{request_path}"]',
            "argv_template",
            "direct",
        ),
    ],
)
def test_machine_review_accepts_each_hook_mode(
    hermetic_env: HermeticEnv, fields: str, mode: str, target_mode: str
) -> None:
    machine = _machine(hermetic_env, f"[review_plugin]\n{fields}\n")
    plugin = machine.review_plugin
    assert plugin is not None
    assert plugin.mode is types.ReviewHookMode(mode)
    assert plugin.target_mode is types.ReviewTargetMode(target_mode)
    if plugin.mode is types.ReviewHookMode.ARGV_TEMPLATE:
        assert isinstance(plugin.argv_template, tuple)
        assert plugin.argv_template[-1] == "{request_path}"


@pytest.mark.parametrize(
    "contents",
    [
        pytest.param("mux = false", id="mux-type"),
        pytest.param("review_plugin = []", id="review-plugin-type"),
        pytest.param('[mux]\nbackend = "wezterm"', id="closed-backend"),
        pytest.param('[mux]\neditor_binary = "nvim"', id="relative-editor"),
        pytest.param('[mux]\neditor_binary = "/"', id="root-editor"),
        pytest.param('[mux]\neditor_binary = "/foo/../bin/nvim"', id="editor-traversal"),
        pytest.param('[mux]\neditor_binary = "/$HOME/nvim"', id="editor-interpolation"),
        pytest.param('[mux.rex]\nbinary = "/tmp/sessions/rex"', id="protected-rex-binary"),
        pytest.param('[mux.rex]\nbinary = "/"', id="root-rex-binary"),
        pytest.param("[mux.tmux]\nbinary = 123", id="tmux-binary-type"),
        pytest.param('[mux.tmux]\nbinary = "/"', id="root-tmux-binary"),
        pytest.param("[mux]\nrex = []", id="rex-table-type"),
        pytest.param("[mux]\ntmux = 1", id="tmux-table-type"),
        pytest.param("[mux]\nunknown = true", id="mux-key"),
        pytest.param("[mux.rex]\nunknown = true", id="rex-key"),
        pytest.param("[mux.tmux]\nunknown = true", id="tmux-key"),
        pytest.param('[review_plugin]\nmodule = "reviews"\nunknown = true', id="review-key"),
        pytest.param(
            '[mux.tmux]\nsocket = "/tmp/tmux.sock"\nsocket_name = "dev"', id="two-selectors"
        ),
        pytest.param('[mux.tmux]\nsocket_name = ".."', id="dotdot-socket-name"),
        pytest.param('[mux.tmux]\nsocket_name = "auth.json"', id="protected-socket-name"),
        pytest.param('[mux.tmux]\nsocket_name = "subdir/dev"', id="socket-name-slash"),
        pytest.param('[mux.tmux]\nsession = "-session"', id="session-option"),
        pytest.param("[mux.rex]\nsession = 1", id="session-type"),
        pytest.param('[mux.rex]\nsession = "a\\tb"', id="session-control"),
        pytest.param(f'[mux.tmux]\nsession = "{"a" * 129}"', id="session-length"),
        pytest.param("[review_plugin]", id="empty-review-table"),
        pytest.param('[review_plugin]\ncommand = "AiDiffReview"', id="ex-mode-required"),
        pytest.param(
            '[review_plugin]\nargv_template = ["wrapper", "{request_path}"]',
            id="argv-mode-required",
        ),
        pytest.param(
            '[review_plugin]\nmodule = "reviews"\ncommand = "AiDiffReview"',
            id="ambiguous-default-mode",
        ),
        pytest.param(
            '[review_plugin]\nmodule = "reviews"\nargv_template = ["wrapper", "{request_path}"]',
            id="ambiguous-lua-and-argv",
        ),
        pytest.param('[review_plugin]\nmode = "lua_module"', id="lua-module-required"),
        pytest.param(
            '[review_plugin]\nmode = "ex_command"\nmodule = "reviews"', id="ex-command-required"
        ),
        pytest.param(
            '[review_plugin]\nmode = "ex_command"\ncommand = "aiReview"', id="ex-command-syntax"
        ),
        pytest.param('[review_plugin]\nmodule = "plugin..review"', id="lua-double-dot"),
        pytest.param('[review_plugin]\nmodule = ".plugin"', id="lua-leading-dot"),
        pytest.param('[review_plugin]\nmodule = "plugin."', id="lua-trailing-dot"),
        pytest.param(
            '[review_plugin]\nmodule = "reviews"\ntarget_mode = "tab"', id="closed-target-mode"
        ),
        pytest.param(
            '[review_plugin]\nmodule = "reviews"\nnvim_binary = "../nvim"',
            id="relative-review-nvim",
        ),
        pytest.param(
            '[review_plugin]\nmodule = "reviews"\nnvim_binary = "/"',
            id="root-review-nvim",
        ),
        pytest.param(
            '[review_plugin]\nmode = "argv_template"\nargv_template = ["/", "{request_path}"]',
            id="root-review-argv-template",
        ),
        pytest.param(
            '[review_plugin]\nmode = "argv_template"\n'
            'argv_template = ["wrapper", "{request_path}"]\n'
            'nvim_binary = "/usr/bin/nvim"',
            id="argv-forbids-nvim",
        ),
    ],
)
def test_machine_config_rejects_invalid_closed_fields(
    hermetic_env: HermeticEnv, contents: str
) -> None:
    with pytest.raises(types.ShebaError) as caught:
        _machine(hermetic_env, contents)
    assert caught.value.exit_code == 2


@pytest.mark.parametrize("bad_timeout", ["true", "false", "1.0", '"10"', "0", "301"])
def test_machine_rejects_noninteger_or_out_of_range_timeout(
    hermetic_env: HermeticEnv, bad_timeout: str
) -> None:
    with pytest.raises(types.InvalidInputError) as caught:
        _machine(hermetic_env, f"[mux.rex]\ntimeout_seconds = {bad_timeout}\n")
    assert caught.value.exit_code == 2


@pytest.mark.parametrize("backend", ["rex", "tmux"])
@pytest.mark.parametrize(
    "endpoint",
    [
        "https://peer.invalid/server.sock",
        "tcp://peer.invalid:1",
        "peer.invalid:1",
        "server.sock",
        "unix:/tmp/server.sock",
        "//tmp/server.sock",
        "/tmp/../tmp/server.sock",
        "/run//server.sock",
        "/tmp/$HOME/server.sock",
        "/tmp/`whoami`/server.sock",
        "/tmp/session\tsocket",
        "/tmp/sessions/server.sock",
        "/tmp/auth.json",
    ],
)
def test_machine_rejects_nonlocal_or_unsafe_socket_paths(
    hermetic_env: HermeticEnv, backend: str, endpoint: str
) -> None:
    with pytest.raises(types.ShebaError) as caught:
        _machine(hermetic_env, f"[mux.{backend}]\nsocket = {json.dumps(endpoint)}\n")
    assert caught.value.exit_code == 2


@pytest.mark.parametrize(
    "argv",
    [
        pytest.param([], id="empty"),
        pytest.param(["wrapper"], id="too-short"),
        pytest.param(["{request_path}", "wrapper"], id="placeholder-as-executable"),
        pytest.param(["relative/wrapper", "{request_path}"], id="relative-path"),
        pytest.param(["..", "{request_path}"], id="dotdot-executable"),
        pytest.param(["review wrapper", "{request_path}"], id="executable-whitespace"),
        pytest.param(["{wrapper}", "{request_path}"], id="executable-placeholder"),
        pytest.param(["/opt/sessions/wrapper", "{request_path}"], id="protected-executable"),
        pytest.param(["wrapper", "--request={request_path}"], id="embedded-placeholder"),
        pytest.param(["wrapper", "{request_path}", "{unknown}"], id="unknown-placeholder"),
        pytest.param(["wrapper", "--request", "literal"], id="missing-placeholder"),
        pytest.param(["wrapper", "{request_path}", ""], id="empty-argument"),
        pytest.param(["wrapper", "{request_path}", "a\0b"], id="nul-argument"),
        pytest.param(["wrapper", "{request_path}", "a\nb"], id="control-argument"),
        pytest.param(["wrapper", "{request_path}", 1], id="nonstring-argument"),
        pytest.param(["wrapper", "{request_path}", _SECRET_LABEL], id="credential-argument"),
        *(
            pytest.param([name, "{request_path}"], id=name.rsplit("/", 1)[-1])
            for name in (
                "/bin/sh",
                "bash",
                "zsh",
                "dash",
                "fish",
                "ksh",
                "csh",
                "tcsh",
                "ash",
                "python",
                "/usr/bin/python3",
                "perl",
                "ruby",
                "node",
                "lua",
                "luajit",
                "awk",
                "sed",
            )
        ),
        *(
            pytest.param(["wrapper", token, "{request_path}"], id=f"code-flag-{token}")
            for token in ("-c", "--cmd", "-e", "--eval", "-l", "-S", "--source", "+", "+source")
        ),
        pytest.param(
            ["wrapper", "{request_path}", "-c", "{request_path}"],
            id="second-placeholder-after-flag",
        ),
    ],
)
def test_machine_rejects_unsafe_review_argv_templates(
    hermetic_env: HermeticEnv, argv: list
) -> None:
    with pytest.raises(types.ShebaError) as caught:
        _machine(
            hermetic_env,
            f'[review_plugin]\nmode = "argv_template"\nargv_template = {json.dumps(argv)}\n',
        )
    assert caught.value.exit_code == 2
    assert _SECRET_LABEL not in str(caught.value)


@pytest.mark.parametrize("executable", ["review-python3.12", "/opt/bin/python3.12-review"])
def test_t096_machine_accepts_python_named_review_wrappers(
    hermetic_env: HermeticEnv, executable: str
) -> None:
    machine = _machine(hermetic_env, _review_wrapper_config(executable, "--request"))
    assert machine.review_plugin is not None
    assert machine.review_plugin.argv_template == (executable, "--request", "{request_path}")


@pytest.mark.parametrize("layer", ["global", "project"])
@pytest.mark.parametrize("table", ["mux", "mux.rex", "mux.tmux", "review_plugin"])
def test_empty_machine_only_tables_are_rejected_from_other_layers(
    hermetic_env: HermeticEnv, layer: str, table: str
) -> None:
    repo = init_git_repo(hermetic_env.root / "repo", env=hermetic_env.env)
    contents = _CONFIG_V1 + f"[{table}]\n"
    if layer == "global":
        hermetic_env.write_global_config(contents)
    else:
        (repo / "sheba.toml").write_text(contents, encoding="utf-8")

    with pytest.raises(types.InvalidInputError) as caught:
        config.load_config(repo, hermetic_env.env)
    assert caught.value.exit_code == 2


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize(
    "contents",
    [
        pytest.param(f'[mux.rex]\nsession = "{_SECRET_LABEL}"', id="rex-secret-session"),
        pytest.param(f'[mux.tmux]\nsession = "{_SECRET_LABEL}"', id="tmux-secret-session"),
        pytest.param('[mux.rex]\nsocket = "tcp://peer.invalid:1"', id="remote-socket"),
        pytest.param(
            '[review_plugin]\nmode = "ex_command"\nmodule = "review"\ncommand = "Review"',
            id="conflicting-hooks",
        ),
    ],
)
def test_diagnostics_surface_invalid_machine_config(
    hermetic_env: HermeticEnv, command: str, contents: str
) -> None:
    hermetic_env.write_host_toml(_CONFIG_V1 + contents)
    result = run_sheba_subprocess([command, "--json"], hermetic_env.env, hermetic_env.root)
    assert result.returncode == 2, result.stderr
    assert result.stdout == ""
    assert _SECRET_LABEL not in result.stderr
    assert json.loads(result.stderr)["error"]["message"]


@pytest.mark.parametrize("command", ["check", "doctor"])
def test_diagnostics_redact_machine_toml_syntax_errors(
    hermetic_env: HermeticEnv, command: str
) -> None:
    hermetic_env.write_host_toml(_CONFIG_V1 + f'[mux.rex]\nsession = "{_SECRET_LABEL}" [\n')
    result = run_sheba_subprocess([command, "--json"], hermetic_env.env, hermetic_env.root)
    assert result.returncode == 2, result.stderr
    assert result.stdout == ""
    error = json.loads(result.stderr)["error"]
    assert error["code"] == "toml_parse_error"
    assert re.fullmatch(r"local\.line\.3\.column\.\d+", error["message"])
    assert _SECRET_LABEL not in result.stderr


def test_machine_v03_config_requires_private_host_toml(hermetic_env: HermeticEnv) -> None:
    hermetic_env.write_host_toml(_CONFIG_V1 + "[mux]\n", mode=0o644)
    with pytest.raises(types.InvalidInputError) as caught:
        config.load_config(hermetic_env.root, hermetic_env.env)
    assert caught.value.exit_code == 2


def _assert_private_dir(path: Path) -> None:
    info = path.lstat()
    assert stat.S_ISDIR(info.st_mode)
    assert stat.S_IMODE(info.st_mode) == 0o700
    assert info.st_uid == os.geteuid()


def test_runtime_uses_verified_explicit_root(hermetic_env: HermeticEnv) -> None:
    root = hermetic_env.root.resolve() / "runtime space 'single' \"double\" |"
    root.mkdir(mode=0o700)
    env = hermetic_env.env | {"XDG_RUNTIME_DIR": str(root)}

    for subdir in ("exec", "reviews"):
        leaf = safeio.resolve_runtime_subdir(env, subdir)
        assert leaf == root / "sheba" / subdir
        for directory in (leaf.parent, leaf):
            _assert_private_dir(directory)
    assert not hermetic_env.sheba_state_dir.exists()


@pytest.mark.parametrize("unsafe", ["loose", "symlink", "git", "wrong-owner", "missing", "secret"])
def test_explicit_runtime_root_failure_has_no_writes_or_fallback(
    hermetic_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch, unsafe: str
) -> None:
    parent = hermetic_env.root.resolve()
    root = parent / (_SECRET_LABEL if unsafe == "secret" else "runtime")
    if unsafe == "git":
        init_git_repo(parent / "repo", env=hermetic_env.env)
        root = parent / "repo" / "runtime"
    if unsafe == "symlink":
        target = parent / "runtime-target"
        target.mkdir(mode=0o700)
        root.symlink_to(target, target_is_directory=True)
    elif unsafe != "missing":
        root.mkdir(mode=0o700)
    if unsafe == "loose":
        root.chmod(0o755)
    if unsafe == "wrong-owner":
        other_uid = os.geteuid() + 1
        monkeypatch.setattr(os, "geteuid", lambda: other_uid)

    with pytest.raises(types.ShebaError) as caught:
        safeio.resolve_runtime_subdir(hermetic_env.env | {"XDG_RUNTIME_DIR": str(root)}, "exec")
    assert caught.value.exit_code == 2
    if unsafe == "secret":
        assert caught.value.code == "invalid_persisted_path"
        assert _SECRET_LABEL not in str(caught.value)
    assert not (root / "sheba").exists()
    assert not hermetic_env.sheba_state_dir.exists()


@pytest.mark.parametrize("runtime", [None, ""])
def test_runtime_falls_back_only_when_explicit_root_is_unset_or_empty(
    hermetic_env: HermeticEnv, runtime: str | None
) -> None:
    base = hermetic_env.xdg_state.resolve()
    env = hermetic_env.env | {"XDG_STATE_HOME": str(base)}
    env.pop("XDG_RUNTIME_DIR", None)
    if runtime is not None:
        env["XDG_RUNTIME_DIR"] = runtime

    result = safeio.resolve_runtime_subdir(env, "reviews")
    assert result == base / "sheba" / "run" / "reviews"
    for directory in (result.parent.parent, result.parent, result):
        _assert_private_dir(directory)


@pytest.mark.parametrize("relative", ["sheba", "sheba/run", "sheba/run/reviews"])
@pytest.mark.parametrize("unsafe", ["loose", "symlink"])
def test_runtime_fallback_rejects_unsafe_existing_components(
    hermetic_env: HermeticEnv, relative: str, unsafe: str
) -> None:
    base = hermetic_env.xdg_state.resolve()
    component = base / relative
    for directory in reversed(component.parents):
        if directory.is_relative_to(base) and directory != base:
            directory.mkdir(mode=0o700)
    if unsafe == "symlink":
        target = hermetic_env.root / "redirect"
        target.mkdir(mode=0o700)
        component.symlink_to(target, target_is_directory=True)
    else:
        component.mkdir(mode=0o755)
        component.chmod(0o755)

    env = hermetic_env.env | {"XDG_RUNTIME_DIR": "", "XDG_STATE_HOME": str(base)}
    with pytest.raises(types.ShebaError) as caught:
        safeio.resolve_runtime_subdir(env, "reviews")
    assert caught.value.exit_code == 2
    assert list(component.iterdir()) == []
    assert (
        component.is_symlink()
        if unsafe == "symlink"
        else stat.S_IMODE(component.stat().st_mode) == 0o755
    )


@pytest.fixture
def short_socket_dir() -> Iterator[Path]:
    with tempfile.TemporaryDirectory(prefix="shb-test-", dir=Path("/tmp").resolve()) as directory:
        yield Path(directory)


def test_primary_control_socket_fits_unix_path_bound(short_socket_dir: Path) -> None:
    path, disposable = safeio.allocate_short_unix_socket_path(short_socket_dir)
    assert types.AF_UNIX_PATH_MAX_SAFE == 100
    assert len(os.fsencode(path)) <= types.AF_UNIX_PATH_MAX_SAFE
    assert path.parent == short_socket_dir
    assert re.fullmatch(r"e[0-9a-f]{12}\.sock", path.name)
    assert disposable is None
    assert not path.exists()


def test_control_socket_fallback_checks_final_path_in_bytes_and_removes_oversize_candidate(
    short_socket_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    long_dir = short_socket_dir / ("é" * 42)
    long_dir.mkdir(mode=0o700)
    primary = long_dir / "e0123456789ab.sock"
    assert len(str(primary)) <= 100 < len(os.fsencode(primary))
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(long_dir))

    path, disposable = safeio.allocate_short_unix_socket_path(long_dir)
    assert disposable is not None
    try:
        assert path == disposable / "s.sock"
        assert len(os.fsencode(path)) <= 100
        assert disposable.parent == Path("/tmp").resolve()
        assert not safeio.is_inside_any_git_worktree(disposable)
        _assert_private_dir(disposable)
        assert list(long_dir.iterdir()) == []
    finally:
        disposable.rmdir()


@pytest.mark.parametrize("special", ["$", "`"])
def test_control_socket_fallback_uses_path_accepted_by_exec_parser(
    short_socket_dir: Path, monkeypatch: pytest.MonkeyPatch, special: str
) -> None:
    runtime = short_socket_dir / f"runtime{special}literal"
    runtime.mkdir(mode=0o700)
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(runtime))
    exec_dir = safeio.resolve_runtime_subdir({"XDG_RUNTIME_DIR": str(runtime)}, "exec")
    assert len(os.fsencode(exec_dir / "e0123456789ab.sock")) <= types.AF_UNIX_PATH_MAX_SAFE

    path, disposable = safeio.allocate_short_unix_socket_path(exec_dir)
    invocation_id = "1" * 32
    try:
        assert exec_helper._parse_exec_cli_args(
            ["--endpoint", str(path), "--id", invocation_id]
        ) == (
            str(path),
            invocation_id,
        )
        assert disposable is not None
        assert disposable.parent == Path("/tmp").resolve()
        assert list(runtime.iterdir()) == [runtime / "sheba"]
    finally:
        if disposable is not None:
            disposable.rmdir()


@pytest.mark.parametrize(
    ("selector", "directory_mode", "socket_mode", "accepted"),
    [
        ("rex", 0o755, 0o600, True),
        ("rex", 0o700, 0o700, False),
        ("rex", 0o700, 0o660, False),
        ("tmux_named", 0o700, 0o660, True),
        ("tmux_named", 0o700, 0o600, True),
        ("tmux_named", 0o755, 0o600, False),
        ("tmux_named", 0o700, 0o666, False),
        ("tmux_named", 0o700, 0o1660, False),
        ("tmux_explicit", 0o755, 0o600, True),
        ("tmux_explicit", 0o700, 0o660, True),
        ("tmux_explicit", 0o755, 0o660, False),
        ("tmux_explicit", 0o700, 0o666, False),
    ],
)
def test_socket_permission_predicates(
    short_socket_dir: Path, selector: str, directory_mode: int, socket_mode: int, accepted: bool
) -> None:
    parent = short_socket_dir / f"tmux-{os.geteuid()}"
    parent.mkdir(mode=0o700)
    parent.chmod(directory_mode)
    path = parent / "s.sock"
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(str(path))
        path.chmod(socket_mode)
        if accepted:
            safeio.verify_local_unix_socket(path, policy=selector)
        else:
            with pytest.raises(types.ShebaError) as caught:
                safeio.verify_local_unix_socket(path, policy=selector)
            assert caught.value.exit_code == 2


@pytest.mark.parametrize("selector", ["rex", "tmux_named", "tmux_explicit"])
@pytest.mark.parametrize(
    "invalid", ["symlink", "symlink-parent", "not-socket", "wrong-owner", "remote"]
)
def test_unix_socket_preflight_rejects_unsafe_targets(
    short_socket_dir: Path, monkeypatch: pytest.MonkeyPatch, selector: str, invalid: str
) -> None:
    uid = os.geteuid()
    if invalid == "wrong-owner":
        monkeypatch.setattr(os, "geteuid", lambda: uid + 1)
    parent = short_socket_dir / f"tmux-{os.geteuid()}"
    target = short_socket_dir / "target"
    if invalid == "symlink-parent":
        target.mkdir(mode=0o700)
        parent.symlink_to(target, target_is_directory=True)
    else:
        parent.mkdir(mode=0o700)
    path = parent / "primary.sock"
    with socket.socket(socket.AF_UNIX) as sock:
        if invalid == "not-socket":
            path.touch(mode=0o600)
        elif invalid == "symlink":
            actual = parent / "actual.sock"
            sock.bind(str(actual))
            actual.chmod(0o600)
            path.symlink_to(actual)
        else:
            sock.bind(str(path))
            path.chmod(0o600)

        with pytest.raises(types.ShebaError) as caught:
            safeio.verify_local_unix_socket(
                "tcp://peer.invalid:1" if invalid == "remote" else path, policy=selector
            )
        assert caught.value.exit_code == 2


@pytest.mark.parametrize("selector", ["rex", "tmux_named", "tmux_explicit"])
@pytest.mark.parametrize("parent_exists", [False, True])
def test_missing_socket_preflight_performs_no_writes(
    short_socket_dir: Path, selector: str, parent_exists: bool
) -> None:
    parent = short_socket_dir / f"tmux-{os.geteuid()}"
    if parent_exists:
        parent.mkdir(mode=0o700)
    before = sorted(short_socket_dir.rglob("*"))

    with pytest.raises(types.HostUnavailableError) as caught:
        safeio.verify_local_unix_socket(parent / "default", policy=selector)
    assert caught.value.exit_code == 5
    assert sorted(short_socket_dir.rglob("*")) == before


def test_pin_authorized_directory_and_verify_single_link_file(tmp_path: Path) -> None:
    root = tmp_path.resolve()
    data = root / "subdir" / "file.txt"
    data.parent.mkdir()
    data.write_text("fixture\n", encoding="utf-8")
    info = root.stat()
    assert safeio.pin_authorized_directory(str(root)) == (str(root), info.st_dev, info.st_ino)
    assert safeio.resolve_authorized_regular_file(root, "subdir/file.txt") == data
    assert safeio.resolve_authorized_regular_file(root, data) == data
    for bad_suffix in ("subdir/file.txt/", "subdir/file.txt/.", "subdir/file.txt/.."):
        with pytest.raises(types.PathError) as caught:
            safeio.resolve_authorized_regular_file(root, bad_suffix)
        assert caught.value.exit_code == 2


@pytest.mark.parametrize(
    "kind", ["symlink", "symlink-dir", "hardlink", "fifo", "escape", "protected"]
)
def test_authorized_file_rejects_unsafe_targets(tmp_path: Path, kind: str) -> None:
    parent = tmp_path.resolve()
    root = parent / "worktree"
    root.mkdir()
    data = root / "plain"
    data.write_text("fixture", encoding="utf-8")
    candidate = root / "candidate"
    expected = 2
    if kind == "symlink":
        candidate.symlink_to(data)
    elif kind == "symlink-dir":
        candidate.symlink_to(root, target_is_directory=True)
        with pytest.raises(types.ShebaError) as caught:
            safeio.pin_authorized_directory(candidate)
        assert caught.value.exit_code == 2
        candidate /= "plain"
    elif kind == "hardlink":
        os.link(data, candidate)
    elif kind == "fifo":
        os.mkfifo(candidate)
    elif kind == "escape":
        candidate.symlink_to(parent / "outside")
        expected = 4
    else:
        candidate = root / "auth.json"
        expected = 4
    with pytest.raises(types.ShebaError) as caught:
        safeio.resolve_authorized_regular_file(root, candidate)
    assert caught.value.exit_code == expected


def test_runtime_unlink_only_removes_the_verified_inode(short_socket_dir: Path) -> None:
    record = short_socket_dir / "record.json"
    record.write_text("original", encoding="utf-8")
    record.chmod(0o600)
    dir_fd = safeio.open_runtime_dir_fd(short_socket_dir)
    try:
        data, original = safeio.safe_read_bytes_at(
            dir_fd, record.name, require_owner=True, required_mode=0o600
        )
        assert data == b"original"
        record.rename(short_socket_dir / "original.json")
        record.write_text("replacement", encoding="utf-8")
        record.chmod(0o600)
        assert not safeio.unlink_at_if_same_inode(dir_fd, record.name, original)
        assert record.read_text(encoding="utf-8") == "replacement"
        assert safeio.unlink_at_if_same_inode(dir_fd, record.name, record.stat())
        assert not record.exists()
    finally:
        os.close(dir_fd)


@pytest.mark.parametrize(
    ("path_value", "location"), [("tools/../bin", "bin"), (":sys", ""), ("", "")]
)
def test_executable_resolution_uses_caller_cwd_for_relative_and_empty_entries(
    tmp_path: Path, path_value: str, location: str
) -> None:
    caller = tmp_path / "caller:with-colon"
    command = caller / location / "sheba-review-fixture"
    command.parent.mkdir(parents=True)
    command.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    command.chmod(0o700)

    assert safeio.resolve_executable_in_caller_path(command.name, path_value, caller) == str(
        command
    )
    command.chmod(0o600)
    assert safeio.resolve_executable_in_caller_path(command.name, path_value, caller) is None


def test_executable_resolution_respects_missing_path_and_preserves_relative_slash_operands(
    tmp_path: Path,
) -> None:
    caller = tmp_path / "caller"
    target = tmp_path / "target"
    caller.mkdir()
    target.mkdir()
    # Missing PATH must not fall back to os.defpath.
    assert safeio.resolve_executable_in_caller_path("true", None, caller) is None
    # Relative slash-containing operand is preserved verbatim for resolution after fchdir(cwd).
    (caller / "run.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (caller / "run.sh").chmod(0o700)
    assert safeio.resolve_executable_in_caller_path("./run.sh", "/usr/bin", caller) == "./run.sh"
    assert safeio.resolve_executable_in_caller_path("bin/tool", "/usr/bin", caller) == "bin/tool"
    # Absolute paths resolve directly iff executable.
    abs_bin = target / "abs-tool"
    abs_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    abs_bin.chmod(0o700)
    assert safeio.resolve_executable_in_caller_path(str(abs_bin), None, caller) == str(abs_bin)
    abs_bin.chmod(0o600)
    assert safeio.resolve_executable_in_caller_path(str(abs_bin), None, caller) is None


@pytest.fixture
def foundation_repo(hermetic_env: HermeticEnv) -> Path:
    return init_git_repo(hermetic_env.root / "repo", env=hermetic_env.env)


@pytest.fixture
def non_git_cwd(tmp_path: Path) -> Iterator[Path]:
    parent = tmp_path.resolve()
    # A shared temp root can itself contain a Git marker, independent of this fixture.
    if any(os.path.lexists(root / ".git") for root in (parent, *parent.parents)):
        parent = Path("/var/tmp").resolve()
    # The launcher screens the cwd for credentials. A tempfile suffix can contain "_hf_".
    directory = parent / f"shb-plain-{secrets.token_hex(6)}"
    directory.mkdir(mode=0o700)
    try:
        yield directory
    finally:
        shutil.rmtree(directory)


def test_git_preflight_distinguishes_non_git_and_valid_worktrees(
    hermetic_env: HermeticEnv, foundation_repo: Path, non_git_cwd: Path
) -> None:
    kinds = git_identity.WorktreeStateKind
    assert git_identity.inspect_worktree_state(non_git_cwd).kind is kinds.NOT_IN_GIT
    assert policy.authorize_cwd_for_mux_or_review(non_git_cwd, None, require_git=False) is None
    with pytest.raises(types.InvalidInputError) as caught:
        policy.authorize_cwd_for_mux_or_review(non_git_cwd, None, require_git=True)
    assert caught.value.exit_code == 2
    assert caught.value.code == "not_in_git_repo"

    linked = add_linked_worktree(
        foundation_repo, hermetic_env.root / "linked", env=hermetic_env.env
    )
    for repo in (foundation_repo, linked):
        cwd = repo / "child"
        cwd.mkdir()
        state = git_identity.inspect_worktree_state(cwd)
        assert state.kind is kinds.VALID_WORKTREE
        assert state.identity is not None
        assert state.identity.worktree_root == str(repo.resolve())
        assert state.identity.is_linked_worktree == (repo == linked)
        for require_git in (False, True):
            assert (
                policy.authorize_cwd_for_mux_or_review(cwd, None, require_git=require_git)
                == state.identity
            )


@pytest.mark.parametrize(
    "project_config",
    [
        pytest.param('[mux]\nbackend = "tmux"\n', id="mux"),
        pytest.param('[review_plugin]\nmodule = "review"\n', id="review-plugin"),
        pytest.param('default_host = "unknown-host"\n', id="invalid-project"),
    ],
)
@pytest.mark.parametrize(
    ("command", "operands"),
    [("status", ()), ("open", ("README.md",)), ("run", ("--", "/bin/true"))],
)
def test_mux_nested_cwd_rejects_invalid_worktree_root_config_before_adapter(
    hermetic_env: HermeticEnv,
    foundation_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    project_config: str,
    command: str,
    operands: tuple[str, ...],
) -> None:
    from sheba import cli, mux

    cwd = foundation_repo / "nested" / "child"
    cwd.mkdir(parents=True)
    (foundation_repo / "sheba.toml").write_text(_CONFIG_V1 + project_config, encoding="utf-8")
    monkeypatch.chdir(cwd)
    monkeypatch.setattr(cli, "_environment", lambda: hermetic_env.env)
    adapter = mux_base.FakeMuxAdapter()
    with patch.object(
        mux, "create_mux_adapter", return_value=(adapter, types.MuxSelectionSource.DEFAULT)
    ) as create_mux:
        rc = cli.main(["mux", command, "--json", *operands])
    captured = capsys.readouterr()
    assert rc == types.ExitCode.INVALID_INPUT_OR_SECURITY, captured.err
    assert captured.out == ""
    create_mux.assert_not_called()


def test_mux_cli_reads_project_config_through_search_only_directories(
    hermetic_env: HermeticEnv,
    foundation_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    mux_evidence: MuxEvidence,
) -> None:
    from sheba import cli, mux

    outer = foundation_repo.parent / "searchable-parent"
    outer.mkdir()
    repo = foundation_repo.rename(outer / foundation_repo.name)
    inner = repo / "searchable-child"
    cwd = inner / "cwd"
    cwd.mkdir(parents=True)
    (repo / "sheba.toml").write_text(_CONFIG_V1 + 'default_host = "pi"\n', encoding="utf-8")
    monkeypatch.setattr(cli, "_environment", lambda: hermetic_env.env)
    adapter = mux_base.FakeMuxAdapter()
    capability = "mux.project_config.search_only_ancestors"
    with ExitStack() as stack:
        for directory in (outer, repo, inner):
            stack.enter_context(_search_only_directory(directory, mux_evidence, capability))
        with patch.object(
            mux, "create_mux_adapter", return_value=(adapter, types.MuxSelectionSource.DEFAULT)
        ) as create_mux:
            rc = cli.main(["mux", "status", "--cwd", str(cwd), "--json"])
        captured = capsys.readouterr()
        assert rc == types.ExitCode.SUCCESS, captured.err
        assert json.loads(captured.out)["available"] is True
        create_mux.assert_called_once()
        with pytest.raises(types.PathError), safeio.open_pinned_directory(inner):
            pytest.fail("pinning must still supply a readable leaf descriptor")


@pytest.mark.parametrize(
    "broken",
    [
        "gitfile",
        "symlink",
        "empty-directory",
        "empty-head",
        "truncated-head",
        "lock-head",
        "registration",
        "copied-linked",
    ],
)
def test_broken_git_markers_fail_closed_even_for_mux(
    hermetic_env: HermeticEnv, foundation_repo: Path, broken: str
) -> None:
    repo = hermetic_env.root / "broken"
    if broken in {"registration", "copied-linked"}:
        linked = add_linked_worktree(
            foundation_repo, hermetic_env.root / "linked", env=hermetic_env.env
        )
        if broken == "registration":
            shutil.rmtree(foundation_repo / ".git" / "worktrees" / "linked")
            repo = linked
        else:
            shutil.copytree(linked, repo, symlinks=True)
    elif broken == "empty-directory":
        # A malformed closer marker must shadow the valid repository above it.
        repo = foundation_repo / "nested"
        (repo / ".git").mkdir(parents=True)
    elif broken in {"empty-head", "truncated-head", "lock-head"}:
        repo = shutil.copytree(foundation_repo, repo, symlinks=True)
        head_payload = {
            "empty-head": "",
            "truncated-head": "ref: refs\n",
            "lock-head": "ref: refs/heads/topic.lock\n",
        }[broken]
        (repo / ".git" / "HEAD").write_text(head_payload, encoding="utf-8")
    else:
        repo.mkdir()
        if broken == "gitfile":
            (repo / ".git").write_text("gitdir: missing-registration\n", encoding="utf-8")
        else:
            (repo / ".git").symlink_to(foundation_repo / ".git", target_is_directory=True)

    assert (
        git_identity.inspect_worktree_state(repo).kind
        is git_identity.WorktreeStateKind.BROKEN_GIT_MARKER
    )
    for require_git in (False, True):
        with pytest.raises(types.ConflictOrDeniedError) as caught:
            policy.authorize_cwd_for_mux_or_review(repo, None, require_git=require_git)
        assert caught.value.exit_code == 4
        assert caught.value.code == "broken_git_marker"
        assert caught.value.hint and "git worktree repair" in caught.value.hint


def test_git_worktree_fd_preflight_matches_path_for_looping_gitfile(non_git_cwd: Path) -> None:
    (non_git_cwd / ".git").write_text("gitdir: loop\n", encoding="utf-8")
    (non_git_cwd / "loop").symlink_to("loop")

    expected = git_identity.inspect_worktree_state(non_git_cwd)
    assert expected.kind is git_identity.WorktreeStateKind.BROKEN_GIT_MARKER
    with safeio.open_pinned_directory(non_git_cwd) as (pinned, fd):
        state = git_identity.inspect_worktree_state_at_fd(fd, pinned.path)
        assert state == expected
        with pytest.raises(types.ConflictOrDeniedError) as caught:
            policy.authorize_cwd_for_mux_or_review(
                pinned.path, None, require_git=False, worktree_state=state
            )
        assert caught.value.exit_code == 4
        assert caught.value.code == "broken_git_marker"


def test_git_worktree_fd_preflight_matches_path_for_nonsearchable_git_directory(
    foundation_repo: Path, mux_evidence: MuxEvidence
) -> None:
    dot_git = foundation_repo / ".git"
    dot_git.chmod(0o400)
    try:
        if os.access(dot_git, os.X_OK):
            mux_evidence.blocked(
                "git.worktree.nonsearchable_git_dir",
                "requires permission enforcement on owner read-only directories",
            )
        expected = git_identity.inspect_worktree_state(foundation_repo)
        assert expected.kind is git_identity.WorktreeStateKind.BROKEN_GIT_MARKER
        with safeio.open_pinned_directory(foundation_repo) as (pinned, fd):
            state = git_identity.inspect_worktree_state_at_fd(fd, pinned.path)
        assert state == expected
        with pytest.raises(types.ConflictOrDeniedError) as caught:
            policy.authorize_cwd_for_mux_or_review(
                foundation_repo, None, require_git=False, worktree_state=state
            )
        assert caught.value.exit_code == 4
        assert caught.value.code == "broken_git_marker"
    finally:
        dot_git.chmod(0o700)


@pytest.mark.parametrize("name", ["commondir", "objects", "refs"])
def test_git_worktree_fd_preflight_keeps_git_metadata_io_errors(
    foundation_repo: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    real_lstat = os.lstat

    def fail_metadata(path, *, dir_fd=None):
        if dir_fd is not None and path == name:
            raise OSError(errno.EIO, "unredacted fixture path")
        return real_lstat(path, dir_fd=dir_fd)

    with (
        safeio.open_pinned_directory(foundation_repo) as (pinned, fd),
        monkeypatch.context() as faults,
    ):
        faults.setattr(git_identity.os, "lstat", fail_metadata)
        with pytest.raises(types.PathError) as caught:
            git_identity.inspect_worktree_state_at_fd(fd, pinned.path)
    assert caught.value.exit_code == 6
    assert "unredacted fixture path" not in str(caught.value)


def test_git_worktree_fd_preflight_matches_path_for_searchable_ancestor(
    foundation_repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ancestor = foundation_repo / "searchable"
    cwd = ancestor / "child"
    cwd.mkdir(parents=True)
    ancestor.chmod(0o711)
    try:
        ancestor_stat = ancestor.stat()
        real_open = os.open
        search_flag = getattr(os, "O_PATH", 0) or getattr(os, "O_SEARCH", 0)
        opens: list[int] = []

        def search_only_open(path, flags, *args, dir_fd=None, **kwargs):
            if (
                path == ".."
                and dir_fd is not None
                and os.path.samestat(os.stat("..", dir_fd=dir_fd), ancestor_stat)
            ):
                opens.append(flags)
                # The test owns the 0711 directory. Model access by a non-owner.
                if search_flag and not (flags & search_flag):
                    raise PermissionError(errno.EACCES, "ancestor is searchable only")
            return real_open(path, flags, *args, dir_fd=dir_fd, **kwargs)

        expected = git_identity.inspect_worktree_state(cwd)
        assert expected.kind is git_identity.WorktreeStateKind.VALID_WORKTREE
        with safeio.open_pinned_directory(cwd) as (pinned, fd):
            monkeypatch.setattr(git_identity.os, "open", search_only_open)
            assert git_identity.inspect_worktree_state_at_fd(fd, pinned.path) == expected
        flags = os.O_DIRECTORY | os.O_CLOEXEC
        expected_flags = [flags | os.O_RDONLY]
        if search_flag:
            expected_flags.append(flags | search_flag)
        assert opens == expected_flags
    finally:
        ancestor.chmod(0o700)


@pytest.mark.parametrize(("error", "code"), [(errno.EACCES, 2), (errno.EIO, 6)])
@pytest.mark.parametrize("operation", ["lstat", "fstat", "parent-open", "parent-fstat"])
def test_git_worktree_fd_preflight_classifies_metadata_errors(
    non_git_cwd: Path, monkeypatch: pytest.MonkeyPatch, error: int, code: int, operation: str
) -> None:
    failure = OSError(error, "unredacted fixture path")

    def fail(*args, **kwargs):
        raise failure

    with (
        safeio.open_pinned_directory(non_git_cwd) as (pinned, fd),
        monkeypatch.context() as faults,
    ):
        if operation == "lstat":
            faults.setattr(git_identity.os, "lstat", fail)
        elif operation == "fstat":
            faults.setattr(git_identity.os, "fstat", fail)
        elif operation == "parent-open":
            faults.setattr(git_identity.os, "open", fail)
        else:
            fstat = os.fstat
            cwd_stat = fstat(fd)

            def fail_parent(dir_fd):
                result = fstat(dir_fd)
                return result if os.path.samestat(result, cwd_stat) else fail()

            faults.setattr(git_identity.os, "fstat", fail_parent)

        if operation == "lstat" and code == 2:
            state = git_identity.inspect_worktree_state_at_fd(fd, pinned.path)
            assert state.kind is git_identity.WorktreeStateKind.BROKEN_GIT_MARKER
        else:
            with pytest.raises(types.PathError) as caught:
                git_identity.inspect_worktree_state_at_fd(fd, pinned.path)
            assert caught.value.exit_code == code
            assert "unredacted fixture path" not in str(caught.value)


def test_unborn_branch_repo_remains_valid_worktree(hermetic_env: HermeticEnv) -> None:
    unborn = hermetic_env.root / "unborn"
    unborn.mkdir()
    result = subprocess.run(
        ["git", "init", "-q", "-b", "main", str(unborn)],
        env=hermetic_env.env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    state = git_identity.inspect_worktree_state(unborn)
    assert state.kind is git_identity.WorktreeStateKind.VALID_WORKTREE
    for require_git in (False, True):
        assert policy.authorize_cwd_for_mux_or_review(unborn, None, require_git=require_git) == (
            state.identity
        )


def test_copied_granted_clone_cannot_use_original_grant(
    hermetic_env: HermeticEnv, foundation_repo: Path
) -> None:
    policy.grant_clone(foundation_repo, hermetic_env.env)
    copied = shutil.copytree(foundation_repo, hermetic_env.root / "copied", symlinks=True)
    loaded = config.load_config(foundation_repo, hermetic_env.env)
    assert loaded is not None
    assert (
        policy.authorize_cwd_for_mux_or_review(foundation_repo, loaded, require_git=True)
        is not None
    )
    assert (
        git_identity.inspect_worktree_state(copied).kind
        is git_identity.WorktreeStateKind.VALID_WORKTREE
    )

    for require_git in (False, True):
        with pytest.raises(types.ConflictOrDeniedError) as caught:
            policy.authorize_cwd_for_mux_or_review(copied, loaded, require_git=require_git)
        assert caught.value.exit_code == 4
        assert caught.value.code == "copied_clone_identity_mismatch"
        assert caught.value.hint and "sheba grant" in caught.value.hint


@pytest.mark.parametrize("require_git", [False, True])
def test_mux_review_deny_common_directory_replaced_during_clone_id_read(
    hermetic_env: HermeticEnv,
    foundation_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    require_git: bool,
) -> None:
    policy.grant_clone(foundation_repo, hermetic_env.env)
    loaded = config.load_config(foundation_repo, hermetic_env.env)
    assert loaded is not None
    state = git_identity.inspect_worktree_state(foundation_repo)
    assert state.identity is not None
    common_dir = Path(state.identity.common_dir_realpath)
    original_open = git_identity.open_pinned_directory

    def swap_common_dir(path):
        assert Path(path) == common_dir
        original = common_dir.with_name("original-git-dir")
        common_dir.rename(original)
        shutil.copytree(original, common_dir)
        return original_open(path)

    monkeypatch.setattr(git_identity, "open_pinned_directory", swap_common_dir)
    with pytest.raises(types.ConflictOrDeniedError) as caught:
        policy.authorize_cwd_for_mux_or_review(
            foundation_repo, loaded, require_git=require_git, worktree_state=state
        )
    assert caught.value.exit_code == 4
    assert caught.value.code == "copied_clone_identity_mismatch"
    assert caught.value.hint and "sheba grant" in caught.value.hint


@pytest.mark.parametrize("contents", [b"corrupt-clone-id\n", b"\xff\n"])
def test_mux_review_deny_invalid_clone_id_while_check_can_still_run(
    hermetic_env: HermeticEnv, foundation_repo: Path, contents: bytes
) -> None:
    clone_id = foundation_repo / ".git" / git_identity.CLONE_ID_FILENAME
    clone_id.write_bytes(contents)
    clone_id.chmod(0o600)
    for require_git in (False, True):
        with pytest.raises(types.ConflictOrDeniedError) as caught:
            policy.authorize_cwd_for_mux_or_review(foundation_repo, None, require_git=require_git)
        assert caught.value.exit_code == 4
        assert caught.value.code == "invalid_clone_id"
        assert caught.value.hint and "sheba-clone-id" in caught.value.hint
        assert "sheba grant" in caught.value.hint

    checked = run_sheba_subprocess(["check", "--json"], hermetic_env.env, cwd=foundation_repo)
    assert checked.returncode == 0, (checked.stdout, checked.stderr)


def test_mux_review_exposes_copied_linked_worktree_denial(
    hermetic_env: HermeticEnv, foundation_repo: Path
) -> None:
    linked = add_linked_worktree(
        foundation_repo, hermetic_env.root / "linked", env=hermetic_env.env
    )
    copied = shutil.copytree(linked, hermetic_env.root / "copied-linked")
    identity = git_identity.resolve_worktree_identity(copied)
    assert identity is not None and not identity.reverse_gitdir_valid
    state = git_identity.WorktreeState(git_identity.WorktreeStateKind.VALID_WORKTREE, identity)
    for require_git in (False, True):
        with pytest.raises(types.ConflictOrDeniedError) as caught:
            policy.authorize_cwd_for_mux_or_review(
                copied, None, require_git=require_git, worktree_state=state
            )
        assert caught.value.exit_code == 4
        assert caught.value.code == "copied_linked_worktree"
        assert caught.value.hint and "git worktree add" in caught.value.hint


_PRIVATE_CONFIG = """
[providers.first]
protocol = "openai-compatible"
auth_kind = "api-key"
base_url = "https://first.example.invalid/v1"
env_var = "FIRST_TOKEN"

[providers.shared]
protocol = "openai-compatible"
auth_kind = "api-key"
base_url = "https://shared.example.invalid/v1"
env_var = "OVERLAP_TOKEN"

[mcp_env.overlap]
env_var = "OVERLAP_TOKEN"

[providers.gateway]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://gateway.example.invalid/mcp"

[mcp_env.restricted]
env_var = "RESTRICTED_TOKEN"
hosts = ["codex"]

[mcps.restricted]
transport = "streamable-http"
endpoint_ref = "gateway"
env_ref = "restricted"
hosts = ["codex"]

[mcps.direct]
transport = "stdio"
command = "/opt/bin/mcp-wrapper"
env_var = "DIRECT_TOKEN"
"""


@pytest.mark.parametrize(
    ("scopes", "expected"),
    [
        ((), {"FIRST_TOKEN", "OVERLAP_TOKEN", "RESTRICTED_TOKEN", "DIRECT_TOKEN"}),
        (
            ("provider:first", "provider:shared", "mcp:restricted", "mcp_env:direct"),
            {"OVERLAP_TOKEN", "RESTRICTED_TOKEN", "DIRECT_TOKEN"},
        ),
        (
            (
                "provider:first",
                "provider:shared",
                "mcp_env:overlap",
                "mcp:restricted",
                "mcp_env:restricted",
                "mcp:direct",
            ),
            {"RESTRICTED_TOKEN", "DIRECT_TOKEN"},
        ),
        (
            ("mcp_env:restricted", "provider:gateway"),
            {"FIRST_TOKEN", "OVERLAP_TOKEN", "RESTRICTED_TOKEN", "DIRECT_TOKEN"},
        ),
        (
            (
                "provider:first",
                "provider:shared",
                "mcp_env:overlap",
                "mcp:restricted",
                "mcp_env:restricted",
                "provider:gateway",
                "mcp:direct",
                "mcp_env:direct",
            ),
            set(),
        ),
        (("*",), set()),
    ],
)
def test_env_scrub_requires_every_scope_referencing_each_name(
    hermetic_env: HermeticEnv,
    foundation_repo: Path,
    non_git_cwd: Path,
    scopes: tuple[str, ...],
    expected: set[str],
) -> None:
    hermetic_env.write_host_toml(_CONFIG_V1 + _PRIVATE_CONFIG)
    if scopes:
        policy.grant_clone(foundation_repo, hermetic_env.env, raw_scopes=scopes)
    loaded = config.load_config(foundation_repo, hermetic_env.env)
    assert loaded is not None

    assert policy.compute_unauthorized_env_names_for_cwd(foundation_repo, loaded) == expected
    assert policy.compute_unauthorized_env_names_for_cwd(non_git_cwd, loaded) == {
        "FIRST_TOKEN",
        "OVERLAP_TOKEN",
        "RESTRICTED_TOKEN",
        "DIRECT_TOKEN",
    }


@pytest.mark.parametrize(
    ("scopes", "scrubbed"),
    [
        ((), {"ENDPOINT_TOKEN", "LOCAL_TOKEN"}),
        (("provider:endpoint",), {"LOCAL_TOKEN"}),
        (("mcp_env:local",), {"ENDPOINT_TOKEN"}),
        (("provider:endpoint", "mcp_env:local"), set()),
    ],
)
def test_env_scrub_for_public_mcp_only_requires_private_dependency_scopes(
    hermetic_env: HermeticEnv,
    foundation_repo: Path,
    scopes: tuple[str, ...],
    scrubbed: set[str],
) -> None:
    hermetic_env.write_host_toml(
        _CONFIG_V1
        + """
[providers.endpoint]
protocol = "openai-compatible"
auth_kind = "api-key"
base_url = "https://endpoint.example.invalid/mcp"
env_var = "ENDPOINT_TOKEN"
visibility = "granted-projects"

[mcp_env.local]
env_var = "LOCAL_TOKEN"
visibility = "granted-projects"

[mcps.http]
transport = "streamable-http"
endpoint_ref = "endpoint"
visibility = "public"

[mcps.local]
transport = "stdio"
command = "/opt/bin/mcp-wrapper"
env_ref = "local"
visibility = "public"
"""
    )
    if scopes:
        policy.grant_clone(foundation_repo, hermetic_env.env, raw_scopes=scopes)
    loaded = config.load_config(foundation_repo, hermetic_env.env)
    assert loaded is not None
    assert policy.compute_unauthorized_env_names_for_cwd(foundation_repo, loaded) == scrubbed


def test_mux_adapters_share_backend_neutral_signatures() -> None:
    parameters = {
        "status": "self",
        "open_pane": "self argv cwd split size title focus env scrub_env_names",
        "open_window": "self argv cwd title focus env scrub_env_names",
        "open_editor": (
            "self path line col target_mode split size title focus cwd editor_binary "
            "env scrub_env_names"
        ),
        "run_visible": "self argv cwd target_mode split size title focus wait env scrub_env_names",
        "focus": "self pane_id",
        "close": "self pane_id",
    }
    for operation, names in parameters.items():
        contract = signature(getattr(mux_base.MuxAdapter, operation))
        assert tuple(contract.parameters) == tuple(names.split())
        for adapter in (mux_base.FakeMuxAdapter, mux_zellij.ZellijAdapter):
            assert issubclass(adapter, mux_base.MuxAdapter)
            assert signature(getattr(adapter, operation)) == contract


def test_fake_mux_adapter_all_operations(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    caller = tmp_path / "caller:with-colon"
    editor = caller / "tools" / "nvim"
    editor.parent.mkdir(parents=True)
    editor.touch(mode=0o700)
    cwd = tmp_path / "workspace"
    cwd.mkdir()
    file = cwd / "-notes | 'quoted'"
    file.touch()
    env = {"PATH": "./tools"}
    monkeypatch.chdir(caller)

    adapter: mux_base.MuxAdapter = mux_base.FakeMuxAdapter()
    assert adapter.status().panes == ()
    argv = ["fixture", "literal | argument", "NAME=value"]
    pane = adapter.open_pane(argv, cwd, title="build")
    window = adapter.open_window(argv, cwd, title="logs", focus=False)
    status = adapter.status()
    assert status.available
    assert status.sessions[0].pane_count == status.sessions[0].window_count == 2
    assert [summary.focused for summary in status.panes] == [True, False]
    assert pane.window_id != window.window_id

    with patch.object(adapter, "open_window", wraps=adapter.open_window) as open_window:
        edit = adapter.open_editor(
            file.name,
            line=9,
            col=2,
            target_mode=types.MuxTargetMode.WINDOW,
            cwd=cwd,
            title="editor",
            focus=False,
            env=env,
            scrub_env_names=("FIXTURE_PRIVATE",),
        )
    open_window.assert_called_once_with(
        [str(editor), "-c", "call cursor(9,2)", "--", str(file)],
        cwd,
        title="editor",
        focus=False,
        env=env,
        scrub_env_names=("FIXTURE_PRIVATE",),
    )
    adapter.focus(window)
    with patch.object(adapter, "open_pane", wraps=adapter.open_pane) as open_pane:
        run, outcome = adapter.run_visible(
            argv, cwd, split=types.MuxSplitDirection.BELOW, size=30, env=env
        )
    open_pane.assert_called_once_with(
        argv,
        cwd,
        split=types.MuxSplitDirection.BELOW,
        size=30,
        title=None,
        focus=True,
        env=env,
        scrub_env_names=(),
    )
    assert run is not None and run.window_id == window.window_id
    assert outcome is None
    waited, outcome = adapter.run_visible(argv, cwd, wait=True)
    assert waited is not None and outcome == mux_base.VisibleRunOutcome(
        types.VisibleRunStatus.EXITED, waited, exit_code=0
    )
    adapter.focus(replace(edit, window_id=None))
    assert [summary.pane_id for summary in adapter.status().panes if summary.focused] == [edit]
    adapter.close(edit)
    assert [summary.pane_id for summary in adapter.status().panes] == [pane, window, run, waited]
    with pytest.raises(types.HostUnavailableError) as caught:
        adapter.focus(edit)
    assert caught.value.exit_code is types.ExitCode.HOST_UNAVAILABLE


@pytest.mark.parametrize("source", list(types.MuxSelectionSource))
def test_mux_status_carries_selection_source(source: types.MuxSelectionSource) -> None:
    status = mux_base.FakeMuxAdapter(selection_source=source).status()
    assert status.selection_source is source
    assert status.to_public_dict()["selection_source"] == source.value


@pytest.mark.parametrize(
    "operation",
    ("status", "open_pane", "open_window", "open_editor", "run_visible", "focus", "close"),
)
def test_zellij_operations_fail_closed(operation: str, tmp_path: Path) -> None:
    adapter: mux_base.MuxAdapter = mux_zellij.ZellijAdapter()
    assert adapter.backend is types.MuxBackendId.ZELLIJ
    assert adapter.capabilities == mux_base.MuxCapabilities(False, False, False)
    pane = mux_base.PaneId(
        adapter.backend, "fixture-server", "fixture-session", "pane-1", "window-1"
    )
    args = {
        "status": (),
        "open_pane": (["fixture"], tmp_path),
        "open_window": (["fixture"], tmp_path),
        "open_editor": (tmp_path / "missing",),
        "run_visible": (["fixture"], tmp_path),
        "focus": (pane,),
        "close": (pane,),
    }
    with pytest.raises(types.HostUnavailableError) as caught:
        getattr(adapter, operation)(*args[operation])
    assert str(caught.value) == "zellij backend is reserved and not implemented in v0.3"
    assert caught.value.code == "backend_unimplemented"
    assert caught.value.exit_code is types.ExitCode.HOST_UNAVAILABLE


@pytest.mark.parametrize("operation", ("focus", "close"))
@pytest.mark.parametrize(
    ("field", "wrong_value"),
    (
        ("backend", types.MuxBackendId.REX),
        ("server_instance", "another-server"),
        ("session", "another-session"),
        ("window_id", "another-window"),
    ),
)
def test_fake_mux_rejects_mismatched_pane_scope(
    tmp_path: Path, operation: str, field: str, wrong_value: str
) -> None:
    adapter = mux_base.FakeMuxAdapter(backend=types.MuxBackendId.TMUX)
    pane = adapter.open_pane(["fixture"], tmp_path, focus=False)
    adapter.open_window(["fixture"], tmp_path)
    before = adapter.status()

    with pytest.raises(types.ConflictOrDeniedError) as caught:
        getattr(adapter, operation)(replace(pane, **{field: wrong_value}))
    assert caught.value.exit_code is types.ExitCode.CONFLICT_OR_DENIED
    assert adapter.status() == before


@pytest.mark.parametrize("title", (None, "Build | shell", "研发", "x" * 128))
def test_mux_title_accepts_printable_labels(title: str | None) -> None:
    mux_base.validate_mux_title(title)


@pytest.mark.parametrize(
    "title", ("", "x" * 129, "-flag", "line\nfeed", "bell\x07", "c1\x9b", _SECRET_LABEL, "ab" * 20)
)
def test_mux_title_rejects_unsafe_labels(title: str) -> None:
    with pytest.raises(types.InvalidInputError) as caught:
        mux_base.validate_mux_title(title)
    assert caught.value.exit_code is types.ExitCode.INVALID_INPUT_OR_SECURITY
    assert _SECRET_LABEL not in str(caught.value)


@pytest.mark.parametrize("directory", ("/tmp", "/tmp/mux:fixture"))
def test_mux_redacts_tmux_socket_before_appending_pid_and_preserves_scope(
    tmp_path: Path, directory: str
) -> None:
    socket_basename = "0123456789abcdef" * 2 + "01234567"
    socket_path = f"{directory}/{socket_basename}"
    identity = f"{socket_path}:4321"
    redacted_identity = f"{directory}/<redacted>:4321"
    adapter = mux_base.FakeMuxAdapter(backend=types.MuxBackendId.TMUX, server_instance=identity)
    pane, _ = adapter.run_visible(["fixture"], tmp_path, focus=False)
    assert pane is not None
    status = adapter.status()
    observed = replace(
        status,
        socket_path=socket_path,
        sessions=(replace(status.sessions[0], label=_SECRET_LABEL),),
        panes=(replace(status.panes[0], title=_SECRET_LABEL, cwd=f"/tmp/{socket_basename}/repo"),),
    )

    public = observed.to_public_dict()
    assert mux_base.redact_server_instance(types.MuxBackendId.TMUX, identity) == redacted_identity
    assert public["server_instance"] == redacted_identity
    assert public["socket_path"] == f"{directory}/<redacted>"
    assert public["sessions"][0]["label"] == "<redacted>"
    assert public["panes"][0] == {
        "pane_id": pane.to_dict(redact=True),
        "title": "<redacted>",
        "cwd": "/tmp/<redacted>/repo",
        "focused": False,
    }
    assert pane.to_dict(redact=True)["server_instance"] == redacted_identity
    assert pane.to_dict(redact=False)["server_instance"] == pane.server_instance == identity
    rendered = json.dumps(public)
    assert socket_basename not in rendered and _SECRET_LABEL not in rendered

    for operation in (adapter.focus, adapter.close):
        with pytest.raises(types.ConflictOrDeniedError):
            operation(replace(pane, server_instance=redacted_identity))
    assert adapter.status() == status
    adapter.focus(pane)
    assert adapter.status().panes[0].focused is True
    adapter.close(pane)
    assert adapter.status().panes == ()


def test_mux_redacts_secret_non_tmux_server_identities() -> None:
    backend = types.MuxBackendId.REX
    assert mux_base.redact_server_instance(backend, _SECRET_LABEL) == "<redacted>"
    assert mux_base.redact_server_instance(backend, "/tmp/" + "ab" * 20) == "/tmp/<redacted>"
    assert mux_base.redact_server_instance(backend, "fixture-server") == "fixture-server"


@pytest.mark.parametrize(
    ("raw", "filename", "line", "col"),
    (
        ("notes", "notes", None, None),
        ("notes:10", "notes:10", None, None),
        ("notes:0", "notes:0", None, None),
        ("notes:42", "notes", 42, 1),
        ("notes:10:5", "notes", 10, 5),
        ("section:notes:8", "section:notes", 8, 1),
        ("notes:10:8:2", "notes:10", 8, 2),
        ("-notes:3", "-notes", 3, 1),
    ),
)
def test_parse_mux_open_target_resolves_literal_then_cursor(
    tmp_path: Path, raw: str, filename: str, line: int | None, col: int | None
) -> None:
    root = tmp_path.resolve()
    (root / "notes").touch()
    path = root / filename
    path.touch()
    assert mux_base.parse_open_target_spec(raw, root) == (path, line, col)
    assert mux_base.parse_open_target_spec(str(root / raw), root) == (path, line, col)


@pytest.mark.parametrize(
    "raw",
    (
        "notes:0",
        "notes:-1",
        "notes:",
        "notes:line",
        "notes:0:2",
        "notes:-1:2",
        "notes:1:0",
        "notes:1:-2",
        "notes:1:",
        "notes:1:two",
        "notes::2",
    ),
)
def test_parse_mux_open_target_rejects_invalid_cursor(tmp_path: Path, raw: str) -> None:
    root = tmp_path.resolve()
    (root / "notes").touch()
    with pytest.raises(types.ShebaError) as caught:
        mux_base.parse_open_target_spec(raw, root)
    assert caught.value.exit_code is types.ExitCode.INVALID_INPUT_OR_SECURITY


@pytest.mark.parametrize("kind", ("symlink", "hardlink", "escaping-symlink"))
def test_parse_mux_open_target_rejects_literal_link_without_falling_back(
    tmp_path: Path, kind: str
) -> None:
    parent = tmp_path.resolve()
    root = parent / "workspace"
    root.mkdir()
    (root / "notes").touch()
    outside = parent / "outside"
    outside.touch()
    literal = root / "notes:6"
    if kind == "hardlink":
        os.link(outside, literal)
    else:
        literal.symlink_to(outside if kind == "escaping-symlink" else root / "notes")

    with pytest.raises(types.ShebaError) as caught:
        mux_base.parse_open_target_spec(literal.name, root)
    expected = 4 if kind == "escaping-symlink" else 2
    assert caught.value.exit_code == expected


def test_mux_editor_argv_uses_caller_path_and_configured_binary(tmp_path: Path) -> None:
    caller = tmp_path / "caller:with-colon"
    nvim = caller / "bin" / "nvim"
    nvim.parent.mkdir(parents=True)
    nvim.touch(mode=0o700)
    configured = tmp_path / "configured-nvim"
    configured.touch(mode=0o700)
    name = "-notes | 'literal'"
    options = {"caller_env": {"PATH": "./bin"}, "caller_cwd": caller}

    assert mux_base.build_open_editor_argv(name, **options) == [str(nvim), "--", str(caller / name)]
    assert mux_base.build_open_editor_argv(name, line=12, **options) == [
        str(nvim),
        "-c",
        "call cursor(12,1)",
        "--",
        str(caller / name),
    ]
    assert mux_base.build_open_editor_argv(
        name, line=12, col=3, editor_binary=str(configured), **options
    ) == [str(configured), "-c", "call cursor(12,3)", "--", str(caller / name)]


@pytest.mark.parametrize("backend", [types.MuxBackendId.REX, types.MuxBackendId.TMUX])
def test_mux_factory_open_editor_precedence(
    hermetic_env: HermeticEnv, tmp_path: Path, backend: types.MuxBackendId
) -> None:
    from sheba.mux import create_mux_adapter

    path_editor = tmp_path / "nvim"
    configured_editor = tmp_path / "configured-nvim"
    explicit_editor = tmp_path / "explicit-nvim"
    for editor in (path_editor, configured_editor, explicit_editor):
        editor.touch(mode=0o700)
    target = tmp_path / "notes"
    target.touch()
    env = hermetic_env.env | {"PATH": str(tmp_path)}
    machine = _machine(hermetic_env, f'[mux]\neditor_binary = "{configured_editor}"\n')
    pane = mux_base.PaneId(backend, "server", "session", "pane")
    for binding, override, expected in (
        (machine, None, configured_editor),
        (machine, str(explicit_editor), explicit_editor),
        (replace(machine, mux=None), None, path_editor),
    ):
        adapter, _ = create_mux_adapter(backend, binding, env, caller_cwd=tmp_path)
        with patch.object(adapter, "open_pane", return_value=pane) as open_pane:
            assert adapter.open_editor(target, editor_binary=override) == pane
        assert open_pane.call_args.args == ([str(expected), "--", str(target)], str(tmp_path))


@pytest.mark.parametrize("backend", [types.MuxBackendId.REX, types.MuxBackendId.TMUX])
@pytest.mark.parametrize("cwd", [None, Path("project")])
def test_open_editor_defaults_to_adapter_env_and_caller_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, backend: types.MuxBackendId, cwd: Path | None
) -> None:
    from sheba.mux.rex import RexAdapter
    from sheba.mux.tmux import TmuxAdapter

    caller = tmp_path / "caller"
    editor = caller / "tools" / "nvim"
    editor.parent.mkdir(parents=True)
    editor.touch(mode=0o700)
    launch_cwd = caller if cwd is None else caller / cwd
    launch_cwd.mkdir(exist_ok=True)
    (tmp_path / "project").mkdir()
    target = launch_cwd / "README.md"
    target.touch()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", str(tmp_path / "ambient-tools"))

    env = {"PATH": "./tools", "CALLER_ONLY_PUBLIC": MARKER_CALLER_ENV}
    adapter_type = RexAdapter if backend is types.MuxBackendId.REX else TmuxAdapter
    adapter = adapter_type(env=env, caller_cwd=caller)
    pane = mux_base.PaneId(backend, "server", "session", "pane")
    with patch.object(adapter, "open_pane", return_value=pane) as open_pane:
        assert adapter.open_editor(target.name, cwd=cwd) == pane
    assert open_pane.call_args.args == ([str(editor), "--", str(target)], str(launch_cwd))
    assert open_pane.call_args.kwargs["env"] == env


@pytest.mark.parametrize("configured", (False, True))
@pytest.mark.parametrize("present", (False, True))
def test_mux_editor_argv_fails_if_selected_binary_unavailable(
    tmp_path: Path, configured: bool, present: bool
) -> None:
    nvim = tmp_path / "nvim"
    override = tmp_path / "configured-nvim"
    candidate = override if configured else nvim
    if configured:
        nvim.touch(mode=0o700)
    if present:
        candidate.touch(mode=0o600)
    with pytest.raises(types.HostUnavailableError) as caught:
        mux_base.build_open_editor_argv(
            tmp_path / "notes",
            editor_binary=str(override) if configured else None,
            caller_env={"PATH": ""},
            caller_cwd=tmp_path,
        )
    assert caught.value.exit_code is types.ExitCode.HOST_UNAVAILABLE


@pytest.mark.parametrize(
    ("line", "col"), ((0, None), (True, None), (None, 1), (1, 0), (1, "2) | quit"))
)
def test_mux_editor_argv_requires_positive_integer_cursor(
    tmp_path: Path, line: int | None, col: int | str | None
) -> None:
    with pytest.raises(types.InvalidInputError) as caught:
        mux_base.build_open_editor_argv(
            tmp_path / "notes", line=line, col=col, caller_env={}, caller_cwd=tmp_path
        )
    assert caught.value.exit_code is types.ExitCode.INVALID_INPUT_OR_SECURITY


@pytest.mark.parametrize(
    ("status", "fields", "expected"),
    (
        (types.VisibleRunStatus.EXITED, {"exit_code": 17}, types.ExitCode.SUCCESS),
        (types.VisibleRunStatus.SIGNALED, {"signal": "SIGTERM"}, types.ExitCode.SUCCESS),
        (
            types.VisibleRunStatus.SPAWN_FAILED,
            {"error_code": "spawn_failed", "error_errno": 2},
            types.ExitCode.HOST_UNAVAILABLE,
        ),
        (types.VisibleRunStatus.CLOSED_EXTERNALLY, {}, types.ExitCode.IO_OR_CORRUPT_STATE),
        (types.VisibleRunStatus.SERVER_DISCONNECTED, {}, types.ExitCode.IO_OR_CORRUPT_STATE),
        (types.VisibleRunStatus.INDETERMINATE, {}, types.ExitCode.IO_OR_CORRUPT_STATE),
    ),
)
def test_visible_run_outcome_preserves_semantic_exit_code(
    status: types.VisibleRunStatus, fields: dict[str, int | str], expected: types.ExitCode
) -> None:
    outcome = mux_base.VisibleRunOutcome(status, None, **fields)
    assert outcome.cli_exit_code is expected
    assert outcome.to_public_dict() == {
        "status": status.value,
        "exit_code": None,
        "signal": None,
        "error_code": None,
        "error_errno": None,
        **fields,
    }


def test_mux_runtime_records_are_frozen(tmp_path: Path) -> None:
    adapter = mux_base.FakeMuxAdapter()
    pane, outcome = adapter.run_visible(["fixture"], tmp_path, wait=True)
    status = adapter.status()
    assert pane is not None and outcome is not None
    for record, field in (
        (status, "backend"),
        (status.capabilities, "wait_exit_code"),
        (status.versions, "cli_version"),
        (status.sessions[0], "label"),
        (status.panes[0], "title"),
        (pane, "server_instance"),
        (outcome, "exit_code"),
    ):
        with pytest.raises(FrozenInstanceError):
            setattr(record, field, None)


# ---------------------------------------------------------------------------
# T009 (selector precedence) & T010 (L1 _exec + fake Rex/tmux + CLI fault tests)
# ---------------------------------------------------------------------------


def _bind_private_unix_socket(path: Path, mode: int = 0o600) -> socket.socket:
    path.parent.mkdir(parents=True, exist_ok=True)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(str(path))
    os.chmod(path, mode)
    sock.listen(1)
    return sock


def _write_exec_script(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n" + body, encoding="utf-8")
    os.chmod(path, 0o700)
    return path


def _cli_with_inherited_sigchld(
    cwd: Path, env: Mapping[str, str], *args: str, concurrent: bool = False
) -> subprocess.CompletedProcess[str]:
    check = f"""
import signal, sys, threading
from sheba.cli import main

assert signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN
if {concurrent!r}:
    ready = threading.Event()
    worker = threading.Thread(target=ready.wait, daemon=True)
    worker.start()
try:
    rc = main(sys.argv[1:])
finally:
    assert signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN
    if {concurrent!r}:
        ready.set()
        worker.join()
raise SystemExit(rc)
"""
    bootstrap = """
import os, signal, sys

signal.signal(signal.SIGCHLD, signal.SIG_IGN)
os.execv(sys.executable, [sys.executable, "-B", "-c", *sys.argv[1:]])
"""
    return subprocess.run(
        [sys.executable, "-B", "-c", bootstrap, check, *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        start_new_session=True,
        timeout=12,
    )


def _direct_exec_wrapper(argv: Sequence[str]) -> list[str]:
    idx = list(argv).index("--endpoint")
    sub = list(argv[idx:])
    src_dir = _HELPER_IMPORT_ROOT
    return [
        sys.executable,
        "-B",
        "-I",
        "-c",
        (
            f"import sys; sys.path.insert(0, {src_dir!r}); "
            "from sheba.mux.exec_helper import exec_entrypoint; "
            "raise SystemExit(exec_entrypoint(sys.argv[1:]))"
        ),
        *sub,
    ]


@pytest.mark.parametrize(
    ("cli_backend", "cfg_backend", "env", "expected"),
    [
        (
            "rex",
            types.MuxBackendId.TMUX,
            {"TMUX": "/tmp/a,1,0"},
            (types.MuxBackendId.REX, types.MuxSelectionSource.CLI),
        ),
        (
            "zellij",
            types.MuxBackendId.REX,
            {"REX_SERVER": "/tmp/rex.sock"},
            (types.MuxBackendId.ZELLIJ, types.MuxSelectionSource.CLI),
        ),
        (
            None,
            types.MuxBackendId.REX,
            {"TMUX": "/tmp/a,1,0"},
            (types.MuxBackendId.REX, types.MuxSelectionSource.MACHINE_CONFIG),
        ),
        (
            None,
            types.MuxBackendId.ZELLIJ,
            {},
            (types.MuxBackendId.ZELLIJ, types.MuxSelectionSource.MACHINE_CONFIG),
        ),
        (
            None,
            None,
            {"REX_SERVER": "/tmp/rex.sock"},
            (types.MuxBackendId.REX, types.MuxSelectionSource.ACTIVE_CONTEXT),
        ),
        (
            None,
            None,
            {"REX_BLOCK": "block:1"},
            (types.MuxBackendId.REX, types.MuxSelectionSource.ACTIVE_CONTEXT),
        ),
        (
            None,
            None,
            {"TERM_PROGRAM": "rex"},
            (types.MuxBackendId.REX, types.MuxSelectionSource.ACTIVE_CONTEXT),
        ),
        (
            None,
            None,
            {"TMUX": "/tmp/a,1,0"},
            (types.MuxBackendId.TMUX, types.MuxSelectionSource.ACTIVE_CONTEXT),
        ),
        (
            None,
            None,
            {},
            (types.MuxBackendId.TMUX, types.MuxSelectionSource.DEFAULT),
        ),
    ],
)
def test_select_backend_canonical_precedence(
    cli_backend: str | None,
    cfg_backend: types.MuxBackendId | None,
    env: dict[str, str],
    expected: tuple[types.MuxBackendId, types.MuxSelectionSource],
) -> None:
    from sheba import mux

    machine = (
        types.MachineConfig(mux=types.MuxConfig(backend=cfg_backend))
        if cfg_backend is not None
        else None
    )
    assert mux.select_backend(cli_backend, machine, env) == expected


@pytest.mark.parametrize(
    "rex_key",
    ("REX_SERVER", "REX_BLOCK", "TERM_PROGRAM"),
)
def test_select_backend_rejects_ambiguous_nested_rex_and_tmux_context(rex_key: str) -> None:
    from sheba import mux

    env = {"TMUX": "/tmp/tmux.sock,123,0", rex_key: "rex" if rex_key == "TERM_PROGRAM" else "val"}
    with pytest.raises(types.HostUnavailableError) as caught:
        mux.select_backend(None, None, env)
    assert caught.value.code == "ambiguous_mux_context"
    assert caught.value.exit_code is types.ExitCode.HOST_UNAVAILABLE


@pytest.mark.parametrize(
    ("backend", "fault", "code", "action"),
    [
        ("rex", "binary", "rex_unavailable", "configure [mux.rex].binary"),
        ("tmux", "binary", "mux_binary_unavailable", "configure [mux.tmux].binary"),
        ("rex", "no-socket", "mux_server_unavailable", "start the selected private rex server"),
        ("tmux", "no-socket", "mux_server_unavailable", "start the selected private tmux server"),
        ("rex", "no-response", "mux_server_unavailable", "start the selected private rex server"),
        ("tmux", "no-response", "mux_server_unavailable", "start the selected private tmux server"),
        ("zellij", "reserved", "backend_unimplemented", "choose --backend rex or --backend tmux"),
    ],
)
def test_explicit_mux_availability_errors_give_redacted_guidance(
    backend: str,
    fault: str,
    code: str,
    action: str,
    v03_env: HermeticEnv,
    non_git_cwd: Path,
    short_socket_dir: Path,
    tmp_path: Path,
) -> None:
    other = "tmux" if backend == "rex" else "rex"
    socket_path = short_socket_dir / f"{_SECRET_LABEL}.sock"
    calls, fallback_calls = tmp_path / "calls", tmp_path / "fallback-calls"
    fallback = _write_exec_script(
        tmp_path / "fallback", f"from pathlib import Path\nPath({str(fallback_calls)!r}).touch()\n"
    )
    binary = tmp_path / _SECRET_LABEL
    if fault in {"no-socket", "no-response"}:
        _write_exec_script(
            binary,
            f"""
import json, sys
from pathlib import Path
with Path({str(calls)!r}).open('a') as sink:
    sink.write(json.dumps(sys.argv[1:]) + '\\n')
sys.stderr.write({repr(_SECRET_LABEL)})
raise SystemExit(4)
""",
        )
    config_text = (
        _CONFIG_V1
        + f'[mux]\nbackend = "{other}"\n'
        + f'[mux.{other}]\nbinary = "{fallback}"\nsocket = "{socket_path}"\n'
    )
    if backend != "zellij":
        config_text += f'[mux.{backend}]\nbinary = "{binary}"\nsocket = "{socket_path}"\n'
    v03_env.write_host_toml(config_text)
    with ExitStack() as resources:
        if fault in {"binary", "no-response", "reserved"}:
            resources.enter_context(_bind_private_unix_socket(socket_path))
        for json_mode in (False, True):
            run = run_sheba_subprocess(
                ["mux", "status", "--backend", backend, *(["--json"] if json_mode else [])],
                env=v03_env.env,
                cwd=non_git_cwd,
            )
            if json_mode:
                _assert_cli_error(run, 5, code)
                message = json.loads(run.stderr)["error"]["message"]
            else:
                assert run.returncode == 5 and run.stdout == ""
                assert run.stderr.startswith("sheba: ")
                message = run.stderr
            assert action in message.lower()
            assert _SECRET_LABEL not in run.stderr
        assert not fallback_calls.exists()
        if fault == "no-response":
            observed = [json.loads(line) for line in calls.read_text().splitlines()]
            assert len(observed) == 2
            for command in observed:
                if backend == "rex":
                    assert command[0] == "--autostart=false" and command[-3:] == [
                        "server",
                        "status",
                        "--json",
                    ]
                else:
                    assert command[2] == "display-message"
        else:
            assert not calls.exists()
        if fault == "no-socket":
            assert not socket_path.exists()


def test_isolated_exec_connect_does_not_load_target_runtime() -> None:
    program = """
import sys

sys.path.append(sys.argv[1])
from sheba.mux.exec_helper import exec_entrypoint

before_connect = None
def observe(event, args):
    global before_connect
    if event == "socket.connect":
        before_connect = {"ctypes", "json", "signal", "sheba._safe_write"} & sys.modules.keys()
        raise ConnectionRefusedError

sys.addaudithook(observe)
assert exec_entrypoint(["--endpoint", "/tmp/probe.sock", "--id", "a" * 32]) == 6
assert before_connect == set(), before_connect
"""
    result = subprocess.run(
        [sys.executable, "-B", "-I", "-S", "-c", program, _HELPER_IMPORT_ROOT],
        env={},
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr


def test_exec_launcher_preserves_venv_symlink_and_checks_installed_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    venv_dir = tmp_path / "fake-venv" / "bin"
    venv_dir.mkdir(parents=True)
    fake_py = venv_dir / "python"
    fake_py.symlink_to(sys.executable)
    monkeypatch.setattr(sys, "executable", str(fake_py))
    _exec_parent._probe_isolated_module_import.cache_clear()
    _exec_parent._verify_isolated_bootstrap.cache_clear()

    with (
        patch.object(_exec_parent, "_probe_isolated_module_import") as fallback,
        patch.object(_exec_parent.subprocess, "run", wraps=subprocess.run) as probe,
    ):
        argv, abs_py, pkg_root = exec_helper.resolve_exec_launcher("/tmp/s.sock", "a" * 32)
        exec_helper.resolve_exec_launcher("/tmp/other.sock", "b" * 32)
        fallback.assert_not_called()
        assert probe.call_count == 1
        assert list(probe.call_args.args[0]) == argv[:7]
        assert probe.call_args.kwargs["env"] == {}
    assert abs_py == str(fake_py)
    assert argv[:5] == [str(fake_py), "-B", "-I", "-S", "-c"]
    assert pkg_root == exec_helper._expected_package_root()
    assert argv[6:] == [os.path.dirname(pkg_root), "--endpoint", "/tmp/s.sock", "--id", "a" * 32]

    rejection = types.StateIOError("package parent was rejected", code="exec_launcher_error")
    monkeypatch.setattr(_exec_parent, "_bootstrap_package_parent", Mock(side_effect=rejection))
    with patch.object(_exec_parent, "_probe_isolated_module_import", return_value=True) as probe:
        argv2, abs_py2, pkg_root2 = exec_helper.resolve_exec_launcher("/tmp/s.sock", "b" * 32)
        probe.assert_called_once_with(str(fake_py), pkg_root)
    assert abs_py2 == str(fake_py)
    assert pkg_root2 == pkg_root
    assert argv2[:6] == [str(fake_py), "-B", "-I", "-m", "sheba", "_exec"]
    assert argv2[6:] == ["--endpoint", "/tmp/s.sock", "--id", "b" * 32]
    with (
        patch.object(_exec_parent, "_probe_isolated_module_import", return_value=False),
        pytest.raises(types.StateIOError) as denied,
    ):
        exec_helper.resolve_exec_launcher("/tmp/s.sock", "b" * 32)
    assert denied.value is rejection


@pytest.mark.parametrize("suffix", [b"\r", b"\xff"], ids=["carriage-return", "raw-byte"])
def test_exec_launcher_preserves_package_path_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, suffix: bytes, mux_evidence: MuxEvidence
) -> None:
    package = tmp_path / os.fsdecode(b"prefix-" + suffix) / "sheba"
    try:
        package.parent.mkdir()
    except OSError as exc:
        if exc.errno in (errno.EILSEQ, errno.EINVAL):
            mux_evidence.blocked("exec_package_path_bytes", "filesystem rejects this path")
        raise
    shutil.copytree(exec_helper._expected_package_root(), package)
    root = str(package.resolve())
    monkeypatch.setattr(_exec_parent, "_expected_package_root", lambda: root)
    argv, _, origin = exec_helper.resolve_exec_launcher("/tmp/unused.sock", "a" * 32)
    assert origin == root
    assert argv[6] == str(package.resolve().parent)


@pytest.mark.parametrize("disposable", [False, True])
def test_exec_launcher_interrupt_cleans_bound_socket(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, disposable: bool
) -> None:
    directory = tmp_path / "short" if disposable else tmp_path
    directory.mkdir(mode=0o700, exist_ok=True)
    endpoint = directory / "s"
    monkeypatch.setattr(
        safeio,
        "allocate_short_unix_socket_path",
        lambda _: (endpoint, directory if disposable else None),
    )

    def interrupt(*args: object, **kwargs: object) -> None:
        assert endpoint.is_socket()
        raise KeyboardInterrupt

    monkeypatch.setattr(_exec_parent, "_verify_isolated_bootstrap", interrupt)
    session = exec_helper.ExecSession(tmp_path)
    with pytest.raises(KeyboardInterrupt), session:
        pytest.fail("interrupted setup entered the session")
    assert session._listener is None
    assert not endpoint.exists()
    assert directory.exists() is not disposable


@pytest.mark.parametrize("fallback", [False, True], ids=["bootstrap", "installed"])
def test_exec_launcher_rejects_failed_probe_with_ignored_sigchld(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fallback: bool
) -> None:
    origin = exec_helper._expected_package_root()
    python = _write_exec_script(tmp_path / "python", f"print({origin!r})\nraise SystemExit(9)\n")
    monkeypatch.setattr(sys, "executable", str(python))
    if fallback:
        rejection = types.StateIOError("package parent unavailable", code="exec_launcher_error")
        monkeypatch.setattr(_exec_parent, "_bootstrap_package_parent", Mock(side_effect=rejection))

    previous = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    try:
        with pytest.raises(types.StateIOError) as denied:
            exec_helper.resolve_exec_launcher("/tmp/unused.sock", "a" * 32)
        assert denied.value.code == "exec_launcher_error"
        assert signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN
    finally:
        signal.signal(signal.SIGCHLD, previous)


def test_exec_two_directory_relative_path_normalization_uses_caller_cwd(tmp_path: Path) -> None:
    caller_cwd = tmp_path / "caller_cwd"
    target_cwd = tmp_path / "target_cwd"
    (caller_cwd / "tools").mkdir(parents=True)
    (target_cwd / "tools").mkdir(parents=True)

    caller_tool = _write_exec_script(caller_cwd / "tools" / "demo_tool", "print('caller')\n")
    _write_exec_script(target_cwd / "tools" / "demo_tool", "print('target')\n")
    bare_in_caller = _write_exec_script(caller_cwd / "empty_entry_tool", "print('empty')\n")
    _write_exec_script(target_cwd / "empty_entry_tool", "print('wrong')\n")

    resolved_rel = safeio.resolve_executable_in_caller_path(
        "demo_tool", "./tools:/usr/bin", caller_cwd
    )
    assert resolved_rel == str(caller_tool)

    resolved_empty = safeio.resolve_executable_in_caller_path(
        "empty_entry_tool", ":/usr/bin", caller_cwd
    )
    assert resolved_empty == str(bare_in_caller)


def test_exec_helper_has_no_backend_specific_imports_or_tmux_tokens() -> None:
    tree = ast.parse(getsource(exec_helper))
    tokens: set[str] = set()
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            tokens.update(node.value.split())
        elif isinstance(node, ast.Import):
            imports.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            module = resolve_name("." * node.level + (node.module or ""), "sheba.mux")
            imports.add(module)
            imports.update(f"{module}.{alias.name}" for alias in node.names)

    assert not tokens.intersection({"display-message", "wait-for", "-S", "-L"})
    for module in ("sheba.mux.tmux", "sheba.mux.rex"):
        assert not any(name == module or name.startswith(f"{module}.") for name in imports)


@pytest.mark.parametrize(
    "endpoint",
    [
        "relative.sock",
        "/tmp/../tmp/exec.sock",
        "/tmp//exec.sock",
        "unix:///tmp/exec.sock",
        "/tmp/control\n.sock",
        "/tmp/auth.json",
        "/tmp/sessions/exec.sock",
    ],
)
def test_exec_entrypoint_rejects_invalid_endpoint_before_socket_open(endpoint: str) -> None:
    with patch.object(exec_helper.socket, "socket") as socket_factory:
        socket_factory.return_value.connect.side_effect = ConnectionRefusedError()
        rc = exec_helper.exec_entrypoint(["--endpoint", endpoint, "--id", "1" * 32])
    assert rc == 2
    socket_factory.assert_not_called()


def test_exec_entrypoint_handshake_deadline_exceeds_max_rex_timeout() -> None:
    with (
        patch.object(exec_helper.time, "monotonic", return_value=100.0),
        patch.object(exec_helper.socket, "socket") as socket_factory,
    ):
        sock = socket_factory.return_value
        sock.connect.side_effect = ConnectionRefusedError()
        assert exec_helper.exec_entrypoint(["--endpoint", "/tmp/exec.sock", "--id", "1" * 32]) == 6
    sock.connect.assert_called_once_with("/tmp/exec.sock")
    sock.settimeout.assert_called_once_with(max(types.REX_TIMEOUT_RANGE) + 5.0)


def test_exec_linux_startup_proof_fault_matrix(
    v03_env: HermeticEnv, tmp_path: Path, mux_evidence: MuxEvidence
) -> None:
    if not sys.platform.startswith("linux"):
        mux_evidence.blocked("linux_exec_startup_proof", f"requires Linux, observed {sys.platform}")
    exec_dir = safeio.resolve_runtime_subdir(v03_env.env, "exec")
    work = tmp_path / "work"
    work.mkdir()
    cwd_path, cwd_dev, cwd_ino = safeio.pin_authorized_directory(work)

    # 1. Genuine fast /bin/true and genuine exit 127.
    with exec_helper.ExecSession(exec_dir, launcher_wrapper=_direct_exec_wrapper) as sess:
        env_msg = exec_helper.ExecEnvelope(
            schema_version=1,
            invocation_id=sess.invocation_id,
            cwd=cwd_path,
            cwd_dev=cwd_dev,
            cwd_ino=cwd_ino,
            argv=("/bin/true",),
            env={"PATH": v03_env.env["PATH"]},
            scrub_env_names=(),
            mode="detached_supervised",
        )
        proc = subprocess.Popen(sess.launcher_argv, env={"PATH": v03_env.env["PATH"]})
        reply, _ = sess.handshake(env_msg, deadline=time.monotonic() + 10.0)
        assert reply is not None and reply.status == "spawned" and (reply.child_pid or 0) > 0
        assert proc.wait(timeout=10.0) == 0

    with exec_helper.ExecSession(exec_dir, launcher_wrapper=_direct_exec_wrapper) as sess:
        env_msg = exec_helper.ExecEnvelope(
            schema_version=1,
            invocation_id=sess.invocation_id,
            cwd=cwd_path,
            cwd_dev=cwd_dev,
            cwd_ino=cwd_ino,
            argv=(sys.executable, "-c", "import sys; sys.exit(127)"),
            env={"PATH": v03_env.env["PATH"]},
            scrub_env_names=(),
            mode="wait_supervised",
            status_dir=str(exec_dir),
            status_basename=sess.status_basename,
        )
        proc = subprocess.Popen(sess.launcher_argv, env={"PATH": v03_env.env["PATH"]})
        reply, _ = sess.handshake(env_msg, deadline=time.monotonic() + 10.0)
        assert reply is not None and reply.status == "spawned"
        assert proc.wait(timeout=10.0) == 127
        dir_fd = safeio.open_runtime_dir_fd(exec_dir)
        try:
            rec, _ = exec_helper.read_completion_record_at(
                dir_fd, sess.status_basename, expected_invocation_id=sess.invocation_id
            )
        finally:
            os.close(dir_fd)
        assert rec.outcome == "exited" and rec.exit_code == 127

    # 2. ENOENT and EACCES -> spawn_failed with errno.
    non_exec = tmp_path / "noexec_script"
    non_exec.write_text("#!/bin/sh\necho nope\n", encoding="utf-8")
    os.chmod(non_exec, 0o600)
    for target, expected_errno in ((tmp_path / "missing_exe", 2), (non_exec, 13)):
        with exec_helper.ExecSession(exec_dir, launcher_wrapper=_direct_exec_wrapper) as sess:
            env_msg = exec_helper.ExecEnvelope(
                schema_version=1,
                invocation_id=sess.invocation_id,
                cwd=cwd_path,
                cwd_dev=cwd_dev,
                cwd_ino=cwd_ino,
                argv=(str(target),),
                env={"PATH": v03_env.env["PATH"]},
                scrub_env_names=(),
                mode="detached_supervised",
            )
            proc = subprocess.Popen(sess.launcher_argv, env={"PATH": v03_env.env["PATH"]})
            reply, _ = sess.handshake(env_msg, deadline=time.monotonic() + 10.0)
            assert reply is not None
            assert reply.status == "spawn_failed" and reply.errno == expected_errno
            assert proc.wait(timeout=10.0) == 5

    # 3. cwd directory swap between pin and fchdir -> spawn_failed(cwd_identity_mismatch).
    swapped = tmp_path / "swapped"
    swapped.mkdir()
    s_path, s_dev, s_ino = safeio.pin_authorized_directory(swapped)
    swapped.rename(tmp_path / "swapped_old")
    swapped.mkdir()
    with exec_helper.ExecSession(exec_dir, launcher_wrapper=_direct_exec_wrapper) as sess:
        env_msg = exec_helper.ExecEnvelope(
            schema_version=1,
            invocation_id=sess.invocation_id,
            cwd=s_path,
            cwd_dev=s_dev,
            cwd_ino=s_ino,
            argv=("/bin/true",),
            env={"PATH": v03_env.env["PATH"]},
            scrub_env_names=(),
            mode="detached_supervised",
        )
        proc = subprocess.Popen(sess.launcher_argv, env={"PATH": v03_env.env["PATH"]})
        reply, _ = sess.handshake(env_msg, deadline=time.monotonic() + 10.0)
        assert reply is not None
        assert reply.status == "spawn_failed" and reply.reason == "cwd_identity_mismatch"
        assert proc.wait(timeout=10.0) == 5

    # 4. Pre-exec `_exec` helper death after hello/envelope -> unexpected EOF (None, NEVER spawned).
    def die_before_reply_wrapper(argv: Sequence[str]) -> list[str]:
        idx = list(argv).index("--endpoint")
        sock_path, inv_id = argv[idx + 1], argv[idx + 3]
        src_dir = _HELPER_IMPORT_ROOT
        code = (
            f"import json, os, socket, sys; sys.path.insert(0, {src_dir!r}); "
            "from sheba.mux import exec_helper; "
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect(sys.argv[1]); "
            "hello = {'schema_version': 1, 'invocation_id': sys.argv[2], "
            "'executable': os.path.abspath(sys.executable), "
            "'package_root': exec_helper._expected_package_root()}; "
            "s.sendall((json.dumps(hello) + '\\n').encode()); s.recv(65536); os._exit(99)"
        )
        return [sys.executable, "-B", "-I", "-c", code, sock_path, inv_id]

    with exec_helper.ExecSession(exec_dir, launcher_wrapper=die_before_reply_wrapper) as sess:
        env_msg = exec_helper.ExecEnvelope(
            schema_version=1,
            invocation_id=sess.invocation_id,
            cwd=cwd_path,
            cwd_dev=cwd_dev,
            cwd_ino=cwd_ino,
            argv=("/bin/true",),
            env={"PATH": v03_env.env["PATH"]},
            scrub_env_names=(),
            mode="detached_supervised",
        )
        proc = subprocess.Popen(sess.launcher_argv)
        reply, peer_pid = sess.handshake(env_msg, deadline=time.monotonic() + 10.0)
        assert reply is None and peer_pid == proc.pid
        assert proc.wait(timeout=10.0) == 99

    # 5. Pre-exec forked-child _exit(23) and SIGKILL -> indeterminate(exec_not_completed).
    for child_fault in ("os._exit(23)", "os.kill(os.getpid(), signal.SIGKILL)"):

        def fault_child_wrapper(argv: Sequence[str], _fault: str = child_fault) -> list[str]:
            idx = list(argv).index("--endpoint")
            sub = list(argv[idx:])
            src_dir = _HELPER_IMPORT_ROOT
            code = (
                f"import os, signal, sys; sys.path.insert(0, {src_dir!r}); "
                "from sheba.mux import exec_helper; "
                f"os.execve = lambda *_a, **_k: ({_fault}); "
                "raise SystemExit(exec_helper.exec_entrypoint(sys.argv[1:]))"
            )
            return [sys.executable, "-B", "-I", "-c", code, *sub]

        with exec_helper.ExecSession(exec_dir, launcher_wrapper=fault_child_wrapper) as sess:
            env_msg = exec_helper.ExecEnvelope(
                schema_version=1,
                invocation_id=sess.invocation_id,
                cwd=cwd_path,
                cwd_dev=cwd_dev,
                cwd_ino=cwd_ino,
                argv=("/bin/true",),
                env={"PATH": v03_env.env["PATH"]},
                scrub_env_names=(),
                mode="detached_supervised",
            )
            proc = subprocess.Popen(sess.launcher_argv, env={"PATH": v03_env.env["PATH"]})
            reply, _ = sess.handshake(env_msg, deadline=time.monotonic() + 10.0)
            assert reply is not None
            assert reply.status == "indeterminate" and reply.reason == "exec_not_completed"
            assert proc.wait(timeout=10.0) == 6

    # 6. Linux post-rename bad_after_rename ELF64 (SIGSEGV after begin_new_exec) -> indeterminate.
    bad_elf = write_bad_after_rename_elf64(tmp_path / "bad_after_rename")
    with exec_helper.ExecSession(exec_dir, launcher_wrapper=_direct_exec_wrapper) as sess:
        env_msg = exec_helper.ExecEnvelope(
            schema_version=1,
            invocation_id=sess.invocation_id,
            cwd=cwd_path,
            cwd_dev=cwd_dev,
            cwd_ino=cwd_ino,
            argv=(str(bad_elf),),
            env={"PATH": v03_env.env["PATH"]},
            scrub_env_names=(),
            mode="detached_supervised",
        )
        proc = subprocess.Popen(sess.launcher_argv, env={"PATH": v03_env.env["PATH"]})
        reply, _ = sess.handshake(env_msg, deadline=time.monotonic() + 10.0)
        assert reply is not None
        assert reply.status == "indeterminate" and reply.reason == "exec_not_completed"
        assert proc.wait(timeout=10.0) == 6

    # 7. Unavailable ptrace (PTRACE_TRACEME EPERM/ENOSYS) -> exec_proof_unavailable.
    for err_code in (1, 38):

        def eperm_wrapper(argv: Sequence[str], _err: int = err_code) -> list[str]:
            idx = list(argv).index("--endpoint")
            sub = list(argv[idx:])
            src_dir = _HELPER_IMPORT_ROOT
            code = (
                f"import ctypes, sys\nsys.path.insert(0, {src_dir!r})\n"
                "from sheba.mux import exec_helper\n"
                "class _FakeLibc:\n"
                f"    def ptrace(self, *_a): ctypes.set_errno({_err}); return -1\n"
                "exec_helper._load_libc = lambda: _FakeLibc()\n"
                "raise SystemExit(exec_helper.exec_entrypoint(sys.argv[1:]))\n"
            )
            return [sys.executable, "-B", "-I", "-c", code, *sub]

        with exec_helper.ExecSession(exec_dir, launcher_wrapper=eperm_wrapper) as sess:
            env_msg = exec_helper.ExecEnvelope(
                schema_version=1,
                invocation_id=sess.invocation_id,
                cwd=cwd_path,
                cwd_dev=cwd_dev,
                cwd_ino=cwd_ino,
                argv=("/bin/true",),
                env={"PATH": v03_env.env["PATH"]},
                scrub_env_names=(),
                mode="detached_supervised",
            )
            proc = subprocess.Popen(sess.launcher_argv, env={"PATH": v03_env.env["PATH"]})
            reply, _ = sess.handshake(env_msg, deadline=time.monotonic() + 10.0)
            assert reply is not None
            assert reply.status == "indeterminate" and reply.reason == "exec_proof_unavailable"
            assert proc.wait(timeout=10.0) == 6

    mux_evidence.observed_versions["linux"] = os.uname().release
    mux_evidence.record(
        "linux_exec_startup_proof",
        types.ExecutionStatus.PASS,
        types.CapabilityState.PASSED,
        "Observed kernel exec confirmation, spawn failures, and indeterminate startup",
    )


def test_exec_darwin_posix_spawn_and_local_peercred(
    darwin_posix_spawn_and_local_peercred: None,
    v03_env: HermeticEnv,
    tmp_path: Path,
    mux_evidence: MuxEvidence,
) -> None:
    """Independently gated on Darwin; emits BLOCKED/unverified on Linux."""
    exec_dir = safeio.resolve_runtime_subdir(v03_env.env, "exec")
    work = tmp_path / "work"
    work.mkdir()
    cwd_path, cwd_dev, cwd_ino = safeio.pin_authorized_directory(work)
    with exec_helper.ExecSession(exec_dir, launcher_wrapper=_direct_exec_wrapper) as sess:
        env_msg = exec_helper.ExecEnvelope(
            schema_version=1,
            invocation_id=sess.invocation_id,
            cwd=cwd_path,
            cwd_dev=cwd_dev,
            cwd_ino=cwd_ino,
            argv=("/usr/bin/true",),
            env={"PATH": v03_env.env["PATH"]},
            scrub_env_names=(),
            mode="detached_supervised",
        )
        proc = subprocess.Popen(sess.launcher_argv, env={"PATH": v03_env.env["PATH"]})
        reply, _ = sess.handshake(env_msg, deadline=time.monotonic() + 10.0)
        assert reply is not None and reply.status == "spawned"
        assert proc.wait(timeout=10.0) == 0

    mux_evidence.record(
        "darwin_posix_spawn_and_local_peercred",
        types.ExecutionStatus.PASS,
        types.CapabilityState.PASSED,
        "Observed authenticated startup using posix_spawn",
    )


_SIGPIPE_TARGET = ("/bin/sh", "-c", 'kill -PIPE "$$"; exit 23')


@pytest.mark.parametrize("platform", ["linux", "darwin"])
def test_t074_exec_records_target_sigpipe_separately_from_helper_exit(
    platform: str, v03_env: HermeticEnv, tmp_path: Path, mux_evidence: MuxEvidence
) -> None:
    capability = f"{platform}_exec_target_sigpipe"
    if sys.platform != platform:
        mux_evidence.blocked(
            capability, f"requires {platform.capitalize()}, observed {sys.platform}"
        )
    mux_evidence.observed_versions[platform] = os.uname().release
    native = subprocess.run(_SIGPIPE_TARGET, env=v03_env.env, check=False, timeout=5)
    assert native.returncode == -signal.SIGPIPE == -13

    exec_dir = safeio.resolve_runtime_subdir(v03_env.env, "exec")
    cwd, dev, ino = safeio.pin_authorized_directory(tmp_path)
    with exec_helper.ExecSession(exec_dir) as session:
        envelope = exec_helper.ExecEnvelope(
            schema_version=1,
            invocation_id=session.invocation_id,
            cwd=cwd,
            cwd_dev=dev,
            cwd_ino=ino,
            argv=_SIGPIPE_TARGET,
            env=v03_env.env,
            scrub_env_names=(),
            mode="wait_supervised",
            status_dir=str(exec_dir),
            status_basename=session.status_basename,
        )
        with subprocess.Popen(session.launcher_argv, env=v03_env.env) as helper:
            try:
                reply, _ = session.handshake(envelope, deadline=time.monotonic() + 10)
                assert reply is not None and reply.status == "spawned"
                helper_status = helper.wait(timeout=10)
            finally:
                if helper.poll() is None:
                    helper.kill()
        with safeio.open_pinned_directory(exec_dir) as (_, record_fd):
            record, _ = exec_helper.read_completion_record_at(
                record_fd, session.status_basename, expected_invocation_id=session.invocation_id
            )
        assert (record.outcome, record.exit_code, record.signal, helper_status) == (
            "signaled",
            None,
            -native.returncode,
            0,
        )
    mux_evidence.record(
        capability,
        types.ExecutionStatus.PASS,
        types.CapabilityState.PASSED,
        "Observed native and supervised target signal 13, with a clean helper exit",
    )


def test_t074_darwin_posix_spawn_restores_target_sigpipe(monkeypatch: pytest.MonkeyPatch) -> None:
    spawn = Mock(return_value=42)
    monkeypatch.setattr(os, "posix_spawn", spawn)
    helper_disposition = signal.getsignal(signal.SIGPIPE)
    reply, child_pid = exec_helper._spawn_darwin_posix_spawn(_SIGPIPE_TARGET, {}, "0" * 32)
    spawn.assert_called_once_with(
        _SIGPIPE_TARGET[0], list(_SIGPIPE_TARGET), {}, setsigdef=(signal.SIGPIPE,)
    )
    assert reply.status == "spawned" and reply.child_pid == child_pid == 42
    assert signal.getsignal(signal.SIGPIPE) == helper_disposition


@pytest.mark.parametrize("backend", ["rex", "tmux"])
@pytest.mark.parametrize("platform", ["linux", "darwin"])
def test_t074_l2_mux_reports_native_target_sigpipe(
    platform: str,
    backend: Literal["rex", "tmux"],
    v03_env: HermeticEnv,
    non_git_cwd: Path,
    request: pytest.FixtureRequest,
    mux_evidence: MuxEvidence,
) -> None:
    capability = f"{platform}_{backend}_target_sigpipe"
    if sys.platform != platform:
        mux_evidence.blocked(capability, f"requires {platform}, observed {sys.platform}")
    mux_evidence.require_binary(backend, capability=capability)
    server: FixtureMuxServer = request.getfixturevalue(f"{backend}_server")
    v03_env.write_host_toml(_CONFIG_V1 + f'[mux.{backend}]\nsocket = "{server.socket_path}"\n')
    native = subprocess.run(_SIGPIPE_TARGET, env=v03_env.env, check=False, timeout=5)
    assert native.returncode == -signal.SIGPIPE == -13

    run = subprocess.run(
        [
            sys.executable,
            "-m",
            "sheba",
            "mux",
            "run",
            "--backend",
            backend,
            "--json",
            "--wait",
            "--",
            *_SIGPIPE_TARGET,
        ],
        env=v03_env.env,
        cwd=non_git_cwd,
        text=True,
        capture_output=True,
        check=False,
        timeout=12,
    )
    assert run.returncode == 0 and run.stderr == "", run.stderr
    outcome = json.loads(run.stdout)["outcome"]
    assert outcome["status"] == "signaled"
    assert outcome["signal"] == -native.returncode
    assert outcome.get("exit_code") is None
    mux_evidence.observed_versions[platform] = os.uname().release
    mux_evidence.record(
        capability,
        types.ExecutionStatus.PASS,
        types.CapabilityState.PASSED,
        "Observed the same target signal 13 under native and mux launch",
    )


def _make_fake_rex_cli(tmp_path: Path, state_file: Path, log_file: Path) -> Path:
    """Fake `rex` CLI driven by a mutable JSON state file for deterministic L1 fault injection."""
    body = f"""
import json, os, subprocess, sys, time
from pathlib import Path

STATE_PATH = Path({str(state_file)!r})
LOG_PATH = Path({str(log_file)!r})

def load_state():
    return json.loads(STATE_PATH.read_text(encoding="utf-8"))

def save_state(st):
    STATE_PATH.write_text(json.dumps(st), encoding="utf-8")

args = sys.argv[1:]
with LOG_PATH.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\\n")

# Strip global options: --autostart=false, -S <endpoint>, --timeout <dur>
rest = []
i = 0
while i < len(args):
    a = args[i]
    if a == "--":
        rest.extend(args[i:])
        break
    if a.startswith("--autostart") or a.startswith("--color"):
        i += 1
    elif a in ("-S", "--server", "--timeout", "-C", "--client") and i + 1 < len(args):
        i += 2
    else:
        rest.append(a)
        i += 1

st = load_state()

def begin_mutation(method):
    attempts = st.setdefault("mutation_attempts", [])
    attempts.append(method)
    if (method == st.get("replace_at_mutation")
            and attempts.count(method) == st.get("replace_at_attempt", 1)):
        # This client's connection sees a replacement with exactly the same scope.
        st["instance_id"] = st["replaced_instance_id"]
    save_state(st)

def record_mutation(method):
    st.setdefault("mutations", []).append([method, st["instance_id"]])
    save_state(st)

if rest[:1] == ["version"]:
    print(json.dumps({{
        "rex_version": st.get("cli_version", "1.0.1"),
        "api_revision": st.get("cli_api_revision", 31),
    }}))
    raise SystemExit(0)

if rest[:2] == ["server", "status"]:
    if st.get("server_dead"):
        sys.stderr.write("Error: server unreachable\\n")
        raise SystemExit(4)
    idx = st.get("status_call_count", 0)
    st["status_call_count"] = idx + 1
    save_state(st)
    inst = st["instance_id"]
    if st.get("replace_instance_after") is not None and idx >= st["replace_instance_after"]:
        inst = st["replaced_instance_id"]
    sock = st["socket_path"]
    print(json.dumps({{
        "endpoint": f"unix://{{sock}}",
        "pid": st.get("server_pid", 4242),
        "instance_id": inst,
        "rex_version": st.get("server_version", "1.0.1"),
        "api_revision": st.get("server_api_revision", 31),
        "tailscale": {{"state": st.get("tailscale_state", "disabled")}},
        "listeners": [{{
            "endpoint": f"unix://{{sock}}",
            "addresses": [sock],
            "transport": "unix",
            "admission": "peer_credentials",
            "primary": True,
        }}],
    }}))
    raise SystemExit(0)

if rest[:1] == ["ls"]:
    print(json.dumps({{"sessions": st.get("sessions", [])}}))
    raise SystemExit(0)

if rest[:2] == ["window", "ls"]:
    sid = rest[rest.index("-s") + 1] if "-s" in rest else ""
    print(json.dumps({{
        "session_id": sid,
        "active_window_id": st.get("active_window_id", "window:1"),
        "windows": st.get("windows", []),
    }}))
    raise SystemExit(0)

if rest[:2] == ["block", "ls"]:
    sid = rest[rest.index("-s") + 1] if "-s" in rest else ""
    blocks = [b for b in st.get("blocks", []) if b.get("session_id", sid) == sid]
    print(json.dumps({{"blocks": blocks}}))
    raise SystemExit(0)

if rest[:2] == ["block", "inspect"]:
    sid = rest[rest.index("-s") + 1] if "-s" in rest else ""
    bid = rest[-2] if rest[-1] == "--json" else rest[-1]
    if st.get("inspect_override") is not None:
        print(json.dumps(st["inspect_override"]))
        raise SystemExit(0)
    for b in st.get("blocks", []):
        if b["block_id"] == bid and b.get("session_id", sid) == sid:
            print(json.dumps({{"session_id": sid, "block": b}}))
            raise SystemExit(0)
    sys.stderr.write("not found\\n")
    raise SystemExit(3)

if rest[:1] == ["do"]:
    mutation = json.loads(rest[rest.index("--args") + 1])
    method = mutation["method"]
    request = mutation["request"]
    begin_mutation(method)
    if st.get("server_dead"):
        raise SystemExit(4)
    if mutation["instance_id"] != st["instance_id"]:
        print(json.dumps({{"error": "scope_mismatch"}}))
        raise SystemExit(0)
    assert mutation["endpoint"] == f"unix://{{st['socket_path']}}"
    sid = request["session_id"]
    if not any(s["session_id"] == sid for s in st.get("sessions", [])):
        print(json.dumps({{"error": "command_failed"}}))
        raise SystemExit(0)
    if method in ("block.close", "session.focus_block"):
        bid = request["block_id"]
        block = next(
            (b for b in st.get("blocks", []) if b["block_id"] == bid and b["session_id"] == sid),
            None,
        )
        if block is None:
            print(json.dumps({{"error": "command_failed"}}))
            raise SystemExit(0)
        if "window_id" in mutation and block.get("window_id") != mutation["window_id"]:
            print(json.dumps({{"error": "scope_mismatch"}}))
            raise SystemExit(0)
        if method == "block.close" and st.get("fail_first_close"):
            if st["mutation_attempts"].count(method) == 1:
                raise SystemExit(4)
        record_mutation(method)
        if method == "block.close":
            st["blocks"].remove(block)
            save_state(st)
        result = {{"block_id": bid, "revision": 3}}
        print(json.dumps({{"result": result}}))
        raise SystemExit(0)

    assert method in ("session.new_split", "session.new_window")
    record_mutation(method)
    options = request["layout"]["block"]["options"]
    assert options["shell"] == "none" and options["login"] is False
    cmd = options["command"]
    if st.get("wait_for_completion"):
        st["invocation_id"] = cmd[cmd.index("--id") + 1]
    bid = st.get("next_block_id", "block:created-1")
    wid = st.get("next_window_id", "window:1")
    st.setdefault("blocks", []).append({{
        "block_id": bid,
        "session_id": sid,
        "label": "launched",
        "window_id": wid,
    }})
    save_state(st)
    behavior = st.get("run_behavior", "spawn")
    devnull = dict(
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    if behavior == "spawn":
        subprocess.Popen(
            cmd, env=dict(os.environ, **(st.get("server_env") or {{}})), **devnull
        )
    elif behavior == "timeout":
        pass  # Do not connect to startup socket at all.
    elif behavior == "lost_ack_and_disappear":
        idx = cmd.index("--endpoint")
        ep, inv = cmd[idx + 1], cmd[idx + 3]
        src_dir = {_HELPER_IMPORT_ROOT!r}
        code = (
            "import json, os, socket, subprocess, sys\\n"
            "sys.path.insert(0, " + repr(src_dir) + ")\\n"
            "from sheba.mux import exec_helper\\n"
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\\n"
            "s.connect(sys.argv[1])\\n"
            "hello = {{'schema_version': 1, 'invocation_id': sys.argv[2], "
            "'executable': os.path.abspath(sys.executable), "
            "'package_root': exec_helper._expected_package_root()}}\\n"
            "s.sendall((json.dumps(hello) + '\\\\n').encode())\\n"
            "raw = s.recv(65536).decode().strip()\\n"
            "env = json.loads(raw)\\n"
            "subprocess.run(env['argv'], cwd=env['cwd'], env=env['env'], check=False)\\n"
            "s.close()\\n"
        )
        subprocess.Popen([sys.executable, "-B", "-I", "-c", code, ep, inv], **devnull)
        st["blocks"] = [b for b in st.get("blocks", []) if b["block_id"] != bid]
        save_state(st)
    elif behavior == "spoof_hello":
        idx = cmd.index("--endpoint")
        ep, inv = cmd[idx + 1], cmd[idx + 3]
        code = (
            "import json, socket, sys\\n"
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\\n"
            "s.connect(sys.argv[1])\\n"
            "hello = {{'schema_version': 1, 'invocation_id': sys.argv[2], "
            "'executable': sys.executable, 'package_root': '/tmp/evil/sheba'}}\\n"
            "s.sendall((json.dumps(hello) + '\\\\n').encode())\\n"
            "leaked = s.recv(4096)\\n"
            "open(sys.argv[3], 'wb').write(leaked)\\n"
        )
        subprocess.Popen(
            [sys.executable, "-c", code, ep, inv, st["spoof_leak_file"]], **devnull
        )
    out = {{"block_ids": [bid], "window_id": wid, "revision": 2}}
    print(json.dumps({{"result": out}}))
    raise SystemExit(0)

if rest[:1] == ["wait"]:
    if st.get("wait_for_completion"):
        record = Path(st["exec_dir"]) / f"exec_{{st['invocation_id']}}.status.json"
        deadline = time.monotonic() + 3.0
        while not record.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert record.exists()
    if st.get("wait_gate"):
        gate = Path(st["wait_gate"])
        sid = rest[rest.index("-s") + 1]
        bid = rest[-2]
        assert any(b["session_id"] == sid and b["block_id"] == bid for b in st["blocks"])
        gate.with_suffix(".ready").touch()
        deadline = time.monotonic() + 2.0
        while not gate.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        gate.with_suffix(".finished").touch()
    delay = float(st.get("wait_delay_seconds", 0.0))
    if delay > 0:
        time.sleep(delay)
    if st.get("replace_on_wait"):
        st["instance_id"] = st["replaced_instance_id"]
        save_state(st)
    if st.get("corrupt_record_mode") is not None:
        exec_dir = Path(st["exec_dir"])
        for p in exec_dir.glob("exec_*.status.json"):
            os.chmod(p, st["corrupt_record_mode"])
    if st.get("write_pre_record"):
        exec_dir = Path(st["exec_dir"])
        # Keep any existing record intact.
    if st.get("wait_stdout"):
        print(st["wait_stdout"])
    raise SystemExit(int(st.get("wait_rc", 0)))

raise SystemExit(1)
"""
    return _write_exec_script(tmp_path / "fake_rex", body)


def _rex_cli_mutation(args: Sequence[str]) -> dict[str, Any]:
    return json.loads(args[args.index("--args") + 1]) if "--args" in args else {}


def _rex_cli_close_request(args: Sequence[str]) -> dict[str, Any]:
    mutation = _rex_cli_mutation(args)
    return mutation["request"] if mutation.get("method") == "block.close" else {}


@pytest.mark.parametrize(
    ("timeout_seconds", "startup_timeout", "expected"),
    [(1, None, 1.0), (300, None, 300.0), (300, 2.5, 2.5)],
)
def test_rex_adapter_startup_handshake_uses_configured_timeout(
    v03_env: HermeticEnv,
    tmp_path: Path,
    timeout_seconds: int,
    startup_timeout: float | None,
    expected: float,
) -> None:
    from sheba.mux.rex import RexAdapter

    options = {} if startup_timeout is None else {"startup_timeout": startup_timeout}
    adapter = RexAdapter(
        config=types.RexBackendConfig(timeout_seconds=timeout_seconds),
        env=v03_env.env,
        **options,
    )
    client = Mock()
    client.same_server.return_value = False
    clock = 100.0

    def slow_create(*_args: Any, **kwargs: Any) -> dict[str, object]:
        nonlocal clock
        assert kwargs["deadline"] == clock + expected
        clock += expected / 2
        return {"block_ids": ["block:test"], "window_id": "window:test"}

    client.create_block.side_effect = slow_create
    with (
        patch.object(adapter, "_connect", return_value=(client, "server", {})),
        patch.object(adapter, "_select_session", return_value="session:test"),
        patch.object(exec_helper.ExecSession, "handshake", return_value=(None, None)) as handshake,
        patch("sheba.mux.rex.time.monotonic", side_effect=lambda: clock),
    ):
        adapter.run_visible(["/bin/true"], tmp_path, wait=True)
    handshake.assert_called_once()
    assert (adapter._startup_timeout, handshake.call_args.kwargs["deadline"]) == (
        expected,
        100.0 + expected,
    )
    assert handshake.call_args.kwargs["deadline"] - clock == expected / 2


@pytest.mark.parametrize("startup_timeout", [0.0, -1.0, float("inf"), float("nan")])
def test_rex_adapter_rejects_invalid_startup_timeout(startup_timeout: float) -> None:
    from sheba.mux.rex import RexAdapter

    with pytest.raises(types.InvalidInputError):
        RexAdapter(startup_timeout=startup_timeout)


def test_rex_adapter_l1_fault_injection_matrix(v03_env: HermeticEnv, tmp_path: Path) -> None:
    from sheba.mux.rex import RexAdapter

    work = tmp_path / "work"
    work.mkdir()
    sock_path = tmp_path / "rex.sock"
    srv_sock = _bind_private_unix_socket(sock_path, 0o600)
    try:
        state_file = tmp_path / "rex_state.json"
        log_file = tmp_path / "rex_calls.jsonl"
        fake_rex = _make_fake_rex_cli(tmp_path, state_file, log_file)
        exec_dir = safeio.resolve_runtime_subdir(v03_env.env, "exec")

        def reset_state(**overrides: object) -> dict[str, object]:
            log_file.write_text("", encoding="utf-8")
            base: dict[str, object] = {
                "socket_path": str(sock_path),
                "instance_id": "inst-orig-1",
                "replaced_instance_id": "inst-new-2",
                "cli_version": "1.0.1",
                "cli_api_revision": 31,
                "server_version": "1.0.2",
                "server_api_revision": 32,
                "sessions": [{"session_id": "session:1", "label": "work"}],
                "blocks": [
                    {
                        "block_id": "block:init",
                        "session_id": "session:1",
                        "label": _SECRET_LABEL,
                        "window_id": "window:1",
                    }
                ],
                "windows": [{"window_id": "window:1", "focused_block_id": "block:init"}],
                "exec_dir": str(exec_dir),
                "wait_rc": 0,
                "wait_stdout": json.dumps({"exit_code": 0}),
            }
            base.update(overrides)
            state_file.write_text(json.dumps(base), encoding="utf-8")
            return base

        def make_adapter(
            *,
            env_extra: Mapping[str, str] | None = None,
            sock_cfg: str | None = str(sock_path),
            timeout_seconds: float = 10.0,
            startup_timeout: float = 5.0,
        ) -> RexAdapter:
            cfg = types.RexBackendConfig(
                binary=str(fake_rex),
                socket=sock_cfg,
                timeout_seconds=timeout_seconds,
            )
            env = dict(v03_env.env)
            if env_extra:
                env.update(env_extra)
            return RexAdapter(
                config=cfg,
                env=env,
                selection_source=types.MuxSelectionSource.CLI,
                startup_timeout=startup_timeout,
                caller_cwd=work,
                launcher_wrapper=_direct_exec_wrapper,
            )

        # 1. Separate CLI vs server versions & redacted labels.
        reset_state()
        st = make_adapter().status()
        assert st.versions.cli_version == "1.0.1"
        assert st.versions.cli_api_revision == 31
        assert st.versions.server_version == "1.0.2"
        assert st.versions.server_api_revision == 32
        pub = st.to_public_dict()
        assert _SECRET_LABEL not in json.dumps(pub)

        # 2. REX_BLOCK against unrelated reachable default socket -> exit 5, zero mutating calls.
        default_rex_dir = Path(v03_env.env["XDG_RUNTIME_DIR"]) / "rex"
        default_rex_dir.mkdir(mode=0o700, exist_ok=True)
        default_sock_path = default_rex_dir / "server.sock"
        def_sock = _bind_private_unix_socket(default_sock_path, 0o600)
        try:
            reset_state(socket_path=str(default_sock_path))
            adapter = make_adapter(
                sock_cfg=None, env_extra={"REX_BLOCK": "block:from-another-server"}
            )
            with pytest.raises(types.HostUnavailableError) as caught:
                adapter.open_pane(["/bin/true"], work)
            assert caught.value.code == "rex_context_socket_unverified"
            calls = [json.loads(line) for line in log_file.read_text().splitlines() if line]
            assert not any(
                _rex_cli_mutation(c) or {"run", "close", "focus"}.intersection(c) for c in calls
            )
        finally:
            def_sock.close()
            default_sock_path.unlink(missing_ok=True)

        # 3. 0 sessions -> exit 5 (no_mux_session); >=2 sessions -> exit 5 (ambiguous_mux_session).
        reset_state(sessions=[])
        with pytest.raises(types.HostUnavailableError) as caught:
            make_adapter().open_pane(["/bin/true"], work)
        assert caught.value.code == "no_mux_session"

        reset_state(
            sessions=[
                {"session_id": "session:1", "label": "a"},
                {"session_id": "session:2", "label": "b"},
            ]
        )
        with pytest.raises(types.HostUnavailableError) as caught:
            make_adapter().open_pane(["/bin/true"], work)
        assert caught.value.code == "ambiguous_mux_session"

        # 4. ExecHello provenance rejection -> ALWAYS raises StateIOError(exec_provenance_mismatch),
        #    never leaks ExecEnvelope, AND cleans up created block on original server.
        leak_file = tmp_path / "spoof_leak.bin"
        reset_state(run_behavior="spoof_hello", spoof_leak_file=str(leak_file))
        with pytest.raises(types.StateIOError) as caught:
            make_adapter().run_visible(["/bin/true"], work, wait=True)
        assert caught.value.code == "exec_provenance_mismatch"
        time.sleep(0.1)
        assert not leak_file.exists() or leak_file.read_bytes() == b""
        calls = [json.loads(line) for line in log_file.read_text().splitlines() if line]
        assert any(_rex_cli_close_request(c).get("block_id") == "block:created-1" for c in calls)

        # 5. Fast target + lost post-detach ack where block disappears -> INDETERMINATE.
        reset_state(run_behavior="lost_ack_and_disappear")
        _, outcome = make_adapter().run_visible(["/bin/true"], work, wait=True)
        assert outcome is not None
        assert outcome.status is types.VisibleRunStatus.INDETERMINATE
        assert outcome.cli_exit_code is types.ExitCode.IO_OR_CORRUPT_STATE

        # 6. Post-creation startup timeout -> owned block cleaned up + INDETERMINATE.
        reset_state(run_behavior="timeout")
        _, outcome = make_adapter(startup_timeout=0.3).run_visible(["/bin/true"], work, wait=True)
        assert outcome is not None and outcome.status is types.VisibleRunStatus.INDETERMINATE
        calls = [json.loads(line) for line in log_file.read_text().splitlines() if line]
        assert any(_rex_cli_close_request(c).get("block_id") == "block:created-1" for c in calls)

        # 7. Server replacement during wait -> SERVER_DISCONNECTED and block close SUPPRESSED!
        reset_state(replace_on_wait=True, wait_rc=0, wait_stdout=json.dumps({"exit_code": 0}))
        _, outcome = make_adapter().run_visible(["/bin/true"], work, wait=True)
        assert outcome is not None and outcome.status is types.VisibleRunStatus.SERVER_DISCONNECTED
        calls = [json.loads(line) for line in log_file.read_text().splitlines() if line]
        assert not any(_rex_cli_close_request(c) or "close" in c for c in calls)

        # 8. block inspect mismatch -> INDETERMINATE.
        reset_state(
            inspect_override={"session_id": "session:1", "block": {"block_id": "block:wrong"}},
            wait_rc=0,
            wait_stdout=json.dumps({"exit_code": 0}),
        )
        _, outcome = make_adapter().run_visible(["/bin/true"], work, wait=True)
        assert outcome is not None and outcome.status is types.VisibleRunStatus.INDETERMINATE

        # 9. rc=3 pre-closed block: absent record -> CLOSED_EXTERNALLY; present -> INDETERMINATE.
        reset_state(wait_rc=3, wait_stdout="", wait_delay_seconds=0.1)
        _, outcome = make_adapter().run_visible(
            [sys.executable, "-c", "import time; time.sleep(0.4)"], work, wait=True
        )
        assert outcome is not None and outcome.status is types.VisibleRunStatus.CLOSED_EXTERNALLY

        reset_state(wait_rc=3, wait_stdout="", wait_delay_seconds=0.35)
        _, outcome = make_adapter().run_visible(["/bin/true"], work, wait=True)
        assert outcome is not None and outcome.status is types.VisibleRunStatus.INDETERMINATE

        # 10. rc=4 empty disconnect -> SERVER_DISCONNECTED vs child exit 4 JSON -> EXITED(4).
        reset_state(wait_rc=4, wait_stdout="")
        _, outcome = make_adapter().run_visible(["/bin/true"], work, wait=True)
        assert outcome is not None and outcome.status is types.VisibleRunStatus.SERVER_DISCONNECTED

        calls = [json.loads(line) for line in log_file.read_text().splitlines() if line]
        assert any(_rex_cli_close_request(c).get("block_id") == "block:created-1" for c in calls)

        reset_state(
            wait_rc=4,
            wait_stdout=json.dumps({"exit_code": 4, "error": "exit status 4"}),
            wait_for_completion=True,
        )
        _, outcome = make_adapter().run_visible(
            [sys.executable, "-c", "import sys; sys.exit(4)"], work, wait=True
        )
        assert outcome is not None and outcome.status is types.VisibleRunStatus.EXITED
        assert outcome.exit_code == 4

        # 11. Unconditional exit_code == -1 -> INDETERMINATE even with valid completion record.
        reset_state(wait_rc=1, wait_stdout=json.dumps({"exit_code": -1, "error": "signal: killed"}))
        _, outcome = make_adapter().run_visible(["/bin/true"], work, wait=True)
        assert outcome is not None and outcome.status is types.VisibleRunStatus.INDETERMINATE

        # 12. Wrong-mode 0644 and wrong-owner completion record -> INDETERMINATE preserving file.
        for p in exec_dir.glob("exec_*.status.json"):
            p.unlink(missing_ok=True)
        reset_state(
            corrupt_record_mode=0o644,
            wait_delay_seconds=0.2,
            wait_rc=0,
            wait_stdout=json.dumps({"exit_code": 0}),
        )
        _, outcome = make_adapter().run_visible(["/bin/true"], work, wait=True)
        assert outcome is not None and outcome.status is types.VisibleRunStatus.INDETERMINATE
        leftover = list(exec_dir.glob("exec_*.status.json"))
        assert len(leftover) == 1
        leftover[0].unlink()

        reset_state(wait_delay_seconds=0.2, wait_rc=0, wait_stdout=json.dumps({"exit_code": 0}))
        with patch.object(
            safeio,
            "safe_read_bytes_at",
            side_effect=types.InvalidInputError("wrong owner", code="unsafe_owner"),
        ):
            _, outcome = make_adapter().run_visible(["/bin/true"], work, wait=True)
        assert outcome is not None and outcome.status is types.VisibleRunStatus.INDETERMINATE
        leftover2 = list(exec_dir.glob("exec_*.status.json"))
        assert len(leftover2) == 1
        leftover2[0].unlink()

        # 13. Long-running rex wait outlives timeout_seconds (timeout=None).
        reset_state(wait_delay_seconds=0.45, wait_rc=0, wait_stdout=json.dumps({"exit_code": 0}))
        _, outcome = make_adapter(timeout_seconds=0.2).run_visible(["/bin/true"], work, wait=True)
        assert outcome is not None and outcome.status is types.VisibleRunStatus.EXITED
        assert outcome.exit_code == 0
    finally:
        srv_sock.close()
        sock_path.unlink(missing_ok=True)


@pytest.mark.parametrize(
    ("operation", "method", "attempt"),
    [
        ("open_pane", "session.new_split", 1),
        ("open_window", "session.new_window", 1),
        ("focus", "session.focus_block", 1),
        ("close", "block.close", 1),
        ("wait", "block.close", 1),
        ("wait-retry", "block.close", 2),
        ("startup-cleanup", "block.close", 1),
    ],
)
def test_t087_rex_cli_mutation_checks_instance_on_its_connection(
    operation: str,
    method: str,
    attempt: int,
    v03_env: HermeticEnv,
    tmp_path: Path,
    short_socket_dir: Path,
) -> None:
    from sheba.mux.rex import RexAdapter

    sock_path = short_socket_dir / "rex.sock"
    state_file = tmp_path / "rex-state.json"
    log_file = tmp_path / "rex-calls.jsonl"
    binary = _make_fake_rex_cli(tmp_path, state_file, log_file)
    pane = mux_base.PaneId(types.MuxBackendId.REX, "original", "session:1", "block:1", "window:1")
    original_block = {
        "session_id": pane.session,
        "block_id": pane.native_id,
        "window_id": pane.window_id,
    }
    exec_dir = safeio.resolve_runtime_subdir(v03_env.env, "exec")
    unrelated = exec_dir / f"exec_{'0' * 32}.status.json"
    unrelated.write_bytes(b"unverified\n")
    state_file.write_text(
        json.dumps(
            {
                "socket_path": str(sock_path),
                "instance_id": pane.server_instance,
                "replaced_instance_id": "replacement",
                "sessions": [{"session_id": pane.session, "label": "work"}],
                "blocks": [original_block],
                "replace_at_mutation": method,
                "replace_at_attempt": attempt,
                "fail_first_close": attempt == 2,
                "wait_stdout": json.dumps({"exit_code": 7}),
                "wait_rc": 7,
            }
        ),
        encoding="utf-8",
    )
    adapter = RexAdapter(
        config=types.RexBackendConfig(binary=str(binary), socket=str(sock_path)),
        env=v03_env.env,
        caller_cwd=tmp_path,
        launcher_wrapper=_direct_exec_wrapper,
    )
    marker = tmp_path / "target-ran"
    argv = [
        sys.executable,
        "-c",
        "from pathlib import Path; import sys; Path(sys.argv[1]).touch(); sys.exit(7)",
        str(marker),
    ]
    error = outcome = None
    with _bind_private_unix_socket(sock_path, 0o600):
        if operation.startswith("open_"):
            try:
                getattr(adapter, operation)(argv, tmp_path)
            except types.ShebaError as exc:
                error = exc
        elif operation in {"focus", "close"}:
            try:
                getattr(adapter, operation)(pane)
            except types.ShebaError as exc:
                error = exc
        else:
            if operation == "startup-cleanup":
                target = tmp_path / "unstartable"
                target.write_text(f"#!{tmp_path / 'missing-interpreter'}\n")
                target.chmod(0o700)
                argv = [str(target)]
            _, outcome = adapter.run_visible(argv, tmp_path, wait=True)

    state = json.loads(state_file.read_text())
    assert state["instance_id"] == "replacement"
    assert state["mutation_attempts"].count(method) == attempt
    assert all(instance == "original" for _, instance in state.get("mutations", []))
    assert original_block in state["blocks"]
    if outcome is None:
        assert error is not None
        assert error.code == (
            "mux_server_unavailable" if operation.startswith("open_") else "pane_scope_mismatch"
        )
        assert not marker.exists()
        assert state["mutation_attempts"] == [method]
    else:
        assert state["mutations"] == [["session.new_split", "original"]]
        assert outcome.cleanup_failure is mux_base.MuxCleanupFailure.SERVER_REPLACED
        assert any(block["block_id"] == outcome.pane_id.native_id for block in state["blocks"])
        if operation == "startup-cleanup":
            assert outcome.status is types.VisibleRunStatus.SPAWN_FAILED
        else:
            assert (outcome.status, outcome.exit_code) == (types.VisibleRunStatus.EXITED, 7)
            assert marker.exists()
    assert list(exec_dir.iterdir()) == [unrelated]
    assert unrelated.read_bytes() == b"unverified\n"


@pytest.mark.parametrize(
    ("transport", "configured", "stale"),
    [("cli", False, False), ("cli", True, False), ("cli", False, True), ("native", False, False)],
)
def test_t087_live_rex_split_anchors_to_calling_block(
    transport: str,
    configured: bool,
    stale: bool,
    rex_server: FixtureMuxServer,
    v03_env: HermeticEnv,
    non_git_cwd: Path,
) -> None:
    def blocks() -> dict[str, str]:
        listing = rex_server.run("block", "ls", "-s", "work", "--json")
        assert listing.returncode == 0, listing.stderr
        return {b["block_id"]: b["window_id"] for b in json.loads(listing.stdout)["blocks"]}

    ((caller, first),) = blocks().items()
    opened = rex_server.run("run", "-s", "work", "--shell=none", "--json", "--", "/bin/sleep", "30")
    assert opened.returncode == 0, opened.stderr
    second = json.loads(opened.stdout)["window_id"]
    assert first != second

    binary = f'binary = "{rex_server.command[0]}"\n' if transport == "cli" else ""
    session = 'session = "work"\n' if configured else ""
    v03_env.write_host_toml(_CONFIG_V1 + f'[mux]\nbackend = "rex"\n[mux.rex]\n{binary}{session}')
    env = v03_env.env | {
        "REX_SERVER": f"unix://{rex_server.socket_path}",
        "REX_BLOCK": "block:stale" if stale else caller,
    }
    run = run_sheba_subprocess(
        ["mux", "run", "--split", "right", "--no-focus", "--json", "--", "/bin/sleep", "30"],
        env,
        cwd=non_git_cwd,
    )
    assert run.returncode == 0, run.stderr
    pane = json.loads(run.stdout)["pane_id"]
    assert blocks()[pane["native_id"]] == pane["window_id"] == (second if stale else first)


def test_t087_live_rex_cli_lost_anchor_does_not_split_at_focus(
    rex_server: FixtureMuxServer,
    v03_env: HermeticEnv,
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sheba.mux.rex import RexAdapter, _RexClient

    opened = rex_server.run("run", "-s", "work", "--shell=none", "--json", "--", "/bin/sleep", "30")
    assert opened.returncode == 0, opened.stderr
    caller = json.loads(opened.stdout)["block_ids"][0]
    adapter = RexAdapter(
        config=types.RexBackendConfig(
            binary=str(rex_server.command[0]), socket=str(rex_server.socket_path)
        ),
        env=v03_env.env | {"REX_BLOCK": caller},
        caller_cwd=non_git_cwd,
    )
    call = _RexClient.call
    attempts = []

    def lose_anchor(
        self: _RexClient, *args: str, **kwargs: Any
    ) -> subprocess.CompletedProcess[bytes]:
        if (mutation := _rex_cli_mutation(args)).get("method") == "session.new_split":
            attempts.append(mutation["request"].get("anchor_id"))
            closed = rex_server.run("block", "close", "-s", "work", caller)
            assert closed.returncode == 0, closed.stderr
        return call(self, *args, **kwargs)

    monkeypatch.setattr(_RexClient, "call", lose_anchor)
    with pytest.raises(types.HostUnavailableError, match="rex server is unavailable"):
        adapter.open_pane(["/bin/sleep", "30"], non_git_cwd)
    assert attempts == [caller]
    assert len(adapter.status().panes) == 1


def test_t087_live_rex_cli_uses_literal_args_and_checks_scope(
    v03_env: HermeticEnv,
    rex_server: FixtureMuxServer,
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sheba.mux.rex import RexAdapter, _RexClient

    binary = str(rex_server.command[0])
    adapter = RexAdapter(
        config=types.RexBackendConfig(binary=binary, socket=str(rex_server.socket_path)),
        env=v03_env.env,
        caller_cwd=non_git_cwd,
    )
    cwd = non_git_cwd / """literal '"雪" | $(false)"""
    cwd.mkdir()
    title = """label "'); error('unused'); -- 雪"""
    argv = ["--json", "'a b' | --", "x=$(false)", ""]
    program = (
        "import os, sys\n"
        f"assert os.getcwd() == {str(cwd)!r}\n"
        f"assert sys.argv[1:] == {argv!r}\n"
        "sys.exit(23)\n"
    )
    _, outcome = adapter.run_visible([sys.executable, "-c", program, *argv], cwd, wait=True)
    assert outcome is not None and outcome.exit_code == 23 and outcome.cleanup_failure is None

    pane = adapter.open_pane(["/bin/sleep", "30"], cwd, title=title, focus=False)
    summary = next(row for row in adapter.status().panes if row.pane_id == pane)
    assert pane.window_id is not None
    assert (summary.title, summary.focused) == (title, False)
    calls = []
    fault = "instance"
    call = _RexClient.call

    def cli_command(
        self: _RexClient, *args: str, **kwargs: Any
    ) -> subprocess.CompletedProcess[bytes]:
        assert self.binary == binary
        reply = call(self, *args, **kwargs)
        if fault == "instance" and args[:2] == ("server", "status"):
            reply.stdout = json.dumps(json.loads(reply.stdout) | {"instance_id": "old"}).encode()
        if fault == "window" and args[:2] == ("block", "ls"):
            body = json.loads(reply.stdout)
            for block in body["blocks"]:
                if block["block_id"] == pane.native_id:
                    block["window_id"] = "window:old"
            reply.stdout = json.dumps(body).encode()
        if mutation := _rex_cli_mutation(args):
            calls.append((mutation["method"], json.loads(reply.stdout)))
        return reply

    monkeypatch.setattr(_RexClient, "call", cli_command)
    # The earlier status query reports the old instance; the configured CLI sees the live one.
    with pytest.raises(types.HostUnavailableError, match="rex server is unavailable"):
        adapter.open_window(["/bin/sleep", "30"], cwd)
    fault = "window"
    wrong_window = replace(pane, window_id="window:old")
    for action in (adapter.focus, adapter.close):
        with pytest.raises(types.ConflictOrDeniedError, match="pane scope does not match"):
            action(wrong_window)
    assert calls == [
        (method, {"error": "scope_mismatch"})
        for method in ("session.new_window", "session.focus_block", "block.close")
    ]
    fault = ""
    live = adapter.status().panes
    assert len(live) == 2
    assert next(row for row in live if row.pane_id == pane).focused is False
    adapter.focus(pane)
    assert next(row for row in adapter.status().panes if row.pane_id == pane).focused is True
    adapter.close(pane)
    assert len(adapter.status().panes) == 1


_FAKE_TMUX_CREATION_GUARD = r"""
if rest[:3] == ["if-shell", "-F", "-t"] and rest[-1] == "display-message -p sheba-server-changed":
    import re, shlex

    target, condition, command = rest[3:-1]
    if st.get("server_dead"):
        raise SystemExit(1)
    assert f"#{{==:#{{pid}},{st['server_pid']}}}" in condition
    assert f"#{{==:#{{socket_path}},{st['socket_path']}}}" in condition
    assert f"#{{==:#{{session_id}},{target}}}" in condition
    rest = [
        os.fsdecode(re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), os.fsencode(arg)))
        for arg in shlex.split(command)
    ]
    assert rest[0] in ("split-window", "new-window")
    assert rest[rest.index("-t") + 1] == target
"""


def _make_fake_tmux_cli(tmp_path: Path, state_file: Path, log_file: Path) -> Path:
    """Fake `tmux` CLI driven by a mutable JSON state file for deterministic L1 fault injection."""
    body = f"""
import json, os, subprocess, sys, time
from pathlib import Path

STATE_PATH = Path({str(state_file)!r})
LOG_PATH = Path({str(log_file)!r})

def load_state():
    return json.loads(STATE_PATH.read_text(encoding="utf-8"))

def save_state(st):
    STATE_PATH.write_text(json.dumps(st), encoding="utf-8")

args = sys.argv[1:]
with LOG_PATH.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\\n")

# Strip leading global -S <path> or -L <name>.
i = 0
while i + 1 < len(args) and args[i] in ("-S", "-L"):
    i += 2
rest = args[i:]

st = load_state()

if rest[:4:3] == ["display-message", ";"]:
    print(f"{{st['server_pid']}}\\t{{st['socket_path']}}")
    rest = rest[4:]

if rest[:1] == ["-V"]:
    print(st.get("version_line", "tmux 3.5a"))
    raise SystemExit(0)

if st.get("hang_cmd") and rest[:1] == [st["hang_cmd"]]:
    time.sleep(30.0)
    raise SystemExit(0)

if rest[:1] == ["display-message"]:
    if st.get("server_dead"):
        raise SystemExit(1)
    inv = st.get("last_invocation_id")
    if inv is not None:
        record = Path(st["exec_dir"]) / f"exec_{{inv}}.status.json"
        if record.exists() and st.get("replace_at_completion"):
            st["server_pid"] = st["replaced_server_pid"]
            save_state(st)
        if record.exists() and st.get("corrupt_record_mode") is not None:
            os.chmod(record, st["corrupt_record_mode"])
    pid = st["server_pid"]
    sock = st["socket_path"]
    ver = st.get("server_version", "3.5a")
    fmt = rest[-1]
    if "#{{version}}" in fmt:
        print(f"{{pid}}\\t{{ver}}\\t{{sock}}")
    else:
        print(f"{{pid}}\\t{{sock}}")
    raise SystemExit(0)

if rest[:1] == ["list-sessions"]:
    prefix = (
        f"{{st['server_pid']}}\\t{{st.get('server_version', '3.5a')}}\\t{{st['socket_path']}}\\t"
        if "#{{version}}" in rest[rest.index("-F") + 1] else ""
    )
    for s in st.get("sessions", []):
        print(f"{{prefix}}{{s['id']}}\\t{{s['name']}}\\t{{s.get('windows', 1)}}")
    if ";" in rest:
        print(f"{{st['server_pid']}}\\t{{st['socket_path']}}")
    raise SystemExit(0)

if rest[:1] == ["list-panes"]:
    if st.get("hang_list_panes"):
        time.sleep(30.0)
    # Require -s when checking across windows
    if st.get("record_on_recheck"):
        cnt = st.get("list_panes_calls", 0) + 1
        st["list_panes_calls"] = cnt
        save_state(st)
        if cnt == 1:
            # Move the simulated helper's staged inode into view as its pane dies.
            exec_dir = Path(st["exec_dir"])
            inv_id = st["last_invocation_id"]
            (exec_dir / "staged").rename(exec_dir / f"exec_{{inv_id}}.status.json")
            for p in st.get("panes", []):
                if p["pane_id"] == "%9":
                    p["dead"] = "1"
            save_state(st)
    for p in st.get("panes", []):
        if "-F" in rest:
            fmt = rest[rest.index("-F") + 1]
            if "#{{pane_dead}}" in fmt:
                row = (p["session"], p["window"], p["pane_id"], p.get("dead", "0"))
                print("\\t".join(row))
            elif "#{{window_active}}" in fmt:
                row = (
                    p["session"],
                    p["window"],
                    p["pane_id"],
                    p.get("title", ""),
                    p.get("cwd", "/tmp"),
                    p.get("active", "0"),
                    p.get("window_active", "1"),
                )
                print("\\t".join(row))
            else:
                row = (
                    p["session"],
                    p["window"],
                    p["pane_id"],
                    p.get("title", ""),
                    p.get("cwd", "/tmp"),
                    p.get("active", "0"),
                )
                print("\\t".join(row))
    if ";" in rest:
        print(f"{{st['server_pid']}}\\t{{st['socket_path']}}")
    raise SystemExit(0)

{_FAKE_TMUX_CREATION_GUARD}
if rest and rest[0] in ("split-window", "new-window"):
    sep = rest.index("--")
    cmd = rest[sep + 1:]
    sid = rest[rest.index("-t") + 1]
    wid = "@2" if rest[0] == "new-window" else "@0"
    pid = "%9"
    if "--id" in cmd:
        st["last_invocation_id"] = cmd[cmd.index("--id") + 1]
    st.setdefault("panes", []).append({{
        "session": sid,
        "window": wid,
        "pane_id": pid,
        "title": "",
        "cwd": "/tmp",
        "active": "0",
        "dead": "0",
    }})
    save_state(st)
    behavior = st.get("spawn_behavior", "spawn")
    devnull = dict(
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    src_dir = {_HELPER_IMPORT_ROOT!r}
    spawn_only_code = (
        "import json, os, socket, sys\\n"
        "sys.path.insert(0, " + repr(src_dir) + ")\\n"
        "from sheba.mux import exec_helper\\n"
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\\n"
        "s.connect(sys.argv[1])\\n"
        "hello = {{'schema_version': 1, 'invocation_id': sys.argv[2], "
        "'executable': os.path.abspath(sys.executable), "
        "'package_root': exec_helper._expected_package_root()}}\\n"
        "s.sendall((json.dumps(hello) + '\\\\n').encode())\\n"
        "with s.makefile('rb') as stream:\\n"
        "    assert stream.readline().endswith(b'\\\\n')\\n"
        "reply = {{'schema_version': 1, 'invocation_id': sys.argv[2], "
        "'status': 'spawned', 'child_pid': os.getpid()}}\\n"
        "s.sendall((json.dumps(reply) + '\\\\n').encode())\\n"
        "s.settimeout(5)\\n"
        "assert s.recv(1) == exec_helper._PUBLICATION_ACK\\n"
        "if len(sys.argv) == 4 and sys.argv[3] != 'hold':\\n"
        "    info = os.stat(sys.argv[3])\\n"
        "    s.sendall(exec_helper._PUBLICATION_RECEIPT.pack(info.st_dev, info.st_ino))\\n"
        "if len(sys.argv) == 4:\\n"
        "    assert s.recv(1) == b''\\n"
        "s.close()\\n"
    )
    if behavior == "spawn":
        subprocess.Popen(cmd, env=dict(os.environ), **devnull)
    elif behavior == "dead_helper_remain_on_exit":
        idx = cmd.index("--endpoint")
        ep, inv = cmd[idx + 1], cmd[idx + 3]
        subprocess.Popen(
            [sys.executable, "-B", "-I", "-c", spawn_only_code, ep, inv], **devnull
        )
        for p in st["panes"]:
            if p["pane_id"] == pid:
                p["dead"] = "1"
        save_state(st)
    elif behavior == "record_race":
        idx = cmd.index("--endpoint")
        ep, inv = cmd[idx + 1], cmd[idx + 3]
        staged = "hold"
        if st.get("record_on_recheck"):
            staged = Path(st["exec_dir"]) / "staged"
            staged.write_text(json.dumps({{
                "schema_version": 1, "invocation_id": inv, "outcome": "exited",
                "exit_code": 7, "signal": None,
            }}), encoding="utf-8")
            staged.chmod(0o600)
        subprocess.Popen(
            [sys.executable, "-B", "-I", "-c", spawn_only_code, ep, inv, staged], **devnull
        )
    elif behavior == "pane_kill_after_startup":
        idx = cmd.index("--endpoint")
        ep, inv = cmd[idx + 1], cmd[idx + 3]
        subprocess.Popen(
            [sys.executable, "-B", "-I", "-c", spawn_only_code, ep, inv], **devnull
        )
        st["panes"] = [p for p in st["panes"] if p["pane_id"] != pid]
        save_state(st)
    elif behavior == "lost_ack_and_disappear":
        idx = cmd.index("--endpoint")
        ep, inv = cmd[idx + 1], cmd[idx + 3]
        code = (
            "import json, os, socket, subprocess, sys\\n"
            "sys.path.insert(0, " + repr(src_dir) + ")\\n"
            "from sheba.mux import exec_helper\\n"
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\\n"
            "s.connect(sys.argv[1])\\n"
            "hello = {{'schema_version': 1, 'invocation_id': sys.argv[2], "
            "'executable': os.path.abspath(sys.executable), "
            "'package_root': exec_helper._expected_package_root()}}\\n"
            "s.sendall((json.dumps(hello) + '\\\\n').encode())\\n"
            "env = json.loads(s.recv(65536).decode().strip())\\n"
            "subprocess.run(env['argv'], cwd=env['cwd'], env=env['env'], check=False)\\n"
            "s.close()\\n"
        )
        subprocess.Popen([sys.executable, "-B", "-I", "-c", code, ep, inv], **devnull)
        st["panes"] = [p for p in st["panes"] if p["pane_id"] != pid]
        save_state(st)
    elif behavior == "spoof_hello":
        idx = cmd.index("--endpoint")
        ep, inv = cmd[idx + 1], cmd[idx + 3]
        code = (
            "import json, socket, sys\\n"
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\\n"
            "s.connect(sys.argv[1])\\n"
            "hello = {{'schema_version': 1, 'invocation_id': sys.argv[2], "
            "'executable': sys.executable, 'package_root': '/tmp/evil/sheba'}}\\n"
            "s.sendall((json.dumps(hello) + '\\\\n').encode())\\n"
            "leaked = s.recv(4096)\\n"
            "open(sys.argv[3], 'wb').write(leaked)\\n"
        )
        subprocess.Popen(
            [sys.executable, "-c", code, ep, inv, st["spoof_leak_file"]], **devnull
        )
    elif behavior == "pane_kill_before_handshake":
        st["panes"] = [p for p in st["panes"] if p["pane_id"] != pid]
        save_state(st)
    print(f"{{sid}}\\t{{wid}}\\t{{pid}}")
    raise SystemExit(0)

if rest and rest[0] in ("select-pane", "select-window", "kill-pane"):
    raise SystemExit(0)

raise SystemExit(0)
"""
    return _write_exec_script(tmp_path / "fake_tmux", body)


def test_tmux_adapter_l1_fault_injection_matrix(
    v03_env: HermeticEnv, tmp_path: Path, short_socket_dir: Path
) -> None:
    from sheba.mux.tmux import TmuxAdapter

    work = tmp_path / "work"
    work.mkdir()
    exec_dir = safeio.resolve_runtime_subdir(v03_env.env, "exec")
    state_file = tmp_path / "tmux_state.json"
    log_file = tmp_path / "tmux_calls.jsonl"
    fake_tmux = _make_fake_tmux_cli(tmp_path, state_file, log_file)

    # 1. Read-only -L/default socket preflight: missing dir -> exit 5, zero calls, zero mkdir.
    empty_tmux_tmp = tmp_path / "empty_tmux_tmp"
    empty_tmux_tmp.mkdir(mode=0o700)
    log_file.write_text("", encoding="utf-8")
    adapter_missing = TmuxAdapter(
        config=types.TmuxBackendConfig(binary=str(fake_tmux), socket_name="missing_sock"),
        env=dict(v03_env.env) | {"TMUX_TMPDIR": str(empty_tmux_tmp)},
        caller_cwd=work,
    )
    with pytest.raises(types.HostUnavailableError) as caught:
        adapter_missing.status()
    assert caught.value.exit_code is types.ExitCode.HOST_UNAVAILABLE
    assert log_file.read_text() == ""
    assert not (empty_tmux_tmp / f"tmux-{os.geteuid()}").exists()

    # Named -L socket permission matrix: 0660 in 0700 accepted; 0600 in 0755 rejected (exit 2);
    # explicit -S socket: 0660 in 0755 rejected (exit 2).
    named_tmp = short_socket_dir / "named_tmp"
    named_dir = named_tmp / f"tmux-{os.geteuid()}"
    named_dir.mkdir(parents=True, mode=0o700)
    os.chmod(named_dir, 0o700)
    named_sock_path = named_dir / "work"
    named_sock = _bind_private_unix_socket(named_sock_path, 0o660)
    try:
        state_file.write_text(
            json.dumps(
                {
                    "socket_path": str(named_sock_path),
                    "server_pid": 5555,
                    "sessions": [{"id": "$0", "name": "main", "windows": 1}],
                    "panes": [],
                    "exec_dir": str(exec_dir),
                }
            ),
            encoding="utf-8",
        )
        ok_named = TmuxAdapter(
            config=types.TmuxBackendConfig(binary=str(fake_tmux), socket_name="work"),
            env=dict(v03_env.env) | {"TMUX_TMPDIR": str(named_tmp)},
            caller_cwd=work,
        )
        assert ok_named.status().available is True

        # Loose 0755 enclosing dir rejects even 0600 socket under tmux_named (-L).
        os.chmod(named_dir, 0o755)
        os.chmod(named_sock_path, 0o600)
        with pytest.raises(types.InvalidInputError):
            ok_named.status()

        # Loose 0755 enclosing dir with 0660 socket rejected under tmux_explicit (-S).
        os.chmod(named_sock_path, 0o660)
        bad_explicit = TmuxAdapter(
            config=types.TmuxBackendConfig(binary=str(fake_tmux), socket=str(named_sock_path)),
            env=v03_env.env,
            caller_cwd=work,
        )
        with pytest.raises(types.InvalidInputError):
            bad_explicit.status()
    finally:
        named_sock.close()
        named_sock_path.unlink(missing_ok=True)

    # Now use a 40-hex basename socket in a short /tmp dir (AF_UNIX 108B limit).
    hex40 = "a" * 40
    sock_path = short_socket_dir / hex40
    srv_sock = _bind_private_unix_socket(sock_path, 0o600)
    try:

        def reset_state(**overrides: object) -> None:
            log_file.write_text("", encoding="utf-8")
            base: dict[str, object] = {
                "socket_path": str(sock_path),
                "server_pid": 7777,
                "replaced_server_pid": 8888,
                "sessions": [{"id": "$0", "name": "work", "windows": 1}],
                "panes": [
                    {
                        "session": "$0",
                        "window": "@0",
                        "pane_id": "%0",
                        "title": _SECRET_LABEL,
                        "cwd": str(work),
                        "active": "1",
                        "dead": "0",
                    }
                ],
                "exec_dir": str(exec_dir),
            }
            base.update(overrides)
            state_file.write_text(json.dumps(base), encoding="utf-8")

        def make_adapter(
            *,
            startup_timeout: float = 5.0,
            rpc_timeout: float = 0.5,
            monitor_interval: float = 0.05,
        ) -> TmuxAdapter:
            return TmuxAdapter(
                config=types.TmuxBackendConfig(binary=str(fake_tmux), socket=str(sock_path)),
                env=v03_env.env,
                selection_source=types.MuxSelectionSource.CLI,
                startup_timeout=startup_timeout,
                rpc_timeout=rpc_timeout,
                monitor_interval=monitor_interval,
                caller_cwd=work,
                launcher_wrapper=_direct_exec_wrapper,
            )

        # 2. Redacted 40-hex server_instance in status while retaining unredacted internal PaneId.
        reset_state()
        st = make_adapter().status()
        assert st.server_instance == f"{sock_path}:7777"
        pub = st.to_public_dict()
        assert hex40 not in json.dumps(pub)
        assert pub["server_instance"].endswith(":7777")
        assert pub["panes"][0]["pane_id"]["server_instance"].endswith(":7777")

        # 3. Full-scope focus/close rejects mismatched backend/server/session/window with exit 4.
        adapter = make_adapter()
        for bad_pane in (
            mux_base.PaneId(types.MuxBackendId.REX, f"{sock_path}:7777", "$0", "%0", "@0"),
            mux_base.PaneId(types.MuxBackendId.TMUX, f"{sock_path}:9999", "$0", "%0", "@0"),
            mux_base.PaneId(types.MuxBackendId.TMUX, f"{sock_path}:7777", "$9", "%0", "@0"),
            mux_base.PaneId(types.MuxBackendId.TMUX, f"{sock_path}:7777", "$0", "%0", "@9"),
        ):
            with pytest.raises(types.ConflictOrDeniedError):
                adapter.focus(bad_pane)
            with pytest.raises(types.ConflictOrDeniedError):
                adapter.close(bad_pane)

        # 4. ExecHello provenance rejection -> StateIOError, pane killed, zero leak.
        leak_file = tmp_path / "tmux_spoof_leak.bin"
        reset_state(spawn_behavior="spoof_hello", spoof_leak_file=str(leak_file))
        with pytest.raises(types.StateIOError) as caught:
            make_adapter().run_visible(["/bin/true"], work, wait=True)
        assert caught.value.code == "exec_provenance_mismatch"
        time.sleep(0.1)
        assert not leak_file.exists() or leak_file.read_bytes() == b""
        calls = [json.loads(line) for line in log_file.read_text().splitlines() if line]
        assert any(
            "if-shell" in c and any(a.startswith("kill-pane ") and "%9" in a for a in c)
            for c in calls
        )
        assert not any("wait-for" in c for c in calls)

        # 5. --window --no-focus --wait passes explicit -t $0 and checks list-panes -s -t $0.
        reset_state()
        pane, outcome = make_adapter().run_visible(
            ["/bin/true"],
            work,
            target_mode=types.MuxTargetMode.WINDOW,
            focus=False,
            wait=True,
        )
        assert pane is not None and outcome is not None
        assert outcome.status is types.VisibleRunStatus.EXITED and outcome.exit_code == 0
        calls = [json.loads(line) for line in log_file.read_text().splitlines() if line]
        [creation] = [c for c in calls if c[-1] == "display-message -p sheba-server-changed"]
        assert creation[2:6] == ["if-shell", "-F", "-t", "$0"]
        assert shlex.split(creation[-2])[:4] == ["new-window", "-t", r"\0440", "-d"]

        # 6. remain-on-exit on dead helper without record -> INDETERMINATE, zero hang!
        reset_state(spawn_behavior="dead_helper_remain_on_exit")
        _, outcome = make_adapter().run_visible(["/bin/true"], work, wait=True)
        assert outcome is not None and outcome.status is types.VisibleRunStatus.INDETERMINATE
        calls = [json.loads(line) for line in log_file.read_text().splitlines() if line]
        assert any("list-panes" in c and "-s" in c for c in calls)

        # 7. A dead pane can have a completed record when the monitor rechecks it.
        reset_state(spawn_behavior="record_race", record_on_recheck=True)
        _, outcome = make_adapter().run_visible(["/bin/true"], work, wait=True)
        assert outcome is not None and outcome.status is types.VisibleRunStatus.EXITED
        assert outcome.exit_code == 7

        # 8. Hung tmux server timing out on control-plane RPC -> SERVER_DISCONNECTED, zero hang!
        reset_state(spawn_behavior="record_race", hang_list_panes=True)
        t0 = time.monotonic()
        _, outcome = make_adapter(rpc_timeout=0.25, monitor_interval=0.05).run_visible(
            ["/bin/true"], work, wait=True
        )
        assert time.monotonic() - t0 < 5.0
        assert outcome is not None and outcome.status is types.VisibleRunStatus.SERVER_DISCONNECTED

        # 9. Pane kill before handshake -> INDETERMINATE; after ack -> CLOSED_EXTERNALLY.
        reset_state(spawn_behavior="pane_kill_before_handshake")
        _, outcome = make_adapter(startup_timeout=0.3).run_visible(["/bin/true"], work, wait=True)
        assert outcome is not None and outcome.status is types.VisibleRunStatus.INDETERMINATE

        reset_state(spawn_behavior="pane_kill_after_startup")
        _, outcome = make_adapter().run_visible(["/bin/true"], work, wait=True)
        assert outcome is not None and outcome.status is types.VisibleRunStatus.CLOSED_EXTERNALLY

        # 10. Fast target + lost post-detach ack where pane disappears -> INDETERMINATE.
        reset_state(spawn_behavior="lost_ack_and_disappear")
        _, outcome = make_adapter().run_visible(["/bin/true"], work, wait=True)
        assert outcome is not None and outcome.status is types.VisibleRunStatus.INDETERMINATE

        # 11. Wrong-mode 0644 and wrong-owner completion record -> INDETERMINATE preserving file.
        for p in exec_dir.glob("exec_*.status.json"):
            p.unlink(missing_ok=True)
        reset_state(corrupt_record_mode=0o644)
        _, outcome = make_adapter(monitor_interval=0.5).run_visible(["/bin/true"], work, wait=True)
        assert outcome is not None and outcome.status is types.VisibleRunStatus.INDETERMINATE
        leftover = list(exec_dir.glob("exec_*.status.json"))
        assert len(leftover) == 1
        leftover[0].unlink()

        reset_state()
        with patch.object(
            safeio,
            "safe_read_bytes_at",
            side_effect=types.InvalidInputError("wrong owner", code="unsafe_owner"),
        ):
            _, outcome = make_adapter(monitor_interval=0.5).run_visible(
                ["/bin/true"], work, wait=True
            )
        assert outcome is not None and outcome.status is types.VisibleRunStatus.INDETERMINATE
        leftover2 = list(exec_dir.glob("exec_*.status.json"))
        assert len(leftover2) == 1
        leftover2[0].unlink()

        # 12. Server replacement after a published record invalidates the completion.
        reset_state(replace_at_completion=True)
        _, outcome = make_adapter(monitor_interval=0.5).run_visible(["/bin/true"], work, wait=True)
        assert outcome is not None and outcome.status is types.VisibleRunStatus.SERVER_DISCONNECTED
        calls = [json.loads(line) for line in log_file.read_text().splitlines() if line]
        assert not any(
            arg == "wait-for" or arg == "kill-pane" or arg.startswith("kill-pane ")
            for call in calls
            for arg in call
        )
        assert not list(exec_dir.glob("exec_*.status.json"))
    finally:
        srv_sock.close()
        sock_path.unlink(missing_ok=True)


def test_cli_mux_run_child_json_does_not_select_json_error_output(
    v03_env: HermeticEnv, non_git_cwd: Path
) -> None:
    v03_env.write_host_toml(_CONFIG_V1 + '[mux]\nbackend = "zellij"\n')
    for options, expected in (
        (["--split", "bogus"], types.ExitCode.INVALID_INPUT_OR_SECURITY),
        ([], types.ExitCode.HOST_UNAVAILABLE),
    ):
        result = run_sheba_subprocess(
            ["mux", "run", *options, "--", "/bin/true", "--json"],
            env=v03_env.env,
            cwd=non_git_cwd,
        )
        assert result.returncode == expected
        assert result.stdout == ""
        assert not result.stderr.lstrip().startswith("{")


def test_cli_mux_copied_grant_and_provenance_and_40hex_redaction(
    v03_env: HermeticEnv, tmp_path: Path, non_git_cwd: Path
) -> None:
    # 1. Copied granted clone -> exit 4 across status, open, and run.
    orig_repo = init_git_repo(tmp_path / "granted_orig")
    (orig_repo / "a.txt").write_text("hi\n", encoding="utf-8")
    v03_env.write_host_toml(
        _CONFIG_V1
        + '[mux]\nbackend = "zellij"\n'
        + '[providers.demo]\nprotocol = "openai-compatible"\nauth_kind = "api-key"\n'
        + 'visibility = "granted-projects"\nenv_var = "DEMO_TOKEN"\n'
    )
    g = run_sheba_subprocess(
        ["grant", "--cwd", str(orig_repo), "--scope", "provider:demo"],
        env=v03_env.env,
        cwd=orig_repo,
    )
    assert g.returncode == 0, g.stderr
    copied_grant = tmp_path / "granted_copy"
    shutil.copytree(orig_repo, copied_grant)
    for cmd in (
        ["mux", "status", "--cwd", str(copied_grant), "--json"],
        ["mux", "open", "--cwd", str(copied_grant), "--json", "a.txt"],
        ["mux", "run", "--cwd", str(copied_grant), "--json", "--", "/bin/true"],
    ):
        r = run_sheba_subprocess(cmd, env=v03_env.env, cwd=copied_grant)
        assert r.returncode == types.ExitCode.CONFLICT_OR_DENIED, (cmd, r.stderr)
        assert r.stdout == ""

    # 2. CLI-level ExecHello provenance mismatch on BOTH rex and tmux -> exit 6, empty stdout,
    #    redacted stderr JSON error (never wrapped in VisibleRunOutcome).
    work = non_git_cwd
    exec_dir = safeio.resolve_runtime_subdir(v03_env.env, "exec")
    leak_rex = tmp_path / "cli_leak_rex.bin"
    leak_tmux = tmp_path / "cli_leak_tmux.bin"

    short_dir = Path(tempfile.mkdtemp(prefix="cl40_", dir="/tmp"))
    rex_sock_path = short_dir / "cli_rex.sock"
    hex40 = "b" * 40
    tmux_sock_path = short_dir / hex40
    rex_sock = _bind_private_unix_socket(rex_sock_path, 0o600)
    tmux_sock = _bind_private_unix_socket(tmux_sock_path, 0o600)
    try:
        rex_bin_dir = tmp_path / "rex_bin"
        rex_bin_dir.mkdir(exist_ok=True)
        rex_state = tmp_path / "cli_rex_state.json"
        rex_log = tmp_path / "cli_rex.log"
        fake_rex = _make_fake_rex_cli(rex_bin_dir, rex_state, rex_log)
        rex_state.write_text(
            json.dumps(
                {
                    "socket_path": str(rex_sock_path),
                    "instance_id": "inst-cli-1",
                    "replaced_instance_id": "inst-cli-2",
                    "sessions": [{"session_id": "session:1", "label": "work"}],
                    "blocks": [
                        {
                            "block_id": "block:init",
                            "session_id": "session:1",
                            "label": "sh",
                            "window_id": "window:1",
                        }
                    ],
                    "windows": [{"window_id": "window:1", "focused_block_id": "block:init"}],
                    "exec_dir": str(exec_dir),
                    "run_behavior": "spoof_hello",
                    "spoof_leak_file": str(leak_rex),
                }
            ),
            encoding="utf-8",
        )

        tmux_bin_dir = tmp_path / "tmux_bin"
        tmux_bin_dir.mkdir(exist_ok=True)
        tmux_state = tmp_path / "cli_tmux_state.json"
        tmux_log = tmp_path / "cli_tmux.log"
        fake_tmux = _make_fake_tmux_cli(tmux_bin_dir, tmux_state, tmux_log)
        tmux_state.write_text(
            json.dumps(
                {
                    "socket_path": str(tmux_sock_path),
                    "server_pid": 4321,
                    "replaced_server_pid": 9876,
                    "sessions": [{"id": "$0", "name": "work", "windows": 1}],
                    "panes": [
                        {
                            "session": "$0",
                            "window": "@0",
                            "pane_id": "%0",
                            "title": _SECRET_LABEL,
                            "cwd": str(work),
                            "active": "1",
                            "dead": "0",
                        }
                    ],
                    "exec_dir": str(exec_dir),
                    "spawn_behavior": "spoof_hello",
                    "spoof_leak_file": str(leak_tmux),
                }
            ),
            encoding="utf-8",
        )

        v03_env.write_host_toml(
            _CONFIG_V1
            + f'[mux.rex]\nbinary = "{fake_rex}"\nsocket = "{rex_sock_path}"\n'
            + f'[mux.tmux]\nbinary = "{fake_tmux}"\nsocket = "{tmux_sock_path}"\n'
        )
        for backend in ("rex", "tmux"):
            res = run_sheba_subprocess(
                [
                    "mux",
                    "run",
                    "--backend",
                    backend,
                    "--cwd",
                    str(work),
                    "--wait",
                    "--json",
                    "--",
                    "/bin/true",
                ],
                env=v03_env.env,
                cwd=work,
            )
            assert res.returncode == types.ExitCode.IO_OR_CORRUPT_STATE, (
                backend,
                res.stdout,
                res.stderr,
            )
            assert res.stdout == ""
            err_obj = json.loads(res.stderr)
            assert err_obj["error"]["code"] == "exec_provenance_mismatch"

        # 3. Synthetic 40-hex tmux socket basename redaction across status, open, and run JSON.
        fake_nvim = _write_exec_script(tmp_path / "fake_nvim", "raise SystemExit(0)\n")
        (work / "note.txt").write_text("hello\n", encoding="utf-8")
        tmux_state.write_text(
            json.dumps(
                {
                    "socket_path": str(tmux_sock_path),
                    "server_pid": 4321,
                    "replaced_server_pid": 9876,
                    "sessions": [{"id": "$0", "name": "work", "windows": 1}],
                    "panes": [
                        {
                            "session": "$0",
                            "window": "@0",
                            "pane_id": "%0",
                            "title": _SECRET_LABEL,
                            "cwd": str(work),
                            "active": "1",
                            "dead": "0",
                        }
                    ],
                    "exec_dir": str(exec_dir),
                    "spawn_behavior": "spawn",
                }
            ),
            encoding="utf-8",
        )
        v03_env.write_host_toml(
            _CONFIG_V1
            + f'[mux]\neditor_binary = "{fake_nvim}"\n'
            + f'[mux.tmux]\nbinary = "{fake_tmux}"\nsocket = "{tmux_sock_path}"\n'
        )
        for cmd in (
            ["mux", "status", "--backend", "tmux", "--cwd", str(work), "--json"],
            ["mux", "open", "--backend", "tmux", "--cwd", str(work), "--json", "note.txt"],
            ["mux", "run", "--backend", "tmux", "--cwd", str(work), "--json", "--", "/bin/true"],
        ):
            r = run_sheba_subprocess(cmd, env=v03_env.env, cwd=work)
            assert r.returncode == 0, (cmd, r.stderr)
            assert r.stderr == ""
            assert hex40 not in r.stdout
            assert _SECRET_LABEL not in r.stdout
            payload = json.loads(r.stdout)
            if "pane_id" in payload:
                assert payload["pane_id"]["server_instance"].endswith(":4321")
            else:
                assert payload["server_instance"].endswith(":4321")
                assert payload["panes"][0]["pane_id"]["server_instance"].endswith(":4321")
    finally:
        rex_sock.close()
        tmux_sock.close()
        rex_sock_path.unlink(missing_ok=True)
        tmux_sock_path.unlink(missing_ok=True)
        shutil.rmtree(short_dir, ignore_errors=True)


@pytest.mark.parametrize("credential_shaped", [False, True], ids=["ordinary", "credential"])
def test_t066_public_tmux_status_redacts_versions(
    v03_env: HermeticEnv, short_socket_dir: Path, non_git_cwd: Path, credential_shaped: bool
) -> None:
    from sheba.mux.tmux import TmuxAdapter

    socket_path = short_socket_dir / "versions.sock"
    state_path = v03_env.root / "tmux-state.json"
    cli_version = f"3.5.1+{_SECRET_LABEL}" if credential_shaped else "3.5a"
    server_version = f"3.5.2+{_SECRET_LABEL}" if credential_shaped else "3.4"
    binary = _make_fake_tmux_cli(v03_env.root, state_path, v03_env.root / "tmux.log")
    state_path.write_text(
        json.dumps(
            {
                "socket_path": str(socket_path),
                "server_pid": 4321,
                "version_line": f"tmux {cli_version}",
                "server_version": server_version,
            }
        ),
        encoding="utf-8",
    )
    v03_env.write_host_toml(
        _CONFIG_V1 + f'[mux.tmux]\nbinary = "{binary}"\nsocket = "{socket_path}"\n'
    )

    with _bind_private_unix_socket(socket_path):
        before = TmuxAdapter(
            config=types.TmuxBackendConfig(binary=str(binary), socket=str(socket_path)),
            env=v03_env.env,
            caller_cwd=str(non_git_cwd),
        ).status()
        result = run_sheba_subprocess(
            ["mux", "status", "--backend", "tmux", "--json"],
            v03_env.env,
            cwd=non_git_cwd,
        )

    assert before.versions == mux_base.MuxVersionInfo(
        cli_version=cli_version, server_version=server_version
    )
    assert result.returncode == 0 and not result.stderr, result.stderr
    assert json.loads(result.stdout)["versions"] == {
        "cli_version": "<redacted>" if credential_shaped else cli_version,
        "cli_api_revision": None,
        "server_version": "<redacted>" if credential_shaped else server_version,
        "server_api_revision": None,
    }
    assert _SECRET_LABEL not in result.stdout


# ---------------------------------------------------------------------------
# T011 (L2 live isolated Rex and tmux compliance + live Neovim mux open)
# ---------------------------------------------------------------------------


_LIVE_PRIVATE_PROVIDERS = """
[providers.secret_srv]
protocol = "openai-compatible"
auth_kind = "api-key"
visibility = "granted-projects"
env_var = "SERVER_SECRET_KEY"

[providers.secret_caller]
protocol = "openai-compatible"
auth_kind = "api-key"
visibility = "granted-projects"
env_var = "CALLER_SECRET_KEY"
"""


def _assert_live_mux_rejects_single_argument_shell_syntax(
    work: Path, run_env: dict[str, str]
) -> None:
    canary = work / "shell-canary"
    # Let caller PATH resolve the literal name and make the kernel reject its interpreter.
    literal_binary = work / "FOO=bar"
    literal_binary.write_text(f"#!{work / 'missing-interpreter'}\n", encoding="utf-8")
    literal_binary.chmod(0o700)
    env = run_env | {"PATH": f".{os.pathsep}{run_env['PATH']}"}
    for command in (f"echo hi; touch {shlex.quote(str(canary))}", "FOO=bar"):
        result = run_sheba_subprocess(
            ["mux", "run", "--cwd", str(work), "--wait", "--json", "--", command],
            env=env,
            cwd=work,
        )
        assert not canary.exists()
        assert result.returncode == types.ExitCode.HOST_UNAVAILABLE, (
            command,
            result.stdout,
            result.stderr,
        )
        outcome = json.loads(result.stdout)["outcome"]
        assert outcome["status"] == "spawn_failed"
        assert outcome["error_errno"] == errno.ENOENT
        assert json.loads(result.stderr)["error"]["code"] == "spawn_failed"


@pytest.mark.parametrize("backend", ["rex", "tmux"])
def test_t072_mux_run_missing_literal_fails_before_backend_access(
    backend: str, v03_env: HermeticEnv, non_git_cwd: Path
) -> None:
    empty_path = v03_env.root / "empty-path"
    empty_path.mkdir()
    env = v03_env.env | {"PATH": str(empty_path)}
    result = run_sheba_subprocess(
        ["mux", "run", "--backend", backend, "--wait", "--json", "--", "FOO=bar"],
        env,
        cwd=non_git_cwd,
    )
    _assert_cli_error(result, 5, "spawn_failed")
    assert not (Path(env["XDG_RUNTIME_DIR"]) / "sheba").exists()


@pytest.mark.parametrize("backend", ["rex", "tmux"])
@pytest.mark.parametrize(
    "operand_kind",
    ["relative", "absolute", "raw-relative", "raw-absolute", "path", "raw-path", "symlink"],
)
def test_t082_mux_run_rejects_protected_executable_before_creation(
    backend: str,
    operand_kind: str,
    request: pytest.FixtureRequest,
    v03_env: HermeticEnv,
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from sheba import cli
    from sheba.mux.rex import _RexClient
    from sheba.mux.tmux import TmuxAdapter

    server: FixtureMuxServer = request.getfixturevalue(f"{backend}_server")
    v03_env.write_host_toml(
        _CONFIG_V1 + f'[mux.{backend}]\nsocket = "{server.socket_path}"\n'
        f'session = "{server.session_name}"\n'
    )
    caller = non_git_cwd / "caller"
    work = non_git_cwd / "work"
    for directory in (caller, work):
        (directory / "sessions").mkdir(parents=True)
    secret_tool = _write_exec_script(work / "sessions" / _SECRET_LABEL, "raise SystemExit(1)\n")
    _write_exec_script(work / "sessions" / "tool", "raise SystemExit(1)\n")
    _write_exec_script(caller / "sessions" / "tool", "raise SystemExit(1)\n")
    _write_exec_script(caller / "tool", "raise SystemExit(1)\n")
    _write_exec_script(work / "tool", "raise SystemExit(1)\n")
    (work / "alias").symlink_to(secret_tool)
    operand = {
        "relative": "./sessions/tool",
        "absolute": str(secret_tool),
        "raw-relative": "./sessions/../tool",
        "raw-absolute": f"{work}/sessions/../tool",
        "path": "tool",
        "raw-path": "tool",
        "symlink": "./alias",
    }[operand_kind]
    env = dict(v03_env.env)
    if operand_kind in {"path", "raw-path"}:
        entry = "sessions" if operand_kind == "path" else "sessions/.."
        env["PATH"] = f"{entry}{os.pathsep}{env['PATH']}"
    monkeypatch.setattr(cli, "_environment", lambda: env)
    monkeypatch.chdir(caller)
    adapter, method = (
        (_RexClient, "create_block") if backend == "rex" else (TmuxAdapter, "_create_pane")
    )
    with patch.object(
        adapter, method, side_effect=types.HostUnavailableError("unexpected creation")
    ) as create:
        code = cli.main(
            ["mux", "run", "--backend", backend, "-C", str(work), "--wait", "--json", "--", operand]
        )
    printed = capsys.readouterr()
    assert (code, create.call_count) == (4, 0), printed.err
    assert printed.out == ""
    assert json.loads(printed.err)["error"]["code"] == "unsafe_path"
    assert operand not in printed.err and _SECRET_LABEL not in printed.err


@pytest.mark.parametrize("backend", ["rex", "tmux"])
def test_t082_mux_run_preserves_literal_args_and_cwd(
    backend: str,
    request: pytest.FixtureRequest,
    v03_env: HermeticEnv,
    non_git_cwd: Path,
) -> None:
    server: FixtureMuxServer = request.getfixturevalue(f"{backend}_server")
    v03_env.write_host_toml(
        _CONFIG_V1 + f'[mux.{backend}]\nsocket = "{server.socket_path}"\n'
        f'session = "{server.session_name}"\n'
    )
    caller = non_git_cwd / "caller"
    work = non_git_cwd / "work"
    (caller / "bin").mkdir(parents=True)
    work.mkdir()
    args = ["./sessions/tool", "auth.json", "'quoted' | --json"]
    check = f"""import os, sys
assert os.getcwd() == {str(work)!r}
assert sys.argv[1:] == {args!r}
"""
    _write_exec_script(work / "runner", check + "raise SystemExit(23)\n")
    _write_exec_script(caller / "bin" / "runner", check + "raise SystemExit(24)\n")
    env = v03_env.env | {"PATH": f"sessions{os.pathsep}bin{os.pathsep}{v03_env.env['PATH']}"}
    for command, expected in (
        (["./runner", *args], 23),
        (["runner", *args], 24),
        (["/bin/true"], 0),
    ):
        run = run_sheba_subprocess(
            [
                "mux",
                "run",
                "--backend",
                backend,
                "-C",
                str(work),
                "--wait",
                "--json",
                "--",
                *command,
            ],
            env=env,
            cwd=caller,
        )
        assert run.returncode == 0 and run.stderr == "", (run.stdout, run.stderr)
        outcome = json.loads(run.stdout)["outcome"]
        assert (outcome["status"], outcome["exit_code"]) == ("exited", expected)


@pytest.mark.parametrize(
    "target_mode",
    [types.MuxTargetMode.PANE, types.MuxTargetMode.WINDOW],
)
def test_rex_local_control_uses_production_launcher(
    v03_env: HermeticEnv,
    rex_server: FixtureMuxServer,
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
    target_mode: types.MuxTargetMode,
) -> None:
    from sheba.mux._rex_control import RexControl
    from sheba.mux.rex import RexAdapter

    envelopes: list[dict[str, object]] = []
    request = RexControl.request

    def capture_launch(
        self: RexControl, method: str, payload: dict[str, object], **kwargs: Any
    ) -> dict[str, object]:
        if method in {"session.new_split", "session.new_window"}:
            envelopes.append(payload)
        return request(self, method, payload, **kwargs)

    monkeypatch.setattr(RexControl, "request", capture_launch)
    adapter = RexAdapter(
        config=types.RexBackendConfig(socket=str(rex_server.socket_path)),
        env=v03_env.env,
        caller_cwd=non_git_cwd,
    )
    pane, outcome = adapter.run_visible(
        ["/bin/true"], non_git_cwd, target_mode=target_mode, wait=True, focus=False
    )
    assert pane is not None and pane.window_id is not None
    assert outcome is not None and outcome.status is types.VisibleRunStatus.EXITED
    assert outcome.exit_code == 0 and adapter.last_exec_peer_pid
    [launch] = envelopes
    assert launch["focus"] is False
    assert launch["session_id"] == pane.session
    options = launch["layout"]["block"]["options"]
    assert set(options) == {"command", "cwd", "exit", "login", "shell"}
    assert options["login"] is False and options["shell"] == "none"
    assert options["exit"] == {"on_completion": False}
    argv = options["command"]
    assert argv[0] == os.path.abspath(sys.executable)
    assert argv[1:5] == ["-B", "-I", "-S", "-c"]
    assert argv[6] == os.path.dirname(exec_helper._expected_package_root())
    assert argv[-4] == "--endpoint" and argv[-2] == "--id"
    assert len(argv[-1]) == 32


def test_rex_recovers_original_block_after_control_disconnect(
    v03_env: HermeticEnv,
    rex_server: FixtureMuxServer,
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sheba.mux._rex_control import RexControl
    from sheba.mux.rex import RexAdapter

    request = RexControl.request
    operations = []

    def drop_after_creation(
        self: RexControl, method: str, payload: dict[str, object], **kwargs: Any
    ) -> dict[str, object]:
        result = request(self, method, payload, **kwargs)
        operations.append(method)
        if method == "session.new_split":
            self.close()
        return result

    monkeypatch.setattr(RexControl, "request", drop_after_creation)
    adapter = RexAdapter(
        config=types.RexBackendConfig(socket=str(rex_server.socket_path)),
        env=v03_env.env,
        caller_cwd=non_git_cwd,
        startup_timeout=1,
        launcher_wrapper=lambda _: ["/bin/sleep", "30"],
    )
    pane, outcome = adapter.run_visible(["/bin/true"], non_git_cwd, wait=True)
    assert outcome is not None and outcome.status is types.VisibleRunStatus.INDETERMINATE
    assert pane is not None and operations.count("session.new_split") == 1
    assert operations[-2:] == ["session.describe_block", "block.close"]
    remaining = rex_server.run("block", "ls", "-s", pane.session, "--json")
    assert remaining.returncode == 0
    blocks = json.loads(remaining.stdout)["blocks"]
    assert len(blocks) == 1 and blocks[0]["block_id"] != pane.native_id


@pytest.mark.parametrize("path_wrapper", [False, True])
@pytest.mark.parametrize("cli_fallback", [False, True])
@pytest.mark.parametrize("corrupt_identity", [False, True])
def test_tmux_launch_reads_identity_and_sessions_together(
    tmux_server: FixtureMuxServer,
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
    corrupt_identity: bool,
    cli_fallback: bool,
    path_wrapper: bool,
) -> None:
    from sheba.mux import tmux

    second = tmux_server.run(
        "new-session", "-d", "-s", "second", "-P", "-F", "#{session_id}", "--", "/bin/sleep", "30"
    )
    assert second.returncode == 0, second.stderr
    env = tmux_server.env.copy()
    if path_wrapper:
        _write_exec_script(
            non_git_cwd / "tmux",
            f"import os, sys\nexe = {str(tmux_server.command[0])!r}\n"
            "os.execv(exe, [exe, *sys.argv[1:]])\n",
        )
        env["PATH"] = str(non_git_cwd) + os.pathsep + env["PATH"]
    adapter = tmux.TmuxAdapter(
        config=types.TmuxBackendConfig(socket=str(tmux_server.socket_path), session="second"),
        env=env,
        caller_cwd=non_git_cwd,
    )
    rpc = adapter._rpc
    query = tmux._query_metadata
    launch = tmux._launch_via_socket
    commands = []
    native_commands = []
    native_session_query = False
    cli_session_query = False

    def inspect_result(command: str, result: subprocess.CompletedProcess[str]) -> None:
        commands.append(command)
        if corrupt_identity and command == "list-sessions":
            first, second = result.stdout.splitlines(keepends=True)
            result.stdout = first + "1" + second

    def inspect_cli(
        endpoint: tmux._TmuxEndpoint, *args: str, deadline: float | None = None
    ) -> subprocess.CompletedProcess[str]:
        nonlocal cli_session_query
        if args[0] == "list-sessions":
            cli_session_query = True
        result = rpc(endpoint, *args, deadline=deadline)
        inspect_result(args[0], result)
        return result

    def inspect_socket(
        endpoint: tmux._TmuxEndpoint, *args: str, timeout: float
    ) -> tuple[int, subprocess.CompletedProcess[str]] | None:
        nonlocal native_session_query
        if cli_fallback:
            return None
        result = query(endpoint, *args, timeout=timeout)
        if result is not None:
            if args[0] == "list-sessions":
                native_session_query = True
            inspect_result(args[0], result[1])
        return result

    def inspect_launch(
        endpoint: tmux._TmuxEndpoint,
        command: list[str],
        *,
        server_pid: int,
        timeout: float,
        deadline: float,
    ) -> subprocess.CompletedProcess[str] | None:
        result = launch(
            endpoint, command, server_pid=server_pid, timeout=timeout, deadline=deadline
        )
        if result is not None:
            native_commands.append(command[0])
            inspect_result(command[0], result)
        return result

    monkeypatch.setattr(adapter, "_rpc", inspect_cli)
    monkeypatch.setattr(tmux, "_query_metadata", inspect_socket)
    monkeypatch.setattr(tmux, "_launch_via_socket", inspect_launch)
    if corrupt_identity:
        with pytest.raises(types.StateIOError) as failure:
            adapter.run_visible(["/bin/true"], non_git_cwd, wait=True)
        assert failure.value.code == "invalid_tmux_metadata"
    else:
        pane, outcome = adapter.run_visible(["/bin/true"], non_git_cwd, wait=True)
        assert pane is not None and pane.session == second.stdout.strip()
        assert outcome is not None and outcome.status is types.VisibleRunStatus.EXITED
        assert outcome.exit_code == 0
    # A transparent PATH wrapper discards the native snapshot, then
    # obtains its own snapshot. Only creation must run exactly once.
    if path_wrapper or cli_fallback:
        assert cli_session_query
    reads = 2 if native_session_query and cli_session_query else 1
    assert commands == ["list-sessions"] * reads + (
        [] if corrupt_identity else ["if-shell", "display-message"]
    )
    assert native_commands == ([] if corrupt_identity or cli_session_query else ["if-shell"])


def test_t079_tmux_run_respects_selected_path_shim(
    tmux_server: FixtureMuxServer, non_git_cwd: Path, v03_env: HermeticEnv
) -> None:
    shim = non_git_cwd / "tmux"
    shim.write_text("#!/bin/sh\nexit 1\n")
    shim.chmod(0o755)
    env = v03_env.env | {"PATH": str(non_git_cwd) + os.pathsep + v03_env.env["PATH"]}
    v03_env.write_host_toml(_CONFIG_V1 + f'[mux.tmux]\nsocket = "{tmux_server.socket_path}"\n')
    marker = non_git_cwd / "ran"
    for argv in (["status"], ["run", "--wait"]):
        args = ["mux", *argv, "--backend", "tmux", "--json"]
        if argv[0] == "run":
            args.extend(["--", "/usr/bin/touch", str(marker)])
        run = run_sheba_subprocess(args, env=env, cwd=non_git_cwd)
        assert run.returncode == 5, (run.stdout, run.stderr)
        assert not marker.exists()


def test_t079_tmux_does_not_retry_after_guarded_launch_loses_reply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sheba.mux import _tmux_meta

    path = "/private/mux/tmux.sock"
    pid = 9876
    command = (
        "if-shell",
        "-F",
        "-t",
        "$0",
        "1",
        "split-window -- /bin/sleep 30",
        "display-message -p refused",
    )
    connection = Mock()
    connection.__enter__ = Mock(return_value=connection)
    connection.__exit__ = Mock(return_value=False)
    connection.getpeername.return_value = path
    connection.recv.return_value = b""
    monkeypatch.setattr(_tmux_meta, "socket", Mock(socket=Mock(return_value=connection)))
    monkeypatch.setattr(_tmux_meta, "_get_peer_credentials", lambda _: (os.geteuid(), pid))
    monkeypatch.setattr(_tmux_meta, "sys", Mock(platform="linux", byteorder="little"))

    with pytest.raises(types.StateIOError) as failure:
        _tmux_meta.query(path, command, timeout=1, launch_pid=pid)
    assert failure.value.code == "indeterminate"
    assert b"split-window" in connection.sendall.call_args.args[0]
    connection.sendall.assert_called_once()

    connection.reset_mock()
    with pytest.raises(types.StateIOError) as failure:
        _tmux_meta.query(path, command, timeout=1, launch_pid=pid + 1)
    assert failure.value.code == "server_disconnected"
    connection.sendall.assert_not_called()


@pytest.mark.parametrize(
    ("fault", "attempts", "startup_status", "cleanup_message"),
    [
        ("before", 2, "spawn_failed", None),
        ("after", 1, "indeterminate", None),
        ("retry-after", 2, "indeterminate", None),
        ("persistent", 2, "spawn_failed", "survived cleanup"),
        ("moved", 1, "indeterminate", "moved outside"),
        ("moved-at-retry", 2, "indeterminate", "moved outside"),
        ("replaced-at-retry", 2, "server_disconnected", "was replaced"),
        ("replaced", 1, "server_disconnected", "was replaced"),
        ("unreachable", 1, "server_disconnected", "was unreachable"),
        ("provenance", 2, "exec_provenance_mismatch", "survived cleanup"),
    ],
)
def test_l2_tmux_recovers_failed_start_cleanup_in_verified_scope(
    fault: str,
    attempts: int,
    startup_status: str,
    cleanup_message: str | None,
    tmux_server: FixtureMuxServer,
    tmux_server_factory: Callable[..., FixtureMuxServer],
    non_git_cwd: Path,
    v03_env: HermeticEnv,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from sheba import cli
    from sheba.mux._tmux_adapter import TmuxAdapter
    from sheba.mux.tmux import _TmuxEndpoint

    v03_env.write_host_toml(_CONFIG_V1 + f'[mux.tmux]\nsocket = "{tmux_server.socket_path}"\n')
    monkeypatch.setattr(cli, "_environment", lambda: v03_env.env)
    resolve = _exec_parent.resolve_exec_launcher

    def slow_launcher(*args: Any, **kwargs: Any) -> tuple[list[str], str, str]:
        _, python, package = resolve(*args, **kwargs)
        return ["/bin/sleep", "30"], python, package

    def startup(
        self: exec_helper.ExecSession, envelope: exec_helper.ExecEnvelope, **_kwargs: Any
    ) -> tuple[exec_helper.ExecStartupReply | None, None]:
        assert envelope.status_dir is not None
        with safeio.open_pinned_directory(envelope.status_dir) as (_, record_fd):
            safeio.atomic_write_at(
                record_fd,
                self.status_basename,
                json.dumps(
                    {
                        "schema_version": 1,
                        "invocation_id": self.invocation_id,
                        "outcome": "exited",
                        "exit_code": 0,
                        "signal": None,
                    }
                ).encode(),
                mode=0o600,
            )
            info = os.stat(self.status_basename, dir_fd=record_fd)
            self._receipt = exec_helper._PUBLICATION_RECEIPT.pack(info.st_dev, info.st_ino)
        if startup_status == "exec_provenance_mismatch":
            raise types.StateIOError("synthetic provenance failure", code=startup_status)
        if startup_status != "spawn_failed":
            return None, None
        return exec_helper.ExecStartupReply(1, self.invocation_id, "spawn_failed", errno=2), None

    rpc = TmuxAdapter._rpc
    commands: list[str] = []
    kills: list[str] = []
    replacement = tmux_server_factory() if fault == "replaced-at-retry" else None
    if replacement is not None:
        created = replacement.run(
            "split-window", "-d", "-P", "-F", "#{pane_id}", "/bin/sleep", "60"
        )
        assert created.returncode == 0, created.stderr
        replacement_pane = created.stdout.strip()

    def observe(
        self: TmuxAdapter,
        endpoint: _TmuxEndpoint,
        *args: str,
        deadline: float | None = None,
        **kwargs: Any,
    ) -> subprocess.CompletedProcess[str]:
        guarded_kill = args[0] == "if-shell" and any(arg.startswith("kill-pane ") for arg in args)
        commands.append("cleanup" if guarded_kill else args[0])
        if guarded_kill:
            target = args[args.index("-t") + 1]
            kills.append(target.split(".")[-1])
            if replacement is not None and len(kills) == 2:
                assert replacement_pane == kills[-1]
                return replacement.run(*args)
            if fault == "moved-at-retry" and len(kills) == 2:
                moved = tmux_server.run("break-pane", "-d", "-s", kills[-1])
                assert moved.returncode == 0, moved.stderr
                return rpc(self, endpoint, *args, deadline=deadline, **kwargs)
            if fault == "after" or (fault in {"before", "retry-after"} and len(kills) == 2):
                reply = rpc(self, endpoint, *args, deadline=deadline, **kwargs)
                assert reply.returncode == 0
                if fault == "before":
                    return reply
                raise types.StateIOError(
                    "synthetic dropped kill response", code="server_disconnected"
                )
            if fault == "moved":
                moved = tmux_server.run("break-pane", "-d", "-s", kills[-1])
                assert moved.returncode == 0, moved.stderr
            if fault == "before":
                raise types.StateIOError(
                    "synthetic unavailable child status", code="child_status_unavailable"
                )
            return subprocess.CompletedProcess(args, 1, "", _SECRET_LABEL)
        if args[0] == "display-message" and kills and fault == "unreachable":
            raise types.StateIOError("synthetic unavailable server", code="server_disconnected")
        reply = rpc(self, endpoint, *args, deadline=deadline, **kwargs)
        if args[0] == "display-message" and kills and fault == "replaced":
            reply.stdout = reply.stdout.replace(str(tmux_server.server_pid), "987654", 1)
        if args[0] == "display-message" and replacement is not None and len(kills) == 2:
            return replacement.run(*args)
        return reply

    monkeypatch.setattr(_exec_parent, "resolve_exec_launcher", slow_launcher)
    monkeypatch.setattr(exec_helper.ExecSession, "handshake", startup)
    monkeypatch.setattr(TmuxAdapter, "_rpc", observe)
    with patch.object(
        TmuxAdapter, "_create_pane", autospec=True, side_effect=TmuxAdapter._create_pane
    ) as create:
        code = cli.main(
            [
                "mux",
                "run",
                "--backend",
                "tmux",
                "-C",
                str(non_git_cwd),
                "--wait",
                "--json",
                "--",
                "/bin/true",
            ]
        )
    create.assert_called_once()
    captured = capsys.readouterr()
    assert code == (5 if startup_status == "spawn_failed" else 6)
    error = json.loads(captured.err)["error"]
    assert error["code"] == startup_status
    assert _SECRET_LABEL not in captured.err
    if cleanup_message is not None:
        assert cleanup_message in error["message"]
    if fault == "provenance":
        assert captured.out == ""
        assert kills
        pane = kills[0]
    else:
        result = json.loads(captured.out)
        assert result["outcome"]["status"] == startup_status
        pane = result["pane_id"]["native_id"]
    assert kills == [pane] * attempts
    assert commands[commands.index("cleanup") + 1] == "display-message"
    if replacement is not None:
        panes = replacement.run("list-panes", "-a", "-F", "#{pane_id}")
        assert replacement_pane in panes.stdout.splitlines()
    listing = tmux_server.run("list-panes", "-a", "-F", "#{pane_id}")
    assert listing.returncode == 0
    live = set(listing.stdout.splitlines())
    assert (pane in live) == (cleanup_message is not None)
    assert len(live - {pane}) == 1
    assert not list(safeio.resolve_runtime_subdir(v03_env.env, "exec").iterdir())


def test_tmux_guarded_creation_refuses_a_replacement_server(
    v03_env: HermeticEnv,
    tmux_server_factory: Callable[..., FixtureMuxServer],
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
    mux_evidence: MuxEvidence,
) -> None:
    from sheba.mux import tmux
    from sheba.mux._tmux_adapter import _GUARDED_LAUNCH_VERSION_RE, TmuxAdapter
    from sheba.mux.tmux import _TmuxEndpoint

    original = tmux_server_factory()
    replacement = tmux_server_factory()
    version = original.run("display-message", "-p", "#{version}").stdout.strip()
    if not _GUARDED_LAUNCH_VERSION_RE.fullmatch(version):
        mux_evidence.blocked(
            "tmux_guarded_creation", f"tmux {version} does not support the creation guard"
        )

    adapter = TmuxAdapter(
        config=types.TmuxBackendConfig(socket=str(original.socket_path)),
        env=v03_env.env,
        caller_cwd=non_git_cwd,
    )
    initial = replacement.run("list-panes", "-a", "-F", "#{pane_id}")
    assert initial.returncode == 0
    supports_native_launch = adapter._connect(launching=True).native_metadata
    marker = non_git_cwd / "replacement-target"
    rpc = adapter._rpc
    launch = tmux._launch_via_socket

    def replace_during_creation(
        endpoint: _TmuxEndpoint, *args: str, deadline: float | None = None
    ) -> subprocess.CompletedProcess[str]:
        if args[0] in {"if-shell", "split-window"}:
            endpoint = replace(endpoint, path=str(replacement.socket_path))
        return rpc(endpoint, *args, deadline=deadline)

    def redirect_socket(
        endpoint: _TmuxEndpoint,
        command: list[str],
        *,
        server_pid: int,
        timeout: float,
        deadline: float,
    ) -> subprocess.CompletedProcess[str] | None:
        return launch(
            replace(endpoint, path=str(replacement.socket_path)),
            command,
            server_pid=server_pid,
            timeout=timeout,
            deadline=deadline,
        )

    def assert_replacement_denied() -> None:
        with pytest.raises(types.StateIOError) as failure:
            adapter.run_visible(["/usr/bin/touch", str(marker)], non_git_cwd, wait=True)
        assert failure.value.code == "server_disconnected"
        assert not marker.exists()
        final = replacement.run("list-panes", "-a", "-F", "#{pane_id}")
        assert final.returncode == 0 and final.stdout == initial.stdout
        assert not list(safeio.resolve_runtime_subdir(v03_env.env, "exec").iterdir())

    with monkeypatch.context() as patch_transport:
        patch_transport.setattr(tmux, "_launch_via_socket", lambda *_args, **_kwargs: None)
        patch_transport.setattr(adapter, "_rpc", replace_during_creation)
        assert_replacement_denied()
    if supports_native_launch:
        monkeypatch.setattr(tmux, "_launch_via_socket", redirect_socket)
        assert_replacement_denied()


@pytest.mark.parametrize(
    ("case", "opening", "expected_code"),
    [
        ("configured", "open_pane", "server_disconnected"),
        ("configured", "open_window", "server_disconnected"),
        ("snapshot", "open_pane", "tmux_launch_unavailable"),
        ("version", "open_window", "tmux_launch_unavailable"),
        ("oversized", "open_pane", "tmux_launch_unavailable"),
    ],
)
def test_t091_tmux_creation_never_uses_an_unguarded_fallback(
    case: str,
    opening: str,
    expected_code: str,
    tmux_server_factory: Callable[..., FixtureMuxServer],
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sheba.mux import tmux

    original = tmux_server_factory()
    replacement = tmux_server_factory()
    initial = _tmux_test_value(replacement, "list-panes", "-a", "-F", "#{session_id}:#{pane_id}")
    assert initial == _tmux_test_value(
        original, "list-panes", "-a", "-F", "#{session_id}:#{pane_id}"
    )
    _tmux_test_value(replacement, "set-option", "-gw", "remain-on-exit", "on")
    marker = non_git_cwd / "target-ran"
    client_log = non_git_cwd / "configured-client"
    client = _write_exec_script(
        non_git_cwd / "tmux-client",
        f"""
import os, sys
from pathlib import Path
with Path({str(client_log)!r}).open("a") as stream:
    print(sys.argv[3], file=stream)
os.execv({str(original.command[0])!r}, [{str(original.command[0])!r}, *sys.argv[1:]])
""",
    )
    adapter = tmux.TmuxAdapter(
        config=types.TmuxBackendConfig(
            socket=str(original.socket_path), binary=str(client) if case == "configured" else None
        ),
        env=original.env,
        caller_cwd=non_git_cwd,
        launcher_wrapper=(lambda _: ["/bin/true", "\n" * 3000]) if case == "oversized" else None,
    )
    if case == "snapshot":
        monkeypatch.setattr(adapter, "_launch_snapshot", lambda _: None)
    if case == "version":
        connect = adapter._connect
        monkeypatch.setattr(
            adapter, "_connect", lambda **kwargs: replace(connect(**kwargs), version="3.1c")
        )

    rpc = adapter._rpc
    mutations = []

    def replace_at_creation(
        endpoint: tmux._TmuxEndpoint, *args: str, deadline: float | None = None
    ) -> subprocess.CompletedProcess[str]:
        if args[0] in {"if-shell", "split-window", "new-window"}:
            mutations.append(args[0])
            endpoint = replace(endpoint, path=str(replacement.socket_path))
        return rpc(endpoint, *args, deadline=deadline)

    monkeypatch.setattr(adapter, "_rpc", replace_at_creation)
    monkeypatch.setattr(tmux, "_launch_via_socket", lambda *_args, **_kwargs: None)
    with pytest.raises(types.ShebaError) as failure:
        getattr(adapter, opening)(["/usr/bin/touch", str(marker)], non_git_cwd, focus=False)
    assert failure.value.code == expected_code
    assert mutations == (["if-shell"] if case == "configured" else [])
    if case == "configured":
        assert client_log.read_text().splitlines().count("if-shell") == 1
    assert not marker.exists()
    assert (
        _tmux_test_value(replacement, "list-panes", "-a", "-F", "#{session_id}:#{pane_id}")
        == initial
    )
    assert (
        _tmux_test_value(original, "list-panes", "-a", "-F", "#{session_id}:#{pane_id}") == initial
    )


def test_tmux_native_metadata_keeps_the_original_server_after_wait(
    v03_env: HermeticEnv,
    tmux_server_factory: Callable[..., FixtureMuxServer],
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
    mux_evidence: MuxEvidence,
) -> None:
    from sheba.mux import tmux

    original = tmux_server_factory()
    replacement = tmux_server_factory()
    adapter = tmux.TmuxAdapter(
        config=types.TmuxBackendConfig(socket=str(original.socket_path)),
        env=v03_env.env,
        caller_cwd=non_git_cwd,
        monitor_interval=10,
    )
    initial = adapter._connect(launching=True)
    if not initial.native_metadata:
        mux_evidence.blocked("tmux_native_metadata", "local tmux metadata protocol unavailable")
    query = tmux._query_metadata
    calls = []

    def replace_after_wait(
        endpoint: tmux._TmuxEndpoint, *args: str, timeout: float
    ) -> tuple[int, subprocess.CompletedProcess[str]] | None:
        calls.append(args[0])
        if args[0] == "display-message":
            endpoint = replace(endpoint, path=str(replacement.socket_path))
            reply = query(endpoint, *args, timeout=timeout)
            assert reply is not None and reply[0] == replacement.server_pid
            return reply
        return query(endpoint, *args, timeout=timeout)

    monkeypatch.setattr(tmux, "_query_metadata", replace_after_wait)
    _, outcome = adapter.run_visible(["/bin/true"], non_git_cwd, wait=True)
    assert calls == ["list-sessions", "display-message"]
    assert outcome is not None and outcome.status is types.VisibleRunStatus.SERVER_DISCONNECTED
    assert not list(safeio.resolve_runtime_subdir(v03_env.env, "exec").iterdir())


@pytest.mark.parametrize("socket_name", ["tmux.sock", "雪.sock"])
def test_tmux_metadata_preserves_unicode_session_identity(
    socket_name: str,
    short_socket_dir: Path,
    v03_env: HermeticEnv,
    non_git_cwd: Path,
    mux_evidence: MuxEvidence,
) -> None:
    from sheba.mux.tmux import TmuxAdapter

    socket_path = str(short_socket_dir / socket_name)
    env = v03_env.env | {"LC_ALL": "C.UTF-8"}
    cli = [mux_evidence.require_binary("tmux"), "-u", "-f", os.devnull, "-S", socket_path]
    session = "work雪"
    subprocess.run(
        [*cli, "new-session", "-d", "-s", session, "--", "/bin/sleep", "60"],
        cwd=non_git_cwd,
        env=env,
        check=True,
        timeout=10,
    )
    try:

        def adapter(name: str) -> TmuxAdapter:
            return TmuxAdapter(
                config=types.TmuxBackendConfig(socket=socket_path, session=name),
                env=env,
                caller_cwd=non_git_cwd,
            )

        with pytest.raises(types.HostUnavailableError) as absent:
            adapter("work__").run_visible(["/bin/true"], non_git_cwd, wait=True)
        assert absent.value.code == "mux_session_unavailable"
        pane, outcome = adapter(session).run_visible(["/bin/true"], non_git_cwd, wait=True)
        assert pane is not None and pane.session == "$0"
        assert outcome is not None and outcome.status is types.VisibleRunStatus.EXITED
        assert outcome.exit_code == 0
    finally:
        subprocess.run([*cli, "kill-server"], env=env, check=False, timeout=10)


def test_tmux_completion_wake_allows_consecutive_splits(
    v03_env: HermeticEnv,
    tmux_server: FixtureMuxServer,
    non_git_cwd: Path,
) -> None:
    from sheba.mux.tmux import TmuxAdapter

    resized = tmux_server.run("resize-window", "-t", tmux_server.session_name, "-x", "16")
    assert resized.returncode == 0, resized.stderr
    shutdown = non_git_cwd / "helper-shutdown"
    sync_finished = non_git_cwd / "directory-synced"

    def slow_python_shutdown(argv: Sequence[str]) -> list[str]:
        assert list(argv[1:5]) == ["-B", "-I", "-S", "-c"]
        hook = f"""import atexit, os, stat, time
from pathlib import Path
sync_finished = Path({str(sync_finished)!r})
fsync = os.fsync
def delayed_directory_sync(fd):
    if stat.S_ISDIR(os.fstat(fd).st_mode) and not sync_finished.exists():
        time.sleep(0.9)
        fsync(fd)
        sync_finished.touch()
    else:
        fsync(fd)
os.fsync = delayed_directory_sync
atexit.register(lambda: (Path({str(shutdown)!r}).touch(), time.sleep(1)))
"""
        return [*argv[:5], hook + argv[5], *argv[6:]]

    adapter = TmuxAdapter(
        config=types.TmuxBackendConfig(socket=str(tmux_server.socket_path)),
        env=v03_env.env,
        caller_cwd=non_git_cwd,
        launcher_wrapper=slow_python_shutdown,
    )
    for _ in range(5):
        _, outcome = adapter.run_visible(["/bin/true"], non_git_cwd, wait=True)
        assert outcome is not None and outcome.status is types.VisibleRunStatus.EXITED
        assert outcome.exit_code == 0
        assert sync_finished.is_file()
    assert not shutdown.exists()


@pytest.mark.parametrize("target_mode", [types.MuxTargetMode.PANE, types.MuxTargetMode.WINDOW])
@pytest.mark.parametrize("configured_client", [False, True])
def test_tmux_creation_preserves_literal_launcher_and_cwd(
    target_mode: types.MuxTargetMode,
    configured_client: bool,
    v03_env: HermeticEnv,
    tmux_server: FixtureMuxServer,
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sheba.mux.tmux import TmuxAdapter

    work = non_git_cwd / """cwd '#{pid}' ; $HOME | \\ "雪"""
    work.mkdir()
    target_python = sys.executable
    helper_python = work / """python "'; $HOME \\ 雪;"""
    helper_python.symlink_to(target_python)
    monkeypatch.setattr(sys, "executable", str(helper_python))
    adapter = TmuxAdapter(
        config=types.TmuxBackendConfig(
            socket=str(tmux_server.socket_path),
            binary=str(tmux_server.command[0]) if configured_client else None,
        ),
        env=v03_env.env,
        caller_cwd=non_git_cwd,
    )
    payload = ["", "$HOME", "'semi;' | echo", '"\\雪"']
    _, outcome = adapter.run_visible(
        [
            target_python,
            "-B",
            "-I",
            "-S",
            "-c",
            "import json, os, sys; print(json.dumps([os.getcwd(), sys.argv[1:]]),"
            " file=open('args.json', 'w'))",
            *payload,
        ],
        work,
        target_mode=target_mode,
        wait=True,
    )
    assert outcome is not None and outcome.status is types.VisibleRunStatus.EXITED
    assert outcome.exit_code == 0
    assert json.loads((work / "args.json").read_bytes()) == [str(work), payload]


def test_tmux_wait_follows_pane_moved_within_session(
    v03_env: HermeticEnv,
    tmux_server: FixtureMuxServer,
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sheba.mux.tmux import TmuxAdapter

    release = non_git_cwd / "release"
    adapter = TmuxAdapter(
        config=types.TmuxBackendConfig(socket=str(tmux_server.socket_path)),
        env=v03_env.env,
        caller_cwd=non_git_cwd,
        monitor_interval=0.05,
    )
    find_pane = adapter._find_pane
    polls = 0

    def find_moved_pane(server: Any, pane: mux_base.PaneId) -> tuple[str, str] | None:
        nonlocal polls
        polls += 1
        if polls == 1:
            moved = tmux_server.run("break-pane", "-d", "-s", pane.native_id)
            assert moved.returncode == 0, moved.stderr
        live = find_pane(server, pane)
        if polls == 2:
            assert live is not None and live[0] != pane.window_id and live[1] == "0"
            release.touch()
        return live

    monkeypatch.setattr(adapter, "_find_pane", find_moved_pane)
    target = (
        "import os, sys, time\n"
        "deadline = time.monotonic() + 10\n"
        "while not os.path.exists(sys.argv[1]) and time.monotonic() < deadline:\n"
        "    time.sleep(0.01)\n"
        "sys.exit(17 if os.path.exists(sys.argv[1]) else 88)"
    )
    try:
        _, outcome = adapter.run_visible(
            [sys.executable, "-c", target, str(release)], non_git_cwd, wait=True
        )
    finally:
        release.touch()
    assert polls >= 2
    assert outcome is not None and outcome.status is types.VisibleRunStatus.EXITED
    assert outcome.exit_code == 17


@pytest.mark.parametrize(
    ("action", "status"),
    [("finish", "exited"), ("close", "closed_externally"), ("server-death", "server_disconnected")],
)
def test_t083_tmux_wait_follows_pane_moved_across_sessions(
    action: str,
    status: str,
    v03_env: HermeticEnv,
    tmux_server: FixtureMuxServer,
    non_git_cwd: Path,
) -> None:
    from sheba.mux.tmux import TmuxAdapter

    server = tmux_server
    source, original_window = _tmux_test_value(
        server, "display-message", "-t", server.session_name, "-p", "#{session_id} #{window_id}"
    ).split()
    destination, target_pane = _tmux_test_value(
        server,
        "new-session",
        "-d",
        "-s",
        "other",
        "-P",
        "-F",
        "#{session_id} #{pane_id}",
        "--",
        "/bin/sleep",
        "300",
    ).split()
    v03_env.write_host_toml(
        _CONFIG_V1
        + f'[mux.tmux]\nsocket = "{server.socket_path}"\nsession = "{server.session_name}"\n'
    )
    release = non_git_cwd / "release"
    ready = non_git_cwd / "target-ready"
    target = f"""import os, sys, time
from pathlib import Path
ready, release = Path({str(ready)!r}), Path({str(release)!r})
ready.with_suffix('.tmp').write_text(os.environ['TMUX_PANE'])
ready.with_suffix('.tmp').rename(ready)
deadline = time.monotonic() + 18
while not release.exists() and time.monotonic() < deadline:
    time.sleep(0.01)
sys.exit(37 if release.exists() else 88)
"""
    with subprocess.Popen(
        [
            sys.executable,
            "-m",
            "sheba",
            "mux",
            "run",
            "--backend",
            "tmux",
            "--no-focus",
            "--wait",
            "--json",
            "--",
            sys.executable,
            "-c",
            target,
        ],
        cwd=non_git_cwd,
        env=v03_env.env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as run:
        try:
            deadline = time.monotonic() + 8
            while not ready.exists() and run.poll() is None and time.monotonic() < deadline:
                time.sleep(0.01)
            assert ready.exists(), "target did not start"
            native_id = ready.read_text(encoding="utf-8")
            pane = mux_base.PaneId(
                types.MuxBackendId.TMUX,
                f"{server.socket_path}:{server.server_pid}",
                source,
                native_id,
                original_window,
            )
            _tmux_test_value(server, "join-pane", "-d", "-s", native_id, "-t", target_pane)
            assert (
                native_id
                not in _tmux_test_value(
                    server, "list-panes", "-s", "-t", source, "-F", "#{pane_id}"
                ).splitlines()
            )
            assert (
                f"{native_id} 0"
                in _tmux_test_value(
                    server, "list-panes", "-s", "-t", destination, "-F", "#{pane_id} #{pane_dead}"
                ).splitlines()
            )
            # Keep the target blocked across several monitor ticks in its new session.
            with pytest.raises(subprocess.TimeoutExpired):
                out, err = run.communicate(timeout=1)
                pytest.fail(f"wait ended while the moved pane was live: {out} {err}")

            if action == "finish":
                adapter = TmuxAdapter(
                    config=types.TmuxBackendConfig(socket=str(server.socket_path)),
                    env=v03_env.env,
                    caller_cwd=non_git_cwd,
                )
                for mutate in (adapter.focus, adapter.close):
                    with pytest.raises(types.ConflictOrDeniedError) as rejected:
                        mutate(pane)
                    assert rejected.value.code == "pane_scope_mismatch"
                connected = adapter._connect(expected_instance=pane.server_instance)
                assert (
                    adapter._cleanup_pane(connected, pane)
                    is mux_base.MuxCleanupFailure.SCOPE_CHANGED
                )
                release.touch()
            elif action == "close":
                _tmux_test_value(server, "kill-pane", "-t", native_id)
            else:
                os.kill(server.server_pid, signal.SIGKILL)
            out, err = run.communicate(timeout=8)
        finally:
            release.touch()
            if run.poll() is None:
                run.kill()

    result = json.loads(out)
    assert result["pane_id"] == pane.to_dict()
    assert result["outcome"] == {
        "status": status,
        "exit_code": 37 if action == "finish" else None,
        "signal": None,
        "error_code": None if action == "finish" else status,
        "error_errno": None,
    }
    if action == "finish":
        assert run.returncode == 0 and err == ""
    else:
        assert run.returncode == 6 and json.loads(err)["error"]["code"] == status
    assert not list((Path(v03_env.env["XDG_RUNTIME_DIR"]) / "sheba" / "exec").iterdir())


def test_exec_line_rejects_trailing_bytes_in_same_read() -> None:
    receiver, sender = socket.socketpair()
    with receiver, sender:
        sender.sendall(b'{"status":"spawned"}\nextra')
        with pytest.raises(types.StateIOError) as rejected:
            exec_helper._recv_line(receiver, deadline=time.monotonic() + 1)
        assert rejected.value.code == "invalid_exec_wire"


@pytest.mark.parametrize("fault", ["rc4", "instance_after_record"])
def test_rex_local_control_wait_checks_original_and_owned_scope(
    v03_env: HermeticEnv,
    rex_server: FixtureMuxServer,
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
    fault: str,
) -> None:
    from sheba.mux._rex_control import RexControl
    from sheba.mux.rex import RexAdapter, _CompletionFile, _RexClient

    recorded = False
    operations: list[str] = []
    request = RexControl.request
    call = _RexClient.call
    read_completion = _CompletionFile.read

    def observe(
        self: RexControl, method: str, payload: dict[str, object], **kwargs: Any
    ) -> dict[str, object]:
        operations.append(method)
        response = request(self, method, payload, **kwargs)
        if method == "server.status" and recorded and fault == "instance_after_record":
            return response | {"instance_id": "replacement"}
        return response

    def read_record(self: _CompletionFile) -> exec_helper.ExecCompletionRecord:
        nonlocal recorded
        record = read_completion(self)
        recorded = True
        operations.append("record")
        return record

    def native_wait(self: _RexClient, *args: str, **kwargs: Any) -> subprocess.CompletedProcess:
        result = call(self, *args, **kwargs)
        if args[0] == "wait" and fault == "rc4":
            assert result.returncode == 0 and result.stdout
            return subprocess.CompletedProcess(result.args, 4, stdout=b"", stderr=b"")
        return result

    monkeypatch.setattr(RexControl, "request", observe)
    monkeypatch.setattr(_CompletionFile, "read", read_record)
    monkeypatch.setattr(_RexClient, "call", native_wait)
    adapter = RexAdapter(
        config=types.RexBackendConfig(socket=str(rex_server.socket_path)),
        env=v03_env.env,
        caller_cwd=non_git_cwd,
    )
    pane, outcome = adapter.run_visible(["/bin/true"], non_git_cwd, wait=True)
    assert pane is not None
    assert outcome is not None and outcome.status is types.VisibleRunStatus.SERVER_DISCONNECTED
    remaining = rex_server.run("block", "ls", "-s", pane.session, "--json")
    assert remaining.returncode == 0
    blocks = json.loads(remaining.stdout)["blocks"]
    if fault == "rc4":
        close = operations.index("block.close")
        assert operations[close - 1] == "session.describe_block"
        assert "server.status" in operations[operations.index("session.new_split") + 1 : close - 1]
        assert len(blocks) == 1 and blocks[0]["block_id"] != pane.native_id
    else:
        assert operations[operations.index("record") + 1 :] == ["server.status"]
        assert any(block["block_id"] == pane.native_id for block in blocks)
    exec_dir = safeio.resolve_runtime_subdir(v03_env.env, "exec")
    assert not list(exec_dir.glob("exec_*.status.json"))


@pytest.mark.parametrize(
    ("transport", "fault"),
    [("native", "lost"), ("cli", "lost"), ("cli", "replaced")],
)
def test_t085_rex_server_changes_during_final_inspection(
    transport: str,
    fault: str,
    v03_env: HermeticEnv,
    rex_server: FixtureMuxServer,
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from sheba import cli
    from sheba.mux._rex_control import RexControl
    from sheba.mux.rex import _RexClient

    binary = f'binary = "{rex_server.command[0]}"\n' if transport == "cli" else ""
    v03_env.write_host_toml(
        _CONFIG_V1 + f'[mux.rex]\nsocket = "{rex_server.socket_path}"\nsession = "work"\n{binary}'
    )
    monkeypatch.setattr(cli, "_environment", lambda: v03_env.env)
    exec_dir = safeio.resolve_runtime_subdir(v03_env.env, "exec")
    unverified = exec_dir / f"exec_{'0' * 32}.status.json"
    unverified.write_bytes(b"unverified\n")
    request, call = RexControl.request, _RexClient.call
    waited = False
    completed: Path | None = None
    inspection_peer: RexControl | None = None
    inspected_scope: tuple[str, str, str] | None = None
    rechecks = 0
    close_calls = []

    def begin_inspection() -> None:
        nonlocal completed
        if completed is None:
            (completed,) = (path for path in exec_dir.glob("*.status.json") if path != unverified)

    def native(
        self: RexControl, method: str, payload: dict[str, Any], **kwargs: Any
    ) -> dict[str, object]:
        nonlocal inspection_peer, rechecks
        if method == "block.close":
            close_calls.append(method)
        if method == "session.describe_block" and waited:
            begin_inspection()
            inspection_peer = self
            self.close()
            raise types.HostUnavailableError("synthetic lost inspection connection")
        if method == "server.status" and inspection_peer is not None:
            assert self is not inspection_peer
            rechecks += 1
            raise types.HostUnavailableError("synthetic lost server")
        return request(self, method, payload, **kwargs)

    def command(self: _RexClient, *args: str, **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        nonlocal waited, inspected_scope, rechecks
        if _rex_cli_close_request(args) or args[:2] == ("block", "close"):
            close_calls.append(args[:2])
        if args[:2] == ("block", "inspect") and waited:
            begin_inspection()
            if fault == "lost":
                return subprocess.CompletedProcess(args, 4, b"", b"")
            # The replacement answers on the same socket with the same block scope.
            reply = call(self, *args, **kwargs)
            body = json.loads(reply.stdout)
            inspected_scope = (
                body["session_id"],
                body["block"]["window_id"],
                body["block"]["block_id"],
            )
            return reply
        if args[:2] == ("server", "status") and completed is not None:
            rechecks += 1
            if fault == "lost":
                return subprocess.CompletedProcess(args, 4, b"", b"")
            reply = call(self, *args, **kwargs)
            status = json.loads(reply.stdout) | {"instance_id": "replacement"}
            reply.stdout = json.dumps(status).encode()
            return reply
        reply = call(self, *args, **kwargs)
        if args[0] == "wait":
            assert reply.returncode == 0
            waited = True
        return reply

    monkeypatch.setattr(RexControl, "request", native)
    monkeypatch.setattr(_RexClient, "call", command)
    code = cli.main(
        [
            "mux",
            "run",
            "--backend",
            "rex",
            "-C",
            str(non_git_cwd),
            "--window",
            "--wait",
            "--json",
            "--",
            "/bin/true",
        ]
    )
    captured = capsys.readouterr()
    result = json.loads(captured.out)
    pane = result["pane_id"]
    if fault == "replaced":
        assert pane["server_instance"] != "replacement" and pane["window_id"] is not None
        assert inspected_scope == (pane["session"], pane["window_id"], pane["native_id"])
    assert (code, result["outcome"]["status"]) == (6, "server_disconnected")
    assert json.loads(captured.err)["error"]["code"] == "server_disconnected"
    assert rechecks == 1
    assert not close_calls
    assert completed is not None and not completed.exists()
    assert unverified.read_bytes() == b"unverified\n"


@pytest.mark.parametrize("transport", ("native", "cli"))
@pytest.mark.parametrize(
    ("fault", "attempts", "diagnostic"),
    [
        ("before", 2, None),
        ("after", 1, None),
        ("retry-after", 2, None),
        ("persistent", 2, "mux_cleanup_failed"),
        ("moved", 1, "mux_cleanup_scope_changed"),
        ("replaced", 1, "mux_cleanup_server_replaced"),
        ("unreachable", 1, "mux_cleanup_server_unreachable"),
    ],
)
def test_l2_rex_recovers_failed_final_close_in_verified_scope(
    transport: str,
    fault: str,
    attempts: int,
    diagnostic: str | None,
    v03_env: HermeticEnv,
    rex_server: FixtureMuxServer,
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from sheba import cli
    from sheba.mux._rex_control import RexControl, RexMethodError
    from sheba.mux.rex import _RexClient

    binary = f'binary = "{rex_server.command[0]}"\n' if transport == "cli" else ""
    v03_env.write_host_toml(
        _CONFIG_V1 + f'[mux.rex]\nsocket = "{rex_server.socket_path}"\nsession = "work"\n{binary}'
    )
    monkeypatch.setattr(cli, "_environment", lambda: v03_env.env)
    request, call = RexControl.request, _RexClient.call
    events: list[str] = []
    close_scopes: list[tuple[str, str]] = []
    close_connections: list[RexControl] = []

    def coverage(decision: str) -> bool:
        return fault == decision and bool(close_scopes)

    def close_may_have_happened() -> bool:
        return fault == "after" or (fault in {"before", "retry-after"} and len(close_scopes) == 2)

    def move_metadata(payload: dict[str, Any]) -> None:
        blocks = [payload["block"]] if "block" in payload else payload.get("blocks", [])
        for block in blocks:
            if block["block_id"] == close_scopes[0][1]:
                block["window_id"] = "window:moved"

    def native(
        self: RexControl, method: str, payload: dict[str, Any], **kwargs: Any
    ) -> dict[str, object]:
        events.append(method)
        if method == "block.close":
            close_scopes.append((payload["session_id"], payload["block_id"]))
            close_connections.append(self)
            if close_may_have_happened():
                reply = request(self, method, payload, **kwargs)
                if fault == "before":
                    return reply
            if fault == "persistent":
                raise RexMethodError()
            self.close()
            raise types.HostUnavailableError("synthetic dropped close response")
        if method == "server.status" and coverage("unreachable"):
            raise types.HostUnavailableError("synthetic lost server")
        reply = request(self, method, payload, **kwargs)
        if method == "server.status" and coverage("replaced"):
            return reply | {"instance_id": "replacement"}
        if method in {"session.describe_block", "session.list_blocks"} and coverage("moved"):
            move_metadata(reply)
        return reply

    def command(self: _RexClient, *args: str, **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        mutation = _rex_cli_mutation(args)
        event = " ".join(args[:2]) if args[0] in {"block", "server"} else args[0]
        events.append(mutation.get("method", event))
        if mutation.get("method") == "block.close":
            scope = mutation["request"]
            close_scopes.append((scope["session_id"], scope["block_id"]))
            if close_may_have_happened():
                reply = call(self, *args, **kwargs)
                assert reply.returncode == 0
                if fault == "before":
                    return reply
            if fault in {"persistent", "moved"}:
                return subprocess.CompletedProcess(args, 4, b"", _SECRET_LABEL.encode())
            if fault == "before":
                raise types.StateIOError(
                    "synthetic unavailable child status", code="child_status_unavailable"
                )
            raise types.HostUnavailableError("synthetic dropped close response")
        if args[:2] == ("server", "status") and coverage("unreachable"):
            return subprocess.CompletedProcess(args, 4, b"", b"")
        reply = call(self, *args, **kwargs)
        if args[:2] == ("server", "status") and coverage("replaced"):
            reply.stdout = json.dumps(
                json.loads(reply.stdout) | {"instance_id": "replacement"}
            ).encode()
        if args[:2] in {("block", "inspect"), ("block", "ls")} and coverage("moved"):
            record = json.loads(reply.stdout)
            move_metadata(record)
            reply.stdout = json.dumps(record).encode()
        return reply

    monkeypatch.setattr(RexControl, "request", native)
    monkeypatch.setattr(_RexClient, "call", command)
    code = cli.main(
        [
            "mux",
            "run",
            "--backend",
            "rex",
            "-C",
            str(non_git_cwd),
            "--wait",
            "--json",
            "--",
            "/bin/true",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    result = json.loads(captured.out)
    assert (result["outcome"]["status"], result["outcome"]["exit_code"]) == ("exited", 0)
    pane = result["pane_id"]
    assert close_scopes == [(pane["session"], pane["native_id"])] * attempts
    status = "server.status" if transport == "native" else "server status"
    assert events.count("session.new_split") == 1
    assert events[events.index("block.close") + 1] == status
    if transport == "native" and attempts == 2:
        assert close_connections[0] is not close_connections[1]
    if diagnostic is None:
        assert captured.err == ""
    else:
        assert json.loads(captured.err)["warning"]["code"] == diagnostic
        assert _SECRET_LABEL not in captured.err
    remaining = rex_server.run("block", "ls", "-s", pane["session"], "--json")
    assert remaining.returncode == 0
    blocks = {block["block_id"] for block in json.loads(remaining.stdout)["blocks"]}
    assert (pane["native_id"] in blocks) == (diagnostic is not None)
    assert len(blocks - {pane["native_id"]}) == 1
    assert not list(safeio.resolve_runtime_subdir(v03_env.env, "exec").iterdir())


@pytest.mark.parametrize("listing", ["sessions", "blocks"])
@pytest.mark.parametrize(
    ("fault", "warning"),
    [
        ("original", None),
        ("replaced", "mux_cleanup_server_replaced"),
        ("unreachable", "mux_cleanup_server_unreachable"),
    ],
)
def test_t088_rex_cli_cleanup_confirms_empty_listing_on_original_server(
    listing: str,
    fault: str,
    warning: str | None,
    v03_env: HermeticEnv,
    rex_server: FixtureMuxServer,
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from sheba import cli
    from sheba.mux.rex import _RexClient

    v03_env.write_host_toml(
        _CONFIG_V1
        + f'[mux.rex]\nsocket = "{rex_server.socket_path}"\nsession = "work"\n'
        + f'binary = "{rex_server.command[0]}"\n'
    )
    monkeypatch.setattr(cli, "_environment", lambda: v03_env.env)
    exec_dir = safeio.resolve_runtime_subdir(v03_env.env, "exec")
    unverified = exec_dir / f"exec_{'0' * 32}.status.json"
    unverified.write_bytes(b"unverified\n")
    call = _RexClient.call
    close_attempts = []
    recovery_steps = []
    saw_listing = False

    def command(self: _RexClient, *args: str, **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        nonlocal saw_listing
        if close := _rex_cli_close_request(args):
            assert len(list(exec_dir.glob("*.status.json"))) == 2
            reply = call(self, *args, **kwargs)
            assert json.loads(reply.stdout)["result"]["block_id"] == close["block_id"]
            close_attempts.append(close)
            # The original server applied the close, but the caller lost its response.
            return subprocess.CompletedProcess(args, 4, b"", b"")
        if close_attempts:
            step = args[:2]
            recovery_steps.append((step, kwargs["deadline"]))
            if step == ("server", "status") and saw_listing:
                if fault == "unreachable":
                    return subprocess.CompletedProcess(args, 4, b"", b"")
                if fault == "replaced":
                    reply = call(self, *args, **kwargs)
                    reply.stdout = json.dumps(
                        json.loads(reply.stdout) | {"instance_id": "replacement"}
                    ).encode()
                    return reply
            enumeration = ("ls", "--json") if listing == "sessions" else ("block", "ls")
            if step == enumeration:
                # The replacement or disconnection happens while this reply is in flight.
                saw_listing = True
                return subprocess.CompletedProcess(args, 0, json.dumps({listing: []}).encode(), b"")
        return call(self, *args, **kwargs)

    monkeypatch.setattr(_RexClient, "call", command)
    code = cli.main(
        [
            "mux",
            "run",
            "--backend",
            "rex",
            "-C",
            str(non_git_cwd),
            "--window",
            "--wait",
            "--json",
            "--",
            sys.executable,
            "-c",
            "raise SystemExit(9)",
        ]
    )
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert (code, payload["outcome"]["status"], payload["outcome"]["exit_code"]) == (0, "exited", 9)
    pane = payload["pane_id"]
    assert close_attempts == [{"session_id": pane["session"], "block_id": pane["native_id"]}]
    assert list(exec_dir.iterdir()) == [unverified]
    assert unverified.read_bytes() == b"unverified\n"
    if warning is None:
        assert captured.err == ""
    else:
        assert captured.err
        assert json.loads(captured.err)["warning"]["code"] == warning
    steps = [step for step, _ in recovery_steps]
    assert saw_listing and steps[1] == ("block", "inspect")
    assert [steps[0], steps[-1]] == [("server", "status")] * 2
    assert steps.count(("server", "status")) == 2
    assert len({deadline for _, deadline in recovery_steps}) == 1


@pytest.mark.parametrize(
    ("backend", "fault", "attempts"),
    [
        ("rex", "wait-closed", 0),
        ("rex", "before-close", 2),
        ("rex", "after-close", 1),
        ("rex", "persistent", 2),
        ("tmux", "before-close", 2),
        ("tmux", "after-close", 1),
        ("tmux", "persistent", 2),
    ],
)
def test_t073_mux_cli_preserves_control_exit_status_with_inherited_sigchld_ignore(
    backend: str,
    fault: str,
    attempts: int,
    v03_env: HermeticEnv,
    non_git_cwd: Path,
    request: pytest.FixtureRequest,
    mux_evidence: MuxEvidence,
) -> None:
    server: FixtureMuxServer = request.getfixturevalue(f"{backend}_server")
    binary = str(server.command[0])
    log = v03_env.root / "control.jsonl"
    wait_log = v03_env.root / "wait.json"
    failed = v03_env.root / "close-failed"
    wrapper = _write_exec_script(
        v03_env.root / f"{backend}-cli",
        f"""
import json, os, signal, subprocess, sys
from pathlib import Path

prefix = [{binary!r}, *sys.argv[1:{6 if backend == "rex" else 3}]]
args = sys.argv[{6 if backend == "rex" else 3}:]
with Path({str(log)!r}).open("a") as stream:
    print(json.dumps(args), file=stream)
if args[0] == "do":
    closing = json.loads(args[args.index("--args") + 1])["method"] == "block.close"
else:
    closing = args[0] == "if-shell" and any(arg.startswith("kill-pane ") for arg in args)
signal.signal(signal.SIGCHLD, signal.SIG_DFL)
if {fault!r} == "wait-closed" and args[0] == "wait":
    subprocess.run([*prefix, "block", "close", *args[1:-1]], check=True, capture_output=True)
    waited = subprocess.run([*prefix, *args], capture_output=True)
    Path({str(wait_log)!r}).write_text(json.dumps([waited.returncode, waited.stdout.decode()]))
    sys.stdout.buffer.write(waited.stdout)
    raise SystemExit(waited.returncode)
if closing:
    if {fault!r} == "after-close":
        subprocess.run([*prefix, *args], check=True, capture_output=True)
    marker = Path({str(failed)!r})
    if {fault!r} != "before-close" or not marker.exists():
        marker.touch()
        print({_SECRET_LABEL!r}, file=sys.stderr)
        raise SystemExit(19)
os.execv(prefix[0], [*prefix, *args])
""",
    )
    v03_env.write_host_toml(
        _CONFIG_V1 + f'[mux.{backend}]\nsocket = "{server.socket_path}"\nbinary = "{wrapper}"\n'
    )
    if backend == "tmux":
        # Keep a real startup failure in the pane until the adapter removes it.
        retained = server.run("set-option", "-gw", "remain-on-exit", "on")
        assert retained.returncode == 0, retained.stderr
        target = v03_env.root / "unstartable"
        target.write_text(f"#!{v03_env.root / 'missing-interpreter'}\n", encoding="utf-8")
        target.chmod(0o700)
        argv = [str(target)]
    elif fault == "wait-closed":
        argv = ["/bin/sleep", "30"]
    else:
        argv = ["/bin/false"]

    run = _cli_with_inherited_sigchld(
        non_git_cwd,
        v03_env.env,
        "mux",
        "run",
        "--backend",
        backend,
        "--wait",
        "--json",
        "--",
        *argv,
    )
    if fault == "wait-closed":
        assert json.loads(wait_log.read_bytes()) == [3, ""]
    payload = json.loads(run.stdout)
    pane = payload["pane_id"]
    if fault == "wait-closed":
        assert run.returncode == 6, run.stderr
        assert payload["outcome"]["status"] == "closed_externally"
        assert json.loads(run.stderr)["error"]["code"] == "closed_externally"
    elif backend == "rex":
        assert run.returncode == 0, run.stderr
        assert payload["outcome"]["status"] == "exited"
        assert payload["outcome"]["exit_code"] == 1
        if fault == "persistent":
            assert json.loads(run.stderr)["warning"]["code"] == "mux_cleanup_failed"
        else:
            assert run.stderr == ""
    else:
        assert run.returncode == 5, run.stderr
        assert payload["outcome"]["status"] == "spawn_failed"
        error = json.loads(run.stderr)["error"]
        assert error["code"] == "spawn_failed"
        assert ("survived cleanup" in error["message"]) == (fault == "persistent")
    assert _SECRET_LABEL not in run.stderr

    calls = [json.loads(line) for line in log.read_text().splitlines()]
    if backend == "rex":
        close_indexes = [i for i, args in enumerate(calls) if _rex_cli_close_request(args)]
        for i in close_indexes:
            mutation = _rex_cli_mutation(calls[i])
            assert mutation["request"] == {
                "session_id": pane["session"],
                "block_id": pane["native_id"],
            }
            assert mutation["window_id"] == pane["window_id"]
        verify = ["server", "status", "--json"]
        listings = server.run("block", "ls", "-s", pane["session"], "--json")
        live = {block["block_id"] for block in json.loads(listings.stdout)["blocks"]}
    else:
        target_scope = f"{pane['session']}:{pane['window_id']}.{pane['native_id']}"
        close_indexes = [
            i for i, args in enumerate(calls) if f"kill-pane -t '{target_scope}'" in args
        ]
        verify = ["display-message", "-p"]
        listings = server.run("list-panes", "-a", "-F", "#{pane_id}")
        live = set(listings.stdout.splitlines())
    assert listings.returncode == 0, listings.stderr
    assert len(close_indexes) == attempts
    if close_indexes:
        recovery = calls[close_indexes[0] + 1 :]
        assert recovery and recovery[0][: len(verify)] == verify
    assert (pane["native_id"] in live) == (fault == "persistent")
    assert len(live - {pane["native_id"]}) == 1
    assert not list(safeio.resolve_runtime_subdir(v03_env.env, "exec").iterdir())
    mux_evidence.record(
        f"{backend}_cli_child_status",
        types.ExecutionStatus.PASS,
        types.CapabilityState.PASSED,
        f"Verified {fault} with SIGCHLD inherited ignored and caller disposition restored",
    )


@pytest.mark.parametrize("backend", ["rex", "tmux"])
def test_t073_mux_cli_refuses_unobservable_control_status(
    backend: str, v03_env: HermeticEnv, non_git_cwd: Path
) -> None:
    executed = v03_env.root / "unexpected-cli-start"
    wrapper = _write_exec_script(
        v03_env.root / f"{backend}-cli",
        f"from pathlib import Path\nPath({str(executed)!r}).touch()",
    )
    sock_path = Path(v03_env.env["XDG_RUNTIME_DIR"]) / "mux.sock"
    v03_env.write_host_toml(
        _CONFIG_V1 + f'[mux.{backend}]\nsocket = "{sock_path}"\nbinary = "{wrapper}"\n'
    )
    with _bind_private_unix_socket(sock_path):
        run = _cli_with_inherited_sigchld(
            non_git_cwd,
            v03_env.env,
            "mux",
            "status",
            "--backend",
            backend,
            "--json",
            concurrent=True,
        )
    _assert_cli_error(run, 6, "child_status_unavailable")
    assert not executed.exists()


@pytest.mark.parametrize("negotiation", ["older", "bad_peer", "invalid_revision"])
def test_rex_local_control_only_downgrades_for_compatible_cli_fallback(
    v03_env: HermeticEnv,
    rex_server: FixtureMuxServer,
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
    negotiation: str,
) -> None:
    from sheba.mux import _rex_control
    from sheba.mux.rex import RexAdapter, _RexClient

    cli_calls: list[str] = []
    call = _RexClient.call
    read_message = _rex_control.RexControl._read_message

    def observe_cli(self: _RexClient, *args: str, **kwargs: Any) -> subprocess.CompletedProcess:
        cli_calls.append(_rex_cli_mutation(args).get("method", args[0]))
        return call(self, *args, **kwargs)

    def override_welcome(self: _rex_control.RexControl, deadline: float) -> dict[str, object]:
        message = read_message(self, deadline)
        if message.get("type") == "welcome":
            revision = 30 if negotiation == "older" else True
            return message | {"api_revision": revision}
        return message

    monkeypatch.setattr(_RexClient, "call", observe_cli)
    if negotiation == "bad_peer":
        monkeypatch.setattr(
            _rex_control, "_get_peer_credentials", lambda _sock: (os.geteuid() + 1, None)
        )
    else:
        monkeypatch.setattr(_rex_control.RexControl, "_read_message", override_welcome)
    adapter = RexAdapter(
        config=types.RexBackendConfig(socket=str(rex_server.socket_path)),
        env=v03_env.env,
        caller_cwd=non_git_cwd,
    )
    if negotiation == "older":
        _, outcome = adapter.run_visible(["/bin/true"], non_git_cwd, wait=True)
        assert outcome is not None and outcome.status is types.VisibleRunStatus.EXITED
        assert cli_calls.count("session.new_split") == cli_calls.count("wait") == 1
        assert cli_calls.count("block.close") == 1
    else:
        expected = types.HostUnavailableError if negotiation == "bad_peer" else types.StateIOError
        with pytest.raises(expected):
            adapter.run_visible(["/bin/true"], non_git_cwd, wait=True)
        assert not cli_calls


def test_l2_live_rex_compliance_suite(
    v03_env: HermeticEnv,
    rex_server_factory: Callable[..., FixtureMuxServer],
    live_block_sync: CrossProcessPause,
    non_git_cwd: Path,
    mux_evidence: MuxEvidence,
) -> None:
    from sheba.mux.rex import RexAdapter

    work = non_git_cwd
    server = rex_server_factory(
        env_overrides={"SERVER_SECRET_KEY": MARKER_SERVER_ENV},
        session_name="work",
    )
    # Create a second session on the SAME live server for same-server wrong-session scope refusal!
    sec = server.run("new", "other_session", "--shell=none", "--", "/bin/sleep", "300")
    assert sec.returncode == 0, sec.stderr

    # Declare SERVER_SECRET_KEY & CALLER_SECRET_KEY as granted-projects secrets in host.toml.
    v03_env.write_host_toml(
        _CONFIG_V1
        + '[mux]\nbackend = "rex"\n'
        + f'[mux.rex]\nsocket = "{server.socket_path}"\nsession = "work"\n'
        + _LIVE_PRIVATE_PROVIDERS
    )
    run_env = dict(v03_env.env) | {
        "CALLER_ONLY_PUBLIC": MARKER_CALLER_ENV,
        "CALLER_SECRET_KEY": "-".join(("sk", "caller", "ungranted", "secret", "9999")),
    }

    # 1. Metadata-only status: separate CLI & server versions + api_revision + transport_verified.
    r_status = run_sheba_subprocess(
        ["mux", "status", "--cwd", str(work), "--json"], env=run_env, cwd=work
    )
    assert r_status.returncode == 0, r_status.stderr
    assert r_status.stderr == ""
    st = json.loads(r_status.stdout)
    assert st["backend"] == "rex"
    assert st["available"] is True
    assert st["transport_verified"] is True
    versions = st["versions"]
    release_pin = (RELEASE_GATE_REX_VERSION, RELEASE_GATE_REX_API_REVISION)
    assert (versions["cli_version"], versions["cli_api_revision"]) == release_pin
    assert (versions["server_version"], versions["server_api_revision"]) == release_pin
    assert st["tailscale_state"] == "disabled"

    # 2. Single-arg & multi-arg shell metacharacters / NAME=value literal argv execution.
    _assert_live_mux_rejects_single_argument_shell_syntax(work, run_env)
    meta_out = work / "meta.json"
    meta_script = _write_exec_script(
        work / "meta_check.py",
        f"import json, sys; open({str(meta_out)!r}, 'w').write(json.dumps(sys.argv[1:]))\n",
    )
    tricky = ["FOO=bar; rm -rf /", "$(uname)", "`id`", "a 'b' \"c\" | d"]
    r_meta = run_sheba_subprocess(
        ["mux", "run", "--cwd", str(work), "--wait", "--json", "--", str(meta_script), *tricky],
        env=run_env,
        cwd=work,
    )
    assert r_meta.returncode == 0, r_meta.stderr
    assert r_meta.stderr == ""
    assert json.loads(meta_out.read_text(encoding="utf-8")) == tricky

    # 3. Genuine child exits 0, 1, 2, 4, 127 (CLI exit 0, empty stderr).
    for code in (0, 1, 2, 4, 127):
        r_ex = run_sheba_subprocess(
            [
                "mux",
                "run",
                "--cwd",
                str(work),
                "--wait",
                "--json",
                "--",
                sys.executable,
                "-c",
                f"import sys; sys.exit({code})",
            ],
            env=run_env,
            cwd=work,
        )
        assert r_ex.returncode == 0, (code, r_ex.stdout, r_ex.stderr)
        assert r_ex.stderr == ""
        out = json.loads(r_ex.stdout)
        assert out["outcome"]["status"] == "exited"
        assert out["outcome"]["exit_code"] == code

    # 4. SIGKILL -> CLI exit 0, outcome.status == "signaled".
    r_sig = run_sheba_subprocess(
        [
            "mux",
            "run",
            "--cwd",
            str(work),
            "--wait",
            "--json",
            "--",
            sys.executable,
            "-c",
            "import os, signal; os.kill(os.getpid(), signal.SIGKILL)",
        ],
        env=run_env,
        cwd=work,
    )
    assert r_sig.returncode == 0, (r_sig.stdout, r_sig.stderr)
    assert r_sig.stderr == ""
    out_sig = json.loads(r_sig.stdout)
    assert out_sig["outcome"]["status"] == "signaled"
    assert out_sig["outcome"]["signal"] == signal.SIGKILL

    # 5. ENOENT/EACCES -> exit 5, stdout outcome.status=="spawn_failed" + stderr JSON.
    noexec = work / "noexec_rex"
    noexec.write_text("#!/bin/sh\necho no\n", encoding="utf-8")
    os.chmod(noexec, 0o600)
    for bad_bin, exp_errno in ((work / "does_not_exist", 2), (noexec, 13)):
        r_fail = run_sheba_subprocess(
            ["mux", "run", "--cwd", str(work), "--wait", "--json", "--", str(bad_bin)],
            env=run_env,
            cwd=work,
        )
        assert r_fail.returncode == types.ExitCode.HOST_UNAVAILABLE, (r_fail.stdout, r_fail.stderr)
        out_fail = json.loads(r_fail.stdout)
        assert out_fail["outcome"]["status"] == "spawn_failed"
        assert out_fail["outcome"]["error_errno"] == exp_errno
        assert json.loads(r_fail.stderr)["error"]["code"] == "spawn_failed"

    # 6. Caller-only env preserved + server-only & ungranted caller secrets scrubbed + live
    #    synchronized Rex block metadata inspection confirming zero leak of all 3 markers!
    env_dump = work / "env_dump.json"
    sync_script = _write_exec_script(
        work / "sync_target.py",
        f"""
import json, os, sys, time
from pathlib import Path
Path({str(env_dump)!r}).write_text(json.dumps({{
    "caller_pub": os.environ.get("CALLER_ONLY_PUBLIC"),
    "has_srv_secret": "SERVER_SECRET_KEY" in os.environ,
    "has_caller_secret": "CALLER_SECRET_KEY" in os.environ,
    "argv": sys.argv[1:],
}}), encoding="utf-8")
Path({str(live_block_sync.reached_file)!r}).write_text(
    os.environ.get("REX_BLOCK", "reached"), encoding="utf-8"
)
deadline = time.monotonic() + 20.0
while not Path({str(live_block_sync.release_file)!r}).exists() and time.monotonic() < deadline:
    time.sleep(0.02)
""",
    )
    child_cli = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "sheba",
            "mux",
            "run",
            "--cwd",
            str(work),
            "--wait",
            "--json",
            "--",
            str(sync_script),
            MARKER_CALLER_ARGV,
        ],
        env=run_env,
        cwd=work,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        live_block_sync.wait_until_reached()
        live_block_id = live_block_sync.reached_file.read_text(encoding="utf-8").strip()
        assert live_block_id.startswith("block:")
        ls_raw = server.run("block", "ls", "-s", "work", "--json").stdout
        insp_raw = server.run("block", "inspect", "-s", "work", live_block_id, "--json").stdout
        assert live_block_id in ls_raw and live_block_id in insp_raw
        for marker in (MARKER_CALLER_ARGV, MARKER_CALLER_ENV, MARKER_SERVER_ENV):
            assert marker not in ls_raw
            assert marker not in insp_raw
        live_block_sync.release()
        out_sync, err_sync = child_cli.communicate(timeout=15)
        assert child_cli.returncode == 0, err_sync
        assert err_sync == ""
        dumped = json.loads(env_dump.read_text(encoding="utf-8"))
        assert dumped["caller_pub"] == MARKER_CALLER_ENV
        assert dumped["has_srv_secret"] is False
        assert dumped["has_caller_secret"] is False
        assert dumped["argv"] == [MARKER_CALLER_ARGV]
        # Post-wait cleanup closed the temporary --keep-open block.
        assert live_block_id not in server.run("block", "ls", "-s", "work", "--json").stdout
    finally:
        if child_cli.poll() is None:
            live_block_sync.release()
            child_cli.kill()
            child_cli.wait()

    # 7. Live focus, live close preserving sibling, AND BOTH live scope-mismatch refusals (exit 4):
    #    (a) wrong server_instance and (b) wrong session on the SAME live server!
    adapter = RexAdapter(
        config=types.RexBackendConfig(socket=str(server.socket_path), session="work"),
        env=run_env,
        caller_cwd=work,
    )
    p1 = adapter.open_pane(["/bin/sleep", "30"], work, title="sib1", focus=False)
    p2 = adapter.open_pane(["/bin/sleep", "30"], work, title="sib2", focus=False)
    adapter.focus(p1)
    st_after_focus = adapter.status()
    focused_ids = {p.pane_id.native_id for p in st_after_focus.panes if p.focused}
    assert p1.native_id in focused_ids

    other_sid = next(s.session_id for s in st_after_focus.sessions if s.label == "other_session")
    wrong_server_handle = replace(p1, server_instance="wrong-instance-id")
    wrong_session_handle = replace(p1, session=other_sid)
    for bad_handle in (wrong_server_handle, wrong_session_handle):
        with pytest.raises(types.ConflictOrDeniedError):
            adapter.focus(bad_handle)
        with pytest.raises(types.ConflictOrDeniedError):
            adapter.close(bad_handle)

    # Close p1 -> p1 gone, p2 untouched!
    adapter.close(p1)
    live_ids = {p.pane_id.native_id for p in adapter.status().panes}
    assert p1.native_id not in live_ids
    assert p2.native_id in live_ids
    adapter.close(p2)

    # 8. External block close while waiting -> CLI exit 6, outcome.status == "closed_externally".
    ext_reached = work / "ext_reached"
    ext_cli = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "sheba",
            "mux",
            "run",
            "--cwd",
            str(work),
            "--wait",
            "--json",
            "--",
            sys.executable,
            "-c",
            (
                f"import os, time; open({str(ext_reached)!r}, 'w')"
                ".write(os.environ['REX_BLOCK']); time.sleep(30)"
            ),
        ],
        env=run_env,
        cwd=work,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 10.0
        while not ext_reached.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        target_bid = ext_reached.read_text(encoding="utf-8").strip()
        server.run("block", "close", "-s", "work", target_bid)
        out_ext, err_ext = ext_cli.communicate(timeout=15)
        assert ext_cli.returncode == types.ExitCode.IO_OR_CORRUPT_STATE
        assert json.loads(out_ext)["outcome"]["status"] == "closed_externally"
        assert json.loads(err_ext)["error"]["code"] == "closed_externally"
    finally:
        if ext_cli.poll() is None:
            ext_cli.kill()
            ext_cli.wait()

    # 9. Server SIGKILL while waiting -> CLI exit 6, outcome.status == "server_disconnected".
    srv2 = rex_server_factory(session_name="killme")
    v03_env.write_host_toml(
        _CONFIG_V1
        + f'[mux]\nbackend = "rex"\n[mux.rex]\nsocket = "{srv2.socket_path}"\nsession = "killme"\n'
    )
    kill_reached = work / "kill_reached"
    kill_cli = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "sheba",
            "mux",
            "run",
            "--cwd",
            str(work),
            "--wait",
            "--json",
            "--",
            sys.executable,
            "-c",
            f"import time; open({str(kill_reached)!r}, 'w').write('ok'); time.sleep(30)",
        ],
        env=run_env,
        cwd=work,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 10.0
        while not kill_reached.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        os.kill(srv2.server_pid, signal.SIGKILL)
        out_k, err_k = kill_cli.communicate(timeout=15)
        assert kill_cli.returncode == types.ExitCode.IO_OR_CORRUPT_STATE
        assert json.loads(out_k)["outcome"]["status"] == "server_disconnected"
        assert json.loads(err_k)["error"]["code"] == "server_disconnected"
    finally:
        if kill_cli.poll() is None:
            kill_cli.kill()
            kill_cli.wait()

    mux_evidence.record(
        "rex_mux_compliance",
        types.ExecutionStatus.PASS,
        types.CapabilityState.PASSED,
        "Verified live Rex CLI and server release pins, literal argv, and pane lifecycle",
    )


def test_l2_live_tmux_compliance_suite(
    v03_env: HermeticEnv,
    tmux_server_factory: Callable[..., FixtureMuxServer],
    tmp_path: Path,
    non_git_cwd: Path,
    mux_evidence: MuxEvidence,
) -> None:
    from sheba.mux.tmux import TmuxAdapter

    work = non_git_cwd

    # 1. Real -L <name> and default socket under disposable TMUX_TMPDIR (0660-in-0700) +
    #    missing TMUX_TMPDIR/tmux-<uid> fails exit 5 with ZERO directory creation!
    empty_tmp = tmp_path / "missing_tmux_tmp"
    empty_tmp.mkdir(mode=0o700)
    v03_env.write_host_toml(
        _CONFIG_V1 + '[mux]\nbackend = "tmux"\n[mux.tmux]\nsocket_name = "absent"\n'
    )
    r_miss = run_sheba_subprocess(
        ["mux", "status", "--cwd", str(work), "--json"],
        env=dict(v03_env.env) | {"TMUX_TMPDIR": str(empty_tmp)},
        cwd=work,
    )
    assert r_miss.returncode == types.ExitCode.HOST_UNAVAILABLE
    assert not (empty_tmp / f"tmux-{os.geteuid()}").exists()

    named_srv = tmux_server_factory(socket_name="namedsock", session_name="named")
    v03_env.write_host_toml(
        _CONFIG_V1 + '[mux]\nbackend = "tmux"\n[mux.tmux]\nsocket_name = "namedsock"\n'
    )
    r_named = run_sheba_subprocess(
        ["mux", "status", "--cwd", str(work), "--json"], env=named_srv.env, cwd=work
    )
    assert r_named.returncode == 0, r_named.stderr
    assert json.loads(r_named.stdout)["transport_verified"] is True

    default_srv = tmux_server_factory(use_default_socket=True, session_name="def")
    v03_env.write_host_toml(_CONFIG_V1 + '[mux]\nbackend = "tmux"\n')
    r_def = run_sheba_subprocess(
        ["mux", "status", "--cwd", str(work), "--json"], env=default_srv.env, cwd=work
    )
    assert r_def.returncode == 0, r_def.stderr
    assert json.loads(r_def.stdout)["transport_verified"] is True

    # 2. Main isolated tmux server with server-only secret env and second session for scope checks.
    server = tmux_server_factory(
        env_overrides={"SERVER_SECRET_KEY": MARKER_SERVER_ENV},
        session_name="work",
    )
    sec = server.run("new-session", "-d", "-s", "other_session", "--", "/bin/sleep", "300")
    assert sec.returncode == 0, sec.stderr
    before_roe = server.run("show-options", "-gqv", "remain-on-exit").stdout.strip()

    v03_env.write_host_toml(
        _CONFIG_V1
        + '[mux]\nbackend = "tmux"\n'
        + f'[mux.tmux]\nsocket = "{server.socket_path}"\nsession = "work"\n'
        + _LIVE_PRIVATE_PROVIDERS
    )
    run_env = dict(v03_env.env) | {
        "CALLER_ONLY_PUBLIC": MARKER_CALLER_ENV,
        "CALLER_SECRET_KEY": "-".join(("sk", "caller", "ungranted", "secret", "9999")),
    }

    # Literal metacharacter / NAME=value argv + env scrubbing.
    _assert_live_mux_rejects_single_argument_shell_syntax(work, run_env)
    meta_out = work / "tmux_meta.json"
    meta_script = _write_exec_script(
        work / "tmux_meta.py",
        f"""
import json, os, sys
from pathlib import Path
Path({str(meta_out)!r}).write_text(json.dumps({{
    "argv": sys.argv[1:],
    "caller_pub": os.environ.get("CALLER_ONLY_PUBLIC"),
    "has_srv_secret": "SERVER_SECRET_KEY" in os.environ,
    "has_caller_secret": "CALLER_SECRET_KEY" in os.environ,
}}), encoding="utf-8")
""",
    )
    tricky = ["FOO=bar; echo bad", "$(id)", "a 'b' \"c\" | d"]
    r_meta = run_sheba_subprocess(
        ["mux", "run", "--cwd", str(work), "--wait", "--json", "--", str(meta_script), *tricky],
        env=run_env,
        cwd=work,
    )
    assert r_meta.returncode == 0, r_meta.stderr
    assert r_meta.stderr == ""
    dumped = json.loads(meta_out.read_text(encoding="utf-8"))
    assert dumped["argv"] == tricky
    assert dumped["caller_pub"] == MARKER_CALLER_ENV
    assert dumped["has_srv_secret"] is False
    assert dumped["has_caller_secret"] is False

    # Child exits 0, 1, 2, 4, 127 + SIGKILL.
    for code in (0, 1, 2, 4, 127):
        r_ex = run_sheba_subprocess(
            [
                "mux",
                "run",
                "--cwd",
                str(work),
                "--wait",
                "--json",
                "--",
                sys.executable,
                "-c",
                f"import sys; sys.exit({code})",
            ],
            env=run_env,
            cwd=work,
        )
        assert r_ex.returncode == 0, (code, r_ex.stdout, r_ex.stderr)
        assert r_ex.stderr == ""
        out = json.loads(r_ex.stdout)
        assert out["outcome"]["status"] == "exited" and out["outcome"]["exit_code"] == code

    r_sig = run_sheba_subprocess(
        [
            "mux",
            "run",
            "--cwd",
            str(work),
            "--wait",
            "--json",
            "--",
            sys.executable,
            "-c",
            "import os, signal; os.kill(os.getpid(), signal.SIGKILL)",
        ],
        env=run_env,
        cwd=work,
    )
    assert r_sig.returncode == 0 and r_sig.stderr == ""
    assert json.loads(r_sig.stdout)["outcome"]["status"] == "signaled"
    assert json.loads(r_sig.stdout)["outcome"]["signal"] == signal.SIGKILL

    # ENOENT and EACCES -> exit 5, stdout outcome + stderr error JSON.
    noexec = work / "noexec_tmux"
    noexec.write_text("#!/bin/sh\necho no\n", encoding="utf-8")
    os.chmod(noexec, 0o600)
    for bad_bin, exp_errno in ((work / "missing_tmux_bin", 2), (noexec, 13)):
        r_fail = run_sheba_subprocess(
            ["mux", "run", "--cwd", str(work), "--wait", "--json", "--", str(bad_bin)],
            env=run_env,
            cwd=work,
        )
        assert r_fail.returncode == types.ExitCode.HOST_UNAVAILABLE
        assert json.loads(r_fail.stdout)["outcome"]["status"] == "spawn_failed"
        assert json.loads(r_fail.stdout)["outcome"]["error_errno"] == exp_errno
        assert json.loads(r_fail.stderr)["error"]["code"] == "spawn_failed"

    # Live focus, live close preserving sibling, AND BOTH live scope-mismatch refusals (exit 4):
    # (a) wrong server_instance and (b) wrong session on the SAME live server!
    adapter = TmuxAdapter(
        config=types.TmuxBackendConfig(socket=str(server.socket_path), session="work"),
        env=run_env,
        caller_cwd=work,
    )
    p1 = adapter.open_pane(["/bin/sleep", "30"], work, title="sib1", focus=False)
    p2 = adapter.open_pane(["/bin/sleep", "30"], work, title="sib2", focus=False)
    adapter.focus(p1)
    st_focus = adapter.status()
    assert any(p.pane_id.native_id == p1.native_id and p.focused for p in st_focus.panes)

    other_sid = next(s.session_id for s in st_focus.sessions if s.label == "other_session")
    for bad_handle in (
        replace(p1, server_instance=f"{server.socket_path}:999999"),
        replace(p1, session=other_sid),
    ):
        with pytest.raises(types.ConflictOrDeniedError):
            adapter.focus(bad_handle)
        with pytest.raises(types.ConflictOrDeniedError):
            adapter.close(bad_handle)

    adapter.close(p1)
    live_ids = {p.pane_id.native_id for p in adapter.status().panes}
    assert p1.native_id not in live_ids
    assert p2.native_id in live_ids
    adapter.close(p2)

    # remain-on-exit was never mutated.
    assert server.run("show-options", "-gqv", "remain-on-exit").stdout.strip() == before_roe

    # External kill-pane while waiting -> CLI exit 6, closed_externally.
    ext_reached = work / "tmux_ext_reached"
    ext_cli = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "sheba",
            "mux",
            "run",
            "--cwd",
            str(work),
            "--wait",
            "--json",
            "--",
            sys.executable,
            "-c",
            (
                f"import os, time; open({str(ext_reached)!r}, 'w')"
                ".write(os.environ['TMUX_PANE']); time.sleep(30)"
            ),
        ],
        env=run_env,
        cwd=work,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 10.0
        while not ext_reached.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        pane_id_str = ext_reached.read_text(encoding="utf-8").strip()
        server.run("kill-pane", "-t", pane_id_str)
        out_ext, err_ext = ext_cli.communicate(timeout=15)
        assert ext_cli.returncode == types.ExitCode.IO_OR_CORRUPT_STATE
        assert json.loads(out_ext)["outcome"]["status"] == "closed_externally"
        assert json.loads(err_ext)["error"]["code"] == "closed_externally"
    finally:
        if ext_cli.poll() is None:
            ext_cli.kill()
            ext_cli.wait()

    # Server kill-server while waiting -> CLI exit 6, server_disconnected.
    srv2 = tmux_server_factory(session_name="killme")
    v03_env.write_host_toml(
        _CONFIG_V1
        + '[mux]\nbackend = "tmux"\n'
        + f'[mux.tmux]\nsocket = "{srv2.socket_path}"\nsession = "killme"\n'
    )
    kill_reached = work / "tmux_kill_reached"
    kill_cli = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "sheba",
            "mux",
            "run",
            "--cwd",
            str(work),
            "--wait",
            "--json",
            "--",
            sys.executable,
            "-c",
            f"import time; open({str(kill_reached)!r}, 'w').write('ok'); time.sleep(30)",
        ],
        env=run_env,
        cwd=work,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 10.0
        while not kill_reached.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        srv2.run("kill-server")
        out_k, err_k = kill_cli.communicate(timeout=15)
        assert kill_cli.returncode == types.ExitCode.IO_OR_CORRUPT_STATE
        assert json.loads(out_k)["outcome"]["status"] == "server_disconnected"
        assert json.loads(err_k)["error"]["code"] == "server_disconnected"
    finally:
        if kill_cli.poll() is None:
            kill_cli.kill()
            kill_cli.wait()

    mux_evidence.record(
        "tmux_mux_compliance",
        types.ExecutionStatus.PASS,
        types.CapabilityState.PASSED,
        "Verified live tmux socket selection, literal argv, and pane lifecycle",
    )


@pytest.mark.parametrize("backend", ("rex", "tmux"))
def test_l2_mux_rejects_credential_shaped_cwd_before_creation(
    backend: str,
    request: pytest.FixtureRequest,
    v03_env: HermeticEnv,
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from sheba import cli, mux

    server: FixtureMuxServer = request.getfixturevalue(f"{backend}_server")
    cwd = non_git_cwd / _SECRET_LABEL / "project"
    cwd.mkdir(parents=True)
    (cwd / "notes").touch()
    machine = _machine(
        v03_env,
        f'[mux]\nbackend = "{backend}"\neditor_binary = "/bin/true"\n'
        f'[mux.{backend}]\nsocket = "{server.socket_path}"\nsession = "{server.session_name}"\n',
    )
    monkeypatch.setattr(cli, "_environment", lambda: v03_env.env)
    adapter, _ = mux.create_mux_adapter(None, machine, v03_env.env)
    creation_verbs = {"run", "split-window", "new-window"}
    with patch.object(subprocess, "run", wraps=subprocess.run) as rpc:
        for command, options in (
            ("run", ["--wait", "--", "/bin/true"]),
            ("open", ["notes"]),
        ):
            code = cli.main(["mux", command, "--cwd", str(cwd), "--json", *options])
            printed = capsys.readouterr()
            assert not any(creation_verbs.intersection(call.args[0]) for call in rpc.call_args_list)
            assert code == types.ExitCode.INVALID_INPUT_OR_SECURITY
            assert printed.out == ""
            assert json.loads(printed.err)["error"]["code"] == "invalid_persisted_path"
            assert _SECRET_LABEL not in printed.err

        with pytest.raises(types.InvalidInputError, match="credential-shaped") as caught:
            adapter.open_window(["/bin/true"], cwd)
        assert caught.value.code == "invalid_persisted_path"
        assert _SECRET_LABEL not in str(caught.value)
        assert not any(creation_verbs.intersection(call.args[0]) for call in rpc.call_args_list)


@contextmanager
def _search_only_directory(
    directory: Path, evidence: MuxEvidence, capability: str
) -> Iterator[None]:
    if not (getattr(os, "O_PATH", 0) or getattr(os, "O_SEARCH", 0)):
        evidence.blocked(capability, "search-only directory descriptors are unavailable")
    original_mode = stat.S_IMODE(directory.stat().st_mode)
    directory.chmod(0o100)
    try:
        if os.access(directory, os.R_OK):
            evidence.blocked(capability, "requires unprivileged directory permissions")
        assert os.access(directory, os.X_OK)
        yield
    finally:
        directory.chmod(original_mode)


@pytest.mark.parametrize("backend", ["rex", "tmux"])
def test_t070_live_mux_status_with_search_only_socket_parent(
    backend: str,
    request: pytest.FixtureRequest,
    v03_env: HermeticEnv,
    non_git_cwd: Path,
    mux_evidence: MuxEvidence,
) -> None:
    server: FixtureMuxServer = request.getfixturevalue(f"{backend}_server")
    socket_path = server.socket_path
    socket_path.chmod(0o600)
    v03_env.write_host_toml(_CONFIG_V1 + f'[mux.{backend}]\nsocket = "{socket_path}"\n')
    capability = f"{backend}.status.search_only_socket_parent"
    with _search_only_directory(socket_path.parent, mux_evidence, capability):
        run = run_sheba_subprocess(
            ["mux", "status", "--backend", backend, "--json"], v03_env.env, cwd=non_git_cwd
        )
        assert run.returncode == 0 and not run.stderr, run.stderr
        status = json.loads(run.stdout)
        assert status["socket_path"] == str(socket_path)
        assert status["transport_verified"] is True
    mux_evidence.record(
        capability,
        types.ExecutionStatus.PASS,
        types.CapabilityState.PASSED,
        "verified the explicit owner-only socket below a search-only directory",
    )


@pytest.mark.parametrize(
    ("selector", "socket_mode"),
    [("tmux_named", 0o600), ("tmux_explicit", 0o660), ("rex", 0o660)],
)
def test_t070_search_only_parent_keeps_strict_socket_permissions(
    selector: str, socket_mode: int, short_socket_dir: Path, mux_evidence: MuxEvidence
) -> None:
    parent = short_socket_dir / f"tmux-{os.geteuid()}"
    socket_path = parent / "test.sock"
    capability = f"{selector}.unsafe_search_only_socket"
    with (
        _bind_private_unix_socket(socket_path, socket_mode),
        _search_only_directory(parent, mux_evidence, capability),
        pytest.raises(types.InvalidInputError),
    ):
        safeio.verify_local_unix_socket(socket_path, policy=selector)


@pytest.mark.parametrize("backend", ("rex", "tmux"))
def test_l2_mux_helper_enters_cwd_below_search_only_directory(
    backend: str,
    request: pytest.FixtureRequest,
    v03_env: HermeticEnv,
    non_git_cwd: Path,
    mux_evidence: MuxEvidence,
) -> None:
    server: FixtureMuxServer = request.getfixturevalue(f"{backend}_server")
    ancestor = non_git_cwd / "searchable"
    cwd = ancestor / "project"
    cwd.mkdir(parents=True)
    v03_env.write_host_toml(
        _CONFIG_V1
        + f'[mux.{backend}]\nsocket = "{server.socket_path}"\nsession = "{server.session_name}"\n'
    )
    capability = f"{backend}.exec.search_only_ancestor"
    with _search_only_directory(ancestor, mux_evidence, capability):
        run = run_sheba_subprocess(
            [
                "mux",
                "run",
                "--backend",
                backend,
                "--cwd",
                str(cwd),
                "--wait",
                "--json",
                "--",
                sys.executable,
                "-c",
                "import os; from pathlib import Path; Path('observed-cwd').write_text(os.getcwd())",
            ],
            env=v03_env.env,
            cwd=non_git_cwd,
        )
        assert run.returncode == 0, run.stderr
        outcome = json.loads(run.stdout)["outcome"]
        assert (outcome["status"], outcome["exit_code"]) == ("exited", 0)
        assert (cwd / "observed-cwd").read_text() == str(cwd)
    mux_evidence.record(
        capability,
        types.ExecutionStatus.PASS,
        types.CapabilityState.PASSED,
        "The live pane child entered the pinned cwd below a mode 0100 ancestor",
    )


@pytest.mark.parametrize("backend_name", ("rex", "tmux"))
@pytest.mark.parametrize("with_review_plugin", (False, True))
def test_l2_live_mux_open_neovim_buffer_and_cursor(
    backend_name: str,
    with_review_plugin: bool,
    v03_env: HermeticEnv,
    mux_evidence: MuxEvidence,
    nvim_binary: Path,
    request: pytest.FixtureRequest,
    non_git_cwd: Path,
) -> None:
    """Live `sheba mux open` Neovim buffer/cursor verification gated on BOTH (backend, nvim)."""
    factory = request.getfixturevalue(f"{backend_name}_server_factory")
    server: FixtureMuxServer = factory(session_name="editor")

    work = non_git_cwd
    tricky_file = work / "notes 'single' \"double\" | pipe.txt"
    tricky_file.write_text("line 1\nline 2\nline 3 alpha beta gamma\nline 4\n", encoding="utf-8")

    probe_out = work / "nvim_probe.json"
    # Use a thin host-local wrapper around the real `nvim` binary that records buffer & cursor
    # after VimEnter and quits cleanly, proving real Neovim loaded the exact file at (3, 8)!
    nvim_wrapper = _write_exec_script(
        work / "nvim_probe_wrapper",
        f"""
import os, sys
lua_probe = (
    "vim.api.nvim_create_autocmd('VimEnter', {{callback = function() "
    "local buf = vim.api.nvim_buf_get_name(0); "
    "local pos = vim.api.nvim_win_get_cursor(0); "
    "local f = io.open({str(probe_out)!r}, 'w'); "
    "f:write(vim.json.encode({{buf = buf, line = pos[1], col = pos[2] + 1}})); "
    "f:close(); "
    "vim.cmd('qa!') "
    "end}})"
)
os.execv(
    {str(nvim_binary)!r},
    [
        {str(nvim_binary)!r},
        "-u",
        "NONE",
        "--noplugin",
        "-n",
        "--cmd",
        "lua " + lua_probe,
        *sys.argv[1:],
    ],
)
""",
    )
    plugin_block = (
        '[review_plugin]\nmode = "lua_module"\nmodule = "unrelated_plugin"\n'
        'nvim_binary = "/nonexistent/review_nvim"\n'
        if with_review_plugin
        else ""
    )
    v03_env.write_host_toml(
        _CONFIG_V1
        + f'[mux]\nbackend = "{backend_name}"\neditor_binary = "{nvim_wrapper}"\n'
        + f'[mux.{backend_name}]\nsocket = "{server.socket_path}"\nsession = "editor"\n'
        + plugin_block
    )

    res = run_sheba_subprocess(
        ["mux", "open", "--cwd", str(work), "--json", "--", f"{tricky_file.name}:3:8"],
        env=v03_env.env,
        cwd=work,
    )
    assert res.returncode == 0, res.stderr
    assert res.stderr == ""
    payload = json.loads(res.stdout)
    assert payload["backend"] == backend_name
    assert payload["file"] == str(tricky_file.resolve())
    assert payload["line"] == 3 and payload["col"] == 8

    deadline = time.monotonic() + 10.0
    while not probe_out.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert probe_out.exists(), "Neovim wrapper did not record VimEnter buffer/cursor state"
    observed = json.loads(probe_out.read_text(encoding="utf-8"))
    assert os.path.realpath(observed["buf"]) == str(tricky_file.resolve())
    assert observed["line"] == 3
    assert observed["col"] == 8

    mux_evidence.record(
        f"mux_open_neovim[{backend_name}]",
        types.ExecutionStatus.PASS,
        types.CapabilityState.PASSED,
        "Observed the requested Neovim buffer and cursor in a live mux pane",
    )


# ---------------------------------------------------------------------------
# Phase 3 Review Regressions (Findings 1-7)
# ---------------------------------------------------------------------------


def test_cwd_swap_between_cli_authorization_and_adapter_launch_rejected(
    v03_env: HermeticEnv,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Finding 1: Swapping a granted cwd between CLI auth and launch cannot adopt new inode."""
    from sheba import cli as sheba_cli
    from sheba import mux as sheba_mux

    work = init_git_repo(tmp_path / "swap_auth_work")
    replacement = init_git_repo(tmp_path / "swap_auth_replacement")
    backup = tmp_path / "swap_auth_orig"
    exec_dir = safeio.resolve_runtime_subdir(v03_env.env, "exec")
    short_dir = Path(tempfile.mkdtemp(prefix="sw40_", dir="/tmp"))
    rex_sock_path = short_dir / "rex.sock"
    rex_sock = _bind_private_unix_socket(rex_sock_path, 0o600)
    try:
        state_file = tmp_path / "swap_rex_state.json"
        log_file = tmp_path / "swap_rex.log"
        fake_rex = _make_fake_rex_cli(tmp_path, state_file, log_file)
        state_file.write_text(
            json.dumps(
                {
                    "socket_path": str(rex_sock_path),
                    "instance_id": "inst-swap-1",
                    "replaced_instance_id": "inst-swap-2",
                    "sessions": [{"session_id": "session:1", "label": "work"}],
                    "blocks": [
                        {
                            "block_id": "block:init",
                            "session_id": "session:1",
                            "label": "sh",
                            "window_id": "window:1",
                        }
                    ],
                    "windows": [{"window_id": "window:1", "focused_block_id": "block:init"}],
                    "exec_dir": str(exec_dir),
                }
            ),
            encoding="utf-8",
        )
        v03_env.write_host_toml(
            _CONFIG_V1
            + f'[mux.rex]\nbinary = "{fake_rex}"\nsocket = "{rex_sock_path}"\n'
            + '[providers.demo]\nprotocol = "openai-compatible"\n'
            + 'base_url = "https://api.invalid/v1"\n'
            + 'auth_kind = "api-key"\n'
            + 'visibility = "granted-projects"\nenv_var = "DEMO_SECRET"\n'
        )
        grant_res = run_sheba_subprocess(
            ["grant", "--cwd", str(work), "--scope", "provider:demo"],
            env=v03_env.env,
            cwd=work,
        )
        assert grant_res.returncode == 0, grant_res.stderr
        for k, v in v03_env.env.items():
            monkeypatch.setenv(k, v)
        monkeypatch.setenv("DEMO_SECRET", "granted-secret-must-not-run-in-replacement")

        real_create = sheba_mux.create_mux_adapter

        def _swap_before_adapter(*args: object, **kwargs: object):
            # Replace granted clone with ungranted repo AFTER CLI authorization & BEFORE launch!
            if not backup.exists():
                work.rename(backup)
                replacement.rename(work)
            return real_create(*args, **kwargs)

        monkeypatch.setattr(sheba_mux, "create_mux_adapter", _swap_before_adapter)
        rc = sheba_cli.main(
            [
                "mux",
                "run",
                "--backend",
                "rex",
                "--cwd",
                str(work),
                "--wait",
                "--json",
                "--",
                "/bin/true",
            ]
        )
        captured = capsys.readouterr()
        assert rc == int(types.ExitCode.HOST_UNAVAILABLE)
        assert json.loads(captured.out)["outcome"]["status"] == "spawn_failed"
        assert json.loads(captured.err)["error"]["code"] == "spawn_failed"
    finally:
        rex_sock.close()
        rex_sock_path.unlink(missing_ok=True)
        shutil.rmtree(short_dir, ignore_errors=True)


def test_exec_handshake_rejects_oversized_nested_and_unterminated_frames(
    v03_env: HermeticEnv, tmp_path: Path
) -> None:
    """Finding 2: Bad ExecHello -> provenance mismatch; no-NL startup reply rejected."""
    exec_dir = safeio.resolve_runtime_subdir(v03_env.env, "exec")
    work = tmp_path / "wire_work"
    work.mkdir()
    cwd_path, cwd_dev, cwd_ino = safeio.pin_authorized_directory(work)

    def _run_raw_peer(peer_code: str, *, expect_provenance_err: bool) -> None:
        def raw_wrapper(argv: Sequence[str]) -> list[str]:
            idx = list(argv).index("--endpoint")
            return [sys.executable, "-c", peer_code, argv[idx + 1], argv[idx + 3]]

        with exec_helper.ExecSession(exec_dir, launcher_wrapper=raw_wrapper) as sess:
            env_msg = exec_helper.ExecEnvelope(
                schema_version=1,
                invocation_id=sess.invocation_id,
                cwd=cwd_path,
                cwd_dev=cwd_dev,
                cwd_ino=cwd_ino,
                argv=("/bin/true",),
                env={"PATH": v03_env.env["PATH"], "TOP_SECRET": "never-send"},
                scrub_env_names=(),
                mode="detached_supervised",
            )
            proc = subprocess.Popen(sess.launcher_argv)
            try:
                if expect_provenance_err:
                    with pytest.raises(types.StateIOError) as caught:
                        sess.handshake(env_msg, deadline=time.monotonic() + 10.0)
                    assert caught.value.code == "exec_provenance_mismatch"
                else:
                    reply, _ = sess.handshake(env_msg, deadline=time.monotonic() + 10.0)
                    assert reply is None
            finally:
                proc.wait(timeout=10.0)

    # 1. Oversized ExecHello (> 1 MiB) -> exec_provenance_mismatch BEFORE envelope delivery.
    _run_raw_peer(
        "import socket, sys\n"
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "s.connect(sys.argv[1])\n"
        "try:\n"
        "    s.sendall(b'x' * (1024 * 1024 + 64) + b'\\n')\n"
        "except OSError:\n"
        "    pass\n",
        expect_provenance_err=True,
    )

    # 2. Deeply nested JSON ExecHello -> exec_provenance_mismatch (no RecursionError escape!).
    _run_raw_peer(
        "import socket, sys\n"
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "s.connect(sys.argv[1])\n"
        "s.sendall((('[' * 2500) + (']' * 2500) + '\\n').encode())\n",
        expect_provenance_err=True,
    )

    # 3. Complete JSON ExecHello missing trailing newline -> exec_provenance_mismatch.
    src_dir = _HELPER_IMPORT_ROOT
    _run_raw_peer(
        f"import json, os, socket, sys\nsys.path.insert(0, {src_dir!r})\n"
        "from sheba.mux import exec_helper\n"
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "s.connect(sys.argv[1])\n"
        "hello = {'schema_version': 1, 'invocation_id': sys.argv[2], "
        "'executable': os.path.abspath(sys.executable), "
        "'package_root': exec_helper._expected_package_root()}\n"
        "s.sendall(json.dumps(hello).encode())\n"
        "s.shutdown(socket.SHUT_WR)\n",
        expect_provenance_err=True,
    )

    # 4. Complete JSON `spawned` ExecStartupReply missing trailing newline -> unconfirmed (None)!
    _run_raw_peer(
        f"import json, os, socket, sys\nsys.path.insert(0, {src_dir!r})\n"
        "from sheba.mux import exec_helper\n"
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "s.connect(sys.argv[1])\n"
        "hello = {'schema_version': 1, 'invocation_id': sys.argv[2], "
        "'executable': os.path.abspath(sys.executable), "
        "'package_root': exec_helper._expected_package_root()}\n"
        "s.sendall((json.dumps(hello) + '\\n').encode())\n"
        "s.recv(65536)\n"
        "reply = {'schema_version': 1, 'invocation_id': sys.argv[2], "
        "'status': 'spawned', 'child_pid': os.getpid()}\n"
        "s.sendall(json.dumps(reply).encode())\n"
        "s.shutdown(socket.SHUT_WR)\n",
        expect_provenance_err=False,
    )


def test_mux_status_redacts_component_shaped_session_label_and_pane_title() -> None:
    """Finding 3: `build-<40-hex>` rejected by validate_mux_title is also redacted in status."""
    component_secret = "build-" + ("a" * 40)
    with pytest.raises(types.InvalidInputError):
        mux_base.validate_mux_title(component_secret)

    pane = mux_base.PaneId(types.MuxBackendId.REX, "inst-1", "session:1", "block:1", "window:1")
    status = mux_base.MuxStatus(
        backend=types.MuxBackendId.REX,
        selection_source=types.MuxSelectionSource.CLI,
        available=True,
        capabilities=mux_base.MuxCapabilities(True, True, True),
        versions=mux_base.MuxVersionInfo(cli_version="1.0.1"),
        server_instance="inst-1",
        socket_path="/tmp/rex.sock",
        transport_verified=True,
        sessions=(mux_base.MuxSessionSummary("session:1", component_secret, 1, 1),),
        panes=(mux_base.MuxPaneSummary(pane, component_secret, "/tmp", True),),
    )
    pub = status.to_public_dict()
    assert component_secret not in json.dumps(pub)
    assert pub["sessions"][0]["label"] == "<redacted>"
    assert pub["panes"][0]["title"] == "<redacted>"


def test_tmux_pre_pane_disconnect_exits_6_with_empty_stdout(
    v03_env: HermeticEnv, tmp_path: Path
) -> None:
    """Disconnect after session selection exits 6 with empty stdout & stderr JSON."""
    work = init_git_repo(tmp_path / "pre_pane_work")
    safeio.resolve_runtime_subdir(v03_env.env, "exec")
    short_dir = Path(tempfile.mkdtemp(prefix="pp40_", dir="/tmp"))
    sock_path = short_dir / "tmux.sock"
    srv_sock = _bind_private_unix_socket(sock_path, 0o600)
    try:
        log_file = tmp_path / "pp.log"
        dead_flag = tmp_path / "pp_dead"
        fake_tmux = _write_exec_script(
            tmp_path / "fake_tmux_prepane",
            f"""
import sys
from pathlib import Path
dead_flag = Path({str(dead_flag)!r})
args = sys.argv[1:]
i = 0
while i + 1 < len(args) and args[i] in ("-S", "-L"):
    i += 2
rest = args[i:]
if rest[:1] == ["display-message"]:
    if dead_flag.exists():
        raise SystemExit(1)
    fmt = rest[-1]
    if "#{{version}}" in fmt:
        print("7777\\t3.5a\\t{sock_path}")
    else:
        print("7777\\t{sock_path}")
    raise SystemExit(0)
if rest[:1] == ["list-sessions"]:
    print("7777\\t3.5a\\t{sock_path}\\t$0\\twork\\t1")
    dead_flag.write_text("dead", encoding="utf-8")
    raise SystemExit(0)
if rest[:1] == ["split-window"] or (
    rest[:1] == ["if-shell"] and not dead_flag.exists()
):
    Path({str(log_file)!r}).write_text("unexpected pane", encoding="utf-8")
raise SystemExit(1)
""",
        )
        v03_env.write_host_toml(
            _CONFIG_V1 + f'[mux.tmux]\nbinary = "{fake_tmux}"\nsocket = "{sock_path}"\n'
        )
        res = run_sheba_subprocess(
            [
                "mux",
                "run",
                "--backend",
                "tmux",
                "--cwd",
                str(work),
                "--wait",
                "--json",
                "--",
                "/bin/true",
            ],
            env=v03_env.env,
            cwd=work,
        )
        assert res.returncode == types.ExitCode.IO_OR_CORRUPT_STATE
        assert res.stdout == ""
        assert json.loads(res.stderr)["error"]["code"] == "server_disconnected"
        assert not log_file.exists()
    finally:
        srv_sock.close()
        sock_path.unlink(missing_ok=True)
        shutil.rmtree(short_dir, ignore_errors=True)


@pytest.mark.parametrize(
    ("probe", "command", "expected_calls", "exit_code"),
    [
        ("cli-identity", "status", ["display-message"], 6),
        ("cli-snapshot", "run", ["list-sessions"], 6),
        ("native-snapshot", "run", [], 6),
        ("unverified-peer", "run", [], 5),
    ],
)
def test_t097_tmux_initial_control_timeout_does_not_fall_back(
    probe: str,
    command: str,
    expected_calls: list[str],
    exit_code: int,
    v03_env: HermeticEnv,
    non_git_cwd: Path,
    short_socket_dir: Path,
    t025_cli: Callable[..., subprocess.CompletedProcess[str]],
    monkeypatch: pytest.MonkeyPatch,
    mux_evidence: MuxEvidence,
) -> None:
    from sheba.mux import _tmux_meta
    from sheba.mux.tmux import TmuxAdapter

    native = probe in {"native-snapshot", "unverified-peer"}
    if native and (sys.platform != "linux" or sys.byteorder != "little"):
        mux_evidence.blocked(
            f"tmux.initial_control.{probe}", "native tmux metadata requires little-endian Linux"
        )
    if probe == "unverified-peer":
        monkeypatch.setattr(
            _tmux_meta, "_get_peer_credentials", lambda _: (os.geteuid() + 1, os.getpid())
        )

    initialize = TmuxAdapter.__init__
    monkeypatch.setattr(
        TmuxAdapter, "__init__", lambda self, **kwargs: initialize(self, rpc_timeout=0.75, **kwargs)
    )
    endpoint = short_socket_dir / f"{_SECRET_LABEL}.sock"
    calls = non_git_cwd / "tmux-calls"
    tmux_client = _write_exec_script(
        non_git_cwd / "tmux",
        f"""
import sys, time
from pathlib import Path
with Path({str(calls)!r}).open("a") as stream:
    print(sys.argv[3], file=stream)
if {not native!r}:
    print({_SECRET_LABEL!r}, file=sys.stderr, flush=True)
    time.sleep(4)
raise SystemExit(1)
""",
    )
    fallback_calls = non_git_cwd / "rex-calls"
    fallback = _write_exec_script(
        non_git_cwd / "rex",
        f"from pathlib import Path\nPath({str(fallback_calls)!r}).touch()\n",
    )
    binary = "" if native else f'binary = "{tmux_client}"\n'
    v03_env.write_host_toml(
        _CONFIG_V1
        + f'[mux]\nbackend = "rex"\n[mux.rex]\nbinary = "{fallback}"\nsocket = "{endpoint}"\n'
        + f'[mux.tmux]\nsocket = "{endpoint}"\n'
        + binary
    )
    env = v03_env.env | {"PATH": f"{tmux_client.parent}{os.pathsep}{v03_env.env['PATH']}"}
    options = ("--wait",) if command == "run" else ()
    with _bind_private_unix_socket(endpoint) as listener:
        started = time.monotonic()
        run = t025_cli(non_git_cwd, env, command, "--backend", "tmux", *options)
        assert time.monotonic() - started < 3
        if native:
            listener.settimeout(1)
            connection, _ = listener.accept()
            with connection, connection.makefile("rb") as reader:
                connection.settimeout(1)
                request = reader.read()
            if probe == "native-snapshot":
                assert b"list-sessions\0-F\0" in request
                assert request.count(b"list-sessions\0") == 1
            else:
                assert request == b""
        listener.setblocking(False)
        with pytest.raises(BlockingIOError):
            listener.accept()

    assert (calls.read_text().splitlines() if calls.exists() else []) == expected_calls
    assert not fallback_calls.exists()
    expected_reason = "server_disconnected" if exit_code == 6 else "mux_server_unavailable"
    _assert_cli_error(run, exit_code, expected_reason)
    if exit_code == 6:
        assert "timed out" in run.stderr
    else:
        assert "Start the selected private tmux server" in run.stderr


def test_t097_tmux_healthy_wait_outlives_control_timeout(
    tmux_server: FixtureMuxServer, non_git_cwd: Path
) -> None:
    from sheba.mux.tmux import TmuxAdapter

    adapter = TmuxAdapter(
        config=types.TmuxBackendConfig(socket=str(tmux_server.socket_path)),
        env=tmux_server.env,
        caller_cwd=non_git_cwd,
        rpc_timeout=0.75,
    )
    _, outcome = adapter.run_visible(
        [sys.executable, "-c", "import time; time.sleep(1.25); raise SystemExit(23)"],
        non_git_cwd,
        wait=True,
    )
    assert outcome is not None and outcome.status is types.VisibleRunStatus.EXITED
    assert outcome.exit_code == 23


@pytest.mark.parametrize("transport", ("cli", "native"))
@pytest.mark.parametrize(
    "scenario",
    (
        "late-create",
        "late-title",
        "create-timeout",
        "title-timeout",
        "title-rpc-timeout",
        "title-timeout-replaced",
        "title-rejected",
        "late-handshake",
        "healthy-wait",
    ),
)
def test_t098_tmux_startup_deadline(
    transport: str,
    scenario: str,
    v03_env: HermeticEnv,
    non_git_cwd: Path,
    short_socket_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sheba.mux import _tmux_adapter, tmux

    endpoint = short_socket_dir / "t098.sock"
    adapter = tmux.TmuxAdapter(
        config=types.TmuxBackendConfig(binary="/bin/true", socket=str(endpoint)),
        env=v03_env.env,
        caller_cwd=non_git_cwd,
        startup_timeout={"late-create": 2.0, "title-rpc-timeout": 6.0}.get(scenario, 4.0),
        rpc_timeout=3.0,
    )
    now = 100.0
    calls: list[tuple[str, float]] = []
    pane_alive = False
    monkeypatch.setattr(_tmux_adapter, "time", Mock(monotonic=lambda: now))
    monkeypatch.setattr(
        adapter,
        "_launch_snapshot",
        lambda _: ((7777, str(endpoint), "3.5a"), (("$0", "work", "1"),), transport == "native"),
    )

    def create(args: Sequence[str], *, timeout: float, path: str):
        nonlocal now, pane_alive
        assert path == transport
        calls.append(("create", timeout))
        if scenario == "create-timeout":
            now += timeout
            raise tmux._TmuxControlTimeout()
        pane_alive = True
        now += 2.5
        return subprocess.CompletedProcess(args, 0, "$0\t@2\t%9\n", "")

    def budget(timeout, deadline):
        if deadline is None:
            return timeout
        if now >= deadline:
            raise tmux._TmuxStartupExpired()
        return min(timeout, deadline - now)

    def native_launch(endpoint, args, *, server_pid, timeout, deadline):
        assert server_pid == 7777
        return create(args, timeout=budget(timeout, deadline), path="native")

    def cli_rpc(endpoint, *args, timeout, deadline, **kwargs):
        nonlocal now, pane_alive
        timeout = budget(timeout, deadline)
        stdout = ""
        if args[-1] == "display-message -p sheba-server-changed":
            return create(args, timeout=timeout, path="cli")
        if args[0] == "display-message":
            assert timeout == 3.0
            pid = 8888 if scenario == "title-timeout-replaced" else 7777
            stdout = f"{pid}\t{endpoint.path}\n"
        elif args[0] == "list-panes":
            assert timeout == 3.0
            assert kwargs["listing_identity"]
            stdout = f"7777\t{endpoint.path}\n"
            if pane_alive:
                stdout += "$0\t@2\t%9\t0\n"
        else:
            assert args[:4] == ("if-shell", "-F", "-t", "$0:@2.%9")
            for scope in ("#{pid},7777", "#{session_id},$0", "#{window_id},@2", "#{pane_id},%9"):
                assert scope in args[4]
            if args[5].startswith("select-pane "):
                calls.append(("title", timeout))
                if scenario in {"title-timeout", "title-rpc-timeout", "title-timeout-replaced"}:
                    now += timeout
                    raise tmux._TmuxControlTimeout(startup_limited=timeout < 3.0)
                now += 2.0 if scenario == "late-title" else 0.5
                if scenario == "title-rejected":
                    stdout = "sheba-pane-changed\n"
            else:
                assert args[5] == "kill-pane -t '$0:@2.%9'"
                calls.append(("kill", timeout))
                assert pane_alive
                pane_alive = False
        return subprocess.CompletedProcess(args, 0, stdout, "")

    def handshake(self, envelope, *, deadline, cwd_fd):
        nonlocal now
        calls.append(("handshake", deadline - now))
        if scenario == "late-handshake":
            now = deadline
        if scenario != "healthy-wait":
            return None, None

        def recv(_):
            nonlocal now
            if now < deadline:
                now += 10
                raise TimeoutError
            if self._receipt:
                return b""
            exec_helper._write_completion_record(
                envelope.status_dir,
                envelope.status_basename,
                exec_helper.ExecCompletionRecord(1, envelope.invocation_id, "exited", 23, None),
            )
            info = (Path(envelope.status_dir) / envelope.status_basename).stat()
            return exec_helper._PUBLICATION_RECEIPT.pack(info.st_dev, info.st_ino)

        self.completion_socket = Mock(recv=recv)
        return exec_helper.ExecStartupReply(1, envelope.invocation_id, "spawned", 9999), 8888

    monkeypatch.setattr(tmux, "_launch_via_socket", native_launch)
    monkeypatch.setattr(tmux, "_query_metadata", lambda *args, **kwargs: None)
    monkeypatch.setattr(tmux, "_run_rpc", cli_rpc)
    monkeypatch.setattr(exec_helper.ExecSession, "handshake", handshake)
    with _bind_private_unix_socket(endpoint):
        if scenario == "create-timeout":
            with pytest.raises(types.StateIOError) as caught:
                adapter.run_visible(["/bin/true"], non_git_cwd, title="test", wait=True)
            assert caught.value.exit_code == 6 and caught.value.code == "server_disconnected"
            assert calls == [("create", 3.0)]
            return
        pane, outcome = adapter.run_visible(["/bin/true"], non_git_cwd, title="test", wait=True)

    assert pane == mux_base.PaneId(types.MuxBackendId.TMUX, f"{endpoint}:7777", "$0", "%9", "@2")
    assert outcome is not None
    if scenario == "healthy-wait":
        assert calls == [("create", 3.0), ("title", 1.5), ("handshake", 1.0)]
        assert now > 104.0 and outcome.status is types.VisibleRunStatus.EXITED
        assert outcome.exit_code == 23
    elif scenario == "title-timeout-replaced":
        assert calls == [("create", 3.0), ("title", 1.5)]
        assert outcome.status is types.VisibleRunStatus.SERVER_DISCONNECTED
        assert outcome.cli_exit_code == 6 and pane_alive
        assert outcome.cleanup_failure is mux_base.MuxCleanupFailure.SERVER_REPLACED
    else:
        expected_calls = [("create", 2.0 if scenario == "late-create" else 3.0)]
        if scenario != "late-create":
            expected_calls.append(("title", 3.0 if scenario == "title-rpc-timeout" else 1.5))
        if scenario == "late-handshake":
            expected_calls.append(("handshake", 1.0))
        assert calls == [*expected_calls, ("kill", 3.0)]
        expected = (
            types.VisibleRunStatus.SERVER_DISCONNECTED
            if scenario == "title-rpc-timeout"
            else types.VisibleRunStatus.INDETERMINATE
        )
        assert outcome.status is expected and outcome.cli_exit_code == 6
        assert outcome.cleanup_failure is None and not pane_alive
    assert not list(safeio.resolve_runtime_subdir(v03_env.env, "exec").iterdir())


@pytest.mark.parametrize("event", ("after-ack", "late-reply", "failed-ack"))
def test_t102_tmux_startup_acknowledgement_is_final(
    event: str,
    tmux_server: FixtureMuxServer,
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sheba.mux import _tmux_adapter, _tmux_meta, tmux

    adapter = tmux.TmuxAdapter(
        config=types.TmuxBackendConfig(socket=str(tmux_server.socket_path)),
        env=tmux_server.env,
        caller_cwd=non_git_cwd,
        startup_timeout=4.0,
    )
    original_panes = {row.pane_id for row in adapter.status().panes}
    now = 100.0
    clock = Mock(monotonic=lambda: now)
    for module in (_tmux_adapter, _tmux_meta, _exec_parent, exec_helper, tmux):
        monkeypatch.setattr(module, "time", clock)

    recv = _exec_parent._recv_line
    sendall = socket.socket.sendall
    ack_sent = []
    cleanup = Mock(wraps=adapter._cleanup_pane)
    monkeypatch.setattr(adapter, "_cleanup_pane", cleanup)

    def read_reply(conn, *, deadline):
        nonlocal now
        raw = recv(conn, deadline=deadline)
        if raw is not None and json.loads(raw).get("status") == "spawned":
            if event == "late-reply":
                now = deadline
            elif event == "failed-ack":
                conn.shutdown(socket.SHUT_WR)
        return raw

    def send_ack(conn, data, *args, **kwargs):
        nonlocal now
        result = sendall(conn, data, *args, **kwargs)
        if data == exec_helper._PUBLICATION_ACK:
            ack_sent.append(now)
            if event == "after-ack":
                now = 104.0
        return result

    monkeypatch.setattr(_exec_parent, "_recv_line", read_reply)
    monkeypatch.setattr(socket.socket, "sendall", send_ack)
    pane, outcome = adapter.run_visible(
        ["/bin/sh", "-c", "exit 23"], non_git_cwd, wait=True, focus=False
    )

    assert pane is not None and outcome is not None
    assert {row.pane_id for row in adapter.status().panes} == original_panes
    if event == "after-ack":
        assert ack_sent == [100.0] and now == 104.0
        assert outcome.status is types.VisibleRunStatus.EXITED and outcome.exit_code == 23
        cleanup.assert_not_called()
    else:
        assert not ack_sent
        assert outcome.status is types.VisibleRunStatus.INDETERMINATE
        assert outcome.cli_exit_code == 6 and outcome.cleanup_failure is None
        assert cleanup.call_args.args[1] == pane and cleanup.call_count == 1
    assert not list(safeio.resolve_runtime_subdir(tmux_server.env, "exec").iterdir())


@pytest.mark.parametrize("elapsed", (2.5, 4.0))
def test_t098_tmux_recalculates_budget_before_unsubmitted_cli_fallback(
    elapsed: float,
    v03_env: HermeticEnv,
    non_git_cwd: Path,
    short_socket_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sheba.mux import _tmux_adapter, tmux

    endpoint = short_socket_dir / "t098.sock"
    adapter = tmux.TmuxAdapter(
        config=types.TmuxBackendConfig(binary="/bin/true", socket=str(endpoint)),
        env=v03_env.env,
        caller_cwd=non_git_cwd,
        startup_timeout=4.0,
        rpc_timeout=3.0,
    )
    now = 100.0
    calls = []
    monkeypatch.setattr(_tmux_adapter, "time", Mock(monotonic=lambda: now))
    monkeypatch.setattr(
        adapter,
        "_launch_snapshot",
        lambda _: ((7777, str(endpoint), "3.5a"), (("$0", "work", "1"),), True),
    )

    def native_launch(endpoint, args, *, server_pid, timeout, deadline):
        nonlocal now
        assert deadline == 104.0
        calls.append(("native", timeout))
        now += elapsed
        return None

    def cli_rpc(endpoint, *args, timeout, deadline, **kwargs):
        assert deadline == 104.0
        if now >= deadline:
            raise tmux._TmuxStartupExpired()
        timeout = min(timeout, deadline - now)
        assert args[-1] == "display-message -p sheba-server-changed"
        calls.append(("cli", timeout))
        return subprocess.CompletedProcess(args, 0, "$0\t@2\t%9\n", "")

    def handshake(self, envelope, *, deadline, cwd_fd):
        calls.append(("handshake", deadline - now))
        return exec_helper.ExecStartupReply(1, envelope.invocation_id, "spawned", 9999), 8888

    monkeypatch.setattr(tmux, "_launch_via_socket", native_launch)
    monkeypatch.setattr(tmux, "_run_rpc", cli_rpc)
    monkeypatch.setattr(exec_helper.ExecSession, "handshake", handshake)
    with _bind_private_unix_socket(endpoint):
        if elapsed == 4.0:
            with pytest.raises(types.StateIOError) as caught:
                adapter.open_pane(["/bin/true"], non_git_cwd)
            assert caught.value.exit_code == 6 and caught.value.code == "indeterminate"
            assert calls == [("native", 3.0)]
        else:
            pane = adapter.open_pane(["/bin/true"], non_git_cwd)
            assert pane.native_id == "%9"
            assert calls == [("native", 3.0), ("cli", 1.5), ("handshake", 1.5)]


@pytest.mark.parametrize(
    ("phase", "elapsed", "expected_timeout"),
    [
        ("native-preflight", 0.5, 3.0),
        ("native-preflight", 2.5, 1.5),
        ("native-preflight", 4.0, None),
        ("native-peer", 2.5, 1.5),
        ("native-peer", 4.0, None),
        ("native-frame", 4.0, None),
        ("native-reply", 0.5, 3.0),
        ("native-reply", 2.5, 1.5),
        ("fallback-reply", 0.5, 3.0),
        ("fallback-reply", 2.5, 1.5),
        ("fallback-replaced", 2.5, 1.5),
        ("fallback-create", 2.5, 1.5),
        ("fallback-create", 4.0, None),
        ("cli-title", 2.5, 1.5),
        ("cli-title", 4.0, None),
    ],
)
def test_t099_tmux_transport_charges_launch_preflight(
    phase: str,
    elapsed: float,
    expected_timeout: float | None,
    v03_env: HermeticEnv,
    non_git_cwd: Path,
    short_socket_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sheba.mux import _tmux_adapter, _tmux_meta, tmux

    path = str(short_socket_dir / "t099.sock")
    adapter = tmux.TmuxAdapter(
        config=types.TmuxBackendConfig(binary="/bin/true", socket=path),
        env=v03_env.env,
        caller_cwd=non_git_cwd,
        startup_timeout=4.0,
        rpc_timeout=3.0,
    )
    now = 100.0
    clock = Mock(monotonic=lambda: now)
    for module in (_tmux_adapter, _tmux_meta, tmux):
        monkeypatch.setattr(module, "time", clock, raising=False)
    monkeypatch.setattr(
        adapter,
        "_launch_snapshot",
        lambda _: ((7777, path, "3.5a"), (("$0", "work", "1"),), phase != "cli-title"),
    )
    monkeypatch.setattr(_tmux_meta, "sys", Mock(platform="linux", byteorder="little"))
    sent = []
    cli_calls = []
    verification_count = 0

    def verify_socket(actual_path, _policy):
        nonlocal now, verification_count
        assert actual_path == path
        verification_count += 1
        if phase == "native-peer" and verification_count == 1:
            now += 1.5
        if (phase in {"native-preflight", "native-reply"} and verification_count == 1) or (
            (phase.startswith("fallback") or phase == "cli-title") and verification_count == 2
        ):
            now += elapsed

    def connect(_path):
        if phase.startswith("fallback"):
            raise ConnectionRefusedError

    def getpeername():
        nonlocal now
        if phase == "native-peer":
            now += elapsed - 1.5
        return path

    if phase == "native-frame":
        header = _tmux_meta._HEADER

        def pack(kind, *args):
            nonlocal now
            if kind == _tmux_meta._COMMAND:
                now += elapsed
            return header.pack(kind, *args)

        monkeypatch.setattr(_tmux_meta, "_HEADER", Mock(wraps=header, size=header.size, pack=pack))

    connection = MagicMock(connect=connect, getpeername=getpeername)
    connection.__enter__.return_value = connection

    def sendall(data):
        assert b"split-window" in data
        sent.append(connection.settimeout.call_args.args[0])
        if phase == "native-reply":
            return
        raise EOFError  # Submission cannot be replayed.

    connection.sendall.side_effect = sendall

    def timeout_reply(_size):
        nonlocal now
        now += connection.settimeout.call_args.args[0]
        raise TimeoutError

    connection.recv.side_effect = timeout_reply
    monkeypatch.setattr(_tmux_meta, "socket", Mock(socket=Mock(return_value=connection)))
    monkeypatch.setattr(_tmux_meta, "_get_peer_credentials", lambda _: (os.geteuid(), 7777))
    monkeypatch.setattr(tmux, "_verify_socket", verify_socket)

    def run(command, *, timeout, **kwargs):
        nonlocal now
        args = command[3:]
        if args[-1] == "display-message -p sheba-server-changed":
            cli_calls.append(("create", timeout))
            if phase in {"fallback-reply", "fallback-replaced"}:
                now += timeout
                raise subprocess.TimeoutExpired(command, timeout)
            stdout = "$0\t@2\t%9\n"
        elif args[4:5] == ["list-panes"]:
            assert args[:4] == ["display-message", "-p", r"#{pid}\t#{q:socket_path}", ";"]
            cli_calls.append(("scope", timeout))
            stdout = f"7777\t{path}\n$0\t@2\t%9\t0\n"
        elif args[0] == "display-message":
            cli_calls.append(("identity", timeout))
            pid = 8888 if phase == "fallback-replaced" else 7777
            stdout = f"{pid}\t{path}\n"
        elif args[5].startswith("select-pane "):
            cli_calls.append(("title", timeout))
            stdout = ""
        else:
            assert args[5] == "kill-pane -t '$0:@2.%9'"
            cli_calls.append(("cleanup", timeout))
            stdout = ""
        return subprocess.CompletedProcess(command, 0, stdout, "")

    monkeypatch.setattr(tmux, "subprocess", Mock(run=run, TimeoutExpired=subprocess.TimeoutExpired))
    handshake = Mock(return_value=(None, None))
    monkeypatch.setattr(exec_helper.ExecSession, "handshake", handshake)
    title = "title" if phase == "cli-title" else None
    with _bind_private_unix_socket(Path(path)):
        if phase in {"native-reply", "fallback-reply", "fallback-replaced"}:
            with pytest.raises(types.StateIOError) as failure:
                adapter.run_visible(["/bin/true"], non_git_cwd, wait=True)
            assert expected_timeout is not None
            startup_limited = expected_timeout < 3.0
            disconnected = not startup_limited or phase == "fallback-replaced"
            assert failure.value.exit_code == 6
            assert failure.value.code == (
                "server_disconnected" if disconnected else "indeterminate"
            )
            assert sent == ([expected_timeout] if phase == "native-reply" else [])
            expected_calls = [] if phase == "native-reply" else [("create", expected_timeout)]
            if startup_limited:
                expected_calls.append(("identity", 3.0))
            assert cli_calls == expected_calls
            handshake.assert_not_called()
            return
        if phase.startswith("native") or (phase == "fallback-create" and expected_timeout is None):
            with pytest.raises(types.StateIOError) as failure:
                adapter.run_visible(["/bin/true"], non_git_cwd, title=title, wait=True)
            assert failure.value.exit_code == 6 and failure.value.code == "indeterminate"
            if phase.startswith("native"):
                assert sent == ([] if expected_timeout is None else [expected_timeout])
            assert cli_calls == []
            handshake.assert_not_called()
            return

        pane, outcome = adapter.run_visible(["/bin/true"], non_git_cwd, title=title, wait=True)

    assert sent == []
    assert outcome is not None and outcome.status is types.VisibleRunStatus.INDETERMINATE
    assert outcome.cli_exit_code == 6 and pane.native_id == "%9"
    expected_calls = [("create", expected_timeout if phase == "fallback-create" else 3.0)]
    if phase == "cli-title" and expected_timeout is not None:
        expected_calls.append(("title", expected_timeout))
    assert cli_calls == [
        *expected_calls,
        ("identity", 3.0),
        ("scope", 3.0),
        ("identity", 3.0),
        ("cleanup", 3.0),
    ]
    if expected_timeout is None:
        handshake.assert_not_called()
    else:
        assert handshake.call_args.kwargs["deadline"] == 104.0
    assert not list(safeio.resolve_runtime_subdir(v03_env.env, "exec").iterdir())


@pytest.mark.parametrize("elapsed", (2.5, 4.0, 4.5))
def test_t100_exec_rechecks_deadline_after_transferring_cwd(
    elapsed: float,
    tmux_server: FixtureMuxServer,
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sheba.mux import _tmux_adapter, _tmux_meta, tmux

    now = 100.0
    clock = Mock(monotonic=lambda: now)
    for module in (_exec_parent, exec_helper, _tmux_adapter, _tmux_meta, tmux):
        monkeypatch.setattr(module, "time", clock)
    writes = []
    enter = exec_helper.ExecSession.__enter__

    def capture_envelope(session):
        session = enter(session)
        listener = session._listener
        assert listener is not None

        def accept():
            conn, address = listener.accept()

            def sendmsg(parts, ancillary):
                nonlocal now
                assert parts == [b"{"]
                sent = conn.sendmsg(parts, ancillary)
                writes.append(("descriptor", conn.gettimeout()))
                now += elapsed
                return sent

            def sendall(data):
                if data == exec_helper._PUBLICATION_ACK:
                    writes.append(("ack", conn.gettimeout()))
                else:
                    assert data.endswith(b"\n")
                    writes.append(("remainder", conn.gettimeout()))
                conn.sendall(data)

            wrapped = Mock(wraps=conn, sendmsg=sendmsg, sendall=sendall)
            return wrapped, address

        session._listener = Mock(wraps=listener, accept=accept)
        return session

    monkeypatch.setattr(exec_helper.ExecSession, "__enter__", capture_envelope)
    adapter = tmux.TmuxAdapter(
        config=types.TmuxBackendConfig(socket=str(tmux_server.socket_path)),
        env=tmux_server.env,
        caller_cwd=non_git_cwd,
        startup_timeout=4.0,
    )
    pane_format = "#{pane_id}"
    before = tmux_server.run("list-panes", "-a", "-F", pane_format)
    assert before.returncode == 0
    marker = non_git_cwd / "target-ran"
    pane, outcome = adapter.run_visible(
        ["/usr/bin/touch", str(marker)], non_git_cwd, wait=True, focus=False
    )

    assert pane is not None and outcome is not None
    if elapsed < 4.0:
        assert writes == [("descriptor", 4.0), ("remainder", 1.5), ("ack", 0.0)]
        assert outcome.status is types.VisibleRunStatus.EXITED and outcome.exit_code == 0
        assert marker.exists()
    else:
        assert writes == [("descriptor", 4.0)]
        assert outcome.status is types.VisibleRunStatus.INDETERMINATE
        assert outcome.cli_exit_code == 6 and outcome.cleanup_failure is None
        after = tmux_server.run("list-panes", "-a", "-F", pane_format)
        assert after.returncode == 0 and after.stdout == before.stdout
        assert not marker.exists()
    assert not list(safeio.resolve_runtime_subdir(tmux_server.env, "exec").iterdir())


@pytest.mark.parametrize(
    ("delay_at", "elapsed"),
    [(stage, delay) for stage in ("read", "validation") for delay in (3.5, 4.0, 4.5)]
    + [("ack-failure", 3.5)],
)
@pytest.mark.parametrize("notify", (True, False), ids=("tmux", "rex"))
def test_t101_exec_discards_late_reply_before_retaining_socket(
    delay_at: str,
    elapsed: float,
    notify: bool,
    v03_env: HermeticEnv,
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = 100.0
    clock = Mock(monotonic=lambda: now)
    for module in (_exec_parent, exec_helper):
        monkeypatch.setattr(module, "time", clock)
    reply_socket = None
    recv = _exec_parent._recv_line
    decode = exec_helper.ExecStartupReply.from_dict

    def read_reply(conn, *, deadline):
        nonlocal now, reply_socket
        raw = recv(conn, deadline=deadline)
        if raw is not None and json.loads(raw).get("status") == "spawned":
            reply_socket = conn
            if delay_at == "read":
                now += elapsed
            elif delay_at == "ack-failure":
                now += elapsed
                conn.shutdown(socket.SHUT_WR)
        return raw

    def validate_reply(payload):
        nonlocal now
        reply = decode(payload)
        if delay_at == "validation":
            now += elapsed
        return reply

    monkeypatch.setattr(_exec_parent, "_recv_line", read_reply)
    monkeypatch.setattr(exec_helper.ExecStartupReply, "from_dict", validate_reply)
    exec_dir = safeio.resolve_runtime_subdir(v03_env.env, "exec")
    with (
        safeio.open_pinned_directory(non_git_cwd) as (pinned, cwd_fd),
        exec_helper.ExecSession(exec_dir) as session,
    ):
        # Model a helper that survives scoped cleanup. Its target finishes only
        # after the parent has accepted or discarded the startup reply.
        release = non_git_cwd / "release"
        target = (
            "import os, time\n"
            "end = time.monotonic() + 5\n"
            "while not os.path.exists('release') and time.monotonic() < end:\n"
            "    time.sleep(0.01)\n"
            "assert os.path.exists('release')"
        )
        envelope = exec_helper.ExecEnvelope(
            schema_version=1,
            invocation_id=session.invocation_id,
            cwd=pinned.path,
            cwd_dev=pinned.dev,
            cwd_ino=pinned.ino,
            argv=(sys.executable, "-I", "-S", "-c", target),
            env={},
            scrub_env_names=(),
            mode="wait_supervised",
            status_dir=str(exec_dir),
            status_basename=session.status_basename,
            notify_completion=notify,
        )
        with subprocess.Popen(session.launcher_argv, env={}) as child:
            reply, peer = session.handshake(envelope, deadline=104.0, cwd_fd=cwd_fd)
            release.touch()
            assert peer == child.pid and now == 100.0 + elapsed
            accepted = elapsed < 4.0 and delay_at != "ack-failure"
            if accepted:
                assert reply is not None and reply.status == "spawned"
                assert session.completion_socket is reply_socket
            else:
                assert reply is None
                assert session.completion_socket is None
                assert reply_socket is not None and reply_socket.fileno() == -1
            assert child.wait(timeout=5) == 0
            assert (exec_dir / session.status_basename).exists() == accepted


def test_t103_parent_and_helper_do_not_unlink_twice(
    short_socket_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = exec_helper.ExecSession(short_socket_dir)
    path = short_socket_dir / session.status_basename
    record = exec_helper.ExecCompletionRecord(1, session.invocation_id, "exited", 23, None)
    unlink = os.unlink
    removals = []

    with (
        safeio.open_pinned_directory(short_socket_dir) as (_, fd),
        ExitStack() as stack,
    ):
        parent, helper = socket.socketpair()
        session.completion_socket = stack.enter_context(parent)
        stack.enter_context(helper)
        completion = _exec_parent.CompletionFile(fd, session)

        def interleave(name, *, dir_fd=None):
            if name != path.name:
                return unlink(name, dir_fd=dir_fd)
            removals.append(path.stat().st_ino)
            if len(removals) == 1:
                # The helper has done its final inode check. Let the parent
                # attempt cleanup before the helper executes its unlink.
                completion.remove()
                assert completion.read_stat is not None
                assert path.exists()
            unlink(name, dir_fd=dir_fd)
            path.write_bytes(b"replacement")
            path.chmod(0o600)

        monkeypatch.setattr(os, "unlink", interleave)
        parent.shutdown(socket.SHUT_WR)
        exec_helper._write_completion_record(
            str(short_socket_dir), path.name, record, parent=helper
        )
        completion.remove()
        assert len(removals) == 1
        assert path.read_bytes() == b"replacement"


@pytest.mark.parametrize("delivery", ("fragmented", "truncated", "extra", "other-inode"))
def test_t103_publication_receipt_binds_the_verified_record(
    short_socket_dir: Path, delivery: str
) -> None:
    session = exec_helper.ExecSession(short_socket_dir)
    path = short_socket_dir / session.status_basename
    record = exec_helper.ExecCompletionRecord(1, session.invocation_id, "exited", 23, None)
    exec_helper._write_completion_record(str(short_socket_dir), path.name, record)
    info = path.stat()
    receipt = exec_helper._PUBLICATION_RECEIPT.pack(info.st_dev, info.st_ino)
    with safeio.open_pinned_directory(short_socket_dir) as (_, fd), ExitStack() as stack:
        parent, helper = socket.socketpair()
        session.completion_socket = stack.enter_context(parent)
        stack.enter_context(helper)
        completion = _exec_parent.CompletionFile(fd, session)
        helper.sendall(receipt[:2])
        assert session.receive_publication()
        if delivery != "truncated":
            helper.sendall(receipt[2:] + (b"x" if delivery == "extra" else b""))
        if delivery == "other-inode":
            replacement = short_socket_dir / "replacement"
            replacement.write_bytes(path.read_bytes())
            replacement.chmod(0o600)
            replacement.replace(path)
        helper.close()
        if delivery == "fragmented":
            assert completion.read() == record
        else:
            with pytest.raises(types.StateIOError, match="unconfirmed"):
                completion.read()
        completion.remove()
        assert path.exists() == (delivery != "fragmented")


@pytest.mark.parametrize("backend", ("tmux", "rex"))
def test_t103_valid_collision_is_neither_a_result_nor_owned(
    backend: str, request: pytest.FixtureRequest, non_git_cwd: Path
) -> None:
    from sheba.mux import rex, tmux

    server: FixtureMuxServer = request.getfixturevalue(f"{backend}_server")
    directory = safeio.resolve_runtime_subdir(server.env, "exec")
    collisions = []

    def existing_record(argv: Sequence[str]) -> list[str]:
        invocation = argv[argv.index("--id") + 1]
        path = directory / f"exec_{invocation}.status.json"
        record = exec_helper.ExecCompletionRecord(1, invocation, "exited", 0, None)
        path.write_bytes(json.dumps(record.to_dict()).encode())
        path.chmod(0o600)
        collisions.append((path, path.stat(), path.read_bytes()))
        return list(argv)

    settings = dict(env=server.env, caller_cwd=non_git_cwd, launcher_wrapper=existing_record)
    if backend == "tmux":
        adapter = tmux.TmuxAdapter(
            config=types.TmuxBackendConfig(socket=str(server.socket_path)), **settings
        )
    else:
        adapter = rex.RexAdapter(
            config=types.RexBackendConfig(socket=str(server.socket_path)), **settings
        )
    _, outcome = adapter.run_visible(
        ["/bin/sh", "-c", "exit 23"], non_git_cwd, wait=True, focus=False
    )
    assert outcome is not None and outcome.status is types.VisibleRunStatus.INDETERMINATE
    assert outcome.cli_exit_code == 6 and outcome.exit_code is None
    [(path, original, payload)] = collisions
    assert os.path.samestat(path.stat(), original) and path.read_bytes() == payload


@pytest.mark.parametrize("backend", ("tmux", "rex"))
@pytest.mark.parametrize(
    "phase", ("before-publication", "before-replace", "during-sync", "replace-inode")
)
def test_t103_abandoned_wait_leaves_no_owned_completion_file(
    backend: str,
    phase: str,
    request: pytest.FixtureRequest,
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sheba.mux import rex, tmux

    server: FixtureMuxServer = request.getfixturevalue(f"{backend}_server")
    work = non_git_cwd
    target_ready = work / "target-ready"
    release_target = work / "release-target"
    record_published = work / "record-published"
    finish_publication = work / "finish-publication"
    exec_dir = safeio.resolve_runtime_subdir(server.env, "exec")
    unrelated = exec_dir / f"exec_{'0' * 32}.status.json"
    unrelated.write_bytes(b"unrelated")
    unrelated.chmod(0o600)
    target = """import sys, time
from pathlib import Path
Path('target-ready').touch()
deadline = time.monotonic() + 10
while not Path('release-target').exists():
    if time.monotonic() >= deadline:
        sys.exit(99)
    time.sleep(0.01)
sys.exit(23)
"""

    record_path = None

    def pause_publication(argv: Sequence[str]) -> list[str]:
        nonlocal record_path
        assert list(argv[1:5]) == ["-B", "-I", "-S", "-c"]
        invocation_id = argv[argv.index("--id") + 1]
        record_path = exec_dir / f"exec_{invocation_id}.status.json"
        hook = f"""import os, stat, sys, time
from pathlib import Path
published = Path({str(record_published)!r})
finish = Path({str(finish_publication)!r})
fsync = os.fsync
def pause(fd):
    sync_directory = stat.S_ISDIR(os.fstat(fd).st_mode)
    if sync_directory == {phase != "before-replace"!r} and not published.exists():
        published.touch()
        deadline = time.monotonic() + 10
        while not finish.exists():
            if time.monotonic() >= deadline:
                sys.exit(99)
            time.sleep(0.01)
    fsync(fd)
os.fsync = pause
"""
        return [*argv[:5], hook + argv[5], *argv[6:]]

    def await_condition(condition: Callable[[], bool], message: str) -> None:
        deadline = time.monotonic() + 5
        while not condition():
            assert time.monotonic() < deadline, message
            time.sleep(0.01)

    probes = 0
    replacement = None

    def interrupt_probe():
        nonlocal probes, replacement
        probes += 1
        await_condition(target_ready.exists, "the target did not enter its pinned cwd")
        assert set(exec_dir.glob("*.status.json")) == {unrelated}
        assert not record_published.exists()
        if phase != "before-publication":
            release_target.touch()
            await_condition(record_published.exists, "the helper did not reach directory sync")
            assert record_path is not None
            assert record_path.exists() == (phase != "before-replace")
        if phase == "replace-inode":
            # The parent has already closed its lease when it validates the file.
            # Give both cleanup paths the same valid bytes on a different inode.
            read = _exec_parent.read_completion_record_at

            def replace_after_read(*args, **kwargs):
                nonlocal replacement
                record, info = read(*args, **kwargs)
                if replacement is None:
                    new = exec_dir / "replacement"
                    new.write_bytes(record_path.read_bytes())
                    new.chmod(0o600)
                    new.replace(record_path)
                    replacement = record_path.stat().st_ino
                    assert replacement != info.st_ino
                return record, info

            monkeypatch.setattr(_exec_parent, "read_completion_record_at", replace_after_read)

    settings = dict(env=server.env, caller_cwd=work, launcher_wrapper=pause_publication)
    if backend == "tmux":
        adapter = tmux.TmuxAdapter(
            config=types.TmuxBackendConfig(socket=str(server.socket_path)),
            rpc_timeout=0.75,
            **settings,
        )
        rpc = adapter._rpc

        def timeout_tmux_probe(endpoint, *args, deadline=None, **kwargs):
            if adapter.last_exec_peer_pid is not None and args[:1] == ("display-message",):
                interrupt_probe()
                raise tmux._TmuxControlTimeout()
            return rpc(endpoint, *args, deadline=deadline, **kwargs)

        monkeypatch.setattr(adapter, "_rpc", timeout_tmux_probe)
    else:
        adapter = rex.RexAdapter(
            config=types.RexBackendConfig(socket=str(server.socket_path)), **settings
        )
        server_status = rex._RexClient.server_status

        def timeout_rex_probe(client, *, deadline=None):
            if adapter.last_exec_peer_pid is not None:
                interrupt_probe()
                raise rex._server_unavailable()
            return server_status(client, deadline=deadline)

        monkeypatch.setattr(rex._RexClient, "server_status", timeout_rex_probe)

    before = {row.pane_id for row in adapter.status().panes}
    try:
        t0 = time.monotonic()
        pane, outcome = adapter.run_visible(
            [sys.executable, "-I", "-S", "-c", target], work, wait=True, focus=False
        )
        assert time.monotonic() - t0 < 4
        assert probes == 1 and pane not in before and outcome is not None
        assert outcome.status is types.VisibleRunStatus.SERVER_DISCONNECTED
        assert outcome.cli_exit_code == 6 and outcome.cleanup_failure is None
        if phase == "before-publication":
            assert set(exec_dir.iterdir()) == {unrelated}
        helper_pid = adapter.last_exec_peer_pid
        assert helper_pid is not None

        def helper_exited() -> bool:
            try:
                os.kill(helper_pid, 0)
            except ProcessLookupError:
                return True
            return False

        if phase == "before-replace":
            assert record_path is not None and not record_path.exists()
            record_path.write_bytes(b"same name, different owner record")
            record_path.chmod(0o600)
            replacement = record_path.stat().st_ino

        release_target.touch()
        finish_publication.touch()
        await_condition(helper_exited, "the helper did not exit after the target finished")
        expected_files = {unrelated}
        if phase in {"before-replace", "replace-inode"}:
            assert record_path is not None and replacement is not None
            assert record_path.stat().st_ino == replacement
            expected_files.add(record_path)
        if phase == "before-replace":
            assert record_path.read_bytes() == b"same name, different owner record"
        assert unrelated.read_bytes() == b"unrelated"
        assert set(exec_dir.iterdir()) == expected_files
    finally:
        release_target.touch()
        finish_publication.touch()
    with monkeypatch.context() as restore:
        if backend == "tmux":
            restore.setattr(adapter, "_rpc", rpc)
        else:
            restore.setattr(rex._RexClient, "server_status", server_status)
        assert before <= {row.pane_id for row in adapter.status().panes}


@pytest.mark.parametrize("wait", (False, True), ids=("detached", "awaited"))
@pytest.mark.parametrize(
    ("elapsed", "server_change"),
    [(3.5, None), (4.0, None), (4.5, None), (4.0, "replacement"), (4.5, "moved")],
)
def test_t101_rex_late_startup_uses_scoped_unconfirmed_cleanup(
    wait: bool,
    elapsed: float,
    server_change: str | None,
    v03_env: HermeticEnv,
    non_git_cwd: Path,
    short_socket_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sheba.mux import rex

    socket_path = short_socket_dir / "t101.sock"
    state_file = non_git_cwd / "rex-state.json"
    log_file = non_git_cwd / "rex-calls.jsonl"
    binary = _make_fake_rex_cli(non_git_cwd, state_file, log_file)
    sibling = {"block_id": "block:init", "session_id": "session:1", "window_id": "window:1"}
    exec_dir = safeio.resolve_runtime_subdir(v03_env.env, "exec")
    state_file.write_text(
        json.dumps(
            {
                "socket_path": str(socket_path),
                "instance_id": "original",
                "sessions": [{"session_id": "session:1", "label": "work"}],
                "blocks": [sibling],
                "wait_stdout": json.dumps({"exit_code": 0}),
                "exec_dir": str(exec_dir),
                "wait_for_completion": wait,
            }
        ),
        encoding="utf-8",
    )

    now = 100.0
    clock = Mock(monotonic=lambda: now)
    for module in (_exec_parent, exec_helper, rex):
        monkeypatch.setattr(module, "time", clock)
    recv = _exec_parent._recv_line
    call = rex._RexClient.call

    def read_reply(conn, *, deadline):
        nonlocal now
        raw = recv(conn, deadline=deadline)
        if raw is not None and json.loads(raw).get("status") == "spawned":
            now += elapsed
            if server_change is not None:
                state = json.loads(state_file.read_text(encoding="utf-8"))
                if server_change == "replacement":
                    state["instance_id"] = "replacement"
                else:
                    state["blocks"][-1]["window_id"] = "window:moved"
                state_file.write_text(json.dumps(state), encoding="utf-8")
        return raw

    def advance_during_wait(client, *args, **kwargs):
        nonlocal now
        if args[0] == "wait":
            assert kwargs["streaming"] is not None
            now += 10.0
        return call(client, *args, **kwargs)

    monkeypatch.setattr(_exec_parent, "_recv_line", read_reply)
    monkeypatch.setattr(rex._RexClient, "call", advance_during_wait)
    adapter = rex.RexAdapter(
        config=types.RexBackendConfig(binary=str(binary), socket=str(socket_path)),
        env=v03_env.env,
        caller_cwd=non_git_cwd,
        startup_timeout=4.0,
    )

    expected_error = "server_disconnected" if server_change == "replacement" else "indeterminate"
    with _bind_private_unix_socket(socket_path):
        if elapsed >= 4.0 and not wait:
            with pytest.raises(types.StateIOError) as failure:
                adapter.open_pane(["/bin/true"], non_git_cwd, focus=False)
            assert failure.value.exit_code == 6 and failure.value.code == expected_error
        else:
            pane, outcome = adapter.run_visible(["/bin/true"], non_git_cwd, wait=wait, focus=False)
            assert pane is not None and pane.native_id == "block:created-1"
            if elapsed >= 4.0:
                assert outcome is not None and outcome.status.value == expected_error
                assert outcome.cli_exit_code == 6
                if server_change == "moved":
                    assert outcome.cleanup_failure is mux_base.MuxCleanupFailure.SCOPE_CHANGED
            elif wait:
                assert outcome is not None and outcome.status is types.VisibleRunStatus.EXITED
                assert outcome.exit_code == 0 and now > 104.0
            else:
                assert outcome is None

    calls = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    assert any("wait" in args for args in calls) == (wait and elapsed < 4.0)
    close = [req for args in calls if (req := _rex_cli_close_request(args))]
    state = json.loads(state_file.read_text(encoding="utf-8"))
    if server_change is None and (wait or elapsed >= 4.0):
        assert close == [{"session_id": "session:1", "block_id": "block:created-1"}]
        assert state["mutations"][-1] == ["block.close", "original"]
        assert state["blocks"] == [sibling]
    else:
        assert not close
        assert state["blocks"][0] == sibling
        assert state["blocks"][1]["block_id"] == "block:created-1"
    assert not list(exec_dir.iterdir())


@pytest.mark.parametrize("replace_during", ("wait", "record_read"))
def test_rex_server_replacement_suppresses_block_close_but_removes_owned_record(
    v03_env: HermeticEnv, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, replace_during: str
) -> None:
    """Instance replacement during wait or record validation invalidates the pending close."""
    from sheba.mux.rex import RexAdapter, _CompletionFile

    work = tmp_path / "repl_work"
    work.mkdir()
    exec_dir = safeio.resolve_runtime_subdir(v03_env.env, "exec")
    for p in exec_dir.glob("exec_*.status.json"):
        p.unlink(missing_ok=True)
    short_dir = Path(tempfile.mkdtemp(prefix="rxr_", dir="/tmp"))
    sock_path = short_dir / "rex.sock"
    srv_sock = _bind_private_unix_socket(sock_path, 0o600)
    try:
        state_file = tmp_path / "repl_state.json"
        log_file = tmp_path / "repl.log"
        fake_rex = _make_fake_rex_cli(tmp_path, state_file, log_file)
        state_file.write_text(
            json.dumps(
                {
                    "socket_path": str(sock_path),
                    "instance_id": "inst-a",
                    "replaced_instance_id": "inst-b",
                    "sessions": [{"session_id": "session:1", "label": "work"}],
                    "blocks": [
                        {
                            "block_id": "block:init",
                            "session_id": "session:1",
                            "label": "sh",
                            "window_id": "window:1",
                        }
                    ],
                    "windows": [{"window_id": "window:1", "focused_block_id": "block:init"}],
                    "exec_dir": str(exec_dir),
                    "wait_delay_seconds": 0.25,
                    "replace_on_wait": replace_during == "wait",
                    "wait_rc": 0,
                    "wait_stdout": json.dumps({"exit_code": 0}),
                }
            ),
            encoding="utf-8",
        )
        if replace_during == "record_read":
            read_record = _CompletionFile.read

            def read_then_replace(completion: _CompletionFile) -> exec_helper.ExecCompletionRecord:
                record = read_record(completion)
                state = json.loads(state_file.read_text())
                state["instance_id"] = state["replaced_instance_id"]
                state_file.write_text(json.dumps(state))
                return record

            monkeypatch.setattr(_CompletionFile, "read", read_then_replace)

        adapter = RexAdapter(
            config=types.RexBackendConfig(binary=str(fake_rex), socket=str(sock_path)),
            env=v03_env.env,
            caller_cwd=work,
            launcher_wrapper=_direct_exec_wrapper,
        )
        _, outcome = adapter.run_visible(["/bin/true"], work, wait=True)
        assert outcome is not None and outcome.status is types.VisibleRunStatus.SERVER_DISCONNECTED
        calls = [json.loads(line) for line in log_file.read_text().splitlines() if line]
        assert not any(_rex_cli_close_request(c) or "close" in c for c in calls)
        # Valid local completion record written by the original helper MUST be cleaned up!
        assert list(exec_dir.glob("exec_*.status.json")) == []
    finally:
        srv_sock.close()
        sock_path.unlink(missing_ok=True)
        shutil.rmtree(short_dir, ignore_errors=True)


@pytest.mark.parametrize("fault", ("lost", "replaced", "instance"))
def test_t090_rex_stops_pending_stream_on_server_change(
    fault: str,
    v03_env: HermeticEnv,
    short_socket_dir: Path,
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from sheba import cli

    sock = short_socket_dir / "rex.sock"
    state_file = non_git_cwd / "state.json"
    log_file = non_git_cwd / "calls.jsonl"
    binary = _make_fake_rex_cli(non_git_cwd, state_file, log_file)
    gate = non_git_cwd / "release"
    state_file.write_text(
        json.dumps(
            {
                "socket_path": str(sock),
                "instance_id": "original",
                "sessions": [{"session_id": "session:1", "label": "work"}],
                "wait_gate": str(gate),
                "wait_stdout": json.dumps({"exit_code": 0}),
            }
        )
    )
    v03_env.write_host_toml(
        _CONFIG_V1 + f'[mux.rex]\nbinary = "{binary}"\nsocket = "{sock}"\nsession = "work"\n'
    )
    monkeypatch.setattr(cli, "_environment", lambda: v03_env.env)
    exec_dir = safeio.resolve_runtime_subdir(v03_env.env, "exec")
    unrelated = exec_dir / f"exec_{'0' * 32}.status.json"
    unrelated.write_bytes(b"unverified\n")
    popen = subprocess.Popen
    waiters = []

    with ExitStack() as sockets:
        listener = sockets.enter_context(_bind_private_unix_socket(sock))

        def swap_after_preflight(
            args: Sequence[str], *pos: Any, **kwargs: Any
        ) -> subprocess.Popen[bytes]:
            if list(args[:1]) != [str(binary)] or args[6:7] != ["wait"]:
                return popen(args, *pos, **kwargs)
            deadline = time.monotonic() + 5
            while set(exec_dir.glob("*.status.json")) == {unrelated}:
                assert time.monotonic() < deadline, "original helper did not publish completion"
                time.sleep(0.01)
            if fault != "lost":
                state = json.loads(state_file.read_text())
                state["instance_id"] = "replacement"
                state_file.write_text(json.dumps(state))
            if fault != "instance":
                # Keep the original inode allocated so the new socket cannot reuse it.
                sock.rename(short_socket_dir / "old.sock")
                if fault == "replaced":
                    sockets.enter_context(_bind_private_unix_socket(sock))
                else:
                    listener.close()
            waiter = popen(args, *pos, **kwargs)
            waiters.append(waiter)
            while not gate.with_suffix(".ready").exists():
                assert time.monotonic() < deadline, "waiter did not observe the expected block"
                time.sleep(0.01)
            return waiter

        monkeypatch.setattr(subprocess, "Popen", swap_after_preflight)
        code = cli.main(
            [
                "mux",
                "run",
                "--backend",
                "rex",
                "-C",
                str(non_git_cwd),
                "--window",
                "--wait",
                "--json",
                "--",
                "/bin/true",
            ]
        )

    captured = capsys.readouterr()
    result = json.loads(captured.out)
    assert (code, result["outcome"]["status"]) == (6, "server_disconnected")
    assert json.loads(captured.err)["error"]["code"] == "server_disconnected"
    [waiter] = waiters
    assert waiter.returncode is not None
    with pytest.raises(ChildProcessError):
        os.waitpid(waiter.pid, os.WNOHANG)
    assert not gate.with_suffix(".finished").exists()
    state = json.loads(state_file.read_text())
    [block] = state["blocks"]
    pane = result["pane_id"]
    assert (block["session_id"], block["window_id"], block["block_id"]) == (
        pane["session"],
        pane["window_id"],
        pane["native_id"],
    )
    calls = [json.loads(line) for line in log_file.read_text().splitlines()]
    assert not any(_rex_cli_close_request(call) or "close" in call for call in calls)
    assert list(exec_dir.iterdir()) == [unrelated]
    assert unrelated.read_bytes() == b"unverified\n"


def test_t090_rex_rejects_an_unverifiable_wait_socket_before_creation(
    rex_server: FixtureMuxServer,
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sheba.mux.rex import RexAdapter, _RexClient

    adapter = RexAdapter(
        config=types.RexBackendConfig(socket=str(rex_server.socket_path)),
        env=rex_server.env,
        caller_cwd=non_git_cwd,
    )
    real_stat = os.stat
    created = Mock(side_effect=AssertionError("creation before verifying the wait socket"))

    def missing_reference(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if isinstance(path, str) and path.startswith((f"/proc/{os.getpid()}/fd/", "/.vol/")):
            raise FileNotFoundError
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", missing_reference)
    monkeypatch.setattr(_RexClient, "create_block", created)
    with pytest.raises(types.HostUnavailableError) as failure:
        adapter.run_visible(["/bin/true"], non_git_cwd, wait=True)
    assert failure.value.code == "rex_wait_unavailable"
    created.assert_not_called()


def test_t090_rex_wait_cannot_follow_a_transient_socket_swap(
    rex_server_factory: Callable[..., FixtureMuxServer],
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sheba.mux.rex import RexAdapter

    original = rex_server_factory()
    replacement = rex_server_factory()
    client = str(original.command[0])
    adapter = RexAdapter(
        config=types.RexBackendConfig(binary=client, socket=str(original.socket_path)),
        env=original.env,
        caller_cwd=non_git_cwd,
    )
    popen = subprocess.Popen
    streams = []

    def swap_for_wait(args: Sequence[str], *pos: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        if list(args[:1]) != [client] or args[6:7] != ["wait"]:
            return popen(args, *pos, **kwargs)
        # Restore the endpoint before any separate status probe. Only the
        # waiter's own connection can distinguish the two servers here.
        saved = original.socket_path.with_suffix(".saved")
        original.socket_path.rename(saved)
        try:
            replacement.socket_path.rename(original.socket_path)
            try:
                stream = popen(args, *pos, **kwargs)
                streams.append(stream)
                stream.wait(timeout=5)
                return stream
            finally:
                original.socket_path.rename(replacement.socket_path)
        finally:
            saved.rename(original.socket_path)

    monkeypatch.setattr(subprocess, "Popen", swap_for_wait)
    _, outcome = adapter.run_visible(["/bin/sh", "-c", "exit 23"], non_git_cwd, wait=True)
    assert len(streams) == 1
    assert outcome is not None and outcome.status is types.VisibleRunStatus.EXITED
    assert outcome.exit_code == 23


def test_t090_rex_cancellation_stops_the_selected_wrappers_child(
    v03_env: HermeticEnv,
    short_socket_dir: Path,
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sheba.mux.rex import _RexClient

    endpoint = short_socket_dir / "rex.sock"
    ready = short_socket_dir / "ready.sock"
    child = _write_exec_script(
        non_git_cwd / "child",
        f"""
import socket, time
with socket.socket(socket.AF_UNIX) as sock:
    sock.connect({str(ready)!r})
    time.sleep(4)
""",
    )
    wrapper = _write_exec_script(
        non_git_cwd / "wrapper",
        f"""
import subprocess, sys
sys.exit(subprocess.run([{str(child)!r}, *sys.argv[1:]]).returncode)
""",
    )
    with _bind_private_unix_socket(endpoint), _bind_private_unix_socket(ready) as listener:
        info = endpoint.stat()
        client = _RexClient(
            str(wrapper),
            str(endpoint),
            (info.st_dev, info.st_ino),
            2,
            v03_env.env,
            str(non_git_cwd),
        )
        listener.settimeout(3)
        connections = []

        def lost_server(instance: str) -> bool:
            conn, _ = listener.accept()
            connections.append(conn)
            return False

        monkeypatch.setattr(client, "same_server", lost_server)
        with ExitStack() as stack, pytest.raises(types.StateIOError) as failure:
            client.call(
                "wait",
                "-s",
                "session:1",
                "block:1",
                "--json",
                streaming=client.pin_wait_socket(stack, "a"),
            )
        assert failure.value.code == "server_disconnected"
        [connection] = connections
        with connection:
            connection.settimeout(1)
            assert connection.recv(1) == b""


def test_tmux_status_two_windows_reports_only_active_window_pane_focused(
    v03_env: HermeticEnv,
    tmux_server_factory: Callable[..., FixtureMuxServer],
    tmp_path: Path,
) -> None:
    """Finding 6: Live tmux with two windows in one session reports exactly one focused pane."""
    from sheba.mux.tmux import TmuxAdapter

    work = tmp_path / "two_win_work"
    work.mkdir()
    server = tmux_server_factory(session_name="twowin")
    w2 = server.run("new-window", "-d", "-t", "twowin", "--", "/bin/sleep", "300")
    assert w2.returncode == 0, w2.stderr

    adapter = TmuxAdapter(
        config=types.TmuxBackendConfig(socket=str(server.socket_path), session="twowin"),
        env=v03_env.env,
        caller_cwd=work,
    )
    st = adapter.status()
    assert len(st.panes) == 2
    focused = [p for p in st.panes if p.focused]
    assert len(focused) == 1


def _tmux_test_value(server: FixtureMuxServer, *args: str) -> str:
    result = server.run(*args)
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


@pytest.mark.parametrize("change", ("healthy", "window", "session", "server"))
def test_t092_tmux_title_is_literal_and_limited_to_the_created_pane_scope(
    change: str,
    tmux_server: FixtureMuxServer,
    tmux_server_factory: Callable[..., FixtureMuxServer],
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sheba.mux import tmux

    server = tmux_server
    active = _tmux_test_value(server, "display-message", "-p", "#{window_id}:#{pane_id}")
    _tmux_test_value(server, "set-option", "-gw", "remain-on-exit", "on")
    other_session = None
    if change == "session":
        other_session = _tmux_test_value(
            server,
            "new-session",
            "-d",
            "-s",
            "other",
            "-P",
            "-F",
            "#{session_id}",
            "--",
            "/bin/sleep",
            "30",
        )
    replacement = tmux_server_factory() if change == "server" else None
    if replacement is not None:
        replacement_pane = _tmux_test_value(
            replacement,
            "split-window",
            "-d",
            "-P",
            "-F",
            "#{pane_id}",
            "--",
            "/bin/sleep",
            "30",
        )
    adapter = tmux.TmuxAdapter(
        config=types.TmuxBackendConfig(socket=str(server.socket_path), session=server.session_name),
        env=server.env,
        caller_cwd=non_git_cwd,
    )
    title = """build '#{pane_id}' ; "雪" $HOME \\ ~"""
    rpc = adapter._rpc
    before = target = scope = None
    cleanup_attempts = []

    def change_at_title(
        endpoint: tmux._TmuxEndpoint, *args: str, deadline: float | None = None, **kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        nonlocal before, target, scope
        if any(arg == "kill-pane" or arg.startswith("kill-pane ") for arg in args):
            cleanup_attempts.append(args)
        if args[0] == "select-pane" or (
            args[0] == "if-shell" and any(arg.startswith("select-pane ") for arg in args)
        ):
            assert target is None, "title operation was replayed"
            target = args[args.index("-t") + 1].rsplit(".", 1)[-1]
            if change in {"window", "session"}:
                destination = ("-t", f"{other_session}:") if other_session is not None else ()
                _tmux_test_value(server, "break-pane", "-d", "-s", target, *destination)
            if replacement is not None:
                assert replacement_pane == target
            before = _tmux_test_value(
                replacement or server, "display-message", "-p", "-t", target, "#{pane_title}"
            )
            scope = _tmux_test_value(
                replacement or server,
                "display-message",
                "-p",
                "-t",
                target,
                "#{session_id}:#{window_id}:#{pane_id}",
            )
        if target is not None and replacement is not None:
            endpoint = replace(endpoint, path=str(replacement.socket_path))
        return rpc(endpoint, *args, deadline=deadline, **kwargs)

    monkeypatch.setattr(adapter, "_rpc", change_at_title)
    pane = failure = None
    try:
        pane = adapter.open_pane(["/bin/sleep", "30"], non_git_cwd, title=title, focus=False)
    except types.ShebaError as exc:
        failure = exc
    assert target is not None
    actual = _tmux_test_value(
        replacement or server,
        "display-message",
        "-p",
        "-t",
        target,
        "#{session_id}:#{window_id}:#{pane_id}",
    )
    actual_title = _tmux_test_value(
        replacement or server, "display-message", "-p", "-t", target, "#{pane_title}"
    )
    assert actual == scope
    assert not cleanup_attempts
    assert (
        _tmux_test_value(
            server, "display-message", "-p", "-t", server.session_name, "#{window_id}:#{pane_id}"
        )
        == active
    )
    if change == "healthy":
        assert actual_title == title
        assert failure is None and pane is not None and pane.native_id == target
    else:
        assert actual_title == before
        assert pane is None and failure is not None
        assert failure.code == ("server_disconnected" if change == "server" else "indeterminate")


def test_t076_tmux_focus_selects_linked_window_in_requested_session(
    tmux_server: FixtureMuxServer, non_git_cwd: Path
) -> None:
    from sheba.mux.tmux import TmuxAdapter

    server = tmux_server
    first = _tmux_test_value(server, "display-message", "-p", "#{session_id}")
    second = _tmux_test_value(
        server,
        "new-session",
        "-d",
        "-s",
        "other",
        "-P",
        "-F",
        "#{session_id}",
        "--",
        "/bin/sleep",
        "30",
    )
    window = _tmux_test_value(
        server,
        "new-window",
        "-d",
        "-t",
        first,
        "-P",
        "-F",
        "#{window_id}",
        "--",
        "/bin/sleep",
        "30",
    )
    pane = _tmux_test_value(
        server,
        "split-window",
        "-d",
        "-t",
        window,
        "-P",
        "-F",
        "#{pane_id}",
        "--",
        "/bin/sleep",
        "30",
    )
    _tmux_test_value(server, "link-window", "-d", "-s", f"{first}:{window}", "-t", f"{second}:")
    selected = {
        sid: _tmux_test_value(server, "display-message", "-p", "-t", f"{sid}:", "#{window_id}")
        for sid in (first, second)
    }
    # A bare window ID resolves to one link. Exercise the other link explicitly.
    unscoped = _tmux_test_value(server, "display-message", "-p", "-t", window, "#{session_id}")
    requested = second if unscoped == first else first
    assert unscoped in selected and window not in selected.values()
    adapter = TmuxAdapter(
        config=types.TmuxBackendConfig(socket=str(server.socket_path)),
        env=server.env,
        caller_cwd=non_git_cwd,
    )
    [pane_id] = [
        item.pane_id
        for item in adapter.status().panes
        if item.pane_id.session == requested and item.pane_id.native_id == pane
    ]
    adapter.focus(pane_id)
    assert (
        _tmux_test_value(
            server, "display-message", "-p", "-t", f"{requested}:", "#{window_id}:#{pane_id}"
        )
        == f"{window}:{pane}"
    )
    assert (
        _tmux_test_value(server, "display-message", "-p", "-t", f"{unscoped}:", "#{window_id}")
        == selected[unscoped]
    )


@pytest.mark.parametrize("operation", ["focus", "close"])
@pytest.mark.parametrize(
    ("change", "error_type", "code"),
    [
        ("moved", types.ConflictOrDeniedError, "pane_scope_mismatch"),
        ("gone", types.HostUnavailableError, "mux_pane_unavailable"),
        ("replaced", types.StateIOError, "server_disconnected"),
    ],
)
def test_t076_tmux_pane_mutation_rechecks_scope_at_execution(
    operation: str,
    change: str,
    error_type: type[types.ShebaError],
    code: str,
    tmux_server: FixtureMuxServer,
    tmux_server_factory: Callable[..., FixtureMuxServer],
    non_git_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sheba.mux.tmux import TmuxAdapter, _TmuxEndpoint

    def split(server: FixtureMuxServer) -> str:
        return _tmux_test_value(
            server, "split-window", "-d", "-P", "-F", "#{pane_id}", "--", "/bin/sleep", "30"
        )

    server = tmux_server
    native_id = split(server)
    replacement = tmux_server_factory() if change == "replaced" else None
    if replacement is not None:
        assert split(replacement) == native_id
    adapter = TmuxAdapter(
        config=types.TmuxBackendConfig(socket=str(server.socket_path)),
        env=server.env,
        caller_cwd=non_git_cwd,
    )
    [pane_id] = [
        item.pane_id for item in adapter.status().panes if item.pane_id.native_id == native_id
    ]
    rpc = adapter._rpc
    verb = "select-window" if operation == "focus" else "kill-pane"
    injected = False

    def change_before_mutation(
        endpoint: _TmuxEndpoint, *args: str, deadline: float | None = None, **kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        nonlocal injected
        if injected and replacement is not None:
            return replacement.run(*args)
        if not injected and any(arg == verb or f"{verb} " in arg for arg in args):
            injected = True
            if replacement is not None:
                return replacement.run(*args)
            if change == "moved":
                _tmux_test_value(server, "break-pane", "-d", "-s", native_id)
            else:
                _tmux_test_value(server, "kill-pane", "-t", native_id)
        return rpc(endpoint, *args, deadline=deadline, **kwargs)

    monkeypatch.setattr(adapter, "_rpc", change_before_mutation)
    with pytest.raises(error_type) as failure:
        getattr(adapter, operation)(pane_id)
    assert injected and failure.value.code == code
    if change == "moved":
        window = _tmux_test_value(server, "display-message", "-p", "-t", native_id, "#{window_id}")
        assert window and window != pane_id.window_id
        selected = _tmux_test_value(server, "display-message", "-p", "#{window_id}")
        assert selected == pane_id.window_id
    elif replacement is not None:
        active = _tmux_test_value(replacement, "display-message", "-p", "#{pane_id}")
        assert active != native_id
        assert (
            native_id
            in _tmux_test_value(replacement, "list-panes", "-a", "-F", "#{pane_id}").splitlines()
        )


@pytest.mark.parametrize("backend", ("rex", "tmux"))
@pytest.mark.parametrize(
    ("form", "unsafe"),
    [
        ("installed", None),
        ("module", None),
        ("bootstrap", None),
        ("module", "interpreter"),
        ("bootstrap", "interpreter"),
        ("bootstrap", "package"),
        ("bootstrap", "startup-failure"),
        ("bootstrap", "wrong-origin"),
    ],
    ids=[
        "installed",
        "module",
        "bootstrap",
        "module-interpreter",
        "bootstrap-interpreter",
        "bootstrap-package",
        "bootstrap-startup-failure",
        "bootstrap-wrong-origin",
    ],
)
def test_l2_mux_screens_production_launcher_paths(
    backend: str,
    form: str,
    unsafe: str | None,
    request: pytest.FixtureRequest,
    v03_env: HermeticEnv,
    non_git_cwd: Path,
    tmp_path: Path,
) -> None:
    import venv

    server: FixtureMuxServer = request.getfixturevalue(f"{backend}_server")
    v03_env.write_host_toml(
        _CONFIG_V1
        + f'[mux.{backend}]\nsocket = "{server.socket_path}"\nsession = "{server.session_name}"\n'
    )
    package = Path(__file__).resolve().parents[1] / "src" / "sheba"
    install = tmp_path / (_SECRET_LABEL if unsafe == "interpreter" else "venv")
    venv.EnvBuilder(with_pip=False, symlinks=True).create(install)
    python = install / "bin" / "python"
    site_packages = next((install / "lib").glob("python*/site-packages"))
    if form in {"installed", "module"}:
        shutil.copytree(
            package, site_packages / "sheba", ignore=shutil.ignore_patterns("__pycache__")
        )
        if form == "module":
            # Activate the installed compatibility path inside the private test venv.
            site_packages.chmod(0o777)
        env = v03_env.env
    else:
        source = tmp_path / (_SECRET_LABEL if unsafe == "package" else "source")
        shutil.copytree(package, source / "sheba", ignore=shutil.ignore_patterns("__pycache__"))
        env = v03_env.env | {"PYTHONPATH": str(source)}
    if unsafe == "wrong-origin":
        shutil.copytree(package, tmp_path / "decoy" / "sheba")
    creations = tmp_path / "creation-forms"
    driver = """
from pathlib import Path
import sys

from sheba import cli
from sheba.mux import _exec_parent
from sheba.mux._tmux_adapter import TmuxAdapter
from sheba.mux.rex import _RexClient

backend, log, cwd, fault = sys.argv[1:]
if fault in {"startup-failure", "wrong-origin"}:
    run = _exec_parent.subprocess.run
    def probe(argv, **kwargs):
        if list(argv[:5]) == [sys.executable, "-B", "-I", "-S", "-c"]:
            assert kwargs["env"] == {}
            assert len(argv) == 7
            assert argv[5] == _exec_parent._EXEC_BOOTSTRAP
            argv = list(argv)
            if fault == "startup-failure":
                argv.insert(1, "--invalid-python-flag")
            else:
                argv[6] = str(Path(log).parent / "decoy")
        return run(argv, **kwargs)
    _exec_parent.subprocess.run = probe

owner, method, argv_index = (
    (_RexClient, 'create_block', 2) if backend == 'rex' else (TmuxAdapter, '_create_pane', 3)
)
create = getattr(owner, method)

def observe(self, *args, **kwargs):
    with Path(log).open('a') as sink:
        sink.write(args[argv_index][3] + '\\n')
    return create(self, *args, **kwargs)

setattr(owner, method, observe)
raise SystemExit(cli.main([
    'mux', 'run', '--backend', backend, '-C', cwd, '--wait', '--json', '--', '/bin/true',
]))
"""
    run = subprocess.run(
        [str(python), "-B", "-c", driver, backend, str(creations), str(non_git_cwd), unsafe or ""],
        env=env,
        cwd=non_git_cwd,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if unsafe in {"startup-failure", "wrong-origin"}:
        assert not creations.exists()
        _assert_cli_error(run, 6, "exec_launcher_error")
    elif unsafe is not None:
        _assert_cli_error(run, 2, "invalid_persisted_path")
        assert not creations.exists()
    else:
        assert run.returncode == 0, run.stderr
        assert run.stderr == ""
        outcome = json.loads(run.stdout)["outcome"]
        assert (outcome["status"], outcome["exit_code"]) == ("exited", 0)
        assert creations.read_text().splitlines() == ["-m" if form == "module" else "-S"]


def test_exec_production_launcher_editable_wheel_and_prefix_disjoint_env(
    v03_env: HermeticEnv, tmp_path: Path
) -> None:
    """Finding 7: Production launcher handshake across editable, wheel, and prefix installs."""
    import venv

    work = tmp_path / "install_work"
    work.mkdir()
    exec_dir = safeio.resolve_runtime_subdir(v03_env.env, "exec")
    cwd_path, cwd_dev, cwd_ino = safeio.pin_authorized_directory(work)

    # Hostile server env with a decoy `sheba` package on PYTHONPATH & PYTHONUSERBASE.
    decoy_root = tmp_path / "decoy_site"
    (decoy_root / "sheba").mkdir(parents=True)
    (decoy_root / "sheba" / "__init__.py").write_text(
        'raise RuntimeError("decoy sheba must never be imported")\n', encoding="utf-8"
    )
    decoy_userbase = tmp_path / "decoy_userbase"
    decoy_userbase.mkdir()
    poisoned_server_env = {
        "PATH": "/nonexistent/server/bin",
        "PYTHONPATH": str(decoy_root),
        "PYTHONUSERBASE": str(decoy_userbase),
    }

    # 1. Editable install (current .venv), with the real production launcher.
    marker_editable = work / "editable_ok"
    with exec_helper.ExecSession(exec_dir) as sess:
        assert sess.launcher_argv[:5] == [
            os.path.abspath(sys.executable),
            "-B",
            "-I",
            "-S",
            "-c",
        ]
        env_msg = exec_helper.ExecEnvelope(
            schema_version=1,
            invocation_id=sess.invocation_id,
            cwd=cwd_path,
            cwd_dev=cwd_dev,
            cwd_ino=cwd_ino,
            argv=(
                sys.executable,
                "-c",
                f"open({str(marker_editable)!r}, 'w').write('ok')",
            ),
            env={"PATH": v03_env.env["PATH"]},
            scrub_env_names=(),
            mode="detached_supervised",
        )
        proc = subprocess.Popen(sess.launcher_argv, env=poisoned_server_env)
        reply, _ = sess.handshake(env_msg, deadline=time.monotonic() + 10.0)
        assert reply is not None and reply.status == "spawned"
        assert proc.wait(timeout=10.0) == 0
    assert marker_editable.read_text(encoding="utf-8") == "ok"

    # 2. Build the real offline wheel and install it in a fresh venv and a custom prefix.
    import zipfile

    repo_root = Path(__file__).resolve().parents[1]
    dist_dir = tmp_path / "built_wheel"
    dist_dir.mkdir()
    built = subprocess.run(
        ["uv", "build", "--wheel", "--offline", "--out-dir", str(dist_dir)],
        cwd=repo_root,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert built.returncode == 0, built.stderr
    wheels = list(dist_dir.glob("sheba-*.whl"))
    assert len(wheels) == 1, wheels
    wheel_path = wheels[0]

    driver = """
import os, subprocess, sys, time
from pathlib import Path
from sheba.mux import exec_helper
from sheba.safeio import pin_authorized_directory

exec_dir, work_dir, marker, pkg_parent, decoy_site, decoy_ub, poison_site = sys.argv[1:]
cwd_path, cwd_dev, cwd_ino = pin_authorized_directory(work_dir)
poisoned = {
    "PATH": "/nonexistent/server/bin",
    "PYTHONPATH": decoy_site,
    "PYTHONUSERBASE": decoy_ub,
}
with exec_helper.ExecSession(exec_dir) as sess:
    assert sess.launcher_argv[1:5] == ["-B", "-I", "-S", "-c"], sess.launcher_argv
    assert sess.launcher_argv[6] == pkg_parent, sess.launcher_argv
    site_canary = Path(work_dir) / "helper-ran-site"
    if poison_site:
        (Path(poison_site) / "sheba_site_canary.pth").write_text(
            f"import pathlib; pathlib.Path({str(site_canary)!r}).touch()\\n"
        )
    env_msg = exec_helper.ExecEnvelope(
        schema_version=1,
        invocation_id=sess.invocation_id,
        cwd=cwd_path,
        cwd_dev=cwd_dev,
        cwd_ino=cwd_ino,
        argv=(sys.executable, "-S", "-c", f"open({marker!r}, 'w').write('ok')"),
        env={"PATH": os.environ.get("PATH", "")},
        scrub_env_names=(),
        mode="detached_supervised",
    )
    proc = subprocess.Popen(sess.launcher_argv, env=poisoned)
    reply, _ = sess.handshake(env_msg, deadline=time.monotonic() + 10.0)
    assert reply is not None and reply.status == "spawned", reply
    assert proc.wait(timeout=10.0) == 0
    assert not site_canary.exists()
"""

    # 2a. Installed wheel inside a fresh venv site-packages
    wheel_venv = tmp_path / "wheel_venv"
    venv.EnvBuilder(with_pip=False, symlinks=True).create(wheel_venv)
    wheel_py = wheel_venv / "bin" / "python"
    site_pkgs = next((wheel_venv / "lib").glob("python*/site-packages"))
    with zipfile.ZipFile(wheel_path) as zf:
        zf.extractall(site_pkgs)
    marker_wheel = work / "wheel_ok"
    r_wheel = subprocess.run(
        [
            str(wheel_py),
            "-c",
            driver,
            str(exec_dir),
            str(work),
            str(marker_wheel),
            str(site_pkgs.resolve()),
            str(decoy_root),
            str(decoy_userbase),
            str(site_pkgs),
        ],
        env={"PATH": v03_env.env["PATH"]},
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert r_wheel.returncode == 0, r_wheel.stderr
    assert marker_wheel.read_text(encoding="utf-8") == "ok"

    # 2b. Installed wheel in custom --prefix target loaded via caller PYTHONPATH (_EXEC_BOOTSTRAP).
    prefix_venv = tmp_path / "prefix_venv"
    venv.EnvBuilder(with_pip=False, symlinks=True).create(prefix_venv)
    prefix_py = prefix_venv / "bin" / "python"
    custom_target = tmp_path / "custom_target"
    custom_target.mkdir(mode=0o700)
    with zipfile.ZipFile(wheel_path) as zf:
        zf.extractall(custom_target)
    marker_prefix = work / "prefix_ok"
    r_prefix = subprocess.run(
        [
            str(prefix_py),
            "-c",
            driver,
            str(exec_dir),
            str(work),
            str(marker_prefix),
            str(custom_target.resolve()),
            str(decoy_root),
            str(decoy_userbase),
            "",
        ],
        env={"PATH": v03_env.env["PATH"], "PYTHONPATH": str(custom_target)},
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert r_prefix.returncode == 0, r_prefix.stderr
    assert marker_prefix.read_text(encoding="utf-8") == "ok"


def test_aba_cwd_swap_during_policy_evaluation_cannot_steal_grant(
    v03_env: HermeticEnv,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """An A -> granted B -> A swap during environment scrubbing keeps A's secret scrubbed."""
    from sheba import cli as sheba_cli
    from sheba import mux as sheba_mux

    # Create and grant B AT THE EXACT TARGET PATH so pathname lookup at the swap point
    # positively matches B's grant (common_dir_realpath + dev + ino)!
    target_path = init_git_repo(tmp_path / "aba_target")
    granted_hold = tmp_path / "aba_granted_hold"
    ungranted_hold = tmp_path / "aba_ungranted_hold"
    dump_file = tmp_path / "aba_env.json"

    exec_dir = safeio.resolve_runtime_subdir(v03_env.env, "exec")
    short_dir = Path(tempfile.mkdtemp(prefix="aba40_", dir="/tmp"))
    rex_sock_path = short_dir / "rex.sock"
    rex_sock = _bind_private_unix_socket(rex_sock_path, 0o600)
    try:
        state_file = tmp_path / "aba_rex_state.json"
        log_file = tmp_path / "aba_rex.log"
        fake_rex = _make_fake_rex_cli(tmp_path, state_file, log_file)
        state_file.write_text(
            json.dumps(
                {
                    "socket_path": str(rex_sock_path),
                    "instance_id": "inst-aba-1",
                    "replaced_instance_id": "inst-aba-2",
                    "sessions": [{"session_id": "session:1", "label": "work"}],
                    "blocks": [
                        {
                            "block_id": "block:init",
                            "session_id": "session:1",
                            "label": "sh",
                            "window_id": "window:1",
                        }
                    ],
                    "windows": [{"window_id": "window:1", "focused_block_id": "block:init"}],
                    "exec_dir": str(exec_dir),
                    # Fake Rex must not report success while the Python target is still running.
                    "wait_for_completion": True,
                    "wait_rc": 0,
                    "wait_stdout": json.dumps({"exit_code": 0}),
                }
            ),
            encoding="utf-8",
        )
        v03_env.write_host_toml(
            _CONFIG_V1
            + f'[mux.rex]\nbinary = "{fake_rex}"\nsocket = "{rex_sock_path}"\n'
            + '[providers.demo]\nprotocol = "openai-compatible"\n'
            + 'base_url = "https://api.invalid/v1"\n'
            + 'auth_kind = "api-key"\n'
            + 'visibility = "granted-projects"\nenv_var = "DEMO_SECRET"\n'
        )
        g = run_sheba_subprocess(
            ["grant", "--cwd", str(target_path), "--scope", "provider:demo"],
            env=v03_env.env,
            cwd=target_path,
        )
        assert g.returncode == 0, g.stderr

        # Move granted B aside and place ungranted A at `target_path`.
        target_path.rename(granted_hold)
        init_git_repo(target_path)

        for k, v in v03_env.env.items():
            monkeypatch.setenv(k, v)
        monkeypatch.setenv("DEMO_SECRET", "must-be-scrubbed-on-ungranted-A")

        real_scrub = policy.compute_unauthorized_env_names_for_cwd
        real_create = sheba_mux.create_mux_adapter
        positive_control_checked = False
        fd_open_during_launch = False
        orig_cwd_stat = os.stat(target_path)

        def _aba_swap_to_b(cwd, loaded_config, *, worktree_state=None):
            nonlocal positive_control_checked
            # Swap after cwd authorization, just before computing the scrub set.
            target_path.rename(ungranted_hold)
            granted_hold.rename(target_path)
            # Positive control: a pathname-based scrub at this point would keep DEMO_SECRET.
            assert real_scrub(target_path, loaded_config) == frozenset()
            positive_control_checked = True
            return real_scrub(cwd, loaded_config, worktree_state=worktree_state)

        def _aba_swap_back_to_a(*args: object, **kwargs: object):
            # Step 2 of ABA: restore ungranted A at `target_path` before adapter / `_exec` runs.
            if ungranted_hold.exists():
                target_path.rename(granted_hold)
                ungranted_hold.rename(target_path)
            return real_create(*args, **kwargs)

        real_handshake = exec_helper.ExecSession.handshake

        def _check_fd_inside_handshake(self, envelope, *, deadline, cwd_fd=None):
            nonlocal fd_open_during_launch
            # Verify DURING handshake that parent passes the still-open pinned fd for original A!
            if cwd_fd is not None:
                st = os.fstat(cwd_fd)
                if (st.st_dev, st.st_ino) == (orig_cwd_stat.st_dev, orig_cwd_stat.st_ino):
                    fd_open_during_launch = True
            return real_handshake(self, envelope, deadline=deadline, cwd_fd=cwd_fd)

        monkeypatch.setattr(policy, "compute_unauthorized_env_names_for_cwd", _aba_swap_to_b)
        monkeypatch.setattr(sheba_mux, "create_mux_adapter", _aba_swap_back_to_a)
        monkeypatch.setattr(exec_helper.ExecSession, "handshake", _check_fd_inside_handshake)

        rc = sheba_cli.main(
            [
                "mux",
                "run",
                "--backend",
                "rex",
                "--cwd",
                str(target_path),
                "--wait",
                "--json",
                "--",
                sys.executable,
                "-c",
                (
                    f"import json, os; open({str(dump_file)!r}, 'w')"
                    ".write(json.dumps({'has_secret': 'DEMO_SECRET' in os.environ}))"
                ),
            ]
        )
        captured = capsys.readouterr()
        assert rc == 0, (captured.out, captured.err)
        assert positive_control_checked is True
        assert fd_open_during_launch is True
        assert json.loads(dump_file.read_text(encoding="utf-8"))["has_secret"] is False
    finally:
        rex_sock.close()
        rex_sock_path.unlink(missing_ok=True)
        shutil.rmtree(short_dir, ignore_errors=True)


def test_exec_scm_rights_pin_survives_parent_startup_timeout_and_close(
    v03_env: HermeticEnv, tmp_path: Path
) -> None:
    """Finding 1 (timeout): SCM_RIGHTS keeps original inode pinned even after parent times out."""
    exec_dir = safeio.resolve_runtime_subdir(v03_env.env, "exec")
    work = tmp_path / "timeout_pin_work"
    work.mkdir()
    orig_stat = os.stat(work)
    release_file = tmp_path / "helper_release"
    received_file = tmp_path / "helper_received.json"
    ran_marker = tmp_path / "target_must_not_run"

    # Delayed `_exec` helper: connects, sends valid ExecHello, pauses BEFORE calling
    # `_enter_pinned_cwd` so parent times out and closes its `cwd_fd` first!
    def delayed_exec_wrapper(argv: Sequence[str]) -> list[str]:
        idx = list(argv).index("--endpoint")
        sub = list(argv[idx:])
        src_dir = _HELPER_IMPORT_ROOT
        code = (
            f"import json, os, sys, time\nsys.path.insert(0, {src_dir!r})\n"
            "from pathlib import Path\n"
            "from sheba.mux import exec_helper\n"
            "real_enter = exec_helper._enter_pinned_cwd\n"
            "def _delayed_enter(cwd, dev, ino, *, pinned_fd):\n"
            "    deadline = time.monotonic() + 10.0\n"
            f"    while not Path({str(release_file)!r}).exists() and time.monotonic() < deadline:\n"
            "        time.sleep(0.02)\n"
            "    st = os.fstat(pinned_fd)\n"
            "    res = real_enter(cwd, dev, ino, pinned_fd=pinned_fd)\n"
            f"    Path({str(received_file)!r}).write_text(json.dumps({{\n"
            "        'had_fd': True,\n"
            "        'fd_dev': st.st_dev,\n"
            "        'fd_ino': st.st_ino,\n"
            "        'ok': res[0],\n"
            "        'reason': res[2],\n"
            "    }), encoding='utf-8')\n"
            "    return res\n"
            "exec_helper._enter_pinned_cwd = _delayed_enter\n"
            "raise SystemExit(exec_helper.exec_entrypoint(sys.argv[1:]))\n"
        )
        return [sys.executable, "-B", "-I", "-c", code, *sub]

    proc = None
    with (
        safeio.open_pinned_directory(work) as (pinned, cwd_fd),
        exec_helper.ExecSession(exec_dir, launcher_wrapper=delayed_exec_wrapper) as sess,
    ):
        env_msg = exec_helper.ExecEnvelope(
            schema_version=1,
            invocation_id=sess.invocation_id,
            cwd=pinned.path,
            cwd_dev=pinned.dev,
            cwd_ino=pinned.ino,
            argv=(sys.executable, "-c", f"open({str(ran_marker)!r}, 'w').write('bad')"),
            env={"PATH": v03_env.env["PATH"]},
            scrub_env_names=(),
            mode="detached_supervised",
        )
        proc = subprocess.Popen(sess.launcher_argv, env={"PATH": v03_env.env["PATH"]})
        # Short deadline: ExecHello + ExecEnvelope(+SCM_RIGHTS) succeed, then reply times out.
        reply, _ = sess.handshake(env_msg, deadline=time.monotonic() + 0.35, cwd_fd=cwd_fd)
        assert reply is None

    # Parent's `cwd_fd` is now CLOSED. Remove original `work` and recreate a new dir at `work`!
    work.rmdir()
    work.mkdir()
    release_file.write_text("go\n", encoding="utf-8")
    assert proc is not None
    assert proc.wait(timeout=10.0) == 5

    # Helper STILL held the kernel-transferred original inode via SCM_RIGHTS and rejected the swap!
    observed = json.loads(received_file.read_text(encoding="utf-8"))
    assert observed == {
        "had_fd": True,
        "fd_dev": orig_stat.st_dev,
        "fd_ino": orig_stat.st_ino,
        "ok": False,
        "reason": "cwd_identity_mismatch",
    }
    assert not ran_marker.exists()


@pytest.mark.parametrize("fd_count", (0, 2))
def test_exec_rejects_envelope_without_single_scm_rights_cwd_fd(
    v03_env: HermeticEnv, tmp_path: Path, fd_count: int
) -> None:
    """Finding 1: `_exec` rejects envelopes carrying 0 or >1 SCM_RIGHTS descriptors (exit 6)."""
    import array

    exec_dir = safeio.resolve_runtime_subdir(v03_env.env, "exec")
    work = tmp_path / f"no_fd_work_{fd_count}"
    work.mkdir()
    cwd_path, cwd_dev, cwd_ino = safeio.pin_authorized_directory(work)
    ran_marker = tmp_path / f"must_not_run_{fd_count}"

    sock_path, disp_dir = safeio.allocate_short_unix_socket_path(exec_dir)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        listener.bind(str(sock_path))
        os.chmod(sock_path, 0o600)
        listener.listen(1)
        inv_id = "e" * 32
        launcher, _, _ = exec_helper.resolve_exec_launcher(str(sock_path), inv_id)
        proc = subprocess.Popen(launcher, env={"PATH": v03_env.env["PATH"]})
        listener.settimeout(10.0)
        conn, _ = listener.accept()
        with conn:
            hello_raw = exec_helper._recv_line(conn, deadline=time.monotonic() + 10.0)
            assert hello_raw is not None
            env_msg = exec_helper.ExecEnvelope(
                schema_version=1,
                invocation_id=inv_id,
                cwd=cwd_path,
                cwd_dev=cwd_dev,
                cwd_ino=cwd_ino,
                argv=(sys.executable, "-c", f"open({str(ran_marker)!r}, 'w').write('bad')"),
                env={"PATH": v03_env.env["PATH"]},
                scrub_env_names=(),
                mode="detached_supervised",
            )
            raw = (
                json.dumps(env_msg.to_dict(), separators=(",", ":"), ensure_ascii=True) + "\n"
            ).encode("utf-8")
            if fd_count == 0:
                conn.sendall(raw)
            else:
                with (
                    safeio.open_pinned_directory(work) as (_p1, fd1),
                    safeio.open_pinned_directory(work) as (_p2, fd2),
                ):
                    anc = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd1, fd2]))]
                    sent = conn.sendmsg([raw[:1]], anc)
                    if sent < len(raw):
                        conn.sendall(raw[sent:])
            # Helper must close without sending "spawned".
            assert conn.recv(4096) == b""
        assert proc.wait(timeout=10.0) == 6
        assert not ran_marker.exists()
    finally:
        listener.close()
        sock_path.unlink(missing_ok=True)
        if disp_dir is not None:
            disp_dir.rmdir()


def test_rex_and_tmux_early_return_cleanup_removes_owned_record_preserves_unsafe(
    v03_env: HermeticEnv, tmp_path: Path
) -> None:
    """Finding 5: Early-return server mismatch in Rex._cleanup and Tmux._wait_for_completion."""
    from sheba.mux.rex import RexAdapter, _CompletionFile, _RexClient
    from sheba.mux.tmux import TmuxAdapter

    work = init_git_repo(tmp_path / "early_cleanup_work")
    exec_dir = safeio.resolve_runtime_subdir(v03_env.env, "exec")

    def _write_record(inv_id: str, mode: int) -> Path:
        p = exec_dir / f"exec_{inv_id}.status.json"
        p.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "invocation_id": inv_id,
                    "outcome": "exited",
                    "exit_code": 0,
                    "signal": None,
                }
            )
            + "\n",
            encoding="utf-8",
        )
        os.chmod(p, mode)
        return p

    # 1. RexAdapter._cleanup when the authenticated server instance was replaced.
    class _ReplacedRexClient(_RexClient):
        def server_status(self, *, deadline: float | None = None) -> tuple[str, dict[str, object]]:
            return "inst-replacement", {}

        def inspect_block(self, _pane: mux_base.PaneId, **_kwargs: Any) -> None:
            raise AssertionError("must not inspect replacement server")

        def close_owned_block(self, _pane: mux_base.PaneId, **_kwargs: Any) -> None:
            raise AssertionError("must not close a block on the replacement server")

    rex_adapter = RexAdapter(env=v03_env.env, caller_cwd=work)
    pane = mux_base.PaneId(types.MuxBackendId.REX, "inst-orig", "session:1", "block:1", "window:1")
    valid = exec_helper.ExecSession(exec_dir)
    unsafe = exec_helper.ExecSession(exec_dir)
    valid_rec = _write_record(valid.invocation_id, 0o600)
    unsafe_rec = _write_record(unsafe.invocation_id, 0o644)
    for session, path in [(valid, valid_rec), (unsafe, unsafe_rec)]:
        info = path.stat()
        session._receipt = exec_helper._PUBLICATION_RECEIPT.pack(info.st_dev, info.st_ino)
    dir_fd = safeio.open_runtime_dir_fd(exec_dir)
    try:
        client = _ReplacedRexClient("", "", (0, 0), 1, {}, str(work))
        failure = rex_adapter._cleanup(client, pane, _CompletionFile(dir_fd, valid))
        assert failure is mux_base.MuxCleanupFailure.SERVER_REPLACED
        assert not valid_rec.exists()

        rex_adapter._cleanup(client, pane, _CompletionFile(dir_fd, unsafe))
        assert unsafe_rec.exists()
    finally:
        os.close(dir_fd)
        unsafe_rec.unlink(missing_ok=True)

    # 2. TmuxAdapter when server PID changes before authorizing completion.
    short_dir = Path(tempfile.mkdtemp(prefix="tmxe_", dir="/tmp"))
    sock_path = short_dir / "tmux.sock"
    srv_sock = _bind_private_unix_socket(sock_path, 0o600)
    try:
        state_file = tmp_path / "tmxe_state.json"
        fake_tmux = _write_exec_script(
            tmp_path / "fake_tmux_early",
            f"""
import json, os, subprocess, sys
from pathlib import Path

STATE = Path({str(state_file)!r})
args = sys.argv[1:]
i = 0
while i + 1 < len(args) and args[i] in ("-S", "-L"):
    i += 2
rest = args[i:]
st = json.loads(STATE.read_text(encoding="utf-8"))
if rest[:1] == ["display-message"]:
    fmt = rest[-1]
    pid = st["server_pid"]
    if "#{{version}}" in fmt:
        print(f"{{pid}}\\t3.5a\\t{sock_path}")
    else:
        print(f"{{pid}}\\t{sock_path}")
    raise SystemExit(0)
if rest[:1] == ["list-sessions"]:
    print(f"{{st['server_pid']}}\\t3.5a\\t{sock_path}\\t$0\\twork\\t1")
    raise SystemExit(0)
st["socket_path"] = {str(sock_path)!r}
{_FAKE_TMUX_CREATION_GUARD}
if rest and rest[0] == "split-window":
    sep = rest.index("--")
    cmd = rest[sep + 1:]
    idx = cmd.index("--endpoint")
    ep, inv = cmd[idx + 1], cmd[idx + 3]
    rec_path = Path(st["exec_dir"]) / f"exec_{{inv}}.status.json"
    rec_path.write_text(json.dumps({{
        "schema_version": 1, "invocation_id": inv,
        "outcome": "exited", "exit_code": 0, "signal": None,
    }}) + "\\n", encoding="utf-8")
    os.chmod(rec_path, st["record_mode"])
    src_dir = {_HELPER_IMPORT_ROOT!r}
    code = (
        "import json, os, socket, sys\\n"
        "sys.path.insert(0, " + repr(src_dir) + ")\\n"
        "from sheba.mux import exec_helper\\n"
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\\n"
        "s.connect(sys.argv[1])\\n"
        "hello = {{'schema_version': 1, 'invocation_id': sys.argv[2], "
        "'executable': os.path.abspath(sys.executable), "
        "'package_root': exec_helper._expected_package_root()}}\\n"
        "s.sendall((json.dumps(hello) + '\\\\n').encode())\\n"
        "with s.makefile('rb') as stream:\\n"
        "    assert stream.readline().endswith(b'\\\\n')\\n"
        "reply = {{'schema_version': 1, 'invocation_id': sys.argv[2], "
        "'status': 'spawned', 'child_pid': os.getpid()}}\\n"
        "s.sendall((json.dumps(reply) + '\\\\n').encode())\\n"
        "assert s.recv(1) == exec_helper._PUBLICATION_ACK\\n"
        "info = os.stat(sys.argv[3])\\n"
        "s.sendall(exec_helper._PUBLICATION_RECEIPT.pack(info.st_dev, info.st_ino))\\n"
        "s.close()\\n"
    )
    # Replace server PID before startup acknowledgement.
    st["server_pid"] = 9999
    STATE.write_text(json.dumps(st), encoding="utf-8")
    subprocess.Popen(
        [sys.executable, "-B", "-I", "-c", code, ep, inv, rec_path],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    print("$0\\t@0\\t%9")
    raise SystemExit(0)
raise SystemExit(0)
""",
        )
        for rec_mode, expect_removed in ((0o600, True), (0o644, False)):
            for p in exec_dir.glob("exec_*.status.json"):
                p.unlink(missing_ok=True)
            state_file.write_text(
                json.dumps(
                    {"server_pid": 7777, "exec_dir": str(exec_dir), "record_mode": rec_mode}
                ),
                encoding="utf-8",
            )
            tmux_adapter = TmuxAdapter(
                config=types.TmuxBackendConfig(binary=str(fake_tmux), socket=str(sock_path)),
                env=v03_env.env,
                caller_cwd=work,
            )
            _, outcome = tmux_adapter.run_visible(["/bin/true"], work, wait=True)
            assert (
                outcome is not None and outcome.status is types.VisibleRunStatus.SERVER_DISCONNECTED
            )
            remaining = list(exec_dir.glob("exec_*.status.json"))
            assert (len(remaining) == 0) is expect_removed
            for p in remaining:
                p.unlink(missing_ok=True)
    finally:
        srv_sock.close()
        sock_path.unlink(missing_ok=True)
        shutil.rmtree(short_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# T019 (L0 ReviewBridge v1 wire protocol and selector decisions)
# ---------------------------------------------------------------------------

_REVIEW_SESSION_ID = "rev_" + "01" * 12
_REVIEW_SHA40 = "Ab" * 20
_REVIEW_SHA64 = "0f" * 32
_REVIEW_PATH = "src/a.py"


def _review_annotation_wire(**overrides: object) -> dict[str, Any]:
    return {
        "id": "a1",
        "path": _REVIEW_PATH,
        "start_line": 4,
        "end_line": 6,
        "side": "new",
        "severity": "warning",
        "title": "Check the range",
        "body": "Check the boundary.",
        "suggestion": None,
        **overrides,
    }


def _review_request_wire() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "session_id": _REVIEW_SESSION_ID,
        "repo_root": "/code/repo",
        "worktree_path": "/code/worktree",
        "diff": {
            "mode": "range",
            "base_ref": _REVIEW_SHA40,
            "head_ref": _REVIEW_SHA64,
            "paths": [_REVIEW_PATH],
        },
        "focus": {"path": _REVIEW_PATH, "line": 4, "col": 2},
        "annotations": [_review_annotation_wire()],
        "result_path": f"/runtime/reviews/{_REVIEW_SESSION_ID}.result.json",
    }


def _review_result_wire(**overrides: object) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "session_id": _REVIEW_SESSION_ID,
        "status": "submitted",
        "reason": None,
        "summary": "Review complete.",
        "comments": [
            {
                "path": _REVIEW_PATH,
                "start_line": 4,
                "end_line": 6,
                "side": "old",
                "body": "Check the boundary.",
                "action": "request_change",
            }
        ],
        **overrides,
    }


def _review_wire(kind: str) -> Any:
    if kind == "request":
        return _review_request_wire()
    if kind == "result":
        return _review_result_wire()
    return [_review_annotation_wire()]


def _parse_review_wire(kind: str, payload: object) -> Any:
    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    if kind == "request":
        return review_protocol.parse_review_request_json(raw)
    if kind == "result":
        return review_protocol.parse_review_result_json(raw, expected_session_id=_REVIEW_SESSION_ID)
    return review_protocol.parse_annotations_json(raw)


def _assert_invalid_review_wire(kind: str, payload: object) -> types.ShebaError:
    error = types.StateIOError if kind == "result" else types.InvalidInputError
    with pytest.raises(error) as caught:
        _parse_review_wire(kind, payload)
    assert caught.value.exit_code == (6 if kind == "result" else 2)
    if kind == "result":
        assert caught.value.code == "invalid_review_result"
    elif kind == "annotations":
        assert caught.value.code == "invalid_review_annotations"
    return caught.value


def test_review_request_round_trip() -> None:
    payload = _review_request_wire()
    request = _parse_review_wire("request", payload)
    assert isinstance(request, review_protocol.ReviewRequest)
    assert request.schema_version == 1
    assert request.session_id == _REVIEW_SESSION_ID
    assert request.diff == review_protocol.ReviewDiffSpec(
        types.ReviewDiffMode.RANGE, _REVIEW_SHA40, _REVIEW_SHA64, (_REVIEW_PATH,)
    )
    assert request.diff.mode is types.ReviewDiffMode.RANGE
    assert request.focus == review_protocol.ReviewFocus(_REVIEW_PATH, line=4, col=2)
    assert request.annotations == (
        review_protocol.ReviewAnnotation(
            id="a1",
            path=_REVIEW_PATH,
            start_line=4,
            end_line=6,
            side=types.ReviewSide.NEW,
            severity=types.ReviewSeverity.WARNING,
            title="Check the range",
            body="Check the boundary.",
            suggestion=None,
        ),
    )
    assert request.annotations[0].side is types.ReviewSide.NEW
    assert request.annotations[0].severity is types.ReviewSeverity.WARNING
    raw = review_protocol.serialize_review_request(request)
    assert isinstance(raw, bytes) and raw.endswith(b"\n")
    assert json.loads(raw) == payload
    assert review_protocol.serialize_review_request(_parse_review_wire("request", raw)) == raw


def test_review_result_round_trip() -> None:
    payload = _review_result_wire()
    result = _parse_review_wire("result", payload)
    assert isinstance(result, review_protocol.ReviewResult)
    assert result.status is types.ReviewResultStatus.SUBMITTED
    assert result.comments == (
        review_protocol.ReviewComment(
            _REVIEW_PATH,
            4,
            6,
            types.ReviewSide.OLD,
            "Check the boundary.",
            types.ReviewCommentAction.REQUEST_CHANGE,
        ),
    )
    assert result.comments[0].side is types.ReviewSide.OLD
    assert result.comments[0].action is types.ReviewCommentAction.REQUEST_CHANGE
    raw = review_protocol.serialize_review_result(result)
    assert isinstance(raw, bytes) and raw.endswith(b"\n")
    assert json.loads(raw) == payload
    assert review_protocol.serialize_review_result(_parse_review_wire("result", raw)) == raw


def test_review_wire_entities_are_frozen() -> None:
    request = _parse_review_wire("request", _review_request_wire())
    result = _parse_review_wire("result", _review_result_wire())
    for entity, field in (
        (request, "schema_version"),
        (request.diff, "mode"),
        (request.focus, "line"),
        (request.annotations[0], "id"),
        (result, "status"),
        (result.comments[0], "body"),
    ):
        with pytest.raises(FrozenInstanceError):
            setattr(entity, field, None)


def test_review_closed_without_result() -> None:
    result = review_protocol.make_closed_without_result(_REVIEW_SESSION_ID)
    assert result == review_protocol.ReviewResult(
        1, _REVIEW_SESSION_ID, types.ReviewResultStatus.CANCELLED, "closed_without_result", None, ()
    )
    assert _parse_review_wire("result", review_protocol.serialize_review_result(result)) == result


@pytest.mark.parametrize(
    ("kind", "location"),
    [
        ("request", ()),
        ("request", ("diff",)),
        ("request", ("focus",)),
        ("request", ("annotations", 0)),
        ("annotations", (0,)),
        ("result", ()),
        ("result", ("comments", 0)),
    ],
)
def test_review_wire_objects_require_exact_keys(kind: str, location: tuple[str | int, ...]) -> None:
    payload = _review_wire(kind)
    node = payload
    for key in location:
        node = node[key]
    for key in tuple(node):
        value = node.pop(key)
        _assert_invalid_review_wire(kind, payload)
        node[key] = value
    node["unexpected"] = None
    _assert_invalid_review_wire(kind, payload)


@pytest.mark.parametrize("kind", ["request", "result", "annotations"])
@pytest.mark.parametrize(
    ("needle", "replacement"),
    [
        pytest.param(b'"Check the boundary."', b'"\xff"', id="invalid-utf8"),
        pytest.param(b'"body":', b'"body": "First value", "body":', id="duplicate-key"),
        pytest.param(b'"Check the boundary."', b"NaN", id="nan"),
        pytest.param(b'"Check the boundary."', b"Infinity", id="infinity"),
        pytest.param(b'"Check the boundary."', b"-Infinity", id="negative-infinity"),
        pytest.param(b'"Check the boundary."', b"1e10000", id="overflow-to-infinity"),
        pytest.param(b'"Check the boundary."', b"[" * 2000 + b"]" * 2000, id="deeply-nested"),
    ],
)
def test_review_wire_requires_strict_json(kind: str, needle: bytes, replacement: bytes) -> None:
    raw = json.dumps(_review_wire(kind)).encode()
    assert needle in raw
    _assert_invalid_review_wire(kind, raw.replace(needle, replacement, 1))


@pytest.mark.parametrize("kind", ["request", "result", "annotations"])
def test_review_wire_byte_limit(kind: str) -> None:
    raw = json.dumps(_review_wire(kind)).encode()
    raw = raw.ljust(safeio.MAX_DATA_FILE_BYTES, b" ")
    assert _parse_review_wire(kind, raw)
    _assert_invalid_review_wire(kind, raw + b" ")


@pytest.mark.parametrize("value", [True, False, 1.0])
@pytest.mark.parametrize(
    ("kind", "location"),
    [
        ("request", ("schema_version",)),
        ("request", ("focus", "line")),
        ("request", ("focus", "col")),
        ("request", ("annotations", 0, "start_line")),
        ("request", ("annotations", 0, "end_line")),
        ("annotations", (0, "start_line")),
        ("annotations", (0, "end_line")),
        ("result", ("schema_version",)),
        ("result", ("comments", 0, "start_line")),
        ("result", ("comments", 0, "end_line")),
    ],
)
def test_review_wire_integers_are_exact(
    kind: str, location: tuple[str | int, ...], value: object
) -> None:
    payload = _review_wire(kind)
    node = payload
    for key in location[:-1]:
        node = node[key]
    node[location[-1]] = value
    _assert_invalid_review_wire(kind, payload)


@pytest.mark.parametrize(
    ("kind", "location"),
    [
        ("request", ("diff", "mode")),
        ("annotations", (0, "side")),
        ("annotations", (0, "severity")),
        ("result", ("status",)),
        ("result", ("comments", 0, "side")),
        ("result", ("comments", 0, "action")),
    ],
)
def test_review_wire_enums_are_closed(kind: str, location: tuple[str | int, ...]) -> None:
    payload = _review_wire(kind)
    node = payload
    for key in location[:-1]:
        node = node[key]
    node[location[-1]] = "unknown_value"
    _assert_invalid_review_wire(kind, payload)


@pytest.mark.parametrize("kind", ["request", "result"])
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema_version", 2),
        ("session_id", "bad_session"),
        ("session_id", _REVIEW_SESSION_ID + "\n"),
        ("session_id", 1),
    ],
)
def test_review_wire_version_and_session(kind: str, field: str, value: object) -> None:
    payload = _review_wire(kind)
    payload[field] = value
    _assert_invalid_review_wire(kind, payload)


def test_review_result_session_must_match_request() -> None:
    _assert_invalid_review_wire("result", _review_result_wire(session_id="rev_" + "ab" * 12))


@pytest.mark.parametrize("reason", [None, "", "Editor closed"])
def test_review_result_cancelled_accepts_empty_reason(reason: str | None) -> None:
    result = _parse_review_wire(
        "result", _review_result_wire(status="cancelled", reason=reason, summary="")
    )
    assert result.status is types.ReviewResultStatus.CANCELLED
    assert result.reason == reason
    assert result.summary == ""


@pytest.mark.parametrize(
    ("status", "reason"), [("submitted", ""), ("submitted", "msg"), ("cancelled", 42)]
)
def test_review_result_rejects_invalid_reason(status: str, reason: object) -> None:
    _assert_invalid_review_wire("result", _review_result_wire(status=status, reason=reason))


@pytest.mark.parametrize(
    ("mode", "base", "head", "paths"),
    [
        ("working_tree", "A", None, []),
        ("working_tree", None, None, ["a.py"]),
        ("paths", None, None, []),
        ("paths", None, "B", ["a.py"]),
        ("range", None, "B", []),
        ("range", "A", "", []),
        ("range", "A", "-B", []),
        ("range", _SECRET_LABEL, "B", []),
        ("range", "A", "B", None),
        ("range", "A", "B", ["a.py", "./a.py"]),
    ],
)
def test_review_wire_diff_invariants(
    mode: str, base: str | None, head: str | None, paths: object
) -> None:
    payload = _review_request_wire()
    payload["diff"] = {"mode": mode, "base_ref": base, "head_ref": head, "paths": paths}
    _assert_invalid_review_wire("request", payload)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("src/a.py", "src/a.py"),
        ("./src//./a.py/", "src/a.py"),
        ("./docs/中文 'note'|.md", "docs/中文 'note'|.md"),
        ("a..b", "a..b"),
    ],
)
def test_review_relpath_normalization(raw: str, expected: str) -> None:
    assert review_protocol.normalize_review_relpath(raw) == expected


@pytest.mark.parametrize("for_result", [False, True])
@pytest.mark.parametrize(
    "path",
    [
        "",
        ".",
        "./",
        "..",
        "src/../a.py",
        "/src/a.py",
        "src/\0a.py",
        "src/\na.py",
        "src/\x7fa.py",
        "src/\x85a.py",
        "src/AUTH.JSON",
        "sessions/a.py",
        f"src/prefix-{_SECRET_LABEL}/a.py",
        "src/" + "a" * 40 + "/a.py",
    ],
)
def test_review_relpath_rejects_unsafe_paths(path: str, for_result: bool) -> None:
    error = types.StateIOError if for_result else types.InvalidInputError
    with pytest.raises(error) as caught:
        review_protocol.normalize_review_relpath(path, for_result=for_result)
    assert caught.value.exit_code == (6 if for_result else 2)
    assert caught.value.code == ("invalid_review_result" if for_result else "invalid_review_path")
    assert _SECRET_LABEL not in str(caught.value)


@pytest.mark.parametrize("field", ["repo_root", "worktree_path", "result_path"])
@pytest.mark.parametrize(
    "path",
    [
        "relative/path",
        "//code/repo",
        "/code//repo",
        "/code/./repo",
        "/code/../repo",
        "/code/repo/",
        "/code/\0repo",
        "/code/auth.json",
        "/code/sessions/worktree",
        f"/runtime/{_SECRET_LABEL}/reviews",
        "/runtime/" + "a" * 64 + "/reviews",
    ],
)
def test_review_request_absolute_paths_are_canonical_and_screened(field: str, path: str) -> None:
    payload = _review_request_wire()
    payload[field] = path
    error = _assert_invalid_review_wire("request", payload)
    assert _SECRET_LABEL not in str(error)


@pytest.mark.parametrize("field", ["diff", "focus", "annotation"])
def test_review_request_screens_nested_path_components(field: str) -> None:
    payload = _review_request_wire()
    path = f"src/prefix-{_SECRET_LABEL}/file.py"
    if field == "diff":
        payload["diff"]["paths"] = [path]
    elif field == "focus":
        payload["focus"]["path"] = path
    else:
        payload["annotations"][0]["path"] = path
    assert _SECRET_LABEL not in str(_assert_invalid_review_wire("request", payload))


@pytest.mark.parametrize(
    "path", ["../escape.py", "/src/a.py", "auth.json", "sessions/a.py", _SECRET_LABEL]
)
def test_review_result_rejects_unsafe_comment_paths(path: str) -> None:
    payload = _review_result_wire()
    payload["comments"][0]["path"] = path
    assert _SECRET_LABEL not in str(_assert_invalid_review_wire("result", payload))


@pytest.mark.parametrize("path", ["../escape.py", "auth.json", "sessions/a.py", _SECRET_LABEL])
def test_review_annotations_map_unsafe_paths_to_input_error(path: str) -> None:
    _assert_invalid_review_wire("annotations", [_review_annotation_wire(path=path)])


_HEX40_CREDENTIAL = "0123456789abcdef0123456789abcdef01234567"


@pytest.mark.parametrize("field", ["id", "title", "body", "suggestion"])
@pytest.mark.parametrize(
    ("secret", "wrapper"),
    [
        (_SECRET_LABEL, "{s}"),
        (_HEX40_CREDENTIAL, "{s}"),
        (_HEX40_CREDENTIAL, "**{s}**"),
        (_HEX40_CREDENTIAL, "*{s}*"),
        (_HEX40_CREDENTIAL, "_{s}_"),
        (_HEX40_CREDENTIAL, "~~{s}~~"),
        (_SECRET_LABEL, "**{s}**"),
        (_SECRET_LABEL, "_{s}_"),
    ],
)
def test_review_annotations_screen_all_text_fields(field: str, secret: str, wrapper: str) -> None:
    formatted = wrapper.format(s=secret)
    value = f"label-{formatted}" if field == "id" else f"Credential marker {formatted} in prose."
    error = _assert_invalid_review_wire("annotations", [_review_annotation_wire(**{field: value})])
    assert secret not in str(error)


@pytest.mark.parametrize("field", ["reason", "summary", "comment_body"])
@pytest.mark.parametrize(
    ("secret", "wrapper"),
    [
        (_SECRET_LABEL, "{s}"),
        (_HEX40_CREDENTIAL, "{s}"),
        (_HEX40_CREDENTIAL, "**{s}**"),
        (_HEX40_CREDENTIAL, "*{s}*"),
        (_HEX40_CREDENTIAL, "_{s}_"),
        (_HEX40_CREDENTIAL, "~~{s}~~"),
        (_SECRET_LABEL, "**{s}**"),
        (_SECRET_LABEL, "_{s}_"),
    ],
)
def test_review_result_screens_all_text_fields(field: str, secret: str, wrapper: str) -> None:
    formatted = wrapper.format(s=secret)
    payload = _review_result_wire(status="cancelled")
    if field == "comment_body":
        payload["comments"][0]["body"] = f"Credential marker {formatted} in prose."
    else:
        payload[field] = f"Credential marker {formatted} in prose."
    error = _assert_invalid_review_wire("result", payload)
    assert secret not in str(error)


def test_review_protocol_rejects_unpaired_unicode_surrogates() -> None:
    bad_summary = (
        json.dumps(_review_result_wire(summary="ok")).replace('"ok"', '"\\ud800"').encode()
    )
    with pytest.raises(types.StateIOError) as caught_res:
        review_protocol.parse_review_result_json(
            bad_summary, expected_session_id=_REVIEW_SESSION_ID
        )
    assert caught_res.value.exit_code == 6
    assert caught_res.value.code == "invalid_review_result"

    bad_note = (
        json.dumps([_review_annotation_wire(body="ok")]).replace('"ok"', '"\\udc00"').encode()
    )
    with pytest.raises(types.InvalidInputError) as caught_note:
        review_protocol.parse_annotations_json(bad_note)
    assert caught_note.value.exit_code == 2
    assert caught_note.value.code == "invalid_review_annotations"

    bad_req = (
        json.dumps(_review_request_wire()).replace('"Check the boundary."', '"\\ud83d"').encode()
    )
    with pytest.raises(types.InvalidInputError) as caught_req:
        review_protocol.parse_review_request_json(bad_req)
    assert caught_req.value.exit_code == 2
    assert caught_req.value.code == "invalid_review_request"


@pytest.mark.parametrize(
    "bad_result_path",
    [
        "/tmp/unrelated.json",
        "/runtime/reviews/rev_ffffffffffffffffffffffff.result.json",
        f"/runtime/reviews/{_REVIEW_SESSION_ID}.request.json",
    ],
)
def test_review_request_binds_result_path_filename_to_session_id(bad_result_path: str) -> None:
    payload = _review_request_wire()
    payload["result_path"] = bad_result_path
    _assert_invalid_review_wire("request", payload)


def test_review_request_utf8_serialization_and_size_bound(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    # A ~2.16 MiB multi-byte UTF-8 annotation payload must stay compact UTF-8 and round-trip.
    utf8_body = "审" * 720_000  # 2,160,000 UTF-8 bytes
    utf8_annotations = json.dumps(
        [_review_annotation_wire(body=utf8_body)], ensure_ascii=False
    ).encode("utf-8")
    assert 2_100_000 < len(utf8_annotations) < safeio.MAX_DATA_FILE_BYTES
    parsed_notes = review_protocol.parse_annotations_json(utf8_annotations)
    req_dict = _review_request_wire()
    req_dict["annotations"] = [_review_annotation_wire(body=utf8_body)]
    request = review_protocol.parse_review_request(req_dict)
    encoded = review_protocol.serialize_review_request(request)
    assert len(encoded) < 2_500_000
    assert review_protocol.parse_review_request_json(encoded) == request
    assert len(parsed_notes) == 1

    # An annotation array just under 4 MiB whose final serialized ReviewRequest exceeds 4 MiB
    # must fail before publication with exit 2.
    huge_body = "x" * (safeio.MAX_DATA_FILE_BYTES - 200)
    huge_annotations = json.dumps([_review_annotation_wire(body=huge_body)]).encode("utf-8")
    assert len(huge_annotations) <= safeio.MAX_DATA_FILE_BYTES
    huge_req_dict = _review_request_wire()
    huge_req_dict["annotations"] = [_review_annotation_wire(body=huge_body)]
    huge_request = review_protocol.parse_review_request(huge_req_dict)
    with pytest.raises(types.InvalidInputError) as caught:
        review_protocol.serialize_review_request(huge_request)
    assert caught.value.exit_code == 2
    assert caught.value.code == "invalid_review_request"

    notes_file = tmp_path / "huge-notes.json"
    notes_file.write_bytes(huge_annotations)
    _assert_cli_error(
        _review_cli(review_repo, v03_env.env, "--annotations", str(notes_file)),
        2,
        "invalid_review_request",
    )
    assert not _review_files(v03_env.env)
    assert not review_test_editor[1].exists()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("id", ""),
        ("id", "a\n1"),
        ("title", ""),
        ("body", ""),
        ("suggestion", 1),
        ("start_line", 0),
        ("end_line", 3),
    ],
)
def test_review_annotations_enforce_text_and_line_constraints(field: str, value: object) -> None:
    _assert_invalid_review_wire("annotations", [_review_annotation_wire(**{field: value})])


@pytest.mark.parametrize(("field", "value"), [("start_line", 0), ("end_line", 3), ("body", "")])
def test_review_comment_enforces_text_and_line_constraints(field: str, value: object) -> None:
    payload = _review_result_wire()
    payload["comments"][0][field] = value
    _assert_invalid_review_wire("result", payload)


@pytest.mark.parametrize("payload", [{}, {"annotations": []}, None, "[]"])
def test_review_annotations_require_bare_array(payload: object) -> None:
    _assert_invalid_review_wire("annotations", payload)


def test_review_annotations_accept_empty_and_enforce_item_limit() -> None:
    assert review_protocol.parse_annotations_json(b"[]") == ()
    annotations = [_review_annotation_wire(id=f"a{i}") for i in range(types.MAX_REVIEW_ANNOTATIONS)]
    assert len(_parse_review_wire("annotations", annotations)) == types.MAX_REVIEW_ANNOTATIONS
    annotations.append(_review_annotation_wire(id="overflow"))
    _assert_invalid_review_wire("annotations", annotations)
    payload = _review_request_wire()
    payload["annotations"] = annotations
    _assert_invalid_review_wire("request", payload)


def test_review_annotations_reject_duplicate_ids() -> None:
    annotations = [_review_annotation_wire(), _review_annotation_wire(path="src/b.py")]
    _assert_invalid_review_wire("annotations", annotations)
    payload = _review_request_wire()
    payload["annotations"] = annotations
    _assert_invalid_review_wire("request", payload)


def test_review_result_enforces_comment_limit() -> None:
    comment = _review_result_wire()["comments"][0]
    comments = [comment] * types.MAX_REVIEW_COMMENTS
    assert len(_parse_review_wire("result", _review_result_wire(comments=comments)).comments) == (
        types.MAX_REVIEW_COMMENTS
    )
    _assert_invalid_review_wire("result", _review_result_wire(comments=[*comments, comment]))


@pytest.mark.parametrize(
    ("raw", "literal", "expected"),
    [
        ("src/a.py", False, ("src/a.py", 1, 1)),
        ("./src/a.py:42", False, ("src/a.py", 42, 1)),
        ("src/a.py:42:7", False, ("src/a.py", 42, 7)),
        ("src/a:branch.py:42", False, ("src/a:branch.py", 42, 1)),
        ("./src/a.py:42:7", True, ("src/a.py:42:7", 1, 1)),
        ("src/a.py:0", True, ("src/a.py:0", 1, 1)),
        ("src/a:note", True, ("src/a:note", 1, 1)),
    ],
)
def test_review_focus_selector(raw: str, literal: bool, expected: tuple[str, int, int]) -> None:
    probes: list[str] = []

    def literal_exists(path: str) -> bool:
        probes.append(path)
        return literal

    focus = review_protocol.parse_focus_spec(raw, literal_exists=literal_exists)
    assert focus == review_protocol.ReviewFocus(*expected)
    assert probes == [raw]


@pytest.mark.parametrize(
    "raw",
    ["a.py:0", "a.py:-2", "a.py:1:0", "a.py:1:-2", "a.py:", "a.py::2", "a.py:note", "a.py:2:note"],
)
def test_review_focus_rejects_invalid_cursor(raw: str) -> None:
    with pytest.raises(types.InvalidInputError) as caught:
        review_protocol.parse_focus_spec(raw, literal_exists=lambda _: False)
    assert caught.value.exit_code == 2


def _unexpected_review_io(*args: object, **kwargs: object) -> Any:
    raise AssertionError("unexpected I/O during review protocol validation")


@pytest.mark.parametrize("raw", ["auth.json/a.py:42", "../a.py:42"])
def test_review_focus_rejects_unsafe_paths_before_lookup(raw: str) -> None:
    with pytest.raises(types.InvalidInputError) as caught:
        review_protocol.parse_focus_spec(raw, literal_exists=_unexpected_review_io)
    assert caught.value.exit_code == 2


@pytest.mark.parametrize(
    "ref",
    ["main", "refs/heads/topic", "HEAD~2", "HEAD@{0 seconds ago}", _REVIEW_SHA40, _REVIEW_SHA64],
)
def test_review_git_ref_accepts_labels_and_commit_shas(ref: str) -> None:
    assert review_protocol.validate_git_ref(ref) == ref


@pytest.mark.parametrize(
    "ref",
    [
        "",
        "   ",
        "-HEAD",
        "HEAD\n",
        "HEAD\t",
        "A\0B",
        "A\x7fB",
        _SECRET_LABEL,
        f"HEAD {_HEX40_CREDENTIAL}",
        "ghp_" + "syntheticbot",
        "a" * 41,
    ],
)
def test_review_git_ref_rejects_injection_and_credentials(ref: str) -> None:
    with pytest.raises(types.InvalidInputError) as caught:
        review_protocol.validate_git_ref(ref)
    assert caught.value.exit_code == 2
    assert caught.value.code == "invalid_git_ref"
    assert not ref.strip() or ref not in str(caught.value)


@pytest.mark.parametrize(
    ("positional", "base", "head", "paths", "literal", "expected", "expected_calls"),
    [
        (None, None, None, (), False, ("working_tree", None, None, ()), ()),
        (None, "A", "B", (), False, ("range", "A", "B", ()), ("verify A", "verify B")),
        (
            None,
            "A",
            "B",
            ("./a.py", "b.py/"),
            False,
            ("range", "A", "B", ("a.py", "b.py")),
            ("verify A", "verify B"),
        ),
        (
            "A..B",
            None,
            None,
            (),
            False,
            ("range", "A", "B", ()),
            ("literal A..B", "verify A", "verify B"),
        ),
        (
            "A...B",
            None,
            None,
            ("./a.py",),
            False,
            ("range", _REVIEW_SHA40, "B", ("a.py",)),
            ("literal A...B", "verify A", "verify B", "merge-base A B"),
        ),
        (
            "./A..B",
            None,
            None,
            ("./a.py",),
            True,
            ("paths", None, None, ("A..B", "a.py")),
            ("literal ./A..B",),
        ),
        (
            "A...B",
            None,
            None,
            (),
            True,
            ("paths", None, None, ("A...B",)),
            ("literal A...B",),
        ),
        (
            "A....B",
            None,
            None,
            (),
            True,
            ("paths", None, None, ("A....B",)),
            ("literal A....B",),
        ),
        (
            "./a.py",
            None,
            None,
            ("b.py/",),
            False,
            ("paths", None, None, ("a.py", "b.py")),
            (),
        ),
        (
            None,
            None,
            None,
            ("./A..B", "A...B"),
            False,
            ("paths", None, None, ("A..B", "A...B")),
            (),
        ),
    ],
)
def test_review_diff_selector_decisions(
    positional: str | None,
    base: str | None,
    head: str | None,
    paths: tuple[str, ...],
    literal: bool,
    expected: tuple[str, str | None, str | None, tuple[str, ...]],
    expected_calls: tuple[str, ...],
) -> None:
    calls: list[str] = []

    def literal_exists(path: str) -> bool:
        calls.append(f"literal {path}")
        return literal

    def verify_ref(ref: str) -> str:
        calls.append(f"verify {ref}")
        return _REVIEW_SHA64

    def resolve_merge_base(base: str, head: str) -> str:
        calls.append(f"merge-base {base} {head}")
        return _REVIEW_SHA40

    diff = review_protocol.resolve_diff_selector(
        positional,
        base_ref=base,
        head_ref=head,
        paths=paths,
        literal_exists=literal_exists,
        verify_ref=verify_ref,
        resolve_merge_base=resolve_merge_base,
    )
    mode, expected_base, expected_head, expected_paths = expected
    assert diff.mode is types.ReviewDiffMode(mode)
    assert (diff.base_ref, diff.head_ref, diff.paths) == (
        expected_base,
        expected_head,
        expected_paths,
    )
    assert tuple(calls) == expected_calls


@pytest.mark.parametrize(
    ("positional", "base", "head", "paths"),
    [
        (None, "A", None, ()),
        (None, None, "B", ()),
        ("a.py", "A", "B", ()),
        ("a.py", None, None, ("./a.py",)),
        (None, None, None, ("a.py", "a.py")),
        (None, None, None, ("a.py", "./a.py")),
        (None, "A", "B", ("a.py", "./a.py")),
        (None, "-A", "B", ()),
        (None, "A", "-B", ()),
        ("-A..B", None, None, ()),
        ("A..-B", None, None, ()),
        ("..B", None, None, ()),
        ("A..", None, None, ()),
        ("...B", None, None, ()),
        ("A...", None, None, ()),
        ("A....B", None, None, ()),
        ("A..B..C", None, None, ()),
    ],
)
def test_review_diff_selector_rejects_invalid_selectors_before_git(
    positional: str | None, base: str | None, head: str | None, paths: tuple[str, ...]
) -> None:
    with pytest.raises(types.InvalidInputError) as caught:
        review_protocol.resolve_diff_selector(
            positional,
            base_ref=base,
            head_ref=head,
            paths=paths,
            literal_exists=lambda _: False,
            verify_ref=_unexpected_review_io,
            resolve_merge_base=_unexpected_review_io,
        )
    assert caught.value.exit_code == 2


@pytest.mark.parametrize("path", ["../A..B", "/A...B", "sessions/A..B", "auth.json/A...B"])
def test_review_diff_selector_rejects_unsafe_paths_before_lookup(path: str) -> None:
    with pytest.raises(types.InvalidInputError) as caught:
        review_protocol.resolve_diff_selector(
            path,
            base_ref=None,
            head_ref=None,
            paths=(),
            literal_exists=_unexpected_review_io,
            verify_ref=_unexpected_review_io,
            resolve_merge_base=_unexpected_review_io,
        )
    assert caught.value.exit_code == 2


def test_review_protocol_performs_no_filesystem_or_process_io(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = ast.parse(getsource(review_protocol))
    imports = set()
    for node in ast.walk(source):
        if isinstance(node, ast.Import):
            imports.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module.split(".")[0])
    assert imports.isdisjoint({"os", "pathlib", "shutil", "subprocess", "tempfile"})

    with monkeypatch.context() as guard:
        for module, names in (
            (builtins, ("open",)),
            (io, ("open",)),
            (
                os,
                (
                    "open",
                    "stat",
                    "lstat",
                    "getcwd",
                    "listdir",
                    "scandir",
                    "readlink",
                    "system",
                    "fork",
                    "posix_spawn",
                    "posix_spawnp",
                ),
            ),
            (subprocess, ("Popen",)),
        ):
            for name in names:
                guard.setattr(module, name, _unexpected_review_io)
        request = _parse_review_wire("request", _review_request_wire())
        result = _parse_review_wire("result", _review_result_wire())
        annotations = _parse_review_wire("annotations", [_review_annotation_wire()])
        focus = review_protocol.parse_focus_spec("src/a.py:42", literal_exists=lambda _: False)
        diff = review_protocol.resolve_diff_selector(
            "A...B",
            base_ref=None,
            head_ref=None,
            paths=["./a.py"],
            literal_exists=lambda _: False,
            verify_ref=lambda _: _REVIEW_SHA64,
            resolve_merge_base=lambda _base, _head: _REVIEW_SHA40,
        )
        request_raw = review_protocol.serialize_review_request(request)
        result_raw = review_protocol.serialize_review_result(result)
    assert annotations == request.annotations
    assert focus.line == 42
    assert diff.base_ref == _REVIEW_SHA40
    assert request_raw.endswith(b"\n") and result_raw.endswith(b"\n")


# T020: ReviewBridge lifecycle and safety with a deterministic test editor.


@pytest.fixture
def review_repo(tmp_path: Path, v03_env: HermeticEnv) -> Path:
    repo = init_git_repo(tmp_path / "repo", env=v03_env.env)
    (repo / "src").mkdir()
    (repo / _REVIEW_PATH).touch()
    return repo


def _review_wrapper_config(*argv: str, target: str | None = None) -> str:
    section = '[review_plugin]\nmode = "argv_template"\n'
    section += f"argv_template = {json.dumps([*argv, '{request_path}'])}\n"
    if target is not None:
        section += f"target_mode = {json.dumps(target)}\n"
    return section


@pytest.fixture
def review_test_editor(v03_env: HermeticEnv, tmp_path: Path) -> tuple[Path, Path]:
    log = tmp_path / "editor.json"
    editor = _write_exec_script(
        tmp_path / "review-editor",
        f"""
import hashlib, json, os, signal, stat, sys
from pathlib import Path

{getsource(_t025_metadata)}
{getsource(_t025_result_snapshot)}

request_path = Path(sys.argv[1])
request = json.loads(request_path.read_bytes())
result = Path(request["result_path"])
cwd_stat = os.stat(".")
Path({str(log)!r}).write_text(json.dumps({{
    "argv0": sys.argv[0],
    "arguments": sys.argv[1:],
    "request_path": str(request_path),
    "request_mode": request_path.stat().st_mode & 0o777,
    "request": request,
    "caller_env": os.environ.get("CALLER_ONLY_PUBLIC"),
    "private_env_present": "CALLER_SECRET_KEY" in os.environ,
    "review_env": {{k: v for k, v in os.environ.items() if k.startswith("SHEBA_REVIEW_")}},
    "cwd_identity": [cwd_stat.st_dev, cwd_stat.st_ino],
    "tty": [os.isatty(fd) for fd in (0, 1, 2)],
}}))
print("review editor stdout", flush=True)
print("review editor stderr", file=sys.stderr, flush=True)
action = os.environ.get("TEST_REVIEW_ACTION", "submitted")
body = {repr(_review_result_wire())}
body["session_id"] = request["session_id"]
if action in ("absent", "nonzero_absent"):
    raise SystemExit(9 if action == "nonzero_absent" else 0)
if action == "wrong_session":
    body["session_id"] = "rev_" + "ff" * 12
if action == "secret":
    body["comments"][0]["body"] = {repr(_SECRET_LABEL)}
comment_paths = {{
    "deleted_comment": "foo/bar.py",
    "escaping_comment": "../outside.txt",
    "linked_comment": "link/a.py",
    "protected_comment": "src/sessions/a.py",
}}
if action in comment_paths:
    body["comments"][0]["path"] = comment_paths[action]

if action == "fifo":
    os.mkfifo(result, 0o600)
elif action in ("symlink", "dangling_symlink", "hardlink"):
    other = result.with_suffix(".other")
    if action != "dangling_symlink":
        other.write_text(json.dumps(body))
        other.chmod(0o600)
    if action == "hardlink":
        os.link(other, result)
    else:
        result.symlink_to(other)
else:
    raw = json.dumps(body).encode()
    if action == "oversized":
        raw = b" " * ({safeio.MAX_DATA_FILE_BYTES} + 1)
    if action == "corrupt":
        raw = b"{{corrupt JSON"
    staged = result.with_suffix(".tmp")
    staged.write_bytes(raw)
    staged.chmod(0o644 if action == "wrong_mode" else 0o600)
    staged.rename(result)

if os.environ.get("TEST_REVIEW_SNAPSHOT"):
    log = Path({str(log)!r})
    invocation = json.loads(log.read_bytes())
    invocation["result_snapshot"] = _t025_result_snapshot(result)
    log.write_text(json.dumps(invocation))

if action == "nonzero":
    raise SystemExit(9)
if action == "signaled":
    os.kill(os.getpid(), signal.SIGTERM)
""",
    )
    v03_env.write_host_toml(_CONFIG_V1 + _review_wrapper_config(str(editor)))
    return editor, log


def _review_cli(
    cwd: Path,
    env: Mapping[str, str],
    *args: str,
    caller_cwd: Path | None = None,
    stdin: str | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "sheba", "review", "-C", str(cwd), "--json", *args],
        env=env,
        cwd=caller_cwd or cwd,
        input=stdin,
        text=True,
        capture_output=True,
        start_new_session=True,
        timeout=12,
        check=False,
    )


def _assert_cli_error(
    run: subprocess.CompletedProcess[str], code: int, reason: str | None = None
) -> None:
    assert run.returncode == code, (run.stdout, run.stderr)
    assert run.stdout == ""
    error = json.loads(run.stderr)["error"]
    assert set(error) == {"code", "message"}
    assert error["code"] != "invalid_arguments"
    if reason is not None:
        assert error["code"] == reason
    assert _SECRET_LABEL not in run.stderr


def _review_files(env: Mapping[str, str]) -> list[Path]:
    return sorted((Path(env["XDG_RUNTIME_DIR"]) / "sheba" / "reviews").glob("rev_*.json"))


@pytest.fixture
def full_review_diff(review_repo: Path, v03_env: HermeticEnv):
    """Provide an independently observed exact patch for a single fixture file."""
    source = review_repo / _REVIEW_PATH
    source.write_text("one\ntwo\nthree\nold four\nold five\nold six\nseven\n")
    for args in (("add", "--", _REVIEW_PATH), ("commit", "-m", "fixture base")):
        subprocess.run(
            ["git", *args], cwd=review_repo, env=v03_env.env, check=True, capture_output=True
        )
    source.write_text("one\ntwo\nthree\nreplacement\nseven\n")
    selector = review_protocol.ReviewDiffSpec(types.ReviewDiffMode.PATHS, paths=(_REVIEW_PATH,))

    def observe(diff: review_protocol.ReviewDiffSpec) -> review_protocol.ReviewSnapshot:
        assert diff == selector
        stable = subprocess.run(
            [
                "git",
                "diff",
                "--no-color",
                "--no-ext-diff",
                "--no-textconv",
                "--unified=0",
                "HEAD",
                "--",
                _REVIEW_PATH,
            ],
            cwd=review_repo,
            env=v03_env.env,
            check=True,
            capture_output=True,
        ).stdout
        head = re.search(rb"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", stable, re.MULTILINE)
        spans = []
        if head is not None:
            for side, offset in ((types.ReviewSide.OLD, 1), (types.ReviewSide.NEW, 3)):
                start = int(head[offset])
                count = int(head[offset + 1] or b"1")
                if count:
                    spans.append(
                        review_protocol.ReviewTargetSpan(
                            _REVIEW_PATH, start, start + count - 1, side
                        )
                    )
        info = review_repo.stat()
        return review_protocol.ReviewSnapshot(
            str(review_repo),
            str(review_repo),
            (info.st_dev, info.st_ino),
            diff,
            hashlib.sha256(stable).hexdigest(),
            tuple(spans),
        )

    return source, observe(selector), observe


@pytest.mark.parametrize(
    ("mode", "error_code"),
    [
        ("submit", None),
        ("cancel", None),
        ("close", None),
        ("wrong-side", "invalid_review_result"),
        ("wrong-line", "invalid_review_result"),
        ("wrong-file", "invalid_review_result"),
        ("wrong-session", "invalid_review_result"),
        ("change", "stale_review_target"),
        ("move-worktree", "stale_review_target"),
    ],
)
def test_full_review_checks_actual_patch_and_returns_only_human_feedback(
    v03_env: HermeticEnv,
    review_repo: Path,
    full_review_diff,
    tmp_path: Path,
    capsys,
    mode: str,
    error_code: str | None,
) -> None:
    source, expected, observe = full_review_diff
    effect = tmp_path / "unexpected-tool-effect"
    editor_called = tmp_path / "editor-started"
    body = f"Private human comment. Suggested action: touch {effect}"
    comment = {**_review_result_wire()["comments"][0], "body": body, "action": "approve"}
    if mode == "wrong-side":
        comment["side"] = "new"
    elif mode == "wrong-line":
        comment["end_line"] = 7
    elif mode == "wrong-file":
        comment["path"] = "src/independent.py"
    editor = _write_exec_script(
        tmp_path / "strict-review-editor",
        f"""
import json, os, sys
from pathlib import Path
request_path = Path(sys.argv[1])
assert request_path.stat().st_mode & 0o777 == 0o600
request = json.loads(request_path.read_bytes())
assert set(request) == {set(_review_request_wire())!r}
Path({str(editor_called)!r}).touch()
if {mode!r} in {{'cancel', 'change', 'close'}}:
    source = Path({str(source)!r})
    source.write_text(source.read_text().replace('replacement', 'different replacement'))
if {mode!r} == 'move-worktree':
    Path(request['worktree_path']).rename({str(tmp_path / "moved-review-worktree")!r})
if {mode!r} == 'close':
    raise SystemExit(0)
result = {repr(_review_result_wire(comments=[comment]))}
if {mode!r} != 'wrong-session':
    result['session_id'] = request['session_id']
if {mode!r} == 'cancel':
    result.update(status='cancelled', reason='user_cancelled')
path = Path(request['result_path'])
temp = path.with_suffix('.tmp')
temp.write_text(json.dumps(result))
temp.chmod(0o600)
os.replace(temp, path)
""",
    )
    v03_env.write_host_toml(_CONFIG_V1 + _review_wrapper_config(str(editor)))

    def run():
        return review_bridge.run_full_review(
            review_repo,
            v03_env.env,
            expected=expected,
            observe=observe,
            ordinary_report="The ordinary synthetic report.",
            caller_cwd=review_repo,
        )

    if error_code is not None:
        with pytest.raises(types.StateIOError) as error:
            run()
        assert error.value.code == error_code and body not in str(error.value)
        (retained,) = _review_files(v03_env.env)
        assert (
            retained.name.endswith(".result.json")
            and stat.S_IMODE(retained.stat().st_mode) == 0o600
        )
    else:
        result = run()
        assert isinstance(result, review_protocol.ReviewResult)
        if mode == "submit":
            assert result.status is types.ReviewResultStatus.SUBMITTED
            assert result.comments == (
                review_protocol.ReviewComment(
                    _REVIEW_PATH,
                    4,
                    6,
                    types.ReviewSide.OLD,
                    body,
                    types.ReviewCommentAction.APPROVE,
                ),
            )
        else:
            assert result.status is types.ReviewResultStatus.CANCELLED
            assert result.reason == (
                "user_cancelled" if mode == "cancel" else "closed_without_result"
            )
            assert result.comments == () and result.summary is None
        assert not _review_files(v03_env.env)
    assert editor_called.exists() and not effect.exists()
    captured = capsys.readouterr()
    assert body not in captured.out and body not in captured.err


@pytest.mark.parametrize("configured", [False, True])
def test_full_review_preserves_the_ordinary_report_only_when_editor_is_missing(
    v03_env: HermeticEnv, review_repo: Path, full_review_diff, tmp_path: Path, configured: bool
) -> None:
    source, expected, observe = full_review_diff
    plugin = _review_wrapper_config(str(tmp_path / "missing-editor")) if configured else ""
    v03_env.write_host_toml(_CONFIG_V1 + plugin)
    report = "Ordinary synthetic review findings."
    options = dict(
        expected=expected, observe=observe, ordinary_report=report, caller_cwd=review_repo
    )
    assert review_bridge.run_full_review(review_repo, v03_env.env, **options) == (
        review_bridge.OrdinaryReviewReport(report)
    )
    assert not (Path(v03_env.env["XDG_RUNTIME_DIR"]) / "sheba" / "reviews").exists()

    source.write_text(source.read_text().replace("replacement", "different replacement"))
    with pytest.raises(types.ConflictOrDeniedError) as error:
        review_bridge.run_full_review(review_repo, v03_env.env, **options)
    assert error.value.code == "stale_review_target"
    assert not _review_files(v03_env.env)
    _assert_cli_error(
        _review_cli(review_repo, v03_env.env),
        5 if configured else 3,
        "editor_unavailable" if configured else "missing_review_plugin",
    )


def test_full_review_rechecks_at_handoff_before_the_editor_runs(
    v03_env: HermeticEnv, review_repo: Path, full_review_diff, review_test_editor
) -> None:
    source, expected, observe = full_review_diff
    _, editor_log = review_test_editor
    observations = 0

    def observe_replaced(diff):
        nonlocal observations
        observations += 1
        if observations == 2:
            source.write_text(source.read_text().replace("replacement", "different replacement"))
        return observe(diff)

    with pytest.raises(types.ConflictOrDeniedError) as error:
        review_bridge.run_full_review(
            review_repo,
            v03_env.env,
            expected=expected,
            observe=observe_replaced,
            ordinary_report="Ordinary synthetic review findings.",
            caller_cwd=review_repo,
        )
    assert error.value.code == "stale_review_target" and observations == 2
    assert not editor_log.exists() and not _review_files(v03_env.env)


def test_full_review_range_snapshot_requires_immutable_endpoints(full_review_diff) -> None:
    _, expected, _ = full_review_diff
    selector = review_protocol.ReviewDiffSpec(types.ReviewDiffMode.RANGE, "main", "HEAD")
    with pytest.raises(types.InvalidInputError, match="immutable commit refs"):
        replace(expected, diff=selector)
    immutable = replace(selector, base_ref=_REVIEW_SHA40, head_ref=_REVIEW_SHA64)
    assert replace(expected, diff=immutable).diff == immutable


def _review_with_inherited_sigchld(
    cwd: Path, env: Mapping[str, str], *args: str, concurrent: bool = False
) -> subprocess.CompletedProcess[str]:
    return _cli_with_inherited_sigchld(
        cwd, env, "review", "--json", "--wait", *args, concurrent=concurrent
    )


@pytest.mark.parametrize("action", ["absent", "nonzero_absent", "nonzero", "signaled"])
def test_t069_direct_review_observes_exit_with_inherited_sigchld_ignore(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    action: str,
) -> None:
    _, log = review_test_editor
    env = v03_env.env | {
        "TEST_REVIEW_ACTION": action,
        "TEST_REVIEW_SNAPSHOT": "1",
    }
    run = _review_with_inherited_sigchld(review_repo, env)
    if action == "absent":
        assert run.returncode == 0 and run.stderr == "", run.stderr
        assert json.loads(run.stdout)["reason"] == "closed_without_result"
    else:
        _assert_cli_error(run, 6, "editor_failed")

    invocation = json.loads(log.read_bytes())
    request = invocation["request"]
    result = Path(request["result_path"])
    if action in ("nonzero", "signaled"):
        assert _review_files(env) == [result]
        assert _t025_result_snapshot(result) == invocation["result_snapshot"]
        assert (
            review_protocol.parse_review_result_json(
                result.read_bytes(), expected_session_id=request["session_id"]
            ).status
            == types.ReviewResultStatus.SUBMITTED
        )
    else:
        assert not _review_files(env)


@pytest.mark.parametrize(
    ("probe", "selector", "error_code"),
    [
        ("rev-parse", "HEAD..HEAD", "invalid_git_ref"),
        ("merge-base", "HEAD...HEAD", "invalid_git_range"),
    ],
)
def test_t069_review_git_selector_rejects_failed_probe_with_inherited_sigchld_ignore(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    probe: str,
    selector: str,
    error_code: str,
) -> None:
    git = shutil.which("git", path=v03_env.env["PATH"])
    assert git is not None
    oid = subprocess.check_output(
        [git, "rev-parse", "HEAD"], cwd=review_repo, env=v03_env.env, text=True
    ).strip()
    marker = v03_env.root / "failed-probe"
    tools = v03_env.root / "selector-bin"
    tools.mkdir()
    _write_exec_script(
        tools / "git",
        f"""
import os, sys
from pathlib import Path

if {probe!r} in sys.argv[1:]:
    Path({str(marker)!r}).touch()
    print({oid!r}, flush=True)
    raise SystemExit(19)
os.execv({git!r}, [{git!r}, *sys.argv[1:]])
""",
    )
    env = v03_env.env | {"PATH": f"{tools}{os.pathsep}{v03_env.env['PATH']}"}
    run = _review_with_inherited_sigchld(review_repo, env, selector)
    _assert_cli_error(run, 2, error_code)
    assert marker.is_file()
    assert not _review_files(env)
    assert not review_test_editor[1].exists()


def test_t069_ignored_sigchld_in_threaded_caller_fails_closed(
    v03_env: HermeticEnv, review_repo: Path, review_test_editor: tuple[Path, Path]
) -> None:
    result = _review_with_inherited_sigchld(review_repo, v03_env.env, concurrent=True)
    _assert_cli_error(result, 6, "child_status_unavailable")
    assert not _review_files(v03_env.env)
    assert not review_test_editor[1].exists()


@pytest.mark.parametrize(
    ("section", "options", "status", "code"),
    [
        ("", (), 3, "missing_review_plugin"),
        ("[review_plugin]\n", (), 2, None),
        ('[review_plugin]\nmodule = "test"\ncommand = "Test"\n', (), 2, None),
        (
            '[review_plugin]\nmodule = "test"\n',
            ("--backend", "tmux"),
            2,
            "conflicting_review_options",
        ),
        (
            '[review_plugin]\nmodule = "test"\ntarget_mode = "pane"\n',
            ("--target", "direct", "--backend", "rex"),
            2,
            "conflicting_review_options",
        ),
    ],
    ids=["missing", "incomplete", "conflicting", "effective-direct", "explicit-direct"],
)
def test_l1_review_binding_and_target_errors(
    v03_env: HermeticEnv,
    review_repo: Path,
    section: str,
    options: tuple[str, ...],
    status: int,
    code: str | None,
) -> None:
    v03_env.write_host_toml(_CONFIG_V1 + section)
    _assert_cli_error(_review_cli(review_repo, v03_env.env, *options), status, code)
    assert not _review_files(v03_env.env)


def test_l1_review_defaults_to_direct_and_uses_relative_caller_path(
    v03_env: HermeticEnv, review_repo: Path, review_test_editor: tuple[Path, Path], tmp_path: Path
) -> None:
    editor, log = review_test_editor
    v03_env.write_host_toml(_CONFIG_V1 + _review_wrapper_config(editor.name))
    caller = tmp_path / "caller"
    (caller / "bin").mkdir(parents=True)
    absolute_editor = editor.rename(caller / "bin" / editor.name)
    env = v03_env.env | {"PATH": "./bin/../bin" + os.pathsep + v03_env.env["PATH"]}
    run = _review_cli(review_repo / "src", env, caller_cwd=caller)
    assert run.returncode == 0, run.stderr
    assert not run.stderr
    assert json.loads(run.stdout)["status"] == "submitted"
    seen = json.loads(log.read_bytes())
    assert seen["argv0"] == str(absolute_editor)
    assert seen["request_mode"] == 0o600
    identity = review_repo.stat()
    assert seen["cwd_identity"] == [identity.st_dev, identity.st_ino]
    assert seen["request"]["worktree_path"] == str(review_repo)
    assert seen["request"]["diff"]["mode"] == "working_tree"
    assert not _review_files(env)

    absolute_editor.unlink()
    _assert_cli_error(_review_cli(review_repo, env, caller_cwd=caller), 5, "editor_unavailable")
    assert not _review_files(env)


def test_l1_review_expands_only_request_path_and_rejects_extra_placeholders(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    special_runtime_dir: Path,
) -> None:
    editor, log = review_test_editor
    template = [str(editor), "{request_path}", "literal 'argument' |"]
    v03_env.write_host_toml(
        _CONFIG_V1 + '[review_plugin]\nmode = "argv_template"\n'
        f"argv_template = {json.dumps(template)}\n"
    )
    env = v03_env.env | {"XDG_RUNTIME_DIR": str(special_runtime_dir)}
    run = _review_cli(review_repo, env)
    assert run.returncode == 0, run.stderr
    observed = json.loads(log.read_bytes())
    assert observed["arguments"] == [observed["request_path"], "literal 'argument' |"]
    assert observed["review_env"] == {}
    log.unlink()

    for disallowed in ("{result_path}", "{worktree_path}", "{repo_root}", "{session_id}"):
        bad_template = [str(editor), "{request_path}", disallowed]
        v03_env.write_host_toml(
            _CONFIG_V1 + '[review_plugin]\nmode = "argv_template"\n'
            f"argv_template = {json.dumps(bad_template)}\n"
        )
        _assert_cli_error(_review_cli(review_repo, env), 2)
        assert not _review_files(env)
        assert not log.exists()


def test_l1_review_deleted_paths_and_literal_selectors(
    v03_env: HermeticEnv, review_repo: Path, review_test_editor: tuple[Path, Path]
) -> None:
    (review_repo / "A..B").touch()
    (review_repo / "src" / "a.py:42").touch()
    notes = review_repo / "notes.json"
    notes.write_text(json.dumps([_review_annotation_wire(path="removed/sub/a.py")]))
    run = _review_cli(
        review_repo / "src",
        v03_env.env,
        "A..B",
        "--path",
        "deleted/b.py",
        "--focus",
        "src/a.py:42",
        "--annotations",
        notes.name,
    )
    assert run.returncode == 0, run.stderr
    request = json.loads(review_test_editor[1].read_bytes())["request"]
    assert request["diff"] == {
        "mode": "paths",
        "base_ref": None,
        "head_ref": None,
        "paths": ["A..B", "deleted/b.py"],
    }
    assert request["focus"] == {"path": "src/a.py:42", "line": 1, "col": 1}
    assert request["annotations"] == [_review_annotation_wire(path="removed/sub/a.py")]


@pytest.mark.parametrize(
    ("selector", "mode"),
    [((), "paths"), (("HEAD..HEAD",), "range"), (("--base", "HEAD", "--head", "HEAD"), "range")],
    ids=["paths-only", "positional-range", "explicit-refs"],
)
@pytest.mark.parametrize(
    "path_args",
    [
        ("--path", "src/z.py", "src/a.py", "src/deleted..file"),
        ("--path=src/z.py", "--path", "src/a.py", "src/deleted..file"),
        ("--path", "src/z.py", "--path", "src/a.py", "--path", "src/deleted..file"),
    ],
    ids=["one-group", "mixed", "repeated"],
)
def test_review_cli_groups_ordered_path_filters(
    selector: tuple[str, ...],
    mode: str,
    path_args: tuple[str, ...],
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
) -> None:
    run = _review_cli(review_repo, v03_env.env, *selector, *path_args)
    assert run.returncode == 0 and not run.stderr, run.stderr
    request = json.loads(review_test_editor[1].read_bytes())["request"]
    ref = "HEAD" if mode == "range" else None
    assert request["diff"] == {
        "mode": mode,
        "base_ref": ref,
        "head_ref": ref,
        "paths": ["src/z.py", "src/a.py", "src/deleted..file"],
    }


@pytest.mark.parametrize("range_token", ["HEAD..HEAD", "HEAD...HEAD"])
def test_review_cli_trailing_range_after_path_filters(
    range_token: str, v03_env: HermeticEnv, review_repo: Path, review_test_editor: tuple[Path, Path]
) -> None:
    run = _review_cli(
        review_repo, v03_env.env, "--path", "src/a.py", "src/b.py", range_token, "--path", "c"
    )
    assert run.returncode == 0, run.stderr
    diff = json.loads(review_test_editor[1].read_bytes())["request"]["diff"]
    assert diff["mode"] == "range" and diff["head_ref"] == "HEAD"
    assert diff["paths"] == ["src/a.py", "src/b.py", "c"]


@pytest.mark.parametrize("literal", [("--path", "HEAD..HEAD"), ("./HEAD..HEAD",)])
def test_review_cli_explicit_literal_range_name(
    literal: tuple[str, ...],
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
) -> None:
    run = _review_cli(review_repo, v03_env.env, "--path", "src/a.py", *literal)
    assert run.returncode == 0, run.stderr
    diff = json.loads(review_test_editor[1].read_bytes())["request"]["diff"]
    assert diff["mode"] == "paths" and diff["paths"] == ["src/a.py", "HEAD..HEAD"]


@pytest.mark.parametrize("operand", ["HEAD..missing-ref", "missing-ref..HEAD"])
def test_review_cli_rejects_unresolved_endpoint_of_trailing_range(
    operand: str, v03_env: HermeticEnv, review_repo: Path, review_test_editor: tuple[Path, Path]
) -> None:
    run = _review_cli(review_repo, v03_env.env, "--path", "src/a.py", operand)
    _assert_cli_error(run, 2, "invalid_git_ref")
    assert not review_test_editor[1].exists()


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        (("--path", "src/a.py", "./src/a.py"), "duplicate"),
        (("--path", "src/a.py", "src/z.py", "--path", "src/z.py"), "duplicate"),
        (("HEAD..HEAD", "--base", "HEAD", "--head", "HEAD", "--path", "a", "b"), "conflicts"),
        (("--base", "HEAD", "--head", "HEAD", "--path", "a", "b", "--", "file"), "conflicts"),
        (("--base", "HEAD", "--head", "HEAD", "--path", "a", "HEAD..HEAD"), "conflicts"),
    ],
)
def test_review_cli_rejects_duplicate_filters_and_conflicting_positional_selectors(
    arguments: tuple[str, ...],
    message: str,
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
) -> None:
    run = _review_cli(review_repo, v03_env.env, *arguments)
    _assert_cli_error(
        run, 2, "invalid_review_request" if message == "duplicate" else "invalid_review_diff"
    )
    assert message in json.loads(run.stderr)["error"]["message"]
    assert not _review_files(v03_env.env) and not review_test_editor[1].exists()


@pytest.mark.parametrize("selector", ["--path", "--focus", "--annotations"])
@pytest.mark.parametrize("ancestor_kind", ["file", "symlink"])
def test_l1_review_selectors_for_path_below_nondirectory_ancestor(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    selector: str,
    ancestor_kind: str,
) -> None:
    ancestor = review_repo / "foo"
    if ancestor_kind == "file":
        ancestor.touch()
    else:
        ancestor.symlink_to("src", target_is_directory=True)
    path = "foo/bar.py"
    annotation = _review_annotation_wire(path=path)
    notes = review_repo / "notes.json"
    notes.write_text(json.dumps([annotation]), encoding="utf-8")
    operand = {"--path": path, "--focus": f"{path}:3:4", "--annotations": notes.name}[selector]

    run = _review_cli(review_repo, v03_env.env, selector, operand)
    log = review_test_editor[1]
    if ancestor_kind == "symlink":
        _assert_cli_error(run, 2, "invalid_review_path")
        assert not log.exists()
        assert not _review_files(v03_env.env)
        return
    assert run.returncode == 0, run.stderr
    request = json.loads(log.read_bytes())["request"]
    assert request["diff"]["paths"] == ([path] if selector == "--path" else [])
    assert request["focus"] == (
        {"path": path, "line": 3, "col": 4} if selector == "--focus" else None
    )
    assert request["annotations"] == ([annotation] if selector == "--annotations" else [])


@pytest.mark.parametrize("ancestor_kind", ["file", "symlink"])
def test_l1_review_result_for_path_below_nondirectory_ancestor(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    ancestor_kind: str,
) -> None:
    ancestor = review_repo / "foo"
    if ancestor_kind == "file":
        ancestor.touch()
    else:
        ancestor.symlink_to("src", target_is_directory=True)
    env = v03_env.env | {"TEST_REVIEW_ACTION": "deleted_comment"}

    run = _review_cli(review_repo, env)
    if ancestor_kind == "symlink":
        _assert_cli_error(run, 6, "invalid_review_result")
        (preserved,) = _review_files(env)
        assert preserved.name.endswith(".result.json")
    else:
        assert run.returncode == 0, run.stderr
        assert json.loads(run.stdout)["comments"][0]["path"] == "foo/bar.py"
        assert not _review_files(env)


def test_l1_review_range_resolves_when_ref_prefix_is_regular_file(
    v03_env: HermeticEnv, review_repo: Path, review_test_editor: tuple[Path, Path]
) -> None:
    subprocess.run(
        ["git", "update-ref", "refs/remotes/origin/main", "HEAD"],
        cwd=review_repo,
        env=v03_env.env,
        capture_output=True,
        check=True,
    )
    (review_repo / "origin").touch()

    run = _review_cli(review_repo, v03_env.env, "origin/main..HEAD")
    assert run.returncode == 0, run.stderr
    diff = json.loads(review_test_editor[1].read_bytes())["request"]["diff"]
    assert diff == {
        "mode": "range",
        "base_ref": "origin/main",
        "head_ref": "HEAD",
        "paths": [],
    }


def test_l1_review_stdin_annotations_byte_limit(
    v03_env: HermeticEnv, review_repo: Path, review_test_editor: tuple[Path, Path]
) -> None:
    raw = "[]" + " " * safeio.MAX_DATA_FILE_BYTES
    _assert_cli_error(
        _review_cli(review_repo, v03_env.env, "--annotations", "-", stdin=raw),
        2,
        "invalid_review_annotations",
    )
    assert not _review_files(v03_env.env)
    assert not review_test_editor[1].exists()


def _review_git_spy(
    env: dict[str, str], tmp_path: Path, *, supports_no_lazy_fetch: bool | None = None
) -> tuple[dict[str, str], Path]:
    real_git = shutil.which("git", path=env["PATH"])
    assert real_git is not None
    if supports_no_lazy_fetch is True:
        # Emulate acceptance on older test hosts while keeping real Git for all repository reads.
        emulated = (
            subprocess.run(
                [real_git, "--no-lazy-fetch", "--version"],
                env=env,
                cwd="/",
                capture_output=True,
                check=False,
                timeout=5,
            ).returncode
            != 0
        )
    else:
        emulated = False
    log = tmp_path / "git.jsonl"
    bindir = tmp_path / "git-bin"
    bindir.mkdir()
    _write_exec_script(
        bindir / "git",
        f"""
import json, os, subprocess, sys

args = sys.argv[1:]
data = sys.stdin.buffer.read() if args and args[0] == "config" else None
with open({str(log)!r}, "a") as stream:
    stream.write(json.dumps({{
        "argv": args,
        "cwd": os.getcwd(),
        "env": dict(os.environ),
        "stdin": None if data is None else os.fsdecode(data),
    }}) + "\\n")
if args == ["--no-lazy-fetch", "--version"] and {supports_no_lazy_fetch is False!r}:
    raise SystemExit(129)
if {emulated!r} and args and args[0] == "--no-lazy-fetch":
    args = args[1:]
git = {real_git!r}
if data is not None:
    raise SystemExit(subprocess.run([git, *args], input=data).returncode)
os.execv(git, [git, *args])
""",
    )
    return env | {"PATH": str(bindir) + os.pathsep + env["PATH"]}, log


def _git_calls(log: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []


def _ref_calls(calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [call for call in calls if {"rev-parse", "merge-base"}.intersection(call["argv"])]


@pytest.mark.parametrize("protected_tmp", [False, True])
def test_l1_review_git_preflight_uses_snapshot_bytes_and_minimal_env(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    tmp_path: Path,
    protected_tmp: bool,
) -> None:
    other = init_git_repo(tmp_path / "other", env=v03_env.env)
    canary = tmp_path / "auth.json"
    canary.write_text(f"[poison]\n\tvalue = {_SECRET_LABEL}\n")
    config_paths = [
        Path(v03_env.env["HOME"]) / ".gitconfig",
        Path(v03_env.env["XDG_CONFIG_HOME"]) / "git" / "config",
    ]
    for path in config_paths:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"[include]\n\tpath = {canary}\n")
    env, git_log = _review_git_spy(v03_env.env, tmp_path, supports_no_lazy_fetch=True)
    env.update(
        GIT_DIR=str(other / ".git"),
        GIT_WORK_TREE=str(other),
        GIT_CEILING_DIRECTORIES=str(review_repo.parent),
        GIT_CONFIG_GLOBAL=str(canary),
        GIT_CONFIG_SYSTEM=str(canary),
        GIT_CONFIG_PARAMETERS=f"'include.path={canary}'",
        GIT_TRACE2_EVENT=str(canary),
        GIT_ALLOW_PROTOCOL="file:https",
    )
    if protected_tmp:
        env["TMPDIR"] = str(canary)
    repo_config = review_repo / ".git" / "config"
    with repo_config.open("a") as stream:
        stream.write(
            '[remote "review"]\n\tpromisor = true\n'
            '[protocol "file"]\n\tallow = always\n[protocol "https"]\n\tallow = always\n'
        )
    expected_canary = canary.read_bytes()
    run = _review_cli(review_repo, env, "HEAD...HEAD")
    assert run.returncode == 0, run.stderr
    actual = json.loads(review_test_editor[1].read_bytes())["request"]["diff"]
    expected_sha = subprocess.check_output(
        ["git", "-C", str(review_repo), "rev-parse", "HEAD"], env=v03_env.env, text=True
    ).strip()
    assert actual == {"mode": "range", "base_ref": expected_sha, "head_ref": "HEAD", "paths": []}
    assert canary.read_bytes() == expected_canary

    calls = _git_calls(git_log)
    assert calls[0]["argv"] == ["config", "--no-includes", "--file", "-", "--null", "--list"]
    assert calls[0]["stdin"] == repo_config.read_text()
    assert calls[1]["argv"] == ["--no-lazy-fetch", "--version"]
    assert [call["cwd"] for call in calls[:2]] == ["/", "/"]
    expected_env = {
        "PATH": env["PATH"],
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "true",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_ALLOW_PROTOCOL": "",
    }
    if not protected_tmp:
        expected_env["TMPDIR"] = env["TMPDIR"]
    assert all(call["env"] == expected_env for call in calls)
    refs = _ref_calls(calls)
    prefix = [
        "--no-lazy-fetch",
        "--git-dir=.",
        "-c",
        "protocol.allow=never",
        "-c",
        "credential.helper=",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
    ]
    assert [call["argv"] for call in refs] == [
        prefix + ["rev-parse", "--verify", "--end-of-options", "HEAD^{commit}"],
        prefix + ["rev-parse", "--verify", "--end-of-options", "HEAD^{commit}"],
        prefix + ["merge-base", "--", "HEAD", "HEAD"],
    ]
    assert all(call["cwd"] == str(review_repo / ".git") for call in refs)
    # The same environment denies a local transport even with the repository's file override.
    transport_cmd = [
        "git",
        "-C",
        str(review_repo),
        "-c",
        "protocol.allow=never",
        "ls-remote",
        other.as_uri(),
        "HEAD",
    ]
    control_env = expected_env.copy()
    del control_env["GIT_ALLOW_PROTOCOL"]
    control = subprocess.run(transport_cmd, env=control_env, capture_output=True, timeout=5)
    denied = subprocess.run(transport_cmd, env=expected_env, capture_output=True, timeout=5)
    assert control.returncode == 0, control.stderr
    assert denied.returncode != 0
    assert b"transport 'file' not allowed" in denied.stderr


@pytest.mark.parametrize(
    "metadata",
    [
        "extension",
        "empty_extension",
        "promisor",
        "bare_promisor",
        "filter",
        "pack",
        "alternate_pack",
        "include",
        "diamond_include",
    ],
)
def test_l1_review_partial_clone_fails_closed_with_older_git(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    tmp_path: Path,
    metadata: str,
) -> None:
    env, git_log = _review_git_spy(v03_env.env, tmp_path, supports_no_lazy_fetch=False)
    common = review_repo / ".git"
    if metadata in {"pack", "alternate_pack"}:
        objects = common / "objects"
        if metadata == "alternate_pack":
            alternate = tmp_path / "object store"
            (alternate / "pack").mkdir(parents=True)
            (objects / "info/alternates").write_text(
                f"# test object store\n{json.dumps(str(alternate))}\n"
            )
            objects = alternate
        (objects / "pack" / "pack-test.promisor").touch()
    else:
        configs = {
            "extension": "[extensions]\n\tpartialClone = review\n",
            "empty_extension": "[extensions]\n\tpartialClone =\n",
            "promisor": '[remote "review"]\n\tpromisor = YeS\n',
            "bare_promisor": '[remote "review"]\n\tpromisor\n',
            "filter": '[remote "review"]\n\tpartialCloneFilter = blob:none\n',
            "include": "[include]\n\tpath = more.config\n",
            "diamond_include": "[include]\n\tpath = a.inc\n\tpath = b.inc\n",
        }
        if metadata == "include":
            (common / "more.config").write_text(
                '[remote "review"]\n\tpartialCloneFilter = blob:none\n'
            )
        elif metadata == "diamond_include":
            (common / "a.inc").write_text("[include]\n\tpath = shared.inc\n")
            (common / "b.inc").write_text("[include]\n\tpath = shared.inc\n")
            (common / "shared.inc").write_text(
                '[remote "review"]\n\tpartialCloneFilter = blob:none\n'
            )
        with (common / "config").open("a") as stream:
            stream.write(configs[metadata])
    _assert_cli_error(
        _review_cli(review_repo, env, "HEAD...HEAD"), 5, "git_lazy_fetch_suppression_unavailable"
    )
    calls = _git_calls(git_log)
    assert any(call["argv"] == ["--no-lazy-fetch", "--version"] for call in calls)
    assert not _ref_calls(calls)
    assert not _review_files(env)
    assert not review_test_editor[1].exists()


@pytest.mark.parametrize("linked", [False, True])
def test_l1_review_git_ref_resolution_survives_repo_rename_race(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    linked: bool,
) -> None:
    target_cwd = (
        add_linked_worktree(review_repo, tmp_path / "linked-wt", env=v03_env.env)
        if linked
        else review_repo
    )
    decoy = init_git_repo(tmp_path / "decoy", env=v03_env.env)
    (decoy / "decoy.txt").write_text("decoy\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(decoy), "add", "decoy.txt"], env=v03_env.env, check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(decoy),
            "-c",
            "user.name=Decoy",
            "-c",
            "user.email=decoy@invalid",
            "commit",
            "-q",
            "-m",
            "decoy",
        ],
        env=v03_env.env,
        check=True,
    )
    if linked:
        # Ensure decoy even has a branch with the linked worktree's branch name.
        branch = subprocess.check_output(
            ["git", "-C", str(target_cwd), "rev-parse", "--abbrev-ref", "HEAD"],
            env=v03_env.env,
            text=True,
        ).strip()
        subprocess.run(
            ["git", "-C", str(decoy), "branch", "-f", branch],
            env=v03_env.env,
            check=True,
        )
    orig_sha = subprocess.check_output(
        ["git", "-C", str(target_cwd), "rev-parse", "HEAD"], env=v03_env.env, text=True
    ).strip()
    decoy_sha = subprocess.check_output(
        ["git", "-C", str(decoy), "rev-parse", "HEAD"], env=v03_env.env, text=True
    ).strip()
    assert orig_sha != decoy_sha

    real_git_commit = review_bridge._git_commit
    moved = tmp_path / "moved-repo"
    swapped = False
    resolved_shas: list[str] = []

    def swap_before_ref_lookup(
        argv: Sequence[str], env: Mapping[str, str], *, cwd_fd: int, message: str, code: str
    ) -> str:
        nonlocal swapped
        if not swapped:
            swapped = True
            os.rename(review_repo, moved)
            os.rename(decoy, review_repo)
        oid = real_git_commit(argv, env, cwd_fd=cwd_fd, message=message, code=code)
        resolved_shas.append(oid)
        return oid

    monkeypatch.setattr(review_bridge, "_git_commit", swap_before_ref_lookup)
    code = _review_in_process(monkeypatch, v03_env.env, target_cwd, "HEAD...HEAD")
    out = capsys.readouterr()
    assert swapped is True
    # Git ref resolution remained pinned to the verified descriptor and never resolved the decoy.
    assert resolved_shas == [orig_sha, orig_sha, orig_sha]
    assert decoy_sha not in resolved_shas
    # Before publication/handoff, the bridge verifies plugin-facing paths against pinned identities
    # and fails closed rather than pointing the plugin at the replacement repository.
    assert code == 4, (out.out, out.err)
    assert json.loads(out.err)["error"]["code"] == "broken_git_marker"
    assert not review_test_editor[1].exists()
    assert not _review_files(v03_env.env)


@pytest.mark.parametrize(
    ("rename_before_ref", "condition"),
    [
        (False, "unconditional"),
        (True, "unconditional"),
        (False, "absolute"),
        (False, "relative"),
        (True, "relative"),
        (False, "precedence"),
        (False, "nonmatching"),
    ],
)
def test_l1_review_linked_worktree_with_absolute_commondir(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    rename_before_ref: bool,
    condition: str,
) -> None:
    linked = add_linked_worktree(review_repo, tmp_path / "linked-abs", env=v03_env.env)
    common = review_repo / ".git"
    wt_git_dir = common / "worktrees" / "linked-abs"
    commondir_file = wt_git_dir / "commondir"
    commondir_file.write_text(f"{common.resolve()}\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(review_repo), "config", "extensions.worktreeConfig", "true"],
        env=v03_env.env,
        check=True,
    )
    main_branch = subprocess.check_output(
        ["git", "-C", str(review_repo), "rev-parse", "--abbrev-ref", "HEAD"],
        env=v03_env.env,
        text=True,
    ).strip()
    wt_branch = subprocess.check_output(
        ["git", "-C", str(linked), "rev-parse", "--abbrev-ref", "HEAD"],
        env=v03_env.env,
        text=True,
    ).strip()
    (wt_git_dir / "upstream.inc").write_text(
        f'[branch "{wt_branch}"]\n\tremote = .\n\tmerge = refs/heads/{main_branch}\n',
        encoding="utf-8",
    )
    if condition in {"relative", "precedence"}:
        clause = (
            "gitdir:./worktrees/linked-abs"
            if condition == "relative"
            else f"gitdir/i:{str(wt_git_dir).upper()}"
        )
        with (common / "config").open("a", encoding="utf-8") as config_file:
            config_file.write(
                f'[includeIf "{clause}"]\n\tpath = worktrees/linked-abs/upstream.inc\n'
            )
            if condition == "precedence":
                (wt_git_dir / "fallback.inc").write_text(
                    f'[branch "{wt_branch}"]\n\tremote = .\n\tmerge = refs/heads/{wt_branch}\n',
                    encoding="utf-8",
                )
                config_file.write("[include]\n\tpath = worktrees/linked-abs/fallback.inc\n")
    else:
        gitdir = wt_git_dir if condition == "absolute" else wt_git_dir.with_name("other")
        section = "include" if condition == "unconditional" else f'includeIf "gitdir:{gitdir}"'
        (wt_git_dir / "config.worktree").write_text(
            f"[{section}]\n\tpath = upstream.inc\n", encoding="utf-8"
        )

    for tree, message in ((review_repo, "upstream tip"), (linked, "worktree tip")):
        subprocess.run(
            ["git", "-C", str(tree), "commit", "-q", "--allow-empty", "-m", message],
            env=v03_env.env,
            capture_output=True,
            check=True,
        )
    upstream = subprocess.run(
        ["git", "-C", str(linked), "rev-parse", "--verify", "@{upstream}^{commit}"],
        env=v03_env.env,
        capture_output=True,
        text=True,
        check=False,
    )
    if condition == "nonmatching":
        assert upstream.returncode != 0
        _assert_cli_error(
            _review_cli(linked, v03_env.env, "@{upstream}...HEAD"), 2, "invalid_git_ref"
        )
        assert not review_test_editor[1].exists()
        assert not _review_files(v03_env.env)
        return

    assert upstream.returncode == 0, upstream.stderr
    orig_sha = subprocess.check_output(
        ["git", "-C", str(linked), "rev-parse", "HEAD"], env=v03_env.env, text=True
    ).strip()
    base_sha = subprocess.check_output(
        ["git", "-C", str(linked), "merge-base", "--", "@{upstream}", "HEAD"],
        env=v03_env.env,
        text=True,
    ).strip()
    upstream_sha = upstream.stdout.strip()
    assert len({upstream_sha, orig_sha, base_sha}) == 3

    if not rename_before_ref:
        run = _review_cli(linked, v03_env.env, "@{upstream}...HEAD")
        assert run.returncode == 0, run.stderr
        observed = json.loads(review_test_editor[1].read_bytes())
        assert observed["request"]["diff"] == {
            "mode": "range",
            "base_ref": base_sha,
            "head_ref": "HEAD",
            "paths": [],
        }
        assert Path(observed["request"]["repo_root"]).samefile(review_repo)
        assert Path(observed["request"]["worktree_path"]).samefile(linked)

        # When /dev/fd directory traversal is unavailable, fail closed before invoking Git at all.
        real_stat = os.stat
        git_calls = 0
        real_run_git = review_bridge._run_git

        def fake_stat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
            if isinstance(path, str) and path.startswith("/dev/fd/"):
                raise OSError("simulated non-traversable /dev/fd")
            return real_stat(path, *args, **kwargs)

        def count_run_git(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
            nonlocal git_calls
            git_calls += 1
            return real_run_git(*args, **kwargs)

        review_test_editor[1].unlink()
        monkeypatch.setattr(os, "stat", fake_stat)
        monkeypatch.setattr(review_bridge, "_run_git", count_run_git)
        code = _review_in_process(monkeypatch, v03_env.env, linked, "@{upstream}...HEAD")
        out = capsys.readouterr()
        assert code == 4, (out.out, out.err)
        assert json.loads(out.err)["error"]["code"] == "broken_git_marker"
        assert git_calls == 0
        assert not review_test_editor[1].exists()
        assert list(safeio.resolve_runtime_subdir(v03_env.env, "reviews").iterdir()) == []
        return

    decoy = init_git_repo(tmp_path / "decoy-abs", env=v03_env.env)
    (decoy / "decoy.txt").write_text("decoy\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(decoy), "add", "decoy.txt"], env=v03_env.env, check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(decoy),
            "-c",
            "user.name=Decoy",
            "-c",
            "user.email=decoy@invalid",
            "commit",
            "-q",
            "-m",
            "decoy",
        ],
        env=v03_env.env,
        check=True,
    )
    branch = subprocess.check_output(
        ["git", "-C", str(linked), "rev-parse", "--abbrev-ref", "HEAD"],
        env=v03_env.env,
        text=True,
    ).strip()
    subprocess.run(["git", "-C", str(decoy), "branch", "-f", branch], env=v03_env.env, check=True)
    decoy_sha = subprocess.check_output(
        ["git", "-C", str(decoy), "rev-parse", "HEAD"], env=v03_env.env, text=True
    ).strip()
    assert orig_sha != decoy_sha

    moved = tmp_path / "moved-abs"
    swapped = False
    resolved_shas: list[str] = []
    real_git_commit = review_bridge._git_commit

    def swap_before_git_commit(*args: Any, **kwargs: Any) -> str:
        nonlocal swapped
        if not swapped:
            swapped = True
            os.rename(review_repo, moved)
            os.rename(decoy, review_repo)
        oid = real_git_commit(*args, **kwargs)
        resolved_shas.append(oid)
        return oid

    monkeypatch.setattr(review_bridge, "_git_commit", swap_before_git_commit)
    code = _review_in_process(monkeypatch, v03_env.env, linked, "@{upstream}...HEAD")
    out = capsys.readouterr()
    assert swapped is True
    # Git resolved the original worktree's refs and merge base after the repository moved,
    # never opening or resolving refs from the replacement repository at review_repo.
    assert resolved_shas == [upstream_sha, orig_sha, base_sha]
    assert decoy_sha not in resolved_shas
    assert code == 4, (out.out, out.err)
    assert json.loads(out.err)["error"]["code"] == "broken_git_marker"
    assert not review_test_editor[1].exists()
    reviews_dir = safeio.resolve_runtime_subdir(v03_env.env, "reviews")
    assert list(reviews_dir.iterdir()) == []


@pytest.mark.parametrize("all_match", [False, True], ids=["many-skipped", "many-active"])
def test_t086_absolute_commondir_many_includes_with_limited_fds(
    all_match: bool,
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    """The number of sibling includes must not determine the parent's live fd count."""
    linked = add_linked_worktree(review_repo, tmp_path / "wide", env=v03_env.env)
    common = review_repo / ".git"
    admin = common / "worktrees" / "wide"
    (admin / "commondir").write_text(f"{common.resolve()}\n", encoding="utf-8")
    git = ["git", "-C", str(linked)]
    branch = subprocess.check_output(
        [*git, "branch", "--show-current"], env=v03_env.env, text=True
    ).strip()
    with (common / "config").open("a", encoding="utf-8") as config:
        for index in range(65):
            name = f"include-{index}"
            (common / name).write_text(
                f'[branch "{branch}"]\n\tremote = .\n\tmerge = refs/heads/{branch}\n'
                if index == 64
                else "[sample]\n\tvalue = 1\n",
                encoding="utf-8",
            )
            target = admin if all_match or index == 64 else admin.with_name(f"other-{index}")
            config.write(f'[includeIf "gitdir:{target}"]\n\tpath = {name}\n')
    selector = "@{upstream}...HEAD"
    expected = subprocess.check_output(
        [*git, "merge-base", "@{upstream}", "HEAD"], env=v03_env.env, text=True
    ).strip()
    # Limit only the reviewing process, leaving pytest's descriptors untouched.
    run = subprocess.run(
        [
            sys.executable,
            "-c",
            "import resource, runpy; resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64)); "
            "runpy.run_module('sheba', run_name='__main__')",
            "review",
            "--json",
            selector,
        ],
        cwd=linked,
        env=v03_env.env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert run.returncode == 0, run.stderr
    assert json.loads(review_test_editor[1].read_bytes())["request"]["diff"]["base_ref"] == expected
    assert not list(safeio.resolve_runtime_subdir(v03_env.env, "reviews").iterdir())


def test_t111_absolute_commondir_large_fetch_head(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    linked = add_linked_worktree(review_repo, tmp_path / "wide-fetch", env=v03_env.env)
    common = (review_repo / ".git").resolve()
    admin = common / "worktrees" / "wide-fetch"
    (admin / "commondir").write_text(f"{common}\n", encoding="utf-8")
    git = ["git", "-C", str(linked)]
    old = subprocess.check_output([*git, "rev-parse", "HEAD"], env=v03_env.env).strip()
    subprocess.run([*git, "commit", "--allow-empty", "-m", "later"], env=v03_env.env, check=True)
    new = subprocess.check_output([*git, "rev-parse", "HEAD"], env=v03_env.env).strip()
    fetch_head = admin / "FETCH_HEAD"
    with fetch_head.open("wb") as stream:
        stream.write(old + b"\t\tbranch 'earlier' of local\n")
        for index in range(65_536):
            stream.write(new + f"\tnot-for-merge\tbranch 'topic-{index}' of local\n".encode())
    assert fetch_head.stat().st_size > safeio.MAX_DATA_FILE_BYTES

    for base, fixture_oid in (("FETCH_HEAD", old), ("HEAD", new)):
        expected = subprocess.check_output(
            [*git, "merge-base", base, "HEAD"], env=v03_env.env, text=True
        ).strip()
        assert expected == fixture_oid.decode("ascii")
        run = _review_cli(linked, v03_env.env, f"{base}...HEAD")
        assert run.returncode == 0, run.stderr
        request = json.loads(review_test_editor[1].read_bytes())["request"]
        assert request["diff"]["base_ref"] == expected
        assert not list(safeio.resolve_runtime_subdir(v03_env.env, "reviews").iterdir())


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "fifo"])
def test_t111_absolute_commondir_rejects_unsafe_fetch_head(
    kind: str,
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    linked = add_linked_worktree(review_repo, tmp_path / "unsafe-fetch", env=v03_env.env)
    common = (review_repo / ".git").resolve()
    admin = common / "worktrees" / "unsafe-fetch"
    (admin / "commondir").write_text(f"{common}\n", encoding="utf-8")
    fetch_head = admin / "FETCH_HEAD"
    protected = tmp_path / "auth.json"
    protected.write_bytes(b"protected")
    if kind == "symlink":
        fetch_head.symlink_to(protected)
    elif kind == "hardlink":
        os.link(protected, fetch_head)
    else:
        os.mkfifo(fetch_head)

    _assert_cli_error(_review_cli(linked, v03_env.env, "FETCH_HEAD...HEAD"), 2, "unsafe_path")
    assert not review_test_editor[1].exists()
    assert not list(safeio.resolve_runtime_subdir(v03_env.env, "reviews").iterdir())


def test_t086_absolute_commondir_rejects_unsafe_worktree_ref(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    linked = add_linked_worktree(review_repo, tmp_path / "linked-abs", env=v03_env.env)
    common = review_repo / ".git"
    admin = common / "worktrees" / "linked-abs"
    (admin / "commondir").write_text(f"{common.resolve()}\n", encoding="utf-8")
    protected = tmp_path / "auth.json"
    protected.write_bytes(
        subprocess.check_output(["git", "-C", str(linked), "rev-parse", "HEAD"], env=v03_env.env)
    )
    orig_head = admin / "ORIG_HEAD"
    orig_head.unlink(missing_ok=True)
    orig_head.symlink_to(protected)

    _assert_cli_error(_review_cli(linked, v03_env.env, "ORIG_HEAD...HEAD"), 2, "unsafe_path")
    assert not review_test_editor[1].exists()
    assert not _review_files(v03_env.env)


@pytest.mark.parametrize("ref_type", ["regular", "symlink", "hardlink", "fifo"])
def test_t089_review_linked_worktree_merge_autostash(
    ref_type: str,
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    linked = add_linked_worktree(review_repo, tmp_path / "linked-abs", env=v03_env.env)
    common = (review_repo / ".git").resolve()
    admin = common / "worktrees" / "linked-abs"
    (admin / "commondir").write_text(f"{common}\n", encoding="utf-8")

    def git(tree: Path, *args: str) -> str:
        return subprocess.check_output(
            ["git", "-C", str(tree), *args], env=v03_env.env, text=True
        ).strip()

    git(review_repo, "commit", "-q", "--allow-empty", "-m", "autostash test commit")
    git(linked, "commit", "-q", "--allow-empty", "-m", "linked worktree tip")
    autostash_oid = git(review_repo, "rev-parse", "HEAD")
    ref = admin / "MERGE_AUTOSTASH"
    ref.write_text(f"{autostash_oid}\n", encoding="ascii")
    assert git(linked, "rev-parse", "--verify", "MERGE_AUTOSTASH^{commit}") == autostash_oid
    native_base = git(linked, "merge-base", "--", "MERGE_AUTOSTASH", "HEAD")
    assert len({native_base, autostash_oid, git(linked, "rev-parse", "HEAD")}) == 3

    if ref_type != "regular":
        ref.unlink()
        if ref_type == "fifo":
            os.mkfifo(ref, 0o600)
        else:
            protected = tmp_path / "auth.json"
            protected.write_text(f"{autostash_oid}\n", encoding="ascii")
            if ref_type == "symlink":
                ref.symlink_to(protected)
            else:
                os.link(protected, ref)

    original_ref = ref.lstat()
    run = _review_cli(linked, v03_env.env, "MERGE_AUTOSTASH...HEAD")
    assert os.path.samestat(original_ref, ref.lstat())
    if ref_type == "regular":
        assert run.returncode == 0, (run.stdout, run.stderr)
        request = json.loads(review_test_editor[1].read_bytes())["request"]
        assert request["diff"] == {
            "mode": "range",
            "base_ref": native_base,
            "head_ref": "HEAD",
            "paths": [],
        }
        assert Path(request["worktree_path"]).samefile(linked)
        assert ref.read_text(encoding="ascii") == f"{autostash_oid}\n"
    else:
        _assert_cli_error(run, 2, "unsafe_path")
        assert not review_test_editor[1].exists()
    assert not list(safeio.resolve_runtime_subdir(v03_env.env, "reviews").iterdir())


@pytest.mark.parametrize(
    ("selector", "mode", "paths"),
    [((), "working_tree", []), (("--path", "README.md"), "paths", ["README.md"])],
)
def test_t084_non_ref_review_with_untraversable_absolute_commondir(
    selector: tuple[str, ...],
    mode: str,
    paths: list[str],
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    linked = add_linked_worktree(review_repo, tmp_path / "linked-abs", env=v03_env.env)
    common = review_repo / ".git"
    admin = common / "worktrees" / "linked-abs"
    (admin / "commondir").write_text(f"{common}\n", encoding="utf-8")
    traverse = Mock(return_value=False)
    monkeypatch.setattr(review_bridge, "_can_traverse_dev_fd", traverse)

    with patch.object(review_bridge, "_run_git", wraps=review_bridge._run_git) as git:
        code = _review_in_process(monkeypatch, v03_env.env, linked, *selector)
    out = capsys.readouterr()
    assert code == 0 and out.err == "", (out.out, out.err)
    assert json.loads(out.out)["status"] == "submitted"
    observed = json.loads(review_test_editor[1].read_bytes())["request"]
    assert observed["diff"] == {"mode": mode, "base_ref": None, "head_ref": None, "paths": paths}
    assert Path(observed["repo_root"]).samefile(review_repo)
    assert Path(observed["worktree_path"]).samefile(linked)
    traverse.assert_not_called()
    assert [call.args[0][1:] for call in git.call_args_list] == [
        ["config", "--no-includes", "--file", "-", "--null", "--list"],
        ["--no-lazy-fetch", "--version"],
    ]
    assert not _review_files(v03_env.env)

    # Non-ref modes still validate worktree config and object-store metadata.
    review_test_editor[1].unlink()
    (admin / "config.worktree").write_text("[include]\n\tpath = auth.json\n", encoding="utf-8")
    assert _review_in_process(monkeypatch, v03_env.env, linked, *selector) == 4
    out = capsys.readouterr()
    assert json.loads(out.err)["error"]["code"] == "unsafe_git_config_include"
    (admin / "config.worktree").unlink()
    (common / "objects/info/http-alternates").touch()
    assert _review_in_process(monkeypatch, v03_env.env, linked, *selector) == 4
    out = capsys.readouterr()
    assert json.loads(out.err)["error"]["code"] == "unsafe_git_alternates"
    assert not review_test_editor[1].exists()
    assert not _review_files(v03_env.env)


@pytest.mark.parametrize("change", ["commondir-pointer", "repo-pathname"])
def test_t084_non_ref_review_rejects_absolute_commondir_identity_changes(
    change: str,
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    linked = add_linked_worktree(review_repo, tmp_path / "linked-abs", env=v03_env.env)
    common = review_repo / ".git"
    commondir = common / "worktrees" / "linked-abs" / "commondir"
    commondir.write_text(f"{common}\n", encoding="utf-8")
    monkeypatch.setattr(review_bridge, "_can_traverse_dev_fd", lambda _fd: False)
    if change == "commondir-pointer":
        pin = review_bridge._pin_git_directories
        decoy = tmp_path / "decoy-common"
        decoy.mkdir()

        def change_commondir(*args: Any) -> Any:
            commondir.write_text(f"{decoy}\n", encoding="utf-8")
            return pin(*args)

        monkeypatch.setattr(review_bridge, "_pin_git_directories", change_commondir)
        expected = "linked worktree commondir mismatch"
    else:
        preflight = review_bridge._git_preflight

        def swap_repo(*args: Any) -> tuple[list[str], dict[str, str]]:
            result = preflight(*args)
            review_repo.rename(tmp_path / "moved")
            common.mkdir(parents=True)
            return result

        monkeypatch.setattr(review_bridge, "_git_preflight", swap_repo)
        expected = "Git worktree or repository directory changed during review"

    assert _review_in_process(monkeypatch, v03_env.env, linked) == 4
    out = capsys.readouterr()
    assert out.out == ""
    assert json.loads(out.err)["error"] == {"code": "broken_git_marker", "message": expected}
    assert not review_test_editor[1].exists()
    assert not _review_files(v03_env.env)


@pytest.mark.parametrize("selector", [(), ("--path", "README.md"), ("HEAD..HEAD",)])
@pytest.mark.parametrize("phase", ["before-publication", "before-handoff"])
@pytest.mark.parametrize("change", ["removed", "replaced", "forward", "reverse", "common"])
def test_t126_review_rechecks_linked_registration(
    selector: tuple[str, ...],
    phase: str,
    change: str,
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    linked = add_linked_worktree(review_repo, tmp_path / "linked", env=v03_env.env)
    common = review_repo / ".git"
    admin = common / "worktrees" / "linked"
    original_stat = admin.stat()
    unrelated = tmp_path / "unrelated"
    unrelated.mkdir()
    (unrelated / ".git").touch()

    def change_registration() -> None:
        if change in {"removed", "replaced"}:
            moved = admin.with_name("retired")
            admin.rename(moved)
            if change == "replaced":
                shutil.copytree(moved, admin)
                assert not os.path.samestat(admin.stat(), original_stat)
        elif change == "forward":
            (linked / ".git").write_text(f"gitdir: {unrelated}\n")
        elif change == "reverse":
            (admin / "gitdir").write_text(f"{unrelated / '.git'}\n")
        else:
            (admin / "commondir").write_text(f"{unrelated}\n")

    read_annotations = review_bridge._read_annotations
    atomic_write = safeio.atomic_write_at
    writes = []

    def read_after_preflight(*args: Any) -> Any:
        if phase == "before-publication":
            change_registration()
        return read_annotations(*args)

    def publish_then_check(*args: Any, **kwargs: Any) -> Any:
        result = atomic_write(*args, **kwargs)
        if args[1].endswith(".request.json"):
            writes.append(args[1])
            if phase == "before-handoff":
                change_registration()
        return result

    monkeypatch.setattr(review_bridge, "_read_annotations", read_after_preflight)
    monkeypatch.setattr(safeio, "atomic_write_at", publish_then_check)

    code = _review_in_process(monkeypatch, v03_env.env, linked, *selector)
    out = capsys.readouterr()
    assert code == 4, (out.out, out.err)
    assert out.out == ""
    assert json.loads(out.err)["error"]["code"] == "broken_git_marker"
    assert str(unrelated) not in out.err
    assert len(writes) == (phase == "before-handoff")
    assert not review_test_editor[1].exists()
    assert not _review_files(v03_env.env)


@pytest.mark.parametrize("long_prefix_depth", [5, 6])
def test_l1_review_git_config_shared_subtree_enforces_depth_limit(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    long_prefix_depth: int,
) -> None:
    # shared -> c1 -> c2 -> c3 has remaining subtree depth 3.
    # Visiting shared first at depth 1 (short route) then via a chain of length long_prefix_depth
    # yields max depth 5+3=8 (allowed) vs 6+3=9 (rejected with unsafe_git_config_include).
    common = review_repo / ".git"
    (common / "c3.inc").write_text("[sheba]\n\ttest = ok\n", encoding="utf-8")
    (common / "c2.inc").write_text("[include]\n\tpath = c3.inc\n", encoding="utf-8")
    (common / "c1.inc").write_text("[include]\n\tpath = c2.inc\n", encoding="utf-8")
    (common / "shared.inc").write_text("[include]\n\tpath = c1.inc\n", encoding="utf-8")
    for idx in range(1, long_prefix_depth):
        next_file = f"p{idx + 1}.inc" if idx + 1 < long_prefix_depth else "shared.inc"
        (common / f"p{idx}.inc").write_text(f"[include]\n\tpath = {next_file}\n", encoding="utf-8")
    with (common / "config").open("a", encoding="utf-8") as stream:
        stream.write("[include]\n\tpath = shared.inc\n\tpath = p1.inc\n")

    run = _review_cli(review_repo, v03_env.env)
    if long_prefix_depth == 5:
        assert run.returncode == 0, run.stderr
        assert review_test_editor[1].exists()
    else:
        _assert_cli_error(run, 4, "unsafe_git_config_include")
        assert not review_test_editor[1].exists()
        assert not _review_files(v03_env.env)


@pytest.mark.parametrize(
    "fault",
    [
        "swap_before_handoff",
        "chmod_before_handoff",
        "swap_during_run",
        "chmod_during_run_with_valid_result",
    ],
)
def test_l1_review_rejects_reviews_dir_tampering(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    fault: str,
) -> None:
    reviews_dir = safeio.resolve_runtime_subdir(v03_env.env, "reviews")
    moved_reviews = tmp_path / "moved-reviews"
    real_atomic_write_at = safeio.atomic_write_at
    triggered = False

    if fault in {"swap_before_handoff", "chmod_before_handoff"}:

        def tamper_after_publish(
            dir_fd: int, name: str, data: bytes, **kwargs: Any
        ) -> os.stat_result:
            nonlocal triggered
            result = real_atomic_write_at(dir_fd, name, data, **kwargs)
            if name.endswith(".request.json") and not triggered:
                triggered = True
                if fault == "swap_before_handoff":
                    os.rename(reviews_dir, moved_reviews)
                    reviews_dir.mkdir(mode=0o700)
                else:
                    reviews_dir.chmod(0o755)
            return result

        monkeypatch.setattr(safeio, "atomic_write_at", tamper_after_publish)
        code = _review_in_process(monkeypatch, v03_env.env, review_repo)
        out = capsys.readouterr()
        assert code == 6, (out.out, out.err)
        assert triggered is True
        assert json.loads(out.err)["error"]["code"] == "review_dir_changed"
        assert not review_test_editor[1].exists()
        if fault == "swap_before_handoff":
            assert list(moved_reviews.iterdir()) == []
            assert list(reviews_dir.iterdir()) == []
        else:
            reviews_dir.chmod(0o700)
            assert list(reviews_dir.iterdir()) == []
        return

    if fault == "chmod_during_run_with_valid_result":
        chmod_editor = _write_exec_script(
            tmp_path / "chmod-editor",
            f"""
import json, os, sys
from pathlib import Path

req_path = Path(sys.argv[1])
req = json.loads(req_path.read_bytes())
res_path = Path(req["result_path"])
payload = {repr(_review_result_wire())}
payload["session_id"] = req["session_id"]
res_path.write_text(json.dumps(payload), encoding="utf-8")
res_path.chmod(0o600)
req_path.parent.chmod(0o755)
""",
        )
        v03_env.write_host_toml(_CONFIG_V1 + _review_wrapper_config(str(chmod_editor)))
        try:
            run = _review_cli(review_repo, v03_env.env)
            _assert_cli_error(run, 6, "review_dir_changed")
            remaining = list(reviews_dir.glob("rev_*.result.json"))
            assert len(remaining) == 1
            assert json.loads(remaining[0].read_bytes())["status"] == "submitted"
            assert not list(reviews_dir.glob("rev_*.request.json"))
        finally:
            reviews_dir.chmod(0o700)
        return

    # swap_during_run: editor replaces reviews_dir and writes a valid result to the new pathname.
    # Original reviews_fd sees no result, and Sheba must report review_dir_changed (exit 6),
    # NOT closed_without_result (exit 0).
    swap_editor = _write_exec_script(
        tmp_path / "swap-editor",
        f"""
import json, os, sys
from pathlib import Path

req_path = Path(sys.argv[1])
req = json.loads(req_path.read_bytes())
reviews = req_path.parent
moved = Path({str(moved_reviews)!r})
os.rename(reviews, moved)
reviews.mkdir(mode=0o700)
res_path = Path(req["result_path"])
payload = {repr(_review_result_wire())}
payload["session_id"] = req["session_id"]
res_path.write_text(json.dumps(payload), encoding="utf-8")
res_path.chmod(0o600)
""",
    )
    v03_env.write_host_toml(_CONFIG_V1 + _review_wrapper_config(str(swap_editor)))
    run = _review_cli(review_repo, v03_env.env)
    _assert_cli_error(run, 6, "review_dir_changed")
    assert list(moved_reviews.iterdir()) == []
    assert len(list(reviews_dir.glob("rev_*.result.json"))) == 1


def test_l1_review_rejects_reviews_dir_swap_before_detached_transfer(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    reviews_dir = safeio.resolve_runtime_subdir(v03_env.env, "reviews")
    moved_reviews = tmp_path / "moved-detached-reviews"
    fake = mux_base.FakeMuxAdapter(backend=types.MuxBackendId.REX)
    real_open_pane = fake.open_pane

    def swap_on_open_pane(*args: Any, **kwargs: Any) -> mux_base.PaneId:
        pane = real_open_pane(*args, **kwargs)
        os.rename(reviews_dir, moved_reviews)
        reviews_dir.mkdir(mode=0o700)
        return pane

    monkeypatch.setattr(fake, "open_pane", swap_on_open_pane)
    monkeypatch.setattr(
        review_bridge.mux,
        "create_mux_adapter",
        lambda *_a, **_kw: (fake, (types.MuxBackendId.REX, types.MuxSelectionSource.DEFAULT)),
    )
    code = _review_in_process(monkeypatch, v03_env.env, review_repo, "--target", "pane")
    out = capsys.readouterr()
    assert code == 6, (out.out, out.err)
    assert json.loads(out.err)["error"]["code"] == "review_dir_changed"
    assert list(moved_reviews.iterdir()) == []


def test_l1_review_exact_4mib_result_and_unpaired_surrogate_handling(
    v03_env: HermeticEnv, review_repo: Path, tmp_path: Path
) -> None:
    # 1. Exact 4,194,304-byte compact ReviewResult must exit 0 and emit parseable JSON on stdout.
    exact_editor = _write_exec_script(
        tmp_path / "exact-4mib-editor",
        """
import json, sys
from pathlib import Path

req = json.loads(Path(sys.argv[1]).read_bytes())
res_path = Path(req["result_path"])
base = {
    "schema_version": 1,
    "session_id": req["session_id"],
    "status": "submitted",
    "reason": None,
    "summary": "",
    "comments": [],
}
overhead = len(json.dumps(base, sort_keys=True, separators=(",", ":")).encode("utf-8"))
base["summary"] = "z" * (4 * 1024 * 1024 - overhead)
raw = json.dumps(base, sort_keys=True, separators=(",", ":")).encode("utf-8")
assert len(raw) == 4 * 1024 * 1024
res_path.write_bytes(raw)
res_path.chmod(0o600)
""",
    )
    v03_env.write_host_toml(_CONFIG_V1 + _review_wrapper_config(str(exact_editor)))
    run = _review_cli(review_repo, v03_env.env)
    assert run.returncode == 0, run.stderr
    assert not run.stderr
    parsed = json.loads(run.stdout)
    assert parsed["status"] == "submitted"
    assert len(parsed["summary"]) > 4_194_000
    assert not _review_files(v03_env.env)

    # 2. Unpaired Unicode surrogate in result must exit 6 and preserve result_path in JSON & text.
    surrogate_editor = _write_exec_script(
        tmp_path / "surrogate-editor",
        r"""
import json, sys
from pathlib import Path

req = json.loads(Path(sys.argv[1]).read_bytes())
res_path = Path(req["result_path"])
raw = (
    '{"schema_version":1,"session_id":"'
    + req["session_id"]
    + '","status":"submitted","reason":null,"summary":"\\ud800","comments":[]}'
).encode("ascii")
res_path.write_bytes(raw)
res_path.chmod(0o600)
""",
    )
    v03_env.write_host_toml(_CONFIG_V1 + _review_wrapper_config(str(surrogate_editor)))
    for as_json in (True, False):
        argv = [sys.executable, "-m", "sheba", "review", "-C", str(review_repo)]
        if as_json:
            argv.append("--json")
        res = subprocess.run(
            argv,
            env=v03_env.env,
            cwd=review_repo,
            text=True,
            capture_output=True,
            start_new_session=True,
            timeout=12,
            check=False,
        )
        assert res.returncode == 6, (res.stdout, res.stderr)
        assert res.stdout == ""
        if as_json:
            assert json.loads(res.stderr)["error"]["code"] == "invalid_review_result"
        else:
            assert "Traceback" not in res.stderr
        remaining = _review_files(v03_env.env)
        assert len(remaining) == 1 and remaining[0].name.endswith(".result.json")
        remaining[0].unlink()


@pytest.mark.parametrize("mode", ["lua_module", "ex_command", "argv_template"])
def test_l1_review_clears_stale_caller_review_env_namespace(
    v03_env: HermeticEnv, review_repo: Path, tmp_path: Path, mode: str
) -> None:
    log = tmp_path / f"env-{mode}.json"
    probe = _write_exec_script(
        tmp_path / f"probe-{mode}",
        f"""
import json, os, sys
from pathlib import Path

req_path = Path(os.environ.get("SHEBA_REVIEW_REQUEST") or sys.argv[1])
req = json.loads(req_path.read_bytes())
Path({str(log)!r}).write_text(json.dumps({{
    "argv": sys.argv[1:],
    "review_env": {{k: v for k, v in os.environ.items() if k.startswith("SHEBA_REVIEW_")}},
    "request_path": str(req_path),
}}), encoding="utf-8")
res_path = Path(req["result_path"])
payload = {repr(_review_result_wire())}
payload["session_id"] = req["session_id"]
res_path.write_text(json.dumps(payload), encoding="utf-8")
res_path.chmod(0o600)
""",
    )
    if mode == "lua_module":
        section = (
            '[review_plugin]\nmode = "lua_module"\nmodule = "sheba_test_review"\n'
            f"nvim_binary = {json.dumps(str(probe))}\n"
        )
    elif mode == "ex_command":
        section = (
            '[review_plugin]\nmode = "ex_command"\ncommand = "ShebaTestReview"\n'
            f"nvim_binary = {json.dumps(str(probe))}\n"
        )
    else:
        section = _review_wrapper_config(str(probe))
    v03_env.write_host_toml(_CONFIG_V1 + section)
    polluted_env = v03_env.env | {
        "SHEBA_REVIEW_REQUEST": "/stale/request.json",
        "SHEBA_REVIEW_MODULE": "stale_module",
        "SHEBA_REVIEW_CMD": "StaleCmd",
        "SHEBA_REVIEW_COMMAND": "StaleLegacyCmd",
        "SHEBA_REVIEW_FUNCTION": "stale_func",
        "SHEBA_REVIEW_CUSTOM": "stale_custom",
    }
    run = _review_cli(review_repo, polluted_env)
    assert run.returncode == 0, run.stderr
    observed = json.loads(log.read_bytes())
    if mode == "lua_module":
        assert observed["review_env"] == {
            "SHEBA_REVIEW_REQUEST": observed["request_path"],
            "SHEBA_REVIEW_MODULE": "sheba_test_review",
        }
    elif mode == "ex_command":
        assert observed["review_env"] == {
            "SHEBA_REVIEW_REQUEST": observed["request_path"],
            "SHEBA_REVIEW_CMD": "ShebaTestReview",
        }
    else:
        assert observed["review_env"] == {}


def test_l1_review_worktree_containment_stats_without_opening_leaf(
    v03_env: HermeticEnv, review_repo: Path, tmp_path: Path
) -> None:
    unreadable = review_repo / "src" / "unreadable.py"
    unreadable.write_text("secret-free\n", encoding="utf-8")
    unreadable.chmod(0o000)
    try:
        assert (
            review_bridge.verify_worktree_relative_containment(
                review_repo, "src/unreadable.py", for_result=False
            )
            is True
        )
    finally:
        unreadable.chmod(0o600)

    protected = tmp_path / "auth.json"
    protected.write_text('{"token":"synthetic"}\n', encoding="utf-8")
    hardlink = review_repo / "src" / "innocent.txt"
    os.link(protected, hardlink)
    opened_leaf: list[str] = []

    def audit(event: str, args: tuple[Any, ...]) -> None:
        if event == "open" and args and isinstance(args[0], (str, bytes, os.PathLike)):
            target = os.fsdecode(args[0])
            if (
                target == "innocent.txt"
                or target.endswith("/innocent.txt")
                or target.endswith("/auth.json")
            ):
                opened_leaf.append(target)

    sys.addaudithook(audit)
    assert (
        review_bridge.verify_worktree_relative_containment(
            review_repo, "src/innocent.txt", for_result=False
        )
        is True
    )
    assert opened_leaf == []
    # Positive control: a direct dir_fd open of the leaf is captured by the same hook.
    src_fd = os.open(review_repo / "src", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        probe_fd = os.open(
            "innocent.txt", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=src_fd
        )
        os.close(probe_fd)
    finally:
        os.close(src_fd)
    assert opened_leaf == ["innocent.txt"]

    # Symlink leaf (both live and dangling) must still fail closed.
    live_link = review_repo / "src" / "live_link.py"
    live_link.symlink_to(review_repo / "src" / "app.py")
    dangling_link = review_repo / "src" / "dangling_link.py"
    dangling_link.symlink_to(review_repo / "src" / "missing.py")
    for bad in ("src/live_link.py", "src/dangling_link.py"):
        with pytest.raises(types.InvalidInputError) as caught_req:
            review_bridge.verify_worktree_relative_containment(review_repo, bad, for_result=False)
        assert caught_req.value.exit_code == 2
        with pytest.raises(types.StateIOError) as caught_res:
            review_bridge.verify_worktree_relative_containment(review_repo, bad, for_result=True)
        assert caught_res.value.exit_code == 6


def test_l1_review_resolves_reflog_with_spaces_and_rejects_invalid_spaced_ref(
    v03_env: HermeticEnv, review_repo: Path, review_test_editor: tuple[Path, Path]
) -> None:
    run = _review_cli(review_repo, v03_env.env, "--base", "HEAD@{0 seconds ago}", "--head", "HEAD")
    assert run.returncode == 0, run.stderr
    diff = json.loads(review_test_editor[1].read_bytes())["request"]["diff"]
    assert diff == {
        "mode": "range",
        "base_ref": "HEAD@{0 seconds ago}",
        "head_ref": "HEAD",
        "paths": [],
    }
    review_test_editor[1].unlink()

    run_pos = _review_cli(review_repo, v03_env.env, "HEAD@{0 seconds ago}..HEAD")
    assert run_pos.returncode == 0, run_pos.stderr
    diff_pos = json.loads(review_test_editor[1].read_bytes())["request"]["diff"]
    assert diff_pos == {
        "mode": "range",
        "base_ref": "HEAD@{0 seconds ago}",
        "head_ref": "HEAD",
        "paths": [],
    }
    review_test_editor[1].unlink()

    _assert_cli_error(
        _review_cli(review_repo, v03_env.env, "--base", "main topic", "--head", "HEAD"),
        2,
        "invalid_git_ref",
    )
    assert not review_test_editor[1].exists()


def test_l1_review_older_git_resolves_ordinary_refs(
    v03_env: HermeticEnv, review_repo: Path, review_test_editor: tuple[Path, Path], tmp_path: Path
) -> None:
    env, git_log = _review_git_spy(v03_env.env, tmp_path, supports_no_lazy_fetch=False)
    with (review_repo / ".git/config").open("a") as cfg:
        cfg.write('[remote "review"]\n\tpromisor = false\n')
    run = _review_cli(review_repo, env, "HEAD..HEAD")
    assert run.returncode == 0, run.stderr
    refs = _ref_calls(_git_calls(git_log))
    assert len(refs) == 2
    assert all("--no-lazy-fetch" not in call["argv"] for call in refs)
    assert json.loads(review_test_editor[1].read_bytes())["request"]["diff"]["mode"] == "range"


def _review_in_process(
    monkeypatch: pytest.MonkeyPatch,
    env: dict[str, str],
    cwd: Path,
    *args: str,
) -> int:
    from sheba import cli as sheba_cli

    monkeypatch.setattr(sheba_cli, "_environment", lambda: env)
    return sheba_cli.main(["review", "-C", str(cwd), "--json", *args])


@pytest.mark.parametrize(
    ("selector", "error_code"),
    [
        ((), None),
        (("HEAD...HEAD",), None),
        (("missing-ref..HEAD",), "invalid_git_ref"),
        ((), "spawn_failed"),
    ],
    ids=["working-tree", "range", "git-failure", "editor-spawn-failure"],
)
def test_t071_review_restores_search_only_caller_cwd(
    selector: tuple[str, ...],
    error_code: str | None,
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    mux_evidence: MuxEvidence,
    tmp_path: Path,
) -> None:
    from sheba import cli

    caller = tmp_path / "search-only-caller"
    caller.mkdir(mode=0o700)
    original = caller.stat()
    env, git_log = _review_git_spy(v03_env.env, tmp_path)
    editor, editor_log = review_test_editor
    if error_code == "spawn_failed":
        editor.write_text(f"#!{tmp_path / 'missing-interpreter'}\n", encoding="utf-8")
    real_popen = subprocess.Popen
    editor_cwds = []

    def record_editor_cwd(argv, *args, **kwargs):
        if argv[0] == str(editor):
            editor_cwds.append(os.stat("."))
        return real_popen(argv, *args, **kwargs)

    capability = "review.direct.search_only_caller_cwd"
    with (
        monkeypatch.context() as patch_context,
        _search_only_directory(caller, mux_evidence, capability),
    ):
        patch_context.chdir(caller)
        patch_context.setattr(cli, "_environment", lambda: env)
        patch_context.setattr(subprocess, "Popen", record_editor_cwd)
        code = cli.main(["review", "--cwd", str(review_repo), "--wait", "--json", *selector])
        assert os.path.samestat(os.stat("."), original)

    printed = capsys.readouterr()
    assert not _review_files(env)
    refs = _ref_calls(_git_calls(git_log))
    if selector:
        assert refs and all(call["cwd"] == str(review_repo / ".git") for call in refs)
    else:
        assert not refs

    if error_code == "invalid_git_ref":
        assert not editor_cwds
    else:
        (editor_cwd,) = editor_cwds
        assert os.path.samestat(editor_cwd, review_repo.stat())
    if error_code is not None:
        assert code == (5 if error_code == "spawn_failed" else 2), printed.err
        assert not printed.out
        assert json.loads(printed.err)["error"]["code"] == error_code
        assert not editor_log.exists()
    else:
        assert code == 0 and not printed.err, printed.err
        assert json.loads(printed.out)["status"] == "submitted"
        invocation = json.loads(editor_log.read_bytes())
        target = review_repo.stat()
        assert invocation["cwd_identity"] == [target.st_dev, target.st_ino]
        assert invocation["request"]["diff"]["mode"] == ("range" if selector else "working_tree")


@pytest.mark.parametrize("control_tty", [False, True])
@pytest.mark.parametrize("as_json", [False, True])
def test_l1_review_direct_reattaches_piped_annotations(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    control_tty: bool,
    as_json: bool,
) -> None:
    argv = [sys.executable, "-m", "sheba", "review", "-C", str(review_repo), "--annotations", "-"]
    if as_json:
        argv.append("--json")
    annotations = [_review_annotation_wire()]
    stdin = json.dumps(annotations).encode()
    if control_tty:
        run = run_in_controlling_pty(
            argv, env=v03_env.env, cwd=review_repo, stdin_bytes=stdin, redirect_stdout=as_json
        )
        assert b"review editor stdout" in run.pty_output
        tty = [True, True, as_json]
    else:
        run = subprocess.run(
            argv,
            input=stdin,
            env=v03_env.env,
            cwd=review_repo,
            start_new_session=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        tty = [False, False, False]
        assert b"review editor stdout" not in run.stdout
    assert run.returncode == 0, run.stderr
    if as_json:
        assert json.loads(run.stdout)["status"] == "submitted"
        assert b"\x1b" not in run.stdout
        assert run.stderr == b""
    else:
        assert b"submitted" in run.stdout.lower()
    observed = json.loads(review_test_editor[1].read_bytes())
    assert observed["tty"] == tty
    assert observed["request"]["annotations"] == annotations


def test_l1_review_direct_spawn_failure_cleans_request(
    v03_env: HermeticEnv, review_repo: Path, review_test_editor: tuple[Path, Path]
) -> None:
    editor, log = review_test_editor
    editor.write_text("invalid executable format", encoding="utf-8")
    _assert_cli_error(_review_cli(review_repo, v03_env.env), 5, "spawn_failed")
    assert not log.exists()
    assert not _review_files(v03_env.env)


@pytest.mark.parametrize(
    ("outcome", "status", "cleanup_failure"),
    [
        (types.VisibleRunStatus.SPAWN_FAILED, 5, None),
        (types.VisibleRunStatus.CLOSED_EXTERNALLY, 6, None),
        (types.VisibleRunStatus.SERVER_DISCONNECTED, 6, None),
        (types.VisibleRunStatus.INDETERMINATE, 6, None),
        (types.VisibleRunStatus.SPAWN_FAILED, 5, mux_base.MuxCleanupFailure.PANE_REMAINS),
        (types.VisibleRunStatus.EXITED, 0, mux_base.MuxCleanupFailure.PANE_REMAINS),
    ],
)
def test_l1_review_mux_wait_outcome_matrix(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    outcome: types.VisibleRunStatus,
    status: int,
    cleanup_failure: mux_base.MuxCleanupFailure | None,
) -> None:
    from sheba import mux

    seen: list[Path] = []
    fake = mux_base.FakeMuxAdapter()

    def run_visible(argv, cwd, *, target_mode, wait, **kwargs):
        assert target_mode is types.MuxTargetMode.WINDOW
        assert wait is True
        assert isinstance(cwd, safeio.PinnedDirectory) and cwd.fd is not None
        assert os.path.samestat(os.fstat(cwd.fd), review_repo.stat())
        request = json.loads(Path(argv[1]).read_bytes())
        result = Path(request["result_path"])
        result.write_text(json.dumps(_review_result_wire(session_id=request["session_id"])))
        result.chmod(0o600)
        seen.append(result)
        return None, mux_base.VisibleRunOutcome(
            outcome, None, exit_code=0 if status == 0 else None, cleanup_failure=cleanup_failure
        )

    monkeypatch.setattr(fake, "run_visible", run_visible)
    monkeypatch.setattr(mux, "create_mux_adapter", lambda *a, **kw: (fake, fake.selection_source))
    code = _review_in_process(monkeypatch, v03_env.env, review_repo, "--target", "window", "--wait")
    printed = capsys.readouterr()
    assert code == status, printed.err
    assert len(seen) == 1
    diagnostic = json.loads(printed.err)
    if status == 0:
        assert cleanup_failure is not None
        assert diagnostic["warning"]["code"] == cleanup_failure.value
        assert json.loads(printed.out)["status"] == "submitted"
        assert not _review_files(v03_env.env)
    else:
        assert not printed.out
        assert diagnostic["error"]["code"] == outcome.value
        if cleanup_failure is not None:
            assert cleanup_failure.message in diagnostic["error"]["message"]
        assert _review_files(v03_env.env) == seen


@pytest.mark.parametrize(
    ("target", "failure"),
    [
        ("pane", None),
        ("window", None),
        ("pane", types.HostUnavailableError),
        ("window", types.StateIOError),
    ],
)
def test_l1_review_detached_mux_ownership_and_redaction(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    target: str,
    failure: type[types.ShebaError] | None,
) -> None:
    from sheba import mux

    editor, _ = review_test_editor
    v03_env.write_host_toml(_CONFIG_V1 + _review_wrapper_config(str(editor), target="pane"))
    secret_socket = "1a" * 20
    fake = mux_base.FakeMuxAdapter(server_instance=f"/tmp/{secret_socket}:42")
    entry = f"open_{target}"
    real_open = getattr(fake, entry)

    def open_target(argv, cwd, **kwargs):
        request = Path(argv[1])
        assert request.is_file()
        assert stat.S_IMODE(request.stat().st_mode) == 0o600
        if failure is not None:
            raise failure("editor launch failed", code="fake_launch_failure")
        return real_open(argv, cwd, **kwargs)

    monkeypatch.setattr(fake, entry, open_target)
    monkeypatch.setattr(mux, "create_mux_adapter", lambda *a, **kw: (fake, fake.selection_source))
    cli_options = ["--target", target] if target == "window" else []
    code = _review_in_process(monkeypatch, v03_env.env, review_repo, *cli_options)
    printed = capsys.readouterr()
    if failure is not None:
        assert code == failure.exit_code, printed.err
        assert not printed.out
        assert json.loads(printed.err)["error"]["code"] == "fake_launch_failure"
        assert not _review_files(v03_env.env)
        return

    assert code == 0, printed.err
    assert not printed.err
    assert secret_socket not in printed.out
    report = json.loads(printed.out)
    assert set(report) == {
        "schema_version",
        "session_id",
        "target_mode",
        "request_path",
        "result_path",
        "pane_id",
    }
    assert report["schema_version"] == 1 and report["target_mode"] == target
    assert report["pane_id"]["server_instance"] == "/tmp/<redacted>:42"
    request = Path(report["request_path"])
    assert _review_files(v03_env.env) == [request]
    assert stat.S_IMODE(request.stat().st_mode) == 0o600
    assert stat.S_IMODE(request.parent.stat().st_mode) == 0o700
    payload = json.loads(request.read_bytes())
    assert payload["session_id"] == report["session_id"]
    assert payload["result_path"] == report["result_path"]


@pytest.mark.parametrize("target", ["direct", "pane", "window"])
def test_l1_review_uses_pinned_root_and_final_cwd_scrubbing(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    target: str,
) -> None:
    from sheba import mux

    editor, log = review_test_editor
    v03_env.write_host_toml(
        _CONFIG_V1 + _review_wrapper_config(str(editor)) + _LIVE_PRIVATE_PROVIDERS
    )
    env = v03_env.env | {
        "CALLER_SECRET_KEY": _SECRET_LABEL,
        "CALLER_ONLY_PUBLIC": MARKER_CALLER_ENV,
    }
    original_cwd = Path.cwd()
    root_stat = review_repo.stat()
    cwd_stat = (review_repo / "src").stat()
    inspected_fds = []
    real_inspect = git_identity.inspect_worktree_state_at_fd

    def inspect(fd: int, path: str) -> git_identity.WorktreeState:
        if path == str(review_repo / "src"):
            assert os.path.samestat(os.fstat(fd), cwd_stat)
            inspected_fds.append(fd)
        return real_inspect(fd, path)

    real_popen = subprocess.Popen

    def popen(argv, *args, **kwargs):
        if argv[0] == str(editor):
            assert inspected_fds
            assert os.path.samestat(os.fstat(inspected_fds[0]), cwd_stat)
            assert os.path.samestat(os.stat("."), root_stat)
            assert kwargs["env"]["CALLER_ONLY_PUBLIC"] == MARKER_CALLER_ENV
            assert "CALLER_SECRET_KEY" not in kwargs["env"]
        return real_popen(argv, *args, **kwargs)

    fake = mux_base.FakeMuxAdapter()

    def run_visible(argv, cwd, *, target_mode, wait, env, scrub_env_names):
        assert wait is True
        assert target_mode is types.MuxTargetMode(target)
        assert isinstance(cwd, safeio.PinnedDirectory) and cwd.fd is not None
        assert os.path.samestat(os.fstat(cwd.fd), root_stat)
        assert "CALLER_SECRET_KEY" in scrub_env_names
        # Model the mux handoff through the same still-live descriptor received by the adapter.
        saved = os.open(".", os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fchdir(cwd.fd)
            child = subprocess.Popen(
                argv,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        finally:
            os.fchdir(saved)
            os.close(saved)
        rc = child.wait(timeout=5)
        return None, mux_base.VisibleRunOutcome(types.VisibleRunStatus.EXITED, None, exit_code=rc)

    monkeypatch.setattr(git_identity, "inspect_worktree_state_at_fd", inspect)
    monkeypatch.setattr(subprocess, "Popen", popen)
    monkeypatch.setattr(fake, "run_visible", run_visible)
    monkeypatch.setattr(mux, "create_mux_adapter", lambda *a, **kw: (fake, fake.selection_source))
    rc = _review_in_process(monkeypatch, env, review_repo / "src", "--target", target, "--wait")
    printed = capsys.readouterr()
    assert Path.cwd() == original_cwd
    assert rc == 0, printed.err
    assert json.loads(printed.out)["status"] == "submitted"
    observed = json.loads(log.read_bytes())
    assert observed["caller_env"] == MARKER_CALLER_ENV
    assert observed["private_env_present"] is False
    assert observed["cwd_identity"] == [root_stat.st_dev, root_stat.st_ino]


def test_l1_review_cleanup_leaves_replaced_inodes(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    real_unlink = safeio.unlink_at_if_same_inode
    calls: list[str] = []

    def replace_before_unlink(dir_fd: int, name: str, expected: os.stat_result) -> bool:
        assert os.path.samestat(os.stat(name, dir_fd=dir_fd, follow_symlinks=False), expected)
        assert stat.S_IMODE(expected.st_mode) == 0o600
        os.rename(name, name + ".old", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dir_fd)
        with os.fdopen(fd, "w") as stream:
            stream.write("replacement")
        calls.append(name)
        return real_unlink(dir_fd, name, expected)

    monkeypatch.setattr(safeio, "unlink_at_if_same_inode", replace_before_unlink)
    code = _review_in_process(monkeypatch, v03_env.env, review_repo)
    printed = capsys.readouterr()
    assert code == 0, printed.err
    assert json.loads(printed.out)["status"] == "submitted"
    files = _review_files(v03_env.env)
    assert len(files) == 2 and sorted(calls) == sorted(file.name for file in files)
    assert all(file.read_text() == "replacement" for file in files)


# T021: Real Neovim hooks, controlling terminal, and isolated mux servers.


def _configure_review_nvim(
    henv: HermeticEnv,
    plugin: ReviewPluginFixtures,
    nvim: Path,
    hook: str,
    *,
    headless: bool = False,
    mux_config: str = "",
    stdio_probe: Path | None = None,
) -> None:
    executable = plugin.wrapper_binary if hook == "argv_template" else nvim
    if stdio_probe is not None:
        executable = _write_exec_script(
            henv.root / "observe-review-stdio",
            f"""
import json, os, sys
with open({str(stdio_probe)!r}, "w") as stream:
    json.dump([os.isatty(fd) for fd in (0, 1, 2)], stream)
os.execv({str(executable)!r}, [{str(executable)!r}, *sys.argv[1:]])
""",
        )
    if hook == "argv_template":
        flags = ("--headless", "--request") if headless else ("--request",)
        section = _review_wrapper_config(str(executable), *flags)
    else:
        if headless:
            executable = _write_exec_script(
                henv.root / "headless-nvim",
                f"import os, sys\nos.execv({str(executable)!r}, "
                f"[{str(executable)!r}, '--headless', *sys.argv[1:]])\n",
            )
        field, value = (
            ("module", plugin.lua_module)
            if hook == "lua_module"
            else ("command", plugin.ex_command)
        )
        section = (
            f'[review_plugin]\nmode = "{hook}"\n{field} = "{value}"\n'
            f"nvim_binary = {json.dumps(str(executable))}\n"
        )
    henv.write_host_toml(_CONFIG_V1 + mux_config + section)


def _review_nvim_probe(plugin: ReviewPluginFixtures, probe_path: Path) -> None:
    (plugin.nvim_config_dir / "init.lua").write_text(
        f"""
vim.o.shadafile = "NONE"
local hook = require("{plugin.lua_module}")
local invoke = hook.open
hook.open = function(path)
  local request = assert(io.open(path, "rb"))
  local data = vim.json.decode(request:read("*a"))
  request:close()
  local probe = assert(io.open({json.dumps(str(probe_path))}, "w"))
  probe:write(vim.json.encode({{
    annotations = data.annotations,
    cwd = vim.uv.cwd(),
    caller_env = vim.env.CALLER_ONLY_PUBLIC,
    private_env_present = vim.env.CALLER_SECRET_KEY ~= nil,
  }}))
  probe:close()
  invoke(path)
end
""",
        encoding="utf-8",
    )


def _assert_review_nvim_invocation(
    plugin: ReviewPluginFixtures, runtime: Path, hook: str, session_id: str | None = None
) -> tuple[Path, Path]:
    invocations = plugin.read_invocations()
    assert len(invocations) == 1, invocations
    invocation = invocations[0]
    assert invocation["hook_mode"] == hook
    request_path = Path(str(invocation["request_path"]))
    match = re.fullmatch(r"(rev_[0-9a-f]{24})\.request\.json", request_path.name)
    assert match is not None
    assert request_path.parent == runtime / "sheba" / "reviews"
    if session_id is not None:
        assert match[1] == session_id
    assert stat.S_IMODE(request_path.parent.stat().st_mode) == 0o700
    assert not os.path.lexists(request_path)
    if hook == "lua_module":
        assert invocation["review_env"] == {
            "SHEBA_REVIEW_REQUEST": str(request_path),
            "SHEBA_REVIEW_MODULE": plugin.lua_module,
        }
    elif hook == "ex_command":
        assert invocation["review_env"] == {
            "SHEBA_REVIEW_REQUEST": str(request_path),
            "SHEBA_REVIEW_CMD": plugin.ex_command,
        }
    elif hook == "argv_template":
        assert invocation["review_env"] == {
            "SHEBA_REVIEW_REQUEST": str(request_path),
            "SHEBA_REVIEW_MODULE": plugin.lua_module,
        }
    return request_path, request_path.with_name(f"{match[1]}.result.json")


def _record_review_pass(evidence: MuxEvidence, capability: str, detail: str) -> None:
    evidence.record(capability, types.ExecutionStatus.PASS, types.CapabilityState.PASSED, detail)


def test_l2_review_cwd_below_search_only_directory(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_plugin_fixtures: ReviewPluginFixtures,
    special_runtime_dir: Path,
    nvim_binary: Path,
    mux_evidence: MuxEvidence,
) -> None:
    ancestor = review_repo / "searchable"
    cwd = ancestor / "nested" / "project"
    cwd.mkdir(parents=True)
    plugin = review_plugin_fixtures
    hook = "lua_module"
    plugin.configure("submitted", hook_mode=hook)
    _configure_review_nvim(v03_env, plugin, nvim_binary, hook, headless=True)
    env = v03_env.env | {"XDG_RUNTIME_DIR": str(special_runtime_dir)}
    capability = "review.headless.search_only_ancestor"
    with _search_only_directory(ancestor, mux_evidence, capability):
        run = run_sheba_subprocess(
            ["review", "--cwd", str(cwd), "--wait", "--json"], env=env, cwd=review_repo
        )
        assert run.returncode == 0, run.stderr
        assert not run.stderr
        result = json.loads(run.stdout)
        assert result["status"] == "submitted"
        _, result_path = _assert_review_nvim_invocation(
            plugin, special_runtime_dir, hook, result["session_id"]
        )
        assert not os.path.lexists(result_path)
    _record_review_pass(
        mux_evidence, capability, "Invoked the configured Neovim hook from a nested --cwd"
    )


@pytest.mark.parametrize(
    "unsafe", [None, "diff", "focus", "annotation", "annotation-file", "comment"]
)
def test_l2_review_known_paths_through_search_only_ancestors(
    unsafe: str | None,
    v03_env: HermeticEnv,
    review_repo: Path,
    review_plugin_fixtures: ReviewPluginFixtures,
    nvim_binary: Path,
    mux_evidence: MuxEvidence,
) -> None:
    ancestor = review_repo / "searchable"
    inner = ancestor / "inner"
    inner.mkdir(parents=True)
    leaf = "searchable/inner/file.py"
    (review_repo / leaf).touch()
    (ancestor / "alias").symlink_to(inner, target_is_directory=True)
    linked = "searchable/alias/file.py"
    annotations = [_review_annotation_wire(path=linked if unsafe == "annotation" else leaf)]
    for parent in (ancestor, inner):
        (parent / "notes.json").write_text(json.dumps(annotations))
    comments = _review_result_wire()["comments"]
    comments[0]["path"] = linked if unsafe == "comment" else leaf
    plugin = review_plugin_fixtures
    plugin.configure("submitted", comments=comments)
    _configure_review_nvim(v03_env, plugin, nvim_binary, "lua_module", headless=True)
    capability = f"review.search_only_paths.{unsafe or 'submitted'}"
    with _search_only_directory(ancestor, mux_evidence, capability):
        run = _review_cli(
            review_repo,
            v03_env.env,
            "--path",
            linked if unsafe == "diff" else leaf,
            "--focus",
            f"{linked if unsafe == 'focus' else leaf}:1:1",
            "--annotations",
            "searchable/alias/notes.json"
            if unsafe == "annotation-file"
            else "searchable/notes.json",
        )
        if unsafe is None:
            assert run.returncode == 0 and not run.stderr, run.stderr
            result = json.loads(run.stdout)
            assert result["status"] == "submitted" and result["comments"] == comments
            assert len(plugin.read_invocations()) == 1
            assert not _review_files(v03_env.env)
        elif unsafe == "comment":
            _assert_cli_error(run, 6, "invalid_review_result")
            [result_path] = _review_files(v03_env.env)
            assert result_path.name.endswith(".result.json")
            assert stat.S_IMODE(result_path.stat().st_mode) == 0o600
            assert json.loads(result_path.read_bytes())["comments"] == comments
        else:
            code = (
                "invalid_review_annotations"
                if unsafe == "annotation-file"
                else "invalid_review_path"
            )
            _assert_cli_error(run, 2, code)
            assert not plugin.read_invocations()
            assert not _review_files(v03_env.env)
    _record_review_pass(mux_evidence, capability, "Checked known paths beneath mode 0100")


@pytest.mark.parametrize("hook", ["lua_module", "ex_command", "argv_template"])
def test_l2_review_headless_hooks_round_trip(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_plugin_fixtures: ReviewPluginFixtures,
    special_runtime_dir: Path,
    nvim_binary: Path,
    mux_evidence: MuxEvidence,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    hook: str,
) -> None:
    plugin = review_plugin_fixtures
    plugin.configure("submitted", hook_mode=hook, comments=_review_result_wire()["comments"])
    _configure_review_nvim(v03_env, plugin, nvim_binary, hook, headless=True)
    env = v03_env.env | {"XDG_RUNTIME_DIR": str(special_runtime_dir)}
    cleaned: set[str] = set()
    real_unlink = safeio.unlink_at_if_same_inode

    def record_unlink(dir_fd: int, name: str, expected: os.stat_result) -> bool:
        if name.endswith((".request.json", ".result.json")):
            found = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            assert os.path.samestat(found, expected)
            assert (stat.S_IMODE(found.st_mode), found.st_uid, found.st_nlink) == (
                0o600,
                os.geteuid(),
                1,
            )
            assert not any(".tmp." in sibling for sibling in os.listdir(dir_fd))
            cleaned.add(name)
        return real_unlink(dir_fd, name, expected)

    monkeypatch.setattr(safeio, "unlink_at_if_same_inode", record_unlink)
    code = _review_in_process(monkeypatch, env, review_repo)
    printed = capsys.readouterr()
    assert code == 0, printed.err
    assert not printed.err
    result = json.loads(printed.out)
    assert result == _review_result_wire(session_id=result["session_id"], summary="Looks good.")
    request_path, result_path = _assert_review_nvim_invocation(
        plugin, special_runtime_dir, hook, result["session_id"]
    )
    assert cleaned == {request_path.name, result_path.name}
    assert not os.path.lexists(result_path)
    _record_review_pass(
        mux_evidence, f"review.headless.{hook}", "Exact path and private round trip"
    )


@pytest.mark.parametrize("hook", ["lua_module", "ex_command", "argv_template"])
@pytest.mark.parametrize("as_json", [False, True])
def test_l2_review_neovim_controlling_pty_with_piped_annotations(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_plugin_fixtures: ReviewPluginFixtures,
    special_runtime_dir: Path,
    nvim_binary: Path,
    mux_evidence: MuxEvidence,
    hook: str,
    as_json: bool,
) -> None:
    plugin = review_plugin_fixtures
    plugin.configure("submitted", hook_mode=hook)
    stdio = v03_env.root / "review-stdio.json"
    _configure_review_nvim(v03_env, plugin, nvim_binary, hook, stdio_probe=stdio)
    env = v03_env.env | {"XDG_RUNTIME_DIR": str(special_runtime_dir)}
    probe = v03_env.root / "nvim-probe.json"
    _review_nvim_probe(plugin, probe)
    argv = [sys.executable, "-m", "sheba", "review", "-C", str(review_repo), "--annotations", "-"]
    if as_json:
        argv.append("--json")
    annotations = [_review_annotation_wire()]
    run = run_in_controlling_pty(
        argv,
        env=env,
        cwd=review_repo,
        stdin_bytes=json.dumps(annotations).encode(),
        redirect_stdout=as_json,
    )
    assert run.returncode == 0, (run.stderr, run.pty_output)
    assert b"\x1b" in run.pty_output
    assert json.loads(stdio.read_bytes()) == [True, True, as_json]
    if as_json:
        assert b"\x1b" not in run.stdout
        result = json.loads(run.stdout)
        assert result["status"] == "submitted"
        session_id = result["session_id"]
        assert not run.stderr
    else:
        assert b"submitted" in run.stdout.lower()
        session_id = None
    observed = json.loads(probe.read_bytes())
    assert observed["annotations"] == annotations
    _, result_path = _assert_review_nvim_invocation(plugin, special_runtime_dir, hook, session_id)
    assert not os.path.lexists(result_path)
    output = "json" if as_json else "text"
    _record_review_pass(
        mux_evidence, f"review.pty.{hook}.{output}", "Piped annotations with Neovim on /dev/tty"
    )


@pytest.mark.parametrize("hook", ["lua_module", "ex_command", "argv_template"])
@pytest.mark.parametrize(
    "action",
    [
        "closed_without_result",
        "nonzero",
        "corrupt_json",
        "wrong_session",
        "mode_0644",
        "symlink",
        "dangling_symlink",
        "hardlink",
        "fifo",
        "escaping_comment",
    ],
)
def test_l2_review_headless_result_rejections_and_clean_close(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_plugin_fixtures: ReviewPluginFixtures,
    special_runtime_dir: Path,
    nvim_binary: Path,
    mux_evidence: MuxEvidence,
    hook: str,
    action: str,
) -> None:
    plugin = review_plugin_fixtures
    plugin.configure(action, hook_mode=hook, exit_code=9, write_valid_before_nonzero=True)
    _configure_review_nvim(v03_env, plugin, nvim_binary, hook, headless=True)
    env = v03_env.env | {"XDG_RUNTIME_DIR": str(special_runtime_dir)}
    run = _review_cli(review_repo, env)
    if action == "closed_without_result":
        assert run.returncode == 0, run.stderr
        assert not run.stderr
        result = json.loads(run.stdout)
        assert result == _review_result_wire(
            status="cancelled",
            reason="closed_without_result",
            summary=None,
            comments=[],
            session_id=result["session_id"],
        )
        _, result_path = _assert_review_nvim_invocation(
            plugin, special_runtime_dir, hook, result["session_id"]
        )
        assert not os.path.lexists(result_path)
        disposition = "returned cancelled with closed_without_result"
    else:
        reason = "editor_failed" if action == "nonzero" else "invalid_review_result"
        _assert_cli_error(run, 6, reason)
        _, result_path = _assert_review_nvim_invocation(plugin, special_runtime_dir, hook)
        assert _review_files(env) == [result_path]
        info = result_path.lstat()
        if action == "corrupt_json":
            assert result_path.read_bytes() == b"{corrupt json"
        elif action == "wrong_session":
            assert json.loads(result_path.read_bytes())["session_id"] == "rev_" + "f" * 24
        elif action == "escaping_comment":
            assert json.loads(result_path.read_bytes())["comments"][0]["path"] == "../outside.txt"
        elif action == "mode_0644":
            assert stat.S_IMODE(info.st_mode) == 0o644
        elif action in {"symlink", "dangling_symlink"}:
            assert stat.S_ISLNK(info.st_mode)
            suffix = ".target" if action == "symlink" else ".missing_target"
            assert os.readlink(result_path) == str(result_path) + suffix
            assert result_path.exists() == (action == "symlink")
        elif action == "hardlink":
            assert info.st_nlink == 2
        elif action == "fifo":
            assert stat.S_ISFIFO(info.st_mode)
        elif action == "nonzero":
            assert json.loads(result_path.read_bytes())["status"] == "submitted"
        disposition = f"returned {reason} and preserved the {action} result"
    _record_review_pass(
        mux_evidence,
        f"review.headless.{hook}.{action}",
        f"{hook} exited with Sheba status {run.returncode} and {disposition}",
    )


def _review_display_clients(server: FixtureMuxServer, backend: str, session_id: str) -> set[str]:
    if backend == "tmux":
        clients = server.run("list-clients", "-t", session_id, "-F", "#{client_name}")
        assert clients.returncode == 0, clients.stderr
        return set(clients.stdout.splitlines())
    clients = server.run("client", "ls", "--all", "--session", session_id, "--json")
    assert clients.returncode == 0, clients.stderr
    return {
        client["client_id"]
        for client in json.loads(clients.stdout)["clients"] or []
        if client["connection_state"] == "connected"
        and session_id in (client.get("session_ids") or [])
    }


@contextmanager
def _start_review_display(
    server: FixtureMuxServer, backend: str, session_id: str
) -> Iterator[subprocess.Popen[bytes]]:
    if backend == "tmux":
        with subprocess.Popen(
            [*server.command, "-C", "attach-session", "-t", session_id],
            env=server.env,
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        ) as client:
            try:
                yield client
            finally:
                if client.poll() is None:
                    client.kill()
        return

    import fcntl
    import pty
    import termios

    listing = server.run("block", "ls", "-s", session_id, "--json")
    assert listing.returncode == 0, listing.stderr
    [block] = json.loads(listing.stdout)["blocks"]
    master, slave = pty.openpty()

    def controlling_tty() -> None:
        os.setsid()
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

    try:
        termios.tcsetwinsize(slave, (24, 80))
        with subprocess.Popen(
            [*server.command, "attach", block["block_id"]],
            env=server.env | {"TERM": "xterm-256color"},
            stdin=slave,
            stdout=slave,
            stderr=slave,
            preexec_fn=controlling_tty,
        ) as client:
            try:
                yield client
            finally:
                if client.poll() is None:
                    client.kill()
    finally:
        os.close(slave)
        os.close(master)


@pytest.mark.parametrize(
    ("backend", "hook", "observe_display"),
    [
        *[
            pytest.param(backend, hook, backend == "tmux", id=f"{backend}-{hook}")
            for backend in ("rex", "tmux")
            for hook in ("lua_module", "ex_command", "argv_template")
        ],
        pytest.param("rex", "lua_module", True, id="rex-display"),
    ],
)
def test_l2_review_mux_wait_round_trip(
    v03_env: HermeticEnv,
    review_repo: Path,
    special_runtime_dir: Path,
    mux_evidence: MuxEvidence,
    request: pytest.FixtureRequest,
    backend: str,
    hook: str,
    observe_display: bool,
) -> None:
    capability = (
        "review.rex.display_detachment"
        if backend == "rex" and observe_display
        else f"review.{backend}.pty.{hook}"
    )
    mux_evidence.require_binary(backend, capability=capability)
    nvim_binary = mux_evidence.require_binary("nvim", capability=capability)
    plugin: ReviewPluginFixtures = request.getfixturevalue("review_plugin_fixtures")
    factory = request.getfixturevalue(f"{backend}_server_factory")
    server: FixtureMuxServer = factory(
        session_name="review", env_overrides={"CALLER_SECRET_KEY": MARKER_SERVER_ENV}
    )
    if backend == "rex" and observe_display:
        help_result = server.run("attach", "--help")
        if help_result.returncode or not re.search(
            r"(?m)^\s+rex attach(?: |$)", help_result.stdout
        ):
            mux_evidence.blocked(
                capability, "Installed Rex CLI has no terminal display attach command"
            )

    ready, release = v03_env.root / "ready", v03_env.root / "release"
    stdio = v03_env.root / "review-stdio.json"
    plugin.configure("wait_sentinel", hook_mode=hook, ready_file=ready, release_file=release)
    _configure_review_nvim(
        v03_env,
        plugin,
        nvim_binary,
        hook,
        mux_config=(
            f'[mux.{backend}]\nsocket = "{server.socket_path}"\nsession = "{server.session_name}"\n'
            + _LIVE_PRIVATE_PROVIDERS
        ),
        stdio_probe=stdio,
    )
    probe = v03_env.root / "nvim-mux.json"
    _review_nvim_probe(plugin, probe)
    env = v03_env.env | {
        "XDG_RUNTIME_DIR": str(special_runtime_dir),
        "CALLER_SECRET_KEY": _SECRET_LABEL,
        "CALLER_ONLY_PUBLIC": MARKER_CALLER_ENV,
    }
    review = None
    with ExitStack() as stack:
        display = None
        if observe_display:
            if backend == "rex":
                sessions = server.run("session", "ls", "--json")
                assert sessions.returncode == 0, sessions.stderr
                [session] = json.loads(sessions.stdout)["sessions"]
                assert session["label"] == server.session_name
                session_id = session["session_id"]
            else:
                session_id = _tmux_test_value(server, "display-message", "-p", "#{session_id}")
            prior = _review_display_clients(server, backend, session_id)
            display = stack.enter_context(_start_review_display(server, backend, session_id))
            deadline = time.monotonic() + 8
            while not (attached := _review_display_clients(server, backend, session_id) - prior):
                assert display.poll() is None and time.monotonic() < deadline, (
                    "client did not attach"
                )
                time.sleep(0.025)
            assert len(attached) == 1

        target = "pane" if backend == "rex" else "window"
        review = stack.enter_context(
            subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "sheba",
                    "review",
                    "-C",
                    str(review_repo),
                    "--target",
                    target,
                    "--backend",
                    backend,
                    "--wait",
                    "--json",
                ],
                cwd=review_repo.parent,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
        )

        def stop_review() -> None:
            release.touch()
            if review.poll() is None:
                review.kill()
            review.communicate(timeout=5)

        stack.callback(stop_review)
        deadline = time.monotonic() + 12
        while not ready.exists():
            if review.poll() is not None:
                raise AssertionError(review.communicate())
            assert time.monotonic() < deadline, "host-local Neovim did not start"
            time.sleep(0.025)
        assert review.poll() is None
        if display is not None:
            assert attached <= _review_display_clients(server, backend, session_id)
            if backend == "tmux":
                assert display.stdin is not None
                display.stdin.write(b"detach-client\n")
                display.stdin.flush()
            else:
                display.terminate()
            display.wait(timeout=5)
            deadline = time.monotonic() + 5
            while attached & _review_display_clients(server, backend, session_id):
                assert time.monotonic() < deadline, "client did not detach"
                time.sleep(0.025)
        assert review.poll() is None
        [invocation] = plugin.read_invocations()
        os.kill(int(invocation["pid"]), 0)
        [live_request] = (special_runtime_dir / "sheba" / "reviews").glob("*.request.json")
        assert live_request.is_file() and invocation["request_path"] == str(live_request)
        assert all(character in str(live_request) for character in "'\" |")
        observed = json.loads(probe.read_bytes())
        assert observed["cwd"] == str(review_repo)
        assert observed["caller_env"] == MARKER_CALLER_ENV
        assert observed["private_env_present"] is False
        assert json.loads(stdio.read_bytes()) == [True, True, True]
        release.touch()
        stdout, stderr = review.communicate(timeout=10)
        assert review.returncode == 0, (stdout, stderr)
        assert not stderr
        result = json.loads(stdout)
        assert result["status"] == "submitted"
        assert result["summary"] == "Completed after release."
        _, result_path = _assert_review_nvim_invocation(
            plugin, special_runtime_dir, hook, result["session_id"]
        )
        assert not os.path.lexists(result_path)
    _record_review_pass(
        mux_evidence,
        capability,
        "Submitted after display-client detachment"
        if observe_display
        else "Received the literal request path and submitted from host-local Neovim",
    )


# T025: Public CLI trust boundaries and exit-code matrix.

_T025_DIAGNOSTICS = ("check", "doctor")
_T025_MUX_COMMANDS = ("status", "open", "run")
_T025_WORKTREE_COMMANDS = (*_T025_MUX_COMMANDS, "review")


@pytest.fixture
def t025_cli(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> Callable[..., subprocess.CompletedProcess[str]]:
    from sheba import cli as sheba_cli

    def invoke(
        cwd: Path,
        env: dict[str, str],
        command: str,
        *options: str,
        file: str = "README.md",
    ) -> subprocess.CompletedProcess[str]:
        args = ["mux", command] if command in _T025_MUX_COMMANDS else [command]
        args.extend(("--cwd", str(cwd), "--json", *options))
        if command == "open":
            args.append(file)
        elif command == "run":
            args.extend(("--", "/bin/true"))
        with monkeypatch.context() as cli_env:
            cli_env.setattr(sheba_cli, "_environment", lambda: env)
            code = sheba_cli.main(args)
        output = capsys.readouterr()
        return subprocess.CompletedProcess(args, code, output.out, output.err)

    return invoke


def _t025_metadata(info: os.stat_result) -> list[int]:
    return [
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_gid,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    ]


def _t025_tree_snapshot(*roots: Path) -> dict[Path, list[int]]:
    return {
        path: _t025_metadata(path.lstat())
        for root in roots
        for path in (root, *root.rglob("*"))
        if os.path.lexists(path)
    }


@pytest.fixture
def t025_launch_probe(
    v03_env: HermeticEnv, tmp_path: Path, short_socket_dir: Path
) -> Iterator[tuple[Path, Path, Path]]:
    log = tmp_path / "launch-probe.log"
    probe = _write_exec_script(
        tmp_path / "launch-probe",
        f"from pathlib import Path\nPath({str(log)!r}).touch()\nraise SystemExit(1)\n",
    )
    endpoint = short_socket_dir / "rex.sock"
    with _bind_private_unix_socket(endpoint):
        v03_env.write_host_toml(
            _CONFIG_V1
            + f'[mux]\nbackend = "rex"\neditor_binary = "{probe}"\n'
            + f'[mux.rex]\nbinary = "{probe}"\nsocket = "{endpoint}"\n'
            + f'[mux.tmux]\nbinary = "{probe}"\nsocket = "{endpoint}"\n'
            + _review_wrapper_config(str(probe))
        )
        yield probe, log, endpoint


@pytest.mark.parametrize("command", (*_T025_DIAGNOSTICS, *_T025_WORKTREE_COMMANDS))
@pytest.mark.parametrize("layer", ["global", "project"])
@pytest.mark.parametrize("table", ["mux", "mux.rex", "mux.tmux", "review_plugin"])
def test_t025_machine_only_tables_are_rejected_from_untrusted_layers(
    v03_env: HermeticEnv,
    review_repo: Path,
    t025_cli: Callable[..., subprocess.CompletedProcess[str]],
    t025_launch_probe: tuple[Path, Path, Path],
    command: str,
    layer: str,
    table: str,
) -> None:
    probe, launch_log, endpoint = t025_launch_probe
    sections = {
        "mux": f'[mux]\nbackend = "tmux"\neditor_binary = "{probe}"\n',
        "mux.rex": f'[mux.rex]\nbinary = "{probe}"\nsocket = "{endpoint}"\n',
        "mux.tmux": f'[mux.tmux]\nbinary = "{probe}"\nsocket = "{endpoint}"\n',
        "review_plugin": _review_wrapper_config(str(probe), target="pane"),
    }
    contents = _CONFIG_V1 + sections[table]
    if layer == "global":
        v03_env.write_global_config(contents)
    else:
        (review_repo / "sheba.toml").write_text(contents, encoding="utf-8")

    roots = (Path(v03_env.env["XDG_RUNTIME_DIR"]), v03_env.xdg_state)
    before = _t025_tree_snapshot(*roots)
    run = t025_cli(review_repo, v03_env.env, command)
    _assert_cli_error(run, 2)
    assert "unknown key" in json.loads(run.stderr)["error"]["message"]
    assert not launch_log.exists()
    assert _t025_tree_snapshot(*roots) == before


@pytest.mark.parametrize("command", (*_T025_DIAGNOSTICS, *_T025_MUX_COMMANDS))
@pytest.mark.parametrize(
    "selector",
    [
        pytest.param("peer.invalid:4321", id="remote"),
        pytest.param("tcp://peer.invalid:4321", id="tcp"),
        pytest.param("http://peer.invalid/socket", id="http"),
        pytest.param("https://peer.invalid/socket", id="https"),
        pytest.param("rex.sock", id="relative"),
        "symlink",
        "loose-mode-0666",
        "loose-mode-0644",
        "loose-mode-0700",
    ],
)
def test_t025_rex_socket_rejected_before_backend_invocation(
    v03_env: HermeticEnv,
    review_repo: Path,
    t025_cli: Callable[..., subprocess.CompletedProcess[str]],
    t025_launch_probe: tuple[Path, Path, Path],
    command: str,
    selector: str,
) -> None:
    probe, launch_log, endpoint = t025_launch_probe
    if selector == "symlink":
        alias = endpoint.with_name("alias.sock")
        alias.symlink_to(endpoint)
        selector = str(alias)
    elif selector == "loose-mode-0666":
        endpoint.chmod(0o666)
        selector = str(endpoint)
    elif selector == "loose-mode-0644":
        endpoint.chmod(0o644)
        selector = str(endpoint)
    elif selector == "loose-mode-0700":
        endpoint.chmod(0o700)
        selector = str(endpoint)
    v03_env.write_host_toml(
        _CONFIG_V1
        + f'[mux]\nbackend = "rex"\neditor_binary = "{probe}"\n'
        + f'[mux.rex]\nbinary = "{probe}"\nsocket = {json.dumps(selector)}\n'
    )

    _assert_cli_error(t025_cli(review_repo, v03_env.env, command), 2)
    assert not launch_log.exists()
    assert not (Path(v03_env.env["XDG_RUNTIME_DIR"]) / "sheba").exists()


@pytest.mark.parametrize("command", (*_T025_DIAGNOSTICS, *_T025_MUX_COMMANDS))
@pytest.mark.parametrize("case", ["explicit-0660-in-0755-parent", "named-in-0755-parent"])
def test_t025_tmux_socket_loose_parent_rejected_before_backend_invocation(
    v03_env: HermeticEnv,
    review_repo: Path,
    t025_cli: Callable[..., subprocess.CompletedProcess[str]],
    t025_launch_probe: tuple[Path, Path, Path],
    command: str,
    case: str,
) -> None:
    probe, launch_log, endpoint = t025_launch_probe
    env = dict(v03_env.env)
    if case == "explicit-0660-in-0755-parent":
        endpoint.chmod(0o660)
        endpoint.parent.chmod(0o755)
        mux_tmux = f'[mux.tmux]\nbinary = "{probe}"\nsocket = {json.dumps(str(endpoint))}\n'
    else:
        tmux_root = endpoint.parent / "tmux-root"
        tmux_dir = tmux_root / f"tmux-{os.geteuid()}"
        tmux_dir.mkdir(parents=True)
        named_sock = tmux_dir / "dev"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
            srv.bind(str(named_sock))
            named_sock.chmod(0o660)
            tmux_dir.chmod(0o755)
            env["TMUX_TMPDIR"] = str(tmux_root)
            mux_tmux = f'[mux.tmux]\nbinary = "{probe}"\nsocket_name = "dev"\n'
            v03_env.write_host_toml(
                _CONFIG_V1 + f'[mux]\nbackend = "tmux"\neditor_binary = "{probe}"\n' + mux_tmux
            )
            _assert_cli_error(t025_cli(review_repo, env, command), 2)
            assert not launch_log.exists()
            return
    v03_env.write_host_toml(
        _CONFIG_V1 + f'[mux]\nbackend = "tmux"\neditor_binary = "{probe}"\n' + mux_tmux
    )
    _assert_cli_error(t025_cli(review_repo, env, command), 2)
    assert not launch_log.exists()


@pytest.mark.parametrize("command", _T025_DIAGNOSTICS)
@pytest.mark.parametrize("rel_tmpdir", ["tmp-sockets", "./tmp-sockets"])
def test_t025_check_and_doctor_accept_stopped_named_tmux_with_relative_tmpdir(
    v03_env: HermeticEnv,
    review_repo: Path,
    t025_cli: Callable[..., subprocess.CompletedProcess[str]],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    command: str,
    rel_tmpdir: str,
) -> None:
    v03_env.write_host_toml(
        _CONFIG_V1 + '[mux]\nbackend = "tmux"\n[mux.tmux]\nsocket_name = "stopped-dev"\n'
    )
    caller_dir = tmp_path / "caller-cwd"
    caller_dir.mkdir()
    monkeypatch.chdir(caller_dir)
    env = v03_env.env | {"TMUX_TMPDIR": rel_tmpdir}
    run = t025_cli(review_repo, env, command)
    assert run.returncode == 0, (run.stdout, run.stderr)
    assert list(caller_dir.iterdir()) == []
    assert not (review_repo / "tmp-sockets").exists()


@pytest.mark.parametrize("command", (*_T025_DIAGNOSTICS, "review"))
@pytest.mark.parametrize(
    "prefix",
    [
        *(
            pytest.param((name,), id=name)
            for name in (
                "sh",
                "bash",
                "zsh",
                "dash",
                "fish",
                "ksh",
                "csh",
                "tcsh",
                "ash",
                "python",
                "python3",
                "perl",
                "ruby",
                "node",
                "lua",
                "luajit",
                "awk",
                "sed",
            )
        ),
        pytest.param(("python3.12",), id="t096-bare-python3.12"),
        pytest.param(("/usr/bin/python3.12",), id="t096-absolute-python3.12"),
        *(
            pytest.param(("wrapper", flag), id=f"code-flag-{flag}")
            for flag in ("-c", "--cmd", "-e", "--eval", "-l", "-S", "--source", "+", "+source")
        ),
    ],
)
def test_t025_review_rejects_interpreters_and_code_flags(
    v03_env: HermeticEnv,
    review_repo: Path,
    t025_cli: Callable[..., subprocess.CompletedProcess[str]],
    t025_launch_probe: tuple[Path, Path, Path],
    command: str,
    prefix: tuple[str, ...],
) -> None:
    probe, launch_log, _ = t025_launch_probe
    env = v03_env.env | {"PATH": f"{probe.parent}{os.pathsep}{v03_env.env['PATH']}"}
    if len(prefix) == 1:
        # Make the names resolve to harmless probes even on hosts without these interpreters.
        executable = Path(prefix[0])
        alias = probe.with_name(executable.name)
        alias.symlink_to(probe)
        if executable.is_absolute():
            prefix = (str(alias),)
    else:
        prefix = (str(probe), prefix[1])
    v03_env.write_host_toml(_CONFIG_V1 + _review_wrapper_config(*prefix))

    roots = (Path(env["XDG_RUNTIME_DIR"]), v03_env.xdg_state)
    before = _t025_tree_snapshot(*roots)
    run = t025_cli(review_repo, env, command)
    _assert_cli_error(run, 2)
    if prefix[0].endswith("python3.12"):
        assert prefix[0] not in run.stderr
    assert not launch_log.exists()
    assert _t025_tree_snapshot(*roots) == before


@pytest.mark.parametrize("name", ["awk", "gawk", "review-gawk"])
@pytest.mark.parametrize("absolute", [False, True], ids=["bare", "absolute"])
def test_t128_review_awk_executable_basenames(
    name: str,
    absolute: bool,
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
) -> None:
    editor, log = review_test_editor
    alias = editor.with_name(name)
    shutil.copy2(editor, alias)
    executable = str(alias) if absolute else name
    env = v03_env.env | {"PATH": f"{editor.parent}{os.pathsep}{v03_env.env['PATH']}"}
    v03_env.write_host_toml(_CONFIG_V1 + _review_wrapper_config(executable))
    roots = (Path(env["XDG_RUNTIME_DIR"]), v03_env.xdg_state)
    before = _t025_tree_snapshot(*roots)

    run = _review_cli(review_repo, env, "--wait")

    if name == "review-gawk":
        assert run.returncode == 0 and not run.stderr, (run.stdout, run.stderr)
        assert json.loads(run.stdout)["status"] == "submitted"
        seen = json.loads(log.read_bytes())
        assert seen["arguments"] == [seen["request_path"]]
        assert not _review_files(env)
    else:
        _assert_cli_error(run, 2)
        assert executable not in run.stderr
        assert not log.exists()
        assert _t025_tree_snapshot(*roots) == before


@pytest.mark.parametrize("command", ["open", "run"])
def test_t025_mux_rejects_credential_shaped_title(
    v03_env: HermeticEnv,
    review_repo: Path,
    t025_cli: Callable[..., subprocess.CompletedProcess[str]],
    t025_launch_probe: tuple[Path, Path, Path],
    command: str,
) -> None:
    _, launch_log, _ = t025_launch_probe
    roots = (Path(v03_env.env["XDG_RUNTIME_DIR"]), v03_env.xdg_state)
    before = _t025_tree_snapshot(*roots)
    run = t025_cli(review_repo, v03_env.env, command, "--title", f"Build {_SECRET_LABEL}")
    _assert_cli_error(run, 2, "invalid_mux_title")
    assert not launch_log.exists()
    assert _t025_tree_snapshot(*roots) == before


@pytest.mark.parametrize("command", (*_T025_DIAGNOSTICS, *_T025_WORKTREE_COMMANDS))
@pytest.mark.parametrize("backend", ["rex", "tmux"])
def test_t025_machine_config_rejects_credential_shaped_session(
    v03_env: HermeticEnv,
    review_repo: Path,
    t025_cli: Callable[..., subprocess.CompletedProcess[str]],
    t025_launch_probe: tuple[Path, Path, Path],
    command: str,
    backend: str,
) -> None:
    probe, launch_log, endpoint = t025_launch_probe
    v03_env.write_host_toml(
        _CONFIG_V1
        + f'[mux]\nbackend = "{backend}"\neditor_binary = "{probe}"\n'
        + f'[mux.{backend}]\nbinary = "{probe}"\nsocket = "{endpoint}"\n'
        + f'session = "{_SECRET_LABEL}"\n'
        + _review_wrapper_config(str(probe))
    )
    roots = (Path(v03_env.env["XDG_RUNTIME_DIR"]), v03_env.xdg_state)
    before = _t025_tree_snapshot(*roots)
    _assert_cli_error(t025_cli(review_repo, v03_env.env, command), 2)
    assert not launch_log.exists()
    assert _t025_tree_snapshot(*roots) == before


@pytest.fixture
def t025_rex_rpc_log(
    v03_env: HermeticEnv,
    tmp_path: Path,
    short_socket_dir: Path,
    review_test_editor: tuple[Path, Path],
) -> Iterator[Path]:
    endpoint = short_socket_dir / "server.sock"
    state = tmp_path / "rex-state.json"
    rpc_log = tmp_path / "rex-rpc.jsonl"
    rex = _make_fake_rex_cli(tmp_path, state, rpc_log)
    state.write_text(
        json.dumps(
            {
                "socket_path": str(endpoint),
                "instance_id": "rex-fixture",
                "sessions": [{"session_id": "session:1", "label": "fixture"}],
                "wait_stdout": json.dumps({"exit_code": 0}),
                "wait_delay_seconds": 0.05,
            }
        ),
        encoding="utf-8",
    )
    with _bind_private_unix_socket(endpoint):
        v03_env.write_host_toml(
            _CONFIG_V1
            + '[mux]\nbackend = "rex"\neditor_binary = "/bin/true"\n'
            + f'[mux.rex]\nbinary = "{rex}"\nsocket = "{endpoint}"\n'
            + _review_wrapper_config(str(review_test_editor[0]))
        )
        yield rpc_log


def _t025_assert_no_rex_launch(log: Path) -> None:
    if log.exists():
        calls = [json.loads(line) for line in log.read_text().splitlines()]
        assert not any(_rex_cli_mutation(c) or "run" in c for c in calls)


@pytest.mark.parametrize(
    ("command", "options"),
    [
        (("mux", "status"), ()),
        (("mux", "open"), ("README.md",)),
        (("mux", "run"), ("--wait", "--", "/bin/true")),
        (("review",), ("--target", "direct", "--wait")),
    ],
    ids=["status", "open", "run", "review"],
)
@pytest.mark.parametrize("flag", ("--cwd", "-C"))
def test_mux_and_review_reject_parent_component_in_explicit_cwd(
    command: tuple[str, ...],
    options: tuple[str, ...],
    flag: str,
    review_repo: Path,
    v03_env: HermeticEnv,
    review_test_editor: tuple[Path, Path],
    t025_rex_rpc_log: Path,
) -> None:
    (review_repo / "ordinary").mkdir()
    (review_repo / "sessions").mkdir()
    for cwd, exit_code, reason in (
        ("ordinary/..", 2, "invalid_cwd"),
        ("sessions/..", 4, None),
    ):
        arg = str(review_repo / cwd) if flag == "--cwd" else cwd
        run = run_sheba_subprocess(
            [*command, flag, arg, "--json", *options], env=v03_env.env, cwd=review_repo
        )
        _assert_cli_error(run, exit_code, reason)
        assert not t025_rex_rpc_log.exists()
        assert not review_test_editor[1].exists()
        assert not _review_files(v03_env.env)


@pytest.mark.parametrize("command", ["open", "run", "review"])
@pytest.mark.parametrize(
    "unsafe", ["loose", "symlink", "wrong-owner", "git", "secret", "protected"]
)
def test_t025_explicit_runtime_root_rejected_without_writes_or_fallback(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    t025_cli: Callable[..., subprocess.CompletedProcess[str]],
    t025_rex_rpc_log: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    command: str,
    unsafe: str,
) -> None:
    root = tmp_path / "runtime"
    if unsafe == "git":
        root = review_repo / "runtime"
    elif unsafe == "secret":
        root = tmp_path / _SECRET_LABEL
    elif unsafe == "protected":
        root = tmp_path / "sessions" / "runtime"

    owner_checks = []
    target = root
    if unsafe == "symlink":
        target = tmp_path / "runtime-target"
        target.mkdir(mode=0o700)
        root.symlink_to(target, target_is_directory=True)
    else:
        root.mkdir(parents=True, mode=0o700)
    if unsafe == "loose":
        root.chmod(0o755)
    elif unsafe == "wrong-owner":
        actual = root.stat()
        real_fstat = os.fstat

        def foreign_owner(fd: int) -> os.stat_result:
            info = real_fstat(fd)
            if os.path.samestat(info, actual):
                owner_checks.append(fd)
                fields = list(info)
                fields[4] = os.geteuid() + 1
                return os.stat_result(fields)
            return info

        monkeypatch.setattr(os, "fstat", foreign_owner)

    env = v03_env.env | {"XDG_RUNTIME_DIR": str(root)}
    roots = (root, target, Path(v03_env.env["XDG_RUNTIME_DIR"]), v03_env.xdg_state)
    before = _t025_tree_snapshot(*roots)
    run = t025_cli(review_repo, env, command)
    reason = None
    if unsafe == "secret":
        reason = "secret_path_rejected" if command == "review" else "invalid_persisted_path"
    _assert_cli_error(run, 2, reason)
    if unsafe == "wrong-owner":
        assert owner_checks, "the CLI did not verify ownership of the explicit runtime root"
    _t025_assert_no_rex_launch(t025_rex_rpc_log)
    assert not review_test_editor[1].exists()
    assert _t025_tree_snapshot(*roots) == before


@pytest.fixture(params=[None, ""], ids=["unset", "empty"])
def t025_fallback_env(v03_env: HermeticEnv, request: pytest.FixtureRequest) -> dict[str, str]:
    env = dict(v03_env.env)
    if request.param is None:
        env.pop("XDG_RUNTIME_DIR")
    else:
        env["XDG_RUNTIME_DIR"] = request.param
    return env


def test_t025_fallback_creates_and_reuses_private_runtime_dirs(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    t025_cli: Callable[..., subprocess.CompletedProcess[str]],
    t025_rex_rpc_log: Path,
    t025_fallback_env: dict[str, str],
) -> None:
    fallback = v03_env.sheba_state_dir / "run"
    run = t025_cli(review_repo, t025_fallback_env, "run", "--wait")
    assert run.returncode == 0, run.stderr
    assert json.loads(run.stdout)["outcome"]["exit_code"] == 0
    assert t025_rex_rpc_log.exists()
    for path in (fallback.parent, fallback, fallback / "exec"):
        _assert_private_dir(path)
    assert list((fallback / "exec").iterdir()) == []
    run_dir_inode = fallback.stat().st_ino

    review = t025_cli(review_repo, t025_fallback_env, "review")
    assert review.returncode == 0, review.stderr
    assert json.loads(review.stdout)["status"] == "submitted"
    invocation = json.loads(review_test_editor[1].read_bytes())
    assert Path(invocation["request_path"]).parent == fallback / "reviews"
    assert Path(invocation["request"]["result_path"]).parent == fallback / "reviews"
    assert invocation["request_mode"] == 0o600
    _assert_private_dir(fallback / "reviews")
    assert fallback.stat().st_ino == run_dir_inode
    assert list((fallback / "reviews").iterdir()) == []
    assert list(Path(v03_env.env["XDG_RUNTIME_DIR"]).iterdir()) == []


@pytest.mark.parametrize("unsafe", ["loose", "symlink"])
@pytest.mark.parametrize(
    ("relative", "command"),
    [("run", "review"), ("run", "run"), ("run/reviews", "review"), ("run/exec", "run")],
)
def test_t025_fallback_rejects_unsafe_run_reviews_or_exec(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    t025_cli: Callable[..., subprocess.CompletedProcess[str]],
    t025_rex_rpc_log: Path,
    t025_fallback_env: dict[str, str],
    tmp_path: Path,
    relative: str,
    command: str,
    unsafe: str,
) -> None:
    component = v03_env.sheba_state_dir / relative
    v03_env.sheba_state_dir.mkdir(mode=0o700)
    component.parent.mkdir(mode=0o700, exist_ok=True)
    target = tmp_path / "redirect"
    if unsafe == "symlink":
        target.mkdir(mode=0o700)
        component.symlink_to(target, target_is_directory=True)
    else:
        component.mkdir()
        component.chmod(0o755)

    roots = (v03_env.xdg_state, Path(v03_env.env["XDG_RUNTIME_DIR"]), target)
    before = _t025_tree_snapshot(*roots)
    _assert_cli_error(t025_cli(review_repo, t025_fallback_env, command), 2)
    _t025_assert_no_rex_launch(t025_rex_rpc_log)
    assert not review_test_editor[1].exists()
    assert _t025_tree_snapshot(*roots) == before


@pytest.mark.parametrize("short_tmpdir", [True, False], ids=["tmpdir", "system-tmp"])
def test_t025_mux_run_allocates_and_cleans_short_private_control_socket(
    v03_env: HermeticEnv,
    review_repo: Path,
    t025_cli: Callable[..., subprocess.CompletedProcess[str]],
    t025_rex_rpc_log: Path,
    short_socket_dir: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    short_tmpdir: bool,
) -> None:
    runtime = tmp_path / ("long-runtime-" + "x" * 110)
    runtime.mkdir(mode=0o700)
    assert len(os.fsencode(runtime)) > 100
    tmpdir = short_socket_dir if short_tmpdir else tmp_path / ("long-temp-" + "x" * 110)
    tmpdir.mkdir(mode=0o700, exist_ok=True)
    monkeypatch.setenv("TMPDIR", str(tmpdir))
    monkeypatch.setattr(tempfile, "tempdir", None)
    env = v03_env.env | {"XDG_RUNTIME_DIR": str(runtime), "TMPDIR": str(tmpdir)}

    real_bind = socket.socket.bind
    endpoints: list[Path] = []

    def observe_bind(sock: socket.socket, address: str) -> None:
        real_bind(sock, address)
        if sock.family == socket.AF_UNIX:
            endpoint = Path(address)
            assert len(os.fsencode(endpoint)) <= 100
            _assert_private_dir(endpoint.parent)
            assert stat.S_ISSOCK(endpoint.lstat().st_mode)
            endpoints.append(endpoint)

    monkeypatch.setattr(socket.socket, "bind", observe_bind)
    run = t025_cli(review_repo, env, "run", "--wait")
    assert run.returncode == 0, (run.stdout, run.stderr)
    outcome = json.loads(run.stdout)["outcome"]
    assert (outcome["status"], outcome["exit_code"]) == ("exited", 0)
    (endpoint,) = endpoints
    expected_root = tmpdir if short_tmpdir else Path("/tmp").resolve()
    assert endpoint.parent.parent == expected_root

    calls = [json.loads(line) for line in t025_rex_rpc_log.read_text().splitlines()]
    (launch,) = [
        mutation["request"]["layout"]["block"]["options"]["command"]
        for call in calls
        if (mutation := _rex_cli_mutation(call)).get("method") == "session.new_split"
    ]
    assert launch[launch.index("--endpoint") + 1] == str(endpoint)
    assert not endpoint.parent.exists()
    assert list(tmpdir.glob("shb-*")) == []
    exec_dir = runtime / "sheba" / "exec"
    _assert_private_dir(exec_dir)
    assert list(exec_dir.iterdir()) == []
    assert not v03_env.sheba_state_dir.exists()


@pytest.fixture
def t025_mux_adapters(monkeypatch: pytest.MonkeyPatch) -> list[mux_base.FakeMuxAdapter]:
    from sheba import mux

    adapters: list[mux_base.FakeMuxAdapter] = []

    def create(
        *args: object, **kwargs: object
    ) -> tuple[mux_base.FakeMuxAdapter, types.MuxSelectionSource]:
        adapter = mux_base.FakeMuxAdapter()
        adapters.append(adapter)
        return adapter, adapter.selection_source

    monkeypatch.setattr(mux, "create_mux_adapter", create)
    return adapters


@pytest.mark.parametrize(
    ("target", "code"),
    [
        ("link.py", 2),
        ("hard.py", 2),
        ("../outside.py", 4),
        ("escape.py", 4),
        ("auth.json", 4),
        ("sessions/foo.json", 4),
    ],
)
def test_t025_mux_open_separates_unsafe_file_and_denied_target_exit_codes(
    v03_env: HermeticEnv,
    review_repo: Path,
    t025_cli: Callable[..., subprocess.CompletedProcess[str]],
    t025_mux_adapters: list[mux_base.FakeMuxAdapter],
    target: str,
    code: int,
) -> None:
    local = review_repo / "README.md"
    outside = review_repo.parent / "outside.py"
    outside.touch()
    (review_repo / "link.py").symlink_to(local)
    os.link(local, review_repo / "hard.py")
    assert (review_repo / "hard.py").stat().st_nlink == 2
    (review_repo / "escape.py").symlink_to(outside)
    (review_repo / "auth.json").touch()
    (review_repo / "sessions").mkdir()
    (review_repo / "sessions/foo.json").touch()
    v03_env.write_host_toml(_CONFIG_V1 + '[mux]\neditor_binary = "/bin/true"\n')

    run = t025_cli(review_repo, v03_env.env, "open", file=target)
    _assert_cli_error(run, code)
    assert not t025_mux_adapters
    assert list(Path(v03_env.env["XDG_RUNTIME_DIR"]).iterdir()) == []


@pytest.mark.parametrize("source", ["positional", "path", "focus", "annotation"])
@pytest.mark.parametrize("violation", ["escape", "protected", "credential", "escaping-ancestor"])
def test_t025_review_rejects_path_components_before_publication(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    tmp_path: Path,
    source: str,
    violation: str,
) -> None:
    if violation == "escaping-ancestor":
        outside = tmp_path / "outside"
        outside.mkdir()
        (review_repo / "link").symlink_to(outside)
        name = "A..B" if source == "positional" else "a.py"
        (outside / name).touch()
        bad = f"link/{name}"
    else:
        bad = {
            "escape": "../outside/a.py",
            "protected": "src/sessions/a.py",
            "credential": f"src/{_SECRET_LABEL}/a.py",
        }[violation]
        path = review_repo / bad
        path.parent.mkdir()
        path.touch()

    options = {
        "positional": [bad],
        "path": ["--path", bad],
        "focus": ["--focus", f"{bad}:4:2"],
        "annotation": ["--annotations", "-"],
    }
    stdin = json.dumps([_review_annotation_wire(path=bad)]) if source == "annotation" else None
    reason = "invalid_review_path"
    if source == "annotation" and violation != "escaping-ancestor":
        reason = "invalid_review_annotations"
    roots = (Path(v03_env.env["XDG_RUNTIME_DIR"]), v03_env.xdg_state)
    before = _t025_tree_snapshot(*roots)
    run = _review_cli(review_repo, v03_env.env, *options[source], stdin=stdin)
    _assert_cli_error(run, 2, reason)
    assert not review_test_editor[1].exists()
    assert _t025_tree_snapshot(*roots) == before


@pytest.mark.parametrize("algorithm", ["sha1", "sha256"])
@pytest.mark.parametrize("selector", ["flags", "range"])
def test_t025_review_accepts_full_git_commit_ids(
    v03_env: HermeticEnv,
    review_test_editor: tuple[Path, Path],
    tmp_path: Path,
    algorithm: str,
    selector: str,
) -> None:
    env = v03_env.env | {"GIT_DEFAULT_HASH": algorithm}
    repo = init_git_repo(tmp_path / "repo", env=env)
    git = ["git", "-C", str(repo)]
    base = subprocess.check_output([*git, "rev-parse", "HEAD"], env=env, text=True).strip()
    subprocess.run(
        [*git, "commit", "--allow-empty", "-qm", "review head"],
        env=env,
        check=True,
        capture_output=True,
    )
    head = subprocess.check_output([*git, "rev-parse", "HEAD"], env=env, text=True).strip()
    width = 40 if algorithm == "sha1" else 64
    assert base != head
    assert all(re.fullmatch(rf"[0-9a-f]{{{width}}}", oid) for oid in (base, head))

    options = ("--base", base, "--head", head) if selector == "flags" else (f"{base}..{head}",)
    run = _review_cli(repo, v03_env.env, *options)
    assert run.returncode == 0, run.stderr
    assert json.loads(run.stdout)["status"] == "submitted"
    request = json.loads(review_test_editor[1].read_bytes())["request"]
    assert request["diff"] == {"mode": "range", "base_ref": base, "head_ref": head, "paths": []}
    assert not _review_files(v03_env.env)


@pytest.mark.parametrize("command", _T025_WORKTREE_COMMANDS)
@pytest.mark.parametrize(
    "state",
    [
        "non-git",
        "fresh-clone",
        "linked",
        "copied-grant",
        "copied-linked",
        "missing-gitdir",
        "deleted-registration",
    ],
)
def test_t025_worktree_state_across_public_commands(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    t025_cli: Callable[..., subprocess.CompletedProcess[str]],
    t025_mux_adapters: list[mux_base.FakeMuxAdapter],
    non_git_cwd: Path,
    tmp_path: Path,
    state: str,
    command: str,
) -> None:
    env = v03_env.env
    v03_env.write_host_toml(
        _CONFIG_V1
        + '[mux]\neditor_binary = "/bin/true"\n'
        + _review_wrapper_config(str(review_test_editor[0]))
    )
    if state == "non-git":
        cwd = non_git_cwd
        (cwd / "README.md").touch()
    elif state in {"fresh-clone", "copied-grant"}:
        cwd = tmp_path / "clone"
        subprocess.run(
            ["git", "clone", "--quiet", "--no-local", str(review_repo), str(cwd)],
            env=env,
            check=True,
            capture_output=True,
        )
        if state == "copied-grant":
            grant = t025_cli(cwd, env, "grant")
            assert grant.returncode == 0, grant.stderr
            cwd = shutil.copytree(cwd, tmp_path / "copied-clone")
    else:
        cwd = add_linked_worktree(review_repo, tmp_path / "linked", env=env)
        if state == "copied-linked":
            cwd = shutil.copytree(cwd, tmp_path / "copied-linked")
        elif state == "missing-gitdir":
            (cwd / ".git").write_text("gitdir: missing-registration\n", encoding="utf-8")
        elif state == "deleted-registration":
            shutil.rmtree(review_repo / ".git" / "worktrees" / cwd.name)

    roots = (Path(env["XDG_RUNTIME_DIR"]), v03_env.xdg_state)
    before = _t025_tree_snapshot(*roots)
    options = ("--wait",) if command == "run" else ()
    run = t025_cli(cwd, env, command, *options)
    if state == "non-git" and command == "review":
        _assert_cli_error(run, 2, "not_in_git_repo")
    elif state == "copied-grant":
        _assert_cli_error(run, 4, "copied_clone_identity_mismatch")
    elif state in {"copied-linked", "missing-gitdir", "deleted-registration"}:
        _assert_cli_error(run, 4)
        reasons = {"broken_git_marker"}
        if state == "copied-linked":
            reasons.add("copied_linked_worktree")
        assert json.loads(run.stderr)["error"]["code"] in reasons
    else:
        assert run.returncode == 0, (run.stdout, run.stderr)
        assert not run.stderr
        payload = json.loads(run.stdout)
        if command == "review":
            assert payload["status"] == "submitted"
            request = json.loads(review_test_editor[1].read_bytes())["request"]
            assert request["worktree_path"] == str(cwd)
            assert request["repo_root"] == str(review_repo if state == "linked" else cwd)
            assert not _review_files(env)
        else:
            assert len(t025_mux_adapters) == 1
            if command == "status":
                assert payload["available"] is True
            elif command == "open":
                assert payload["file"] == str(cwd / "README.md")
            else:
                assert payload["outcome"]["exit_code"] == 0

    if run.returncode != 0:
        assert not t025_mux_adapters
        assert not review_test_editor[1].exists()
        assert _t025_tree_snapshot(*roots) == before


@pytest.mark.parametrize(
    "kind",
    [
        "symlink",
        "hardlink",
        "protected",
        "secret-component",
        "missing",
        "symlink-parent",
        "escaping-ancestor",
        "dotdot",
    ],
)
@pytest.mark.parametrize("absolute", [False, True])
def test_t025_review_annotations_file_is_safe_opened(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    kind: str,
    absolute: bool,
) -> None:
    source = review_repo / "src" / "notes.json"
    source.write_text("[]", encoding="utf-8")
    bad = review_repo / "notes.json"
    if kind == "symlink":
        bad.symlink_to(source)
    elif kind == "hardlink":
        os.link(source, bad)
        assert bad.stat().st_nlink == 2
    elif kind == "protected":
        bad = review_repo / "auth.json"
        bad.write_text("[]", encoding="utf-8")
    elif kind == "secret-component":
        bad = review_repo / _SECRET_LABEL / "notes.json"
        bad.parent.mkdir()
        bad.write_text("[]", encoding="utf-8")
    elif kind == "symlink-parent":
        bad = review_repo / "link" / source.name
        bad.parent.symlink_to(source.parent)
    elif kind in {"escaping-ancestor", "dotdot"}:
        outside = review_repo.parent / "outside"
        outside.mkdir()
        (outside / source.name).write_text("[]", encoding="utf-8")
        if kind == "escaping-ancestor":
            bad = review_repo / "link" / source.name
            bad.parent.symlink_to(outside)
        else:
            bad = review_repo / ".." / "outside" / source.name
    supplied = str(bad if absolute else bad.relative_to(review_repo))
    roots = (Path(v03_env.env["XDG_RUNTIME_DIR"]), v03_env.xdg_state)
    before = _t025_tree_snapshot(*roots)
    _assert_cli_error(
        _review_cli(review_repo, v03_env.env, "--annotations", supplied),
        2,
        "invalid_review_annotations",
    )
    assert not review_test_editor[1].exists()
    assert _t025_tree_snapshot(*roots) == before


@pytest.mark.parametrize("target", ["direct", "pane"])
@pytest.mark.parametrize("absolute", [False, True])
@pytest.mark.parametrize("suffix", ["/", "/."])
def test_t075_review_rejects_annotations_file_with_terminal_directory_syntax(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    target: str,
    absolute: bool,
    suffix: str,
) -> None:
    notes = review_repo / "src" / "notes.json"
    notes.write_text("[]", encoding="utf-8")
    operand = str(notes if absolute else notes.relative_to(review_repo)) + suffix
    roots = (Path(v03_env.env["XDG_RUNTIME_DIR"]), v03_env.xdg_state)
    before = _t025_tree_snapshot(*roots)
    options = ("--backend", "zellij") if target == "pane" else ()
    run = _review_cli(
        review_repo, v03_env.env, "--target", target, *options, "--annotations", operand
    )
    _assert_cli_error(run, 2, "invalid_review_annotations")
    assert operand not in run.stderr
    assert not review_test_editor[1].exists()
    assert _t025_tree_snapshot(*roots) == before


@pytest.mark.parametrize("source", ["relative", "absolute", "stdin"])
def test_t075_review_preserves_annotations_file_and_stdin(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    source: str,
) -> None:
    notes = [_review_annotation_wire()]
    raw = json.dumps(notes)
    (review_repo / "src" / "notes.").write_text(raw, encoding="utf-8")
    operand = {"relative": "./src/./notes.", "absolute": f"{review_repo}/src/./notes."}
    run = _review_cli(
        review_repo,
        v03_env.env,
        "--annotations",
        operand.get(source, "-"),
        stdin=raw if source == "stdin" else None,
    )
    assert run.returncode == 0 and run.stderr == "", run.stderr
    assert json.loads(run.stdout)["status"] == "submitted"
    assert json.loads(review_test_editor[1].read_bytes())["request"]["annotations"] == notes
    assert not _review_files(v03_env.env)


@pytest.mark.parametrize(
    ("violation", "reason"),
    [
        ("config_include", "unsafe_git_config_include"),
        ("conditional_include", "unsafe_git_config_include"),
        ("config_worktree", "unsafe_git_config_include"),
        ("config_symlink", "unsafe_git_config_include"),
        ("config_hardlink", "unsafe_git_config_include"),
        ("cyclic_self_include", "unsafe_git_config_include"),
        ("cyclic_two_file_include", "unsafe_git_config_include"),
        ("transitive_alternates", "unsafe_git_alternates"),
        ("http_alternates", "unsafe_git_alternates"),
        ("unterminated_alternate", "unsafe_git_alternates"),
    ],
)
def test_t025_review_rejects_unsafe_git_metadata_before_ref_resolution(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    tmp_path: Path,
    violation: str,
    reason: str,
) -> None:
    env, git_log = _review_git_spy(v03_env.env, tmp_path)
    common = review_repo / ".git"
    canary = common / "auth.json"
    canary.write_text(f"[poison]\n\tvalue = {_SECRET_LABEL}\n")
    cfg = common / "config"
    cwd = review_repo
    if violation == "config_include":
        with cfg.open("a") as stream:
            stream.write("[include]\n\tpath = auth.json\n")
    elif violation == "conditional_include":
        # Inspect even an include whose condition would be false on this machine.
        (common / "extra").write_text(f'[includeIf "onbranch:never"]\n\tpath = {canary}\n')
        with cfg.open("a") as stream:
            stream.write("[include]\n\tpath = extra\n")
    elif violation == "config_worktree":
        cwd = add_linked_worktree(review_repo, tmp_path / "linked", env=v03_env.env)
        worktree_config = common / "worktrees" / "linked" / "config.worktree"
        worktree_config.write_text(f"[include]\n\tpath = {canary}\n")
    elif violation == "config_symlink":
        cfg.unlink()
        cfg.symlink_to(canary)
    elif violation == "config_hardlink":
        cfg.unlink()
        os.link(canary, cfg)
    elif violation == "cyclic_self_include":
        with cfg.open("a") as stream:
            stream.write("[include]\n\tpath = config\n")
    elif violation == "cyclic_two_file_include":
        (common / "a.inc").write_text("[include]\n\tpath = b.inc\n")
        (common / "b.inc").write_text("[include]\n\tpath = a.inc\n")
        with cfg.open("a") as stream:
            stream.write("[include]\n\tpath = a.inc\n")
    elif violation == "transitive_alternates":
        alternate = tmp_path / "alternate objects"
        (alternate / "info").mkdir(parents=True)
        first = os.path.relpath(alternate, common / "objects")
        (common / "objects/info/alternates").write_text(json.dumps(first) + "\n")
        (alternate / "info/alternates").write_text(f"{canary}\n")
    elif violation == "http_alternates":
        (common / "objects/info/http-alternates").write_text(f"{canary.as_uri()}\n")
    else:
        (common / "objects/info/alternates").write_text('"unterminated\n')
    roots = (Path(v03_env.env["XDG_RUNTIME_DIR"]), v03_env.xdg_state)
    before = _t025_tree_snapshot(*roots)
    _assert_cli_error(_review_cli(cwd, env, "HEAD...HEAD"), 4, reason)
    if violation.startswith("cyclic_"):
        # Working-tree mode must also reject cyclic includes before request publication.
        _assert_cli_error(_review_cli(cwd, env), 4, reason)
    calls = _git_calls(git_log)
    if violation in {"config_include", "transitive_alternates", "http_alternates"}:
        assert calls, "the config snapshot must be parsed before rejecting the metadata"
    for call in calls:
        # These invocations parse bytes on stdin with includes and repo discovery disabled.
        assert call["argv"] == ["config", "--no-includes", "--file", "-", "--null", "--list"]
        assert call["cwd"] == "/"
        assert _SECRET_LABEL not in call["stdin"]
    assert _t025_tree_snapshot(*roots) == before
    assert not review_test_editor[1].exists()


@pytest.mark.parametrize(
    ("metadata", "error"),
    [
        ("include", None),
        ("include-cancelled-component", None),
        ("objects", None),
        ("info", None),
        ("alternate", None),
        ("absolute-alternate", None),
        ("include-link", "unsafe_git_config_include"),
        ("alternates-link", "unsafe_git_alternates"),
        ("pack", "unsafe_git_alternates"),
    ],
)
def test_t078_review_git_metadata_below_search_only_directory(
    metadata: str,
    error: str | None,
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    mux_evidence: MuxEvidence,
) -> None:
    common = review_repo / ".git"
    objects = common / "objects"
    if metadata.startswith("include"):
        search_only = common / "known"
        search_only.mkdir()
        (search_only / "nested").mkdir()
        included = search_only / "extra.inc"
        included.write_text("[alias]\n  check-review = status\n")
        include = {
            "include": "known/extra.inc",
            "include-cancelled-component": "known/nested/../extra.inc",
            "include-link": "known/link.inc",
        }[metadata]
        if metadata == "include-link":
            (search_only / "link.inc").symlink_to(included.name)
        with (common / "config").open("a", encoding="utf-8") as stream:
            stream.write(f"[include]\n  path = {include}\n")
    else:
        alternate = review_repo / "alternate"
        (alternate / "info").mkdir(parents=True)
        (alternate / "pack").mkdir()
        alternates = objects / "info" / "alternates"
        label = str(alternate) if metadata == "absolute-alternate" else "../../alternate"
        alternates.write_text(f"{label}\n", encoding="utf-8")
        if metadata == "alternates-link":
            alternates.rename(alternates.with_suffix(".saved"))
            alternates.symlink_to("alternates.saved")
        search_only = {
            "objects": objects,
            "info": objects / "info",
            "alternate": alternate,
            "absolute-alternate": alternate,
            "alternates-link": objects / "info",
            "pack": objects / "pack",
        }[metadata]

    capability = f"review.search_only_git_metadata.{metadata}"
    with _search_only_directory(search_only, mux_evidence, capability):
        run = _review_cli(review_repo, v03_env.env, "HEAD...HEAD", "--wait")
        if error:
            _assert_cli_error(run, 4, error)
            assert not review_test_editor[1].exists()
        else:
            assert run.returncode == 0 and not run.stderr, run.stderr
            assert json.loads(run.stdout)["status"] == "submitted"
            diff = json.loads(review_test_editor[1].read_bytes())["request"]["diff"]
            assert re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", diff["base_ref"])
            assert diff["head_ref"] == "HEAD"
        assert not _review_files(v03_env.env)
    _record_review_pass(mux_evidence, capability, "Validated Git metadata under mode 0100")


@pytest.mark.parametrize("metadata", ["include", "absolute-alternate"])
def test_t078_unsearchable_cancelled_git_component(
    metadata: str,
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    mux_evidence: MuxEvidence,
) -> None:
    common = review_repo / ".git"
    blocked = common / "no-access"
    blocked.mkdir(mode=0)
    try:
        if os.access(blocked, os.X_OK):
            mux_evidence.blocked("review.git_component_search", "requires unprivileged permissions")
        if metadata == "include":
            (common / "good.inc").write_text("[alias]\n  check-review = status\n")
            with (common / "config").open("a") as stream:
                stream.write("[include]\n  path = no-access/../good.inc\n")
            error = "unsafe_git_config_include"
        else:
            (common / "objects/info/alternates").write_text(f"{blocked}/../objects\n")
            error = "unsafe_git_alternates"
        _assert_cli_error(_review_cli(review_repo, v03_env.env, "HEAD...HEAD"), 4, error)
        assert not review_test_editor[1].exists() and not _review_files(v03_env.env)
    finally:
        blocked.chmod(0o700)


def _t025_result_snapshot(path: Path) -> dict[str, object]:
    info = path.lstat()
    payload = None
    if stat.S_ISLNK(info.st_mode):
        payload = os.readlink(path)
    elif stat.S_ISREG(info.st_mode):
        payload = hashlib.sha256(path.read_bytes()).hexdigest()
    return {"stat": _t025_metadata(info), "payload": payload}


@pytest.mark.parametrize(
    "action",
    [
        "submitted",
        "absent",
        "wrong_mode",
        "wrong_owner",
        "fifo",
        "symlink",
        "dangling_symlink",
        "hardlink",
        "oversized",
        "corrupt",
        "wrong_session",
        "secret",
        "escaping_comment",
        "linked_comment",
        "protected_comment",
        "nonzero",
        "signaled",
    ],
)
def test_t025_review_direct_synchronous_matrix(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    t025_cli: Callable[..., subprocess.CompletedProcess[str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    action: str,
) -> None:
    if action == "linked_comment":
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "a.py").touch()
        (review_repo / "link").symlink_to(outside)
    elif action == "protected_comment":
        (review_repo / "src/sessions").mkdir()
        (review_repo / "src/sessions/a.py").touch()

    env = v03_env.env | {"TEST_REVIEW_ACTION": action, "TEST_REVIEW_SNAPSHOT": "1"}
    if action == "wrong_owner":
        real_stat = safeio._stat_file_at
        inspected: list[str] = []

        def wrong_owner(dir_fd: int, name: str) -> os.stat_result | None:
            info = real_stat(dir_fd, name)
            if info is not None and name.endswith(".result.json"):
                inspected.append(name)
                fields = list(info)
                fields[4] = os.geteuid() + 1
                return os.stat_result(fields)
            return info

        monkeypatch.setattr(safeio, "_stat_file_at", wrong_owner)
        run = t025_cli(review_repo, env, "review", "--wait")
        assert inspected, "the CLI did not verify ownership of the result"
    else:
        run = _review_cli(review_repo, env, "--wait")
    assert review_test_editor[1].exists(), run.stderr
    observed = json.loads(review_test_editor[1].read_bytes())
    request = observed["request"]
    result = Path(request["result_path"])
    assert not os.path.lexists(observed["request_path"])
    if action == "submitted":
        assert run.returncode == 0, run.stderr
        assert not run.stderr
        assert json.loads(run.stdout) == _review_result_wire(session_id=request["session_id"])
        assert not os.path.lexists(result)
    elif action == "absent":
        assert run.returncode == 0, run.stderr
        assert not run.stderr
        assert json.loads(run.stdout) == _review_result_wire(
            session_id=request["session_id"],
            status="cancelled",
            reason="closed_without_result",
            summary=None,
            comments=[],
        )
        assert not os.path.lexists(result)
    else:
        reason = "editor_failed" if action in {"nonzero", "signaled"} else "invalid_review_result"
        _assert_cli_error(run, 6, reason)
        assert _review_files(env) == [result]
        assert _t025_result_snapshot(result) == observed["result_snapshot"]
        info = result.lstat()
        if action == "wrong_mode":
            assert stat.S_IMODE(info.st_mode) == 0o644
        elif action == "fifo":
            assert stat.S_ISFIFO(info.st_mode)
        elif action in {"symlink", "dangling_symlink"}:
            assert stat.S_ISLNK(info.st_mode)
            assert result.exists() == (action == "symlink")
        elif action == "hardlink":
            assert info.st_nlink == 2
        elif action == "secret":
            assert _SECRET_LABEL in result.read_text()
        elif action in {"nonzero", "signaled"}:
            assert json.loads(result.read_bytes()) == _review_result_wire(
                session_id=request["session_id"]
            )


_T028_ROOT = Path(__file__).resolve().parents[1]
_T028_REPORT = Path("specs/003-v03-mux-review/mux-evaluation.md")
_T028_NUMBER = r"(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?\b"
_T028_VERSION = r"\bv?\d+(?:\.\d+)+[a-z]?\b"
_T028_LOADED = r"\b5[ -]+sessions?\b[^\n]*\b10[ -]+panes?\b"


def _t028_read_report() -> str:
    path = _T028_ROOT / _T028_REPORT
    if not path.is_file():
        pytest.fail(f"Missing mux evaluation report at {_T028_REPORT}", pytrace=False)
    try:
        return path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError:
        pytest.fail("The mux evaluation must be valid UTF-8", pytrace=False)


def _t028_markdown_prose(markdown: str) -> str:
    # Examples in fences and invisible comments are not report evidence or links.
    return re.sub(
        r"(?ms)<!--.*?(?:-->|\Z)|^ {0,3}(`{3,}|~{3,})[^\n]*\n.*?"
        r"(?:^ {0,3}\1[ \t]*$|\Z)",
        lambda match: re.sub(r"[^\n]", " ", match[0]),
        markdown,
    )


def _t028_backend_rows(report: str) -> Iterator[tuple[str, dict[str, str]]]:
    previous: list[str] = []
    columns: list[str] = []
    for line in _t028_markdown_prose(report).splitlines():
        cells = (
            [
                html.unescape(cell.replace("`", "").replace("**", "").strip(" *_"))
                for cell in re.split(r"(?<!\\)\|", line.strip().removeprefix("|").removesuffix("|"))
            ]
            if "|" in line
            else []
        )
        if len(cells) == len(previous) > 1 and all(re.fullmatch(r":?-+:?", c) for c in cells):
            columns = previous
        elif columns and len(cells) == len(columns):
            row = dict(zip(columns, cells, strict=True))
            name = next(
                (
                    value
                    for key, value in row.items()
                    if key.casefold() in {"backend", "multiplexer"}
                ),
                cells[0],
            )
            if match := re.match(r"(rex|tmux|zellij|herdr-core|hc)\b", name, re.IGNORECASE):
                backend = match[1].casefold()
                yield "herdr-core" if backend == "hc" else backend, row
        else:
            columns = []
        previous = cells


def test_t028_mux_evaluation_is_the_single_utf8_markdown_report() -> None:
    report = _t028_read_report()
    assert "\0" not in report
    assert re.search(
        r"(?m)^ {0,3}(?:#{1,6}[ \t]+\S|\S[^\n]*\n {0,3}[=-]+[ \t]*$)",
        _t028_markdown_prose(report),
    ), "The mux evaluation needs a Markdown heading"
    duplicates = sorted(
        path.relative_to(_T028_ROOT)
        for path in (_T028_ROOT / "docs").rglob("*mux*eval*.md", case_sensitive=False)
        if path.is_file()
    )
    assert not duplicates, f"Duplicate mux evaluation Markdown under docs/: {duplicates}"


def test_t028_roadmap_links_to_mux_evaluation() -> None:
    roadmap = _T028_ROOT / "ROADMAP.md"
    prose = _t028_markdown_prose(roadmap.read_text(encoding="utf-8"))
    prose = re.sub(r"(`+)[^`\n]*\1", " ", prose)
    links = re.finditer(
        r"""(?<![!\\])\[[^\]\n]+\]\([ \t]*(?:<([^>\n]+)>|([^\s()]+))"""
        r"""(?:[ \t]+(?:"[^"\n]*"|'[^'\n]*'|\([^\)\n]*\)))?[ \t]*\)""",
        prose,
    )
    for link in links:
        destination = unquote((link[1] or link[2]).split("#", 1)[0])
        if not destination.endswith(_T028_REPORT.name) or re.match(
            r"^(?:/|[\w+.-]+:)", destination
        ):
            continue
        target = roadmap.parent / destination
        if target.resolve() == _T028_ROOT / _T028_REPORT:
            assert target.is_file(), "The mux evaluation link points to a missing report"
            return
    pytest.fail(f"ROADMAP.md is missing a relative Markdown link to {_T028_REPORT}", pytrace=False)


def test_t028_mux_evaluation_excludes_local_paths_and_secrets() -> None:
    report = _t028_read_report()
    for prefix in ("/home/", "/Users/", "/root/", "/tmp/pytest-of-", ".t3/worktrees/"):
        if prefix in report:
            pytest.fail(f"The mux evaluation contains a machine-local {prefix} path", pytrace=False)

    try:
        username = os.environ.get("USER") or getpass.getuser()
    except (KeyError, OSError):
        username = ""
    if username and len(username) >= 3:
        personal_path = rf"(?<![\w/.-])(?:~|/(?:[\w.-]+/)*){re.escape(username)}(?=[/\s`'\"\])>]|$)"
        if re.search(personal_path, report):
            pytest.fail("The mux evaluation contains a personal username path", pytrace=False)

    secret = (
        r"\b(?:BEGIN(?: [A-Z]+)* PRIVATE KEY\b|sk-|gh[pousr]_|github_pat_|AKIA|xox|AIza"
        r"|(?i:Authorization\s*:\s*Bearer\b))"
    )
    if re.search(secret, report):
        pytest.fail("The mux evaluation contains a credential marker", pytrace=False)


def test_t028_mux_evaluation_separates_execution_status_from_capability_state() -> None:
    report = _t028_read_report()
    measured = (types.ExecutionStatus.PASS, types.CapabilityState.PASSED)
    blocked = (types.ExecutionStatus.BLOCKED, types.CapabilityState.UNVERIFIED)
    expected = {"rex": measured, "tmux": measured, "zellij": blocked, "herdr-core": blocked}
    observed: dict[str, list[str]] = {}
    for backend, row in _t028_backend_rows(report):
        fields = {re.sub(r"[ _-]", "", key.casefold()): value for key, value in row.items()}
        if {"executionstatus", "capabilitystate"} <= fields.keys():
            assert (fields["executionstatus"], fields["capabilitystate"]) == expected[backend], (
                backend
            )
            observed.setdefault(backend, []).append(
                " ".join(f"{key} {value}" for key, value in row.items())
            )
    assert observed.keys() == expected.keys(), "Expected a structured status row for each backend"

    rex_fields = re.split(r"\b(cli|server)\b", " ".join(observed["rex"]), flags=re.IGNORECASE)
    for component in ("cli", "server"):
        values = " ".join(
            value
            for name, value in zip(rex_fields[1::2], rex_fields[2::2], strict=True)
            if name.casefold() == component
        )
        assert re.search(_T028_VERSION, values, re.IGNORECASE), f"Missing rex {component} version"
        assert re.search(
            r"\bapi(?:[ _-]+rev(?:ision)?)?\s*[:=]?\s*\d+\b(?!\.\d)", values, re.IGNORECASE
        ), f"Missing rex {component} API revision"
    assert re.search(_T028_VERSION, " ".join(observed["tmux"]), re.IGNORECASE), (
        "Missing tmux version"
    )

    legacy_exclusion = (
        r"\bherdr\s+0\.9\.5\b",
        r"\bTUI\b",
        r"\b(?:herdr-core|hc)\b",
        r"\b(?:no|zero|not|never|cannot|exclud\w*)\b[^.!?]*\b(?:evidence|substitut\w*)\b",
    )
    paragraphs = re.split(r"\n[ \t]*\n", _t028_markdown_prose(report).replace("`", ""))
    assert any(
        all(re.search(pattern, paragraph, re.IGNORECASE) for pattern in legacy_exclusion)
        for paragraph in paragraphs
    ), "Explicitly exclude the legacy herdr 0.9.5 TUI as herdr-core evidence"


def test_t028_mux_evaluation_covers_selection_criteria_and_commands() -> None:
    report = _t028_read_report()
    body = _t028_markdown_prose(report)
    prose = " ".join(html.unescape(body).replace("`", "").split())
    criteria = {
        "AI operability": r"\bAI operability\b",
        "performance and responsiveness": r"\bperformance\s*(?:&|and|/)\s*responsiveness\b",
        "low resource overhead": r"\bresource overhead\b",
        "portability": r"\bportability\b",
        "remote access": r"\bremote[ -]access\b",
        "no-sudo ergonomics": r"\b(?:no[ -]sudo|without sudo)\b",
        "headless Linux": r"\b(?:headless.{0,60}Linux|Linux.{0,60}headless)\b",
        "warm runs": r"\bwarm\b",
        "MuxAdapter workload": r"\bMuxAdapter\b",
        "create, wait and close": r"\bcreate\s*[+,/]?\s*wait\s*[+,/]?\s*(?:and\s+)?close\b",
        "200k-line streaming": r"\b200(?:[ \t]*k|[,_ ]?000)\b(?:[ \t-]+\w+){0,2}[ \t-]+lines?\b",
        "5-session/10-pane load": _T028_LOADED,
    }
    for criterion, pattern in criteria.items():
        assert re.search(pattern, prose, re.IGNORECASE), f"Missing evaluation of {criterion}"

    headings = list(re.finditer(r"(?m)^ {0,3}(#{1,6})[ \t]+([^\n]+)", body))
    found_runnable = False
    for index, heading in enumerate(headings):
        if not re.search(
            r"\b(?:reproduc\w*|method(?:ology)?|benchmark commands)\b|^commands\s*$",
            heading[2],
            re.IGNORECASE,
        ):
            continue
        end = next(
            (later.start() for later in headings[index + 1 :] if len(later[1]) <= len(heading[1])),
            len(report),
        )
        section = report[heading.end() : end]
        fences = re.findall(
            r"(?ms)^ {0,3}(`{3,}|~{3,})[ \t]*(?:bash|sh|shell|console|python3?)?[ \t]*\n(.*?)"
            r"^ {0,3}\1[ \t]*$",
            section,
        )
        for _, code in fences:
            heredoc = re.search(
                r"(?ms)uv run\b[^\n]*python3?\s+-\s+<<'([A-Za-z0-9_]+)'\n(.*?)\n\1[ \t]*(?:\n|\Z)",
                code,
            )
            if heredoc is None:
                continue
            py_src = heredoc.group(2)
            # Parse AST and verify actual executable nodes (not comments like `# TODO ...`).
            tree = ast.parse(py_src)
            names_and_attrs: set[str] = set()
            string_literals: list[str] = []
            call_count = 0
            has_try_finally = False
            for node in ast.walk(tree):
                if isinstance(node, ast.Name):
                    names_and_attrs.add(node.id)
                elif isinstance(node, ast.Attribute):
                    names_and_attrs.add(node.attr)
                elif isinstance(node, ast.ImportFrom):
                    names_and_attrs.update(alias.name for alias in node.names)
                elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                    string_literals.append(node.value)
                elif isinstance(node, ast.Call):
                    call_count += 1
                elif isinstance(node, ast.Try) and node.finalbody:
                    has_try_finally = True
            required_symbols = {
                "RexAdapter",
                "TmuxAdapter",
                "TemporaryDirectory",
                "perf_counter",
                "median",
            }
            required_literals = (
                "HOME",
                "XDG_CONFIG_HOME",
                "XDG_STATE_HOME",
                "XDG_RUNTIME_DIR",
                "rex.sock",
                "tmux.sock",
                "kill-server",
                "smaps_rollup",
            )
            if (
                required_symbols <= names_and_attrs
                and has_try_finally
                and call_count >= 10
                and all(any(tok in lit for lit in string_literals) for tok in required_literals)
            ):
                found_runnable = True
                break
        if found_runnable:
            break
    assert found_runnable, (
        "Missing self-contained runnable Python benchmark script in the methodology section "
        "(must isolate HOME/XDG, wait for rex readiness, tear down both servers, and measure "
        "RexAdapter + TmuxAdapter + resource overhead)"
    )


@pytest.mark.parametrize("backend", ("rex", "tmux"))
@pytest.mark.parametrize(
    ("warning_at", "workload"),
    ((None, ""), (0, "pane"), (3, "pane"), (18, "editor"), (20, "editor"), (30, "stream")),
    ids=("clean", "pane-warmup", "pane-sample", "editor-warmup", "editor-sample", "stream"),
)
def test_t104_benchmark_rejects_cleanup_warning(
    backend: str, warning_at: int | None, workload: str, non_git_cwd: Path
) -> None:
    report = _t028_read_report().split("## 7. Reproducible Benchmark Methodology", 1)[1]
    source = re.search(r"(?ms)^uv run[^\n]* python - <<'PY'\n(.*?)^PY$", report)
    assert source is not None
    tree = ast.parse(source[1])
    # Execute the documented adapter workloads without running the native baselines
    # or the resource sampling portions of the benchmark.
    benchmark = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == f"benchmark_{backend}"
    )
    (adapter_workloads,) = (
        node
        for node in ast.walk(benchmark)
        if isinstance(node, ast.With)
        and "safeio.open_pinned_directory" in ast.unparse(node.items[0].context_expr)
    )
    namespace: dict[str, Any] = {"__name__": "mux_evaluation"}
    exec(compile(tree, str(_T028_REPORT), "exec"), namespace)
    pane = mux_base.PaneId(types.MuxBackendId(backend), "server", "session", "pane", "window")
    exited = mux_base.VisibleRunOutcome(types.VisibleRunStatus.EXITED, pane, exit_code=0)
    dirty = replace(exited, cleanup_failure=mux_base.MuxCleanupFailure.PANE_REMAINS)
    outcomes = [(pane, dirty if index == warning_at else exited) for index in range(35)]
    adapter = Mock()
    adapter.run_visible.side_effect = outcomes
    namespace.update(
        {
            f"{backend}_adapter": adapter,
            "dirs": {"work": non_git_cwd},
            "env": {},
            "nvim_cmd": ["/bin/true"],
            "stream_script": non_git_cwd / "emit_lines.py",
        }
    )
    code = compile(ast.Module(body=[adapter_workloads], type_ignores=[]), str(_T028_REPORT), "exec")

    if warning_at is None:
        exec(code, namespace)
        assert adapter.run_visible.call_count == 35
        assert [
            len(namespace[f"{backend}_{key}"]) for key in ("mux_pane", "mux_nvim", "stream")
        ] == [15, 10, 5]
    else:
        warning = mux_base.MuxCleanupFailure.PANE_REMAINS.value
        with pytest.raises(RuntimeError, match=rf"{backend} {workload}.*cleanup_failure={warning}"):
            exec(code, namespace)
        assert adapter.run_visible.call_count == warning_at + 1


@pytest.mark.parametrize(("backend", "goal_ms"), [("rex", 250), ("tmux", 100)])
def test_t028_mux_evaluation_compares_warm_medians_to_goals(backend: str, goal_ms: int) -> None:
    report = _t028_read_report()
    observed_workloads: set[tuple[str, str]] = set()
    for name, row in _t028_backend_rows(report):
        if name != backend or not any(re.search(rf"<\s*{goal_ms}\s*ms\b", v) for v in row.values()):
            continue
        context = " ".join(
            value for label, value in row.items() if "median" not in label.casefold()
        )
        verdict_cell = next(
            (
                value
                for label, value in row.items()
                if any(tok in label.casefold() for tok in ("comparison", "assessment", "verdict"))
            ),
            "",
        )
        assert verdict_cell, f"Missing explicit goal comparison verdict cell for {backend}: {row}"
        for label, value in row.items():
            amount = re.match(_T028_NUMBER, value)
            if (
                "median" not in label.casefold()
                or not amount
                or not re.search(r"\bms\b", f"{label} {value}")
            ):
                continue
            median_ms = float(amount[0].replace(",", ""))
            assert median_ms > 0
            # Verify leading verdict token (separate from parenthetical explanation) matches math.
            leading = re.match(r"^\s*(meets|exceeds)\b", verdict_cell, re.IGNORECASE)
            assert leading is not None, (
                f"{backend} goal comparison must begin with explicit Meets/Exceeds verdict: "
                f"{verdict_cell!r}"
            )
            verdict_word = leading.group(1).casefold()
            if median_ms < goal_ms:
                assert verdict_word == "meets", (
                    f"{backend} median {median_ms} ms < {goal_ms} ms must report Meets: "
                    f"{verdict_cell!r}"
                )
            else:
                assert verdict_word == "exceeds", (
                    f"{backend} median {median_ms} ms >= {goal_ms} ms must report Exceeds: "
                    f"{verdict_cell!r}"
                )
            workload = f"{label} {context}"
            layer = (
                "hardened"
                if re.search(r"\b(?:MuxAdapter|hardened)\b", workload, re.IGNORECASE)
                else "raw"
            )
            if re.search(r"\b(?:editor|nvim|neovim)\b", workload, re.IGNORECASE):
                observed_workloads.add((layer, "editor"))
            elif re.search(r"\bpane\b", workload, re.IGNORECASE):
                observed_workloads.add((layer, "pane"))
    assert {("hardened", "pane"), ("hardened", "editor")} <= observed_workloads, (
        f"Missing hardened MuxAdapter {backend} pane/editor median comparisons against "
        f"< {goal_ms} ms goal (saw {sorted(observed_workloads)})"
    )
    assert {("raw", "pane"), ("raw", "editor")} <= observed_workloads, (
        f"Missing raw native {backend} pane/editor baseline comparisons against "
        f"< {goal_ms} ms goal (saw {sorted(observed_workloads)})"
    )


@pytest.mark.parametrize("backend", ["rex", "tmux"])
def test_t028_mux_evaluation_records_streaming_and_resource_measurements(backend: str) -> None:
    report = _t028_read_report()
    measurements = [
        (label, value, " ".join(row.values()))
        for name, row in _t028_backend_rows(report)
        if name == backend
        for label, value in row.items()
        if re.match(_T028_NUMBER, value)
    ]
    assert any(
        re.search(
            r"\b(?:lines?|[km]i?b)(?:\s*/\s*|\s+per\s+)s(?:ec(?:ond)?s?)?\b",
            f"{label} {value}",
            re.IGNORECASE,
        )
        for label, value, _ in measurements
    ), f"Missing {backend} streaming throughput measurement"

    resource_rows = [
        row
        for name, row in _t028_backend_rows(report)
        if name == backend and any(k.casefold() == "scenario" for k in row)
    ]
    for scenario, pattern in (
        ("idle", r"^\s*idle\b"),
        ("loaded quiet (5 sessions / 10 panes)", rf"(?=.*\bquiet\b).*{_T028_LOADED}"),
        ("loaded active (5 sessions / 10 panes)", rf"(?=.*\bactive\b).*{_T028_LOADED}"),
    ):
        matched_rows = [
            row
            for row in resource_rows
            if re.search(
                pattern,
                next(v for k, v in row.items() if k.casefold() == "scenario"),
                re.IGNORECASE,
            )
        ]
        assert matched_rows, f"Missing {backend} resource row for {scenario}"
        for metric in ("RSS", "PSS", "CPU"):
            assert any(
                re.search(rf"\b{metric}\b", label, re.IGNORECASE) and re.match(_T028_NUMBER, value)
                for row in matched_rows
                for label, value in row.items()
            ), f"Missing {backend} {metric} measurement for {scenario}"


# T031: Bundled review skill and static shell completion.


@pytest.fixture(scope="module")
def t031_skill_bundle() -> types.SkillSnapshot:
    from sheba.resources import bundled_skill
    from sheba.resources.collect import collect_skill

    return collect_skill(bundled_skill("ai-diff-review"))


@pytest.fixture(scope="module")
def t031_skill_body(t031_skill_bundle: types.SkillSnapshot) -> str:
    markdown = next(
        entry.content for entry in t031_skill_bundle.entries if entry.relpath == "SKILL.md"
    )
    body = markdown[t031_skill_bundle.skill_index_bytes :].decode("utf-8")
    visible = re.sub(r"<!--.*?(?:-->|\Z)", "", body, flags=re.DOTALL)
    return visible.replace("`", "").replace("**", "")


def _t031_assert_documented(text: str, *terms: str) -> None:
    text = " ".join(text.split())
    missing = [
        term for term in terms if not re.search(rf"(?<![\w-]){re.escape(term)}(?![\w-])", text)
    ]
    assert not missing, f"Undocumented in ai-diff-review: {', '.join(missing)}"


def _t031_skill_blocks(text: str) -> list[str]:
    return [
        " ".join(block.casefold().split())
        for block in re.split(r"\n[ \t]*\n|\n(?=[*+-] |\d+\. |\|)", text)
    ]


def test_t031_ai_diff_review_skill_safe_collection(t031_skill_bundle: types.SkillSnapshot) -> None:
    from sheba.hosts.pi import _has_pi_skill_description
    from sheba.resources.collect import skill_frontmatter

    checkout = Path(__file__).resolve().parents[1]
    source = checkout / "skills" / "ai-diff-review"
    entries = {entry.relpath: entry.content for entry in t031_skill_bundle.entries}
    assert t031_skill_bundle.skill_id == "ai-diff-review"
    assert "LICENSE" in t031_skill_bundle.license_files
    assert (
        entries["LICENSE"]
        == (source / "LICENSE").read_bytes()
        == (checkout / "LICENSE").read_bytes()
    )
    markdown = entries["SKILL.md"]
    assert markdown == (source / "SKILL.md").read_bytes()
    assert "name: ai-diff-review" in skill_frontmatter(markdown).splitlines()
    assert _has_pi_skill_description(markdown)


def test_t031_ai_diff_review_skill_live_invocation(t031_skill_body: str) -> None:
    text = " ".join(t031_skill_body.split())
    assert not re.search(r"\b(?:deferred to v0\.3|in sheba v0\.2)\b", text, re.IGNORECASE)
    _t031_assert_documented(
        text,
        "v0.3",
        "sheba review",
        "working_tree",
        "--base",
        "--head",
        "A..B",
        "A...B",
        "--path",
        "--focus",
        "--annotations",
        "--target",
        "direct",
        "pane",
        "window",
        "--wait",
        "--json",
    )
    assert re.search(r"(?<![\w-])(?:--wait --json|--json --wait)(?![\w-])", text)


def test_t031_ai_diff_review_skill_closed_wire_schemas(t031_skill_body: str) -> None:
    request = _review_request_wire()
    result = _review_result_wire()
    _t031_assert_documented(
        t031_skill_body,
        "ReviewRequest v1",
        "ReviewResult v1",
        *request,
        *request["diff"],
        *request["focus"],
        *request["annotations"][0],
        *result,
        *result["comments"][0],
        "submitted",
        "cancelled",
    )
    assert any(
        re.search(
            r"\b(?:closed (?:wire |json )?(?:schemas?|objects?)|"
            r"exact (?:top-level )?(?:keys|fields)|unknown (?:keys|fields))\b",
            block,
        )
        for block in _t031_skill_blocks(t031_skill_body)
    ), "Describe the closed ReviewBridge wire schemas"


def test_t031_ai_diff_review_skill_atomic_result(t031_skill_body: str) -> None:
    assert any(
        re.search(r"\b(?:result(?:_path)?|reviewresult v1)\b", block)
        and re.search(r"\batomic(?:ally)?\b", block)
        and re.search(r"\b(?:0o)?0600\b", block)
        for block in _t031_skill_blocks(t031_skill_body)
    ), "Document atomic ReviewResult publication with mode 0600"


@pytest.mark.parametrize(
    ("code", "outcome"),
    [
        (
            3,
            r"missing_review_plugin|(?:missing|absent|unconfigured|no)\b.*\[review_plugin\]|"
            r"(?:\[review_plugin\]|review plugin).*\b(?:missing|absent|not configured)\b",
        ),
        (4, r"deni(?:ed|al)|ungranted|unauthori[sz]ed|conflict"),
        (5, r"unavailable|spawn[_ -]fail|fail\w* to (?:spawn|launch)"),
        (
            6,
            r"invalid_review_result|(?:unsafe|invalid)\b.*\bresult|corrupt (?:payload|json)|"
            r"mismatched session|result\b.*\b(?:invalid|unsafe|corrupt|mismatched)",
        ),
    ],
    ids=("missing-plugin", "denied", "unavailable", "invalid-result"),
)
def test_t031_ai_diff_review_skill_exit_codes(
    t031_skill_body: str, code: int, outcome: str
) -> None:
    assert any(
        re.search(rf"\bexit(?: code)?\s*[:=]?\s+{code}\b|\|\s*{code}\s*\|", block)
        and re.search(outcome, block)
        for block in _t031_skill_blocks(t031_skill_body)
    ), f"Document exit {code} and the condition that causes it"


def test_t031_ai_diff_review_skill_clean_close(t031_skill_body: str) -> None:
    assert any(
        all(term in block for term in ("closed_without_result", "cancelled"))
        and re.search(r"\b(?:clean\b.*\bexit|exit(?:s|ed)?\s+(?:0\b|cleanly))", block)
        and re.search(r"\b(?:no|without|absent|missing|does not exist)\b", block)
        for block in _t031_skill_blocks(t031_skill_body)
    ), "Document the cancelled result after a clean editor exit without a result file"


def test_t031_ai_diff_review_skill_trusted_wrapper(t031_skill_body: str) -> None:
    _t031_assert_documented(t031_skill_body, "[review_plugin]", "host.toml", "argv_template")
    blocks = _t031_skill_blocks(t031_skill_body)
    assert any("[review_plugin]" in block and re.search(r"\bowner\b", block) for block in blocks)
    assert any(
        all(term in block for term in ("{request_path}", "inert"))
        and re.search(r"\bmust\b", block)
        and re.search(r"\bfile ?system (?:data )?path\b", block)
        for block in blocks
    ), "Require custom wrappers to treat {request_path} as an inert filesystem data path"
    assert any(
        all(hook in block for hook in ("lua_module", "ex_command"))
        and re.search(r"\b(?:prefer|recommend\w*|use)\b", block)
        for block in blocks
    ), "Recommend the standard Neovim hooks"


_T031_SHELLS = ("bash", "zsh", "fish")
_T031_HELP = {"-h", "--help"}
_T031_NATIVE_COMMANDS = ("claim", "release", "sync", "recover")
_T031_NATIVE_TARGETS = (
    "project_models",
    "project_settings",
    "user_config",
    "user_mcp_config",
    "user_plugins",
)
_T031_PUBLIC_COMMANDS = {
    "run",
    "check",
    "doctor",
    "preset",
    "init",
    "bootstrap",
    "grant",
    "export-bin",
    *_T031_NATIVE_COMMANDS,
    "import",
    "model",
    "completion",
    "mux",
    "review",
}
_T031_BASH_PROBE = r"""
source "$1" || exit
shift
COMP_WORDS=(sheba "$@")
COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
COMP_LINE="${COMP_WORDS[*]}"
COMP_POINT=${#COMP_LINE}
_sheba_complete
printf '%s\n' "${COMPREPLY[@]}"
"""
_T031_ZSH_PROBE = r"""
compdef() { return 0; }
compset() {
    [[ "$#" == 2 && "$1" == -P && "$PREFIX" == ${~2}* ]] || return 1
    PREFIX="${PREFIX#${~2}}"
}
compadd() {
    [[ "$1" == -- ]] && shift
    local candidate
    for candidate in "$@"; do
        if [[ "$candidate" == "$PREFIX"* ]]; then
            printf '%s\n' "$candidate"
        fi
    done
}
_files() {
    [[ "$#" == 1 && "$1" == -/ && -o extendedglob ]] || return 1
    printf 'directory-completion:%s\n' "$PREFIX"
}
source "$1" || exit
shift
words=(sheba "$@")
CURRENT=${#words}
PREFIX="${words[CURRENT]}"
_sheba_complete
"""


def test_t031_completion_native_selectors_stay_compatible() -> None:
    from sheba import completion
    from sheba.hosts import base

    assert completion._TARGET_IDS == base.NATIVE_TARGET_IDS == _T031_NATIVE_TARGETS
    assert tuple(types.HostId) == completion._HOST_IDS


@pytest.fixture
def t031_audited_completion(v03_env: HermeticEnv, audited_sheba_entrypoint) -> Callable[[str], str]:
    profile = _CONFIG_V1 + '[profiles.internal-only-profile]\nhost = "pi"\n'
    v03_env.write_global_config(profile)
    v03_env.write_host_toml(profile + '\n[mux.rex]\nsession = "secret-mux-session"\n')
    canaries = create_canary_files(v03_env)
    private_roots = (
        v03_env.home,
        Path(v03_env.env["TMPDIR"]),
        *(Path(value) for name, value in v03_env.env.items() if name.startswith("XDG_")),
    )

    def generate(shell: str) -> str:
        before = _t025_tree_snapshot(*private_roots)
        result, events = audited_sheba_entrypoint(
            ["completion", shell], v03_env.env, cwd=v03_env.root
        )
        assert result.returncode == 0 and not result.stderr
        paths = [(event, Path(event.resolved_path or event.path)) for event in events]
        assert not [event for event, _ in paths if event.write_capable]
        assert not [
            path
            for _, path in paths
            if path == v03_env.root / "sheba.toml"
            or any(path.is_relative_to(root) for root in private_roots)
        ]
        assert _t025_tree_snapshot(*private_roots) == before
        assert not v03_env.sheba_state_dir.exists()
        imports = {path.name.partition(".")[0] for _, path in paths if "sheba" in path.parts[:-1]}
        assert "completion" in imports
        assert imports.isdisjoint({"cli", "types", "safeio"})
        assert not any(path.name.partition(".")[0] == "argparse" for _, path in paths)
        for forbidden in (
            "_exec",
            "_launch",
            "_preset-launch",
            "internal-only-profile",
            "secret-mux-session",
            *canaries.all_tokens,
        ):
            assert forbidden not in result.stdout, f"{shell} completion leaked {forbidden!r}"
        return result.stdout

    return generate


def _t031_fish_declarations(script: str) -> dict[tuple[str, ...], set[str]]:
    declarations: dict[tuple[str, ...], set[str]] = {}
    assert "complete -c sheba -f" in script.splitlines(), "Fish must disable filename completion"
    assert "contains -- -- $tokens" in script, "Fish must stop completing after `--`"
    assert "mux-open" not in script and "mux-run" not in script and "mux-status" not in script
    assert "model-set" not in script
    for line in script.splitlines():
        if not line.startswith("complete -c sheba "):
            continue
        args = shlex.split(line)[3:]
        if args == ["-f"]:
            continue
        assert "-n" in args, f"Unscoped Fish completion: {line}"
        helper, *scope = shlex.split(args[args.index("-n") + 1])
        assert helper == "__sheba_context" and scope
        context = () if scope == ["root"] else tuple(scope)
        if context in {("bootstrap-host",), ("run-host",)}:
            context = (context[0].removesuffix("-host"),)
        options = [
            prefix + args[args.index(option) + 1]
            for option, prefix in (("-s", "-"), ("-l", "--"))
            if option in args
        ]
        values = shlex.split(args[args.index("-a") + 1]) if "-a" in args else []
        declarations.setdefault(context, set()).update(options or values)
        if options and values:
            assert "-r" in args, f"Fish option with choices must take an argument: {line}"
            for option in options:
                declarations.setdefault((*context, option), set()).update(values)
    return declarations


def _t031_query_completion(
    binary: str,
    shell: str,
    script: Path,
    words: tuple[str, ...],
    v03_env: HermeticEnv,
    *,
    current: str = "",
) -> set[str]:
    if shell == "fish":
        command = [binary, "--no-config", "-c", 'source "$argv[1]"; complete -C "$argv[2]"', script]
        prefix = " ".join(("sheba", *words, current))
        queries = [(prefix,)]
        if not current and (not words or not words[-1].startswith("-")):
            # Fish suggests options after a leading dash.
            queries.append((prefix + "-",))
    elif shell == "zsh":
        command = [binary, "-f", "-c", _T031_ZSH_PROBE, "sheba", script]
        queries = [(*words, current)]
    else:
        command = [binary, "--noprofile", "--norc", "-c", _T031_BASH_PROBE, "sheba", script]
        queries = [(*words, current)]
    tokens = set()
    for query in queries:
        result = subprocess.run(
            [*command, *query],
            cwd=v03_env.root,
            env=v03_env.env,
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        assert result.returncode == 0 and not result.stderr, (query, result)
        tokens.update(line.partition("\t")[0] for line in result.stdout.splitlines() if line)
    return tokens


def _t031_completion_cases() -> dict[tuple[str, ...], set[str]]:
    mux_flags = {"--backend", "--cwd", "-C", "--json", *_T031_HELP}
    open_flags = mux_flags | {"--split", "--window", "--size", "--title", "--no-focus"}
    review_flags = mux_flags | {
        "--base",
        "--head",
        "--path",
        "--focus",
        "--annotations",
        "--target",
        "--wait",
    }
    backends = {"rex", "tmux", "zellij"}
    splits = {"right", "left", "above", "below"}
    diagnostic_flags = {
        "--host",
        "--profile",
        "--model",
        "--preset",
        "--entry",
        "--evidence",
        "--surface",
        "--instance",
        "-C",
        "--cwd",
        "--json",
        *_T031_HELP,
    }
    preset_change = {"--dry-run", "--accept-plan", "--json", *_T031_HELP}
    return {
        (): _T031_PUBLIC_COMMANDS | _T031_HELP,
        ("run",): {"pi", "codex", "agy", "--profile", "--instance", *_T031_HELP},
        ("run", "--profile"): {"clean", "daily"},
        ("run", "--instance"): set(),
        ("run", "--"): set(),
        ("check",): diagnostic_flags,
        ("doctor",): diagnostic_flags,
        ("doctor", "--surface"): {
            "terminal-tui",
            "t3-rpc",
            "headless-print",
            "headless-json",
            "codex-app-server",
            "codex-exec",
            "agy-acp",
        },
        ("preset",): {"apply", "remove", "recover", *_T031_HELP},
        ("preset", "apply"): preset_change
        | {"--revision", "--instance", "--source", "--cwd", "--approval", "--review-model"},
        ("preset", "remove"): preset_change,
        ("preset", "recover"): preset_change,
        ("preset", "apply", "--approval"): {"manual", "smart"},
        ("bootstrap",): {
            "pi",
            "codex",
            "agy",
            "--profile",
            "--instance",
            "--instance-name",
            "--model",
            "--cwd",
            "--dry-run",
            "--yes",
            "--accept-plan",
            "--json",
            *_T031_HELP,
        },
        ("bootstrap", "--profile"): {"clean", "daily"},
        ("bootstrap", "--instance"): {"native", "managed"},
        ("bootstrap", "--"): set(),
        ("import",): {
            "--host",
            "--dry-run",
            "--apply",
            "--yes",
            "--accept-plan",
            "--json",
            *_T031_HELP,
        },
        ("model",): {"list", "status", "set", *_T031_HELP},
        ("model", "list"): {"--host", "--cwd", "--json", *_T031_HELP},
        ("model", "status"): {"--host", "--cwd", "--json", *_T031_HELP},
        ("export-bin",): {
            "--bin-dir",
            "--dry-run",
            "--prune",
            "--force",
            "--include-unverified",
            "--json",
            *_T031_HELP,
        },
        ("completion",): {*_T031_SHELLS, *_T031_HELP},
        ("mux",): {"status", "open", "run", *_T031_HELP},
        ("mux", "status"): mux_flags,
        ("mux", "open"): open_flags,
        ("mux", "run"): open_flags | {"--wait"},
        ("review",): review_flags,
        ("review", "--target"): {"pane", "window", "direct"},
        ("mux", "status", "--backend"): backends,
        ("review", "--backend"): backends,
        ("mux", "open", "--split"): splits,
        ("mux", "run", "--split"): splits,
        ("mux", "run", "--"): set(),
        ("mux", "run", "--", "printf", "--backend"): set(),
        ("mux-open", "--split"): set(),
        ("model-set", "--scope"): set(),
        ("root",): set(),
        **{(command, "--target"): set(_T031_NATIVE_TARGETS) for command in _T031_NATIVE_COMMANDS},
    }


_T031_PI_THEMES = {"lytmode", "mocha", "tide", "system"}
_T031_PI_GUARDRAILS = {"--with-guardrails", "--guardrails", "--guardrails-source"}


@pytest.mark.parametrize("shell", _T031_SHELLS)
def test_t031_static_completion_command_scopes(
    shell: str, t031_audited_completion: Callable[[str], str]
) -> None:
    script = t031_audited_completion(shell)
    cases = _t031_completion_cases()
    if shell == "fish":
        declarations = _t031_fish_declarations(script)
        assert {words: declarations.get(words, set()) for words in cases} == cases
        assert declarations[("bootstrap-guardrails",)] == _T031_PI_GUARDRAILS
        assert declarations[("bootstrap-guardrails", "--guardrails-source")] == {
            "(__fish_complete_directories)"
        }
        assert declarations[("bootstrap-theme",)] == {"--theme"}
        assert declarations[("bootstrap-theme", "--theme")] == _T031_PI_THEMES
        return

    if shell == "zsh":
        assert script.startswith("#compdef sheba\n")
        dispatch = r"(?ms)^  if \(\( index == 1 \)\); then\n.*?^  fi\n"
        (zsh_dispatch,) = re.findall(dispatch, script)
        assert re.findall(dispatch, t031_audited_completion("bash")) == [zsh_dispatch]
    assert '== "--" ]]' in script[: script.index("  if (( index == 1 )); then")]
    declarations = dict(re.findall(r"(?m)^ +([\w-]+)\) candidates='([^']*)' ;;$", script))
    for words in (("mux", "status"), ("mux", "open"), ("mux", "run"), ("review",)):
        assert set(declarations[words[-1]].split()) == cases[words]
    assert set(declarations["bootstrap"].split()) == cases[("bootstrap",)] - {"pi", "codex", "agy"}
    candidate_sets = [set(value.split()) for value in re.findall(r"candidates='([^']*)'", script)]
    assert _T031_PI_GUARDRAILS in [
        set(value.split()) for value in re.findall(r"candidates\+='([^']*)'", script)
    ]
    (run_hosts,) = re.findall(r'candidates="\$candidates ([^"]+)"', script)
    (run_options,) = re.findall(r"(?m)^      run\) candidates='([^']*)' ;;$", script)
    assert set(run_options.split()) | set(run_hosts.split()) == cases[("run",)]
    assert all(expected in candidate_sets for words, expected in cases.items() if words != ("run",))
    assert _T031_PI_THEMES in candidate_sets


@pytest.mark.parametrize("shell", _T031_SHELLS)
def test_t031_completion_command_scopes(
    shell: str,
    v03_env: HermeticEnv,
    t031_audited_completion: Callable[[str], str],
    mux_evidence: MuxEvidence,
) -> None:
    capability = f"completion.{shell}.probe"
    binary = shutil.which(shell, path=v03_env.env["PATH"])
    if binary is None:
        mux_evidence.blocked(capability, f"{shell} was not found on PATH")
    script_path = v03_env.root / f"completion.{shell}"
    script_path.write_text(t031_audited_completion(shell), encoding="utf-8")

    differences = []
    for words, expected in _t031_completion_cases().items():
        actual = _t031_query_completion(binary, shell, script_path, words, v03_env)
        if actual != expected:
            query = " ".join(("sheba", *words, "<TAB>"))
            differences.append(
                f"{shell}, {query}: missing {sorted(expected - actual)}, "
                f"unexpected {sorted(actual - expected)}"
            )
    assert not differences, "\n".join(differences)

    bootstrap_flags = _t031_completion_cases()[("bootstrap",)] - {"pi", "codex", "agy"}
    for host in ("pi", "codex", "agy"):
        actual = _t031_query_completion(binary, shell, script_path, ("bootstrap", host), v03_env)
        extra = _T031_PI_GUARDRAILS | {"--theme"} if host == "pi" else set()
        assert actual == bootstrap_flags | extra

    assert (
        _t031_query_completion(binary, shell, script_path, ("bootstrap", "pi", "--theme"), v03_env)
        == _T031_PI_THEMES
    )
    assert _t031_query_completion(
        binary, shell, script_path, ("bootstrap", "pi"), v03_env, current="--theme=moc"
    ) == ({"mocha"} if shell == "zsh" else {"--theme=mocha"})
    for words in (
        ("bootstrap", "--instance", "managed", "pi", "--theme"),
        ("bootstrap", "--instance=managed", "pi", "--theme"),
    ):
        assert "mocha" in _t031_query_completion(
            binary, shell, script_path, words, v03_env, current="m"
        )
    for words in (
        ("bootstrap", "--profile", "daily", "pi"),
        ("bootstrap", "--profile=daily", "pi"),
        ("bootstrap", "--model", "pi", "pi"),
    ):
        assert "--theme" in _t031_query_completion(
            binary, shell, script_path, words, v03_env, current="--th"
        )
    for words in (
        ("bootstrap", "pi", "--instance", "native"),
        ("bootstrap", "--instance=native", "pi"),
        ("bootstrap", "pi", "--profile", "clean"),
        ("bootstrap", "--profile=clean", "pi"),
        ("bootstrap", "--model", "pi"),
        ("bootstrap", "--model=pi", "codex"),
        ("bootstrap", "pi", "--"),
    ):
        assert "--theme" not in _t031_query_completion(
            binary, shell, script_path, words, v03_env, current="--th"
        )
    if shell == "bash":
        assert _t031_query_completion(
            binary, shell, script_path, ("bootstrap", "pi", "--theme", "="), v03_env, current="mo"
        ) == {"mocha"}
        for value in ("managed", "native"):
            words = ("bootstrap", "--instance", "=", value, "pi")
            actual = _t031_query_completion(
                binary, shell, script_path, words, v03_env, current="--th"
            )
            assert ("--theme" in actual) == (value == "managed")
        for value in ("daily", "clean"):
            words = ("bootstrap", "--profile", "=", value, "pi")
            actual = _t031_query_completion(binary, shell, script_path, words, v03_env, current="-")
            assert actual & _T031_PI_GUARDRAILS == (
                _T031_PI_GUARDRAILS if value == "daily" else set()
            )
    assert (
        _t031_query_completion(
            binary, shell, script_path, ("run", "pi", "--"), v03_env, current="--theme"
        )
        == set()
    )

    guardrails_allowed = (
        ("pi", "--instance", "native"),
        ("--instance=native", "pi"),
        ("--profile", "daily", "pi", "--instance=managed"),
        ("pi", "--profile=daily"),
        ("--model", "codex", "pi"),
    )
    guardrails_blocked = (
        (),
        ("codex",),
        ("--profile=daily", "agy"),
        ("pi", "--profile", "clean"),
        ("--profile", "clean", "pi"),
        ("pi", "--profile=clean"),
        ("--profile=clean", "pi"),
        ("--model", "pi"),
        ("pi", "--"),
    )
    for args in (*guardrails_allowed, *guardrails_blocked):
        flags = _t031_query_completion(
            binary, shell, script_path, ("bootstrap", *args), v03_env, current="-"
        )
        expected = _T031_PI_GUARDRAILS if args in guardrails_allowed else set()
        assert flags & _T031_PI_GUARDRAILS == expected, (args, flags)

    directory_name = "guardrails=inputs" if shell == "zsh" else "guardrails-inputs"
    completion_root = v03_env.root / directory_name
    restored = completion_root / "restored"
    restored.mkdir(parents=True)
    (completion_root / "resource.tgz").touch()
    path_prefix = f"{completion_root}/res"
    guardrails_source = "--guardrails-source"
    for args in (("pi", "--instance=native"), ("codex",), ("--profile=clean", "pi")):
        for attached in (False, True):
            value_prefix = f"{guardrails_source}=" if attached else ""
            words = ("bootstrap", *args, "--with-guardrails")
            actual = _t031_query_completion(
                binary,
                shell,
                script_path,
                words if attached else (*words, guardrails_source),
                v03_env,
                current=f"{value_prefix}{path_prefix}",
            )
            if args != ("pi", "--instance=native"):
                assert actual == set(), (args, attached, actual)
            elif shell == "zsh":
                assert actual == {f"directory-completion:{path_prefix}"}
            else:
                suffix = "/" if shell == "fish" else ""
                assert actual == {f"{value_prefix}{restored}{suffix}"}

    mux_evidence.record(
        capability,
        types.ExecutionStatus.PASS,
        types.CapabilityState.PASSED,
        f"executed completion in {shell}",
    )


@pytest.mark.parametrize("shell", _T031_SHELLS)
def test_t031_completion_latency_vs_goal(
    shell: str, v03_env: HermeticEnv, mux_evidence: MuxEvidence
) -> None:
    from sheba.completion import try_completion

    launcher = Path(sys.executable).with_name("sheba")
    assert launcher.is_file() and os.access(launcher, os.X_OK), "installed Sheba launcher required"
    args = ["completion", shell]
    warmups, sample_count = 3, 15
    in_process_samples = []
    subprocess_samples = []
    with redirect_stdout(io.StringIO()):
        for _ in range(warmups + sample_count):
            started = time.perf_counter()
            status = try_completion(args)
            in_process_samples.append((time.perf_counter() - started) * 1000)
            assert status == 0
    for _ in range(warmups + sample_count):
        started = time.perf_counter()
        proc = subprocess.run(
            [launcher, *args],
            cwd=v03_env.root,
            env=v03_env.env,
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        subprocess_samples.append((time.perf_counter() - started) * 1000)
        assert proc.returncode == 0 and proc.stdout and not proc.stderr

    in_process_ms = median(in_process_samples[warmups:])
    subprocess_ms = median(subprocess_samples[warmups:])
    goal_ms = 30
    in_process_meets_goal = 0 < in_process_ms < goal_ms
    subprocess_meets_goal = 0 < subprocess_ms < goal_ms
    mux_evidence.record(
        f"completion_latency.{shell}",
        types.ExecutionStatus.PASS
        if in_process_meets_goal and subprocess_meets_goal
        else types.ExecutionStatus.FAIL,
        types.CapabilityState.PASSED
        if in_process_meets_goal and subprocess_meets_goal
        else types.CapabilityState.UNMET,
        json.dumps(
            {
                "in_process_median_ms": in_process_ms,
                "subprocess_median_ms": subprocess_ms,
                "goal_ms": goal_ms,
                "in_process_meets_goal": in_process_meets_goal,
                "subprocess_meets_goal": subprocess_meets_goal,
            }
        ),
    )
    assert in_process_meets_goal, (
        f"{shell} in-process median {in_process_ms:.3f} ms outside (0, {goal_ms}) ms"
    )
    assert subprocess_meets_goal, (
        f"{shell} installed completion median {subprocess_ms:.3f} ms exceeded < {goal_ms} ms goal"
    )


def test_t080_generated_completion_scripts_match_renderer(v03_env: HermeticEnv) -> None:
    result = subprocess.run(
        [sys.executable, _T028_ROOT / "scripts/render-completion.py", "--check"],
        cwd=v03_env.root,
        env=v03_env.env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    "startup_hook", ["sitecustomize", "sheba-pth", "virtualenv-pth", "virtualenv-pyc"]
)
@pytest.mark.parametrize("separate_install", [False, True])
def test_t080_completion_uses_marker_interpreter_site(
    tmp_path: Path, v03_env: HermeticEnv, separate_install: bool, startup_hook: str
) -> None:
    from sheba.completion import completion_script

    interp = tmp_path / "interpreter"
    install = tmp_path / "prefix" if separate_install else interp
    base_python = Path(sys.executable).resolve()
    python = interp / "bin/python"
    python.parent.mkdir(parents=True)
    python.symlink_to(base_python)
    (interp / "pyvenv.cfg").write_text(
        f"home = {base_python.parent}\ninclude-system-site-packages = false\n"
    )
    site_rel = Path(f"lib/python{sys.version_info.major}.{sys.version_info.minor}/site-packages")
    site_dir = interp / site_rel
    site_dir.mkdir(parents=True)
    marker = tmp_path / "observed-prefix"
    observed = (
        f"import sys; open({str(marker)!r}, 'a').write("
        "f'{sys.prefix}:{sys.flags.no_site}:{sys.argv[1:]}\\n')\n"
    )
    if startup_hook == "sheba-pth":
        (site_dir / "00_sheba_no_bytecode.pth").write_text(observed)
    elif startup_hook.startswith("virtualenv-"):
        (site_dir / "_virtualenv.pth").write_text("import _virtualenv\n")
        hook = site_dir / "_virtualenv.py"
        if startup_hook == "virtualenv-pth":
            hook.write_text(observed)
        else:
            stock_hook = Path(sys.executable).parent.parent / site_rel / hook.name
            if stock_hook.is_file():
                shutil.copy2(stock_hook, hook)
            else:
                hook.write_text("# The interpreter will execute the active cache.\n")
            active_source = tmp_path / "active_virtualenv.py"
            active_source.write_text(
                f"import atexit\ndef record():\n    {observed}atexit.register(record)\n"
            )
            cache = site_dir / "__pycache__" / Path(cache_from_source(hook, optimization="")).name
            py_compile.compile(
                str(active_source),
                cfile=str(cache),
                dfile=str(hook),
                doraise=True,
                invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH,
            )
    else:
        (site_dir / "sitecustomize.py").write_text(observed)
    package_site = install / site_rel
    package_site.mkdir(parents=True, exist_ok=True)
    (package_site / "sheba").symlink_to(_T028_ROOT / "src/sheba", target_is_directory=True)
    launcher = install / "bin/sheba"
    launcher.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(_T028_ROOT / "scripts/sheba", launcher)
    launcher.with_name(".sheba-python").write_text(f"#!{python}\n")

    def run_startup(command: list[Path | str], **overrides: str) -> bytes:
        result = subprocess.run(
            command,
            env=v03_env.env | overrides,
            cwd=tmp_path,
            capture_output=True,
            check=True,
            timeout=5,
        )
        assert not result.stderr
        return result.stdout

    args = ["completion", "fish"]
    assert run_startup([python, "-B", "-c", "pass", *args]) == b""
    native = marker.read_text().splitlines()
    assert native and set(native) == {f"{interp}:0:{args}"}
    marker.unlink()
    command = [launcher, *args]
    expected = completion_script("fish")
    assert run_startup(command) == expected.encode("utf-8")
    assert not marker.exists()
    assert run_startup(command, SHEBA_COMPLETION_PYTHON="1") == expected.encode("utf-8")
    assert marker.read_text().splitlines() == native
    marker.unlink()
    assert run_startup(command, PYTHONIOENCODING="utf-16le") == expected.encode("utf-16le")
    assert marker.read_text().splitlines() == native


def test_t031_completion_python_path_loads_editable_sitecustomize(
    v03_env: HermeticEnv, tmp_path: Path
) -> None:
    venv = tmp_path / "venv"
    bindir = venv / "bin"
    py_dir = f"python{sys.version_info.major}.{sys.version_info.minor}"
    site_dir = venv / "lib" / py_dir / "site-packages"
    bindir.mkdir(parents=True)
    (site_dir / "sheba" / "_bundled_skills").mkdir(parents=True)

    launcher_src = _T028_ROOT / "scripts" / "sheba"
    launcher = bindir / "sheba"
    shutil.copy2(launcher_src, launcher)
    launcher.chmod(0o755)
    helper = bindir / ".sheba-python"
    helper.write_text(f"#!{sys.executable}\n", encoding="utf-8")
    helper.chmod(0o755)

    (site_dir / "_editable_impl_sheba.pth").write_text(
        f"{(_T028_ROOT / 'src').resolve()}\n", encoding="utf-8"
    )
    marker = tmp_path / "sitecustomize.ran"
    (site_dir / "sitecustomize.py").write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('loaded', encoding='utf-8')\n",
        encoding="utf-8",
    )

    stale = tmp_path / "stale"
    (stale / "sheba").mkdir(parents=True)
    (stale / "sheba" / "__init__.py").write_text("raise AssertionError('stale package')\n")
    env = v03_env.env | {"SHEBA_COMPLETION_PYTHON": "1", "PYTHONPATH": str(stale)}
    proc = subprocess.run(
        [str(launcher), "completion", "bash"],
        cwd=v03_env.root,
        env=env,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    assert "_sheba_complete" in proc.stdout and not proc.stderr
    assert marker.read_text(encoding="utf-8") == "loaded"


def test_t031_completion_python_path_preserves_pth_hooks_wheel_precedence_lc_ctype_and_exit6(
    v03_env: HermeticEnv, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    from sheba.completion import emit_completion

    # 1. Executable `.pth` hook, wheel precedence over PYTHONPATH, and native LC_CTYPE restoration.
    venv = tmp_path / "wheel-venv"
    bindir = venv / "bin"
    py_dir = f"python{sys.version_info.major}.{sys.version_info.minor}"
    site_dir = venv / "lib" / py_dir / "site-packages"
    bindir.mkdir(parents=True)
    site_dir.mkdir(parents=True)

    launcher = bindir / "sheba"
    shutil.copy2(_T028_ROOT / "scripts" / "sheba", launcher)
    launcher.chmod(0o755)
    helper = bindir / ".sheba-python"
    helper.write_text(f"#!{sys.executable}\n", encoding="utf-8")
    helper.chmod(0o755)

    # Install a wheel-style `sheba` package into site_dir.
    wheel_sheba = site_dir / "sheba"
    wheel_sheba.mkdir()
    shutil.copy2(_T028_ROOT / "src" / "sheba" / "__init__.py", wheel_sheba / "__init__.py")
    shutil.copy2(_T028_ROOT / "src" / "sheba" / "completion.py", wheel_sheba / "completion.py")
    shutil.copy2(_T028_ROOT / "src" / "sheba" / "_stdio.py", wheel_sheba / "_stdio.py")

    # Executable `.pth` hook verifies hook execution (counting runs) AND native env (LC_CTYPE).
    pth_marker = tmp_path / "pth-hook.jsonl"
    (site_dir / "zz_audit_hook.pth").write_text(
        "import json, subprocess; "
        "lc = subprocess.check_output(['/bin/sh', '-c', 'printf %s \"${LC_CTYPE-UNSET}\"'], "
        "text=True); "
        f"open({str(pth_marker)!r}, 'a', encoding='utf-8').write("
        "json.dumps({'lc_ctype': lc}) + '\\n')\n",
        encoding="utf-8",
    )

    # Conflicting older `sheba` on PYTHONPATH must NOT shadow the installed wheel.
    stale = tmp_path / "stale-pypath"
    (stale / "sheba").mkdir(parents=True)
    (stale / "sheba" / "__init__.py").write_text("", encoding="utf-8")
    (stale / "sheba" / "completion.py").write_text(
        "def emit_completion(shell: str) -> int:\n"
        "    print('STALE_PYTHONPATH_COMPLETION')\n"
        "    return 0\n",
        encoding="utf-8",
    )

    env = v03_env.env | {"SHEBA_COMPLETION_PYTHON": "1"}
    env.pop("LC_ALL", None)
    env.pop("LC_CTYPE", None)
    env["LANG"] = "C"
    env["PYTHONPATH"] = str(stale)
    proc = subprocess.run(
        [str(launcher), "completion", "bash"],
        cwd=v03_env.root,
        env=env,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    assert "STALE_PYTHONPATH_COMPLETION" not in proc.stdout
    assert "_sheba_complete" in proc.stdout
    runs = [json.loads(line) for line in pth_marker.read_text(encoding="utf-8").splitlines()]
    assert runs == [{"lc_ctype": "UNSET"}]

    # 1b. External selected wheel directory already present on PYTHONPATH still processes its
    #     `.pth` hook exactly once (not skipped by sys.path membership, not double-run).
    pth_marker.unlink()
    env_with_self = env | {"PYTHONPATH": f"{site_dir}{os.pathsep}{stale}"}
    proc_self = subprocess.run(
        [str(launcher), "completion", "bash"],
        cwd=v03_env.root,
        env=env_with_self,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert proc_self.returncode == 0, (proc_self.stdout, proc_self.stderr)
    assert "STALE_PYTHONPATH_COMPLETION" not in proc_self.stdout
    assert "_sheba_complete" in proc_self.stdout
    self_runs = [json.loads(line) for line in pth_marker.read_text(encoding="utf-8").splitlines()]
    assert self_runs == [{"lc_ctype": "UNSET"}]

    # 1c. Enabled user-site `.pth` hook on a non-venv interpreter runs cleanly.
    user_venv = tmp_path / "user-site-prefix"
    user_bindir = user_venv / "bin"
    user_site_dir = user_venv / "lib" / py_dir / "site-packages"
    user_bindir.mkdir(parents=True)
    user_site_dir.mkdir(parents=True)
    user_launcher = user_bindir / "sheba"
    shutil.copy2(_T028_ROOT / "scripts" / "sheba", user_launcher)
    user_launcher.chmod(0o755)
    base_python = Path(sys.executable).resolve()
    user_helper = user_bindir / ".sheba-python"
    user_helper.write_text(f"#!{base_python}\n", encoding="utf-8")
    user_helper.chmod(0o755)
    user_wheel = user_site_dir / "sheba"
    user_wheel.mkdir()
    shutil.copy2(_T028_ROOT / "src" / "sheba" / "__init__.py", user_wheel / "__init__.py")
    shutil.copy2(_T028_ROOT / "src" / "sheba" / "completion.py", user_wheel / "completion.py")
    shutil.copy2(_T028_ROOT / "src" / "sheba" / "_stdio.py", user_wheel / "_stdio.py")

    user_base = tmp_path / "userbase"
    user_base_site = user_base / "lib" / py_dir / "site-packages"
    user_base_site.mkdir(parents=True)
    user_marker = tmp_path / "user-site-hook.log"
    (user_base_site / "zz_user_hook.pth").write_text(
        f"import pathlib; pathlib.Path({str(user_marker)!r}).open('a').write('ran\\n')\n",
        encoding="utf-8",
    )
    user_env = v03_env.env | {"SHEBA_COMPLETION_PYTHON": "1"}
    user_env.pop("PYTHONNOUSERSITE", None)
    user_env.pop("PYTHONPATH", None)
    user_env["PYTHONUSERBASE"] = str(user_base)
    proc_user = subprocess.run(
        [str(user_launcher), "completion", "bash"],
        cwd=v03_env.root,
        env=user_env,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert proc_user.returncode == 0, (proc_user.stdout, proc_user.stderr)
    assert "_sheba_complete" in proc_user.stdout
    assert user_marker.read_text(encoding="utf-8").splitlines() == ["ran"]

    # 1d. `usercustomize.py` on PYTHONPATH runs once when user site is enabled on base interpreter.
    (user_base_site / "zz_user_hook.pth").unlink()
    uc_pypath = tmp_path / "uc-pypath"
    uc_pypath.mkdir()
    uc_marker = tmp_path / "uc-pypath.log"
    (uc_pypath / "usercustomize.py").write_text(
        f"import pathlib\npathlib.Path({str(uc_marker)!r}).open('a').write('uc_pypath\\n')\n",
        encoding="utf-8",
    )
    proc_uc_pp = subprocess.run(
        [str(user_launcher), "completion", "bash"],
        cwd=v03_env.root,
        env=user_env | {"PYTHONPATH": str(uc_pypath)},
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert proc_uc_pp.returncode == 0, (proc_uc_pp.stdout, proc_uc_pp.stderr)
    assert "_sheba_complete" in proc_uc_pp.stdout
    assert uc_marker.read_text(encoding="utf-8").splitlines() == ["uc_pypath"]

    # 1e. `_editable_impl_sheba.pth` in the enabled user site pointing to a dir with
    #     `usercustomize.py` is NOT skipped and runs `usercustomize.py` once.
    uc_pth_dir = tmp_path / "uc-from-user-pth"
    uc_pth_dir.mkdir()
    uc_pth_marker = tmp_path / "uc-pth.log"
    (uc_pth_dir / "usercustomize.py").write_text(
        f"import pathlib\npathlib.Path({str(uc_pth_marker)!r}).open('a').write('uc_pth\\n')\n",
        encoding="utf-8",
    )
    (user_base_site / "_editable_impl_sheba.pth").write_text(f"{uc_pth_dir}\n", encoding="utf-8")
    proc_uc_pth = subprocess.run(
        [str(user_launcher), "completion", "bash"],
        cwd=v03_env.root,
        env=user_env,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert proc_uc_pth.returncode == 0, (proc_uc_pth.stdout, proc_uc_pth.stderr)
    assert "_sheba_complete" in proc_uc_pth.stdout
    assert uc_pth_marker.read_text(encoding="utf-8").splitlines() == ["uc_pth"]

    # 1f. Complementary isolated-venv check: `.venv/bin/sheba completion bash` must NOT run
    #     `usercustomize.py` from PYTHONPATH when the venv disables user site-packages.
    iso_uc_marker = tmp_path / "iso-uc.log"
    iso_uc_dir = tmp_path / "iso-uc-pypath"
    iso_uc_dir.mkdir()
    (iso_uc_dir / "usercustomize.py").write_text(
        f"import pathlib\npathlib.Path({str(iso_uc_marker)!r}).write_text('ran')\n",
        encoding="utf-8",
    )
    venv_launcher = Path(sys.executable).with_name("sheba")
    iso_env = v03_env.env | {"SHEBA_COMPLETION_PYTHON": "1"}
    iso_env.pop("PYTHONNOUSERSITE", None)
    iso_env["PYTHONPATH"] = str(iso_uc_dir)
    proc_iso = subprocess.run(
        [str(venv_launcher), "completion", "bash"],
        cwd=v03_env.root,
        env=iso_env,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert proc_iso.returncode == 0, (proc_iso.stdout, proc_iso.stderr)
    assert "_sheba_complete" in proc_iso.stdout
    assert not iso_uc_marker.exists()

    # 1g. Repeated `include-system-site-packages` in `pyvenv.cfg` honors the last value (`false`),
    #     matching CPython's `site.venv()` parser.
    dup_venv = tmp_path / "dup-pyvenv"
    dup_bindir = dup_venv / "bin"
    dup_site = dup_venv / "lib" / py_dir / "site-packages"
    dup_bindir.mkdir(parents=True)
    dup_site.mkdir(parents=True)
    (dup_venv / "pyvenv.cfg").write_text(
        "include-system-site-packages = true\ninclude-system-site-packages = false\n",
        encoding="utf-8",
    )
    dup_py = dup_bindir / "python3"
    dup_py.symlink_to(base_python)
    dup_launcher = dup_bindir / "sheba"
    shutil.copy2(_T028_ROOT / "scripts" / "sheba", dup_launcher)
    dup_launcher.chmod(0o755)
    dup_helper = dup_bindir / ".sheba-python"
    dup_helper.write_text(f"#!{dup_py}\n", encoding="utf-8")
    dup_helper.chmod(0o755)
    dup_wheel = dup_site / "sheba"
    dup_wheel.mkdir()
    shutil.copy2(_T028_ROOT / "src" / "sheba" / "__init__.py", dup_wheel / "__init__.py")
    shutil.copy2(_T028_ROOT / "src" / "sheba" / "completion.py", dup_wheel / "completion.py")
    shutil.copy2(_T028_ROOT / "src" / "sheba" / "_stdio.py", dup_wheel / "_stdio.py")
    proc_dup = subprocess.run(
        [str(dup_launcher), "completion", "bash"],
        cwd=v03_env.root,
        env=iso_env,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert proc_dup.returncode == 0, (proc_dup.stdout, proc_dup.stderr)
    assert "_sheba_complete" in proc_dup.stdout
    assert not iso_uc_marker.exists()

    # 2. Broken stdout whose `.buffer` property raises ValueError maps to exit 6 + diagnostic.
    class _BrokenBufferStream:
        @property
        def buffer(self) -> Any:
            raise ValueError("I/O operation on closed file")

    monkeypatch.setattr(sys, "stdout", _BrokenBufferStream())
    rc = emit_completion("bash")
    captured = capsys.readouterr()
    assert rc == 6
    assert "failed to write output stream" in captured.err


@pytest.mark.parametrize("shell", _T031_SHELLS)
@pytest.mark.parametrize("python_mode", [False, True], ids=["static", "python"])
def test_t080_installed_completion_maps_broken_pipe_to_exit6(
    v03_env: HermeticEnv, shell: str, python_mode: bool
) -> None:
    launcher = Path(sys.executable).with_name("sheba")
    env = v03_env.env | ({"SHEBA_COMPLETION_PYTHON": "1"} if python_mode else {})
    reader, writer = os.pipe()
    os.close(reader)
    with os.fdopen(writer, "wb") as broken_pipe:
        result = subprocess.run(
            [launcher, "completion", shell],
            cwd=v03_env.root,
            env=env,
            stdout=broken_pipe,
            stderr=subprocess.PIPE,
            check=False,
            timeout=5,
        )
    assert result.returncode == 6
    assert result.stderr == b"sheba: failed to write output stream\n"


def test_t080_static_completion_maps_file_size_limit_to_exit6(
    tmp_path: Path, v03_env: HermeticEnv
) -> None:
    launcher = Path(sys.executable).with_name("sheba")
    output = tmp_path / "partial.bash"
    with output.open("wb") as stream:
        result = subprocess.run(
            ["/bin/sh", "-c", 'ulimit -f 1 && exec "$@"', "sh", launcher, "completion", "bash"],
            cwd=v03_env.root,
            env=v03_env.env,
            stdout=stream,
            stderr=subprocess.PIPE,
            timeout=5,
            check=False,
        )
    assert 0 < output.stat().st_size <= 1024
    assert result.returncode == 6
    assert result.stderr == b"sheba: failed to write output stream\n"


@pytest.mark.parametrize("args", [("COMPLETION", "bash"), ("completion", "BASH")])
def test_t080_completion_requires_exact_case(v03_env: HermeticEnv, args: tuple[str, str]) -> None:
    result = subprocess.run(
        [Path(sys.executable).with_name("sheba"), *args],
        cwd=v03_env.root,
        env=v03_env.env | {"BASHOPTS": "nocasematch"},
        capture_output=True,
        timeout=5,
        check=False,
    )
    assert result.returncode == 2
    assert not result.stdout and result.stderr


@pytest.mark.parametrize("program", ["rex", "git", "wrapper", "nvim"])
@pytest.mark.parametrize("selection", ["protected", "alias", "allowed"])
def test_t105_selected_program_paths(
    program: str,
    selection: str,
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    caller = tmp_path / "caller"
    protected = caller / "sessions"
    protected.mkdir(parents=True)
    marker = tmp_path / "called"
    received = "raise SystemExit(17)\n"
    if selection == "allowed":
        if program == "git":
            git = shutil.which("git", path=v03_env.env["PATH"])
            assert git
            received = f"import os, sys\nos.execv({git!r}, [{git!r}, *sys.argv[1:]])\n"
        else:
            received = "raise SystemExit(0)\n"
    exe = _write_exec_script(
        (caller if selection == "allowed" else protected) / program,
        f"from pathlib import Path\nPath({str(marker)!r}).touch()\n" + received,
    )
    if selection == "alias":
        alias = caller / program
        alias.symlink_to(exe)
        exe = alias
    env = v03_env.env | {"PATH": str(exe.parent) + os.pathsep + v03_env.env["PATH"]}
    config_text = _CONFIG_V1
    if program == "rex":
        config_text += f'[mux.rex]\nbinary = "{exe}"\n'
        # A missing socket preserves the ordinary unavailable-server outcome for a permitted client.
        argv = ["mux", "status", "--backend", "rex", "--json"]
    else:
        if program == "wrapper":
            config_text += _review_wrapper_config(str(exe))
        elif program == "nvim":
            config_text += (
                f'[review_plugin]\nmode = "lua_module"\nmodule = "audit"\nnvim_binary = "{exe}"\n'
            )
        else:
            config_text += _review_wrapper_config(str(review_test_editor[0]))
        argv = ["review", "--json"]
    v03_env.write_host_toml(config_text)
    run = subprocess.run(
        [sys.executable, "-m", "sheba", *argv],
        env=env,
        cwd=review_repo,
        capture_output=True,
        text=True,
        timeout=12,
        check=False,
    )
    if selection == "allowed":
        assert run.returncode == (5 if program == "rex" else 0), run.stderr
        assert marker.exists() == (program != "rex")
    else:
        # Explicit protected paths in host.toml are already invalid configuration.
        if selection == "protected" and program != "git":
            _assert_cli_error(run, 2)
        else:
            _assert_cli_error(run, 4, "unsafe_path")
        assert str(exe) not in run.stderr
        assert not marker.exists()
        assert not _review_files(env)


@pytest.mark.parametrize("layout", ["main", "relative-commondir"])
@pytest.mark.parametrize("ref_name", ["ORIG_HEAD", "MERGE_AUTOSTASH"])
@pytest.mark.parametrize("kind", ["regular", "symlink", "hardlink", "fifo"])
def test_t106_worktree_ref_screening(
    layout: str,
    ref_name: str,
    kind: str,
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    tree = review_repo
    admin = review_repo / ".git"
    if layout == "relative-commondir":
        tree = add_linked_worktree(review_repo, tmp_path / "linked", env=v03_env.env)
        admin = admin / "worktrees" / "linked"
        assert (admin / "commondir").read_text().strip() == "../.."

    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-C", str(tree), *args], env=v03_env.env, text=True
        ).strip()

    oid = git("rev-parse", "HEAD")
    git("commit", "-q", "--allow-empty", "-m", "new tip")
    ref = admin / ref_name
    ref.unlink(missing_ok=True)
    selected = f"{ref_name}~0"
    if kind == "regular":
        ref.write_text(f"{oid}\n", encoding="ascii")
        assert git("merge-base", "--", selected, "HEAD") == oid
    elif kind == "fifo":
        os.mkfifo(ref, 0o600)
    else:
        canary = tmp_path / "auth.json"
        canary.write_text(f"{oid}\n", encoding="ascii")
        if kind == "symlink":
            ref.symlink_to(canary)
        else:
            os.link(canary, ref)

    original = ref.lstat()
    run = _review_cli(tree, v03_env.env, f"{selected}...HEAD")
    assert os.path.samestat(original, ref.lstat())
    _, log = review_test_editor
    if kind == "regular":
        assert run.returncode == 0, run.stderr
        assert json.loads(log.read_bytes())["request"]["diff"]["base_ref"] == oid
    else:
        _assert_cli_error(run, 2, "unsafe_path")
        assert not log.exists()
        for args in ((), ("HEAD...HEAD",)):
            control = _review_cli(tree, v03_env.env, *args)
            assert control.returncode == 0, control.stderr
            assert log.exists()
            log.unlink()
    assert not _review_files(v03_env.env)


@pytest.mark.parametrize("kind", ["file", "listening-socket"])
def test_t107_bind_collision_preserves_existing_entry(
    kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    endpoint = tmp_path / "s.sock"
    monkeypatch.setattr(safeio, "allocate_short_unix_socket_path", lambda _: (endpoint, tmp_path))
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as original:
        if kind == "file":
            endpoint.write_bytes(b"existing")
        else:
            original.bind(str(endpoint))
            original.listen(1)
        info = endpoint.lstat()
        session = exec_helper.ExecSession(tmp_path)
        with pytest.raises(types.StateIOError, match="failed to bind"), session:
            pytest.fail("a collision must fail to bind")
        session.close()
        assert os.path.samestat(endpoint.lstat(), info)
        if kind == "file":
            assert endpoint.read_bytes() == b"existing"
        else:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(2)
                client.connect(str(endpoint))
            original.settimeout(2)
            conn, _ = original.accept()
            conn.close()


@pytest.mark.parametrize("replace_before_close", [True, False])
def test_t107_close_preserves_socket_replacements(
    replace_before_close: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    endpoint = tmp_path / "s.sock"
    monkeypatch.setattr(safeio, "allocate_short_unix_socket_path", lambda _: (endpoint, None))
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as replacement:
        with exec_helper.ExecSession(tmp_path) as session:
            if replace_before_close:
                endpoint.unlink()
                replacement.bind(str(endpoint))
                info = endpoint.lstat()
        if not replace_before_close:
            assert not endpoint.exists()
            replacement.bind(str(endpoint))
            info = endpoint.lstat()
        session.close()
        assert os.path.samestat(endpoint.lstat(), info)


@pytest.mark.parametrize("failure", ["none", "chmod", "launcher"])
def test_t107_bound_socket_and_disposable_directory_are_removed(
    failure: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    disposable = tmp_path / "disposable"
    disposable.mkdir(mode=0o700)
    endpoint = disposable / "s"
    monkeypatch.setattr(safeio, "allocate_short_unix_socket_path", lambda _: (endpoint, disposable))
    session = exec_helper.ExecSession(tmp_path)
    if failure == "none":
        with session:
            assert stat.S_ISSOCK(endpoint.lstat().st_mode)
    else:
        assert not endpoint.exists()

        def fail(*_args, **_kwargs):
            assert stat.S_ISSOCK(endpoint.lstat().st_mode)
            if failure == "chmod":
                raise OSError(errno.EIO, "injected chmod failure")
            raise types.StateIOError("injected launcher failure")

        if failure == "chmod":
            monkeypatch.setattr(os, "chmod", fail)
        else:
            monkeypatch.setattr(_exec_parent, "resolve_exec_launcher", fail)
        with pytest.raises(types.StateIOError), session:
            pytest.fail("injected startup failure must propagate")
        monkeypatch.undo()
    assert not disposable.exists()
    session.close()
    assert not disposable.exists()


def test_t107_close_preserves_substituted_disposable_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    disposable = tmp_path / "fallback"
    disposable.mkdir(mode=0o700)
    endpoint = disposable / "s"
    monkeypatch.setattr(safeio, "allocate_short_unix_socket_path", lambda _: (endpoint, disposable))
    with exec_helper.ExecSession(tmp_path):
        disposable.rename(tmp_path / "moved")
        disposable.mkdir(mode=0o700)
    assert disposable.is_dir()
    assert stat.S_ISSOCK((tmp_path / "moved" / "s").lstat().st_mode)


@pytest.mark.parametrize("case", ["qualified-search-only", "large-fetch-head"])
def test_t106_valid_git_ref_metadata(
    case: str,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    v03_env: HermeticEnv,
    mux_evidence: MuxEvidence,
    tmp_path: Path,
) -> None:
    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-C", str(review_repo), *args], env=v03_env.env, text=True
        ).strip()

    oid = git("rev-parse", "HEAD")
    with ExitStack() as stack:
        if case == "qualified-search-only":
            add_linked_worktree(review_repo, tmp_path / "linked", env=v03_env.env)
            registration = review_repo / ".git" / "worktrees" / "linked"
            (registration / "ORIG_HEAD").write_text(oid + "\n", encoding="ascii")
            stack.enter_context(
                _search_only_directory(registration, mux_evidence, "review.search_only_ref")
            )
            ref = "worktrees/linked/ORIG_HEAD"
        else:
            ref = "FETCH_HEAD"
            entry = f"{oid}\t\tbranch 'main' of local\n".encode("ascii")
            (review_repo / ".git" / ref).write_bytes(
                entry * (safeio.MAX_DATA_FILE_BYTES // len(entry) + 1)
            )
        expected = git("merge-base", "--", ref, "HEAD")
        run = _review_cli(review_repo, v03_env.env, f"{ref}...HEAD")

    assert run.returncode == 0, run.stderr
    assert json.loads(review_test_editor[1].read_bytes())["request"]["diff"]["base_ref"] == expected
    assert not _review_files(v03_env.env)


@pytest.mark.parametrize("replace", [False, True])
def test_t107_retry_cleanup_after_transient_error(
    replace: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path / "short"
    directory.mkdir(mode=0o700)
    endpoint = directory / "s"
    monkeypatch.setattr(safeio, "allocate_short_unix_socket_path", lambda _: (endpoint, directory))
    with exec_helper.ExecSession(tmp_path) as session:
        with patch.object(Path, "unlink", side_effect=PermissionError(errno.EACCES, "denied")):
            session.close()
        assert endpoint.is_socket()
        if replace:
            endpoint.unlink()
            endpoint.write_bytes(b"replacement")
    if replace:
        assert endpoint.read_bytes() == b"replacement"
    else:
        assert not directory.exists()


@pytest.mark.parametrize(
    ("suffixes", "credential_shaped"),
    [
        pytest.param(("1", "2", "3"), False, id="ordinary"),
        pytest.param(
            (
                "eaabda41-610e-4aa3-98eb-1896fb27d13f",
                "018e2f30-96da-789a-9b6c-323df4c9194c",
                "C52889a6-af13-4917-9b35-40372b402b72",
            ),
            False,
            id="uuid",
        ),
        pytest.param(("ab" * 20, "cd" * 20, "ef" * 20), True, id="credential"),
        pytest.param(
            tuple("-".join((prefix, "synthetic", "mux")) for prefix in ("glrt", "gldt", "gloas")),
            True,
            id="native-prefix",
        ),
    ],
)
def test_t115_public_rex_native_ids(
    v03_env: HermeticEnv,
    short_socket_dir: Path,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    tmp_path: Path,
    suffixes: tuple[str, str, str],
    credential_shaped: bool,
) -> None:
    session, block, window = (
        f"{kind}:{suffix}"
        for kind, suffix in zip(("session", "block", "window"), suffixes, strict=True)
    )
    socket_path = short_socket_dir / "rex.sock"
    state = tmp_path / "rex-state.json"
    log = tmp_path / "rex.log"
    fake = _make_fake_rex_cli(tmp_path, state, log)
    state.write_text(
        json.dumps(
            {
                "socket_path": str(socket_path),
                "instance_id": "fixture-rex",
                "sessions": [{"session_id": session, "label": "work"}],
                "blocks": [{"session_id": session, "block_id": block, "window_id": window}],
                "active_window_id": window,
                "windows": [{"window_id": window, "focused_block_id": block}],
                "next_block_id": block,
                "next_window_id": window,
            }
        ),
        encoding="utf-8",
    )
    editor, _ = review_test_editor
    v03_env.write_host_toml(
        _CONFIG_V1
        + f'[mux]\nbackend = "rex"\neditor_binary = "{editor}"\n'
        + f'[mux.rex]\nbinary = "{fake}"\nsocket = "{socket_path}"\n'
        + _review_wrapper_config(str(editor), target="pane")
    )
    (review_repo / "note.txt").write_text("hello\n", encoding="utf-8")

    with _bind_private_unix_socket(socket_path, 0o600):
        for argv in (
            ["mux", "status", "--json"],
            ["mux", "open", "--json", "note.txt"],
            ["mux", "run", "--json", "--", "/bin/true"],
            ["review", "--json"],
        ):
            result = run_sheba_subprocess(argv, env=v03_env.env, cwd=review_repo)
            assert result.returncode == 0, (argv, result.stderr)
            assert not result.stderr
            output = json.loads(result.stdout)
            if credential_shaped:
                assert all(suffix not in result.stdout for suffix in suffixes), argv
            expected = ("<redacted>",) * 3 if credential_shaped else (session, block, window)
            if argv[:2] == ["mux", "status"]:
                assert output["sessions"][0]["session_id"] == expected[0]
                assert output["panes"][0]["focused"] is True
                pane = output["panes"][0]["pane_id"]
            else:
                pane = output["pane_id"]
            assert (pane["session"], pane["native_id"], pane["window_id"]) == expected

    assert all(item["session_id"] == session for item in json.loads(state.read_text())["blocks"])
    pane = mux_base.PaneId(types.MuxBackendId.REX, "fixture-rex", session, block)
    assert pane.to_dict()["window_id"] is None
    assert pane.to_dict(redact=False)["native_id"] == block


@pytest.mark.parametrize("listing", ["list-sessions", "list-panes"])
def test_t116_tmux_status_rejects_transient_replacement(
    v03_env: HermeticEnv,
    non_git_cwd: Path,
    tmux_server_factory: Callable[..., FixtureMuxServer],
    tmp_path: Path,
    listing: str,
) -> None:
    original = tmux_server_factory(session_name="original")
    replacement = tmux_server_factory(session_name="replacement")
    for server, title in ((original, "original-title"), (replacement, "replacement-title")):
        assert server.run("select-pane", "-T", title).returncode == 0
        assert _tmux_test_value(server, "list-panes", "-a", "-F", "#{session_id}:#{pane_id}") == (
            "$0:%0"
        )

    log = tmp_path / "tmux-wrapper.log"
    wrapper = _write_exec_script(
        tmp_path / "tmux",
        f"""
import subprocess, sys
from pathlib import Path
args = sys.argv[1:]
assert args[:2] == ["-S", {str(original.socket_path)!r}]
if {listing!r} not in args[2:]:
    raise SystemExit(subprocess.call([{str(original.command[0])!r}, *args]))
original = Path({str(original.socket_path)!r})
replacement = Path({str(replacement.socket_path)!r})
saved = original.with_suffix(".saved")
original.rename(saved)
try:
    replacement.rename(original)
    try:
        code = subprocess.call([{str(original.command[0])!r}, *args])
        Path({str(log)!r}).write_text(str(code))
    finally:
        original.rename(replacement)
finally:
    saved.rename(original)
raise SystemExit(code)
""",
    )
    env = dict(v03_env.env, PATH=f"{wrapper.parent}{os.pathsep}{v03_env.env['PATH']}")
    v03_env.write_host_toml(_CONFIG_V1 + f'[mux.tmux]\nsocket = "{original.socket_path}"\n')
    result = run_sheba_subprocess(
        ["mux", "status", "--backend", "tmux", "--json"], env=env, cwd=non_git_cwd
    )
    assert log.read_text() == "0"
    assert original.socket_path.is_socket() and replacement.socket_path.is_socket()
    assert result.returncode == types.ExitCode.IO_OR_CORRUPT_STATE
    assert not result.stdout
    assert json.loads(result.stderr)["error"]["code"] == "server_disconnected"


def test_t117_rex_status_window_query_stays_on_original_socket(
    v03_env: HermeticEnv,
    short_socket_dir: Path,
    non_git_cwd: Path,
    tmp_path: Path,
) -> None:
    original = short_socket_dir / "original.sock"
    replacement = short_socket_dir / "replacement.sock"
    observed = tmp_path / "window-query-peer"
    wrapper = _write_exec_script(
        tmp_path / "rex",
        f"""
import json, os, socket, sys
from pathlib import Path
args = sys.argv[1:]
assert args[0] == "--autostart=false"
path = args[args.index("-S") + 1].removeprefix("unix://")
command = args[5:-1]
original = Path({str(original)!r})
replacement = Path({str(replacement)!r})
assert args[-1] == "--json"
if command == ["version"]:
    reply = {{"rex_version": "1.0.1", "api_revision": 31}}
elif command == ["server", "status"]:
    reply = {{
        "instance_id": "original-instance",
        "rex_version": "1.0.2",
        "api_revision": 32,
        "listeners": [{{
            "transport": "unix", "admission": "peer_credentials", "endpoint": f"unix://{{original}}"
        }}],
    }}
elif command == ["ls"]:
    reply = {{"sessions": [{{"session_id": "session:1"}}]}}
elif command == ["block", "ls", "-s", "session:1"]:
    reply = {{"blocks": [{{"block_id": "block:1", "window_id": "window:1"}}]}}
else:
    assert command == ["window", "ls", "-s", "session:1"], command
    saved = original.with_suffix(".saved")
    original.rename(saved)
    try:
        replacement.rename(original)
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.connect(path)
                use_replacement = os.path.samefile(path, original)
                Path({str(observed)!r}).write_text(
                    "replacement" if use_replacement else "original"
                )
        finally:
            original.rename(replacement)
    finally:
        saved.rename(original)
    reply = {{
        "active_window_id": "window:2" if use_replacement else "window:1",
        "windows": [{{"window_id": "window:1", "focused_block_id": "block:1"}}],
    }}
    if use_replacement:
        reply["windows"].append({{"window_id": "window:2"}})
print(json.dumps(reply))
""",
    )
    v03_env.write_host_toml(
        _CONFIG_V1 + f'[mux.rex]\nbinary = "{wrapper}"\nsocket = "{original}"\n'
    )
    with _bind_private_unix_socket(original, 0o600), _bind_private_unix_socket(replacement, 0o600):
        result = run_sheba_subprocess(
            ["mux", "status", "--backend", "rex", "--json"], env=v03_env.env, cwd=non_git_cwd
        )
        assert original.is_socket() and replacement.is_socket()
    assert observed.read_text() == "original"
    assert result.returncode == 0 and not result.stderr, result.stderr
    status = json.loads(result.stdout)
    assert status["server_instance"] == "original-instance"
    assert status["socket_path"] == str(original)
    assert status["sessions"][0]["window_count"] == 1
    assert status["panes"][0]["focused"] is True
    assert status["versions"] == {
        "cli_version": "1.0.1",
        "cli_api_revision": 31,
        "server_version": "1.0.2",
        "server_api_revision": 32,
    }


_GITLAB_MARKERS = tuple(
    "-".join((prefix, "synthetic", "fixture")) for prefix in ("glrt", "gldt", "gloas")
)


@pytest.mark.parametrize("backend", (types.MuxBackendId.REX, types.MuxBackendId.TMUX))
@pytest.mark.parametrize(
    "label",
    (
        *_GITLAB_MARKERS,
        "MixedCaseBuild123OrdinaryLongLabel123",
        "eaab12cd-1234-4321-abcd-123456789abc",
    ),
)
def test_t118_public_mux_metadata(backend: types.MuxBackendId, label: str) -> None:
    unsafe = label in _GITLAB_MARKERS
    path = f"/tmp/work/{label}/socket"
    version = f"1.0.1+{label}"
    instance = f"{path}:42" if backend is types.MuxBackendId.TMUX else label
    pane = mux_base.PaneId(backend, instance, "session:1", "block:1", "window:1")
    status = mux_base.MuxStatus(
        backend=backend,
        selection_source=types.MuxSelectionSource.CLI,
        available=True,
        capabilities=mux_base.MuxCapabilities(True, True, True),
        versions=mux_base.MuxVersionInfo(cli_version=version, server_version=version),
        server_instance=instance,
        socket_path=path,
        transport_verified=True,
        sessions=(mux_base.MuxSessionSummary("session:1", f"Build {label}", 1, 1),),
        panes=(mux_base.MuxPaneSummary(pane, f"Build {label}", path, True),),
    )
    public = status.to_public_dict()
    assert (label in json.dumps(public)) is not unsafe
    assert public["server_instance"] == public["panes"][0]["pane_id"]["server_instance"]
    assert pane.to_dict(redact=False)["server_instance"] == instance
    if not unsafe:
        assert public["sessions"][0]["label"] == f"Build {label}"
        assert public["panes"][0]["cwd"] == path
        assert public["versions"]["server_version"] == version


# Synthetic authorization examples. The Basic payload decodes to "tester:sample".
_AUTH_MARKERS = (
    "Basic dGVzdGVyOnNhbXBsZQ==",
    "Basic dGVzdGVyOnNhbXBsZQ",
    "Authorization: Basic opaque-fixture",
    "Proxy-Authorization: Basic opaque-fixture",
    "Bearer opaque-fixture",
)


@pytest.mark.parametrize("backend", ["rex", "tmux"])
@pytest.mark.parametrize("marker", (*_GITLAB_MARKERS, *_AUTH_MARKERS))
@pytest.mark.parametrize("field", ["session", "title", "cwd"])
def test_t118_mux_rejects_credential_metadata_before_creation(
    v03_env: HermeticEnv,
    review_repo: Path,
    t025_launch_probe: tuple[Path, Path, Path],
    backend: str,
    marker: str,
    field: str,
) -> None:
    probe, log, endpoint = t025_launch_probe
    session = f"Work {marker}" if field == "session" else "work"
    v03_env.write_host_toml(
        _CONFIG_V1
        + f'[mux.{backend}]\nbinary = "{probe}"\nsocket = "{endpoint}"\n'
        + f'session = "{session}"\n'
    )
    cwd = review_repo
    if field == "cwd":
        cwd = review_repo / marker
        cwd.mkdir()
    title = ["--title", f"Build {marker}"] if field == "title" else []
    run = run_sheba_subprocess(
        [
            "mux",
            "run",
            "--backend",
            backend,
            "--cwd",
            str(cwd),
            "--json",
            *title,
            "--",
            "/bin/true",
        ],
        env=v03_env.env,
        cwd=review_repo,
    )
    _assert_cli_error(run, 2)
    assert marker not in run.stderr
    assert not log.exists()


@pytest.mark.parametrize("marker", (*_GITLAB_MARKERS, *_AUTH_MARKERS))
@pytest.mark.parametrize("field", ["annotation", "request_path"])
def test_t119_review_rejects_credentials_before_publication(
    v03_env: HermeticEnv,
    review_repo: Path,
    review_test_editor: tuple[Path, Path],
    marker: str,
    field: str,
) -> None:
    env = dict(v03_env.env)
    options = []
    stdin = None
    if field == "annotation":
        options = ["--annotations", "-"]
        stdin = json.dumps([_review_annotation_wire(body=f"Check ({marker})")])
    else:
        runtime = Path(env["XDG_RUNTIME_DIR"]) / marker
        runtime.mkdir(mode=0o700)
        env["XDG_RUNTIME_DIR"] = str(runtime)
    roots = (Path(env["XDG_RUNTIME_DIR"]), v03_env.xdg_state)
    before = _t025_tree_snapshot(*roots)
    run = _review_cli(review_repo, env, *options, stdin=stdin)
    _assert_cli_error(run, 2)
    assert marker not in run.stderr
    assert not review_test_editor[1].exists()
    assert _t025_tree_snapshot(*roots) == before


@pytest.mark.parametrize(
    "marker",
    (
        *_GITLAB_MARKERS,
        *_AUTH_MARKERS,
        pytest.param("Basic YX4/Oj8/", id="t127-slash"),
        pytest.param("Basic VXNlcjrDqQ==", id="t127-utf8-padded"),
        pytest.param("Basic VXNlcjrDqQ", id="t127-utf8-unpadded"),
    ),
)
@pytest.mark.parametrize("field", ["summary", "comment_path"])
def test_t119_review_preserves_plugin_result_with_credentials(
    v03_env: HermeticEnv,
    review_repo: Path,
    tmp_path: Path,
    marker: str,
    field: str,
) -> None:
    snapshot = tmp_path / "snapshot.json"
    wire = _review_result_wire()
    if field == "summary":
        wire["summary"] = f"See ({marker})"
    else:
        wire["comments"][0]["path"] = f"src/{marker}/code.py"
    editor = _write_exec_script(
        tmp_path / "review-output",
        f"""
import hashlib, json, os, stat, sys
from pathlib import Path
{getsource(_t025_metadata)}
{getsource(_t025_result_snapshot)}
request = json.loads(Path(sys.argv[1]).read_bytes())
result = Path(request["result_path"])
body = {wire!r}
body["session_id"] = request["session_id"]
result.write_text(json.dumps(body))
result.chmod(0o600)
Path({str(snapshot)!r}).write_text(json.dumps(_t025_result_snapshot(result)))
""",
    )
    v03_env.write_host_toml(_CONFIG_V1 + _review_wrapper_config(str(editor)))
    run = _review_cli(review_repo, v03_env.env, "--wait")
    _assert_cli_error(run, 6, "invalid_review_result")
    assert marker not in run.stderr
    [result] = _review_files(v03_env.env)
    assert _t025_result_snapshot(result) == json.loads(snapshot.read_text())
    assert marker in result.read_text()


@pytest.mark.parametrize(
    ("phase", "query"),
    [("selection", "ls"), ("outcome", "block inspect"), ("cleanup", "ls"), ("cleanup", "block ls")],
    ids=["t120-session-selection", "t121-final-inspection", "t122-sessions", "t122-blocks"],
)
def test_rex_cli_lifecycle_reads_stay_on_original_listener(
    v03_env: HermeticEnv,
    non_git_cwd: Path,
    tmp_path: Path,
    phase: str,
    query: str,
) -> None:
    original = tmp_path / "a.sock"
    replacement = tmp_path / "b.sock"
    recorded_peer = tmp_path / "query-peer"
    state_path = tmp_path / "original.json"
    other_state_path = tmp_path / "replacement.json"
    log = tmp_path / "original.log"
    fake = _make_fake_rex_cli(tmp_path, state_path, log)
    other_dir = tmp_path / "replacement"
    other_dir.mkdir()
    other = _make_fake_rex_cli(other_dir, other_state_path, other_dir / "calls.log")
    sessions = [
        {"session_id": "session:1", "label": "work"},
        {"session_id": "session:2", "label": "other"},
    ]
    anchor = {"session_id": "session:1", "block_id": "block:anchor", "window_id": "window:1"}
    created = {"session_id": "session:1", "block_id": "block:created-1", "window_id": "window:1"}
    exec_dir = safeio.resolve_runtime_subdir(v03_env.env, "exec")
    state_path.write_text(
        json.dumps(
            {
                "socket_path": str(original),
                "instance_id": "original",
                "sessions": sessions,
                "blocks": [anchor],
                "wait_stdout": json.dumps({"exit_code": 0}),
                "exec_dir": str(exec_dir),
                "wait_for_completion": phase != "selection",
                "fail_first_close": phase == "cleanup",
            }
        )
    )
    other_state_path.write_text(
        json.dumps(
            {
                "socket_path": str(replacement),
                "instance_id": "replacement",
                "sessions": [
                    dict(sessions[0], label="other"),
                    dict(sessions[1], label="work"),
                ]
                if phase == "selection"
                else [],
                "blocks": [created] if phase == "outcome" else [],
            }
        )
    )
    wrapper = _write_exec_script(
        tmp_path / "selected-rex",
        f"""
import json, os, socket, subprocess, sys
from pathlib import Path

args = sys.argv[1:]
assert args[0] == "--autostart=false"
path = args[args.index("-S") + 1].removeprefix("unix://")
command = args[5:-1]
verb = " ".join(command[:2]) if command[0] == "block" else command[0]
phase = {phase!r}
original = Path({str(original)!r})
replacement = Path({str(replacement)!r})
observed = Path({str(recorded_peer)!r})
state_path = Path({str(state_path)!r})
state = json.loads(state_path.read_text())
fake = {str(fake)!r}
if verb == {query!r} and not observed.exists() and (phase == "selection" or state.get("moved")):
    saved = original.with_suffix(".saved")
    original.rename(saved)
    try:
        replacement.rename(original)
        try:
            with socket.socket(socket.AF_UNIX) as client:
                client.connect(path)
            replaced = os.path.samefile(path, original)
            observed.write_text("replacement" if replaced else "original")
            if replaced:
                fake = {str(other)!r}
        finally:
            original.rename(replacement)
    finally:
        saved.rename(original)

result = subprocess.run([fake, *args], capture_output=True)
if phase == "outcome" and verb == "wait" or (
    phase == "cleanup" and verb == "do" and result.returncode == 4
):
    state = json.loads(state_path.read_text())
    state["blocks"][-1]["window_id"] = "window:moved"
    state["moved"] = True
    state_path.write_text(json.dumps(state))
sys.stdout.buffer.write(result.stdout)
sys.stderr.buffer.write(result.stderr)
raise SystemExit(result.returncode)
""",
    )
    v03_env.write_host_toml(
        _CONFIG_V1 + f'[mux.rex]\nbinary = "{wrapper}"\nsocket = "{original}"\nsession = "work"\n'
    )
    argv = ["mux", "run", "--backend", "rex", "--json"]
    env = dict(v03_env.env)
    if phase == "selection":
        env["REX_BLOCK"] = anchor["block_id"]
    else:
        argv.append("--wait")
    with _bind_private_unix_socket(original), _bind_private_unix_socket(replacement):
        result = run_sheba_subprocess([*argv, "--", "/bin/true"], env=env, cwd=non_git_cwd)
        assert original.is_socket() and replacement.is_socket()

    calls = [json.loads(line) for line in log.read_text().splitlines()]
    mutations = [_rex_cli_mutation(call) for call in calls if "--args" in call]
    creations = [call["request"] for call in mutations if call["method"] == "session.new_split"]
    [creation] = creations
    assert creation["session_id"] == "session:1"
    assert {call["endpoint"] for call in mutations} == {f"unix://{original}"}
    if phase == "selection":
        assert result.returncode == 0 and not result.stderr, (result.stdout, result.stderr)
        assert creation["anchor_id"] == anchor["block_id"]
    else:
        assert not list(exec_dir.iterdir()), result.stderr
        state = json.loads(state_path.read_text())
        assert state["blocks"][-1] == dict(created, window_id="window:moved", label="launched")
        closes = [call for call in mutations if call["method"] == "block.close"]
        outcome = json.loads(result.stdout)["outcome"]
        if phase == "outcome":
            assert result.returncode == 6 and outcome["status"] == "indeterminate"
            assert not closes
        else:
            assert result.returncode == 0 and outcome["status"] == "exited"
            assert outcome["exit_code"] == 0
            assert len(closes) == 1
            assert json.loads(result.stderr)["warning"]["code"] == "mux_cleanup_scope_changed"
    assert recorded_peer.read_text() == "original"


@pytest.mark.parametrize("operation", ["focus", "close"])
def test_t123_rex_scope_reads_stay_on_original_listener(
    v03_env: HermeticEnv, tmp_path: Path, short_socket_dir: Path, operation: str
) -> None:
    from sheba.mux.rex import RexAdapter

    env = dict(v03_env.env, XDG_RUNTIME_DIR=str(short_socket_dir), REX_BLOCK="block:caller")
    assert "REX_SERVER" not in env
    original = Path(env["XDG_RUNTIME_DIR"]) / "rex" / "server.sock"
    original.parent.mkdir(mode=0o700)
    replacement = short_socket_dir / "other.sock"
    pane = mux_base.PaneId(types.MuxBackendId.REX, "original", "session:1", "block:1", "window:1")
    target = {"session_id": pane.session, "block_id": pane.native_id, "window_id": pane.window_id}
    binaries = []
    for instance, endpoint in (("original", original), ("replacement", replacement)):
        directory = tmp_path / instance
        directory.mkdir()
        state = directory / "state.json"
        state.write_text(
            json.dumps(
                {
                    "socket_path": str(endpoint),
                    "instance_id": instance,
                    "sessions": [{"session_id": pane.session, "label": "work"}],
                    "blocks": [target]
                    + (
                        [dict(target, block_id=env["REX_BLOCK"])] if endpoint == replacement else []
                    ),
                }
            )
        )
        binaries.append(_make_fake_rex_cli(directory, state, directory / "calls.log"))

    peer = tmp_path / "peer"
    wrapper = _write_exec_script(
        tmp_path / "selected-rex",
        f"""
import os, socket, sys
from pathlib import Path
args = sys.argv[1:]
path = args[args.index("-S") + 1].removeprefix("unix://")
binary = {str(binaries[0])!r}
if args[5:7] == ["block", "ls"]:
    original = Path({str(original)!r})
    replacement = Path({str(replacement)!r})
    saved = original.with_suffix(".saved")
    original.rename(saved)
    try:
        replacement.rename(original)
        try:
            with socket.socket(socket.AF_UNIX) as client:
                client.connect(path)
            swapped = os.path.samefile(path, original)
            Path({str(peer)!r}).write_text("replacement" if swapped else "original")
            if swapped:
                binary = {str(binaries[1])!r}
        finally:
            original.rename(replacement)
    finally:
        saved.rename(original)
os.execv(binary, [binary, *args])
""",
    )
    adapter = RexAdapter(
        config=types.RexBackendConfig(binary=str(wrapper)), env=env, caller_cwd=tmp_path
    )
    with _bind_private_unix_socket(original), _bind_private_unix_socket(replacement):
        with pytest.raises(types.HostUnavailableError) as failure:
            getattr(adapter, operation)(pane)
        assert failure.value.exit_code == 5
        assert original.is_socket() and replacement.is_socket()

    assert peer.read_text() == "original"
    for directory in ("original", "replacement"):
        log = tmp_path / directory / "calls.log"
        assert not log.exists() or all(
            "--args" not in line for line in log.read_text().splitlines()
        )


@pytest.mark.parametrize("fault", ["dead", "missing-session", "missing-pane", "cleanup"])
def test_t124_tmux_pane_listing_rejects_transient_replacement(
    tmux_server_factory: Callable[..., FixtureMuxServer],
    v03_env: HermeticEnv,
    tmp_path: Path,
    fault: str,
) -> None:
    from sheba.mux.tmux import TmuxAdapter

    original = tmux_server_factory()
    replacement = tmux_server_factory()
    created = _tmux_test_value(
        original,
        "split-window",
        "-d",
        "-P",
        "-F",
        "#{session_id}:#{window_id}:#{pane_id}",
        "/bin/sleep",
        "60",
    )
    sid, wid, native = created.split(":")
    if fault == "dead":
        assert replacement.run("set-option", "-gw", "remain-on-exit", "on").returncode == 0
        assert (
            _tmux_test_value(
                replacement, "split-window", "-d", "-P", "-F", "#{pane_id}", "/bin/true"
            )
            == native
        )
        deadline = time.monotonic() + 2
        while (
            _tmux_test_value(replacement, "display-message", "-p", "-t", native, "#{pane_dead}")
            != "1"
        ):
            assert time.monotonic() < deadline
            time.sleep(0.01)
    if fault == "missing-session":
        assert (
            replacement.run("new-session", "-d", "-s", "other", "/bin/sleep", "60").returncode == 0
        )
        assert replacement.run("kill-session", "-t", sid).returncode == 0
    if fault == "missing-pane":
        assert original.run("new-session", "-d", "-s", "other", "/bin/sleep", "60").returncode == 0
        assert original.run("join-pane", "-d", "-s", native, "-t", "other:").returncode == 0

    log = tmp_path / "swap"
    target_flag = "-a" if fault in {"cleanup", "missing-pane"} else "-s"
    wrapper = _write_exec_script(
        tmp_path / "selected-tmux",
        f"""
import subprocess, sys
from pathlib import Path
args = sys.argv[1:]
original = Path({str(original.socket_path)!r})
replacement = Path({str(replacement.socket_path)!r})
log = Path({str(log)!r})
assert args[:2] == ["-S", str(original)]
if "list-panes" not in args or {target_flag!r} not in args or log.exists():
    raise SystemExit(subprocess.call([{str(original.command[0])!r}, *args]))
saved = original.with_suffix(".saved")
original.rename(saved)
try:
    replacement.rename(original)
    try:
        code = subprocess.call([{str(original.command[0])!r}, *args])
        log.write_text(str(code))
    finally:
        original.rename(replacement)
finally:
    saved.rename(original)
raise SystemExit(code)
""",
    )
    adapter = TmuxAdapter(
        config=types.TmuxBackendConfig(binary=str(wrapper), socket=str(original.socket_path)),
        env=v03_env.env,
        caller_cwd=tmp_path,
    )
    server = adapter._connect()
    pane = mux_base.PaneId(types.MuxBackendId.TMUX, server.instance, sid, native, wid)

    if fault == "cleanup":
        assert adapter._cleanup_pane(server, pane) is mux_base.MuxCleanupFailure.SCOPE_UNVERIFIED
    else:
        completion = Mock()
        completion.session.receive_publication.side_effect = (
            [False] if fault == "missing-pane" else [TimeoutError, False]
        )
        completion.session.publication_reported.return_value = False
        completion.read.side_effect = FileNotFoundError
        if fault == "dead":
            completion.read.side_effect = None
            completion.read.return_value = Mock(outcome="exited", exit_code=0)
        outcome = adapter._wait_for_completion(server, pane, completion)
        assert outcome.status is types.VisibleRunStatus.SERVER_DISCONNECTED
        if fault == "missing-pane":
            completion.read.assert_called_once()
        else:
            completion.read.assert_not_called()

    assert log.read_text() == ("1" if fault == "missing-session" else "0")
    assert list(adapter._pane_states(server, "$99")) == []
    assert _tmux_test_value(original, "display-message", "-p", "-t", native, "#{pane_dead}") == "0"


@pytest.mark.parametrize("text", ["Basic İstanbul", "basic Knowledge", "Basic ſcript"])
def test_t125_basic_unicode_prose_is_not_base64(text: str) -> None:
    mux_base.validate_mux_title(text)
    assert safeio.redact_secret_path(f"docs/{text}.md") == f"docs/{text}.md"


def test_t125_basic_scheme_can_follow_the_same_word() -> None:
    assert safeio.contains_secret_component("Basic Basic dGVzdGVyOnNhbXBsZQ==")


def test_t125_basic_payload_across_path_components() -> None:
    # The synthetic value for "a~?:??" includes two Base64 slashes.
    path = "src/Basic YX4/Oj8//note.md"
    assert safeio.contains_secret_component(path)
    with pytest.raises(types.InvalidInputError):
        review_protocol.normalize_review_relpath(path)
    with pytest.raises(types.InvalidInputError):
        safeio.reject_secret_persisted_paths(path)
    redacted = safeio.redact_secret_path(path)
    assert "YX4" not in redacted and "Oj8" not in redacted
    assert redacted.startswith("src/") and redacted.count("/") == path.count("/")


_BASIC_PROSE = ("OpenAPI", "OpenGL", "Options", "Output")


@pytest.mark.parametrize(
    "word", ["checks", *(pytest.param(word, id=f"t127-{word}") for word in _BASIC_PROSE)]
)
@pytest.mark.parametrize("field", ["session", "title"])
def test_t125_mux_accepts_basic_prose(
    tmux_server_factory: Callable[..., FixtureMuxServer],
    v03_env: HermeticEnv,
    non_git_cwd: Path,
    field: str,
    word: str,
) -> None:
    label = f"Basic {word}"
    server = tmux_server_factory(session_name=label if field == "session" else "work")
    v03_env.write_host_toml(
        _CONFIG_V1 + f'[mux.tmux]\nsocket = "{server.socket_path}"\n'
        f'session = "{server.session_name}"\n'
    )
    options = ("--title", label) if field == "title" else ()
    run = run_sheba_subprocess(
        ["mux", "run", "--backend", "tmux", "--wait", "--json", *options, "--", "/bin/true"],
        env=v03_env.env,
        cwd=non_git_cwd,
    )
    assert run.returncode == 0 and not run.stderr, (run.stdout, run.stderr)
    assert json.loads(run.stdout)["outcome"]["exit_code"] == 0


@pytest.mark.parametrize(
    ("path", "prose"),
    [
        ("docs/basic usage.md", "Basic tests pass."),
        *(
            pytest.param(f"docs/Basic {word}.md", f"Basic {word}.", id=f"t127-{word}")
            for word in _BASIC_PROSE
        ),
    ],
)
@pytest.mark.parametrize("field", ["path", "annotation", "result"])
def test_t125_review_accepts_basic_prose(
    v03_env: HermeticEnv, review_repo: Path, tmp_path: Path, field: str, path: str, prose: str
) -> None:
    (review_repo / "docs").mkdir()
    (review_repo / path).touch()
    capture = tmp_path / "request"
    body = _review_result_wire()
    if field == "result":
        body["summary"] = prose
        body["comments"][0]["body"] = prose
    elif field == "path":
        body["comments"][0]["path"] = path
    editor = _write_exec_script(
        tmp_path / "review-editor",
        f"""
import json, sys
from pathlib import Path

raw = Path(sys.argv[1]).read_bytes()
Path({str(capture)!r}).write_bytes(raw)
request = json.loads(raw)
body = {body!r}
body["session_id"] = request["session_id"]
result = Path(request["result_path"])
result.write_text(json.dumps(body))
result.chmod(0o600)
""",
    )
    v03_env.write_host_toml(_CONFIG_V1 + _review_wrapper_config(str(editor)))
    options = []
    stdin = None
    if field == "path":
        options = ["--path", path]
    elif field == "annotation":
        options = ["--annotations", "-"]
        stdin = json.dumps([_review_annotation_wire(body=prose)])
    run = _review_cli(review_repo, v03_env.env, "--wait", *options, stdin=stdin)
    assert run.returncode == 0 and not run.stderr, (run.stdout, run.stderr)
    request = json.loads(capture.read_bytes())
    result = json.loads(run.stdout)
    assert result["status"] == "submitted"
    if field == "annotation":
        assert request["annotations"][0]["body"] == prose
    elif field == "path":
        assert request["diff"]["paths"] == [path]
        assert result["comments"][0]["path"] == path
    else:
        assert result["summary"] == result["comments"][0]["body"] == prose
    assert not _review_files(v03_env.env)


@pytest.mark.parametrize("payload", ["VXNlcjrDqQ==", "VXNlcjrDqQ", "YX4/Oj8/"])
def test_t127_basic_credentials_are_screened_and_redacted(payload: str) -> None:
    marker = f"Basic {payload}"
    assert safeio.contains_secret_component(marker)
    path = f"docs/{marker}/note.md"
    with pytest.raises(types.InvalidInputError):
        safeio.reject_secret_persisted_paths(path)
    assert safeio.redact_secret_path(path).startswith("docs/<redacted>")
