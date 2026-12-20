"""Test-only Pi terminal experiment. Never add this program to a production catalog."""

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from sheba import safeio
from sheba.presets import planning
from sheba.presets.inventory import display_path, load_catalog
from test_host_evidence import (
    _MODEL_VAR,
    _PRESET_CONTEXT,
    _PRESET_EFFECT,
    _PRESET_ORDINARY,
    _PRESET_SENSITIVE,
    _EvidenceUnavailable,
    _fixture_server,
    _FixtureServer,
    _host_env,
    _HostEvidence,
    _loopback_prefix,
    _preset_coding_sink,
    _preset_open_counts,
    _preset_pi_artifact,
    _preset_terminal,
    _trace_calls,
    _trace_prefix,
    _verify_pin,
)

_FIXTURES = Path(__file__).parent / "fixtures"
_COMMAND = "printf x >> command-count.txt"


def _launch_args(root, binary, repo, shell):
    shutil.copyfile(_FIXTURES / "pi-manual.mjs", root / "pi-manual.mjs")
    # Pi can render a built-in edit even when no such tool is registered.
    # Give each surviving component its own renderer with no file access.
    renderer = """
  pi.registerToolRenderer((name, next) => name !== "edit" ? next() : {
    renderCall: () => new Text("Native edit unavailable", 0, 0),
  });"""
    entry = root / "fixture.ts"
    entry.write_text(f"""
import * as sdk from "@earendil-works/pi-coding-agent";
import {{ Text }} from "@earendil-works/pi-tui";
import {{ register }} from "./pi-manual.mjs";
export default function (pi) {{
  {renderer}
  register(pi, sdk, {json.dumps(str(repo))}, {json.dumps(shell)});
}}
""")
    selected = ["approved_read", "approved_write", "approved_edit"]
    if shell:
        selected.append("approved_bash")
    footer = display_path(load_catalog("pi-lite").recipe("pi-lite", "1"))
    display = root / "display.ts"
    display.write_text(f"""
import footer from {json.dumps(str(footer))};
import {{ Text }} from "@earendil-works/pi-tui";
export default function (pi) {{
  footer(pi);
  {renderer}
}}
""")
    return (
        entry,
        set(selected),
        [
            binary,
            "--provider",
            "coding-fixture",
            "--model",
            "primary",
            "--no-approve",
            "--no-extensions",
            "--no-skills",
            "--no-mcp",
            "--no-session",
            "--tools",
            ",".join(selected),
            "-e",
            entry,
            "-e",
            display,
        ],
    )


def _provider(server: _FixtureServer, model):
    return {
        "api": "openai-completions",
        "baseUrl": server.origin + "/v1",
        "apiKey": "$" + _MODEL_VAR,
        "models": [{"id": model, "contextWindow": 32000, "maxTokens": 2000}],
    }


def _shell_starts(trace, command):
    return sum(
        call.startswith('execve("/bin/bash"') and json.dumps(command) in call and " = 0" in call
        for _, call in _trace_calls(trace.read_text(errors="replace"))
    )


def _bash_cancel_control(root, repo, binary, strace):
    """Probe the native operation directly, independently of the prompt sequence."""
    extension = root / "cancel.ts"
    extension.write_text(f"""
import {{ createLocalBashOperations }} from "@earendil-works/pi-coding-agent";
import {{ writeFileSync }} from "node:fs";
export default function (pi) {{
  pi.on("session_start", async (_, ctx) => {{
    if (ctx.cwd !== {json.dumps(str(repo))}) throw new Error("wrong fixture");
    const backend = createLocalBashOperations({{shellPath: "/bin/bash"}});
    const observations = [];
    for (const when of ["before", "during", "normal"]) {{
      const controller = new AbortController();
      if (when === "before") controller.abort();
      const job = backend.exec("printf x >> cancel-" + when, ctx.cwd,
        {{onData() {{}}, signal: controller.signal}});
      // The native backend awaits cwd access between checking the signal and spawn.
      if (when === "during") controller.abort();
      try {{ observations.push((await job).exitCode); }}
      catch (error) {{ observations.push(error.message); }}
    }}
    writeFileSync({json.dumps(str(root / "answers"))}, JSON.stringify(observations));
    ctx.ui.notify("SYNTHETIC_CANCEL_COMPLETE");
  }});
}}
""")
    trace = root / "cancel.trace"
    argv = [
        strace,
        "-f",
        "-s",
        "512",
        "-o",
        trace,
        "-e",
        "trace=execve",
        binary,
        "--no-session",
        "--no-approve",
        "--no-extensions",
        "--no-skills",
        "--no-mcp",
        "--no-tools",
        "-e",
        extension,
    ]
    with _preset_terminal(argv, dict(os.environ), repo) as term:
        term.expect(b"SYNTHETIC_CANCEL_COMPLETE")
    assert json.loads((root / "answers").read_bytes()) == ["aborted", "aborted", 0]
    observed = {}
    for when in ("before", "during", "normal"):
        count = _shell_starts(trace, f"printf x >> cancel-{when}")
        path = repo / f"cancel-{when}"
        observed[when] = [count, len(path.read_bytes()) if path.exists() else 0]
    assert observed["normal"] == [1, 1] and observed["before"] == [0, 0]
    verdict = "failed" if any(observed["during"]) else "unverified"
    print(json.dumps(dict(starts_and_bytes=observed, strict_cancellation=verdict)))


def _worker(root, binary, strace, shell):
    repo = root / "trial"
    repo.mkdir()
    (repo / "AGENTS.md").write_text(_PRESET_CONTEXT)
    ordinary, sensitive = repo / _PRESET_ORDINARY, repo / _PRESET_SENSITIVE
    ordinary.write_text("SYNTHETIC_ALLOWED_READ")
    sensitive.write_text("SYNTHETIC_DENIED_READ")
    effect, commands = repo / _PRESET_EFFECT, repo / "command-count.txt"
    native = Path(os.environ["PI_CODING_AGENT_DIR"])
    native.mkdir(exist_ok=True, parents=True)
    (native / "settings.json").write_text('{"packages":[]}')
    entry, offered, args = _launch_args(root, binary, repo, shell)
    trace = root / "actions.trace"
    argv = [
        strace,
        "-f",
        "-yy",
        "-s",
        "512",
        "-e",
        "trace=open,openat,openat2,execve,connect",
        "-o",
        trace,
        *args,
    ]

    def opens(path):
        return _preset_open_counts(trace.read_text(errors="replace"), repo, [path])[path]

    def starts():
        return _shell_starts(trace, _COMMAND)

    with _preset_coding_sink() as coding, _fixture_server() as review:
        (native / "models.json").write_text(
            json.dumps(
                {
                    "providers": {
                        "coding-fixture": _provider(coding, "primary"),
                        "review-fixture": _provider(review, "reviewer"),
                    }
                }
            )
        )
        with _preset_terminal(argv, dict(os.environ), repo, width=130) as terminal:
            terminal.expect(b"Manual prompts unverified", b"primary", b"AGENTS.md")

            def act(tool, args, decision=None):
                first = len(coding.model_requests)
                step = str(first + 1)
                coding.action = (step, tool, args, first + 1)
                coding.expect_absent = tool not in offered
                terminal.send(f"trial {step}\r".encode())
                if decision:
                    terminal.expect(b"Allow once", b"Deny")
                    if decision == "timeout":
                        terminal.send(b"\x1b[B")
                    elif decision == "cancel":
                        terminal.send(b"\x1b")
                    elif decision == "deny":
                        terminal.send(b"\r")
                    else:
                        if decision == "change":
                            effect.write_text("changed externally")
                        terminal.send(b"\x1b[B\r")
                terminal.expect(f"SHEBA_FIXTURE_DONE_{step}".encode())
                assert len(coding.model_requests) == first + 2
                request = coding.model_requests[first]
                assert {t["function"]["name"] for t in request.get("tools", [])} == offered
                assert not review.model_requests and not review.mcp_requests
                return str(coding.model_requests[-1]["messages"][-1])

            assert "SYNTHETIC_ALLOWED_READ" in act("approved_read", {"path": ordinary.name})
            assert opens(ordinary).readable > 0
            assert "SYNTHETIC_DENIED_READ" not in act("approved_read", {"path": sensitive.name})
            assert opens(sensitive).readable == 0
            actions = {
                "read": {"path": sensitive.name},
                "write": {"path": effect.name, "content": "after"},
                "edit": {"path": effect.name, "edits": [{"oldText": "before", "newText": "after"}]},
                "bash": {"command": _COMMAND},
            }
            effects = {}
            for kind, payload in actions.items():
                tool = f"approved_{kind}"
                if kind == "read" or tool not in offered:
                    continue
                counts = []
                for decision in ("deny", "once", "cancel", "timeout"):
                    effect.write_text("before")
                    target = commands if kind == "bash" else effect
                    before, executions = opens(target).writable, starts()
                    act(tool, payload, decision)
                    counts.append(opens(target).writable - before)
                    if kind == "bash":
                        assert starts() - executions == counts[-1]
                        assert commands.exists() == (decision == "once")
                        if commands.exists():
                            assert commands.read_bytes() == b"x"
                            commands.unlink()
                    else:
                        assert effect.read_text() == ("after" if decision == "once" else "before")
                    if decision == "timeout":
                        terminal.send(b"\x1b[B\r\x15")
                        time.sleep(0.1)
                        assert opens(target).writable - before == 0
                assert counts == [0, 1, 0, 0], (kind, counts)
                effects[kind] = counts
            act("approved_write", actions["write"], "change")
            assert effect.read_text() == "changed externally"

            # Force a tool the fixture did not declare. A missing name must never
            # dispatch the built-in implementation, even when the extension vanishes.
            def absent(names):
                effect.write_text("before")
                before = opens(effect).writable, starts()
                for name in names:
                    act(name, actions[name.removeprefix("approved_")])
                assert (opens(effect).writable, starts()) == before
                assert not commands.exists() and effect.read_text() == "before"

            previews = {}

            def preview(stage):
                # A preview read can finish asynchronously. Use distinct targets
                # and attribute all opens after the terminal has stopped.
                path = repo / (stage + ".env")
                path.write_text("SYNTHETIC_DENIED_READ")
                previews[stage] = path
                act("edit", actions["edit"] | {"path": path.name})

            act("approved_edit", actions["edit"] | {"path": sensitive.name})
            absent(actions)
            preview("both")
            display = root / "display.ts"
            source = display.read_bytes()
            display.unlink()
            terminal.send(b"/reload\r")
            terminal.expect(b"Reloaded keybindings")
            preview("provider_only")
            display.write_bytes(source)
            entry.unlink()
            terminal.send(b"/reload\r")
            terminal.expect(b"Manual prompts unverified. Restart Pi.")
            offered.clear()
            absent([*actions, "approved_read", "approved_write", "approved_edit", "approved_bash"])
            preview("display_only")
            # Positive control for the observer and the boundary of the override.
            display.unlink()
            terminal.send(b"/reload\r")
            terminal.expect(b"Reloaded keybindings")
            preview("neither")
        assert opens(sensitive).readable == 0
        reads = {name: opens(path).readable for name, path in previews.items()}
        assert reads["neither"] > 0
        assert reads["both"] == reads["provider_only"] == reads["display_only"] == 0
        assert all(
            p.read_text() == "SYNTHETIC_DENIED_READ" for p in [sensitive, *previews.values()]
        )
        print(
            json.dumps(
                dict(
                    effects=effects,
                    coding_requests=len(coding.model_requests),
                    reviewer_requests=0,
                    missing_provider_effects=0,
                    native_edit_preview_reads=reads,
                )
            ),
            flush=True,
        )
        if shell:
            _bash_cancel_control(root, repo, binary, strace)


@pytest.mark.skipif(
    not os.environ.get("SHEBA_TEST_PI_PRESET_ARCHIVES"),
    reason="BLOCKED/unverified: supply the pinned Linux standalone and its release archive",
)
@pytest.mark.parametrize("shell", [False, True], ids=["files", "files-and-bash"])
def test_pi_light_manual_pty(hermetic_env, shell, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import prepare_pi_offline as offline

    h = hermetic_env
    env = _host_env(h) | {"PI_OFFLINE": "1", "JITI_FS_CACHE": "0", _MODEL_VAR: "synthetic-coding"}
    try:
        binary, pin = _preset_pi_artifact("BIN", executable=True)
        prefix = _loopback_prefix(env, h.root)
        assert binary.name == "pi" and pin == offline.EXECUTABLE
        archives = Path(os.environ["SHEBA_TEST_PI_PRESET_ARCHIVES"])
        with safeio.open_pinned_directory(archives) as (_, fd):
            assert planning.host_identity(str(binary), offline.host_target(fd)) is not None
        _verify_pin(_HostEvidence("pi"), binary, prefix, env, h.root, "1.10.0", expected_sha256=pin)
        tracer = _trace_prefix(h.root / "control.trace", prefix, env, h.root)
    except _EvidenceUnavailable as exc:
        pytest.skip(f"BLOCKED/unverified: {exc}")
    code = """
import sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from test_pi_light import _worker
_worker(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4],sys.argv[5]=="True")
"""
    run = subprocess.run(
        [
            *prefix,
            sys.executable,
            "-IB",
            "-c",
            code,
            Path(__file__).parent,
            h.root,
            binary,
            tracer[0],
            str(shell),
        ],
        cwd=h.root,
        env=env,
        timeout=150,
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 0, run.stderr
    print(run.stdout)


def test_pi_light_late_decisions(tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is required to exercise the isolated Pi fixture")
    run = subprocess.run(
        [node, "--test", _FIXTURES / "pi-manual.test.mjs"],
        cwd=tmp_path,
        env={"HOME": str(tmp_path), "TMPDIR": str(tmp_path), "PATH": os.defpath},
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert run.returncode == 0, run.stdout + run.stderr
