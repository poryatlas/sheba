"""Opt-in native Codex evidence for client-owned public roots (no Sheba or T3 entry)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import selectors
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from threading import Thread

import pytest

from test_host_evidence import (
    _MODEL_MARKER,
    _TIMEOUT,
    _codex_response,
    _EvidenceUnavailable,
    _FixtureHandler,
    _FixtureServer,
    _kill_process_group,
    _loopback_prefix,
    _print_evidence,
    _Rpc,
)

_VERSION = "0.179.0"
_SHA256 = "edfc602904a8b44824d8741ee1c38574ba880734157e17181de72aa56deac316"
_OPT_IN = "SHEBA_TEST_CODEX_PUBLIC_ROOTS_BIN"
_MANAGED = "sheba-native-extra"
_UNRELATED = "sheba-native-unrelated"
_PEER = "sheba-native-peer"
_SAME_NAME = "sheba-native-collision"
_MANAGED_BODY = "SYNTHETIC_EXPLICIT_PUBLIC_BODY"
_OTHER_BODY = "SYNTHETIC_EXPLICIT_PROJECT_BODY"
_PRIVATE = "SYNTHETIC_PRIVATE_ROOT_CANARY"


class _Responses(_FixtureHandler):
    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        labels = [
            part.get("text", "")
            for message in body.get("input", [])
            if message.get("role") == "user"
            for part in message.get("content", [])
        ]
        label = next(
            (text for text in reversed(labels) if re.fullmatch(r"SHEBA_ROOTS_[A-Z0-9_]+", text)),
            None,
        )
        if self.path != "/v1/responses" or not label:
            self._send(400)
            return
        self.server.model_requests.append(body)
        wire = _codex_response(body, len(self.server.model_requests)).replace(
            _MODEL_MARKER.encode(), f"MOCK_{label}".encode()
        )
        self._send(200, wire, "text/event-stream")


@contextmanager
def _response_sink() -> Iterator[_FixtureServer]:
    with _FixtureServer() as server:
        server.RequestHandlerClass = _Responses
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join(timeout=2)


class _Client(_Rpc):
    """Retain notifications that arrive ahead of a matching RPC response."""

    def __init__(self, proc: subprocess.Popen, selector: selectors.BaseSelector):
        super().__init__(proc, selector)
        self.pending: list[dict] = []
        self.root_owner: object | None = None

    def wait_for(self, predicate) -> dict:
        for index, message in enumerate(self.pending):
            if predicate(message):
                return self.pending.pop(index)
        deadline = time.monotonic() + _TIMEOUT
        while (message := self._read(deadline)) is not None:
            if predicate(message):
                return message
            self.pending.append(message)
        raise AssertionError("native stdio stream ended before the expected event")

    def _response(self, request_id: int | str) -> dict:
        return self.wait_for(lambda message: message.get("id") == request_id)

    def start(self, cwd: Path) -> str:
        thread = self.codex("thread/start", cwd=str(cwd), sandbox="read-only")["thread"]
        assert thread["cwd"] == str(cwd)
        return thread["id"]

    def turn(self, thread: str, label: str, skill: Path | None = None) -> None:
        inputs = [{"type": "text", "text": label, "text_elements": []}]
        if skill is not None:
            inputs.append({"type": "skill", "name": skill.parent.name, "path": str(skill)})
        turn = self.codex("turn/start", threadId=thread, input=inputs)["turn"]["id"]
        reply = self.wait_for(
            lambda msg: (
                msg.get("method") == "item/completed"
                and msg["params"]["turnId"] == turn
                and msg["params"]["item"].get("type") == "agentMessage"
            )
        )
        assert reply["params"]["item"]["text"] == f"MOCK_{label}"
        ended = self.wait_for(
            lambda msg: (
                msg.get("method") == "turn/completed" and msg["params"]["turn"]["id"] == turn
            )
        )
        assert ended["params"]["turn"]["status"] == "completed"


@contextmanager
def _connect(binary: Path, env: dict[str, str], cwd: Path) -> Iterator[_Client]:
    with (
        subprocess.Popen(
            [binary, "app-server", "--listen", "stdio://"],
            cwd=cwd,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        ) as process,
        selectors.DefaultSelector() as selector,
    ):
        client = _Client(process, selector)
        try:
            client.codex(
                "initialize",
                clientInfo={"name": "synthetic-root-owner", "version": "1"},
                capabilities={"experimentalApi": True},
            )
            client.send({"jsonrpc": "2.0", "method": "initialized", "params": {}})
            yield client
            client.finish()
        finally:
            _kill_process_group(process)


class _PublicRootOwner:
    """Test client for a process it launched and whose stdio connection it exclusively owns."""

    def __init__(self, client: _Client, owner: object, unrelated: tuple[Path, ...], managed: Path):
        if client.root_owner is not None:
            raise PermissionError("the public root list already has an exclusive client owner")
        client.root_owner = owner
        self.client = client
        self.owner = owner
        self.unrelated = unrelated
        self.managed = managed
        self.registrations = 0

    def select(self, owner: object, *, include_managed: bool) -> None:
        if owner is not self.owner:
            raise PermissionError("exclusive control of the entire public root list is required")
        roots = (*self.unrelated, self.managed) if include_managed else self.unrelated
        self.client.codex("skills/extraRoots/set", extraRoots=[str(path) for path in roots])
        self.registrations += 1


def _skill(root: Path, name: str, body: str) -> Path:
    path = root / name / "SKILL.md"
    path.parent.mkdir(parents=True)
    path.write_text(
        f"---\nname: {name}\ndescription: Synthetic public root fixture.\n---\n{body}\n"
    )
    return path


def _listed(client: _Client, *projects: Path) -> dict[Path, set[tuple[str, Path]]]:
    data = client.codex("skills/list", cwds=[str(path) for path in projects])["data"]
    result = {
        Path(row["cwd"]): {
            (record["name"], Path(record["path"]))
            for record in row["skills"]
            if record["name"].startswith("sheba-native-") and record["enabled"]
        }
        for row in data
    }
    assert set(result) == set(projects)
    return result


def _request(server, client, cwd, phase, *, want=(), absent=(), explicit=None, thread=None):
    label = f"SHEBA_ROOTS_{phase}"
    thread = thread or client.start(cwd)
    before = len(server.model_requests)
    client.turn(thread, label, explicit)
    assert len(server.model_requests) == before + 1
    request = server.model_requests[-1]
    assert request["model"] == "gpt-5.2" and request["reasoning"]["effort"] == "low"
    prompt = json.dumps({"instructions": request.get("instructions"), "input": request["input"]})
    assert all(marker in prompt for marker in (label, *want)), (phase, "missing context")
    assert all(marker not in prompt for marker in (_PRIVATE, "sheba-native-private", *absent)), (
        phase,
        "unexpected context",
    )
    return thread


def _worker(root: Path, binary: Path) -> None:
    env = dict(os.environ)
    first, second = root / "project-a", root / "project-b"
    extra, unrelated, peer = root / "public-extra", root / "public-unrelated", root / "public-peer"
    first_name, second_name = "sheba-native-project-a", "sheba-native-project-b"
    first_skill = _skill(first / ".agents/skills", first_name, "Project A body")
    second_skill = _skill(second / ".agents/skills", second_name, "Project B body")
    project_same = _skill(first / ".agents/skills", _SAME_NAME, _OTHER_BODY)
    public_same = _skill(extra, _SAME_NAME, _MANAGED_BODY)
    extra_skill = _skill(extra, _MANAGED, "Public opt-in body")
    unrelated_skill = _skill(unrelated, _UNRELATED, "Unrelated public body")
    peer_skill = _skill(peer, _PEER, "Peer public body")
    _skill(root / "private-fixture", "sheba-native-private", _PRIVATE)
    original = public_same.read_bytes()

    with _response_sink() as sink:
        config = Path(env["CODEX_HOME"]) / "config.toml"
        config.write_text(
            'model = "gpt-5.2"\nmodel_provider = "loopback"\napproval_policy = "never"\n'
            'web_search = "disabled"\n[model_providers.loopback]\nname = "Synthetic fixture"\n'
            f'base_url = "{sink.origin}/v1"\nwire_api = "responses"\n',
        )
        owners = object(), object()
        with _connect(binary, env, second) as b:
            rb = _PublicRootOwner(b, owners[1], (unrelated, peer), extra)
            rb.select(owners[1], include_managed=False)
            with _connect(binary, env, first) as a:
                assert a.proc.pid != b.proc.pid
                a.codex(
                    "config/value/write",
                    keyPath="model_reasoning_effort",
                    value="low",
                    mergeStrategy="replace",
                )
                ra = _PublicRootOwner(a, owners[0], (unrelated,), extra)
                ra.select(owners[0], include_managed=True)
                with pytest.raises(PermissionError):
                    ra.select(owners[1], include_managed=False)
                with pytest.raises(PermissionError):
                    _PublicRootOwner(a, owners[1], (peer,), extra)
                assert ra.registrations == 1
                remembered = _request(
                    sink,
                    a,
                    first,
                    "A_EXPLICIT",
                    want=(first_name, _MANAGED, _UNRELATED, _MANAGED_BODY),
                    absent=(second_name, _OTHER_BODY, _PEER),
                    explicit=public_same,
                )
                _request(
                    sink,
                    a,
                    second,
                    "A_OTHER_PROJECT",
                    want=(second_name, _MANAGED, _UNRELATED),
                    absent=(first_name, _MANAGED_BODY, _OTHER_BODY, _PEER),
                )
                peer_thread = _request(
                    sink,
                    b,
                    second,
                    "B_PEER",
                    want=(second_name, _UNRELATED, _PEER),
                    absent=(first_name, _MANAGED, _MANAGED_BODY),
                )
                assert _listed(a, first, second) == {
                    first: {
                        (first_name, first_skill),
                        (_SAME_NAME, project_same),
                        (_SAME_NAME, public_same),
                        (_MANAGED, extra_skill),
                        (_UNRELATED, unrelated_skill),
                    },
                    second: {
                        (second_name, second_skill),
                        (_SAME_NAME, public_same),
                        (_MANAGED, extra_skill),
                        (_UNRELATED, unrelated_skill),
                    },
                }
                _request(
                    sink,
                    a,
                    first,
                    "A_PROJECT_EXPLICIT",
                    want=(_OTHER_BODY,),
                    absent=(_MANAGED_BODY,),
                    explicit=project_same,
                )

                ra.select(owners[0], include_managed=False)
                _request(
                    sink,
                    a,
                    first,
                    "A_FRESH_WITHDRAWN",
                    want=(first_name, _UNRELATED),
                    absent=(_MANAGED, _MANAGED_BODY, _OTHER_BODY),
                    explicit=public_same,
                )
                _request(
                    sink,
                    b,
                    second,
                    "B_STILL_LIVE",
                    want=(second_name, _UNRELATED, _PEER),
                    absent=(_MANAGED, _MANAGED_BODY),
                )
                assert _listed(a, first)[first] == {
                    (first_name, first_skill),
                    (_SAME_NAME, project_same),
                    (_UNRELATED, unrelated_skill),
                }
                assert _listed(b, second)[second] == {
                    (second_name, second_skill),
                    (_UNRELATED, unrelated_skill),
                    (_PEER, peer_skill),
                }

            with _connect(binary, env, first) as restart:
                _request(
                    sink,
                    restart,
                    first,
                    "RESTART_AFTER_WITHDRAWAL",
                    want=(first_name,),
                    absent=(_MANAGED, _UNRELATED, _MANAGED_BODY),
                )
                assert (
                    restart.codex("config/read", cwd=str(first))["config"]["model_reasoning_effort"]
                    == "low"
                )
                resume = restart.codex("thread/resume", threadId=remembered)["thread"]
                assert resume["id"] == remembered and resume["cwd"] == str(first)
                _request(
                    sink,
                    restart,
                    first,
                    "RESUMED",
                    want=("SHEBA_ROOTS_A_EXPLICIT", "MOCK_SHEBA_ROOTS_A_EXPLICIT", _MANAGED_BODY),
                    absent=(_OTHER_BODY, _PEER),
                    thread=remembered,
                )
                _PublicRootOwner(restart, owners[0], (unrelated,), extra).select(
                    owners[0], include_managed=True
                )
                _request(
                    sink,
                    restart,
                    first,
                    "REATTACHED",
                    want=(_MANAGED, _UNRELATED),
                    absent=(_MANAGED_BODY, _OTHER_BODY),
                )

            with _connect(binary, env, first) as restart:
                _request(
                    sink,
                    restart,
                    first,
                    "RESTART_WHILE_REGISTERED",
                    want=(first_name,),
                    absent=(_MANAGED, _UNRELATED, _MANAGED_BODY),
                )
                _request(
                    sink,
                    b,
                    second,
                    "B_AFTER_TWO_RESTARTS",
                    want=(_UNRELATED, _PEER, "SHEBA_ROOTS_B_PEER", "MOCK_SHEBA_ROOTS_B_PEER"),
                    absent=(_MANAGED, _MANAGED_BODY),
                    thread=peer_thread,
                )
                assert _listed(restart, first)[first] == {
                    (first_name, first_skill),
                    (_SAME_NAME, project_same),
                }
                assert _listed(b, second)[second] == {
                    (second_name, second_skill),
                    (_UNRELATED, unrelated_skill),
                    (_PEER, peer_skill),
                }
            assert public_same.read_bytes() == original
        print(
            json.dumps(
                {
                    "entry": "native-stdio-app-server",
                    "host_version": _VERSION,
                    "artifact_sha256": _SHA256,
                    "execution_status": "PASS",
                    "public_root_client_scope": "passed",
                    "resumed_public_body_retained": True,
                    "scope": "two projects, two native processes and two restarts",
                    "private_fixture_disclosed": False,
                    "human_approval": "unverified",
                    "loopback_requests": len(sink.model_requests),
                }
            )
        )


def test_codex_native_client_owned_public_roots(
    tmp_path: Path, request: pytest.FixtureRequest
) -> None:
    try:
        value = os.environ.get(_OPT_IN)
        if value is None:
            raise _EvidenceUnavailable(f"set {_OPT_IN} to the pinned native artifact")
        binary = Path(value)
        if not binary.is_absolute() or not binary.is_file() or not os.access(binary, os.X_OK):
            raise _EvidenceUnavailable(
                "the explicitly supplied native Codex artifact is not executable"
            )
        with binary.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != _SHA256:
                raise _EvidenceUnavailable(
                    "native Codex artifact does not match the fixed 0.179.0 pin"
                )
        env = {
            "PATH": os.defpath,
            "LANG": "C.UTF-8",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        }
        for variable in (
            "HOME",
            "CODEX_HOME",
            "CODEX_SQLITE_HOME",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "XDG_RUNTIME_DIR",
            "TMPDIR",
        ):
            path = tmp_path / variable.lower()
            path.mkdir(mode=0o700)
            env[variable] = str(path)
        env["XDG_CONFIG_DIRS"] = env["XDG_DATA_DIRS"] = str(tmp_path / "unused-system")
        prefix = _loopback_prefix(env, tmp_path)
        version = subprocess.run(
            [*prefix, binary, "--version"],
            env=env,
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=False,
            timeout=_TIMEOUT,
        )
        if version.returncode != 0 or version.stdout.strip() != f"codex-cli {_VERSION}":
            raise _EvidenceUnavailable("the isolated native version probe did not report 0.179.0")
    except (OSError, _EvidenceUnavailable) as exc:
        _print_evidence(
            request,
            {"execution_status": "BLOCKED", "capability_state": "unverified", "reason": str(exc)},
        )
        pytest.skip(f"BLOCKED/unverified: {exc}")
    worker = """
from pathlib import Path
import sys
sys.path.insert(0, sys.argv[1])
from test_preset_codex import _worker
_worker(Path(sys.argv[2]), Path(sys.argv[3]))
"""
    run = subprocess.run(
        [
            *prefix,
            sys.executable,
            "-I",
            "-B",
            "-c",
            worker,
            Path(__file__).parent,
            tmp_path,
            binary,
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert run.returncode == 0, run.stderr
    _print_evidence(request, json.loads(run.stdout))
