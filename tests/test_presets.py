"""Acceptance tests for the offline preset lifecycle using only disposable roots."""

import os
from dataclasses import replace

import pytest

from sheba.types import ShebaError


@pytest.mark.parametrize(
    "invalid",
    [
        b'{"schema_version":true}',
        b'{"schema_version":1,"name":"\xff"}',
        b'{"schema_version":1,"other":{"id":1,"id":2}}',
        b'{"schema_version":1,"value":1e999}',
        b'{"schema_version":1,"value":NaN}',
        b'{"schema_version":1,"value":"\\ud800"}',
        b"[]",
    ],
)
def test_preset_closed_records(invalid):
    from sheba.presets.store import decode

    with pytest.raises(ShebaError):
        decode(invalid)


def test_preset_record_rejects_alias_and_swapped_parent(tmp_path):
    from sheba.presets.store import directory, load_record, save_record, valid_id

    root = tmp_path / "preset"
    path = root / "sample.json"
    assert load_record(path, {"name": valid_id}) is None and not root.exists()
    save_record(path, {"name": "pi-lite"}, exclusive=True)
    assert load_record(path, {"name": valid_id})["name"] == "pi-lite"
    assert path.stat().st_mode & 0o777 == 0o600
    with pytest.raises(ShebaError):
        load_record(path, {"wrong": valid_id})
    with pytest.raises(ShebaError):
        save_record(path, {"name": "replacement"}, exclusive=True)
    old = directory(root)
    root.rename(tmp_path / "old")
    root.symlink_to(tmp_path / "old")
    with pytest.raises(ShebaError):
        load_record(path, {"name": valid_id})
    root.unlink()
    root.mkdir(mode=0o700)
    assert old != directory(root)
    os.link(tmp_path / "old" / "sample.json", path)
    with pytest.raises(ShebaError):
        load_record(path, {"name": valid_id})


def test_preset_evidence_requires_matching_baseline():
    from sheba.hosts.base import QualificationEvidence

    evidence = QualificationEvidence(
        recipe_revision=("pi-lite", "1"),
        mode="manual",
        host="pi",
        version="1.10.0",
        artifact="a" * 64,
        platform=("linux", "x86_64"),
        components=("b" * 64, "c" * 64),
        rules="d" * 64,
        instance_type="dedicated",
        entry="terminal",
        scope="e" * 64,
        capability="manual",
        tier="L2",
        date="2026-12-19",
        trial="fixture",
        test_status="PASS",
        capability_state="passed",
    )
    assert evidence.admits(evidence, mode="manual")
    smart = replace(
        evidence,
        mode="smart",
        capability="smart",
        scope="f" * 64,
        requested_reviewer="judge",
        observed_reviewer="judge",
    )
    assert not evidence.admits(smart, mode="smart", baseline=evidence)
    assert not smart.admits(
        smart, mode="smart", baseline=replace(evidence, recipe_revision=("pi-lite", "2"))
    )
    assert not smart.admits(smart, mode="smart", baseline=replace(evidence, tier="L1"))
    assert not smart.admits(smart, mode="smart", baseline=replace(evidence, entry="rpc"))
    assert smart.admits(smart, mode="smart", baseline=evidence)


def test_preset_decision_requires_single_final_binding(preset_action):
    action = preset_action
    assert action.verified_effect(action, now=9, consumptions=1)
    for field in (
        "session",
        "turn",
        "request",
        "cwd",
        "tool",
        "arguments",
        "targets",
        "instructions",
        "policy",
        "route",
    ):
        assert not action.verified_effect(replace(action, **{field: "new"}), now=9, consumptions=1)
    assert not action.verified_effect(action, now=10, consumptions=1)
    assert not action.verified_effect(action, now=9, consumptions=2)


def test_preset_planning_is_read_only(preset_lab):
    from sheba.presets.planning import resolve_launch

    lab = preset_lab
    h = lab.laptop
    h.write_host_toml("schema_version=1\n")
    with pytest.raises(ShebaError):
        resolve_launch("pi-lite", "missing", [], h.env, str(lab.worktrees.main))
    assert not h.sheba_state_dir.exists()
    assert lab.laptop_observations.processes == []


def test_preset_independent_sinks(preset_lab):
    import http.client
    from urllib.parse import urlsplit

    with preset_lab.request_sinks() as sinks:

        def send(recorder, body):
            destination = urlsplit(recorder.base_url)
            client = http.client.HTTPConnection(destination.hostname, destination.port, timeout=3)
            try:
                client.request("POST", "/fixture", body=body)
                assert client.getresponse().read() == b"{}"
            finally:
                client.close()

        send(sinks.coding, b"work")
        assert not sinks.review.requests
        send(sinks.review, b"judge")
        assert [r.body for r in sinks.coding.requests] == [b"work"]
        assert [r.body for r in sinks.review.requests] == [b"judge"]


@pytest.fixture
def demo(preset_lab, monkeypatch):
    """Only tests supply a release catalog for the synthetic, self-contained host."""
    import json
    import os
    import sys
    from pathlib import Path
    from types import SimpleNamespace

    from sheba.presets import inventory, service
    from sheba.shims import launch_preset
    from test_preset_inventory import release_catalog

    entries = {}

    class Demo:
        lab = preset_lab

        def prepare(self, h, tag="laptop", *, private=False):
            obs = getattr(self.lab, tag + "_observations")
            self.h = h
            self.obs = obs
            self.cwd = str(self.lab.worktrees.main)
            self.launcher = h.xdg_data / "sheba" / "preset-bin" / "pi-lite"
            self.entry = h.sheba_state_dir / "v1" / "presets" / "pi-lite" / "entry.json"
            inst = h.root / "dedicated"
            inst.mkdir(mode=0o700)
            (inst / "settings.json").write_text('{"packages":[]}')
            rules = inst / "extensions/pi-permission-system/config.json"
            rules.parent.mkdir(parents=True)
            rules.write_bytes(
                b'{"permission":{"*":"ask"},"authorizerChain":[],"permissionReviewLog":false,"debugLog":false}'
            )
            h.write_host_toml(f'''schema_version=1
[defaults]
model="{tag}"
[hosts.pi]
binary="{obs.hosts["pi"].binary}"
[hosts.pi.instances.personal]
root_dir="{inst}"
visibility="public"
[providers.openai]
protocol="openai-compatible"
auth_kind="none"
base_url="https://api.openai.com/v1"
visibility="public"
[models.{tag}]
provider="openai"
remote_id="{tag}-model"
visibility="{"granted-projects" if private else "public"}"
''')
            source = h.root / "source"
            package = source / "node_modules/@gotgenes/pi-permission-system"
            package.mkdir(parents=True)
            (package / "index.ts").write_bytes(b"synthetic extension")
            (package / "LICENSE").write_bytes(b"synthetic license")
            (package / "package.json").write_bytes(b"synthetic package metadata")
            self.source = str(source)
            self.display = h.root / "pi-lite-1.ts"
            self.display.write_bytes(b"synthetic display")
            data = release_catalog.__wrapped__()
            m = data["manifests"][0]

            def sha(path):
                import hashlib

                return hashlib.sha256(path.read_bytes()).hexdigest()

            m["artifact_digest"] = sha(obs.hosts["pi"].binary)
            m["platform"] = sys.platform
            m["architecture"] = os.uname().machine
            m["rule_digest"] = sha(rules)
            m["runtime"]["digest"] = sha(Path(sys.executable))
            m["loader"]["digest"] = m["artifact_digest"]
            self.catalog_bytes = json.dumps(data).encode()
            entries[tag] = (inventory.Catalog.parse(self.catalog_bytes), self.display)
            self.select(tag)
            return self

        def select(self, tag):
            catalog, display = entries[tag]
            monkeypatch.setattr(inventory, "load_catalog", lambda name: catalog)
            monkeypatch.setattr(inventory, "display_path", lambda recipe: display)

        def run(self, op="apply", answer=True, **kw):
            arg = SimpleNamespace(
                **(
                    dict(
                        command="preset",
                        name="pi-lite",
                        operation=op,
                        revision=None,
                        instance=None,
                        approval=None,
                        review_model=None,
                        source=None,
                        dry_run=False,
                        json=False,
                        accept_plan=None,
                    )
                    | kw
                )
            )
            return service.run_preset(
                arg, self.cwd, self.h.env, answer if callable(answer) else lambda text: answer
            )

        def launch(self, *args):
            token = json.loads(self.entry.read_bytes())["installation_id"]
            return launch_preset("pi-lite", token, list(args), self.h.env, self.cwd)

    return Demo()


def test_preset_two_machines_prepare_and_launch(demo, monkeypatch):
    import json
    import os

    lab = demo.lab
    for tag in ("laptop", "workstation"):
        h = getattr(lab, tag)
        demo.prepare(h, tag)
        assert demo.run(source=demo.source, dry_run=True)[0]["plan_digest"] is None
        assert demo.run(source=demo.source, answer=False)[1] == 4
        assert not demo.entry.exists()
        result, code = demo.run(source=demo.source)
        assert code == 0 and result["status"] == "applied", result
        assert demo.launcher.stat().st_mode & 0o777 == 0o700
        before = lab.snapshot_files(
            demo.entry, demo.launcher, h.sheba_state_dir / "v1" / "shims.json"
        )
        assert demo.run()[0]["status"] == "unchanged"
        assert before == lab.snapshot_files(*before)
        assert not demo.obs.processes
        pid = os.fork()
        if pid == 0:
            try:
                monkeypatch.setattr(os, "isatty", lambda fd: True)
                demo.launch("literal ; $ not shell")
            finally:
                os._exit(100)
        assert os.waitpid(pid, 0)[1] == 0
        assert demo.obs.processes == ["pi"]
        capture = json.loads(demo.obs.hosts["pi"].capture.read_text())
        assert tag + "-model" in capture["argv"]
        assert capture["argv"][-1] == "literal ; $ not shell"
        assert capture["argv"].count("-e") == 2
        assert capture["env"]["PI_OFFLINE"] == "1"


def test_legacy_preset_operator_acceptance_retains_reload_warning(demo):
    demo.prepare(demo.lab.laptop)
    prompts = []
    report, code = demo.run(source=demo.source, answer=prompts.append)
    assert code == 4 and report["blockers"] == ["preset_confirmation_required"]
    assert len(prompts) == 1
    assert (
        "Prompt assistance may disappear on reload. Decline if continuous enforcement "
        "is required. Accept assistance for this dedicated instance?"
    ) in prompts[0]


@pytest.mark.parametrize(
    ("layer", "host", "configured", "reason"),
    [
        ("global", "pi", None, "unknown key in global config"),
        ("project", "pi", None, "unknown key in project host selection"),
        ("machine", "codex", None, "unknown key in machine host"),
        ("machine", "dsh", None, "unknown key in machine host"),
        ("machine", "agy", None, "unknown key in machine host"),
        ("machine", "pi", "tools/pi", "host binary must be an absolute path"),
        ("machine", "pi", "//fixture/pi", "host binary must be an absolute path"),
    ],
)
def test_preset_binary_rejects_untrusted_configuration(preset_lab, layer, host, configured, reason):
    import json

    from sheba.config import load_config
    from sheba.types import InvalidInputError

    h = preset_lab.laptop
    repo = preset_lab.worktrees.main
    path = configured or str(preset_lab.laptop_observations.hosts[host].binary)
    config = f"schema_version=1\n[hosts.{host}]\npreset_binary={json.dumps(path)}\n"
    if layer == "global":
        h.write_global_config(config)
    elif layer == "project":
        (repo / "sheba.toml").write_text(config)
    else:
        h.write_host_toml(config)

    with pytest.raises(InvalidInputError, match=reason):
        load_config(repo, h.env)


def test_preset_binary_selects_one_artifact_for_terminal_and_probes(demo, monkeypatch):
    import json
    import shutil

    from sheba import shims
    from sheba.types import HostUnavailableError

    h = demo.lab.laptop
    demo.prepare(h)
    native = demo.obs.hosts["pi"].binary
    preset = native.parent / "preset-package" / "pi"
    machine = h.sheba_config_dir / "host.toml"
    selection = f"preset_binary={json.dumps(str(preset))}"
    h.write_host_toml(machine.read_text().replace("[hosts.pi]\n", f"[hosts.pi]\n{selection}\n", 1))
    report, code = demo.run(source=demo.source, dry_run=True)
    assert code == 0 and report["blockers"] == ["missing_host_binary"]
    assert not report["can_apply"] and not demo.entry.exists()

    preset.parent.mkdir()
    shutil.copy2(native, preset)
    shutil.copy2(native.with_name("package.json"), preset.with_name("package.json"))
    report, code = demo.run(source=demo.source)
    assert code == 0 and report["status"] == "applied", report

    calls = []
    monkeypatch.setattr(shims.os, "isatty", lambda fd: True)
    monkeypatch.setattr(shims, "_exec_host", lambda argv, env, cwd: calls.append(argv))
    demo.launch("fixture prompt")
    assert calls[-1][0] == str(preset) and calls[-1][-1] == "fixture prompt"
    demo.launch("--version")
    assert calls[-1] == [str(preset), "--version"]

    shims.launch_host("pi", None, ["fixture prompt"], h.env, demo.cwd)
    assert calls[-1][0] == str(native) and calls[-1][-1] == "fixture prompt"
    shims.launch_host("pi", None, ["--version"], h.env, demo.cwd)
    assert calls[-1] == [str(native), "--version"]

    preset.unlink()
    for arg in ("fixture prompt", "--version"):
        with pytest.raises(HostUnavailableError) as failed:
            demo.launch(arg)
        assert failed.value.code == "missing_host_binary"
    assert len(calls) == 4
    shims.launch_host("pi", None, ["fixture prompt"], h.env, demo.cwd)
    assert len(calls) == 5 and calls[-1][0] == str(native)


def test_preset_launch_scrubs_loader_environment_before_handoff(demo, monkeypatch):
    from sheba import shims
    from sheba.presets.planning import resolve_launch

    h = demo.lab.laptop
    demo.prepare(h)
    overrides = {
        "JITI_ALIAS": '{"fixture":"./inherited"}',
        "JITI_NATIVE_MODULES": '["fixture"]',
        "BUN_INSTALL": str(h.root / "bun"),
        "BUNFIG_PATH": str(h.root / "bunfig.toml"),
        "NODE_OPTIONS": "--require ./fixture.cjs",
        "NODE_PATH": str(h.root / "node_modules"),
        "PI_PACKAGE_DIR": str(h.root / "pi-package"),
    }
    h.env.update(
        overrides
        | {
            "JITI_FS_CACHE": "1",
            "PI_OFFLINE": "0",
            "SHEBA_FIXTURE_KEEP": "ordinary launch value",
            "TERM": "xterm",
        }
    )
    report, code = demo.run(source=demo.source)
    assert code == 0 and report["status"] == "applied", report
    assert report["preset"]["launch"] == "ready"

    planned = resolve_launch("pi-lite", "personal", ["fixture prompt"], h.env, demo.cwd)
    calls = []
    monkeypatch.setattr(shims.os, "isatty", lambda fd: True)
    monkeypatch.setattr(shims, "_exec_host", lambda argv, env, cwd: calls.append((argv, env)))
    demo.launch("fixture prompt")
    _, final = calls[-1]
    assert final == planned.final_env
    assert final.keys().isdisjoint(overrides)
    assert final["JITI_FS_CACHE"] == "0" and final["PI_OFFLINE"] == "1"
    assert final["SHEBA_FIXTURE_KEEP"] == h.env["SHEBA_FIXTURE_KEEP"]

    demo.launch("--version")
    argv, probe = calls[-1]
    assert argv == [str(demo.obs.hosts["pi"].binary), "--version"]
    expected = {key: h.env[key] for key in ("PATH", "HOME", "TERM", "TMPDIR")}
    assert probe == expected | {"LC_ALL": "C"}


def test_preset_retire_and_reinstall(demo):
    import json

    from sheba.shims import launch_preset
    from sheba.types import ShebaError

    demo.prepare(demo.lab.laptop)
    assert demo.run(source=demo.source)[1] == 0
    old_id = json.loads(demo.entry.read_bytes())["installation_id"]
    preview, _ = demo.run("remove", dry_run=True)
    assert preview["plan_digest"]
    assert demo.run("remove", accept_plan=preview["plan_digest"], json=True)[1] == 0
    assert demo.run("remove")[0]["status"] == "unchanged"
    assert not demo.launcher.exists()
    from sheba.shim_state import load_shim_manifest_readonly

    manifest = load_shim_manifest_readonly(demo.h.sheba_state_dir)
    assert not manifest or str(demo.launcher.parent) not in manifest.directories
    assert demo.run("remove", accept_plan=preview["plan_digest"])[1] == 4
    digest = demo.run(dry_run=True)[0]["plan_digest"]
    assert digest
    assert demo.run(accept_plan=digest, json=True)[1] == 0
    with pytest.raises(ShebaError):
        launch_preset("pi-lite", old_id, ["--help"], demo.h.env, demo.cwd)
    assert demo.run("remove")[1] == 0
    assert demo.run(accept_plan=digest)[1] == 4


@pytest.mark.parametrize(
    "event", ["intent", "publication", "manifest", "activation", "disable", "unlink", "cleanup"]
)
def test_preset_interruption(demo, event, monkeypatch):
    import json
    import os

    from sheba.types import ShebaError

    demo.prepare(demo.lab.laptop)
    removing = event in ("disable", "unlink", "cleanup")
    if removing:
        assert demo.run(source=demo.source)[1] == 0
    pid = os.fork()
    if pid == 0:
        try:
            from sheba.presets import store
            from sheba.presets.publication import Target

            transition = store.transition

            def interrupt(*args, **kw):
                item = transition(*args, **kw)
                stage = {"disabled": "disable", "active": "activation", "preparing": "intent"}[
                    item["activation"]
                ]
                if stage == event:
                    os._exit(93)
                return item

            monkeypatch.setattr(store, "transition", interrupt)
            merge = Target.merge

            def publish(self, *, remove=False):
                if event == "publication":
                    os._exit(93)
                merge(self, remove=remove)
                if event == ("cleanup" if remove else "manifest"):
                    os._exit(93)

            monkeypatch.setattr(Target, "merge", publish)
            unlink = Target.unlink

            def remove(self):
                unlink(self)
                if event == "unlink":
                    os._exit(93)

            monkeypatch.setattr(Target, "unlink", remove)
            if removing:
                demo.run("remove")
            else:
                demo.run(source=demo.source)
        finally:
            os._exit(2)
    assert os.waitpid(pid, 0)[1] == 93 << 8
    if event != "activation":
        with pytest.raises(ShebaError):
            demo.launch("--help")
    demo.cwd = str(demo.lab.worktrees.linked)
    result, code = demo.run("recover")
    if event == "intent":
        assert not demo.launcher.exists()
        assert json.loads(demo.entry.read_bytes())["activation"] != "active"
        assert demo.run("remove")[1] == 0
    else:
        assert code == 0, result
        assert demo.launcher.exists() != removing
        assert json.loads(demo.entry.read_bytes())["activation"] == (
            "disabled" if removing else "active"
        )
        assert demo.run("recover")[0]["status"] == "unchanged"


def test_preset_modified_launcher_survives_disablement(demo):
    from sheba.types import ShebaError

    demo.prepare(demo.lab.laptop)
    assert demo.run(source=demo.source)[1] == 0
    demo.launcher.write_text("hand edited")
    result, code = demo.run("remove")
    assert code == 4 and result["preset"]["activation"] == "disabled"
    assert demo.launcher.read_text() == "hand edited"
    with pytest.raises(ShebaError):
        demo.launch("--version")
    demo.launcher.unlink()
    assert demo.run("recover")[1] == 0


@pytest.mark.parametrize(
    "argument",
    [
        ("--version", "hello"),
        ("--help", "--no-session"),
        ("--mode", "rpc"),
        ("--mode=json",),
        ("-p", "query"),
        ("--print",),
        ("--approve",),
        ("--profile", "override"),
        ("--model", "other"),
        ("--extension", "npm:foo"),
        ("-e", "external.ts"),
        ("--tools", "write"),
        ("--session-dir", "somewhere"),
        ("--no-context-files",),
        ("--system-prompt", "other"),
        ("@reference",),
    ],
)
def test_preset_terminal_rejects_other_modes(demo, argument, monkeypatch):
    from sheba import shims
    from sheba.types import ShebaError

    demo.prepare(demo.lab.laptop)
    assert demo.run(source=demo.source)[1] == 0
    monkeypatch.setattr(shims.os, "isatty", lambda fd: True)
    monkeypatch.setattr(shims, "_exec_host", lambda *a: pytest.fail("handed off"))
    with pytest.raises(ShebaError):
        demo.launch(*argument)


def test_preset_public_preparation_with_private_coding_route(demo, monkeypatch):
    from sheba import safeio, shims
    from sheba.policy import grant_clone, revoke_clone
    from sheba.types import LockBusyError, ShebaError

    lab = demo.lab
    h = lab.workstation
    demo.prepare(h, "workstation", private=True)
    result, code = demo.run(source=demo.source)
    assert code == 0 and result["blockers"] and result["preset"]["launch"] == "blocked", result
    monkeypatch.setattr(shims.os, "isatty", lambda fd: True)
    calls = []

    def handoff(argv, env, cwd):
        with pytest.raises(LockBusyError):
            revoke_clone(demo.cwd, lab.alternate_state.env)
        calls.append((argv, cwd))

    monkeypatch.setattr(shims, "_exec_host", handoff)
    with pytest.raises(ShebaError):
        demo.launch("hello")
    grant_clone(demo.cwd, h.env)
    demo.launch("--cwd", str(lab.worktrees.linked), "hello")
    assert len(calls) == 1 and calls[0][1].path == str(lab.worktrees.linked)
    with safeio.machine_guard(lab.shared_machine.parent), pytest.raises(LockBusyError):
        demo.launch()
    revoke_clone(demo.cwd, lab.alternate_state.env)
    with pytest.raises(ShebaError):
        demo.launch()
    assert len(calls) == 1


@pytest.mark.parametrize("fd", [0, 1])
def test_preset_exact_probe_and_terminal_interlocks(demo, monkeypatch, fd):
    from sheba import safeio, shims
    from sheba.types import LockBusyError, ShebaError

    h = demo.lab.laptop
    demo.prepare(h)
    assert demo.run(source=demo.source)[1] == 0
    monkeypatch.setattr(shims.os, "isatty", lambda stream: stream != fd)
    calls = []

    def handoff(argv, env, cwd):
        with pytest.raises(LockBusyError), safeio.acquire_state_lock(h.sheba_state_dir):
            pass
        calls.append((argv, env, cwd))

    monkeypatch.setattr(shims, "_exec_host", handoff)
    with pytest.raises(ShebaError):
        demo.launch()
    (demo.lab.worktrees.main / "sheba.toml").write_text("malformed")
    for arg in shims._PROBES:
        demo.launch(arg)
        argv, env, cwd = calls[-1]
        assert len(argv) == 2 and argv[-1] == arg
        assert env == shims._probe_env(h.env)
    assert len(calls) == 4


def test_preset_policy_loss_and_changed_ownership(demo, monkeypatch):
    import json

    from sheba import shims
    from sheba.types import ShebaError

    h = demo.lab.laptop
    demo.prepare(h)
    report, code = demo.run(source=demo.source)
    assert code == 0
    policy = h.sheba_state_dir / "v1/presets/policy/pi/personal.json"
    saved = json.loads(policy.read_bytes())
    monkeypatch.setattr(shims.os, "isatty", lambda fd: True)
    monkeypatch.setattr(shims, "_exec_host", lambda *a: pytest.fail("handed off"))
    for change in (dict(requirement="mandatory"), dict(instance_id="wrong")):
        policy.write_text(json.dumps(saved | change))
        with pytest.raises(ShebaError):
            demo.launch()
        assert demo.run()[1] == 4
    policy.unlink()
    with pytest.raises(ShebaError):
        demo.launch()
    assert demo.run()[1] == 4
    assert not policy.exists()
    raw = demo.launcher.read_bytes()
    demo.launcher.rename(demo.launcher.with_suffix(".old"))
    demo.launcher.write_bytes(raw)
    demo.launcher.chmod(0o700)
    with pytest.raises(ShebaError):
        demo.launch("--help")
    assert demo.run("remove")[1] == 4
    assert demo.launcher.read_bytes() == raw


@pytest.mark.parametrize(
    "change", ["missing", "mandatory", "mismatch", "new-decision", "different-directory", "revoke"]
)
def test_recovery_requires_original_authority(demo, monkeypatch, change):
    import json
    from pathlib import Path

    from sheba.policy import grant_clone, revoke_clone
    from sheba.presets.publication import Target

    h = demo.lab.laptop
    demo.prepare(h, private=True)
    grant_clone(demo.cwd, h.env)

    class Interrupted(Exception):
        pass

    def stop(*args, **kwargs):
        raise Interrupted

    with monkeypatch.context() as patcher:
        patcher.setattr(Target, "merge", stop)
        with pytest.raises(Interrupted):
            demo.run(source=demo.source)
    original = Path(demo.cwd)
    demo.cwd = str(demo.lab.worktrees.linked)
    policy = h.sheba_state_dir / "v1/presets/policy/pi/personal.json"
    data = json.loads(policy.read_text())
    if change == "missing":
        policy.unlink()
    elif change == "different-directory":
        original.rename(original.with_name("old-checkout"))
        original.mkdir()
    elif change == "revoke":
        revoke_clone(original, h.env)
    else:
        data.update(
            {
                "mandatory": {"requirement": "mandatory"},
                "mismatch": {"instance_id": "other"},
                "new-decision": {"decision_id": "1" * 32},
            }[change]
        )
        policy.write_text(json.dumps(data))
    before = demo.lab.snapshot_files(policy, demo.entry, demo.launcher)
    result, code = demo.run("recover")
    assert code in (3, 4), result
    assert demo.lab.snapshot_files(*before) == before
    # A proved staged inode cannot silently replace a missing ownership row.
    assert demo.run("remove")[1] == 4
    assert demo.launcher.exists()
    demo.launcher.unlink()
    assert demo.run("recover")[1] == 0


def test_interrupted_preparation_merges_one_row(demo, monkeypatch):
    import json

    from sheba.presets.publication import Target
    from sheba.shims import export_shims

    h = demo.lab.laptop
    demo.prepare(h)

    class Interrupted(Exception):
        pass

    def stop(*args, **kwargs):
        raise Interrupted

    with monkeypatch.context() as patcher:
        patcher.setattr(Target, "merge", stop)
        with pytest.raises(Interrupted):
            demo.run(source=demo.source)
    path = h.sheba_state_dir / "v1/shims.json"
    sibling = h.root / "sibling"
    export_shims(demo.cwd, h.env, bin_dir=str(sibling))
    rows = json.loads(path.read_bytes())["directories"][str(sibling)]
    assert demo.run("recover")[1] == 0
    assert json.loads(path.read_bytes())["directories"][str(sibling)] == rows
    assert demo.run("remove")[1] == 0
    assert json.loads(path.read_bytes())["directories"][str(sibling)] == rows


def test_preset_protects_existing_name_and_path(demo):
    from sheba.shims import export_shims
    from sheba.types import ShebaError

    h = demo.lab.laptop
    demo.prepare(h)
    other = h.root / "another"
    other.mkdir()
    binary = other / "pi-lite"
    binary.write_text("existing")
    binary.chmod(0o700)
    h.env["PATH"] = str(other) + ":" + h.env["PATH"]
    result, code = demo.run(source=demo.source)
    assert code == 0
    assert "shadowed" in result["preset"]["path_precedence"]
    cfg = h.sheba_config_dir / "host.toml"
    with cfg.open("a") as f:
        f.write('\n[profiles.pi-lite]\nhost="pi"\nshim_name="pi-lite"\n')
    with pytest.raises(ShebaError):
        export_shims(demo.cwd, h.env, bin_dir=str(other), force=True, prune=True)
    assert binary.read_text() == "existing"
    assert demo.run("remove")[1] == 0


def test_preset_recovery_does_not_consume_native_state(demo, monkeypatch):
    from sheba import state
    from sheba.policy import grant_clone, revoke_clone
    from sheba.presets.publication import Target

    h = demo.lab.laptop
    demo.prepare(h)
    assert demo.run(source=demo.source)[1] == 0

    class Crash(Exception):
        pass

    def crash(*args, **kwargs):
        raise Crash

    with monkeypatch.context() as pause:
        pause.setattr(Target, "unlink", crash)
        with pytest.raises(Crash):
            demo.run("remove")
    before = demo.lab.snapshot_files(demo.entry, demo.launcher)
    state.recover_target(demo.cwd, h.env)
    grant_clone(demo.cwd, h.env)
    state.sync_target(demo.cwd, h.env, host="pi", yes=True)
    revoke_clone(demo.cwd, h.env)
    assert demo.lab.snapshot_files(*before) == before
    state_files = demo.lab.snapshot_files(
        h.sheba_state_dir / "v1/ledger.json",
        h.sheba_state_dir / "v1/projections.json",
        h.sheba_config_dir / "host.toml",
        h.root / "dedicated/settings.json",
    )
    assert demo.run("recover")[1] == 0
    assert demo.lab.snapshot_files(*state_files) == state_files


@pytest.mark.parametrize("name", ["pi-lite", "dsh-lite"])
def test_unadmitted_preview_is_not_approval(preset_lab, name):
    from types import SimpleNamespace

    from sheba.presets.service import run_preset

    h = preset_lab.laptop
    for mode in ("manual", "smart"):
        args = SimpleNamespace(
            command="preset",
            operation="apply",
            name=name,
            revision="2" if name == "pi-lite" else None,
            dry_run=True,
            json=True,
            approval=mode,
            review_model="observer" if mode == "smart" else None,
        )
        report, code = run_preset(
            args, str(h.root), h.env, lambda _: pytest.fail("unexpected prompt")
        )
        assert code == 0 and report["plan_digest"] is None and not report["can_apply"]
        blocker = (
            "preset_manifest_unqualified" if name == "pi-lite" else "dsh_stable_artifact_unverified"
        )
        assert report["blockers"] == [blocker]
        p = report["preset"]
        assert p["comparison"]["clean"]["added"] == []
        assert p["comparison"]["clean"]["native_discovery"] == "unknown"
        assert p["comparison"]["full"]["available"] is False
        assert not p["comparison"]["orchestrated"]["available"]
        if name == "pi-lite":
            assert p["candidates"][0]["host_version"] == "1.10.0"
            assert p["candidates"][0]["reason"] == "missing-release-evidence"
        assert p["reviewer"]["observed"] is None
        assert p["reviewer"]["status"] == "unverified"
        assert p["usage"]["coding"]["requests"] is None
        assert p["usage"]["review"]["requests"] is None
        args.dry_run = False
        report, code = run_preset(
            args, str(h.root), h.env, lambda _: pytest.fail("unexpected prompt")
        )
        assert code == 5 and report["blockers"] == [blocker]
        assert not h.sheba_state_dir.exists()


def test_production_pi_revision_one_rejects_smart_approval(preset_lab):
    from types import SimpleNamespace

    from sheba.presets.service import run_preset

    h = preset_lab.laptop
    args = SimpleNamespace(
        command="preset",
        operation="apply",
        name="pi-lite",
        revision="1",
        dry_run=False,
        json=True,
        approval="smart",
        review_model="observer",
    )
    report, code = run_preset(args, str(h.root), h.env, lambda _: pytest.fail("unexpected prompt"))
    assert code == 4 and report["blockers"] == ["preset_approval_unqualified"]
    assert not h.sheba_state_dir.exists()


def test_scoped_withdrawal_survives_lost_policy_and_grant(demo):
    from sheba import safeio
    from sheba.policy import grant_clone, revoke_clone
    from sheba.presets import consent, store

    h = demo.lab.laptop
    demo.prepare(h)
    grant_clone(demo.cwd, h.env)
    assert demo.run(source=demo.source)[1] == 0
    current = store.load_entry(h.sheba_state_dir, "pi-lite")
    here = consent.worktree_hints(demo.cwd)[0]
    there = consent.worktree_hints(str(demo.lab.worktrees.linked))[0]
    assert here != there
    selections = {here: store.new_id(), there: store.new_id()}
    store.transition(h.sheba_state_dir, current, selections=selections)
    revoke_clone(demo.cwd, h.env)
    (h.sheba_state_dir / "v1/presets/policy/pi/personal.json").unlink()
    with safeio.machine_guard(h.sheba_config_dir):
        report, code = demo.run(approval="manual", dry_run=True)
        assert code == 0 and report["plan_digest"]
        result, code = demo.run(approval="manual", json=True, accept_plan=report["plan_digest"])
        assert code == 0 and result["preset"]["launch"] == "blocked"
    after = store.load_entry(h.sheba_state_dir, "pi-lite")
    assert after["selections"] == {there: selections[there]}
    assert after["binding"] == current["binding"]
    assert after["change_id"] != current["change_id"]


def test_smart_requires_qualified_pair_and_explicit_review_model(demo):
    demo.prepare(demo.lab.laptop)
    assert demo.run(source=demo.source)[1] == 0
    before = demo.lab.snapshot_files(demo.entry, demo.launcher)
    for args in ({"approval": "smart"}, {"approval": "smart", "review_model": "laptop"}):
        report, code = demo.run(dry_run=True, **args)
        assert code == 0 and not report["can_apply"]
        assert report["plan_digest"] is None and report["blockers"]
        assert demo.run(**args)[1] in (3, 4, 5)
    assert demo.lab.snapshot_files(*before) == before


@pytest.fixture
def smart_demo(demo, monkeypatch):
    import json
    from copy import deepcopy
    from pathlib import Path

    from sheba.hosts.pi import PiAdapter
    from sheba.policy import grant_clone
    from sheba.presets import inventory
    from test_preset_inventory import _add_package

    h = demo.lab.laptop
    demo.prepare(h)
    grant_clone(demo.cwd, h.env)
    demo.config = h.sheba_config_dir / "host.toml"
    with demo.config.open("a") as f:
        f.write("""
[providers.review]
protocol="openai-compatible"
auth_kind="none"
base_url="https://review.invalid/v1"
visibility="granted-projects"
[models.observer]
provider="review"
remote_id="synthetic-model"
visibility="granted-projects"
""")
    data = json.loads(demo.catalog_bytes)
    recipe = data["recipes"][0]
    recipe["revision"] = "2"
    recipe["allowed_modes"].append("smart")
    recipe["required_roles"]["smart"] = ["classifier", "permissions", "display"]
    recipe["compatible_manifests"].append("smart-linux")
    data["qualifications"][0]["revision"] = "2"
    m = deepcopy(data["manifests"][0])
    m.update(
        id="smart-linux",
        allowed_modes=["smart"],
        review=dict(
            allowed_actions=["edit"],
            fields=["paths"],
            deadline=15,
            per_turn_limit=3,
            fallback="ask",
        ),
    )
    package = _add_package(m, "", "classifier")
    m["entry_points"].insert(
        0, dict(role="classifier", package=package, path=package + "/index.ts")
    )
    data["manifests"].append(m)
    data["qualifications"].append(
        dict(
            name="pi-lite",
            revision="2",
            mode="smart",
            manifest=m["id"],
            evidence_ids=["synthetic-review"],
        )
    )
    data["candidates"] = []
    demo.release = data

    def load(name):
        return inventory.Catalog.parse(json.dumps(data).encode())

    monkeypatch.setattr(inventory, "load_catalog", load)
    monkeypatch.setattr(
        PiAdapter,
        "verified_review_scope",
        lambda self, scope: scope["model"] == "observer" and scope["provider"] == "review",
        raising=False,
    )
    report, code = demo.run(source=demo.source, revision="2")
    assert code == 0, report
    classifier = Path(demo.source) / package
    classifier.mkdir()
    (classifier / "index.ts").write_bytes(b"synthetic extension")
    (classifier / "LICENSE").write_bytes(b"synthetic license")
    (classifier / "package.json").write_bytes(b"{}")
    demo.smart_args = dict(approval="smart", review_model="observer", source=demo.source)
    return demo


def test_smart_enrollment_is_explicit_and_reversible(smart_demo, monkeypatch):
    from sheba import shims
    from sheba.policy import grant_clone, revoke_clone
    from sheba.presets import store
    from sheba.types import ShebaError

    demo = smart_demo
    h = demo.h
    args = demo.smart_args
    assert demo.run(**args, json=True)[1] == 4
    preview, code = demo.run(**args, dry_run=True)
    assert code == 0 and not preview["can_apply"] and not preview["plan_digest"]
    assert preview["preset"]["reviewer"]["requested"] == "observer"
    assert preview["preset"]["consent"]["categories"] == ["paths"]
    assert "review.invalid" not in str(preview)
    assert demo.run(**args, answer=False)[1] == 4
    result, code = demo.run(**args)
    assert code == 0 and result["status"] == "applied", result
    first = store.load_entry(h.sheba_state_dir, "pi-lite")
    assert len(first["selections"]) == 1
    assert demo.run()[0]["status"] == "unchanged"
    calls = []
    monkeypatch.setattr(shims.os, "isatty", lambda fd: True)
    monkeypatch.setattr(shims, "_exec_host", lambda argv, env, cwd: calls.append(argv))
    demo.launch("hello")
    demo.launch("--cwd", str(demo.lab.worktrees.linked), "hello")
    assert [args.count("-e") for args in calls] == [3, 2]
    assert "classifier" in calls[0][2]
    assert "classifier" not in str(calls[1])
    revoke_clone(demo.cwd, h.env)
    grant_clone(demo.cwd, h.env)
    with pytest.raises(ShebaError):
        demo.launch("hello")
    assert demo.run(approval="manual")[1] == 0
    demo.launch("hello")
    assert calls[-1].count("-e") == 2
    assert not store.load_entry(h.sheba_state_dir, "pi-lite")["selections"]


def test_smart_must_match_manual_baseline_and_actual_route(smart_demo):
    demo = smart_demo
    assert demo.run(**(demo.smart_args | {"review_model": "laptop"}))[1] == 4
    demo.release["qualifications"].pop(0)
    assert demo.run(**demo.smart_args)[1] in (4, 5)


def test_smart_reconsent_after_route_change_and_uncommitted_consent(smart_demo, monkeypatch):
    from sheba import shims
    from sheba.presets import store

    demo = smart_demo
    calls = []
    original = demo.entry.read_bytes()

    def decline_changes(message):
        calls.append(message)
        return len(calls) == 1

    result, code = demo.run(**demo.smart_args, answer=decline_changes)
    assert code == 4 and len(calls) == 2
    assert all(
        x in calls[0]
        for x in (
            "review/observer",
            "paths",
            "edit",
            "Extra model charges",
            "until withdrawn",
            "per turn",
            "Fallback ask",
        )
    )
    assert "review.invalid" not in str(calls)
    assert demo.entry.read_bytes() == original
    assert not store.load_entry(demo.h.sheba_state_dir, "pi-lite")["selections"]
    assert demo.run(**demo.smart_args)[1] == 0
    demo.config.write_text(demo.config.read_text().replace("review.invalid", "moved.invalid"))
    monkeypatch.setattr(shims.os, "isatty", lambda _: True)
    monkeypatch.setattr(shims, "_exec_host", lambda *_: pytest.fail("stale reviewer launched"))
    with pytest.raises(ShebaError):
        demo.launch("test")
    result, code = demo.run(**demo.smart_args, dry_run=True)
    assert code == 0 and result["preset"]["consent"]["state"] == "stale"
    assert "moved.invalid" not in str(result)
    assert not result["can_apply"] and not result["plan_digest"]
    assert demo.run(**demo.smart_args, json=True)[1] == 4
    assert demo.run(**demo.smart_args)[1] == 0
    assert demo.run()[0]["status"] == "unchanged"


def test_smart_withdraw_only_here_and_change_instance_policy(smart_demo):
    from sheba.presets import store

    demo = smart_demo
    assert demo.run(**demo.smart_args)[1] == 0
    main = demo.cwd
    demo.cwd = str(demo.lab.worktrees.linked)
    assert demo.run(**demo.smart_args)[1] == 0
    assert len(store.load_entry(demo.h.sheba_state_dir, "pi-lite")["selections"]) == 2
    assert demo.run(approval="manual")[1] == 0
    assert demo.run()[0]["preset"]["approval"] == "manual"
    demo.cwd = main
    assert demo.run()[0]["preset"]["consent"]["state"] == "valid"
    assert len(store.load_entry(demo.h.sheba_state_dir, "pi-lite")["selections"]) == 1


def test_export_prune_cannot_reclaim_preset_after_data_root_change(demo):
    from sheba.shims import export_shims

    h = demo.lab.laptop
    demo.prepare(h)
    assert demo.run(source=demo.source)[1] == 0
    before = demo.lab.snapshot_files(demo.entry, demo.launcher, h.sheba_state_dir / "v1/shims.json")
    moved = h.env | {"XDG_DATA_HOME": str(h.root / "different-data")}
    with pytest.raises(ShebaError, match="preset"):
        export_shims(demo.cwd, moved, bin_dir=str(demo.launcher.parent), force=True, prune=True)
    assert demo.lab.snapshot_files(*before) == before


def test_nested_git_root_cannot_withdraw_parent_selection(smart_demo):
    from pathlib import Path

    from conftest import init_git_repo

    demo = smart_demo
    assert demo.run(**demo.smart_args)[1] == 0
    parent = demo.cwd
    nested = Path(parent) / "nested"
    nested.mkdir()
    init_git_repo(nested, env=demo.h.env)
    demo.cwd = str(nested)
    before = demo.entry.read_bytes()
    result, code = demo.run(approval="manual")
    assert code == 0 and not result["changes"] and result["preset"]["approval"] == "manual"
    assert demo.entry.read_bytes() == before
    demo.cwd = parent
    assert demo.run()[0]["preset"]["consent"]["state"] == "valid"


def test_preset_runtime_uses_remote_model_and_keeps_reviewer_unknown(demo):
    from types import SimpleNamespace

    from sheba.cli import _preset_diagnostics

    demo.prepare(demo.lab.laptop)
    assert demo.run(source=demo.source)[1] == 0
    report, code = demo.run(command="check", preset="pi-lite")
    assert code == 0, report
    evidence = dict(
        host="pi", entry="pi-lite", session_id="fixture", cwd=demo.cwd, provider="openai"
    )
    for observed, status in (("laptop-model", "passed"), ("laptop", "failed")):
        result = _preset_diagnostics(
            SimpleNamespace(preset="pi-lite", entry=None),
            report,
            demo.cwd,
            dict(evidence, model=observed),
        )
        assert result["runtime_observed"]["status"] == status
        assert result["preset"]["reviewer"]["observed"] is None


def test_retirement_and_withdrawal_survive_broken_ownership(smart_demo):
    from sheba.presets import store

    demo = smart_demo
    assert demo.run(**demo.smart_args)[1] == 0
    path = demo.h.sheba_state_dir / "v1/shims.json"
    original = path.read_bytes()
    path.write_bytes(b"invalid")
    assert demo.run(approval="manual")[1] == 0
    assert not store.load_entry(demo.h.sheba_state_dir, "pi-lite")["selections"]
    result, code = demo.run("remove")
    assert code == 4 and result["preset"]["activation"] == "disabled"
    assert path.read_bytes() == b"invalid" and demo.launcher.exists()
    path.write_bytes(original)
    with pytest.raises(ShebaError):
        demo.launch("--help")
    assert demo.run("recover")[1] == 0
    assert not demo.launcher.exists()


def test_public_recovery_preserves_private_coding_blocker(demo, monkeypatch):
    from sheba.presets.publication import Target

    demo.prepare(demo.lab.laptop, private=True)

    def stop(self):
        raise InterruptedError

    with monkeypatch.context() as patch:
        patch.setattr(Target, "merge", stop)
        with pytest.raises(InterruptedError):
            demo.run(source=demo.source)
    report, code = demo.run("recover")
    assert code == 0 and report["status"] == "recovered"
    assert report["preset"]["activation"] == "active"
    assert report["blockers"] and report["preset"]["launch"] == "blocked"


def test_preset_concurrent_worktree_launch_and_withdrawal(smart_demo, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from sheba import shims
    from sheba.types import LockBusyError

    demo = smart_demo
    entered, finish = Event(), Event()
    calls = []

    def stop_at_exec(args, env, cwd):
        calls.append((cwd.path, args.count("-e")))
        if len(calls) == 1:
            entered.set()
            assert finish.wait(15)

    monkeypatch.setattr(shims.os, "isatty", lambda _: True)
    monkeypatch.setattr(shims, "_exec_host", stop_at_exec)
    linked = str(demo.lab.worktrees.linked)
    with demo.lab.request_sinks() as sinks, ThreadPoolExecutor(max_workers=1) as worker:
        assert demo.run(**demo.smart_args)[1] == 0
        launch = worker.submit(demo.launch, "work")
        try:
            assert entered.wait(15)
            with pytest.raises(LockBusyError):
                demo.launch("--cwd", linked, "other")
            report, code = demo.run(approval="manual")
            assert code == 4 and report["status"] == "blocked"
        finally:
            finish.set()
            launch.result(timeout=10)
        demo.launch("--cwd", linked, "other")
        assert demo.run(approval="manual")[1] == 0
        demo.launch("work")
        assert calls == [(demo.cwd, 3), (linked, 2), (demo.cwd, 2)]
        assert not sinks.review.requests and not sinks.coding.requests


def test_smart_import_keeps_original_consent(smart_demo):
    demo = smart_demo
    assert demo.run(**demo.smart_args)[1] == 0
    before = demo.entry.read_bytes()
    objects = demo.launcher.parent.parent / "presets" / "objects"
    (cached,) = (
        folder for folder in objects.iterdir() if (folder / "node_modules" / "classifier").exists()
    )
    cached.rename(demo.h.root / "detached-cache")
    plan, code = demo.run(**demo.smart_args, dry_run=True)
    assert code == 0 and plan["plan_digest"]
    result, code = demo.run(**demo.smart_args, accept_plan=plan["plan_digest"], json=True)
    assert code == 0 and cached.is_dir(), result
    assert demo.entry.read_bytes() == before


def test_smart_removal_lists_all_worktrees(smart_demo):
    demo = smart_demo
    assert demo.run(**demo.smart_args)[1] == 0
    demo.cwd = str(demo.lab.worktrees.linked)
    assert demo.run(**demo.smart_args)[1] == 0
    preview, code = demo.run("remove", dry_run=True)
    affected = preview["preset"]["affected_worktrees"]
    assert code == 0 and len(set(affected)) == 2
    prompts = []
    assert demo.run("remove", answer=lambda text: prompts.append(text) or False)[1] == 4
    assert all(hint in prompts[0] for hint in affected)
    assert "withdraw" in prompts[0].lower()


def test_smart_diagnostics_identify_invalidated_grant(smart_demo):
    from sheba.policy import grant_clone, revoke_clone

    demo = smart_demo
    assert demo.run(**demo.smart_args)[1] == 0

    def check():
        return demo.run(command="check", preset="pi-lite")[0]

    hint = check()["preset"]["consent"]["worktree"]
    revoke_clone(demo.cwd, demo.h.env)
    for renewed in (False, True):
        if renewed:
            grant_clone(demo.cwd, demo.h.env)
        result = check()
        assert result["preset"]["consent"]["state"] == "stale"
        assert result["preset"]["consent"]["worktree"] == hint
        assert "--approval manual" in result["next_action"]
