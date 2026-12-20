"""Standalone release checks with synthetic archives and an opt-in native rehearsal."""

import hashlib
import io
import json
import os
import shlex
import subprocess
import sys
import tarfile
from dataclasses import asdict, replace
from pathlib import Path

import pytest

from sheba import safeio, shims
from sheba.presets import inventory, planning
from sheba.presets.publication import Target
from sheba.types import HostUnavailableError, InvalidInputError, ShebaError
from test_preset_inventory import _dir, _file, _tree
from test_presets import demo as demo

BINARY = b"\x7fELF synthetic binary"
PACKAGE = b'{"name":"@earendil-works/pi-coding-agent","version":"1.10.0"}'
HELPER = b"\x7fELF synthetic platform helper"


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _distribution():
    return _tree(
        [
            _file("pi", BINARY) | {"executable": True},
            _file("package.json", PACKAGE),
            _dir("native"),
            _file("native/clipboard.node", HELPER),
            _file("native/.gitignore", b"build"),
        ]
    ) | {"archive_digest": _sha(b"official archive")}


def _host(root):
    (root / "native").mkdir(parents=True)
    (root / "pi").write_bytes(BINARY)
    (root / "pi").chmod(0o755)
    (root / "package.json").write_bytes(PACKAGE)
    (root / "native/clipboard.node").write_bytes(HELPER)
    (root / "native/.gitignore").write_bytes(b"build")
    return root


def _release(demo, monkeypatch):
    h = demo.lab.laptop
    demo.prepare(h)
    root = _host(h.root / "standalone")
    machine = (h.sheba_config_dir / "host.toml").read_text()
    h.write_host_toml(machine.replace("[hosts.pi]", f'[hosts.pi]\npreset_binary="{root / "pi"}"'))
    data = json.loads(demo.catalog_bytes)
    m = data["manifests"][0]
    m.update(artifact_digest=_sha(BINARY), distribution=_distribution())
    m["runtime"] = dict(name="bun", version="1.4.4", digest=_sha(BINARY))
    m["loader"]["digest"] = _sha(BINARY)
    catalog = inventory.Catalog.parse(json.dumps(data).encode())
    monkeypatch.setattr(inventory, "load_catalog", lambda name: catalog)
    monkeypatch.setattr(os, "supports_fd", os.supports_fd | {os.execve})
    return root, catalog.manifests[0].target


def test_host_proof_and_component_limits_are_independent(demo, monkeypatch):
    root, target = _release(demo, monkeypatch)
    binary = str(root / "pi")
    observed = planning.host_identity(binary, target)
    assert observed["distribution"]["tree_digest"] == target.distribution.tree_digest
    assert planning.host_identity(binary, replace(target, distribution=None)) is None
    assert planning.host_identity(binary, replace(target, architecture="other")) is None
    with pytest.raises(HostUnavailableError):
        planning.host_identity(binary, replace(target, host_version="1.10.1"))
    for member in (_file("clipboard.node", HELPER), _file("pi", BINARY) | {"byte_count": 5000000}):
        with pytest.raises(InvalidInputError):
            inventory.ComponentObject.parse(json.dumps(_tree([member])).encode())
    bad = _distribution()
    bad["members"][0]["digest"] = _sha(b"replacement")
    with pytest.raises(InvalidInputError):
        inventory.HostDistribution.parse(
            _tree(bad["members"]) | {"archive_digest": bad["archive_digest"]}, _sha(BINARY)
        )


def test_same_executable_can_ship_with_distinct_sidecars(demo, monkeypatch):
    root, target = _release(demo, monkeypatch)
    binary = str(root / "pi")
    members = _distribution()["members"]
    members[-1] = _file("native/.gitignore", b"another version")
    other = inventory.HostDistribution.parse(
        _tree(members) | {"archive_digest": _sha(b"another archive")}, _sha(BINARY)
    )
    current = inventory.load_catalog("pi-lite").manifests[0]
    previous = replace(current, target=replace(target, distribution=other))
    choices = [(previous, ("old",)), (current, ("current",))]
    for order in (choices, choices[::-1]):
        assert planning.artifact(binary, order)[:2] == (current, ("current",))
    with pytest.raises(HostUnavailableError, match="distribution"):
        planning.artifact(binary, choices[:1])


def test_catalog_rejects_distinct_archives_with_indistinguishable_trees(demo, monkeypatch):
    _release(demo, monkeypatch)
    data = json.loads(demo.catalog_bytes)
    first = data["manifests"][0]
    first.update(artifact_digest=_sha(BINARY), distribution=_distribution())
    first["runtime"]["digest"] = first["loader"]["digest"] = _sha(BINARY)
    second = first | {"id": "repacked", "distribution": _distribution()}
    second["distribution"]["archive_digest"] = _sha(b"repacked")
    data["manifests"].append(second)
    data["recipes"][0]["compatible_manifests"].append("repacked")
    data["qualifications"].append(
        data["qualifications"][0] | {"manifest": "repacked", "evidence_ids": ["repacked"]}
    )
    with pytest.raises(InvalidInputError, match="ambiguous release qualification"):
        inventory.Catalog.parse(json.dumps(data).encode())


def test_standalone_without_descriptor_exec_is_blocked_before_activation(demo, monkeypatch):
    _release(demo, monkeypatch)
    monkeypatch.setattr(os, "supports_fd", os.supports_fd - {os.execve})
    report, code = demo.run(source=demo.source, dry_run=True)
    assert code == 0 and report["blockers"] == ["preset_manifest_unqualified"]
    assert not report["can_apply"] and not demo.entry.exists()


@pytest.mark.parametrize("path", ["pi", "native/clipboard.node"])
def test_change_after_hash_before_exec_is_refused(demo, monkeypatch, path):
    root, _ = _release(demo, monkeypatch)
    assert demo.run(source=demo.source)[1] == 0
    monkeypatch.setattr(os, "isatty", lambda _: True)
    monkeypatch.setattr(shims, "_exec_host", lambda *a, **kw: pytest.fail("unexpected exec"))
    verify, calls = inventory.verify_object, 0

    def change_during_plugin_check(*args, **kwargs):
        nonlocal calls
        verify(*args, **kwargs)
        calls += 1
        if calls == 2:
            file = root / path
            file.write_bytes(b"x" * file.stat().st_size)
            os.utime(file, ns=(1, 1))

    monkeypatch.setattr(inventory, "verify_object", change_during_plugin_check)
    with pytest.raises(HostUnavailableError, match="distribution"):
        demo.launch("fixture prompt")
    assert calls == 2


@pytest.mark.parametrize(
    "change",
    ["replace", "remove", "extra", "symlink", "hardlink", "mode", "unsafe_dir", "linked_dir"],
)
def test_recheck_every_host_file_before_probe_and_handoff(demo, monkeypatch, change):
    root, target = _release(demo, monkeypatch)
    preview = demo.run(source=demo.source, dry_run=True)[0]
    assert preview["preset"]["host_tree"] == target.distribution.tree_digest
    assert demo.run(source=demo.source)[1] == 0
    monkeypatch.setattr(os, "isatty", lambda _: True)
    called = []

    def handoff(argv, env, cwd, *, binary_fd):
        assert os.path.samestat(os.fstat(binary_fd), (root / "pi").stat())
        assert not os.get_inheritable(binary_fd)
        called.append(binary_fd)

    monkeypatch.setattr(shims, "_exec_host", handoff)
    demo.launch("--version")
    demo.launch("fixture prompt")
    assert len(called) == 2
    for fd in called:
        with pytest.raises(OSError):
            os.fstat(fd)
    sidecar = root / "native/clipboard.node"
    other = root.parent / "outside"
    if change == "replace":
        sidecar.write_bytes(b"x" * len(HELPER))
    elif change == "remove":
        (root / "package.json").unlink()
    elif change == "extra":
        (root / "unexpected.js").write_bytes(b"extra")
    elif change in ("hardlink", "symlink"):
        sidecar.rename(other)
        if change == "hardlink":
            sidecar.hardlink_to(other)
        else:
            sidecar.symlink_to(other)
    elif change == "mode":
        sidecar.chmod(0o755)
    elif change == "unsafe_dir":
        sidecar.parent.chmod(0o777)
    else:
        sidecar.parent.rename(other)
        sidecar.parent.symlink_to(other)
    for args in (["--version"], ["--help"], ["new prompt"]):
        with pytest.raises(HostUnavailableError, match="distribution"):
            demo.launch(*args)
    assert len(called) == 2
    report = demo.run(dry_run=True)[0]
    assert report["plan_digest"] is None and "preset_host_mismatch" in report["blockers"]
    assert demo.run("remove")[1] == 0


def test_distribution_recovery_rechecks_tree_and_does_not_open_unknown_files(demo, monkeypatch):
    root, _ = _release(demo, monkeypatch)

    class Stop(Exception):
        pass

    def stop(*args, **kwargs):
        raise Stop

    with monkeypatch.context() as interrupted:
        interrupted.setattr(Target, "merge", stop)
        with pytest.raises(Stop):
            demo.run(source=demo.source)
    unknown = root / "unexpected.txt"
    unknown.write_bytes(b"not a release member")
    safe_read = safeio.safe_read_bytes_at

    def guarded(fd, name, **kw):
        assert name != unknown.name
        return safe_read(fd, name, **kw)

    monkeypatch.setattr(safeio, "safe_read_bytes_at", guarded)
    report = demo.run("recover", dry_run=True)[0]
    assert report["plan_digest"] is None and "preset_host_mismatch" in report["blockers"]
    assert json.loads(demo.entry.read_bytes())["activation"] == "preparing"
    unknown.unlink()
    assert demo.run("recover")[1] == 0


def _archive(path, files, dirs=()):
    with tarfile.open(path, "w:gz") as bundle:
        for name in dirs:
            item = tarfile.TarInfo(name)
            item.type = tarfile.DIRTYPE
            bundle.addfile(item)
        for name, payload in files.items():
            item = tarfile.TarInfo(name)
            item.mode = 0o755 if name == "pi/pi" else 0o644
            item.size = len(payload)
            bundle.addfile(item, io.BytesIO(payload))
    return _sha(path.read_bytes())


@pytest.fixture
def kit(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import prepare_pi_offline as tool

    archives = tmp_path / "archives"
    archives.mkdir()
    host = _host(tmp_path / "host")
    host_digest = _archive(
        archives / "pi-linux-x64.tar.gz",
        {
            "pi/pi": BINARY,
            "pi/package.json": PACKAGE,
            "pi/native/clipboard.node": HELPER,
            "pi/native/.gitignore": b"build",
        },
        ["pi", "pi/native"],
    )
    files = {
        "package/package.json": b'{"name":"example","version":"1.0.0"}',
        "package/LICENSE": b"synthetic license",
        "package/index.ts": b"example",
    }
    digest = _archive(archives / "example-1.0.0.tgz", files)
    members = [_dir("node_modules"), _dir("node_modules/example")]
    members.extend(
        _file("node_modules/example/" + k.removeprefix("package/"), v) for k, v in files.items()
    )
    monkeypatch.setattr(tool, "ARCHIVE", host_digest)
    monkeypatch.setattr(tool, "EXECUTABLE", _sha(BINARY))
    monkeypatch.setattr(tool, "PACKAGES", {"example": ("1.0.0", digest)})
    monkeypatch.setattr(tool, "OBJECT", _tree(members)["tree_digest"])
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(os, "uname", lambda: type("Machine", (), {"machine": "x86_64"}))
    return tool, archives, host, tmp_path / "objects"


def test_restore_from_pinned_archives_only(kit):
    tool, archives, host, objects = kit
    preview = tool.prepare(archives, host, None)
    assert not preview["qualified"] and not preview["restored"] and not objects.exists()
    result = tool.prepare(archives, host, objects)
    assert result == preview | {"restored": True}
    path = objects / "node_modules/example/LICENSE"
    assert path.read_bytes() == b"synthetic license"
    assert path.stat().st_mode & 0o777 == 0o400
    before = {p: p.stat().st_mtime_ns for p in objects.rglob("*")}
    assert result == tool.prepare(archives, host, objects)
    assert before == {p: p.stat().st_mtime_ns for p in objects.rglob("*")}
    with safeio.open_pinned_directory(archives) as (_, fd):
        tree, _ = tool.component(fd)
    cached = host.parent / "cache" / tool.OBJECT
    inventory.import_object(tree, objects, cached)
    inventory.verify_object(tree, cached, private=True)
    path.chmod(0o600)
    path.write_bytes(b"custom")
    with pytest.raises(ShebaError):
        tool.prepare(archives, host, objects)
    assert path.read_bytes() == b"custom"


@pytest.mark.parametrize("name", ["pi-linux-x64.tar.gz", "example-1.0.0.tgz"])
def test_reject_archive_drift_before_parsing_or_writing(kit, name):
    tool, archives, host, objects = kit
    (archives / name).write_bytes(b"not a tar archive")
    with pytest.raises(InvalidInputError) as error:
        tool.prepare(archives, host, objects)
    assert error.value.code == "archive_mismatch"
    assert not objects.exists()


def test_offline_output_cannot_overlap_inputs_or_use_a_digest_as_a_source_path(kit):
    tool, archives, host, output = kit
    for path in (host / "source", archives / "source", output / tool.OBJECT):
        with pytest.raises(InvalidInputError) as error:
            tool.prepare(archives, host, path)
        assert error.value.code == "preset_overlap"
        assert not path.exists()


@pytest.mark.parametrize("data", [b"different payload", b"\x7fELF"])
def test_archive_publish_does_not_weaken_component_rules(tmp_path, data):
    dest = tmp_path / "objects"
    raw = _tree([_file("plugin", data if data.startswith(b"\x7f") else b"expected")])
    tree = inventory.ComponentObject.parse(json.dumps(raw).encode())
    with pytest.raises(ShebaError):
        inventory.publish_source(tree, {"plugin": data}, dest)
    assert not dest.exists()


def _standalone_fixture_catalog(tool, archives, demo, display):
    """Rehearse the manifest schema with the exact archive bytes and synthetic rules."""
    with safeio.open_pinned_directory(archives) as (_, fd):
        target = tool.host_target(fd)
        tree, contents = tool.component(fd)
    data = json.loads(demo.catalog_bytes)
    data["recipes"][0]["ui_policy"]["display"] = asdict(display)
    manifest = data["manifests"][0]
    manifest.update(asdict(target))
    manifest["distribution"]["schema_version"] = 1
    manifest["object"] = dict(schema_version=1, **asdict(tree))
    deps, notices = [], []
    for name, (version, _) in tool.PACKAGES.items():
        root = f"node_modules/{name}"
        meta = json.loads(contents[f"{root}/package.json"])
        notice = next(p for p in (f"{root}/LICENSE", f"{root}/LICENSE.md") if p in contents)
        deps.append(
            dict(
                path=root,
                name=name,
                version=version,
                license=meta["license"],
                notices=[notice],
                dependencies=[f"node_modules/{n}" for n in meta.get("dependencies", {})],
            )
        )
        notices.append(notice)
    package = "node_modules/@gotgenes/pi-permission-system"
    manifest.update(
        dependency_tree=deps,
        notices=notices,
        peers=[
            dict(name=f"@earendil-works/pi-{n}", version=target.host_version)
            for n in ("coding-agent", "tui")
        ],
        entry_points=[dict(role="permissions", package=package, path=f"{package}/src/index.ts")],
    )
    raw = json.dumps(data).encode()
    inventory.Catalog.parse(raw)
    return raw


@pytest.mark.skipif(
    not os.environ.get("SHEBA_TEST_PI_PRESET_ARCHIVES"),
    reason="BLOCKED/unverified: supply the pinned standalone and nine public archives",
)
def test_offline_standalone_launcher_rehearsal(demo, monkeypatch):
    """Opt-in Linux test. Only the disposable test console can see the fixture catalog."""
    from sheba.presets import store
    from test_host_evidence import (
        _EvidenceUnavailable,
        _offline_prefix,
        _preset_pi_artifact,
        _preset_terminal,
        _trace_prefix,
    )

    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import prepare_pi_offline as tool

    h = demo.lab.laptop
    archives = Path(os.environ["SHEBA_TEST_PI_PRESET_ARCHIVES"])
    try:
        binary, pin = _preset_pi_artifact("BIN", executable=True)
        offline = _offline_prefix(h.env, h.root)
        trace = h.root / "terminal.trace"
        tracer = _trace_prefix(trace, offline, h.env, h.root)
    except _EvidenceUnavailable as exc:
        pytest.skip(f"BLOCKED/unverified: {exc}")
    assert binary.name == "pi" and pin == tool.EXECUTABLE
    source = h.root / "offline" / "source"
    assert not tool.prepare(archives, binary.parent, source)["qualified"]
    display = inventory.load_catalog("pi-lite").recipe("pi-lite", "1").ui_policy.display
    demo.prepare(h)
    config = h.sheba_config_dir / "host.toml"
    selection = f"[hosts.pi]\npreset_binary={json.dumps(str(binary))}"
    h.write_host_toml(
        config.read_text().replace("[hosts.pi]", selection).replace("laptop-model", "gpt-5.2")
    )
    store.operator_policy(
        h.sheba_state_dir,
        "personal",
        store.directory(h.root / "dedicated"),
        create_id=store.new_id(),
    )
    fixture = h.root / "test-catalog.json"
    fixture.write_bytes(_standalone_fixture_catalog(tool, archives, demo, display))
    console = h.root / "sheba"
    bootstrap = f"""import sys
from pathlib import Path
from sheba.cli import main
from sheba.presets import inventory
sys.argv[0] = {str(console)!r}
inventory.load_catalog = lambda name: inventory.Catalog.parse(Path({str(fixture)!r}).read_bytes())
sys.exit(main())
"""
    console.write_text(
        f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -IB -c {shlex.quote(bootstrap)} "$@"\n'
    )
    console.chmod(0o700)
    env = h.env | {"TERM": "xterm-256color", "PATH": h.env["PATH"] + ":" + os.defpath}

    def run(*argv, child_env=env):
        return subprocess.run(
            [*offline, *argv],
            env=child_env,
            cwd=demo.cwd,
            timeout=30,
            input=b"",
            capture_output=True,
            check=False,
        )

    def operation(*args):
        result = run(console, "preset", *args, "--json")
        assert result.returncode == 0, (result.stdout, result.stderr)
        return json.loads(result.stdout)

    apply = ("apply", "pi-lite", "--source", source)
    (Path(demo.cwd) / "AGENTS.md").write_text("Synthetic project context")
    digest = operation(*apply, "--dry-run")["plan_digest"]
    assert digest
    result = operation(*apply, "--accept-plan", digest)
    assert not result["blockers"] and result["status"] == "applied"
    assert operation(*apply)["status"] == "unchanged"
    for flag in sorted(shims._PROBES):
        direct = run(binary, flag, child_env=shims._probe_env(env))
        managed = run(demo.launcher, flag)
        assert direct.stdout or direct.stderr
        assert (direct.returncode, direct.stdout, direct.stderr) == (
            managed.returncode,
            managed.stdout,
            managed.stderr,
        )
    # Include Bun worker threads and helper processes in the connection check.
    launch = [*tracer, "-f", *offline, demo.launcher, "--no-session"]
    # Reuse the same dedicated instance, including any native first-run settings.
    for _ in range(2):
        with _preset_terminal(launch, env, demo.cwd) as terminal:
            terminal.expect(b"Prompts unverified", b"AGENTS.md")
        events = trace.read_text(errors="replace").splitlines()
        launched = [line for line in events if "execveat(" in line and str(binary) in line]
        assert len(launched) == 1 and launched[0].count('"-e"') == 2
        assert launched[0].index("pi-permission-system/src/index.ts") < launched[0].index(
            display.path
        )
        assert not any("connect(" in line and "AF_INET" in line for line in events)
    remove = ("remove", "pi-lite")
    digest = operation(*remove, "--dry-run")["plan_digest"]
    assert operation(*remove, "--accept-plan", digest)["status"] == "removed"
    assert not demo.launcher.exists()
