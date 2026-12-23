"""Standalone release checks with synthetic archives and an opt-in native rehearsal."""

import hashlib
import io
import json
import os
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
from test_host_evidence import pi_guardrails_inputs as pi_guardrails_inputs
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


@pytest.mark.parametrize("choice", ["fallback", "override", "invalid_override"])
def test_standalone_preset_binary_selection(demo, monkeypatch, choice):
    import shutil

    from sheba.shim_state import read_pi_package_version

    root, target = _release(demo, monkeypatch)
    host = demo.lab.laptop
    binary = root / "pi"
    machine = host.sheba_config_dir / "host.toml"
    config = machine.read_text().replace(f'preset_binary="{binary}"\n', "")
    config = "\n".join(
        f"binary={json.dumps(str(binary))}" if line.startswith("binary=") else line
        for line in config.splitlines()
    )
    selected = binary
    if choice != "fallback":
        alternate = root.with_name("preset-standalone")
        shutil.copytree(root, alternate)
        selected = alternate / "pi"
        if choice == "invalid_override":
            (alternate / "native" / "clipboard.node").write_bytes(b"changed")
        config = config.replace("[hosts.pi]", f'[hosts.pi]\npreset_binary="{selected}"')
    host.write_host_toml(config)
    monkeypatch.setattr(inventory, "PI_STANDALONE_DIGEST", target.artifact_digest)
    monkeypatch.setattr(inventory, "pi_standalone_target", lambda: target)
    assert read_pi_package_version(str(binary)) == "1.10.0"

    report, code = demo.run(source=demo.source, dry_run=True)
    assert code == 0
    if choice == "invalid_override":
        assert report["blockers"] == ["preset_host_mismatch"]
        assert read_pi_package_version(str(selected)) is None
    else:
        assert report["preset"]["host_tree"] == target.distribution.tree_digest
        applied, result = demo.run(source=demo.source)
        assert result == 0 and applied["status"] == "applied", applied
        assert read_pi_package_version(str(selected)) == "1.10.0"

        observed = []

        def handoff(argv, env, cwd, *, binary_fd):
            assert os.path.samestat(os.fstat(binary_fd), selected.stat())
            observed.append(argv)

        monkeypatch.setattr(shims, "_exec_host", handoff)
        demo.launch("--version")
        assert observed == [[str(selected), "--version"]]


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
    packages = {}
    members = [_dir("node_modules"), _dir("node_modules/@aliou")]
    for name, (version, _) in tool.PACKAGES.items():
        short = name.split("/")[-1]
        license_id = "MIT AND BSD-3-Clause" if short == "sh" else "MIT"
        upstream = f"https://github.com/aliou/{short}"
        archive_name = f"{short}-{version}.tgz"
        files = {
            "package.json": json.dumps(
                dict(
                    name=name,
                    version=version,
                    license=license_id,
                    repository={"url": upstream},
                    scripts={"install": "must never run"},
                )
            ).encode(),
            "index.ts": b"example",
        }
        if short == "sh":
            files["LICENSE"] = b"synthetic upstream license"
        digest = _archive(archives / archive_name, {f"package/{k}": v for k, v in files.items()})
        packages[name] = (version, digest)
        if short != "sh":
            files["NOTICE"] = (
                "Sheba provenance record (generated locally)\n"
                f"Package: {name}\nVersion: {version}\nDeclared license (package.json): MIT\n"
                f"Upstream source: {upstream}\n"
                f"Published archive: https://registry.npmjs.org/{name}/-/{archive_name}\n"
                f"Archive SHA-256: {digest}\n"
            ).encode()
        root = f"node_modules/{name}"
        members.append(_dir(root))
        members.extend(_file(f"{root}/{k}", v) for k, v in files.items())
    monkeypatch.setattr(tool, "ARCHIVE", host_digest)
    monkeypatch.setattr(tool, "EXECUTABLE", _sha(BINARY))
    monkeypatch.setattr(tool, "PACKAGES", packages)
    monkeypatch.setattr(tool, "OBJECT", _tree(members)["tree_digest"])
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(os, "uname", lambda: type("Machine", (), {"machine": "x86_64"}))
    return tool, archives, host, tmp_path / "objects"


def test_restore_from_pinned_archives_only(kit, monkeypatch):
    tool, archives, host, objects = kit
    import socket

    def unexpected(*args, **kwargs):
        pytest.fail("offline preparation attempted to start a process or open a socket")

    monkeypatch.setattr(subprocess, "Popen", unexpected)
    monkeypatch.setattr(os, "system", unexpected)
    monkeypatch.setattr(socket, "socket", unexpected)
    preview = tool.prepare(archives, host, None)
    assert not preview["qualified"] and not preview["restored"] and not objects.exists()
    result = tool.prepare(archives, host, objects)
    assert result == preview | {"restored": True}
    assert preview["files"] == 12
    assert (
        objects / "node_modules/@aliou/sh/LICENSE"
    ).read_bytes() == b"synthetic upstream license"
    notices = sorted(objects.glob("node_modules/@aliou/*/NOTICE"))
    assert len(notices) == 3
    path = notices[0]
    assert b"Declared license (package.json): MIT" in path.read_bytes()
    assert path.stat().st_mode & 0o777 == 0o400
    before = {p: p.stat().st_mtime_ns for p in objects.rglob("*")}
    assert result == tool.prepare(archives, host, objects)
    assert before == {p: p.stat().st_mtime_ns for p in objects.rglob("*")}
    with safeio.open_pinned_directory(archives) as (_, fd):
        tree, _ = tool.component(fd)
    cached = host.parent / "cache" / tool.OBJECT
    inventory.import_object(tree, objects, cached)
    inventory.verify_object(tree, cached, private=True)
    original_notice = path.read_bytes()
    tampered_same_len = (b"X" if original_notice[:1] != b"X" else b"Y") + original_notice[1:]
    path.chmod(0o600)
    path.write_bytes(tampered_same_len)
    path.chmod(0o400)
    with pytest.raises(ShebaError):
        tool.prepare(archives, host, objects)
    assert path.read_bytes() == tampered_same_len
    path.chmod(0o600)
    path.write_bytes(b"custom")
    with pytest.raises(ShebaError):
        tool.prepare(archives, host, objects)
    assert path.read_bytes() == b"custom"
    missing = host.parent / "missing"
    tool.prepare(archives, host, missing)
    notice = missing / path.relative_to(objects)
    notice.parent.chmod(0o700)
    notice.unlink()
    with pytest.raises(ShebaError):
        tool.prepare(archives, host, missing)
    assert not notice.exists()


@pytest.mark.parametrize("name", ["pi-linux-x64.tar.gz", "pi-guardrails-0.24.2.tgz"])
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


PRODUCTION_MANIFEST = "pi-lite-r1-linux-x86_64-1.10.0-guardrails-0.24.2"


def _standalone_manifest(tool, archives, manifest_id):
    with safeio.open_pinned_directory(archives) as (_, fd):
        target = tool.host_target(fd)
        tree, contents = tool.component(fd)
    manifest = dict(schema_version=1, id=manifest_id, **asdict(target))
    manifest.update(allowed_modes=["manual"], review=None)
    manifest["distribution"]["schema_version"] = 1
    manifest["object"] = dict(schema_version=1, **asdict(tree))
    deps, notices = [], []
    for name, (version, _) in tool.PACKAGES.items():
        root = f"node_modules/{name}"
        meta = json.loads(contents[f"{root}/package.json"])
        notice = next(p for p in (f"{root}/LICENSE", f"{root}/NOTICE") if p in contents)
        dependencies = list(meta.get("dependencies", {}))
        if name == "@aliou/pi-utils-settings":
            dependencies.append("@aliou/pi-utils-ui")
        deps.append(
            dict(
                path=root,
                name=name,
                version=version,
                license=meta["license"],
                notices=[notice],
                dependencies=[f"node_modules/{n}" for n in dependencies],
            )
        )
        notices.append(notice)
    package = "node_modules/@aliou/pi-guardrails"
    manifest.update(
        rule_digest=_sha(contents[f"{package}/src/shared/config/defaults.ts"]),
        dependency_tree=deps,
        notices=notices,
        peers=[
            dict(name=f"@earendil-works/pi-{n}", version=target.host_version)
            for n in ("coding-agent", "tui")
        ],
        entry_points=[
            dict(role="permissions", package=package, path=f"{package}/extensions/{name}/index.ts")
            for name in ("guardrails", "permission-gate")
        ],
    )
    return manifest


def _standalone_fixture_catalog(tool, archives, demo, display):
    """Rehearse the manifest schema with the exact archive bytes and defaults."""
    data = json.loads(demo.catalog_bytes)
    data["recipes"][0]["ui_policy"]["display"] = asdict(display)
    data["qualifications"] = []
    data["manifests"][0] = _standalone_manifest(tool, archives, data["manifests"][0]["id"])
    return json.dumps(data).encode()


@pytest.mark.skipif(
    not os.environ.get("SHEBA_TEST_PI_PRESET_ARCHIVES"),
    reason="BLOCKED/unverified: supply the pinned standalone and four public npm archives",
)
def test_offline_standalone_archives(demo, tmp_path, monkeypatch):
    """Verify the exact candidate without starting Pi or publishing release eligibility."""
    from test_host_evidence import _EvidenceUnavailable, _preset_pi_artifact

    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import prepare_pi_offline as tool

    try:
        binary, pin = _preset_pi_artifact("BIN", executable=True)
    except _EvidenceUnavailable as exc:
        pytest.skip(f"BLOCKED/unverified: {exc}")
    assert binary.name == "pi" and pin == tool.EXECUTABLE
    archives = Path(os.environ["SHEBA_TEST_PI_PRESET_ARCHIVES"])
    source = tmp_path / "offline" / "source"
    result = tool.prepare(archives, binary.parent, source)
    assert (result["host_members"], result["files"], result["bytes"]) == (234, 283, 1_147_370)
    assert result["object_digest"] == tool.OBJECT
    assert result["restored"] and not result["qualified"]
    before = {path: path.stat().st_mtime_ns for path in [source, *source.rglob("*")]}
    assert tool.prepare(archives, binary.parent, source) == result
    assert {path: path.stat().st_mtime_ns for path in [source, *source.rglob("*")]} == before
    production = inventory.load_catalog("pi-lite")
    display = production.recipe("pi-lite", "1").ui_policy.display
    rebuilt = _standalone_manifest(tool, archives, PRODUCTION_MANIFEST)
    assert production.manifests == (
        inventory.ComponentManifest.parse(json.dumps(rebuilt).encode()),
    )
    demo.prepare(demo.lab.laptop)
    catalog = inventory.Catalog.parse(_standalone_fixture_catalog(tool, archives, demo, display))
    manifest = catalog.manifests[0]
    assert not catalog.qualifications
    assert len(manifest.object.members) == 334
    assert (
        manifest.rule_digest == "8a89cb1f3de418a90f1ea46d4d1b77f7b9d4f8ce080e35d5787e819a45bc290c"
    )
    assert dict(zip(manifest.names, manifest.versions, strict=True)) == {
        name: version for name, (version, _) in tool.PACKAGES.items()
    }

    # Exercise the launcher with a test-only release record, intercepting exec at
    # the descriptor boundary. Only this fixture receives the injected qualification.
    qualifications = inventory.Catalog.parse(demo.catalog_bytes).qualifications
    admitted = replace(catalog, qualifications=qualifications)
    footer = Path(inventory.__file__).parent / "catalog" / display.path
    monkeypatch.setattr(inventory, "load_catalog", lambda _: admitted)
    monkeypatch.setattr(inventory, "display_path", lambda _: footer)
    h = demo.h
    dedicated = h.root / "dedicated"
    legacy_rules = dedicated / "extensions/pi-permission-system/config.json"
    legacy_rules.unlink()
    legacy_rules.parent.rmdir()
    config = h.sheba_config_dir / "host.toml"
    h.write_host_toml(
        config.read_text().replace(
            "[hosts.pi]", f"[hosts.pi]\npreset_binary={json.dumps(str(binary))}"
        )
    )

    preview, code = demo.run(source=str(source), dry_run=True)
    assert code == 0, preview
    allowance = (
        "An identical command may reuse a session allowance. Reloading configuration may clear it."
    )
    assert allowance in preview["preset"]["coverage"]
    components = preview["preset"]["components"]
    assert [part["bytes"] for part in components] == [result["bytes"], 0, footer.stat().st_size]
    prompts = []

    def accept(prompt):
        prompts.append(prompt)
        return True

    report, code = demo.run(source=str(source), answer=accept)
    assert code == 0 and report["status"] == "applied", report
    assert len(prompts) == 2
    for prompt in prompts:
        assert "without per-write approval" in prompt
        assert "Risky shell commands may prompt" in prompt
        assert "allow a command for the session" in prompt
        assert allowance in prompt
        assert "may be lost after /reload" in prompt
    assert demo.run()[0]["status"] == "unchanged"
    assert demo.run("recover")[0]["status"] == "unchanged"

    handoffs = []

    def handoff(argv, env, cwd, *, binary_fd):
        assert os.path.samestat(os.fstat(binary_fd), binary.stat())
        assert env["PI_OFFLINE"] == "1" and env["JITI_FS_CACHE"] == "0"
        assert env["PI_CODING_AGENT_DIR"] == str(dedicated)
        handoffs.append(argv)

    monkeypatch.setattr(os, "isatty", lambda _: True)
    monkeypatch.setattr(shims, "_exec_host", handoff)
    demo.launch("fixture prompt")
    assert [handoffs[0][i + 1] for i, arg in enumerate(handoffs[0]) if arg == "-e"] == [
        part["path"] for part in components
    ]

    for folder in (dedicated, Path(demo.cwd) / ".pi", Path(demo.cwd).parent / ".pi"):
        override = folder / "extensions/guardrails.json"
        override.parent.mkdir(parents=True, exist_ok=True)
        override.write_text("{}")
        with pytest.raises(ShebaError, match="Guardrails overrides"):
            demo.launch()
        assert demo.run()[1] == 4
        assert override.read_text() == "{}"
        override.unlink()
        if folder != dedicated:
            override.parent.rmdir()

    policy = h.sheba_state_dir / "v1/presets/policy/pi/personal.json"
    saved = json.loads(policy.read_bytes())
    for change in ({"requirement": "mandatory"}, {"instance_id": "other"}, None):
        if change is None:
            policy.unlink()
        else:
            policy.write_text(json.dumps(saved | change))
        with pytest.raises(ShebaError):
            demo.launch()
        assert demo.run()[1] == 4
    policy.write_text(json.dumps(saved))
    policy.chmod(0o600)

    manifest = replace(manifest, rule_digest="0" * 64)
    with monkeypatch.context() as patch:
        patch.setattr(inventory, "load_catalog", lambda _: replace(admitted, manifests=(manifest,)))
        with pytest.raises(ShebaError, match="pinned Guardrails defaults"):
            demo.launch()

    entry = Path(components[0]["path"])
    original = entry.read_bytes()
    entry.chmod(0o600)
    entry.write_bytes(b"x" * len(original))
    entry.chmod(0o400)
    with pytest.raises(ShebaError):
        demo.launch()
    assert demo.run()[1] != 0
    entry.parent.chmod(0o700)
    entry.unlink()
    with pytest.raises(ShebaError):
        demo.launch()
    assert demo.run()[1] != 0
    assert len(handoffs) == 1

    token = json.loads(demo.entry.read_bytes())["installation_id"]
    assert demo.run("remove")[0]["status"] == "removed"
    with pytest.raises(ShebaError):
        shims.launch_preset("pi-lite", token, [], h.env, demo.cwd)
    assert not demo.launcher.exists()


@pytest.fixture
def guardrails_wheel(tmp_path):
    import shutil

    uv = shutil.which("uv")
    assert uv, "uv is required for the installed-wheel rehearsal"
    checkout = Path(__file__).resolve().parents[1]
    wheels = tmp_path / "dist"
    installed = tmp_path / "installed"

    def run(*args):
        result = subprocess.run(
            [uv, *args], cwd=checkout, capture_output=True, text=True, timeout=90, check=False
        )
        assert result.returncode == 0, result.stderr

    run("build", "--offline", "--wheel", "--out-dir", wheels)
    (wheel,) = wheels.glob("sheba-*.whl")
    run("pip", "install", "--offline", "--no-deps", "--target", installed, wheel)
    return installed


@pytest.mark.parametrize("home", ["laptop", "workstation"])
def test_offline_standalone_archives_guardrails_wheel(
    demo, home, pi_guardrails_inputs, guardrails_wheel
):
    import prepare_pi_offline as tool

    from test_host_evidence import _EvidenceUnavailable, _loopback_prefix, _run_guardrails_worker

    root, env, _, binary, source, footer, strace, restore_seconds = pi_guardrails_inputs
    try:
        prefix = _loopback_prefix(
            env, root, mask_source=Path(__file__).resolve().parents[1] / "src"
        )
    except _EvidenceUnavailable as exc:
        pytest.skip(f"BLOCKED/unverified: {exc}")
    h = getattr(demo.lab, home)
    demo.prepare(h, home)
    dedicated = h.root / "dedicated"
    legacy = dedicated / "extensions/pi-permission-system/config.json"
    legacy.unlink()
    legacy.parent.rmdir()
    legacy.parent.parent.rmdir()
    archives = Path(os.environ["SHEBA_TEST_PI_PRESET_ARCHIVES"])
    display = inventory.DisplayAsset(footer.name, _sha(footer.read_bytes()))
    raw = _standalone_fixture_catalog(tool, archives, demo, display)
    fixture = root / "test-catalog.json"
    catalog = json.loads(raw)
    catalog["qualifications"] = inventory.Catalog.parse(demo.catalog_bytes).qualifications
    catalog["qualifications"] = [asdict(q) for q in catalog["qualifications"]]
    fixture.write_text(json.dumps(catalog))
    env |= {
        key: h.env[key] for key in ("HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME")
    }
    env["PI_CODING_AGENT_DIR"] = str(dedicated)
    env["SHEBA_FIXTURE_RESTORE_SECONDS"] = str(restore_seconds)
    _run_guardrails_worker(
        "_pi_guardrails_wheel_worker",
        prefix,
        env,
        root,
        binary,
        source,
        guardrails_wheel,
        fixture,
        strace,
        home,
        timeout=660,
        installed=guardrails_wheel,
    )


@pytest.mark.parametrize(
    "pi_guardrails_inputs", [pytest.param("production", id="pinned")], indirect=True
)
def test_offline_standalone_archives_guardrails_production_wheel(pi_guardrails_inputs):
    """Run the two-home lifecycle through the installed, unmodified console."""
    import shutil
    from tempfile import TemporaryDirectory
    from zipfile import ZipFile

    from test_host_evidence import _loopback_prefix, _run_guardrails_worker

    root, env, _, binary, _, _, strace, _ = pi_guardrails_inputs
    checkout = Path(__file__).resolve().parents[1]
    uv = shutil.which("uv")
    assert uv, "uv is required for production wheel acceptance"

    def run(*args):
        result = subprocess.run(
            [uv, *args], cwd=checkout, capture_output=True, text=True, timeout=90, check=False
        )
        assert result.returncode == 0, result.stderr

    with TemporaryDirectory(prefix="sheba-production-wheel-") as work:
        dist = Path(work) / "dist"
        venv = Path(work) / "venv"
        run("build", "--offline", "--wheel", "--out-dir", dist)
        (wheel,) = dist.glob("sheba-*.whl")
        catalog = checkout / "src/sheba/presets/catalog/pi-lite.json"
        with ZipFile(wheel) as archive:
            prefix = "sheba/presets/catalog/"
            assert {name for name in archive.namelist() if name.startswith(prefix)} == {
                prefix + name for name in ("pi-lite.json", "pi-footer.ts", "pi-footer-v2.ts")
            }
            assert archive.read(prefix + catalog.name) == catalog.read_bytes()
            assert not any(
                set(Path(name).parts)
                & {"node_modules", "host.toml", "auth.json", "trust.json", "sessions"}
                for name in archive.namelist()
            )
        print(
            json.dumps(dict(wheel_bytes=wheel.stat().st_size, catalog_bytes=catalog.stat().st_size))
        )
        run("venv", "--offline", "--python", sys.executable, venv)
        run(
            "pip",
            "install",
            "--offline",
            "--no-build",
            "--no-deps",
            "--no-compile",
            "--link-mode",
            "copy",
            "--python",
            venv / "bin/python",
            wheel,
        )
        prefix = _loopback_prefix(env, root, mask_source=checkout / "src")
        (installed,) = venv.glob("lib/python*/site-packages")
        _run_guardrails_worker(
            "_pi_guardrails_production_worker",
            prefix,
            env,
            root,
            binary,
            venv,
            strace,
            Path(os.environ["SHEBA_TEST_PI_PRESET_ARCHIVES"]),
            timeout=300,
            installed=installed,
        )
