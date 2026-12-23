import hashlib
import json
import os
import socket
import stat
import subprocess
from copy import deepcopy
from dataclasses import asdict, replace

import pytest

from sheba import safeio
from sheba._errors import (
    HostUnavailableError,
    InvalidInputError,
    MissingBindingError,
    ShebaError,
    StateIOError,
)
from sheba.presets.inventory import (
    Catalog,
    ComponentManifest,
    ComponentObject,
    HostTarget,
    RecipeRevision,
    RuntimeIdentity,
    display_path,
    import_object,
    load_catalog,
    verify_object,
)
from sheba.presets.store import canonical

_PACKAGE = "node_modules/@gotgenes/pi-permission-system"


def _raw(value):
    return json.dumps(value).encode()


def _digest(value):
    return hashlib.sha256(value).hexdigest()


def _file(path, content):
    return {
        "path": path,
        "type": "file",
        "byte_count": len(content),
        "executable": False,
        "digest": _digest(content),
    }


def _dir(path):
    return {"path": path, "type": "directory", "byte_count": 0, "executable": False, "digest": None}


def _tree(members):
    return {
        "schema_version": 1,
        "members": members,
        "tree_digest": _digest(canonical(sorted(members, key=lambda member: member["path"]))),
    }


@pytest.fixture
def release_catalog():
    recipe = {
        "schema_version": 1,
        "name": "pi-lite",
        "revision": "1",
        "host": "pi",
        "entry_kind": "terminal",
        "allowed_modes": ["manual"],
        "default_mode": "manual",
        "required_roles": {"manual": ["permissions", "display"]},
        "compatible_manifests": ["manual-linux"],
        "restrictions": ["offline", "no-resource-projection", "explicit-extensions"],
        "ui_policy": {
            "display": {"path": "pi-lite-1.ts", "digest": _digest(b"synthetic display")},
            "width_breakpoints": [70, 120],
        },
    }
    manifest = {
        "schema_version": 1,
        "id": "manual-linux",
        "host": "pi",
        "host_version": "1.10.0",
        "artifact_digest": _digest(b"synthetic host"),
        "platform": "linux",
        "architecture": "x86_64",
        "runtime": {"name": "node", "version": "24.0.0", "digest": _digest(b"synthetic node")},
        "loader": {"name": "jiti", "version": "2.0.0", "digest": _digest(b"synthetic loader")},
        "entry_points": [
            {"role": "permissions", "package": _PACKAGE, "path": f"{_PACKAGE}/index.ts"}
        ],
        "dependency_tree": [
            {
                "path": _PACKAGE,
                "name": "@gotgenes/pi-permission-system",
                "version": "1.0.0",
                "dependencies": [],
                "license": "MIT",
                "notices": [f"{_PACKAGE}/LICENSE"],
            }
        ],
        "peers": [],
        "allowed_modes": ["manual"],
        "notices": [f"{_PACKAGE}/LICENSE"],
        "rule_digest": _digest(b"synthetic rule set"),
        "object": _tree(
            [
                _dir("node_modules"),
                _dir("node_modules/@gotgenes"),
                _dir(_PACKAGE),
                _file(f"{_PACKAGE}/index.ts", b"synthetic extension"),
                _file(f"{_PACKAGE}/package.json", b"synthetic package metadata"),
                _file(f"{_PACKAGE}/LICENSE", b"synthetic license"),
            ]
        ),
        "review": None,
    }
    return {
        "schema_version": 1,
        "recipes": [recipe],
        "manifests": [manifest],
        "qualifications": [
            {
                "name": "pi-lite",
                "revision": "1",
                "mode": "manual",
                "manifest": "manual-linux",
                "evidence_ids": ["synthetic-manual"],
            }
        ],
        "candidates": [
            {
                "name": "pi-lite",
                "revision": "1",
                "mode": "smart",
                "host_version": "1.10.0",
                "reason": "missing-release-evidence",
                "components": [],
            }
        ],
    }


def _target(manifest):
    return HostTarget(
        host=manifest["host"],
        host_version=manifest["host_version"],
        artifact_digest=manifest["artifact_digest"],
        platform=manifest["platform"],
        architecture=manifest["architecture"],
        runtime=RuntimeIdentity(**manifest["runtime"]),
        loader=RuntimeIdentity(**manifest["loader"]),
    )


def test_catalog_selects_exact_qualified_tuple(release_catalog):
    catalog = Catalog.parse(_raw(release_catalog))
    manifest = release_catalog["manifests"][0]
    target = _target(manifest)
    recipe = catalog.recipe("pi-lite", "1")

    assert recipe == RecipeRevision.parse(_raw(release_catalog["recipes"][0]))
    assert catalog.qualified_manifest(recipe, target, "manual") == ComponentManifest.parse(
        _raw(manifest)
    )
    assert catalog.match(
        recipe,
        host_version=target.host_version,
        artifact_digest=target.artifact_digest,
        platform=target.platform,
        architecture=target.architecture,
        mode="manual",
    ) == (catalog.qualified_manifest(recipe, target, "manual"),)
    assert catalog.candidates[0].mode == "smart"
    with pytest.raises(MissingBindingError):
        catalog.recipe("pi-lite", "2")
    with pytest.raises(HostUnavailableError):
        catalog.qualified_manifest(recipe, target, "smart")


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("host_version", "1.10.1"),
        ("artifact_digest", _digest(b"different executable")),
        ("platform", "darwin"),
        ("architecture", "aarch64"),
        ("runtime", RuntimeIdentity("node", "24.0.0", _digest(b"different runtime"))),
        ("loader", RuntimeIdentity("jiti", "2.0.1", _digest(b"different loader"))),
    ],
)
def test_catalog_rejects_different_observed_target(release_catalog, key, value):
    catalog = Catalog.parse(_raw(release_catalog))
    target = replace(_target(release_catalog["manifests"][0]), **{key: value})
    with pytest.raises(HostUnavailableError):
        catalog.qualified_manifest(catalog.recipe("pi-lite", "1"), target, "manual")


def test_candidate_or_another_revision_cannot_supply_missing_release_evidence(release_catalog):
    rev2 = deepcopy(release_catalog["recipes"][0])
    rev2["revision"] = "2"
    release_catalog["recipes"].append(rev2)
    release_catalog["candidates"][0].update(revision="2", mode="manual")
    catalog = Catalog.parse(_raw(release_catalog))
    target = _target(release_catalog["manifests"][0])
    assert catalog.qualified_manifest(catalog.recipe("pi-lite", "1"), target, "manual")
    with pytest.raises(HostUnavailableError):
        catalog.qualified_manifest(catalog.recipe("pi-lite", "2"), target, "manual")

    reused_pin = deepcopy(release_catalog["qualifications"][0])
    reused_pin["revision"] = "2"
    release_catalog["qualifications"].append(reused_pin)
    with pytest.raises(InvalidInputError):
        Catalog.parse(_raw(release_catalog))


@pytest.mark.parametrize("raw", [b"\xff", b'{"schema_version":1,"schema_version":1}'])
def test_catalog_rejects_invalid_encoding_and_duplicate_keys(raw):
    with pytest.raises(InvalidInputError):
        Catalog.parse(raw)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("revision", 1),
        ("host", "unknown"),
        ("entry_kind", "rpc"),
        ("allowed_modes", ["manual", "smart"]),
        ("default_mode", "smart"),
        ("required_roles", {"manual": ["display", "permissions"]}),
        ("ui_policy", {"display": "pi-lite-1.ts"}),
        ("restrictions", ["offline"]),
        ("extra", False),
    ],
)
def test_recipe_closes_fields_and_roles(release_catalog, key, value):
    recipe = release_catalog["recipes"][0]
    recipe[key] = value
    with pytest.raises(InvalidInputError):
        RecipeRevision.parse(_raw(recipe))


@pytest.mark.parametrize(
    "path", ["a/../b", "a//b", "a/./b", "/a", "a\\b", "a/", ".git/config", "auth.json", "a.node"]
)
def test_inventory_rejects_path_aliases_and_unsupported_members(path):
    with pytest.raises(InvalidInputError):
        ComponentObject.parse(_raw(_tree([_dir("a"), _file(path, b"fixture")])))


def test_inventory_rejects_duplicate_paths_and_wrong_digest():
    item = _file("LICENSE", b"fixture")
    with pytest.raises(InvalidInputError):
        ComponentObject.parse(_raw(_tree([item, item])))
    with pytest.raises(InvalidInputError):
        ComponentObject.parse(_raw(_tree([item, _file("license", b"fixture")])))
    tree = _tree([item])
    item["byte_count"] += 1
    with pytest.raises(InvalidInputError):
        ComponentObject.parse(_raw(tree))


@pytest.mark.parametrize(
    "change", ["dependency", "peer", "native", "sdk", "notice", "entry-point", "review", "extra"]
)
def test_manifest_rejects_inconsistent_release_metadata(release_catalog, change):
    manifest = release_catalog["manifests"][0]
    package = manifest["dependency_tree"][0]
    if change == "dependency":
        package["dependencies"] = ["node_modules/undeclared"]
    elif change == "peer":
        manifest["peers"] = [{"name": "unknown-peer", "version": "1.0.0"}]
    elif change == "native":
        manifest["object"] = _tree(
            [*manifest["object"]["members"], _file(f"{_PACKAGE}/a.node", b"")]
        )
    elif change == "sdk":
        sdk = "node_modules/@earendil-works/pi-coding-agent"
        manifest["object"] = _tree(
            [*manifest["object"]["members"], _dir("node_modules/@earendil-works"), _dir(sdk)]
        )
    elif change == "notice":
        package["notices"] = [f"{_PACKAGE}/not-shipped.txt"]
    elif change == "entry-point":
        manifest["entry_points"][0]["path"] = f"{_PACKAGE}/not-shipped.ts"
    elif change == "review":
        manifest["review"] = {"deadline": 15}
    else:
        package["script"] = "synthetic install hook"
    with pytest.raises(InvalidInputError):
        ComponentManifest.parse(_raw(manifest))


def _add_package(manifest, parent, name):
    package = f"{parent}node_modules/{name}"
    manifest["dependency_tree"].append(
        {
            "path": package,
            "name": name,
            "version": "1.0.0",
            "dependencies": [],
            "license": "MIT",
            "notices": [f"{package}/LICENSE"],
        }
    )
    manifest["notices"].append(f"{package}/LICENSE")
    members = manifest["object"]["members"]
    if parent:
        members.append(_dir(f"{parent}node_modules"))
    manifest["object"] = _tree(
        [
            *members,
            _dir(package),
            _file(f"{package}/package.json", b"{}"),
            _file(f"{package}/LICENSE", b"synthetic license"),
            _file(f"{package}/index.ts", b"synthetic extension"),
        ]
    )
    return package


def test_manifest_checks_nested_and_shadowed_dependencies(release_catalog):
    manifest = release_catalog["manifests"][0]
    top_shared = _add_package(manifest, "", "shared")
    extra = _add_package(manifest, "", "extra")
    nested_shared = _add_package(manifest, f"{_PACKAGE}/", "shared")
    manifest["dependency_tree"][0]["dependencies"] = [nested_shared, extra]
    manifest["dependency_tree"][2]["dependencies"] = [top_shared]

    parsed = ComponentManifest.parse(_raw(manifest))
    assert parsed.names == ("@gotgenes/pi-permission-system", "shared", "extra", "shared")
    manifest["dependency_tree"][0]["dependencies"] = [top_shared, extra]
    with pytest.raises(InvalidInputError, match="shadowed dependency"):
        ComponentManifest.parse(_raw(manifest))


def test_manifest_accepts_declared_smart_limits_and_rejects_invalid_limits(release_catalog):
    manifest = release_catalog["manifests"][0]
    package = _add_package(manifest, "", "classifier")
    manifest["entry_points"].insert(
        0, {"role": "classifier", "package": package, "path": f"{package}/index.ts"}
    )
    manifest["allowed_modes"] = ["smart"]
    review = {
        "allowed_actions": ["synthetic-action"],
        "fields": ["arguments", "paths"],
        "deadline": 15.0,
        "per_turn_limit": 3,
        "fallback": "deny",
    }
    manifest["review"] = review
    assert ComponentManifest.parse(_raw(manifest)).review.per_turn_limit == 3
    for key, value in (
        ("allowed_actions", []),
        ("fields", ["paths", "paths"]),
        ("fields", ["history"]),
        ("fields", ["review_comments"]),
        ("fields", ["session"]),
        ("deadline", float("inf")),
        ("deadline", 10**400),
        ("deadline", 0),
        ("per_turn_limit", True),
        ("fallback", "allow"),
    ):
        manifest["review"] = {**review, key: value}
        with pytest.raises(InvalidInputError):
            ComponentManifest.parse(_raw(manifest))


@pytest.fixture
def local_component(tmp_path):
    source = tmp_path / "component-source"
    package = source / _PACKAGE
    package.mkdir(parents=True)
    files = {"index.ts": b"fixture source", "LICENSE": b"fixture license notice"}
    members = [_dir("node_modules"), _dir("node_modules/@gotgenes"), _dir(_PACKAGE)]
    for name, content in files.items():
        (package / name).write_bytes(content)
        members.append(_file(f"{_PACKAGE}/{name}", content))
    (package / "index.ts").chmod(0o700)
    members[-2]["executable"] = True
    tree = ComponentObject.parse(_raw(_tree(members)))
    destination = tmp_path / "objects" / tree.tree_digest
    return source, destination, tree


def test_import_is_offline_and_reuses_verified_bytes(local_component, monkeypatch, tmp_path):
    source, destination, tree = local_component
    cache = tmp_path / "empty-cache"
    cache.mkdir()
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache))

    def unexpected(*_args, **_kwargs):
        pytest.fail("offline import may not start a process or create a socket")

    monkeypatch.setattr(socket, "socket", unexpected)
    monkeypatch.setattr(subprocess, "Popen", unexpected)
    verify_object(tree, source)
    assert not destination.parent.exists()
    import_object(tree, source, destination)
    verify_object(tree, destination, private=True)
    before = destination.stat()
    import_object(tree, source, destination)
    assert destination.stat() == before
    assert not list(cache.iterdir())
    assert list(destination.parent.iterdir()) == [destination]
    assert (destination / _PACKAGE / "LICENSE").read_bytes() == b"fixture license notice"
    assert stat.S_IMODE((destination / _PACKAGE / "index.ts").stat().st_mode) == 0o500
    assert stat.S_IMODE((destination / _PACKAGE / "LICENSE").stat().st_mode) == 0o400
    assert stat.S_IMODE(destination.stat().st_mode) == 0o700


@pytest.mark.parametrize("invalid", [{"byte_count": True}, {"executable": 0}])
def test_verify_object_checks_direct_member_types_even_with_matching_digest(tmp_path, invalid):
    (tmp_path / "fixture").write_bytes(b"x")
    tree = ComponentObject.parse(_raw(_tree([_file("fixture", b"x")])))
    verify_object(tree, tmp_path)

    member = replace(tree.members[0], **invalid)
    checksum = _tree([asdict(member)])["tree_digest"]
    with pytest.raises(InvalidInputError, match="member metadata"):
        verify_object(ComponentObject((member,), checksum), tmp_path)


@pytest.mark.parametrize(
    "change", ["missing-notice", "bytes", "mode", "extra-dir", "symlink", "hardlink"]
)
def test_invalid_source_leaves_destination_untouched(local_component, change):
    source, destination, tree = local_component
    verify_object(tree, source)
    notice = source / _PACKAGE / "LICENSE"
    if change == "missing-notice":
        notice.unlink()
    elif change == "bytes":
        notice.write_bytes(b"fixture altered notice")
    elif change == "mode":
        notice.chmod(0o700)
    elif change == "extra-dir":
        (source / "extra-directory").mkdir()
    elif change in {"symlink", "hardlink"}:
        target = source.parent / "fixture-notice"
        notice.rename(target)
        if change == "symlink":
            notice.symlink_to(target)
        else:
            os.link(target, notice)
    with pytest.raises(ShebaError):
        verify_object(tree, source)
    with pytest.raises(ShebaError):
        import_object(tree, source, destination)
    assert not destination.parent.exists()


def test_verifier_never_reads_unexpected_protected_members(local_component, monkeypatch):
    source, destination, tree = local_component
    (source / _PACKAGE / "auth.json").write_bytes(b"fixture protected file")
    read = safeio.safe_read_bytes_at

    def watch(fd, name, **kwargs):
        assert name != "auth.json"
        return read(fd, name, **kwargs)

    monkeypatch.setattr(safeio, "safe_read_bytes_at", watch)
    with pytest.raises(ShebaError):
        import_object(tree, source, destination)
    assert not destination.exists()


def test_import_preserves_unverified_destination(local_component):
    source, destination, tree = local_component
    destination.parent.mkdir(mode=0o700)
    destination.mkdir(mode=0o700)
    before = destination.stat()
    with pytest.raises(ShebaError):
        import_object(tree, source, destination)
    assert destination.stat() == before
    assert not list(destination.iterdir())


def test_import_cleans_incomplete_stage(local_component, monkeypatch):
    source, destination, tree = local_component
    write = safeio.atomic_write_at

    def fail_one(fd, name, data, **kwargs):
        if name == "index.ts":
            raise StateIOError("fixture write failure")
        return write(fd, name, data, **kwargs)

    monkeypatch.setattr(safeio, "atomic_write_at", fail_one)
    with pytest.raises(StateIOError, match="fixture write failure"):
        import_object(tree, source, destination)
    assert not destination.exists()
    assert not list(destination.parent.iterdir())


@pytest.fixture
def guardrails_catalog(release_catalog):
    manifest = release_catalog["manifests"][0]
    binary = _file("pi", b"synthetic Pi") | {"executable": True}
    manifest["artifact_digest"] = binary["digest"]
    for key in ("runtime", "loader"):
        manifest[key]["digest"] = binary["digest"]
    manifest["distribution"] = _tree([binary, _file("package.json", b"{}")]) | {
        "archive_digest": _digest(b"synthetic standalone archive")
    }
    root = "node_modules/@aliou"
    guardrails = f"{root}/pi-guardrails"
    paths = [
        f"{guardrails}/extensions/{entry}/index.ts" for entry in ("guardrails", "permission-gate")
    ]
    package_specs = [
        ("pi-guardrails", "0.24.2", ["pi-utils-settings", "pi-utils-ui", "sh"]),
        ("pi-utils-settings", "0.24.3", ["pi-utils-ui"]),
        ("pi-utils-ui", "0.6.1", []),
        ("sh", "0.4.1", []),
    ]
    members = [_dir("node_modules"), _dir(root), _dir(f"{guardrails}/extensions")]
    for path in paths:
        members.extend([_dir(path.rsplit("/", 1)[0]), _file(path, b"synthetic extension")])
    tree = []
    for name, version, deps in package_specs:
        package = f"{root}/{name}"
        license_id, filename = (
            ("MIT AND BSD-3-Clause", "LICENSE") if name == "sh" else ("MIT", "NOTICE")
        )
        notice = f"{package}/{filename}"
        members.extend(
            [_dir(package), _file(f"{package}/package.json", b"{}"), _file(notice, b"fixture")]
        )
        tree.append(
            dict(
                path=package,
                name=f"@aliou/{name}",
                version=version,
                license=license_id,
                notices=[notice],
                dependencies=[f"{root}/{dep}" for dep in deps],
            )
        )
    manifest.update(
        entry_points=[dict(role="permissions", package=guardrails, path=path) for path in paths],
        dependency_tree=tree,
        notices=[dep["notices"][0] for dep in tree],
        object=_tree(members),
    )
    release_catalog["qualifications"] = []
    return release_catalog


def test_guardrails_release_has_two_ordered_permissions_entrypoints(guardrails_catalog):
    catalog = Catalog.parse(_raw(guardrails_catalog))
    recipe = catalog.recipe("pi-lite", "1")
    manifest = catalog.manifests[0]
    suffixes = [entry.path.removeprefix(f"{entry.package}/") for entry in manifest.entry_points]
    assert suffixes == ["extensions/guardrails/index.ts", "extensions/permission-gate/index.ts"]
    assert recipe.required_roles["manual"] == ("permissions", "display")
    assert not catalog.qualifications


@pytest.mark.parametrize("change", ["missing", "duplicate", "reordered", "extra", "wrong"])
def test_guardrails_rejects_other_entrypoint_sequences(guardrails_catalog, change):
    manifest = guardrails_catalog["manifests"][0]
    first, second = manifest["entry_points"]
    unrelated = first | {"path": f"{first['package']}/package.json"}
    manifest["entry_points"] = {
        "missing": [first],
        "duplicate": [first, first],
        "reordered": [second, first],
        "extra": [first, second, unrelated],
        "wrong": [first, unrelated],
    }[change]
    with pytest.raises(InvalidInputError):
        Catalog.parse(_raw(guardrails_catalog))


def test_guardrails_rejects_omitting_settings_runtime_edge(guardrails_catalog):
    guardrails_catalog["manifests"][0]["dependency_tree"][1]["dependencies"] = []
    with pytest.raises(InvalidInputError):
        Catalog.parse(_raw(guardrails_catalog))


def test_bundled_pi_recipe_qualifies_only_pinned_manual_revision_one():
    catalog = load_catalog("pi-lite")
    recipe = catalog.recipe("pi-lite", "1")
    [manifest] = catalog.manifests
    [qualification] = catalog.qualifications
    assert manifest.id == "pi-lite-r1-linux-x86_64-1.10.0-guardrails-0.24.2"
    assert (
        qualification.name,
        qualification.revision,
        qualification.mode,
        qualification.manifest,
    ) == ("pi-lite", "1", "manual", manifest.id)
    assert qualification.evidence_ids == tuple(
        "pi-r1-ff4acda-" + suffix
        for suffix in (
            "pty-with-helpers",
            "pty-without-helpers",
            "wheel-laptop",
            "wheel-workstation",
        )
    )
    assert recipe.compatible_manifests == (manifest.id,)
    assert recipe.allowed_modes == manifest.allowed_modes == ("manual",)
    assert catalog.qualified_manifest(recipe, manifest.target, "manual") == manifest
    target = manifest.target
    assert (target.host, target.host_version, target.platform, target.architecture) == (
        "pi",
        "1.10.0",
        "linux",
        "x86_64",
    )
    assert (
        target.artifact_digest
        == target.runtime.digest
        == target.loader.digest
        == ("751cbf0ae60a3783a90c9490798cfdd79fa2e49fda1125ea8a87658af6a1b4f2")
    )
    assert (target.runtime.name, target.runtime.version) == ("bun", "1.4.4")
    assert (target.loader.name, target.loader.version) == ("jiti", "2.7.0")
    assert (
        target.distribution.archive_digest
        == "9d3ab63c88f9974b74526b206592f50b2ef6e5858a5016d174a0234b28a6bd82"
    )
    assert (
        target.distribution.tree_digest
        == "166feba72473c362821dabd11b56db4e8a7d1deaad372feba6991d9c621bfabd"
    )
    assert (
        manifest.object.tree_digest
        == "1f7c494a52cbf30d2138cc4d628af5249ee2fdbecc3f3fff5e92c726c6215b68"
    )
    assert (
        manifest.rule_digest == "8a89cb1f3de418a90f1ea46d4d1b77f7b9d4f8ce080e35d5787e819a45bc290c"
    )
    members = manifest.object.members
    assert len(target.distribution.members) == 234 and len(members) == 334
    assert sum(member.type == "file" for member in members) == 283
    assert sum(member.byte_count for member in members) == 1_147_370
    package = "node_modules/@aliou/pi-guardrails"
    assert [(entry.role, entry.package, entry.path) for entry in manifest.entry_points] == [
        ("permissions", package, f"{package}/extensions/{name}/index.ts")
        for name in ("guardrails", "permission-gate")
    ]
    assert target.peers == (
        ("@earendil-works/pi-coding-agent", "1.10.0"),
        ("@earendil-works/pi-tui", "1.10.0"),
    )
    assert [(dep.name, dep.version, dep.dependencies) for dep in manifest.dependency_tree] == [
        (f"@aliou/{name}", version, tuple(f"node_modules/@aliou/{edge}" for edge in edges))
        for name, version, edges in (
            ("pi-guardrails", "0.24.2", ("pi-utils-settings", "pi-utils-ui", "sh")),
            ("pi-utils-settings", "0.24.3", ("pi-utils-ui",)),
            ("pi-utils-ui", "0.6.1", ()),
            ("sh", "0.4.1", ()),
        )
    ]
    assert recipe.ui_policy.display.path == "pi-footer.ts"
    assert (
        _digest(display_path(recipe).read_bytes())
        == recipe.ui_policy.display.digest
        == ("f842b1a74b4cb51f869062f840c19be4bb2f5009417c64581a92c7ead0482981")
    )
    assert not catalog.recipe("pi-lite", "2").compatible_manifests
    assert [(candidate.revision, candidate.mode) for candidate in catalog.candidates] == [
        ("2", "manual"),
        ("2", "smart"),
    ]


@pytest.mark.parametrize(
    "change",
    [
        {"platform": "darwin"},
        {"architecture": "aarch64"},
        {"host_version": "1.11.0"},
        {"artifact_digest": "0" * 64},
        {"distribution": None},
        {"loader": RuntimeIdentity("jiti", "2.7.1", "0" * 64)},
    ],
    ids=[
        "darwin",
        "aarch64",
        "pi-1.11.0",
        "wrong-executable",
        "missing-distribution",
        "loader-mismatch",
    ],
)
def test_bundled_pi_qualification_rejects_host_mismatch(change):
    catalog = load_catalog("pi-lite")
    recipe = catalog.recipe("pi-lite", "1")
    [manifest] = catalog.manifests
    with pytest.raises(HostUnavailableError) as exc:
        catalog.qualified_manifest(recipe, replace(manifest.target, **change), "manual")
    assert exc.value.code == "preset_manifest_unqualified"


def test_catalog_resource_name_cannot_escape():
    with pytest.raises(InvalidInputError):
        load_catalog("../private")
