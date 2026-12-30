"""Catalog reuse and live Pi distribution checks with synthetic inputs."""

import os
from dataclasses import replace

import pytest

from sheba.presets import inventory
from sheba.shim_state import open_digest_pinned_artifact
from sheba.types import HostUnavailableError, InvalidInputError, MissingBindingError
from test_preset_inventory import _digest, _dir, _file, _raw, _tree
from test_preset_inventory import release_catalog as release_catalog


def test_catalog_reuses_exact_bytes_after_each_read(tmp_path, monkeypatch, release_catalog):
    monkeypatch.setattr(inventory, "catalog_dir", lambda: tmp_path)
    catalog_path = tmp_path / "pi-lite.json"
    raw = _raw(release_catalog)
    catalog_path.write_bytes(raw)
    first = inventory.load_catalog("pi-lite")
    assert inventory.load_catalog("pi-lite") is first

    (tmp_path / "other.json").write_bytes(raw)
    with pytest.raises(InvalidInputError, match="catalog name"):
        inventory.load_catalog("other")

    catalog_path.write_bytes(raw + b"\n")
    reformatted = inventory.load_catalog("pi-lite")
    assert reformatted == first and reformatted is not first

    catalog_path.write_bytes(raw.replace(b'"schema_version": 1', b'"schema_version": true', 1))
    with pytest.raises(InvalidInputError, match="metadata"):
        inventory.load_catalog("pi-lite")

    catalog_path.unlink()
    with pytest.raises(MissingBindingError):
        inventory.load_catalog("pi-lite")


@pytest.fixture
def standalone(tmp_path, monkeypatch, release_catalog):
    root = tmp_path / "standalone"
    root.mkdir(mode=0o755)
    (root / "native").mkdir(mode=0o755)
    binary = root / "pi"
    payload = b"\x7fELF synthetic Pi executable"
    binary.write_bytes(payload)
    binary.chmod(0o755)
    package = b'{"name":"@earendil-works/pi-coding-agent","version":"1.10.0"}'
    (root / "package.json").write_bytes(package)
    (root / "package.json").chmod(0o644)
    helper = root / "native/helper.node"
    helper.write_bytes(b"original")
    helper.chmod(0o644)
    manifest = release_catalog["manifests"][0]
    manifest["artifact_digest"] = _digest(payload)
    manifest["runtime"]["digest"] = manifest["loader"]["digest"] = _digest(payload)
    manifest["distribution"] = _tree(
        [
            _file("pi", payload) | {"executable": True},
            _file("package.json", package),
            _dir("native"),
            _file("native/helper.node", b"original"),
        ]
    ) | {"archive_digest": _digest(b"synthetic archive")}
    monkeypatch.setattr(inventory, "catalog_dir", lambda: tmp_path)
    (tmp_path / "pi-lite.json").write_bytes(_raw(release_catalog))
    return binary, helper, inventory.load_catalog("pi-lite").manifests[0].target


@pytest.mark.parametrize("change", [{"byte_count": False}, {"executable": 0}])
def test_same_tree_digest_does_not_admit_malformed_members(standalone, change):
    binary, _, target = standalone
    distribution = target.distribution
    first, *rest = distribution.members
    malformed = replace(distribution, members=(replace(first, **change), *rest))
    assert first.path == "native"
    # Dataclass equality considers False and 0 equal, including inside the member tuple.
    assert malformed == distribution

    with open_digest_pinned_artifact(str(binary), target.artifact_digest) as pinned:
        assert pinned is not None
        inventory.verify_distribution(target, binary, *pinned)
        with pytest.raises(InvalidInputError, match="member metadata"):
            inventory.verify_distribution(replace(target, distribution=malformed), binary, *pinned)


def test_same_pinned_pi_still_detects_sidecar_digest_drift(standalone):
    binary, helper, target = standalone
    with open_digest_pinned_artifact(str(binary), target.artifact_digest) as pinned:
        assert pinned is not None
        inventory.verify_distribution(target, binary, *pinned)

        previous = helper.stat()
        helper.write_bytes(b"modified")
        os.utime(helper, ns=(previous.st_atime_ns, previous.st_mtime_ns))
        with pytest.raises(HostUnavailableError) as exc:
            inventory.verify_distribution(target, binary, *pinned)
        assert exc.value.code == "preset_host_mismatch"
