"""Preserve the path checks on repeated Pi distribution inventory segments."""

import pytest

from sheba.presets.inventory import HostDistribution
from sheba.types import InvalidInputError
from test_preset_inventory import _digest, _dir, _file, _tree


@pytest.mark.parametrize(
    "unsafe_segment",
    ["sk-synthetic", "release-sk-synthetic", "a" * 40, "Basic dGVzdDox"],
)
def test_distribution_rejects_unsafe_segments_after_reusing_a_prefix(unsafe_segment):
    binary = b"synthetic executable"
    members = [
        _file("pi", binary) | {"executable": True},
        _file("package.json", b"{}"),
        _dir("docs"),
        _file("docs/first.md", b"first"),
        _file("docs/second.md", b"second"),
    ]
    archive = {"archive_digest": _digest(b"synthetic archive")}
    assert len(HostDistribution.parse(archive | _tree(members), _digest(binary)).members) == 5

    members.append(_file(f"docs/{unsafe_segment}", b"unsafe member"))
    with pytest.raises(InvalidInputError, match="relative path"):
        HostDistribution.parse(archive | _tree(members), _digest(binary))
