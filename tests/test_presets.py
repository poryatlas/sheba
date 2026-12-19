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
