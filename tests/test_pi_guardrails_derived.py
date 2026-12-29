"""Policy 4 Guardrails source, deterministic derivation, and publication."""

from dataclasses import replace
from pathlib import Path

import pytest

from sheba import pi_guardrails as guardrails
from sheba.safeio import sha256_bytes
from sheba.types import CapabilityState, Surface
from test_pi_daily_guardrails import _mini_manifest, _mini_source, _unlock_tree

_UI = "node_modules/@aliou/pi-utils-ui/src/index.ts"
_SETTINGS = "node_modules/@aliou/pi-utils-settings/src/index.ts"
_NOTICE = "node_modules/@aliou/pi-utils-ui/NOTICE"
_COMMANDS = "node_modules/@aliou/pi-guardrails/extensions/guardrails/commands/"
_COMPACT_SETTINGS = _COMMANDS + "settings/index.ts"
_ADD_RULE_WIZARD = _COMMANDS + "settings/add-rule-wizard.ts"
_EXAMPLES = _COMMANDS + "examples/index.ts"


def test_policy_4_inventory_pins_change_only_exports_and_compact_panels() -> None:
    original = guardrails.load_guardrails_source_manifest()
    derived = guardrails.load_guardrails_manifest()
    assert original.object.tree_digest == (
        "1f7c494a52cbf30d2138cc4d628af5249ee2fdbecc3f3fff5e92c726c6215b68"
    )
    assert derived.object.tree_digest == (
        "0cf87eb04e69eb8f7d9bd55a17d9eb8c8219b08f4d70272c400dbb1c12f7e46c"
    )
    assert replace(derived, object=original.object) == original
    assert original.object is not derived.object
    assert tuple(m.path for m in original.object.members) == tuple(
        m.path for m in derived.object.members
    )
    edits = {
        after.path: (before.digest, after.byte_count, after.digest)
        for before, after in zip(original.object.members, derived.object.members, strict=True)
        if before != after
    }
    assert edits == {
        _UI: (
            "56f544cb98ed7680168dd5d59ca189a858a2502753b97777cde9608c4c966aa8",
            134,
            "0af6ea150362197bd77b408694981024ab9bde1c736d77ec3b332473aee7c841",
        ),
        _SETTINGS: (
            "c6875e0454f74cd250a8c1d3ff1213b7f7d4512e93812cebac4f21f6b0e8a54b",
            2263,
            "e7102dad339af8a5e4cbfcc0c8b8779910025dd168961c23e144b5a2e7f4fcc2",
        ),
        _COMPACT_SETTINGS: (
            "cfa8b2002b7d4273e4fd53cb1718f9c4bee12cf2a32dc1f23518cf77bf8ee4b9",
            23315,
            "28244ed5e8e061cf22a9265dd091ae0beb5ae257c90c1deb68da5934a77f5ef3",
        ),
        _ADD_RULE_WIZARD: (
            "21fc519b6c5d086ca3955cfde87f1538b702af1366099e42ab6828363e4adc7b",
            7863,
            "6203815583d45f4e68e4571ed0cb0e94f09cdb8010e7cb7d77094cdbac9cce45",
        ),
        _EXAMPLES: (
            "18de695dce9c61adde5f5b04048ad3feb4064d598d158cfa929e61e8df25e010",
            16736,
            "73c14bd6b560837d87375d221779a8c67ff8d0d90967d73d7cd563bec25b5386",
        ),
    }


def test_source_manifest_rejects_changed_member_with_claimed_tree_digest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    catalog = guardrails.load_catalog("pi-lite")
    original = guardrails.load_guardrails_source_manifest()
    changed_object = replace(
        original.object,
        members=tuple(
            replace(member, digest="f" * 64) if member.path == _NOTICE else member
            for member in original.object.members
        ),
    )
    assert changed_object != original.object
    forged = replace(original, object=changed_object)
    monkeypatch.setattr(guardrails, "load_catalog", lambda _: replace(catalog, manifests=(forged,)))
    guardrails.load_guardrails_source_manifest.cache_clear()
    try:
        with pytest.raises(guardrails.GuardrailsError, match="pinned 0.24.2 inventory"):
            guardrails.load_guardrails_source_manifest()
    finally:
        guardrails.load_guardrails_source_manifest.cache_clear()


@pytest.fixture
def export_snapshots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _, source, original = _mini_source(tmp_path)
    retained_ui = (
        b'export { Panel } from "./containers/panel";\n'
        b'export { truncateToWidth } from "./shared/truncate";\n'
    )
    retained_settings = b'export { FuzzySelector } from "./components/fuzzy-selector";\n'
    extra_settings = (
        b'export { X } from "./components/array-editor";\n'
        b'export {\n  Y,\n} from "./components/fuzzy-multi-selector";\n'
        b'export { Z } from "./components/path-array-editor";\n'
    )
    extra = {
        _UI: b'export { Other } from "./tool";\n' + retained_ui,
        _SETTINGS: extra_settings + retained_settings,
        _NOTICE: b"synthetic license notice\n",
        _COMPACT_SETTINGS: b'    title: "Guardrails Settings",\n',
    }
    for path, raw in extra.items():
        (source / path).parent.mkdir(parents=True, exist_ok=True)
        (source / path).write_bytes(raw)
    original.update(extra)
    derived = original | {
        _UI: retained_ui,
        _SETTINGS: retained_settings,
        _COMPACT_SETTINGS: b'    title: "Guardrails Settings",\n    contentHeight: 16,\n',
    }
    original_manifest = _mini_manifest(original)
    derived_manifest = _mini_manifest(derived)
    monkeypatch.setattr(
        guardrails,
        "PI_GUARDRAILS_DEFAULTS_SHA256",
        sha256_bytes(original[guardrails.PI_GUARDRAILS_DEFAULTS_RELPATH]),
    )
    monkeypatch.setattr(guardrails, "load_guardrails_source_manifest", lambda: original_manifest)
    pins = guardrails._GUARDRAILS_DERIVED_MEMBERS
    monkeypatch.setattr(
        guardrails,
        "_GUARDRAILS_DERIVED_MEMBERS",
        {
            path: replace(
                pins[path],
                source_digest=sha256_bytes(original[path]),
                byte_count=len(derived[path]),
                digest=sha256_bytes(derived[path]),
            )
            for path in (_UI, _SETTINGS, _COMPACT_SETTINGS)
        },
    )
    monkeypatch.setattr(
        guardrails, "PI_GUARDRAILS_TREE_SHA256", derived_manifest.object.tree_digest
    )
    guardrails.load_guardrails_manifest.cache_clear()
    try:
        yield source, original, derived, original_manifest, derived_manifest
    finally:
        guardrails.load_guardrails_manifest.cache_clear()


def test_derivation_and_manifest_anchors(export_snapshots, monkeypatch: pytest.MonkeyPatch) -> None:
    source, original, derived, original_manifest, derived_manifest = export_snapshots
    assert guardrails.load_guardrails_manifest() == derived_manifest
    contents = guardrails.read_and_verify_guardrails_source(source, manifest=original_manifest)
    assert contents == original
    assert guardrails.derive_guardrails_contents(contents) == derived
    assert contents == original
    with pytest.raises(guardrails.GuardrailsError, match="pinned inventory"):
        guardrails.read_and_verify_guardrails_source(source, manifest=derived_manifest)

    guardrails.load_guardrails_manifest.cache_clear()
    monkeypatch.setattr(guardrails, "PI_GUARDRAILS_TREE_SHA256", "e" * 64)
    with pytest.raises(guardrails.GuardrailsError, match="pinned tree digest"):
        guardrails.load_guardrails_manifest()


def test_derivation_rejects_bad_original_and_bad_trim(export_snapshots, monkeypatch) -> None:
    source, original, derived, *_ = export_snapshots
    missing = dict(original)
    del missing[_NOTICE]
    bad_inputs = (
        missing,
        original | {"node_modules/extra": b"extra"},
        original | {_NOTICE: b"X" + original[_NOTICE][1:]},
        original | {_UI: bytearray(original[_UI])},
        derived,
    )
    for snapshot in bad_inputs:
        with pytest.raises(guardrails.GuardrailsError) as error:
            guardrails.derive_guardrails_contents(snapshot)
        assert error.value.detail == "tree_invalid"

    (source / _NOTICE).write_bytes(b"X" + original[_NOTICE][1:])
    with pytest.raises(guardrails.GuardrailsError) as error:
        guardrails.read_and_verify_guardrails_source(source)
    assert error.value.detail == "tree_invalid"

    monkeypatch.setattr(guardrails, "_USED_UI_EXPORTS", ())
    with pytest.raises(guardrails.GuardrailsError, match="snapshot digest mismatch"):
        guardrails.derive_guardrails_contents(original)


@pytest.mark.parametrize("anchor", [b"missing anchor", b" "])
def test_derivation_rejects_absent_or_ambiguous_layout_anchor(
    export_snapshots, monkeypatch: pytest.MonkeyPatch, anchor: bytes
) -> None:
    _, original, *_ = export_snapshots
    pins = dict(guardrails._GUARDRAILS_DERIVED_MEMBERS)
    pins[_COMPACT_SETTINGS] = replace(pins[_COMPACT_SETTINGS], replacements=((anchor, b""),))
    monkeypatch.setattr(guardrails, "_GUARDRAILS_DERIVED_MEMBERS", pins)
    with pytest.raises(guardrails.GuardrailsError, match="compact layout") as error:
        guardrails.derive_guardrails_contents(original)
    assert error.value.detail == "tree_invalid"


@pytest.mark.parametrize("use_contents", [False, True])
def test_publish_and_rollback_preserve_old_cache(
    tmp_path: Path, export_snapshots, use_contents: bool
) -> None:
    source, original, derived, original_manifest, derived_manifest = export_snapshots
    state = tmp_path / "state"
    store = guardrails.guardrails_store_parent(state)
    for parent in (state, state / "pi-daily", store.parent, store):
        parent.mkdir(mode=0o700)
    old = guardrails.guardrails_sealed_root(state, original_manifest.object.tree_digest)
    target = guardrails.guardrails_sealed_root(state, derived_manifest.object.tree_digest)
    for path, raw in original.items():
        member = old / path
        member.parent.mkdir(parents=True, exist_ok=True)
        member.write_bytes(raw)
        member.chmod(0o400)
    for member in old.rglob("*"):
        if member.is_dir():
            member.chmod(0o500)
    old.chmod(0o500)
    old_stat = old.stat()
    prepared = []
    try:
        assert guardrails.verify_sealed_guardrails_tree(state) == "missing"
        with pytest.raises(guardrails.GuardrailsError, match="pinned inventory"):
            guardrails.verify_sealed_guardrails_tree(state, manifest=original_manifest)
        with pytest.raises(guardrails.GuardrailsError, match="pinned inventory"):
            guardrails.publish_guardrails_tree_locked(
                state, contents=original, manifest=original_manifest
            )
        with pytest.raises(guardrails.GuardrailsError, match="source directory is missing"):
            guardrails.publish_guardrails_tree_locked(state)
        with pytest.raises(guardrails.GuardrailsError, match="snapshot digest mismatch"):
            guardrails.publish_guardrails_tree_locked(state, contents=derived)
        assert list(store.iterdir()) == [old]

        inputs = {"contents": original} if use_contents else {"source": source}
        published = guardrails.publish_guardrails_tree_locked(
            state, on_staged=lambda *args: prepared.append(args), **inputs
        )
        assert published == target
        assert guardrails.verify_sealed_guardrails_tree(state) == "verified"
        assert {path: (published / path).read_bytes() for path in derived} == derived

        assert len(prepared) == 1
        _, parent_identity, _ = prepared[0]
        assert (
            guardrails.rollback_guardrails_preparation(
                old, parent_identity, (old_stat.st_dev, old_stat.st_ino)
            )
            == old
        )
        assert guardrails.rollback_guardrails_preparation(*prepared[0]) is None
        assert guardrails.verify_sealed_guardrails_tree(state) == "missing"
        assert list(store.iterdir()) == [old]
        assert old.stat() == old_stat
        assert {path: (old / path).read_bytes() for path in original} == original
    finally:
        _unlock_tree(store)


def test_publish_rechecks_staged_tree_after_callback(tmp_path: Path, export_snapshots) -> None:
    _, original, derived, _, _ = export_snapshots
    state = tmp_path / "state"
    store = guardrails.guardrails_store_parent(state)

    def change_staged_member(*_args: object) -> None:
        (staged,) = store.glob(".stage-*")
        file = staged / _UI
        file.chmod(0o600)
        file.write_bytes(b"X" + derived[_UI][1:])
        file.chmod(0o400)

    with pytest.raises(guardrails.GuardrailsError, match="member digest mismatch"):
        guardrails.publish_guardrails_tree_locked(
            state, contents=original, on_staged=change_staged_member
        )
    assert list(store.iterdir()) == []


def test_policy_4_evidence_is_independent_of_mutable_launch_pins(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    records = guardrails.DAILY_GUARDRAILS_EVIDENCE
    assert {record.evidence_id for record in records} == {
        "pi-daily-r4-tui-no-footer-no-cm",
        "pi-daily-r4-tui-no-footer-cm",
        "pi-daily-r4-tui-footer-0bde5c50-no-cm",
        "pi-daily-r4-tui-footer-0bde5c50-cm",
    }
    assert len(records) == 4
    assert {(r.key.footer_digest is not None, r.key.codemode_enabled) for r in records} == {
        (False, False),
        (False, True),
        (True, False),
        (True, True),
    }
    state = guardrails.guardrails_evidence_state
    for record in records:
        key = record.key
        assert key.guardrails_tree_sha256 == (
            "0cf87eb04e69eb8f7d9bd55a17d9eb8c8219b08f4d70272c400dbb1c12f7e46c"
        )
        assert key.daily_launcher_policy_revision == 4
        selection = dict(
            footer_enabled=key.footer_digest is not None, codemode_enabled=key.codemode_enabled
        )
        assert record.state == CapabilityState.PASSED
        assert state(**selection) == CapabilityState.PASSED
    original = guardrails.load_guardrails_source_manifest()
    assert (
        state(footer_enabled=True, codemode_enabled=True, manifest=original)
        == CapabilityState.UNVERIFIED
    )
    assert (
        state(footer_enabled=True, codemode_enabled=True, surface=Surface.T3_RPC)
        == CapabilityState.UNVERIFIED
    )

    with monkeypatch.context() as patch:
        patch.setattr(guardrails, "PI_DAILY_LAUNCHER_POLICY_REVISION", 3)
        assert state(footer_enabled=True, codemode_enabled=True) == CapabilityState.UNVERIFIED
    with monkeypatch.context() as patch:
        patch.setattr(
            guardrails,
            "PI_DAILY_FOOTER_PIN",
            replace(guardrails.PI_DAILY_FOOTER_PIN, sha256="f" * 64),
        )
        assert state(footer_enabled=True, codemode_enabled=True) == CapabilityState.UNVERIFIED
        assert state(footer_enabled=False, codemode_enabled=True) == CapabilityState.PASSED
    monkeypatch.setattr(
        guardrails,
        "GUARDRAILS_FORCED_LOADER_ENV",
        dict(guardrails.GUARDRAILS_FORCED_LOADER_ENV) | {"JITI_FS_CACHE": "1"},
    )
    assert state(footer_enabled=False, codemode_enabled=False) == CapabilityState.UNVERIFIED
