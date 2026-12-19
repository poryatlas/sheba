"""Copy-safe preset scope and cross-state retirement proof."""

from __future__ import annotations

import os
from contextlib import contextmanager

import pytest

from sheba import policy, safeio
from sheba.config import load_config, load_machine_config
from sheba.presets import consent
from sheba.types import ConflictOrDeniedError


@contextmanager
def _coordinated(state, machine):
    with safeio.acquire_state_lock(state), safeio.machine_guard(machine.parent):
        yield


@pytest.fixture
def grant(preset_lab):
    lab = preset_lab
    result = policy.grant_clone(
        lab.worktrees.main, lab.workstation.env, raw_scopes=["model:fixture"]
    )
    config, _ = load_machine_config(lab.workstation.env)
    return config.grants[result.clone_id]


def test_worktree_key_checks_clone_and_distinguishes_siblings(preset_lab, grant):
    lab = preset_lab
    main, linked = lab.worktrees.main, lab.worktrees.linked
    env = lab.workstation.env
    first = consent.worktree_key(str(main), load_config(main, env))
    sibling = consent.worktree_key(str(linked), load_config(linked, env))
    assert first["clone_id"] == sibling["clone_id"] == grant.clone_id
    assert first["common_dir"] == sibling["common_dir"]
    assert first["root"] != sibling["root"]
    assert first["git_dir"] != sibling["git_dir"]
    assert first["reverse_registration"] is sibling["reverse_registration"] is True
    assert first["identity_hint"] != sibling["identity_hint"]
    assert first["identity_hint"] == consent.worktree_hints(str(main))[0]
    assert sibling["identity_hint"] == consent.worktree_hints(str(linked))[0]
    for copied in (lab.worktrees.copy_main(), lab.worktrees.copy_linked()):
        with pytest.raises(ConflictOrDeniedError):
            consent.worktree_key(str(copied), load_config(copied, env))


def test_generation_needs_exact_local_state_and_current_grant(preset_lab, grant):
    lab = preset_lab
    state, other = lab.workstation.sheba_state_dir, lab.alternate_state.sheba_state_dir
    machine = lab.shared_machine
    assert consent.current_generation(state, machine, grant) is None
    assert not (machine.parent / "preset-grants").exists()
    with _coordinated(state, machine):
        generation = consent.current_generation(state, machine, grant, create=True)
    assert generation is not None
    assert consent.current_generation(state, machine, grant) == generation
    assert consent.current_generation(other, machine, grant) is None
    with _coordinated(other, machine):
        assert consent.current_generation(other, machine, grant, create=True) is None
    assert consent.current_generation(state, machine, grant) == generation


def test_generation_check_rejects_a_stale_supplied_grant(preset_lab, grant):
    from sheba.tomledit import commit_host_toml_edits

    lab = preset_lab
    machine, state = lab.shared_machine, lab.workstation.sheba_state_dir
    with _coordinated(state, machine):
        assert consent.current_generation(state, machine, grant, create=True)
    commit_host_toml_edits(machine.parent, remove_tables=[("grants", grant.clone_id)])
    assert consent.current_generation(state, machine, grant) is None
    with _coordinated(state, machine):
        assert consent.current_generation(state, machine, grant, create=True) is None


def test_wildcard_grant_does_not_create_consent_proof(preset_lab):
    lab = preset_lab
    env, machine = lab.workstation, lab.shared_machine
    repo = lab.worktrees.main
    result = policy.grant_clone(repo, env.env)
    config = load_config(repo, env.env)
    assert consent.worktree_key(str(repo), config)["clone_id"] == result.clone_id
    grant = config.machine_config.grants[result.clone_id]
    assert grant.scopes == ("*",)
    assert consent.current_generation(env.sheba_state_dir, machine, grant) is None
    assert not (machine.parent / "preset-grants").exists()


def test_alternate_revoke_forbids_reuse_after_external_restore(preset_lab, grant):
    lab = preset_lab
    state, machine = lab.workstation.sheba_state_dir, lab.shared_machine
    with _coordinated(state, machine):
        original_generation = consent.current_generation(state, machine, grant, create=True)
    assert original_generation
    before = machine.read_bytes()
    result = policy.revoke_clone(lab.worktrees.main, lab.alternate_state.env)
    assert result.status == "revoked" and result.preset_retirement == "retired"
    machine.write_bytes(before)
    assert consent.current_generation(state, machine, grant) is None
    with _coordinated(state, machine):
        assert consent.current_generation(state, machine, grant, create=True) not in {
            None,
            original_generation,
        }


def test_foreign_retirement_marker_continues_to_block_new_authority(preset_lab, grant):
    lab = preset_lab
    state, machine = lab.workstation.sheba_state_dir, lab.shared_machine
    with _coordinated(state, machine):
        assert consent.current_generation(state, machine, grant, create=True)
    marker = machine.parent / f".sheba-retired-{grant.clone_id}"
    marker.write_bytes(b"ambiguous foreign marker\n")
    os.chmod(marker, 0o600)
    assert consent.current_generation(state, machine, grant) is None
    result = policy.revoke_clone(lab.worktrees.main, lab.alternate_state.env)
    assert result.status == "revoked" and result.preset_retirement == "incomplete"
    assert marker.read_bytes() == b"ambiguous foreign marker\n"
    with pytest.raises(ConflictOrDeniedError):
        policy.grant_clone(
            lab.worktrees.main, lab.alternate_state.env, raw_scopes=["model:fixture"]
        )


def test_alternate_grant_replacement_cannot_revive_prior_generation(preset_lab, grant):
    lab = preset_lab
    machine, state = lab.shared_machine, lab.workstation.sheba_state_dir
    with _coordinated(state, machine):
        old_generation = consent.current_generation(state, machine, grant, create=True)
    assert old_generation
    old_machine = machine.read_bytes()
    updated = policy.grant_clone(
        lab.worktrees.main, lab.alternate_state.env, raw_scopes=["model:changed"]
    )
    assert updated.status == "updated" and updated.preset_retirement == "retired"
    machine.write_bytes(old_machine)
    assert consent.current_generation(state, machine, grant) is None


def test_other_state_foreign_generation_cannot_block_shared_retirement(preset_lab, grant):
    import json

    from sheba.presets import store

    lab = preset_lab
    state, machine = lab.workstation.sheba_state_dir, lab.shared_machine
    with _coordinated(state, machine):
        assert consent.current_generation(state, machine, grant, create=True)
    record = json.loads(consent._paths(state, machine, grant.clone_id)[0].read_bytes())
    other, witness, fence = consent._paths(
        lab.alternate_state.sheba_state_dir, machine, grant.clone_id
    )
    record["clone"]["id"] = store.new_id()
    store.save_record(other, record, exclusive=True)
    foreign = other.read_bytes()
    before = machine.read_bytes()
    result = policy.revoke_clone(lab.worktrees.main, lab.alternate_state.env)
    assert result.status == "revoked" and result.preset_retirement == "incomplete"
    assert other.read_bytes() == foreign
    machine.write_bytes(before)
    assert consent.current_generation(state, machine, grant) is None
    assert not witness.exists() and fence.exists()
