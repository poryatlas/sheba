"""Path overlap regressions for Pi Daily resource discovery."""

from __future__ import annotations

import errno
import os
from itertools import product
from pathlib import Path

import pytest

from sheba import pi_daily_store, safeio
from sheba.hosts import pi
from sheba.types import ConflictOrDeniedError, ExitCode, PathError


def test_absolute_path_parts_overlap_matches_path_containment() -> None:
    paths = tuple(
        Path(os.path.abspath(raw))
        for raw in (
            "/",
            "/store",
            "/store/assets",
            "/store/./assets/cache/..",
            "/store/presets",
            "/store-sibling",
            "//",
            "//store",
            "//store/assets",
            "///store/assets",
        )
    )
    for first, second in product(paths, repeat=2):
        expected = first.is_relative_to(second) or second.is_relative_to(first)
        assert safeio.path_parts_overlap(first.parts, second.parts) == expected, (first, second)


def test_daily_store_overlap_keeps_lexical_and_canonical_paths(tmp_path: Path) -> None:
    env = {"XDG_STATE_HOME": str(tmp_path / "state")}
    store = safeio.resolve_state_dir(env) / "pi-daily"
    store.parent.mkdir(parents=True)
    destination = tmp_path / "real-store"
    destination.mkdir()
    store.symlink_to(destination, target_is_directory=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    (store / "out").symlink_to(outside, target_is_directory=True)
    alias = tmp_path / "candidate-alias"
    alias.symlink_to(destination, target_is_directory=True)

    pi._check_pi_daily_store_overlap((outside, tmp_path / "real-store-sibling"), env)
    for path in (store.parent, store / "out", destination / "missing", alias / "missing"):
        with pytest.raises(ConflictOrDeniedError) as caught:
            pi._check_pi_daily_store_overlap((path,), env)
        assert caught.value.code == "projected_root_reuse_denied"


@pytest.mark.parametrize("store_under_mount", [False, True])
def test_daily_store_overlap_checks_inode_ancestry_in_both_directions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, store_under_mount: bool
) -> None:
    env = {"XDG_STATE_HOME": str(tmp_path / "state")}
    store = safeio.resolve_state_dir(env) / "pi-daily"
    store.mkdir(parents=True)
    mount = tmp_path / "mount"
    mount.mkdir()
    candidate = mount if store_under_mount else mount / "missing"
    original = os.path.samefile

    def samefile(first: Path, second: Path) -> bool:
        mounted = store.parent if store_under_mount else store
        return {first, second} == {mount, mounted} or original(first, second)

    monkeypatch.setattr(os.path, "samefile", samefile)
    with pytest.raises(ConflictOrDeniedError) as caught:
        pi._check_pi_daily_store_overlap((candidate,), env)
    assert caught.value.code == "projected_root_reuse_denied"


def test_daily_store_overlap_observes_hardlink_changes_between_checks(tmp_path: Path) -> None:
    env = {"XDG_STATE_HOME": str(tmp_path / "state")}
    store = safeio.resolve_state_dir(env) / "pi-daily"
    store.parent.mkdir(parents=True)
    store.touch()
    candidate = tmp_path / "other-file"
    candidate.touch()

    pi._check_pi_daily_store_overlap((candidate,), env)
    candidate.unlink()
    candidate.hardlink_to(store)
    with pytest.raises(ConflictOrDeniedError) as caught:
        pi._check_pi_daily_store_overlap((candidate,), env)
    assert caught.value.code == "projected_root_reuse_denied"
    candidate.unlink()
    pi._check_pi_daily_store_overlap((candidate,), env)


@pytest.mark.parametrize("error", [errno.EIO, errno.ESTALE])
def test_daily_store_overlap_surfaces_io_before_reverse_lexical_denial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: int
) -> None:
    env = {"XDG_STATE_HOME": str(tmp_path / "state")}
    store = safeio.resolve_state_dir(env) / "pi-daily"

    def samefile(first: Path, second: Path) -> bool:
        assert (first, second) == (store.parent, store)
        raise OSError(error, "synthetic I/O failure")

    monkeypatch.setattr(os.path, "samefile", samefile)
    with pytest.raises(OSError) as caught:
        pi._check_pi_daily_store_overlap((store.parent,), env)
    assert caught.value.errno == error


def test_projection_overlap_checks_canonical_root_in_both_directions(tmp_path: Path) -> None:
    env = {"XDG_STATE_HOME": str(tmp_path / "state")}
    root = safeio.resolve_state_dir(env) / "projected"
    root.parent.mkdir(parents=True)
    destination = tmp_path / "other-state" / "active"
    destination.mkdir(parents=True)
    root.symlink_to(destination, target_is_directory=True)

    for path in (destination, destination.parent, destination / "missing"):
        assert safeio.paths_overlap_projection_root((path,), env)
    assert not safeio.paths_overlap_projection_root((destination.with_name("active-sibling"),), env)


def test_store_destination_rechecks_canonical_aliases_between_guards(tmp_path: Path) -> None:
    state = tmp_path / "state"
    state.mkdir()
    destination = tmp_path / "real" / "store"
    destination.mkdir(parents=True)
    (state / "pi-daily").symlink_to(destination, target_is_directory=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    alias = tmp_path / "forbidden"
    alias.symlink_to(outside, target_is_directory=True)

    pi_daily_store.guard_store_destination(state, denied_roots=(str(alias),))
    alias.unlink()
    alias.symlink_to(destination.parent, target_is_directory=True)

    for root in (alias, alias / "store" / "missing"):
        with pytest.raises(ConflictOrDeniedError) as caught:
            pi_daily_store.guard_store_destination(state, denied_roots=(str(root),))
        assert caught.value.code == "pi_daily_store_overlap"


def test_store_destination_resolves_store_again_for_each_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = tmp_path / "state"
    state.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    presets = state / "presets"
    presets.mkdir()
    store = state / "pi-daily"
    store.symlink_to(outside, target_is_directory=True)
    realpath = safeio.realpath_preserving_io

    def realpath_then_move_store(path: str | Path, *, strict: bool = False) -> str:
        resolved = realpath(path, strict=strict)
        if path == state / "projected":
            store.unlink()
            store.symlink_to(presets, target_is_directory=True)
        return resolved

    monkeypatch.setattr(safeio, "realpath_preserving_io", realpath_then_move_store)
    with pytest.raises(ConflictOrDeniedError) as caught:
        pi_daily_store.guard_store_destination(state)
    assert caught.value.code == "pi_daily_store_overlap"


def test_store_destination_rejects_lexical_overlap_through_symlink(tmp_path: Path) -> None:
    state = tmp_path / "state"
    store = state / "pi-daily"
    store.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    alias = store / "forbidden"
    alias.symlink_to(outside, target_is_directory=True)

    with pytest.raises(ConflictOrDeniedError) as caught:
        pi_daily_store.guard_store_destination(state, denied_roots=(str(alias),))
    assert caught.value.code == "pi_daily_store_overlap"


@pytest.mark.parametrize("error", [errno.EIO, errno.ESTALE])
def test_store_destination_surfaces_io_before_lexical_denial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: int
) -> None:
    state = tmp_path / "state"
    denied = state / "pi-daily" / "forbidden"
    denied.mkdir(parents=True)
    original = os.lstat

    def lstat(path: str | Path, *args: object, **kwargs: object) -> os.stat_result:
        if path == str(denied):
            raise OSError(error, "synthetic I/O failure")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat)
    with pytest.raises(PathError) as caught:
        pi_daily_store.guard_store_destination(state, denied_roots=(str(denied),))
    assert caught.value.exit_code is ExitCode.IO_OR_CORRUPT_STATE
