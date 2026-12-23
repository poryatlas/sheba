"""Verified worktree scope and cross-state continuity for preset review consent."""

from __future__ import annotations

import os
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

from sheba import safeio
from sheba.git_identity import preset_worktree_key as worktree_key
from sheba.presets import store
from sheba.tomledit import read_machine_grant
from sheba.types import CloneGrant, ConflictOrDeniedError, ShebaError, WorktreeIdentity

__all__ = ["current_generation", "worktree_hints", "worktree_key"]

_WITNESS_DIR = "preset-grants"
_FENCE_PREFIX = ".sheba-retired-"
_FENCE_KIND = "sheba-preset-grant-retirement"
_SAFE_IO_FAILURES = (OSError, ShebaError)


def _directory(value: object) -> bool:
    return store.matches(value, store.DIRECTORY)


def _clone(value: object) -> bool:
    return store.matches(value, {"id": store.nonce, "common_dir": _directory})


_MACHINE = {"directory": _directory, "name": lambda value: value == "host.toml"}
_WITNESS = {
    "clone": _clone,
    "machine": lambda value: store.matches(value, _MACHINE),
    "state_root": store.digest,
    "generation": store.nonce,
    "grant_fingerprint": store.digest,
}
_GENERATION = {
    "id": store.nonce,
    "clone": _clone,
    "grant_fingerprint": store.digest,
    "state_root": _directory,
    "witness": lambda value: store.matches(
        value,
        {
            "machine": lambda machine: store.matches(machine, _MACHINE),
            "digest": store.digest,
        },
    ),
}
_FENCE = {
    "kind": lambda value: value == _FENCE_KIND,
    "clone_id": store.nonce,
    "operation_id": store.nonce,
}


def worktree_hints(cwd: str) -> tuple[str, ...]:
    """Find a former selection by path even when its Git proof has become stale."""
    root = Path(safeio.resolve_existing_dir(cwd))
    hints = []
    for path in (root, *root.parents):
        hints.append(safeio.sha256_bytes(os.fsencode(path)))
        # Even a broken nested repository marks a different authority boundary.
        try:
            (path / ".git").lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise ConflictOrDeniedError(
                "cannot identify worktree boundary", code="preset_review_stale"
            ) from exc
        break
    return tuple(hints)


def _clone_ref(clone_id: str, identity: CloneGrant | WorktreeIdentity) -> dict:
    return {
        "id": clone_id,
        "common_dir": {
            "path": identity.common_dir_realpath,
            "device": identity.common_dir_dev,
            "inode": identity.common_dir_ino,
        },
    }


def _grant_fingerprint(grant: CloneGrant) -> str:
    return store.fingerprint(
        {
            "clone": _clone_ref(grant.clone_id, grant),
            "scopes": sorted(set(grant.scopes)),
            "timestamp": grant.granted_at,
        }
    )


def _machine_ref(machine_path: Path) -> dict:
    if machine_path.name != "host.toml":
        raise ConflictOrDeniedError(
            "preset Machine location is unverifiable", code="preset_machine"
        )
    return {"directory": store.directory(machine_path.parent), "name": machine_path.name}


def _generation_dir(state_dir: Path) -> Path:
    return state_dir / "v1" / "presets" / "grants"


def _paths(state_dir: Path, machine_path: Path, clone_id: str) -> tuple[Path, Path, Path]:
    if not store.nonce(clone_id):
        raise ConflictOrDeniedError("invalid preset grant identity", code="preset_grant_identity")
    return (
        _generation_dir(state_dir) / f"{clone_id}.json",
        machine_path.parent / _WITNESS_DIR / f"{clone_id}.json",
        machine_path.parent / f"{_FENCE_PREFIX}{clone_id}",
    )


@dataclass(frozen=True)
class _Record:
    values: dict
    stat: os.stat_result


def _read_at(fd: int, name: str, shape: store.Shape) -> _Record:
    raw, info = safeio.safe_read_bytes_at(fd, name, require_owner=True, required_mode=0o600)
    return _Record(store.check_record(store.decode(raw), shape), info)


def _read_record(path: Path, shape: store.Shape) -> _Record | None:
    try:
        with safeio.open_publish_dir(path.parent, require_exact_mode=0o700) as fd:
            return _read_at(fd, path.name, shape)
    except FileNotFoundError:
        return None


def _unlink_record(path: Path, shape: store.Shape, record: _Record) -> None:
    with safeio.open_publish_dir(path.parent, require_exact_mode=0o700) as fd:
        verified = _read_at(fd, path.name, shape)
        if (
            verified.values != record.values
            or not os.path.samestat(verified.stat, record.stat)
            or not safeio.unlink_at_if_same_inode(fd, path.name, verified.stat)
        ):
            raise ConflictOrDeniedError(
                "preset consent proof changed", code="preset_grant_identity"
            )


def current_generation(
    state_dir: Path, machine_path: Path, grant: CloneGrant, *, create: bool = False
) -> str | None:
    """Verify a grant generation or enroll a fresh one under both caller-held locks."""
    if not grant.scopes:
        return None
    try:
        local_path, witness_path, fence_path = _paths(state_dir, machine_path, grant.clone_id)
        if _present(fence_path):
            return None
        local_root = store.directory(state_dir)
        clone = _clone_ref(grant.clone_id, grant)
        grant_key = _grant_fingerprint(grant)
        machine = _machine_ref(machine_path)
        live = read_machine_grant(machine_path.parent, grant.clone_id)
        if live is None or _grant_fingerprint(live) != grant_key:
            return None
        witness_base = {
            "schema_version": 1,
            "clone": clone,
            "machine": machine,
            "state_root": store.fingerprint(local_root),
            "grant_fingerprint": grant_key,
        }
        local_base = {
            "schema_version": 1,
            "clone": clone,
            "grant_fingerprint": grant_key,
            "state_root": local_root,
        }
        witness = _read_record(witness_path, _WITNESS)
        local = _read_record(local_path, _GENERATION)
        if witness is not None:
            generation = witness.values["generation"]
            expected_local = local_base | {
                "id": generation,
                "witness": {"machine": machine, "digest": store.fingerprint(witness.values)},
            }
            if (
                witness.values == witness_base | {"generation": generation}
                and local is not None
                and local.values == expected_local
            ):
                return generation
            return None
        if not create:
            return None
        if local is not None:
            if (
                local.values["clone"] != clone
                or local.values["state_root"] != local_root
                or local.values["witness"]["machine"] != machine
            ):
                return None
            _unlink_record(local_path, _GENERATION, local)
        generation = store.new_id()
        candidate = store.check_record(witness_base | {"generation": generation}, _WITNESS)
        new_local = store.check_record(
            local_base
            | {
                "id": generation,
                "witness": {"machine": machine, "digest": store.fingerprint(candidate)},
            },
            _GENERATION,
        )
        store.save_record(local_path, new_local, exclusive=True)
        store.save_record(witness_path, candidate, exclusive=True)
        return generation
    except (*_SAFE_IO_FAILURES, UnicodeError):
        return None


def _present(path: Path) -> bool:
    try:
        return safeio.safe_stat(path.parent, path.name) is not None
    except _SAFE_IO_FAILURES:
        return True


def target_has_proof(state_dir: Path, machine_path: Path, clone_id: str) -> bool:
    return any(_present(path) for path in _paths(state_dir, machine_path, clone_id))


@dataclass(frozen=True)
class Retirement:
    """A prepared invalidation and its independently verified cleanup evidence."""

    complete: bool
    fence_path: Path
    fence: _Record | None
    existing_fence: bool = False


def _retirement_record(path: Path, shape: store.Shape) -> tuple[_Record | None, bool]:
    try:
        return _read_record(path, shape), False
    except _SAFE_IO_FAILURES:
        return None, True


def prepare_retirement(
    state_dir: Path,
    machine_path: Path,
    clone_id: str,
    *,
    identity: WorktreeIdentity | None = None,
) -> Retirement:
    """Fence first, and attempt independent witness removal even if fencing fails."""
    local_path, witness_path, fence_path = _paths(state_dir, machine_path, clone_id)
    local, local_failed = _retirement_record(local_path, _GENERATION)
    witness, witness_failed = _retirement_record(witness_path, _WITNESS)
    fence, fence_failed = _retirement_record(fence_path, _FENCE)
    if identity is not None:
        expected = _clone_ref(clone_id, identity)
        if witness is not None and witness.values["clone"] != expected:
            return Retirement(False, fence_path, None)
        if local is not None and local.values["clone"] != expected:
            # Preserve the unrelated local object. A valid shared witness still
            # belongs to the withdrawing clone and must be retired independently.
            local, local_failed = None, True
    if fence is not None and fence.values["clone_id"] != clone_id:
        fence, fence_failed = None, True
    existing_fence = fence is not None
    if fence is None and not fence_failed and (witness is not None or witness_failed):
        with suppress(*_SAFE_IO_FAILURES):
            store.save_record(
                fence_path,
                {"kind": _FENCE_KIND, "clone_id": clone_id, "operation_id": store.new_id()},
                exclusive=True,
            )
        # Publication may report failure after the name becomes visible.
        fence, fence_failed = _retirement_record(fence_path, _FENCE)
        if fence is not None and fence.values["clone_id"] != clone_id:
            fence, fence_failed = None, True
    if witness is not None:
        try:
            if witness.values["clone"]["id"] != clone_id or witness.values[
                "machine"
            ] != _machine_ref(machine_path):
                witness_failed = True
            else:
                _unlink_record(witness_path, _WITNESS, witness)
        except _SAFE_IO_FAILURES:
            witness_failed = True
    if local is not None:
        try:
            if (
                local.values["clone"]["id"] != clone_id
                or local.values["state_root"] != store.directory(state_dir)
                or local.values["witness"]["machine"] != _machine_ref(machine_path)
            ):
                local_failed = True
            else:
                _unlink_record(local_path, _GENERATION, local)
        except _SAFE_IO_FAILURES:
            local_failed = True
    return Retirement(
        not (witness_failed or fence_failed or local_failed), fence_path, fence, existing_fence
    )


def finish_retirement(retirement: Retirement) -> bool:
    """After mutation or reconciliation, clear only a verified completed fence."""
    if not retirement.complete:
        return False
    if retirement.fence is not None:
        try:
            _unlink_record(retirement.fence_path, _FENCE, retirement.fence)
        except _SAFE_IO_FAILURES:
            return False
    return True


def _names(path: Path, *, private: bool) -> tuple[str, ...]:
    try:
        with safeio.open_publish_dir(
            path, require_exact_mode=0o700 if private else None, check_mode=private
        ) as fd:
            return tuple(os.listdir(fd))
    except FileNotFoundError:
        return ()


def retirement_candidates(state_dir: Path, machine_path: Path) -> set[str]:
    """List only reserved local generations, Machine witnesses and retirement markers."""
    if machine_path.name != "host.toml":
        return set()
    machine_dir = machine_path.parent
    from_machine = (
        mark.removeprefix(_FENCE_PREFIX)
        for mark in _names(machine_dir, private=False)
        if mark.startswith(_FENCE_PREFIX)
    )
    from_records = (
        name.removesuffix(".json")
        for directory in (_generation_dir(state_dir), machine_dir / _WITNESS_DIR)
        for name in _names(directory, private=True)
        if name.endswith(".json")
    )
    return {clone_id for clone_id in (*from_machine, *from_records) if store.nonce(clone_id)}


def reconcile_retirements(
    state_dir: Path, machine_path: Path, grants: Mapping[str, CloneGrant]
) -> None:
    """Retire mismatching proof under both locks, including when there are no projections."""
    incomplete = False
    for clone_id in sorted(retirement_candidates(state_dir, machine_path)):
        _, witness_path, fence_path = _paths(state_dir, machine_path, clone_id)
        witness, unsafe = _retirement_record(witness_path, _WITNESS)
        grant = grants.get(clone_id)
        if (
            not unsafe
            and witness is not None
            and grant is not None
            and not _present(fence_path)
            and witness.values["clone"] == _clone_ref(clone_id, grant)
            and witness.values["machine"] == _machine_ref(machine_path)
            and witness.values["grant_fingerprint"] == _grant_fingerprint(grant)
        ):
            continue
        if not finish_retirement(prepare_retirement(state_dir, machine_path, clone_id)):
            incomplete = True
    if incomplete:
        raise ConflictOrDeniedError(
            "preset grant retirement is incomplete", code="preset_retirement_incomplete"
        )
