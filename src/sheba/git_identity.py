"""Read-only Git worktree discovery and copy-safe clone grant identity."""

from __future__ import annotations

import errno
import os
import stat
from pathlib import Path

from sheba.safeio import (
    atomic_write_bytes,
    reject_protected_path,
    safe_read_bytes,
    safe_read_text,
    safe_stat,
)
from sheba.types import (
    HEX32_RE,
    CloneGrant,
    CloneIdentityRecord,
    CloneOverride,
    ConflictOrDeniedError,
    ExitCode,
    InvalidInputError,
    PathError,
    WorktreeIdentity,
)

CLONE_ID_FILENAME = "sheba-clone-id"
_NON_IO_ERRNOS = frozenset(
    {
        errno.ENOENT,
        errno.EACCES,
        errno.EISDIR,
        errno.ELOOP,
        errno.EMLINK,
        errno.ENAMETOOLONG,
        errno.ENOTDIR,
        errno.EPERM,
    }
)


def _lstat(path: Path) -> os.stat_result | None:
    try:
        return path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno not in _NON_IO_ERRNOS:
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        raise PathError("Git directory metadata is inaccessible") from None


def _directory_stat(path: Path) -> os.stat_result | None:
    info = _lstat(path)
    return info if info is not None and stat.S_ISDIR(info.st_mode) else None


def _resolve_pointer(directory: Path, contents: str) -> Path | None:
    # Git trims line endings and preserves spaces in paths.
    target = contents.rstrip("\r\n")
    if not target or "\0" in target:
        return None
    reject_protected_path(directory, target)
    joined = os.path.join(directory, target)
    try:
        os.stat(joined)
        resolved = Path(os.path.realpath(joined, strict=True))
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        if exc.errno not in _NON_IO_ERRNOS:
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        raise PathError("Git path target is inaccessible") from None
    reject_protected_path(resolved)
    return resolved


def _gitfile_target(worktree_root: Path) -> Path | None:
    reject_protected_path(worktree_root, ".git")
    raw, _ = safe_read_bytes(worktree_root, ".git")
    contents = os.fsdecode(raw)
    prefix = "gitdir: "
    if not contents.startswith(prefix):
        return None
    return _resolve_pointer(worktree_root, contents[len(prefix) :])


def _common_dir(git_dir: Path) -> Path | None:
    reject_protected_path(git_dir, "commondir")
    try:
        raw, _ = safe_read_bytes(git_dir, "commondir")
    except FileNotFoundError:
        return git_dir
    return _resolve_pointer(git_dir, os.fsdecode(raw))


def _reverse_gitdir_matches(git_dir: Path, dot_git: Path) -> bool:
    reject_protected_path(git_dir, "gitdir")
    try:
        raw, _ = safe_read_bytes(git_dir, "gitdir")
        return _resolve_pointer(git_dir, os.fsdecode(raw)) == dot_git
    except FileNotFoundError:
        return False
    except PathError as exc:
        if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
            raise
        return False


def resolve_worktree_details(cwd: str | Path) -> tuple[WorktreeIdentity, str] | None:
    """Return the worktree identity and canonical Git directory without invoking Git."""
    try:
        if not cwd:
            raise InvalidInputError("cwd must be an existing directory", code="invalid_cwd")
        raw_info = os.stat(cwd)
        if not stat.S_ISDIR(raw_info.st_mode):
            raise InvalidInputError("cwd must be an existing directory", code="invalid_cwd")
        cwd_real = Path(os.path.realpath(cwd, strict=True))
        real_info = os.stat(cwd_real)
        if not stat.S_ISDIR(real_info.st_mode) or not os.path.samestat(raw_info, real_info):
            raise InvalidInputError("cwd must be an existing directory", code="invalid_cwd")
    except OSError as exc:
        if exc.errno not in _NON_IO_ERRNOS:
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        raise InvalidInputError("cwd must be an existing directory", code="invalid_cwd") from None
    except ValueError:
        raise InvalidInputError("cwd must be an existing directory", code="invalid_cwd") from None

    for worktree_root in (cwd_real, *cwd_real.parents):
        dot_git = worktree_root / ".git"
        reject_protected_path(dot_git)
        info = _lstat(dot_git)
        if info is None:
            continue
        is_gitfile = not stat.S_ISDIR(info.st_mode)
        git_dir = _gitfile_target(worktree_root) if is_gitfile else dot_git
        if git_dir is None or _directory_stat(git_dir) is None:
            return None

        # Git's HEAD and common metadata distinguish a repository from an empty .git directory.
        common_dir = _common_dir(git_dir)
        common_info = _directory_stat(common_dir) if common_dir is not None else None
        reject_protected_path(git_dir, "HEAD")
        if (
            common_dir is None
            or common_info is None
            or safe_stat(git_dir, "HEAD") is None
            or _directory_stat(common_dir / "objects") is None
            or _directory_stat(common_dir / "refs") is None
        ):
            if is_gitfile:
                return None
            continue
        if cwd_real.is_relative_to(common_dir):
            return None

        is_linked_worktree = git_dir != common_dir
        # Main worktrees require a real .git directory (DESIGN.md); linked worktrees require a
        # verified reverse gitdir pointer back to this canonical .git file.
        reverse_gitdir_valid = (
            (not is_gitfile)
            if not is_linked_worktree
            else (
                is_gitfile
                and git_dir.parent == common_dir / "worktrees"
                and _reverse_gitdir_matches(git_dir, dot_git)
            )
        )
        identity = WorktreeIdentity(
            worktree_root=str(worktree_root),
            is_linked_worktree=is_linked_worktree,
            common_dir_realpath=str(common_dir),
            common_dir_dev=common_info.st_dev,
            common_dir_ino=common_info.st_ino,
            reverse_gitdir_valid=reverse_gitdir_valid,
            git_dir=str(git_dir),
        )
        return identity, identity.git_dir
    return None


def resolve_worktree_identity(cwd: str | Path) -> WorktreeIdentity | None:
    """Return the identity of the containing Git worktree, if any."""
    details = resolve_worktree_details(cwd)
    return details[0] if details is not None else None


def read_clone_id(identity: WorktreeIdentity) -> str | None:
    """Read and validate the clone ID without creating it."""
    try:
        contents, _ = safe_read_text(
            identity.common_dir_realpath, CLONE_ID_FILENAME, require_owner=True, required_mode=0o600
        )
    except FileNotFoundError:
        return None
    clone_id = contents.strip()
    if not HEX32_RE.fullmatch(clone_id):
        raise ConflictOrDeniedError("invalid sheba-clone-id format", code="invalid_clone_id")
    return clone_id


def write_clone_id(identity: WorktreeIdentity, clone_id: str) -> None:
    """Atomically write the ID selected by the caller's grant transaction."""
    if not HEX32_RE.fullmatch(clone_id):
        raise InvalidInputError("invalid sheba-clone-id format", code="invalid_clone_id")
    if not identity.reverse_gitdir_valid:
        raise ConflictOrDeniedError(
            "copied or unregistered linked worktree requires valid git worktree registration "
            "before sheba grant",
            code="copied_linked_worktree",
        )
    atomic_write_bytes(
        identity.common_dir_realpath,
        CLONE_ID_FILENAME,
        (clone_id + "\n").encode("utf-8"),
        mode=0o600,
    )


def generate_clone_id(existing_ids: set[str] | frozenset[str] = frozenset()) -> str:
    """Generate a 32-hex ID distinct from every known ID."""
    from secrets import token_hex

    while True:
        clone_id = token_hex(16)
        if clone_id not in existing_ids:
            return clone_id


def identity_matches_record(
    identity: WorktreeIdentity, common_dir_realpath: str, common_dir_dev: int, common_dir_ino: int
) -> bool:
    """Match the clone binding only for a verified worktree."""
    return identity.reverse_gitdir_valid and (
        identity.common_dir_realpath,
        identity.common_dir_dev,
        identity.common_dir_ino,
    ) == (common_dir_realpath, common_dir_dev, common_dir_ino)


def _matches_binding(identity: WorktreeIdentity, record: CloneGrant | CloneIdentityRecord) -> bool:
    return identity_matches_record(
        identity, record.common_dir_realpath, record.common_dir_dev, record.common_dir_ino
    )


def decide_clone_id_for_grant(
    identity: WorktreeIdentity,
    existing_file_clone_id: str | None,
    clone_identities: dict[str, CloneIdentityRecord],
    grants: dict[str, CloneGrant],
    clone_overrides: dict[str, CloneOverride],
) -> tuple[str, bool]:
    """Select a clone ID and tell the caller whether it needs to be written."""
    if not identity.reverse_gitdir_valid:
        raise ConflictOrDeniedError(
            "copied or unregistered linked worktree cannot be granted; "
            "register a valid git worktree before running sheba grant",
            code="copied_linked_worktree",
        )

    all_known = set(clone_identities) | set(grants) | set(clone_overrides)
    if existing_file_clone_id is None:
        return generate_clone_id(all_known), True
    if existing_file_clone_id not in all_known:
        # An interrupted initial grant can leave a valid ID without any host.toml entry.
        return existing_file_clone_id, False
    if existing_file_clone_id in clone_overrides and existing_file_clone_id not in clone_identities:
        # The active grant alone cannot bind a retained override to this clone.
        return generate_clone_id(all_known), True

    records = [
        record
        for record in (
            clone_identities.get(existing_file_clone_id),
            grants.get(existing_file_clone_id),
        )
        if record is not None
    ]
    if records and all(_matches_binding(identity, record) for record in records):
        return existing_file_clone_id, False
    # A mismatched binding requires an independent ID.
    return generate_clone_id(all_known), True


def verify_clone_for_authorization(
    identity: WorktreeIdentity | None,
    clone_id: str | None,
    clone_identities: dict[str, CloneIdentityRecord],
    grants: dict[str, CloneGrant],
) -> tuple[CloneGrant | None, str | None]:
    """Return the verified active grant or its denial reason."""
    if identity is None:
        return None, "not_in_git_repo"
    if not identity.reverse_gitdir_valid:
        return None, "copied_linked_worktree"
    if clone_id is None:
        return None, "clone_not_granted"

    grant = grants.get(clone_id)
    identity_record = clone_identities.get(clone_id)
    if any(
        record is not None and not _matches_binding(identity, record)
        for record in (grant, identity_record)
    ):
        return None, "copied_clone_identity_mismatch"
    if grant is None:
        return None, "clone_not_granted"
    return grant, None
