"""Read-only Git worktree discovery and copy-safe clone grant identity."""

from __future__ import annotations

import errno
import os
import re
import stat
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from sheba.safeio import (
    MAX_DATA_FILE_BYTES,
    atomic_write_bytes,
    open_pinned_directory,
    reject_protected_path,
    resolve_existing_dir,
    safe_read_bytes,
    safe_read_bytes_at,
    safe_stat,
    sha256_bytes,
)
from sheba.types import (
    HEX32_RE,
    CloneGrant,
    CloneIdentityRecord,
    CloneOverride,
    ConflictOrDeniedError,
    ExitCode,
    InvalidInputError,
    LoadedConfig,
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


class WorktreeStateKind(StrEnum):
    NOT_IN_GIT = "not_in_git"
    BROKEN_GIT_MARKER = "broken_git_marker"
    VALID_WORKTREE = "valid_worktree"


@dataclass(frozen=True)
class WorktreeState:
    kind: WorktreeStateKind
    identity: WorktreeIdentity | None = None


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


_GIT_OID_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_GIT_REF_FORBIDDEN_CHARS = frozenset(" ~^:?*[\\")


def _is_valid_git_symref_target(ref_name: str) -> bool:
    """Enforce `git-check-ref-format(1)` and `HEAD` `refs/...` rules on a symref target."""
    if not ref_name.startswith("refs/") or ref_name.endswith(("/", ".")):
        return False
    if ".." in ref_name or "@{" in ref_name or ref_name == "@":
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch in _GIT_REF_FORBIDDEN_CHARS for ch in ref_name):
        return False
    parts = ref_name.split("/")
    if len(parts) < 2 or any(not part for part in parts):
        return False
    return not any(part.startswith(".") or part.endswith(".lock") for part in parts)


def _is_valid_git_head_bytes(raw: bytes) -> bool:
    """Validate raw `HEAD` bytes as either a valid `refs/...` symref or a 40/64-hex commit OID."""
    try:
        text = raw.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return False
    if text.endswith("\r\n"):
        text = text[:-2]
    elif text.endswith("\n"):
        text = text[:-1]
    if not text or "\n" in text or "\r" in text or "\0" in text:
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        return False
    if text.startswith("ref: "):
        return _is_valid_git_symref_target(text[5:])
    return bool(_GIT_OID_RE.fullmatch(text))


def _has_valid_git_head(git_dir: str | Path) -> bool:
    """Validate that `HEAD` holds either a valid `refs/...` symref or a 40/64-hex commit OID."""
    try:
        raw, _ = safe_read_bytes(git_dir, "HEAD")
    except FileNotFoundError:
        return False
    except PathError as exc:
        if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
            raise
        return False
    return _is_valid_git_head_bytes(raw)


def _has_valid_git_head_at(git_fd: int) -> bool:
    try:
        raw, _ = safe_read_bytes_at(git_fd, "HEAD", max_bytes=MAX_DATA_FILE_BYTES)
    except FileNotFoundError:
        return False
    except PathError as exc:
        if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
            raise
        return False
    return _is_valid_git_head_bytes(raw)


def _lstat_at(dir_fd: int, name: str) -> os.stat_result | None:
    try:
        return os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno not in _NON_IO_ERRNOS:
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        raise PathError("Git directory metadata is inaccessible") from None


def _is_dir_at(dir_fd: int, name: str) -> bool:
    info = _lstat_at(dir_fd, name)
    return info is not None and stat.S_ISDIR(info.st_mode)


def inspect_worktree_state_at_fd(dir_fd: int, pinned_path: str) -> WorktreeState:
    """Inspect worktree state strictly by walking `..` from an open pinned `dir_fd`.

    Eliminates pathname re-resolution and ABA directory-swap races between authorization and
    execution because `.git` discovery and inode verification stay bound to `dir_fd`.
    """
    reject_protected_path(pinned_path)
    cur_fd = os.dup(dir_fd)
    cur_path = Path(pinned_path)
    visited_inodes: set[tuple[int, int]] = set()
    try:
        while True:
            cur_st = os.fstat(cur_fd)
            visited_inodes.add((cur_st.st_dev, cur_st.st_ino))
            dot_git_path = cur_path / ".git"
            reject_protected_path(dot_git_path)
            try:
                marker = _lstat_at(cur_fd, ".git")
            except PathError as exc:
                if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                    raise
                return WorktreeState(WorktreeStateKind.BROKEN_GIT_MARKER)
            if marker is not None:
                if stat.S_ISDIR(marker.st_mode):
                    git_fd = -1
                    try:
                        git_fd = os.open(
                            ".git",
                            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=cur_fd,
                        )
                        git_st = os.fstat(git_fd)
                        has_head = _has_valid_git_head_at(git_fd)
                        has_commondir = _lstat_at(git_fd, "commondir") is not None
                        has_objects = _is_dir_at(git_fd, "objects")
                        has_refs = _is_dir_at(git_fd, "refs")
                    except PathError as exc:
                        if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                            raise
                        return WorktreeState(WorktreeStateKind.BROKEN_GIT_MARKER)
                    except OSError as exc:
                        if exc.errno not in _NON_IO_ERRNOS:
                            raise PathError(
                                "filesystem operation failed",
                                exit_code=ExitCode.IO_OR_CORRUPT_STATE,
                            ) from None
                        return WorktreeState(WorktreeStateKind.BROKEN_GIT_MARKER)
                    finally:
                        if git_fd >= 0:
                            os.close(git_fd)
                    if (
                        has_commondir
                        or not has_head
                        or not has_objects
                        or not has_refs
                        or (git_st.st_dev, git_st.st_ino) in visited_inodes
                    ):
                        return WorktreeState(WorktreeStateKind.BROKEN_GIT_MARKER)
                    identity = WorktreeIdentity(
                        worktree_root=str(cur_path),
                        is_linked_worktree=False,
                        common_dir_realpath=str(dot_git_path),
                        common_dir_dev=git_st.st_dev,
                        common_dir_ino=git_st.st_ino,
                        reverse_gitdir_valid=True,
                        git_dir=str(dot_git_path),
                    )
                    return WorktreeState(WorktreeStateKind.VALID_WORKTREE, identity)

                if stat.S_ISREG(marker.st_mode):
                    try:
                        raw, _ = safe_read_bytes_at(cur_fd, ".git", max_bytes=MAX_DATA_FILE_BYTES)
                    except (FileNotFoundError, InvalidInputError):
                        return WorktreeState(WorktreeStateKind.BROKEN_GIT_MARKER)
                    except PathError as exc:
                        if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                            raise
                        return WorktreeState(WorktreeStateKind.BROKEN_GIT_MARKER)
                    contents = os.fsdecode(raw)
                    if not contents.startswith("gitdir: "):
                        return WorktreeState(WorktreeStateKind.BROKEN_GIT_MARKER)
                    try:
                        git_dir = _resolve_pointer(cur_path, contents[len("gitdir: ") :])
                        if git_dir is None:
                            return WorktreeState(WorktreeStateKind.BROKEN_GIT_MARKER)
                        with open_pinned_directory(git_dir) as (pinned_git, git_fd):
                            if not _has_valid_git_head_at(git_fd):
                                return WorktreeState(WorktreeStateKind.BROKEN_GIT_MARKER)
                            try:
                                raw_cd, _ = safe_read_bytes_at(
                                    git_fd, "commondir", max_bytes=MAX_DATA_FILE_BYTES
                                )
                            except FileNotFoundError:
                                common_dir = git_dir
                            else:
                                common_dir_opt = _resolve_pointer(git_dir, os.fsdecode(raw_cd))
                                if common_dir_opt is None:
                                    return WorktreeState(WorktreeStateKind.BROKEN_GIT_MARKER)
                                common_dir = common_dir_opt
                            if common_dir == git_dir:
                                # Main worktrees require a real .git directory, not a gitfile.
                                return WorktreeState(WorktreeStateKind.BROKEN_GIT_MARKER)
                            with open_pinned_directory(common_dir) as (pinned_common, common_fd):
                                if (
                                    not _is_dir_at(common_fd, "objects")
                                    or not _is_dir_at(common_fd, "refs")
                                    or (pinned_common.dev, pinned_common.ino) in visited_inodes
                                ):
                                    return WorktreeState(WorktreeStateKind.BROKEN_GIT_MARKER)
                                if (
                                    Path(pinned_git.path).parent
                                    != Path(pinned_common.path) / "worktrees"
                                ):
                                    return WorktreeState(WorktreeStateKind.BROKEN_GIT_MARKER)
                                try:
                                    raw_rev, _ = safe_read_bytes_at(
                                        git_fd, "gitdir", max_bytes=MAX_DATA_FILE_BYTES
                                    )
                                except FileNotFoundError:
                                    return WorktreeState(WorktreeStateKind.BROKEN_GIT_MARKER)
                                rev_target = _resolve_pointer(git_dir, os.fsdecode(raw_rev))
                                rev_st = _lstat(rev_target) if rev_target is not None else None
                                if (
                                    rev_target != dot_git_path
                                    or rev_st is None
                                    or (rev_st.st_dev, rev_st.st_ino)
                                    != (marker.st_dev, marker.st_ino)
                                ):
                                    return WorktreeState(WorktreeStateKind.BROKEN_GIT_MARKER)
                                identity = WorktreeIdentity(
                                    worktree_root=str(cur_path),
                                    is_linked_worktree=True,
                                    common_dir_realpath=pinned_common.path,
                                    common_dir_dev=pinned_common.dev,
                                    common_dir_ino=pinned_common.ino,
                                    reverse_gitdir_valid=True,
                                    git_dir=pinned_git.path,
                                )
                                return WorktreeState(WorktreeStateKind.VALID_WORKTREE, identity)
                    except (InvalidInputError, FileNotFoundError):
                        return WorktreeState(WorktreeStateKind.BROKEN_GIT_MARKER)
                    except PathError as exc:
                        if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                            raise
                        return WorktreeState(WorktreeStateKind.BROKEN_GIT_MARKER)

                return WorktreeState(WorktreeStateKind.BROKEN_GIT_MARKER)

            flags = os.O_DIRECTORY | os.O_CLOEXEC
            try:
                parent_fd = os.open("..", flags | os.O_RDONLY, dir_fd=cur_fd)
            except PermissionError as exc:
                search_flag = getattr(os, "O_PATH", 0) or getattr(os, "O_SEARCH", 0)
                if exc.errno != errno.EACCES or not search_flag:
                    raise
                parent_fd = os.open("..", flags | search_flag, dir_fd=cur_fd)
            cur_fd, child_fd = parent_fd, cur_fd
            os.close(child_fd)
            if os.path.samestat(os.fstat(cur_fd), cur_st):
                return WorktreeState(WorktreeStateKind.NOT_IN_GIT)
            cur_path = cur_path.parent
    except OSError as exc:
        if exc.errno not in _NON_IO_ERRNOS:
            raise PathError(
                "filesystem operation failed", exit_code=ExitCode.IO_OR_CORRUPT_STATE
            ) from None
        raise PathError("Git ancestor directory is inaccessible") from None
    finally:
        os.close(cur_fd)


def inspect_worktree_state(cwd: str | Path) -> WorktreeState:
    """Distinguish ordinary directories from verified worktrees and unusable Git markers."""
    reject_protected_path(cwd)
    canonical = Path(resolve_existing_dir(cwd))
    reject_protected_path(canonical)
    for root in (canonical, *canonical.parents):
        try:
            marker = _lstat(root / ".git")
            if marker is None:
                continue
            if not (stat.S_ISDIR(marker.st_mode) or stat.S_ISREG(marker.st_mode)):
                break
            details = resolve_worktree_details(canonical)
        except FileNotFoundError:
            break
        except PathError as exc:
            if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                raise
            break
        if details is not None:
            identity, git_dir = details
            if (
                identity.worktree_root == str(root)
                and identity.reverse_gitdir_valid
                and _has_valid_git_head(git_dir)
            ):
                return WorktreeState(WorktreeStateKind.VALID_WORKTREE, identity)
        # A malformed nearer marker shadows any enclosing repository.
        break
    else:
        return WorktreeState(WorktreeStateKind.NOT_IN_GIT)
    return WorktreeState(WorktreeStateKind.BROKEN_GIT_MARKER)


def resolve_worktree_identity(cwd: str | Path) -> WorktreeIdentity | None:
    """Return the identity of the containing Git worktree, if any."""
    details = resolve_worktree_details(cwd)
    return details[0] if details is not None else None


def read_clone_id(identity: WorktreeIdentity) -> str | None:
    """Read and validate the clone ID from the exact verified `common_dir` inode."""
    try:
        with open_pinned_directory(identity.common_dir_realpath) as (pinned_common, common_fd):
            if (pinned_common.dev, pinned_common.ino) != (
                identity.common_dir_dev,
                identity.common_dir_ino,
            ):
                raise ConflictOrDeniedError(
                    "Git common directory changed during authorization",
                    code="copied_clone_identity_mismatch",
                )
            raw, _ = safe_read_bytes_at(
                common_fd,
                CLONE_ID_FILENAME,
                require_owner=True,
                required_mode=0o600,
                max_bytes=MAX_DATA_FILE_BYTES,
            )
    except FileNotFoundError:
        return None
    try:
        contents = raw.decode("utf-8", "strict")
    except UnicodeDecodeError:
        raise ConflictOrDeniedError(
            "invalid sheba-clone-id format", code="invalid_clone_id"
        ) from None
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


def preset_worktree_key(cwd: str, config: LoadedConfig) -> dict:
    """Bind smart selection to the verified clone, worktree and Git registration."""
    from sheba.presets import store

    denied = ConflictOrDeniedError(
        "preset review requires a verified, explicitly granted worktree",
        code="preset_worktree_unverified",
    )
    state = inspect_worktree_state(cwd)
    identity = state.identity
    machine = config.machine_config if config is not None else None
    if identity is None or machine is None:
        raise denied
    clone_id = read_clone_id(identity)
    grant, _ = verify_clone_for_authorization(
        identity, clone_id, machine.clone_identities, machine.grants
    )
    if grant is None:
        raise denied
    common = store.directory(identity.common_dir_realpath)
    root = store.directory(identity.worktree_root)
    git_dir = store.directory(identity.git_dir)
    if (
        (common["device"], common["inode"]) != (identity.common_dir_dev, identity.common_dir_ino)
        or inspect_worktree_state(cwd) != state
        or read_clone_id(identity) != clone_id
        or store.directory(identity.worktree_root) != root
        or store.directory(identity.git_dir) != git_dir
    ):
        raise denied
    try:
        for directory in (common, root, git_dir):
            directory["path"].encode("utf-8")
    except UnicodeError:
        raise denied from None
    return {
        "clone_id": clone_id,
        "common_dir": common,
        "root": root,
        "git_dir": git_dir,
        "reverse_registration": True,
        "identity_hint": sha256_bytes(os.fsencode(root["path"])),
    }
