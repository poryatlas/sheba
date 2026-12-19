"""Orchestration for publishing review requests and collecting editor results."""

from __future__ import annotations

import os
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import unicodedata
from collections import deque
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path

from sheba import config, git_identity, mux, policy, safeio
from sheba._process import waitable_children
from sheba.mux import exec_helper
from sheba.mux.base import MuxAdapter, MuxCleanupFailure, PaneId, VisibleRunOutcome
from sheba.review import protocol
from sheba.types import (
    ConflictOrDeniedError,
    ExitCode,
    HostUnavailableError,
    InvalidInputError,
    MachineConfig,
    MissingBindingError,
    MuxBackendId,
    MuxTargetMode,
    PathError,
    ReviewHookMode,
    ReviewPluginConfig,
    ReviewResultStatus,
    ReviewTargetMode,
    ShebaError,
    StateIOError,
    VisibleRunStatus,
    WorktreeIdentity,
)

__all__ = ("DetachedReview", "run_review")

_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_GIT_METADATA_MAX_DEPTH = 8
_WORKTREE_REF_FILES = (
    "HEAD",
    "MERGE_AUTOSTASH",
    "MERGE_HEAD",
    "FETCH_HEAD",
    "ORIG_HEAD",
    "CHERRY_PICK_HEAD",
    "REVERT_HEAD",
    "BISECT_HEAD",
    "REBASE_HEAD",
    "AUTO_MERGE",
)
_GIT_C_QUOTED = re.compile(rb'"((?:[^"\\]|\\(?:["\\]|[0-3][0-7]{2}))*)"')
_GIT_C_ESCAPE = re.compile(rb'\\(["\\]|[0-3][0-7]{2})')
_GITDIR_INCLUDE_PREFIXES = (b"includeif.gitdir:", b"includeif.gitdir/i:")
_LUA_HOOK = "lua require(vim.env.SHEBA_REVIEW_MODULE).open(vim.env.SHEBA_REVIEW_REQUEST)"
_EX_HOOK = (
    "lua vim.cmd({ cmd = vim.env.SHEBA_REVIEW_CMD, args = { vim.env.SHEBA_REVIEW_REQUEST } })"
)


@dataclass(frozen=True)
class DetachedReview:
    """Artifacts transferred to the caller after confirmed mux startup."""

    session_id: str
    target_mode: ReviewTargetMode
    request_path: str
    result_path: str
    pane_id: PaneId


@dataclass(frozen=True)
class OrdinaryReviewReport:
    """The caller's ordinary report when a full review editor is unavailable."""

    report: str = field(repr=False)
    reason: str = "editor_unavailable"


class _FullReviewEditorUnavailable(Exception):
    pass


@dataclass(frozen=True)
class _FullReviewTarget:
    expected: protocol.ReviewSnapshot
    observe: Callable[[protocol.ReviewDiffSpec], protocol.ReviewSnapshot]

    def verify(
        self,
        repo_root: str,
        worktree: safeio.PinnedDirectory,
        diff: protocol.ReviewDiffSpec,
        *,
        for_result: bool,
    ) -> None:
        error = StateIOError if for_result else ConflictOrDeniedError
        expected = self.expected
        if (repo_root, worktree.path, (worktree.dev, worktree.ino), diff) == (
            expected.repo_root,
            expected.worktree_path,
            expected.worktree_identity,
            expected.diff,
        ):
            try:
                observed = self.observe(diff)
            except (ShebaError, OSError, ValueError):
                raise error(
                    "the review target could not be reverified", code="stale_review_target"
                ) from None
            if observed == expected:
                return
        raise error("the verified review target has changed", code="stale_review_target")


@dataclass(frozen=True)
class _GitConfigEntry:
    key: bytes
    value: bytes | None
    include: tuple[str, ...] | None


type _GitConfigFiles = dict[tuple[str, ...], list[_GitConfigEntry]]


@contextmanager
def _directory_at(
    root_fd: int, parts: Sequence[str], *, allow_search_only: bool = False
) -> Iterator[int]:
    """Walk directory components without following symlinks."""
    fd = os.dup(root_fd)
    try:
        for part in parts:
            child_fd = safeio.open_directory_fd(
                part, dir_fd=fd, allow_search_only=allow_search_only
            )
            os.close(fd)
            fd = child_fd
        yield fd
    finally:
        os.close(fd)


def _worktree_literal_exists(root_fd: int, relpath: str) -> bool:
    parts = relpath.split("/")
    fd = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            try:
                child_fd = safeio.open_directory_fd(part, dir_fd=fd, allow_search_only=True)
            except NotADirectoryError:
                info = os.stat(part, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode):
                    raise PathError("review path cannot traverse a symbolic link") from None
                if stat.S_ISDIR(info.st_mode):
                    raise
                return False
            os.close(fd)
            fd = child_fd
        info = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        # A diff or comment can legitimately refer to a deleted path.
        return False
    finally:
        os.close(fd)
    if stat.S_ISLNK(info.st_mode):
        raise PathError("review path cannot be a symbolic link")
    return stat.S_ISREG(info.st_mode)


def verify_worktree_relative_containment(
    worktree_root: str | Path | safeio.PinnedDirectory, relpath: str, *, for_result: bool
) -> bool:
    """Verify existing path components and report whether the literal file exists."""
    try:
        relpath = protocol.normalize_review_relpath(relpath, for_result=for_result)
        if isinstance(worktree_root, safeio.PinnedDirectory) and worktree_root.fd is not None:
            return _worktree_literal_exists(worktree_root.fd, relpath)
        with safeio.open_pinned_directory(worktree_root) as (_, root_fd):
            return _worktree_literal_exists(root_fd, relpath)
    except (PathError, InvalidInputError, OSError, ValueError):
        if for_result:
            raise StateIOError(
                "review comment path is outside the verified worktree or unsafe",
                code="invalid_review_result",
            ) from None
        raise InvalidInputError(
            "review path is outside the verified worktree or unsafe", code="invalid_review_path"
        ) from None


def _read_annotations(
    source: str | None, worktree: safeio.PinnedDirectory
) -> tuple[protocol.ReviewAnnotation, ...]:
    if source is None:
        return ()
    limit = safeio.MAX_DATA_FILE_BYTES
    try:
        if source == "-":
            raw = sys.stdin.buffer.read(limit + 1)
        else:
            # Path drops terminal directory syntax before the regular-file check.
            if source.endswith(("/", "/.")):
                raise PathError("invalid annotations file path")
            path = Path(source)
            safeio.reject_protected_path(worktree.path, source)
            safeio.reject_secret_persisted_paths(source)
            if not path.name or ".." in path.parts or "\0" in source:
                raise PathError("invalid annotations file path")
            if path.is_absolute():
                raw, _ = safeio.safe_read_bytes(path.parent, path.name, max_bytes=limit)
            else:
                assert worktree.fd is not None
                with _directory_at(
                    worktree.fd, path.parts[:-1], allow_search_only=True
                ) as parent_fd:
                    raw, _ = safeio.safe_read_bytes_at(parent_fd, path.name, max_bytes=limit)
    except (PathError, InvalidInputError, OSError, ValueError):
        raise InvalidInputError(
            "invalid or unsafe review annotations input", code="invalid_review_annotations"
        ) from None
    if len(raw) > limit:
        raise InvalidInputError(
            "review annotations exceed the size limit", code="invalid_review_annotations"
        )
    return protocol.parse_annotations_json(raw)


def build_safe_git_env(caller_env: Mapping[str, str]) -> dict[str, str]:
    """Build the minimal environment shared by all review Git subprocesses."""
    env = {
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "true",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_ALLOW_PROTOCOL": "",
    }
    if "PATH" in caller_env:
        env["PATH"] = caller_env["PATH"]
    tmpdir = caller_env.get("TMPDIR")
    if tmpdir is not None:
        with suppress(PathError):
            safeio.reject_protected_path(tmpdir, tmpdir)
            env["TMPDIR"] = tmpdir
    return env


@contextmanager
def _enter_pinned_cwd(fd: int) -> Iterator[None]:
    with ExitStack() as stack:
        saved_cwd = safeio.open_directory_fd(".", allow_search_only=True)
        stack.callback(os.close, saved_cwd)
        os.fchdir(fd)
        stack.callback(os.fchdir, saved_cwd)
        yield


def _run_git(
    argv: Sequence[str],
    env: Mapping[str, str],
    *,
    data: bytes = b"",
    cwd_fd: int | None = None,
    pass_fds: Sequence[int] = (),
) -> subprocess.CompletedProcess[bytes]:
    try:
        with waitable_children(), ExitStack() as stack:
            if cwd_fd is not None:
                stack.enter_context(_enter_pinned_cwd(cwd_fd))
            return subprocess.run(
                argv,
                cwd="/" if cwd_fd is None else None,
                env=env,
                input=data,
                capture_output=True,
                check=False,
                pass_fds=pass_fds,
            )
    except OSError:
        raise HostUnavailableError("could not run Git", code="git_unavailable") from None


def _validate_git_metadata_label(label: str) -> None:
    if (
        not label
        or label.startswith(("~", "%(prefix)"))
        or any(unicodedata.category(char) == "Cc" for char in label)
    ):
        raise PathError("invalid Git metadata path")


def _git_metadata_path(base: Path, label: str) -> Path:
    """Normalize Git's relative pointers after checking components cancelled by '..'."""
    _validate_git_metadata_label(label)
    path = base / label
    safeio.reject_protected_path("/", str(path))
    cursor = Path(path.anchor)
    for part in path.parts[1:]:
        if part == "..":
            # A path like 'link/../file' cannot be interpreted using lexical normalization alone.
            with safeio._directory_fd(cursor, readable_leaf=False) as fd:
                os.stat("..", dir_fd=fd, follow_symlinks=False)
            cursor = cursor.parent
        else:
            cursor /= part
    return cursor


def _open_relative_dir_at(root_fd: int, base: Path, label: str) -> tuple[int, Path]:
    """Walk a relative Git directory pointer strictly from an already pinned descriptor."""
    _validate_git_metadata_label(label)
    if label.startswith("/"):
        raise PathError("expected relative Git directory path")
    raw_parts = [part for part in label.split("/") if part and part != "."]
    logical = base
    fd = os.dup(root_fd)
    try:
        for part in raw_parts:
            logical = logical.parent if part == ".." else (logical / part)
            safeio.reject_protected_path("/", str(logical))
            child_fd = safeio.open_directory_fd(part, dir_fd=fd, allow_search_only=True)
            os.close(fd)
            fd = child_fd
        return fd, logical
    except Exception:
        os.close(fd)
        raise


def _resolve_config_include_in_common(
    common_fd: int, common_dir: Path, parent_rel: tuple[str, ...], label: str
) -> tuple[tuple[str, ...], str]:
    """Resolve a Git config include path strictly relative to the pinned `common_fd`."""
    _validate_git_metadata_label(label)
    if label.endswith("/"):
        raise PathError("Git config include cannot target a directory")
    if label.startswith("/"):
        safeio.reject_protected_path("/", label)
        raw_parts = Path(label).parts
        common_parts = common_dir.parts
        if raw_parts[: len(common_parts)] != common_parts or len(raw_parts) <= len(common_parts):
            raise PathError("Git config include escapes the common directory")
        stack: list[str] = []
        walk_parts = [part for part in raw_parts[len(common_parts) :] if part and part != "."]
    else:
        stack = list(parent_rel)
        walk_parts = [part for part in label.split("/") if part and part != "."]
    if not walk_parts:
        raise PathError("invalid Git config include target")
    for part in walk_parts[:-1]:
        if part == "..":
            if not stack:
                raise PathError("Git config include escapes the common directory")
            # Verify every component cancelled by '..' without following symlinks.
            with _directory_at(common_fd, stack, allow_search_only=True) as fd:
                os.stat("..", dir_fd=fd, follow_symlinks=False)
            stack.pop()
        else:
            stack.append(part)
            safeio.reject_protected_path(common_dir, *stack)
    leaf = walk_parts[-1]
    if leaf in {"", ".", ".."}:
        raise PathError("invalid Git config include target")
    safeio.reject_protected_path(common_dir, *stack, leaf)
    return tuple(stack), leaf


def _promisor_setting(key: bytes, value: bytes, *, bare: bool) -> bool:
    if key == b"extensions.partialclone":
        return True
    if not key.startswith(b"remote."):
        return False
    if key.endswith(b".partialclonefilter"):
        return True
    if key.endswith(b".promisor"):
        # Git also accepts numeric booleans. Treat unfamiliar nonempty values conservatively.
        return bare or (
            value.lower() not in {b"", b"false", b"no", b"off"}
            and re.fullmatch(rb"[+-]?(?:0x)?0+[kmg]?", value, re.IGNORECASE) is None
        )
    return False


def _inspect_git_config(
    git: str,
    env: Mapping[str, str],
    common_dir: Path,
    common_fd: int,
    worktree_config_parent_rel: tuple[str, ...],
    files: _GitConfigFiles | None = None,
) -> bool:
    active: set[tuple[int, int]] = set()
    completed: dict[tuple[int, int], tuple[bool, int]] = {}

    def inspect(parent_rel: tuple[str, ...], name: str, depth: int) -> tuple[bool, int]:
        if depth > _GIT_METADATA_MAX_DEPTH:
            raise PathError("Git config include nesting exceeds the limit")
        try:
            with _directory_at(common_fd, parent_rel, allow_search_only=True) as parent_fd:
                raw, info = safeio.safe_read_bytes_at(
                    parent_fd, name, max_bytes=safeio.MAX_DATA_FILE_BYTES
                )
        except FileNotFoundError:
            return False, 0
        identity = (info.st_dev, info.st_ino)
        if identity in active:
            raise PathError("cyclic Git config include")
        if identity in completed:
            cached_promisor, cached_subtree_depth = completed[identity]
            if depth + cached_subtree_depth > _GIT_METADATA_MAX_DEPTH:
                raise PathError("Git config include nesting exceeds the limit")
            return cached_promisor, cached_subtree_depth
        active.add(identity)
        try:
            parsed = _run_git(
                [git, "config", "--no-includes", "--file", "-", "--null", "--list"], env, data=raw
            )
            if parsed.returncode:
                raise PathError("invalid Git config")
            promisor = False
            max_subtree_depth = 0
            entries = [] if files is not None else None
            for entry in parsed.stdout.split(b"\0"):
                if not entry:
                    continue
                key, separator, value = entry.partition(b"\n")
                folded = key.lower()
                include = None
                if folded == b"include.path" or (
                    folded.startswith(b"includeif.") and folded.endswith(b".path")
                ):
                    target_parent, target_name = _resolve_config_include_in_common(
                        common_fd, common_dir, parent_rel, os.fsdecode(value)
                    )
                    include = (*target_parent, target_name)
                    child_promisor, child_depth = inspect(target_parent, target_name, depth + 1)
                    promisor |= child_promisor
                    max_subtree_depth = max(max_subtree_depth, 1 + child_depth)
                else:
                    promisor |= _promisor_setting(folded, value, bare=not separator)
                if entries is not None:
                    entries.append(_GitConfigEntry(key, value if separator else None, include))
            if files is not None and entries is not None:
                files[(*parent_rel, name)] = entries
            completed[identity] = (promisor, max_subtree_depth)
            return promisor, max_subtree_depth
        finally:
            active.remove(identity)

    try:
        main_promisor, _ = inspect((), "config", 0)
        worktree_promisor, _ = inspect(worktree_config_parent_rel, "config.worktree", 0)
        return main_promisor or worktree_promisor
    except (PathError, InvalidInputError, OSError, ValueError):
        raise ConflictOrDeniedError(
            "unsafe repository Git configuration or include", code="unsafe_git_config_include"
        ) from None


def _unquote_git_alternate(line: bytes) -> str:
    if line.startswith(b'"'):
        match = _GIT_C_QUOTED.fullmatch(line)
        if match is None:
            raise PathError("invalid quoted Git object alternate")

        def unescape(escaped: re.Match[bytes]) -> bytes:
            value = escaped[1]
            return bytes([int(value, 8)]) if len(value) == 3 else value

        line = _GIT_C_ESCAPE.sub(unescape, match[1])
    return os.fsdecode(line)


def _inspect_git_objects(common_fd: int, common_dir: Path) -> bool:
    seen: set[tuple[int, int]] = set()
    promisor = False
    pending: deque[tuple[int, Path, int]] = deque()
    try:
        initial_fd = safeio.open_directory_fd("objects", dir_fd=common_fd, allow_search_only=True)
        pending.append((initial_fd, common_dir / "objects", 0))
        while pending:
            objects_fd, directory, depth = pending.popleft()
            try:
                if depth > _GIT_METADATA_MAX_DEPTH:
                    raise PathError("Git object alternate nesting exceeds the limit")
                info = os.fstat(objects_fd)
                identity = (info.st_dev, info.st_ino)
                if identity in seen:
                    continue
                seen.add(identity)
                try:
                    with _directory_at(objects_fd, ("pack",)) as pack_fd:
                        promisor |= any(name.endswith(".promisor") for name in os.listdir(pack_fd))
                except FileNotFoundError:
                    pass
                try:
                    with _directory_at(objects_fd, ("info",), allow_search_only=True) as info_fd:
                        try:
                            os.lstat("http-alternates", dir_fd=info_fd)
                        except FileNotFoundError:
                            pass
                        else:
                            raise PathError("Git HTTP object alternates are unsafe")
                        raw, _ = safeio.safe_read_bytes_at(
                            info_fd, "alternates", max_bytes=safeio.MAX_DATA_FILE_BYTES
                        )
                except FileNotFoundError:
                    continue
                for line in raw.split(b"\n"):
                    if line and not line.startswith(b"#"):
                        label = _unquote_git_alternate(line)
                        if label.startswith("/"):
                            alternate = _git_metadata_path(directory, label)
                            with safeio._directory_fd(alternate, readable_leaf=False) as alt_fd:
                                pending.append((os.dup(alt_fd), alternate, depth + 1))
                        else:
                            alt_fd, alternate = _open_relative_dir_at(objects_fd, directory, label)
                            pending.append((alt_fd, alternate, depth + 1))
            finally:
                os.close(objects_fd)
    except (PathError, InvalidInputError, OSError, ValueError):
        raise ConflictOrDeniedError(
            "unsafe Git object alternates", code="unsafe_git_alternates"
        ) from None
    finally:
        while pending:
            queued_fd, _, _ = pending.popleft()
            os.close(queued_fd)
    return promisor


def _can_traverse_dev_fd(fd: int) -> bool:
    try:
        st = os.stat(f"/dev/fd/{fd}/.")
        return stat.S_ISDIR(st.st_mode) and os.path.samestat(st, os.fstat(fd))
    except OSError:
        return False


def _require_traversable_git_fds(common_fd: int, git_fd: int) -> None:
    if not (_can_traverse_dev_fd(common_fd) and _can_traverse_dev_fd(git_fd)):
        raise ConflictOrDeniedError(
            "cannot descriptor-pin absolute commondir on this platform", code="broken_git_marker"
        )


def _verify_pinned_dir_pathname(path: str | Path, pinned_fd: int) -> bool:
    try:
        with safeio.open_pinned_directory(path) as (_, current_fd):
            return os.path.samestat(os.fstat(current_fd), os.fstat(pinned_fd))
    except (InvalidInputError, OSError, PathError, StateIOError):
        return False


def _verify_repo_identities(
    worktree_path: str,
    worktree_fd: int,
    repo_root: str,
    repo_root_fd: int,
    common_dir: str,
    common_fd: int,
) -> None:
    if not (
        _verify_pinned_dir_pathname(worktree_path, worktree_fd)
        and _verify_pinned_dir_pathname(repo_root, repo_root_fd)
        and _verify_pinned_dir_pathname(common_dir, common_fd)
    ):
        raise ConflictOrDeniedError(
            "Git worktree or repository directory changed during review",
            code="broken_git_marker",
        )


def _verify_linked_commondir(git_dir: Path, git_fd: int, common_fd: int) -> bool:
    raw_commondir, _ = safeio.safe_read_bytes_at(
        git_fd, "commondir", max_bytes=safeio.MAX_DATA_FILE_BYTES
    )
    commondir_label = os.fsdecode(raw_commondir).rstrip("\r\n")
    abs_commondir = commondir_label.startswith("/")
    if abs_commondir:
        resolved_common = _git_metadata_path(git_dir, commondir_label)
        with safeio.open_pinned_directory(resolved_common) as (_, resolved_fd):
            if not os.path.samestat(os.fstat(resolved_fd), os.fstat(common_fd)):
                raise ConflictOrDeniedError(
                    "linked worktree commondir mismatch", code="broken_git_marker"
                )
    else:
        resolved_fd, _ = _open_relative_dir_at(git_fd, git_dir, commondir_label)
        try:
            if not os.path.samestat(os.fstat(resolved_fd), os.fstat(common_fd)):
                raise ConflictOrDeniedError(
                    "linked worktree commondir mismatch", code="broken_git_marker"
                )
        finally:
            os.close(resolved_fd)
    return abs_commondir


def _verify_linked_registration(
    worktree_path: Path,
    worktree_fd: int,
    git_dir: Path,
    git_fd: int,
    common_fd: int,
    admin_rel: tuple[str, ...],
) -> None:
    try:
        with _directory_at(common_fd, admin_rel, allow_search_only=True) as current_fd:
            if not os.path.samestat(os.fstat(current_fd), os.fstat(git_fd)):
                raise PathError("linked worktree administration directory changed")
        forward, marker = safeio.safe_read_bytes_at(
            worktree_fd, ".git", max_bytes=safeio.MAX_DATA_FILE_BYTES
        )
        reverse, _ = safeio.safe_read_bytes_at(
            git_fd, "gitdir", max_bytes=safeio.MAX_DATA_FILE_BYTES
        )
        prefix = b"gitdir: "
        dot_git = worktree_path / ".git"
        if (
            not forward.startswith(prefix)
            or git_identity._resolve_pointer(worktree_path, os.fsdecode(forward[len(prefix) :]))
            != git_dir
            or git_identity._resolve_pointer(git_dir, os.fsdecode(reverse)) != dot_git
            or not os.path.samestat(os.lstat(dot_git), marker)
        ):
            raise PathError("linked worktree registration changed")
        _verify_linked_commondir(git_dir, git_fd, common_fd)
    except (InvalidInputError, OSError, PathError, StateIOError, ValueError):
        raise ConflictOrDeniedError(
            "Git linked worktree registration changed during review", code="broken_git_marker"
        ) from None


@contextmanager
def _pin_git_directories(
    worktree_fd: int, worktree: WorktreeIdentity
) -> Iterator[tuple[int, int, int, tuple[str, ...], bool]]:
    """Pin `(common_fd, git_fd, repo_root_fd, worktree_config_parent_rel, abs_commondir)`."""
    common = Path(worktree.common_dir_realpath)
    repo_root = common.parent
    with ExitStack() as stack:
        try:
            if not worktree.is_linked_worktree:
                common_fd = os.open(".git", _DIRECTORY_FLAGS, dir_fd=worktree_fd)
                stack.callback(os.close, common_fd)
                common_st = os.fstat(common_fd)
                if (common_st.st_dev, common_st.st_ino) != (
                    worktree.common_dir_dev,
                    worktree.common_dir_ino,
                ):
                    raise ConflictOrDeniedError(
                        "Git common directory changed during review", code="broken_git_marker"
                    )
                try:
                    os.lstat("commondir", dir_fd=common_fd)
                except FileNotFoundError:
                    pass
                else:
                    raise ConflictOrDeniedError(
                        "unexpected commondir in main Git directory", code="broken_git_marker"
                    )
                git_fd = common_fd
                repo_root_fd = worktree_fd
                worktree_config_parent_rel: tuple[str, ...] = ()
                abs_commondir = False
            else:
                if Path(worktree.git_dir).parent != common / "worktrees":
                    raise ConflictOrDeniedError(
                        "linked worktree gitdir is outside common worktrees",
                        code="broken_git_marker",
                    )
                common_pin, common_fd = stack.enter_context(safeio.open_pinned_directory(common))
                if (common_pin.dev, common_pin.ino) != (
                    worktree.common_dir_dev,
                    worktree.common_dir_ino,
                ):
                    raise ConflictOrDeniedError(
                        "Git common directory changed during review", code="broken_git_marker"
                    )
                repo_parent_fd = os.open("..", _DIRECTORY_FLAGS, dir_fd=common_fd)
                stack.callback(os.close, repo_parent_fd)
                _, repo_root_fd = stack.enter_context(safeio.open_pinned_directory(repo_root))
                if not os.path.samestat(os.fstat(repo_parent_fd), os.fstat(repo_root_fd)):
                    raise ConflictOrDeniedError(
                        "Git repository root changed during review", code="broken_git_marker"
                    )
                worktree_config_parent_rel = ("worktrees", Path(worktree.git_dir).name)
                git_fd = stack.enter_context(_directory_at(common_fd, worktree_config_parent_rel))
                abs_commondir = _verify_linked_commondir(Path(worktree.git_dir), git_fd, common_fd)
        except ConflictOrDeniedError:
            raise
        except (PathError, InvalidInputError, OSError, ValueError):
            raise ConflictOrDeniedError(
                "Git repository metadata changed during review", code="broken_git_marker"
            ) from None
        yield common_fd, git_fd, repo_root_fd, worktree_config_parent_rel, abs_commondir


def _git_preflight(
    worktree: WorktreeIdentity,
    common_fd: int,
    worktree_config_parent_rel: tuple[str, ...],
    caller_env: Mapping[str, str],
    caller_cwd: str,
    files: _GitConfigFiles | None = None,
) -> tuple[list[str], dict[str, str]]:
    git = safeio.resolve_executable_in_caller_path(
        "git", caller_env.get("PATH"), caller_cwd, screen_protected=True
    )
    if git is None:
        raise HostUnavailableError("Git is unavailable on caller PATH", code="git_unavailable")
    env = build_safe_git_env(caller_env)
    common = Path(worktree.common_dir_realpath)
    promisor = _inspect_git_config(git, env, common, common_fd, worktree_config_parent_rel, files)
    promisor |= _inspect_git_objects(common_fd, common)
    supports_no_lazy_fetch = _run_git([git, "--no-lazy-fetch", "--version"], env).returncode == 0
    if promisor and not supports_no_lazy_fetch:
        raise HostUnavailableError(
            "git binary lacks --no-lazy-fetch required for partial clones",
            code="git_lazy_fetch_suppression_unavailable",
        )
    argv = [git]
    if supports_no_lazy_fetch:
        argv.append("--no-lazy-fetch")
    argv.extend(
        [
            "--git-dir=.",
            "-c",
            "protocol.allow=never",
            "-c",
            "credential.helper=",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
        ]
    )
    return argv, env


def _git_config_line(key: bytes, value: bytes | None) -> bytes:
    section, _, variable = key.rpartition(b".")
    name, dot, subsection = section.partition(b".")
    if dot:
        subsection = subsection.replace(b"\\", b"\\\\").replace(b'"', b'\\"')
        section = name + b' "' + subsection + b'"'
    line = b"[" + section + b"]\n\t" + variable
    if value is not None:
        value = value.replace(b"\\", b"\\\\").replace(b'"', b'\\"')
        value = value.replace(b"\n", b"\\n").replace(b"\t", b"\\t").replace(b"\b", b"\\b")
        line += b' = "' + value + b'"'
    return line + b"\n"


def _gitdir_probe_key(key: bytes, relative_to: Path) -> bytes:
    condition, _, pattern = key.removesuffix(b".path").partition(b":")
    if not pattern.startswith(b"./"):
        return key
    # An input on stdin has no config pathname. Anchor the literal prefix at the
    # verified source directory and leave the rest of the pattern to Git.
    prefix = re.sub(rb"([\\*?\[])", rb"\\\1", os.fsencode(relative_to) + b"/")
    return condition + b":" + prefix + pattern[2:] + b".path"


def _match_gitdir_includes(
    keys: Sequence[bytes],
    git: str,
    env: dict[str, str],
    common_fd: int,
    git_fd: int,
    scratch: Path,
) -> set[bytes]:
    # The only includes evaluated here point to our marker. In particular, the
    # real config's onbranch rules must not initialize the unpinned ref backend.
    with tempfile.TemporaryFile(dir=scratch) as marker:
        marker.write(b"[sheba]\nmatched\n")
        marker.flush()
        target = f"/dev/fd/{marker.fileno()}".encode("ascii")
        control = _git_config_line(b"include.path", target)
        result = _run_git(
            [
                git,
                "--no-pager",
                "--git-dir=.",
                "--work-tree=.",
                "config",
                "--includes",
                "--file",
                "-",
                "--null",
                "--list",
            ],
            env | {"GIT_COMMON_DIR": f"/dev/fd/{common_fd}"},
            data=control + b"".join(_git_config_line(key, target) for key in keys),
            cwd_fd=git_fd,
            pass_fds=(common_fd, marker.fileno()),
        )
    entries = result.stdout.split(b"\0")
    if result.returncode or entries[1:2] != [b"sheba.matched"]:
        raise ConflictOrDeniedError(
            "cannot evaluate Git worktree config conditions", code="unsafe_git_config_include"
        )
    return {
        entry.partition(b"\n")[0]
        for entry, next_entry in zip(entries[2:], entries[3:], strict=False)
        if next_entry == b"sheba.matched"
    }


@dataclass(frozen=True)
class _GitConfigProjection:
    common_fd: int
    worktree_config_path: str | None
    includes_fd: int


@contextmanager
def _project_gitdir_config(
    files: _GitConfigFiles,
    common: Path,
    worktree_config: tuple[str, ...],
    common_fd: int,
    git_fd: int,
    git: str,
    git_env: dict[str, str],
    env: Mapping[str, str],
) -> Iterator[_GitConfigProjection | None]:
    conditions = {
        (path, entry.key): _gitdir_probe_key(entry.key, common.joinpath(*path[:-1]))
        for path, entries in files.items()
        for entry in entries
        if entry.include is not None and entry.key.startswith(_GITDIR_INCLUDE_PREFIXES)
    }
    if not conditions:
        yield None
        return

    reviews_dir = _resolve_reviews_dir(env)
    matches = _match_gitdir_includes(
        list(dict.fromkeys(conditions.values())), git, git_env, common_fd, git_fd, reviews_dir
    )
    with (
        tempfile.TemporaryDirectory(prefix=".git-config-", dir=reviews_dir) as overlay,
        tempfile.TemporaryDirectory(prefix=".git-includes-", dir=reviews_dir) as includes,
        ExitStack() as stack,
    ):
        overlay_fd = safeio.open_runtime_dir_fd(overlay)
        stack.callback(os.close, overlay_fd)
        includes_fd = safeio.open_runtime_dir_fd(includes)
        stack.callback(os.close, includes_fd)
        projected: dict[tuple[str, ...], str] = {}

        def project(path: tuple[str, ...]) -> str | None:
            if path not in files:
                return None
            if path in projected:
                return projected[path]
            # Preflight checked depth and cycles. Materialize only reachable files,
            # retaining the original order and Git's other includeIf predicates.
            data = bytearray()
            for entry in files[path]:
                key, value = entry.key, entry.value
                if entry.include is not None:
                    probe = conditions.get((path, key))
                    if probe is not None:
                        if probe not in matches:
                            continue
                        key = b"include.path"
                    target = project(entry.include)
                    if target is None:
                        continue
                    value = target.encode("ascii")
                data.extend(_git_config_line(key, value))
            # Pass one pinned directory to Git regardless of the number of siblings.
            # File names are generated locally, independent of repository path labels.
            name = str(len(projected))
            safeio.atomic_write_at(includes_fd, name, bytes(data), mode=0o600, allow_existing=False)
            projected[path] = f"/dev/fd/{includes_fd}/{name}"
            return projected[path]

        # All non-config entries remain anchored at the original common directory.
        for name in os.listdir(common_fd):
            if name != "config":
                os.symlink(f"/dev/fd/{common_fd}/{name}", name, dir_fd=overlay_fd)
        config = project(("config",))
        if config is not None:
            os.symlink(config, "config", dir_fd=overlay_fd)
        yield _GitConfigProjection(overlay_fd, project(worktree_config), includes_fd)


@contextmanager
def _pinned_abs_commondir_git_fd(
    common_fd: int,
    git_fd: int,
    env: Mapping[str, str],
    *,
    worktree_config_path: str | None = None,
) -> Iterator[tuple[int, tuple[int, ...]]]:
    """Create a private 0700 gitdir bound to `common_fd` and `git_fd` via `/dev/fd`."""
    reviews_dir = _resolve_reviews_dir(env)
    reviews_fd = safeio.open_runtime_dir_fd(reviews_dir)
    shim_name = f".gitdir-{secrets.token_hex(12)}"
    shim_created = False
    shim_fd = -1
    try:
        os.mkdir(shim_name, 0o700, dir_fd=reviews_fd)
        shim_created = True
        shim_fd = os.open(shim_name, _DIRECTORY_FLAGS, dir_fd=reviews_fd)
        proc_common = f"/dev/fd/{common_fd}"
        proc_git = f"/dev/fd/{git_fd}"
        _require_traversable_git_fds(common_fd, git_fd)
        pass_fds: tuple[int, ...] = (common_fd, git_fd)
        safeio.atomic_write_at(
            shim_fd,
            "commondir",
            os.fsencode(proc_common) + b"\n",
            mode=0o600,
            allow_existing=False,
        )
        for filename in _WORKTREE_REF_FILES:
            try:
                if filename == "FETCH_HEAD":
                    # Git fetch can record arbitrarily many refs. Copy from the checked
                    # inode into the private shim without buffering the file in memory.
                    safeio.copy_verified_file_into_private_dir(git_fd, shim_fd, filename)
                    continue
                raw, _ = safeio.safe_read_bytes_at(
                    git_fd, filename, max_bytes=safeio.MAX_DATA_FILE_BYTES
                )
            except FileNotFoundError:
                continue
            safeio.atomic_write_at(shim_fd, filename, raw, mode=0o600, allow_existing=False)
        try:
            # Verify config.worktree is a safe regular file, then include it via /dev/fd/{git_fd}
            # so Git preserves its original directory context for relative [include] paths.
            safeio.safe_read_bytes_at(
                git_fd, "config.worktree", max_bytes=safeio.MAX_DATA_FILE_BYTES
            )
        except FileNotFoundError:
            pass
        else:
            worktree_config = worktree_config_path or f"{proc_git}/config.worktree"
            safeio.atomic_write_at(
                shim_fd,
                "config.worktree",
                f"[include]\n\tpath = {worktree_config}\n".encode("ascii"),
                mode=0o600,
                allow_existing=False,
            )
        for subdir in ("logs", "refs"):
            try:
                info = os.lstat(subdir, dir_fd=git_fd)
            except FileNotFoundError:
                continue
            if stat.S_ISDIR(info.st_mode):
                os.symlink(f"{proc_git}/{subdir}", subdir, dir_fd=shim_fd)
        yield shim_fd, pass_fds
    finally:
        if shim_fd >= 0:
            with suppress(OSError):
                for entry in os.listdir(shim_fd):
                    with suppress(OSError):
                        os.unlink(entry, dir_fd=shim_fd)
            os.close(shim_fd)
        if shim_created:
            with suppress(OSError):
                os.rmdir(shim_name, dir_fd=reviews_fd)
        os.close(reviews_fd)


def _git_commit(
    argv: Sequence[str],
    env: Mapping[str, str],
    *,
    cwd_fd: int,
    pass_fds: Sequence[int] = (),
    message: str,
    code: str,
) -> str:
    completed = _run_git(argv, env, cwd_fd=cwd_fd, pass_fds=pass_fds)
    oid = completed.stdout.strip()
    if completed.returncode or re.fullmatch(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})", oid) is None:
        raise InvalidInputError(message, code=code)
    return oid.decode("ascii")


def _check_selected_worktree_ref(ref: str, git_fd: int, common_fd: int) -> None:
    """Screen a selected root ref before native Git evaluates its revision expression."""
    name = re.split(r"\^|~|:|@\{", ref, maxsplit=1)[0]
    prefix, _, tail = name.partition("/")
    with ExitStack() as stack, suppress(FileNotFoundError):
        if prefix == "main-worktree":
            git_fd, name = common_fd, tail
        elif prefix == "worktrees":
            registration, _, name = tail.partition("/")
            if name not in _WORKTREE_REF_FILES or registration in {"", ".", ".."}:
                return
            safeio.reject_protected_path("/", registration)
            git_fd = stack.enter_context(
                _directory_at(common_fd, ("worktrees", registration), allow_search_only=True)
            )
        if name in _WORKTREE_REF_FILES:
            # Git reads the ref. Validate its type and link count without imposing
            # Sheba's payload size limit on multi-record files such as FETCH_HEAD.
            safeio.safe_stat_at(git_fd, name)


def _resolve_review_editor(
    plugin: ReviewPluginConfig,
    machine: MachineConfig,
    caller_env: Mapping[str, str],
    caller_cwd: str,
) -> str:
    if plugin.mode is ReviewHookMode.ARGV_TEMPLATE:
        candidate = plugin.argv_template[0]
    else:
        default_editor = machine.mux.editor_binary if machine.mux is not None else None
        candidate = plugin.nvim_binary or default_editor or "nvim"
    editor = safeio.resolve_executable_in_caller_path(
        candidate, caller_env.get("PATH"), caller_cwd, screen_protected=True
    )
    if editor is None or not os.path.isabs(editor):
        raise HostUnavailableError(
            "host-local review editor is unavailable", code="editor_unavailable"
        )
    return os.path.abspath(editor)


def _editor_command(
    plugin: ReviewPluginConfig,
    machine: MachineConfig,
    caller_env: Mapping[str, str],
    caller_cwd: str,
    request_path: str,
    *,
    executable: str | None = None,
) -> tuple[list[str], dict[str, str]]:
    editor = executable or _resolve_review_editor(plugin, machine, caller_env, caller_cwd)
    if plugin.mode is ReviewHookMode.ARGV_TEMPLATE:
        argv = [
            editor,
            *(request_path if arg == "{request_path}" else arg for arg in plugin.argv_template[1:]),
        ]
        extra_env: dict[str, str] = {}
    else:
        extra_env = {"SHEBA_REVIEW_REQUEST": request_path}
        if plugin.mode is ReviewHookMode.LUA_MODULE:
            assert plugin.module is not None
            extra_env["SHEBA_REVIEW_MODULE"] = plugin.module
            hook = _LUA_HOOK
        else:
            assert plugin.command is not None
            extra_env["SHEBA_REVIEW_CMD"] = plugin.command
            hook = _EX_HOOK
        argv = [editor, "-c", hook, "--"]
    return argv, extra_env


def _run_direct(
    argv: Sequence[str],
    worktree_fd: int,
    env: Mapping[str, str],
    *,
    annotations_from_stdin: bool,
    as_json: bool,
) -> VisibleRunOutcome:
    need_stdin_tty = annotations_from_stdin or not safeio.stream_is_tty(sys.stdin)
    isolate_stdout = as_json or not safeio.stream_is_tty(sys.stdout)
    terminal = subprocess.DEVNULL
    try:
        with waitable_children():
            with ExitStack() as stack:
                if need_stdin_tty or isolate_stdout:
                    with suppress(OSError):
                        terminal = os.open("/dev/tty", os.O_RDWR | os.O_CLOEXEC)
                        stack.callback(os.close, terminal)
                stack.enter_context(_enter_pinned_cwd(worktree_fd))
                child = subprocess.Popen(
                    argv,
                    env=env,
                    stdin=terminal if need_stdin_tty else None,
                    stdout=terminal if isolate_stdout else None,
                    stderr=terminal if isolate_stdout else None,
                )
            returncode = child.wait()
    except OSError as exc:
        return VisibleRunOutcome(
            VisibleRunStatus.SPAWN_FAILED, None, error_code="spawn_failed", error_errno=exc.errno
        )
    if returncode < 0:
        return VisibleRunOutcome(VisibleRunStatus.SIGNALED, None, signal=-returncode)
    return VisibleRunOutcome(VisibleRunStatus.EXITED, None, exit_code=returncode)


def _unlink_review_artifact(dir_fd: int, name: str, expected: os.stat_result) -> None:
    try:
        safeio.unlink_at_if_same_inode(dir_fd, name, expected)
    except PathError as exc:
        # A replacement of an unsafe type is also outside our cleanup ownership.
        if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
            raise


def _finish_review(
    outcome: VisibleRunOutcome,
    request: protocol.ReviewRequest,
    request_path: Path,
    worktree: safeio.PinnedDirectory,
    reviews_fd: int,
    *,
    accept_feedback: Callable[[protocol.ReviewResult], protocol.ReviewResult] | None = None,
) -> protocol.ReviewResult:
    if outcome.status is VisibleRunStatus.SPAWN_FAILED:
        raise HostUnavailableError("failed to launch review editor", code="spawn_failed")
    if outcome.status is VisibleRunStatus.SIGNALED or (
        outcome.status is VisibleRunStatus.EXITED and outcome.exit_code != 0
    ):
        raise StateIOError("review editor exited abnormally", code="editor_failed")
    if outcome.status is not VisibleRunStatus.EXITED:
        raise StateIOError(
            "review session terminated before verification",
            code=outcome.error_code or outcome.status.value,
        )

    _verify_reviews_dir_identity(request_path.parent, reviews_fd)
    result_basename = Path(request.result_path).name
    try:
        raw, result_stat = safeio.safe_read_bytes_at(
            reviews_fd,
            result_basename,
            require_owner=True,
            required_mode=0o600,
            max_bytes=safeio.MAX_DATA_FILE_BYTES,
        )
    except FileNotFoundError:
        _verify_reviews_dir_identity(request_path.parent, reviews_fd)
        return protocol.make_closed_without_result(request.session_id)
    except (InvalidInputError, PathError, StateIOError):
        raise StateIOError(
            "invalid or unsafe review result file", code="invalid_review_result"
        ) from None
    result = protocol.parse_review_result_json(raw, expected_session_id=request.session_id)
    for comment in result.comments:
        verify_worktree_relative_containment(worktree, comment.path, for_result=True)
    if accept_feedback is not None:
        result = accept_feedback(result)
    # Prepare canonical wire output and recheck reviews_dir before accepting or unlinking.
    protocol.serialize_review_result(result)
    _verify_reviews_dir_identity(request_path.parent, reviews_fd)
    _unlink_review_artifact(reviews_fd, result_basename, result_stat)
    return result


def _reject_secret_paths(*paths: str | Path) -> None:
    try:
        safeio.reject_secret_persisted_paths(*paths)
    except (InvalidInputError, PathError):
        raise InvalidInputError(
            "review path contains a credential-shaped component", code="secret_path_rejected"
        ) from None


def _resolve_reviews_dir(env: Mapping[str, str]) -> Path:
    try:
        return safeio.resolve_runtime_subdir(env, "reviews")
    except InvalidInputError as exc:
        if exc.code == "invalid_persisted_path":
            raise InvalidInputError(
                "review path contains a credential-shaped component", code="secret_path_rejected"
            ) from None
        raise


def _verify_reviews_dir_identity(reviews_dir: Path, reviews_fd: int) -> None:
    try:
        current_fd = safeio.open_runtime_dir_fd(reviews_dir)
    except (InvalidInputError, OSError, PathError, StateIOError):
        same = False
    else:
        try:
            same = os.path.samestat(os.fstat(current_fd), os.fstat(reviews_fd))
        finally:
            os.close(current_fd)
    if not same:
        raise StateIOError(
            "review runtime directory changed before editor handoff",
            code="review_dir_changed",
        )


def _launch_review(
    request: protocol.ReviewRequest,
    request_path: Path,
    worktree: safeio.PinnedDirectory,
    argv: Sequence[str],
    child_env: Mapping[str, str],
    scrub_env_names: Sequence[str],
    *,
    target: ReviewTargetMode,
    adapter: MuxAdapter | None,
    wait: bool,
    annotations_from_stdin: bool,
    as_json: bool,
    verify_repo_paths: Callable[[], None],
    report_cleanup_failure: Callable[[MuxCleanupFailure], None] | None,
    full_target: _FullReviewTarget | None = None,
) -> protocol.ReviewResult | DetachedReview:
    payload = protocol.serialize_review_request(request)
    reviews_fd = safeio.open_runtime_dir_fd(request_path.parent)
    try:
        verify_repo_paths()
        request_stat = safeio.atomic_write_at(
            reviews_fd, request_path.name, payload, mode=0o600, allow_existing=False
        )
        transferred = False
        try:
            _verify_reviews_dir_identity(request_path.parent, reviews_fd)
            verify_repo_paths()
            if full_target is not None:
                full_target.verify(request.repo_root, worktree, request.diff, for_result=False)
                verify_repo_paths()
                _verify_reviews_dir_identity(request_path.parent, reviews_fd)
            if adapter is None:
                assert worktree.fd is not None
                outcome = _run_direct(
                    argv,
                    worktree.fd,
                    child_env,
                    annotations_from_stdin=annotations_from_stdin,
                    as_json=as_json,
                )
            elif wait:
                _, outcome = adapter.run_visible(
                    argv,
                    worktree,
                    target_mode=MuxTargetMode(target),
                    wait=True,
                    env=child_env,
                    scrub_env_names=scrub_env_names,
                )
                if outcome is None:
                    raise StateIOError(
                        "review session terminated before verification", code="indeterminate"
                    )
            else:
                open_target = (
                    adapter.open_pane if target is ReviewTargetMode.PANE else adapter.open_window
                )
                pane = open_target(argv, worktree, env=child_env, scrub_env_names=scrub_env_names)
                verify_repo_paths()
                _verify_reviews_dir_identity(request_path.parent, reviews_fd)
                transferred = True
                return DetachedReview(
                    request.session_id, target, str(request_path), request.result_path, pane
                )

            def accept_feedback(result: protocol.ReviewResult) -> protocol.ReviewResult:
                assert full_target is not None
                if result.status is ReviewResultStatus.SUBMITTED:
                    try:
                        verify_repo_paths()
                        full_target.verify(
                            request.repo_root, worktree, request.diff, for_result=True
                        )
                        verify_repo_paths()
                    except ConflictOrDeniedError:
                        raise StateIOError(
                            "the verified review target has changed", code="stale_review_target"
                        ) from None
                return protocol.full_review_feedback(result, full_target.expected)

            try:
                result = _finish_review(
                    outcome,
                    request,
                    request_path,
                    worktree,
                    reviews_fd,
                    accept_feedback=accept_feedback if full_target is not None else None,
                )
            except ShebaError as exc:
                if outcome.cleanup_failure is not None:
                    diagnostic = outcome.cleanup_failure.message
                    exc.hint = f"{exc.hint} {diagnostic}" if exc.hint else diagnostic
                raise
            if outcome.cleanup_failure is not None and report_cleanup_failure is not None:
                report_cleanup_failure(outcome.cleanup_failure)
            return result
        finally:
            if not transferred:
                _unlink_review_artifact(reviews_fd, request_path.name, request_stat)
    finally:
        os.close(reviews_fd)


def run_review(
    cwd: str | Path,
    env: dict[str, str],
    *,
    range_or_path: str | None = None,
    base_ref: str | None = None,
    head_ref: str | None = None,
    paths: Sequence[str] = (),
    grouped_range_ends: Sequence[int] = (),
    focus: str | None = None,
    annotations: str | None = None,
    cli_target: ReviewTargetMode | None = None,
    cli_backend: str | MuxBackendId | None = None,
    wait: bool = False,
    as_json: bool = False,
    caller_cwd: str | Path | None = None,
    launcher_wrapper: Callable[[Sequence[str]], list[str]] | None = None,
    report_cleanup_failure: Callable[[MuxCleanupFailure], None] | None = None,
    _full_target: _FullReviewTarget | None = None,
) -> protocol.ReviewResult | DetachedReview:
    """Authorize a worktree, publish one request, and launch its configured editor."""
    caller_cwd = os.getcwd() if caller_cwd is None else os.path.abspath(caller_cwd)
    with safeio.open_pinned_directory(cwd) as (pinned_cwd, cwd_fd):
        state = git_identity.inspect_worktree_state_at_fd(cwd_fd, pinned_cwd.path)
        if state.identity is None:
            policy.authorize_cwd_for_mux_or_review(
                pinned_cwd.path, None, require_git=True, worktree_state=state
            )
        assert state.identity is not None
        root = state.identity.worktree_root
        depth = len(Path(pinned_cwd.path).relative_to(root).parts)
        with (
            _directory_at(cwd_fd, ("..",) * depth, allow_search_only=True) as ancestor_fd,
            safeio.open_pinned_directory(root) as (worktree, worktree_fd),
        ):
            if not os.path.samestat(os.fstat(ancestor_fd), os.fstat(worktree_fd)):
                raise ConflictOrDeniedError(
                    "Git worktree directory changed during authorization",
                    code="broken_git_marker",
                )
            loaded = config.load_config(pinned_cwd.path, env, worktree_root=worktree.path)
            identity = policy.authorize_cwd_for_mux_or_review(
                pinned_cwd.path, loaded, require_git=True, worktree_state=state
            )
            assert identity is not None
            machine = loaded.machine_config if loaded is not None else None
            plugin = machine.review_plugin if machine is not None else None
            if plugin is None and _full_target is None:
                raise MissingBindingError(
                    "configure [review_plugin] in host.toml", code="missing_review_plugin"
                )
            target = (
                cli_target
                or (plugin.target_mode if plugin is not None else None)
                or ReviewTargetMode.DIRECT
            )
            if target is ReviewTargetMode.DIRECT and cli_backend is not None:
                raise InvalidInputError(
                    "--backend requires a pane or window review target",
                    code="conflicting_review_options",
                )
            scrub = tuple(
                sorted(
                    policy.compute_unauthorized_env_names_for_cwd(
                        pinned_cwd.path, loaded, worktree_state=state
                    )
                )
            )
            repo_root = str(Path(identity.common_dir_realpath).parent)
            _reject_secret_paths(repo_root, worktree.path)

            def literal_exists(path: str) -> bool:
                return verify_worktree_relative_containment(worktree, path, for_result=False)

            with _pin_git_directories(worktree_fd, identity) as (
                common_fd,
                git_fd,
                repo_root_fd,
                worktree_config_parent_rel,
                abs_commondir,
            ):

                def verify_repo_paths() -> None:
                    _verify_repo_identities(
                        worktree.path,
                        worktree_fd,
                        repo_root,
                        repo_root_fd,
                        identity.common_dir_realpath,
                        common_fd,
                    )
                    if identity.is_linked_worktree:
                        _verify_linked_registration(
                            Path(worktree.path),
                            worktree_fd,
                            Path(identity.git_dir),
                            git_fd,
                            common_fd,
                            worktree_config_parent_rel,
                        )

                git_context: tuple[list[str], dict[str, str]] | None = None
                git_config_files: _GitConfigFiles | None = None
                projection: _GitConfigProjection | None = None

                def prepare_git() -> tuple[list[str], dict[str, str]]:
                    nonlocal git_context
                    if git_context is None:
                        git_context = _git_preflight(
                            identity,
                            common_fd,
                            worktree_config_parent_rel,
                            env,
                            caller_cwd,
                            git_config_files,
                        )
                    return git_context

                if not abs_commondir:
                    prepare_git()

                def run_ref_commit(args: Sequence[str], *, message: str, code: str) -> str:
                    nonlocal git_config_files, projection
                    if abs_commondir and git_context is None:
                        # Reject an unpinnable ref lookup before even the Git metadata subprocesses.
                        _require_traversable_git_fds(common_fd, git_fd)
                        git_config_files = {}
                    git_argv, git_env = prepare_git()
                    argv = [*git_argv, *args]
                    if not abs_commondir:
                        return _git_commit(argv, git_env, cwd_fd=git_fd, message=message, code=code)
                    if git_config_files is not None:
                        projection = ref_scope.enter_context(
                            _project_gitdir_config(
                                git_config_files,
                                Path(identity.common_dir_realpath),
                                (*worktree_config_parent_rel, "config.worktree"),
                                common_fd,
                                git_fd,
                                git_argv[0],
                                git_env,
                                env,
                            )
                        )
                        git_config_files = None
                    worktree_config_path = None
                    extra_fds = ()
                    if projection is not None:
                        worktree_config_path = projection.worktree_config_path
                        extra_fds = (projection.common_fd, projection.includes_fd)
                        git_env = git_env | {"GIT_COMMON_DIR": f"/dev/fd/{projection.common_fd}"}
                    with _pinned_abs_commondir_git_fd(
                        common_fd, git_fd, env, worktree_config_path=worktree_config_path
                    ) as (shim_fd, pass_fds):
                        return _git_commit(
                            argv,
                            git_env,
                            cwd_fd=shim_fd,
                            pass_fds=(*pass_fds, *extra_fds),
                            message=message,
                            code=code,
                        )

                def verify_ref(ref: str) -> str:
                    if not abs_commondir or "/" in ref:
                        _check_selected_worktree_ref(ref, git_fd, common_fd)
                    return run_ref_commit(
                        ["rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"],
                        message="cannot resolve review Git ref",
                        code="invalid_git_ref",
                    )

                def merge_base(base: str, head: str) -> str:
                    for ref in (base, head):
                        if not abs_commondir or "/" in ref:
                            _check_selected_worktree_ref(ref, git_fd, common_fd)
                    return run_ref_commit(
                        ["merge-base", "--", base, head],
                        message="cannot resolve review merge base",
                        code="invalid_git_range",
                    )

                with ExitStack() as ref_scope:
                    diff = protocol.resolve_diff_selector(
                        range_or_path,
                        base_ref=base_ref,
                        head_ref=head_ref,
                        paths=paths,
                        grouped_range_ends=grouped_range_ends,
                        literal_exists=literal_exists,
                        resolve_merge_base=merge_base,
                        verify_ref=verify_ref,
                    )
                # Non-ref selectors still require the same metadata preflight.
                prepare_git()
                executable = None
                if _full_target is not None:
                    verify_repo_paths()
                    _full_target.verify(repo_root, worktree, diff, for_result=False)
                    if machine is None or plugin is None:
                        raise _FullReviewEditorUnavailable
                    try:
                        executable = _resolve_review_editor(plugin, machine, env, caller_cwd)
                    except HostUnavailableError as exc:
                        if exc.code != "editor_unavailable":
                            raise
                        raise _FullReviewEditorUnavailable from None
                assert machine is not None and plugin is not None
                focus_spec = (
                    protocol.parse_focus_spec(focus, literal_exists=literal_exists)
                    if focus is not None
                    else None
                )
                notes = _read_annotations(annotations, worktree)
                for path in diff.paths:
                    literal_exists(path)
                if focus_spec is not None:
                    literal_exists(focus_spec.path)
                for note in notes:
                    literal_exists(note.path)
                    if _full_target is not None and not _full_target.expected.contains(note):
                        raise InvalidInputError(
                            "review annotation does not match a verified diff line",
                            code="invalid_review_annotations",
                        )

                reviews_dir = _resolve_reviews_dir(env)
                session_id = f"rev_{secrets.token_hex(12)}"
                request_path = reviews_dir / f"{session_id}.request.json"
                result_path = reviews_dir / f"{session_id}.result.json"
                _reject_secret_paths(repo_root, worktree.path, request_path, result_path)
                request = protocol.ReviewRequest(
                    1,
                    session_id,
                    repo_root,
                    worktree.path,
                    diff,
                    focus_spec,
                    notes,
                    str(result_path),
                )
                argv, extra_env = _editor_command(
                    plugin, machine, env, caller_cwd, str(request_path), executable=executable
                )
                clean_caller_env = {
                    key: value for key, value in env.items() if not key.startswith("SHEBA_REVIEW_")
                }
                child_env = exec_helper.build_child_launch_env(
                    clean_caller_env, extra_env=extra_env, scrub_env_names=scrub
                )
                adapter = None
                if target is not ReviewTargetMode.DIRECT:
                    adapter, _ = mux.create_mux_adapter(
                        cli_backend,
                        machine,
                        env,
                        caller_cwd=caller_cwd,
                        launcher_wrapper=launcher_wrapper,
                    )
                return _launch_review(
                    request,
                    request_path,
                    worktree,
                    argv,
                    child_env,
                    scrub,
                    target=target,
                    adapter=adapter,
                    wait=wait,
                    annotations_from_stdin=annotations == "-",
                    as_json=as_json,
                    verify_repo_paths=verify_repo_paths,
                    report_cleanup_failure=report_cleanup_failure,
                    full_target=_full_target,
                )


def run_full_review(
    cwd: str | Path,
    env: dict[str, str],
    *,
    expected: protocol.ReviewSnapshot,
    observe: Callable[[protocol.ReviewDiffSpec], protocol.ReviewSnapshot],
    ordinary_report: str,
    annotations: str | None = None,
    caller_cwd: str | Path | None = None,
) -> protocol.ReviewResult | OrdinaryReviewReport:
    """Return verified human feedback or the ordinary report when the editor is missing.

    The trusted caller supplies the diff and anchors it presented and a fresh observer
    of those authorized inputs. The v1 request and result carry no added fields.
    """
    try:
        result = run_review(
            cwd,
            env,
            base_ref=expected.diff.base_ref,
            head_ref=expected.diff.head_ref,
            paths=expected.diff.paths,
            annotations=annotations,
            wait=True,
            caller_cwd=caller_cwd,
            _full_target=_FullReviewTarget(expected, observe),
        )
    except _FullReviewEditorUnavailable:
        return OrdinaryReviewReport(ordinary_report)
    assert isinstance(result, protocol.ReviewResult)
    return result
