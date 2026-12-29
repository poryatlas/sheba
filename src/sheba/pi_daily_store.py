"""Immutable public asset store for first-party Pi Daily distribution files."""

from __future__ import annotations

import errno
import os
import stat
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import suppress
from pathlib import Path, PurePosixPath
from secrets import token_hex

from sheba import safeio
from sheba._safe_write import _fsync_directory, _rename_noreplace_at
from sheba.pi_daily import (
    PI_DAILY_FILES,
    PI_DAILY_MANIFEST_BYTES,
    PI_DAILY_MANIFEST_RELPATH,
    PI_DAILY_MANIFEST_SHA256,
    PiDailyFilePin,
    parse_pi_daily_manifest,
)
from sheba.types import (
    ConflictOrDeniedError,
    ExitCode,
    InvalidInputError,
    LoadedConfig,
    PathError,
    StateIOError,
)

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
_READ_FLAGS = (
    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC
)
_WRITE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC


def _invalid_asset(message: str) -> ConflictOrDeniedError:
    return ConflictOrDeniedError(message, code="pi_daily_asset_invalid")


def pi_daily_distribution_root() -> Path:
    """Return the package-anchored root for Pi Daily v1 distribution files."""
    return Path(__file__).resolve().parent / "data" / "pi-daily" / "v1"


def store_base_root(state_dir: str | Path) -> Path:
    """Return the base directory reserved for Pi Daily immutable public assets."""
    return Path(os.path.abspath(Path(state_dir))) / "pi-daily"


def asset_store_root(state_dir: str | Path) -> Path:
    """Return ``<state_dir>/pi-daily/v1/assets``."""
    return store_base_root(state_dir) / "v1" / "assets"


def planned_asset_path(state_dir: str | Path, relpath: str) -> Path:
    """Return the deterministic sealed path for a pinned Pi Daily distribution asset."""
    pin = PI_DAILY_FILES.get(relpath)
    if pin is None:
        raise _invalid_asset("unknown Pi Daily distribution asset")
    return asset_store_root(state_dir) / pin.sha256 / PurePosixPath(pin.path).name


def _validate_relpath_parts(relpath: str) -> tuple[str, ...]:
    if not relpath or relpath.startswith("/") or "\\" in relpath or "\0" in relpath:
        raise _invalid_asset("invalid Pi Daily asset path")
    parts = tuple(relpath.split("/"))
    if any(not part or part in {".", ".."} or part.startswith(".") for part in parts):
        raise _invalid_asset("invalid Pi Daily asset path segment")
    return parts


def _check_non_writable_ancestors(root: Path) -> None:
    """Reject non-sticky group/other-writable ancestors above the source root."""
    lexical = Path(os.path.abspath(root))
    canonical = Path(safeio.realpath_preserving_io(root))
    seen: set[Path] = set()
    queue: list[Path] = [lexical, canonical]
    symlink_hops = 0
    while queue:
        current = queue.pop()
        if current in seen:
            continue
        seen.add(current)
        try:
            info = os.lstat(current)
        except OSError as exc:
            safeio.reraise_if_io_error(exc)
            raise _invalid_asset("Pi Daily distribution root is unavailable") from None
        if stat.S_ISLNK(info.st_mode):
            symlink_hops += 1
            if symlink_hops > 40:
                raise _invalid_asset("Pi Daily distribution ancestor has too many symlinks")
            try:
                raw_target = os.readlink(current)
            except OSError as exc:
                safeio.reraise_if_io_error(exc)
                raise _invalid_asset("Pi Daily distribution root is unavailable") from None
            target = (
                Path(os.path.abspath(raw_target))
                if os.path.isabs(raw_target)
                else Path(os.path.abspath(current.parent / raw_target))
            )
            queue.append(target)
        else:
            if not stat.S_ISDIR(info.st_mode):
                raise _invalid_asset("Pi Daily distribution root is not a directory")
            mode = stat.S_IMODE(info.st_mode)
            if (mode & 0o022) and not (mode & stat.S_ISVTX):
                raise _invalid_asset("Pi Daily distribution ancestor directory is writable")
        parent = current.parent
        if parent != current and parent not in seen:
            queue.append(parent)


def _open_dir_strict(
    parent_fd: int | None,
    name: str,
    *,
    require_owner: int | None = None,
    exact_mode: int | None = None,
    forbid_go_write: bool = True,
) -> tuple[int, os.stat_result]:
    try:
        if parent_fd is None:
            fd = os.open(name, _DIR_FLAGS)
        else:
            fd = os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
    except FileNotFoundError:
        raise
    except OSError as exc:
        safeio.reraise_if_io_error(exc)
        raise _invalid_asset("unsafe or inaccessible Pi Daily directory") from None
    try:
        info = os.fstat(fd)
        mode = stat.S_IMODE(info.st_mode)
        if not stat.S_ISDIR(info.st_mode):
            raise _invalid_asset("expected a directory in Pi Daily store")
        if require_owner is not None and info.st_uid != require_owner:
            raise _invalid_asset("Pi Daily directory owner mismatch")
        if exact_mode is not None and mode != exact_mode:
            raise _invalid_asset("Pi Daily directory permission mismatch")
        if forbid_go_write and (mode & 0o022):
            raise _invalid_asset("Pi Daily directory must not be group or world writable")
    except BaseException:
        os.close(fd)
        raise
    return fd, info


def _read_exact_verified(
    dir_fd: int,
    name: str,
    *,
    expected_bytes: int,
    expected_sha256: str,
    require_owner: int | None = None,
    exact_mode: int | None = None,
    forbid_exec: bool = True,
    forbid_go_write: bool = True,
) -> bytes:
    try:
        fd = os.open(name, _READ_FLAGS, dir_fd=dir_fd)
    except OSError as exc:
        safeio.reraise_if_io_error(exc)
        raise _invalid_asset("Pi Daily asset could not be opened safely") from None
    try:
        before = os.fstat(fd)
        mode = stat.S_IMODE(before.st_mode)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise _invalid_asset("Pi Daily asset must be a single-link regular file")
        if require_owner is not None and before.st_uid != require_owner:
            raise _invalid_asset("Pi Daily asset owner mismatch")
        if exact_mode is not None and mode != exact_mode:
            raise _invalid_asset("Pi Daily asset permission mismatch")
        if forbid_go_write and (mode & 0o022):
            raise _invalid_asset("Pi Daily asset must not be group or world writable")
        if forbid_exec and (mode & 0o111):
            raise _invalid_asset("Pi Daily asset must not be executable")
        if before.st_size != expected_bytes:
            raise _invalid_asset("Pi Daily asset size mismatch")

        buf = bytearray()
        limit = expected_bytes + 1
        while len(buf) < limit:
            chunk = os.read(fd, min(64 * 1024, limit - len(buf)))
            if not chunk:
                break
            buf.extend(chunk)
        after = os.fstat(fd)
    except OSError as exc:
        safeio.reraise_if_io_error(exc)
        raise _invalid_asset("Pi Daily asset read failed") from None
    finally:
        os.close(fd)

    try:
        entry_info = os.lstat(name, dir_fd=dir_fd)
    except OSError as exc:
        safeio.reraise_if_io_error(exc)
        raise _invalid_asset("Pi Daily asset vanished during verification") from None

    if not os.path.samestat(before, after) or not os.path.samestat(before, entry_info):
        raise _invalid_asset("Pi Daily asset changed during verification")
    raw = bytes(buf)
    if len(raw) != expected_bytes or safeio.sha256_bytes(raw) != expected_sha256:
        raise _invalid_asset("Pi Daily asset digest mismatch")
    return raw


def _read_distribution_file(
    dist_root: Path,
    relpath: str,
    *,
    expected_bytes: int,
    expected_sha256: str,
) -> bytes:
    parts = _validate_relpath_parts(relpath)
    root_fd, _ = _open_dir_strict(None, str(dist_root))
    fds = [root_fd]
    try:
        cur_fd = root_fd
        for segment in parts[:-1]:
            next_fd, _ = _open_dir_strict(cur_fd, segment)
            fds.append(next_fd)
            cur_fd = next_fd
        return _read_exact_verified(
            cur_fd,
            parts[-1],
            expected_bytes=expected_bytes,
            expected_sha256=expected_sha256,
        )
    except FileNotFoundError:
        raise _invalid_asset("Pi Daily distribution asset is missing") from None
    finally:
        for fd in reversed(fds):
            os.close(fd)


def _iter_verified_assets(
    relpaths: Iterable[str],
    *,
    root: Path | None = None,
    verify_manifest: bool = True,
    snapshots: Mapping[str, bytes] | None = None,
) -> Iterator[tuple[PiDailyFilePin, bytes]]:
    dist_root = None
    manifest_map = None
    for relpath in relpaths:
        pin = PI_DAILY_FILES.get(relpath)
        if pin is None:
            raise _invalid_asset("unknown Pi Daily distribution asset")
        if snapshots is not None and relpath in snapshots:
            raw = snapshots[relpath]
            if len(raw) != pin.bytes or safeio.sha256_bytes(raw) != pin.sha256:
                raise _invalid_asset("Pi Daily snapshot digest mismatch")
        else:
            if dist_root is None:
                dist_root = pi_daily_distribution_root() if root is None else Path(root)
            _check_non_writable_ancestors(dist_root)
            if verify_manifest:
                if manifest_map is None:
                    manifest_raw = _read_distribution_file(
                        dist_root,
                        PI_DAILY_MANIFEST_RELPATH,
                        expected_bytes=PI_DAILY_MANIFEST_BYTES,
                        expected_sha256=PI_DAILY_MANIFEST_SHA256,
                    )
                    manifest = parse_pi_daily_manifest(
                        manifest_raw, expected_sha256=PI_DAILY_MANIFEST_SHA256
                    )
                    manifest_map = {entry.path: entry for entry in manifest.files}
                if manifest_map.get(relpath) != pin:
                    raise _invalid_asset("Pi Daily manifest entry disagrees with pinned asset")
            raw = _read_distribution_file(
                dist_root,
                relpath,
                expected_bytes=pin.bytes,
                expected_sha256=pin.sha256,
            )
        yield pin, raw


def iter_verified_distribution_assets(
    relpaths: Iterable[str], *, root: Path | None = None
) -> Iterator[tuple[PiDailyFilePin, bytes]]:
    """Yield pinned distribution assets for one phase using one verified manifest."""
    return _iter_verified_assets(relpaths, root=root)


def read_verified_distribution_asset(
    relpath: str,
    *,
    root: Path | None = None,
    verify_manifest: bool = True,
) -> bytes:
    """Read and verify one pinned Pi Daily distribution asset into memory."""
    _, raw = next(_iter_verified_assets((relpath,), root=root, verify_manifest=verify_manifest))
    return raw


def _destination_overlaps(first: Path, second: Path) -> bool:
    first_parts = dict.fromkeys(
        (Path(os.path.abspath(first)).parts, Path(safeio.realpath_preserving_io(first)).parts)
    )
    second_parts = dict.fromkeys(
        (Path(os.path.abspath(second)).parts, Path(safeio.realpath_preserving_io(second)).parts)
    )
    for left in first_parts:
        for right in second_parts:
            if safeio.path_parts_overlap(left, right):
                return True
    return False


def guard_store_destination(
    state_dir: str | Path,
    *,
    config: LoadedConfig | None = None,
    env: Mapping[str, str] | None = None,
    denied_roots: Sequence[str] = (),
    shim_dir: str | Path | None = None,
) -> None:
    """Reject Pi Daily store destinations overlapping forbidden or native roots."""
    from sheba.config import resolve_config_dir, resolve_machine_config_path
    from sheba.resources.projections import _destination_overlap_roots
    from sheba.shim_state import preset_bin_dir, resolve_bin_dir

    state = Path(os.path.abspath(Path(state_dir)))
    store = store_base_root(state)
    safeio.reject_secret_persisted_paths(store)
    if safeio.is_inside_any_git_worktree(store):
        raise ConflictOrDeniedError(
            "Pi Daily store destination lies inside a Git worktree",
            code="pi_daily_store_overlap",
        )
    forbidden: list[Path] = [
        state / "projected",
        state / "presets",
        pi_daily_distribution_root(),
        *(Path(root) for root in denied_roots),
        *_destination_overlap_roots(config, env),
    ]
    if shim_dir is not None:
        forbidden.append(Path(shim_dir))
    if env is not None:
        env_dict = dict(env)
        for resolver in (
            lambda: resolve_config_dir(env_dict),
            lambda: resolve_machine_config_path(env_dict),
            lambda: resolve_bin_dir(env_dict, config)[0],
            lambda: preset_bin_dir(env_dict),
        ):
            try:
                forbidden.append(resolver())
            except (
                ValueError,
                InvalidInputError,
                ConflictOrDeniedError,
                PathError,
                OSError,
            ) as exc:
                safeio.reraise_if_io_error(exc)
    # Resolve the store for each forbidden root so later checks can see path changes.
    for root in forbidden:
        if _destination_overlaps(store, root):
            raise ConflictOrDeniedError(
                "Pi Daily store destination overlaps a forbidden root",
                code="pi_daily_store_overlap",
            )


def _verify_sealed_dir_at(
    assets_fd: int,
    pin: PiDailyFilePin,
    expected_uid: int,
) -> None:
    basename = PurePosixPath(pin.path).name
    dir_fd, _ = _open_dir_strict(
        assets_fd,
        pin.sha256,
        require_owner=expected_uid,
        exact_mode=0o500,
    )
    try:
        try:
            with os.scandir(dir_fd) as it:
                names = [entry.name for entry in it]
        except OSError as exc:
            safeio.reraise_if_io_error(exc)
            raise _invalid_asset("Pi Daily sealed directory cannot be listed") from None
        if names != [basename]:
            raise _invalid_asset("Pi Daily sealed directory contains unexpected entries")
        _read_exact_verified(
            dir_fd,
            basename,
            expected_bytes=pin.bytes,
            expected_sha256=pin.sha256,
            require_owner=expected_uid,
            exact_mode=0o400,
        )
    finally:
        os.close(dir_fd)


def verify_sealed_asset_readonly(
    state_dir: str | Path,
    relpath: str,
    *,
    expected_uid: int | None = None,
) -> bool:
    """Verify an already-sealed public asset without creating or modifying files.

    Returns ``False`` if the store path or asset object is absent, ``True`` if it
    is present and matches all ownership, mode, membership, and digest checks, and
    raises ``4 / pi_daily_asset_invalid`` if present and invalid.
    """
    pin = PI_DAILY_FILES.get(relpath)
    if pin is None:
        raise _invalid_asset("unknown Pi Daily distribution asset")
    uid = os.geteuid() if expected_uid is None else expected_uid
    state = Path(os.path.abspath(Path(state_dir)))
    fds: list[int] = []
    try:
        state_fd, _ = _open_dir_strict(None, str(state), require_owner=uid, exact_mode=0o700)
        fds.append(state_fd)
        cur_fd = state_fd
        for segment in ("pi-daily", "v1", "assets"):
            cur_fd, _ = _open_dir_strict(cur_fd, segment, require_owner=uid, exact_mode=0o700)
            fds.append(cur_fd)
        try:
            os.lstat(pin.sha256, dir_fd=cur_fd)
        except FileNotFoundError:
            return False
        _verify_sealed_dir_at(cur_fd, pin, uid)
        return True
    except FileNotFoundError:
        return False
    finally:
        for fd in reversed(fds):
            os.close(fd)


def _open_or_create_private_dir(parent_fd: int | None, name: str, uid: int) -> int:
    try:
        fd, _ = _open_dir_strict(parent_fd, name, require_owner=uid, exact_mode=0o700)
        return fd
    except FileNotFoundError:
        if parent_fd is None:
            os.mkdir(name, 0o700)
        else:
            os.mkdir(name, 0o700, dir_fd=parent_fd)
            _fsync_directory(parent_fd)
        fd, info = _open_dir_strict(
            parent_fd, name, require_owner=uid, exact_mode=None, forbid_go_write=False
        )
        try:
            mode = stat.S_IMODE(info.st_mode)
            if mode == (0o700 | stat.S_ISGID):
                os.fchmod(fd, 0o700)
                info = os.fstat(fd)
            if stat.S_IMODE(info.st_mode) != 0o700:
                raise _invalid_asset("Pi Daily directory permission mismatch")
        except BaseException:
            os.close(fd)
            raise
        return fd


def _entry_exists_at(dir_fd: int, name: str) -> bool:
    try:
        os.lstat(name, dir_fd=dir_fd)
        return True
    except FileNotFoundError:
        return False


def _cleanup_staging_dir(
    assets_fd: int,
    stage_name: str,
    stage_identity: tuple[int, int],
    basename: str,
    file_identity: tuple[int, int] | None,
) -> None:
    try:
        info = os.lstat(stage_name, dir_fd=assets_fd)
        if not stat.S_ISDIR(info.st_mode) or (info.st_dev, info.st_ino) != stage_identity:
            return
        stage_fd = os.open(stage_name, _DIR_FLAGS, dir_fd=assets_fd)
    except OSError:
        return
    try:
        finfo = os.fstat(stage_fd)
        if (finfo.st_dev, finfo.st_ino) != stage_identity:
            return
        if stat.S_IMODE(finfo.st_mode) != 0o700:
            with suppress(OSError):
                os.fchmod(stage_fd, 0o700)
        if file_identity is not None:
            with suppress(OSError):
                child = os.lstat(basename, dir_fd=stage_fd)
                if stat.S_ISREG(child.st_mode) and (child.st_dev, child.st_ino) == file_identity:
                    os.unlink(basename, dir_fd=stage_fd)
    finally:
        os.close(stage_fd)
    with suppress(OSError):
        info = os.lstat(stage_name, dir_fd=assets_fd)
        if stat.S_ISDIR(info.st_mode) and (info.st_dev, info.st_ino) == stage_identity:
            os.rmdir(stage_name, dir_fd=assets_fd)


def _publish_one_asset(
    assets_fd: int,
    pin: PiDailyFilePin,
    raw: bytes,
    uid: int,
) -> None:
    if len(raw) != pin.bytes or safeio.sha256_bytes(raw) != pin.sha256:
        raise _invalid_asset("Pi Daily snapshot digest mismatch")
    if _entry_exists_at(assets_fd, pin.sha256):
        _verify_sealed_dir_at(assets_fd, pin, uid)
        return

    basename = PurePosixPath(pin.path).name
    stage_name = f".stage-{token_hex(8)}"
    os.mkdir(stage_name, 0o700, dir_fd=assets_fd)
    stage_fd = os.open(stage_name, _DIR_FLAGS, dir_fd=assets_fd)
    stage_info = os.fstat(stage_fd)
    stage_identity = (stage_info.st_dev, stage_info.st_ino)
    file_identity: tuple[int, int] | None = None
    committed = False
    try:
        if stat.S_IMODE(stage_info.st_mode) == (0o700 | stat.S_ISGID):
            os.fchmod(stage_fd, 0o700)
            stage_info = os.fstat(stage_fd)
        if stage_info.st_uid != uid or stat.S_IMODE(stage_info.st_mode) != 0o700:
            raise _invalid_asset("Pi Daily staging directory permission mismatch")
        file_fd = os.open(basename, _WRITE_FLAGS, 0o600, dir_fd=stage_fd)
        try:
            finfo = os.fstat(file_fd)
            file_identity = (finfo.st_dev, finfo.st_ino)
            view = memoryview(raw)
            written = 0
            while written < len(view):
                step = os.write(file_fd, view[written:])
                if step <= 0:
                    raise OSError(errno.EIO, "short write")
                written += step
            os.fsync(file_fd)
            os.fchmod(file_fd, 0o400)
        finally:
            os.close(file_fd)
        _fsync_directory(stage_fd)
        os.fchmod(stage_fd, 0o500)
        os.close(stage_fd)
        stage_fd = -1

        try:
            renamed = _rename_noreplace_at(assets_fd, stage_name, pin.sha256)
            if not renamed:
                if _entry_exists_at(assets_fd, pin.sha256):
                    raise OSError(errno.EEXIST, os.strerror(errno.EEXIST))
                os.rename(stage_name, pin.sha256, src_dir_fd=assets_fd, dst_dir_fd=assets_fd)
            committed = True
        except OSError as exc:
            if exc.errno in (errno.EEXIST, errno.ENOTEMPTY):
                raise _invalid_asset("Pi Daily sealed object appeared concurrently") from None
            raise
        _fsync_directory(assets_fd)
    finally:
        if stage_fd >= 0:
            os.close(stage_fd)
        if not committed:
            _cleanup_staging_dir(assets_fd, stage_name, stage_identity, basename, file_identity)


def publish_public_assets_locked(
    state_dir: str | Path,
    relpaths: Sequence[str],
    *,
    config: LoadedConfig | None = None,
    env: Mapping[str, str] | None = None,
    denied_roots: Sequence[str] = (),
    shim_dir: str | Path | None = None,
    effective_uid_fn: Callable[[], int] = os.geteuid,
    snapshots: Mapping[str, bytes] | None = None,
) -> dict[str, Path]:
    """Publish verified first-party public assets into the immutable store under state.lock."""
    if not relpaths:
        return {}
    uid = effective_uid_fn()
    if uid == 0:
        raise ConflictOrDeniedError(
            "root execution is unsupported for writable projections",
            code="root_execution_unsupported_for_writable_projection",
        )
    guard_store_destination(
        state_dir, config=config, env=env, denied_roots=denied_roots, shim_dir=shim_dir
    )
    loaded = list(_iter_verified_assets(dict.fromkeys(relpaths), snapshots=snapshots))

    state = Path(os.path.abspath(Path(state_dir)))
    fds: list[int] = []
    published: dict[str, Path] = {}
    with safeio.scoped_private_umask():
        try:
            with safeio._directory_fd(state, required_mode=0o700, create_root=True) as state_fd:
                cur_fd = state_fd
                for segment in ("pi-daily", "v1", "assets"):
                    cur_fd = _open_or_create_private_dir(cur_fd, segment, uid)
                    fds.append(cur_fd)
                assets_fd = cur_fd
                for pin, raw in loaded:
                    _publish_one_asset(assets_fd, pin, raw, uid)
                    published[pin.path] = (
                        asset_store_root(state) / pin.sha256 / PurePosixPath(pin.path).name
                    )
        except (ConflictOrDeniedError, StateIOError):
            raise
        except PathError as exc:
            if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                raise StateIOError(
                    "Pi Daily asset publication failed", code="pi_daily_asset_io_error"
                ) from None
            raise _invalid_asset("Pi Daily asset publication failed") from None
        except InvalidInputError:
            raise _invalid_asset("Pi Daily store directory is invalid") from None
        except OSError as exc:
            if exc.errno != errno.EROFS and safeio.is_io_oserror(exc):
                raise StateIOError(
                    "Pi Daily asset publication failed", code="pi_daily_asset_io_error"
                ) from None
            raise _invalid_asset("Pi Daily asset publication failed") from None
        finally:
            for fd in reversed(fds):
                os.close(fd)
    return published
