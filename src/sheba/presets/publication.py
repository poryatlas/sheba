"""Verified launcher and single v1 row. The entry record alone never conveys ownership."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path

from sheba import safeio, shim_state, shims
from sheba.types import ConflictOrDeniedError, HostId, ShebaError, ShimManifest, ShimRecord

from . import store


def conflict():
    return ConflictOrDeniedError(
        "check the preset launcher and its ownership record", code="preset_launcher_conflict"
    )


@dataclass(frozen=True)
class Target:
    state: Path
    path: Path
    entry: dict
    file: dict | None
    row: dict | None
    collision: bool

    @classmethod
    def read(cls, env: dict, name: str, *, withdrawing: bool = False):
        state = safeio.resolve_state_dir(env)
        path = shim_state.preset_bin_dir(env) / name
        store.guard_roots([path.parent, state])
        entry = store.load_entry(state, name)
        try:
            manifest = shim_state.load_shim_manifest_readonly(state) or ShimManifest()
        except ShebaError as exc:
            if not withdrawing or not entry.get("launcher"):
                raise
            # Authority can be withdrawn from a verified entry even when ownership is
            # unknowable. Refuse every activation or destructive operation in this state.
            return cls(state, path, entry, {"conflict": exc.code}, None, True)
        row = manifest.directories.get(str(path.parent), {}).get(name)
        collision = any(
            name in rows and directory != str(path.parent)
            for directory, rows in manifest.directories.items()
        )
        try:
            data, info = safeio.safe_read_bytes(
                path.parent, path.name, require_owner=True, require_root_mode=0o700
            )
            file = store.file_identity(path, info, safeio.sha256_bytes(data))
        except FileNotFoundError:
            file = None
        except ShebaError as exc:
            # Even a file we cannot inspect must not prevent committing a disablement.
            file = {"conflict": exc.code}
        return cls(state, path, entry, file, asdict(row) if row else None, collision)

    def expected_row(self) -> dict:
        item = self.entry
        launcher = item["launcher"]
        binary = launcher["sheba_bin"]
        script = shim_state.render_preset_launcher(binary, self.path.name, item["installation_id"])
        digest = safeio.sha256_bytes(script)
        identity = launcher["identity"]
        if (
            launcher["path"] != str(self.path)
            or identity["path"] != str(self.path)
            or identity["mode"] != 0o700
            or identity["digest"] != digest
            or launcher["digest"] != digest
        ):
            raise conflict()
        return asdict(ShimRecord(self.path.name, HostId.PI, self.path.name, digest, binary))

    def status(self) -> str:
        if not self.file and not self.row and not self.collision:
            return "absent"
        if (
            not self.collision
            and self.entry.get("launcher")
            and self.file == self.entry["launcher"]["identity"]
            and self.row == self.expected_row()
        ):
            return "verified"
        return "conflict"

    def require_current(self, env, token):
        if (
            self.entry.get("activation") != "active"
            or token != self.entry["installation_id"]
            or self.status() != "verified"
            or shim_state.resolve_sheba_bin(env) != self.row["sheba_bin"]
        ):
            raise conflict()

    def merge(self, *, remove=False):
        """Change just the approved row in the latest locked snapshot."""
        manifest = shim_state.load_shim_manifest_readonly(self.state) or ShimManifest()
        directory, name = str(self.path.parent), self.path.name
        rows = manifest.directories.get(directory, {}).copy()
        current = asdict(rows[name]) if name in rows else None
        expected = self.expected_row()
        if current != self.row or current not in (None, expected):
            raise conflict()
        if remove:
            if self.file is not None:
                raise conflict()
            if not current:
                return
            del rows[name]
        else:
            if self.file != self.entry["launcher"]["identity"] or self.collision:
                raise conflict()
            if current:
                return
            rows[name] = ShimRecord(**expected)
        payload = shims._export_manifest_payload(
            manifest, directory, rows, prune=True, retire_empty=remove
        )
        safeio.atomic_write_bytes(
            self.state, "v1/shims.json", payload, mode=0o600, create_parents=True
        )

    def unlink(self):
        if not self.file:
            return
        if self.status() != "verified":
            raise conflict()
        with safeio.open_publish_dir(self.path.parent, require_exact_mode=0o700) as fd:

            def verify():
                data, info = safeio.safe_read_bytes_at(
                    fd, self.path.name, require_owner=True, required_mode=0o700
                )
                if store.file_identity(self.path, info, safeio.sha256_bytes(data)) != self.file:
                    raise conflict()

            if not safeio.unlink_at(
                fd,
                self.path.name,
                expected_identity=(self.file["device"], self.file["inode"]),
                before_unlink=verify,
            ):
                raise conflict()
