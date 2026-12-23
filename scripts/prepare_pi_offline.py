"""Offline release rehearsal for Pi Lite r1. Never installs, executes or qualifies a host."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import tarfile
from pathlib import Path

from sheba import safeio
from sheba.presets import inventory, planning, store
from sheba.types import InvalidInputError, ShebaError

# Official v1.10.0 Linux x64 distribution and executable. Keep these independent.
ARCHIVE = "9d3ab63c88f9974b74526b206592f50b2ef6e5858a5016d174a0234b28a6bd82"
EXECUTABLE = "751cbf0ae60a3783a90c9490798cfdd79fa2e49fda1125ea8a87658af6a1b4f2"
# Public release archive checksums, verified against upstream npm integrity metadata.
# No package resolution, package manager invocation or install scripts.
PACKAGES = {
    "@aliou/pi-guardrails": (
        "0.24.2",
        "998b26773673e7c981426b44a8b2ea8b3573b7a59d917ebd097e82181f69a352",
    ),
    "@aliou/pi-utils-settings": (
        "0.24.3",
        "756109a7f752797e26d3d5cfff0119aa15083ce74ba7fd828f1cc60fcec8a6c4",
    ),
    "@aliou/pi-utils-ui": (
        "0.6.1",
        "5cfa5e056244d27834f044033b5a19c8920c0f8388ef0e9ba3b6714f208903ed",
    ),
    "@aliou/sh": (
        "0.4.1",
        "789af7840a0f76393d29d151481f667512e840357736cdaa2f59765b2050e416",
    ),
}
OBJECT = "1f7c494a52cbf30d2138cc4d628af5249ee2fdbecc3f3fff5e92c726c6215b68"
PROVENANCE_NOTICES = {
    ("@aliou/pi-guardrails", "0.24.2"),
    ("@aliou/pi-utils-settings", "0.24.3"),
    ("@aliou/pi-utils-ui", "0.6.1"),
}


def require(ok: bool, code: str) -> None:
    if not ok:
        raise InvalidInputError("offline release input mismatch", code=code)


def archive(fd: int, name: str, expected: str, limit: int):
    # Parse only the exact public bytes. No archive-provided path is extracted to disk.
    raw, _ = safeio.safe_read_bytes_at(fd, name, max_bytes=limit)
    require(safeio.sha256_bytes(raw) == expected, "archive_mismatch")
    return tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz")


def member(path, size=0, executable=False, digest=None):
    return dict(
        path=path,
        type="directory" if digest is None else "file",
        byte_count=size,
        executable=executable,
        digest=digest,
    )


def host_target(fd: int) -> inventory.HostTarget:
    members = []
    with archive(fd, "pi-linux-x64.tar.gz", ARCHIVE, 64 * 1024 * 1024) as bundle:
        for item in bundle:
            if item.name == "pi" and item.isdir():
                continue
            require(item.name.startswith("pi/"), "host_layout")
            path = item.name.removeprefix("pi/")
            if item.isdir():
                members.append(member(path))
            else:
                require(item.isfile(), "host_layout")
                with bundle.extractfile(item) as stream:
                    digest = hashlib.file_digest(stream, "sha256").hexdigest()
                members.append(member(path, item.size, bool(item.mode & 0o111), digest))
    members.sort(key=lambda m: m["path"])
    distribution = inventory.HostDistribution.parse(
        dict(
            schema_version=1,
            archive_digest=ARCHIVE,
            tree_digest=store.fingerprint(members),
            members=members,
        ),
        EXECUTABLE,
    )
    return inventory.HostTarget(
        "pi",
        "1.10.0",
        EXECUTABLE,
        "linux",
        "x86_64",
        inventory.RuntimeIdentity("bun", "1.4.4", EXECUTABLE),
        inventory.RuntimeIdentity("jiti", "2.7.0", EXECUTABLE),
        distribution=distribution,
    )


def component(fd: int) -> tuple[inventory.ComponentObject, dict[str, bytes]]:
    contents = {}
    members = {}
    for package, (version, checksum) in PACKAGES.items():
        filename = f"{package.split('/')[-1]}-{version}.tgz"
        root = f"node_modules/{package}"
        with archive(fd, filename, checksum, safeio.MAX_DATA_FILE_BYTES) as bundle:
            for item in bundle:
                require(item.isfile() and item.name.startswith("package/"), "extension_layout")
                rel = item.name.removeprefix("package/")
                path = f"{root}/{rel}"
                require(
                    item.size <= safeio.MAX_DATA_FILE_BYTES and path not in members,
                    "extension_member",
                )
                with bundle.extractfile(item) as stream:
                    raw = stream.read()
                contents[path] = raw
                members[path] = member(
                    path, item.size, bool(item.mode & 0o111), safeio.sha256_bytes(raw)
                )
                for directory in Path(path).parents:
                    if directory != Path("."):
                        members.setdefault(str(directory), member(str(directory)))
        metadata = json.loads(contents[f"{root}/package.json"])
        require(
            metadata["name"] == package
            and metadata["version"] == version
            and metadata.get("dependencies", {}).keys() <= PACKAGES.keys(),
            "package_metadata",
        )
        if (package, version) in PROVENANCE_NOTICES:
            path = f"{root}/NOTICE"
            require(path not in contents and metadata.get("license") == "MIT", "package_notice")
            raw = (
                "Sheba provenance record (generated locally)\n"
                f"Package: {package}\n"
                f"Version: {version}\n"
                f"Declared license (package.json): {metadata['license']}\n"
                f"Upstream source: {metadata['repository']['url']}\n"
                f"Published archive: https://registry.npmjs.org/{package}/-/{filename}\n"
                f"Archive SHA-256: {checksum}\n"
            ).encode()
            contents[path] = raw
            members[path] = member(path, len(raw), digest=safeio.sha256_bytes(raw))
        else:
            require(bool(contents.get(f"{root}/LICENSE")), "package_notice")
    tree = inventory.ComponentObject.parse(
        store.canonical(dict(schema_version=1, tree_digest=OBJECT, members=list(members.values())))
    )
    return tree, contents


def prepare(archives: Path, host_dir: Path, output: Path | None) -> dict:
    roots = [archives, host_dir]
    store.guard_roots([*roots, output] if output is not None else roots)
    with safeio.open_pinned_directory(archives) as (_, fd):
        target = host_target(fd)
        identity = planning.host_identity(str(host_dir / "pi"), target)
        require(identity is not None, "host_mismatch")
        tree, contents = component(fd)
    if output is not None:
        inventory.publish_source(tree, contents, output, excluded=roots)
        inventory.verify_object(tree, output, excluded=roots)
    return dict(
        schema_version=1,
        host_version=target.host_version,
        host_tree=target.distribution.tree_digest,
        host_members=len(target.distribution.members),
        object_digest=tree.tree_digest,
        files=len(contents),
        bytes=sum(map(len, contents.values())),
        restored=output is not None,
        qualified=False,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--archives", type=Path, required=True)
    parser.add_argument("--host-dir", type=Path, required=True)
    parser.add_argument(
        "--output", type=Path, help="Restore a new --source tree under a private lab directory"
    )
    args = parser.parse_args()
    try:
        report = prepare(
            args.archives.absolute(),
            args.host_dir.absolute(),
            args.output.absolute() if args.output else None,
        )
    except ShebaError as exc:
        print(json.dumps(dict(error=exc.code, qualified=False)))
        return int(exc.exit_code)
    except (OSError, tarfile.TarError, ValueError, KeyError):
        print(json.dumps(dict(error="offline_input_unavailable", qualified=False)))
        return 6
    print(json.dumps(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
