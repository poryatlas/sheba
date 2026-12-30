"""Portable preset metadata from the release, independent of local component sources."""

from __future__ import annotations

import json
import os
import re
import stat
import sys
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager, suppress
from dataclasses import asdict, dataclass
from functools import cache, lru_cache
from pathlib import Path
from secrets import token_hex
from shutil import rmtree
from sys import float_info
from types import MappingProxyType
from typing import Literal, cast

from sheba import safeio
from sheba._safe_path import _mkdir_at, _open_verified_directory_at, _redact_os_errors
from sheba._safe_write import _fsync_directory, _rename_noreplace_at
from sheba.presets import catalog_dir
from sheba.presets.store import decode, digest, directory, fingerprint, guard_roots, valid_id
from sheba.types import (
    ConflictOrDeniedError,
    HostUnavailableError,
    InvalidInputError,
    MissingBindingError,
    SkillSnapshot,
    StateIOError,
)

type Mode = Literal["manual", "smart"]

_ROLES = {"manual": ("permissions", "display"), "smart": ("classifier", "permissions", "display")}
_GUARDRAILS = "node_modules/@aliou/pi-guardrails"
_GUARDRAILS_SETTINGS = "node_modules/@aliou/pi-utils-settings"
_GUARDRAILS_UI = "node_modules/@aliou/pi-utils-ui"
_GUARDRAILS_SH = "node_modules/@aliou/sh"
_GUARDRAILS_ENTRYPOINTS = (
    "extensions/guardrails/index.ts",
    "extensions/permission-gate/index.ts",
)
_RESTRICTIONS = {"offline", "no-resource-projection", "explicit-extensions"}
_PI_PEERS = frozenset(
    f"@{scope}/pi-{name}"
    for scope in ("earendil-works", "mariozechner")
    for name in ("coding-agent", "ai", "tui")
)
_VERSION = re.compile(r"v?[0-9]+(?:\.[0-9]+){1,3}(?:[-+][a-zA-Z0-9._+-]+)?")
_PACKAGE = re.compile(r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*")
_SEGMENT = re.compile(r"[A-Za-z0-9_@+-][A-Za-z0-9_@.+-]{0,254}(?<!\.)")
_NATIVE = re.compile(r"\.(?:node|so(?:\.[0-9]+)*|dll|dylib|exe|o|a)$", re.IGNORECASE)
_NOTICE = re.compile(r"(?:licen[cs]e|copying|notice|third[-_]party[-_]notices?)(?:[.\-_].+)?", re.I)
_MAX_OBJECT_BYTES = 64 * 1024 * 1024
_MAX_OBJECT_DEPTH = 32
_NATIVE_MAGIC = (
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf",
    b"\xbf\xba\xfe\xca",
)


def _require(condition: bool, field: str) -> None:
    if not condition:
        raise InvalidInputError(f"invalid preset {field}", code="invalid_preset_inventory")


def _decode(raw: bytes) -> dict:
    try:
        return decode(raw)
    except StateIOError:
        raise InvalidInputError(
            "invalid preset metadata", code="invalid_preset_inventory"
        ) from None


def _closed(value: object, fields: str, *, record: bool = False) -> dict:
    keys = set(fields.split())
    if record:
        keys.add("schema_version")
    if type(value) is not dict or value.keys() != keys:
        _require(False, "metadata fields")
    if record:
        _require(type(value["schema_version"]) is int and value["schema_version"] == 1, "schema")
    return value


def _identifier(value: object) -> str:
    _require(valid_id(value), "identifier")
    return cast(str, value)


def _matched(value: object, pattern: re.Pattern[str], field: str, limit: int = 128) -> str:
    if (
        not isinstance(value, str)
        or len(value) > limit
        or not pattern.fullmatch(value)
        or safeio.has_secret_path_component(value)
    ):
        _require(False, field)
    return value


def _version(value: object) -> str:
    return _matched(value, _VERSION, "version")


def _digest(value: object) -> str:
    _require(digest(value), "digest")
    return cast(str, value)


def _versioned_name(value: object) -> tuple[str, str]:
    data = _closed(value, "name version")
    name = _matched(data["name"], _PACKAGE, "package name", 214)
    return name, _version(data["version"])


def _enum[T: str](value: object, allowed: tuple[T, ...]) -> T:
    _require(isinstance(value, str) and value in allowed, "metadata value")
    return cast(T, value)


def _mode(value: object) -> Mode:
    return _enum(value, ("manual", "smart"))


def _sequence[T](value: object, parse: Callable[[object], T]) -> tuple[T, ...]:
    if type(value) is not list:
        _require(False, "metadata list")
    return tuple(parse(item) for item in value)


def _unique[T](values: tuple[T, ...]) -> tuple[T, ...]:
    _require(len(set(values)) == len(values), "duplicate metadata entry")
    return values


def _path(value: object, checked_segments: set[str] | None = None) -> str:
    if not isinstance(value, str) or len(value) > 4096:
        _require(False, "relative path")
    if type(value) is not str:
        checked_segments = None
    # The segment alphabet excludes whitespace, so a Basic credential cannot
    # span path separators. Check credential shapes once per inventory segment.
    for segment in value.split("/"):
        if checked_segments is not None and segment in checked_segments:
            continue
        _require(
            bool(_SEGMENT.fullmatch(segment))
            and not safeio.is_protected_segment(segment)
            and (segment == "node_modules" or segment.casefold() != "node_modules")
            and (checked_segments is None or not safeio.contains_secret_component(segment)),
            "relative path",
        )
        if checked_segments is not None:
            checked_segments.add(segment)
    if checked_segments is None:
        _require(not safeio.has_secret_path_component(value), "relative path")
    return value


@dataclass(frozen=True)
class DisplayAsset:
    path: str
    digest: str | None


@dataclass(frozen=True)
class UIPolicy:
    display: DisplayAsset
    width_breakpoints: tuple[int, int]

    @classmethod
    def _parse(cls, value: object) -> UIPolicy:
        data = _closed(value, "display width_breakpoints")
        display = _closed(data["display"], "path digest")
        path = _path(display["path"])
        _require("/" not in path and path.endswith(".ts"), "bundled display path")
        widths = _sequence(data["width_breakpoints"], lambda width: width)
        _require(
            len(widths) == 2
            and all(type(width) is int for width in widths)
            and 0 < widths[0] < widths[1],
            "display widths",
        )
        digest_value = display["digest"]
        checksum = None if digest_value is None else _digest(digest_value)
        return cls(DisplayAsset(path, checksum), (widths[0], widths[1]))


@dataclass(frozen=True)
class RecipeRevision:
    name: str
    revision: str
    host: str
    entry_kind: str
    allowed_modes: tuple[Mode, ...]
    default_mode: Mode
    required_roles: Mapping[Mode, tuple[str, ...]]
    compatible_manifests: tuple[str, ...]
    restrictions: tuple[str, ...]
    ui_policy: UIPolicy

    @classmethod
    def parse(cls, raw: bytes) -> RecipeRevision:
        return cls._parse(_decode(raw))

    @classmethod
    def _parse(cls, value: object) -> RecipeRevision:
        data = _closed(
            value,
            "name revision host entry_kind allowed_modes default_mode required_roles "
            "compatible_manifests restrictions ui_policy",
            record=True,
        )
        name, revision = _identifier(data["name"]), _identifier(data["revision"])
        host = _enum(data["host"], ("pi",))
        entry_kind = _enum(data["entry_kind"], ("terminal",))
        modes = _unique(_sequence(data["allowed_modes"], _mode))
        default = _mode(data["default_mode"])
        _require(default == "manual" and default in modes, "default mode")
        if (name, revision) == ("pi-lite", "1"):
            _require(modes == ("manual",), "Pi Lite revision 1 modes")
        role_data = _closed(data["required_roles"], " ".join(modes))
        roles = {mode: _sequence(role_data[mode], _identifier) for mode in modes}
        _require(all(roles[mode] == _ROLES[mode] for mode in modes), "role order")
        restrictions = _unique(_sequence(data["restrictions"], _identifier))
        _require(set(restrictions) == _RESTRICTIONS, "recipe restrictions")
        return cls(
            name,
            revision,
            host,
            entry_kind,
            modes,
            default,
            MappingProxyType(roles),
            _unique(_sequence(data["compatible_manifests"], _identifier)),
            restrictions,
            UIPolicy._parse(data["ui_policy"]),
        )


@dataclass(frozen=True)
class InventoryMember:
    path: str
    type: Literal["file", "directory"]
    byte_count: int
    executable: bool
    digest: str | None

    @classmethod
    def _parse(
        cls, value: object, *, host: bool = False, checked_segments: set[str] | None = None
    ) -> InventoryMember:
        data = _closed(value, "path type byte_count executable digest")
        path = data["path"]
        if host and isinstance(path, str) and path.endswith("/.gitignore"):
            # The standalone distribution includes these files in example projects.
            _path(path.removesuffix("/.gitignore"), checked_segments)
        else:
            path = _path(path, checked_segments)
        kind = _enum(data["type"], ("file", "directory"))
        size, executable = data["byte_count"], data["executable"]
        limit = 256 * 1024 * 1024 if host and path == "pi" else safeio.MAX_DATA_FILE_BYTES
        _require(
            type(size) is int and 0 <= size <= limit and type(executable) is bool,
            "member metadata",
        )
        if kind == "file":
            _require(host or _NATIVE.search(path) is None, "native dependency")
            return cls(path, kind, size, executable, _digest(data["digest"]))
        _require(size == 0 and not executable and data["digest"] is None, "directory metadata")
        return cls(path, kind, 0, False, None)


def _member_record(member: InventoryMember) -> dict:
    if (
        type(member) is InventoryMember
        and type(member.path) is str
        and type(member.type) is str
        and type(member.byte_count) is int
        and type(member.executable) is bool
        and (member.digest is None or type(member.digest) is str)
    ):
        return {
            "path": member.path,
            "type": member.type,
            "byte_count": member.byte_count,
            "executable": member.executable,
            "digest": member.digest,
        }
    # Preserve closed-schema validation for values from directly constructed dataclasses.
    return asdict(member)


def _members(data: dict, *, host: bool) -> tuple[InventoryMember, ...]:
    checked_segments: set[str] = set()
    members = tuple(
        sorted(
            _sequence(
                data["members"],
                lambda m: InventoryMember._parse(m, host=host, checked_segments=checked_segments),
            ),
            key=lambda m: m.path,
        )
    )
    paths = _unique(tuple(member.path.casefold() for member in members))
    _require(bool(paths), "empty component inventory")
    _require(
        sum(member.byte_count for member in members if not host or member.path != "pi")
        <= _MAX_OBJECT_BYTES,
        "tree size",
    )
    directories = {member.path for member in members if member.type == "directory"}
    for member in members:
        parent, _, _ = member.path.rpartition("/")
        _require(
            member.path.count("/") < _MAX_OBJECT_DEPTH and (not parent or parent in directories),
            "inventory parent directory",
        )
    checksum = _digest(data["tree_digest"])
    _require(
        checksum == fingerprint([_member_record(member) for member in members]),
        "component tree digest",
    )
    return members


@dataclass(frozen=True)
class ComponentObject:
    members: tuple[InventoryMember, ...]
    tree_digest: str

    @classmethod
    def parse(cls, raw: bytes) -> ComponentObject:
        return cls._parse(_decode(raw))

    @classmethod
    def _parse(cls, value: object) -> ComponentObject:
        data = _closed(value, "members tree_digest", record=True)
        return cls(_members(data, host=False), data["tree_digest"])


@dataclass(frozen=True)
class HostDistribution:
    """Release-owned inventory. Never accepted as an extension object."""

    archive_digest: str
    tree_digest: str
    members: tuple[InventoryMember, ...]

    @classmethod
    def parse(cls, value: object, artifact_digest: str) -> HostDistribution:
        data = _closed(value, "archive_digest tree_digest members", record=True)
        members = _members(data, host=True)
        files = {m.path: m for m in members if m.type == "file"}
        _require(
            "pi" in files
            and files["pi"].executable
            and files["pi"].digest == _digest(artifact_digest)
            and "package.json" in files,
            "standalone Pi distribution",
        )
        return cls(_digest(data["archive_digest"]), data["tree_digest"], members)


@dataclass(frozen=True)
class RuntimeIdentity:
    name: str
    version: str
    digest: str

    @classmethod
    def _parse(cls, value: object) -> RuntimeIdentity:
        data = _closed(value, "name version digest")
        return cls(_identifier(data["name"]), _version(data["version"]), _digest(data["digest"]))


@dataclass(frozen=True)
class HostTarget:
    host: str
    host_version: str
    artifact_digest: str
    platform: str
    architecture: str
    runtime: RuntimeIdentity
    loader: RuntimeIdentity
    peers: tuple[tuple[str, str], ...] = ()
    distribution: HostDistribution | None = None


@dataclass(frozen=True)
class ComponentEntry:
    role: str
    package: str
    path: str

    @classmethod
    def _parse(cls, value: object) -> ComponentEntry:
        data = _closed(value, "role package path")
        return cls(_identifier(data["role"]), _path(data["package"]), _path(data["path"]))


@dataclass(frozen=True)
class PackageDependency:
    path: str
    name: str
    version: str
    dependencies: tuple[str, ...]
    license: str
    notices: tuple[str, ...]

    @classmethod
    def _parse(cls, value: object) -> PackageDependency:
        data = _closed(value, "path name version dependencies license notices")
        path = _path(data["path"])
        name = _matched(data["name"], _PACKAGE, "package name", 214)
        _require(name not in _PI_PEERS, "bundled host SDK")
        _require(
            path == f"node_modules/{name}" or path.endswith(f"/node_modules/{name}"),
            "dependency path",
        )
        license_id = data["license"]
        _require(
            isinstance(license_id, str)
            and 0 < len(license_id) <= 128
            and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9()+. -]*", license_id))
            and not safeio.contains_secret_component(license_id)
            and license_id not in {"NONE", "UNLICENSED"},
            "package license",
        )
        notices = _unique(_sequence(data["notices"], _path))
        _require(bool(notices), "package notices")
        return cls(
            path,
            name,
            _version(data["version"]),
            _unique(_sequence(data["dependencies"], _path)),
            license_id,
            notices,
        )


def _resolve_dependency(path: str, name: str, packages: Mapping[str, PackageDependency]) -> str:
    while path:
        resolved = f"{path}/node_modules/{name}"
        if resolved in packages:
            return resolved
        path, _, _ = path.rpartition("/node_modules/")
    return f"node_modules/{name}"


def _validate_dependencies(
    tree: ComponentObject,
    dependencies: tuple[PackageDependency, ...],
    entries: tuple[ComponentEntry, ...],
    notices: tuple[str, ...],
) -> None:
    packages = {dep.path: dep for dep in dependencies}
    _require(len(packages) == len(dependencies), "duplicate package path")
    files = {member.path for member in tree.members if member.type == "file"}
    _require(set(notices) <= files, "missing release notice")
    for member in tree.members:
        parts = member.path.split("/")
        for index, part in enumerate(parts[:-1]):
            if part == "node_modules":
                last = index + (3 if parts[index + 1].startswith("@") else 2)
                if last <= len(parts):
                    _require("/".join(parts[:last]) in packages, "undeclared package in inventory")
    for dep in dependencies:
        _require(f"{dep.path}/package.json" in files, "missing package metadata")
        for notice in dep.notices:
            directory, _, basename = notice.rpartition("/")
            _require(
                directory == dep.path and notice in notices and bool(_NOTICE.fullmatch(basename)),
                "package license notice",
            )
        for path in dep.dependencies:
            _require(
                path != dep.path
                and path in packages
                and _resolve_dependency(dep.path, packages[path].name, packages) == path,
                "unresolved or shadowed dependency",
            )
    for entry in entries:
        within_package = entry.path.removeprefix(f"{entry.package}/")
        _require(
            entry.path in files
            and entry.package in packages
            and within_package != entry.path
            and "node_modules" not in within_package.split("/"),
            "component entry point",
        )
    pending = {entry.package for entry in entries}
    reachable = set()
    while pending:
        path = pending.pop()
        reachable.add(path)
        pending.update(set(packages[path].dependencies) - reachable)
    _require(reachable == packages.keys(), "unreachable package")


def _validate_guardrails(
    dependencies: tuple[PackageDependency, ...], entries: tuple[ComponentEntry, ...]
) -> None:
    packages = {dep.path: dep for dep in dependencies}
    expected = {
        _GUARDRAILS: ("0.24.2", {_GUARDRAILS_SETTINGS, _GUARDRAILS_UI, _GUARDRAILS_SH}),
        # Settings imports UI at runtime despite declaring it only as a dev dependency.
        _GUARDRAILS_SETTINGS: ("0.24.3", {_GUARDRAILS_UI}),
        _GUARDRAILS_UI: ("0.6.1", set()),
        _GUARDRAILS_SH: ("0.4.1", set()),
    }
    _require(
        {path: (dep.version, set(dep.dependencies)) for path, dep in packages.items()} == expected,
        "Guardrails release dependency closure",
    )
    for path, dep in packages.items():
        license_id, notice = (
            ("MIT AND BSD-3-Clause", "LICENSE") if path == _GUARDRAILS_SH else ("MIT", "NOTICE")
        )
        _require(
            dep.license == license_id and dep.notices == (f"{path}/{notice}",),
            "Guardrails release notices",
        )
    _require(
        tuple((entry.role, entry.package, entry.path) for entry in entries)
        == tuple(
            ("permissions", _GUARDRAILS, f"{_GUARDRAILS}/{path}")
            for path in _GUARDRAILS_ENTRYPOINTS
        ),
        "Guardrails release entry point order",
    )


@dataclass(frozen=True)
class ReviewLimits:
    allowed_actions: tuple[str, ...]
    fields: tuple[str, ...]
    deadline: int | float
    per_turn_limit: int
    fallback: str

    @classmethod
    def _parse(cls, value: object) -> ReviewLimits:
        data = _closed(value, "allowed_actions fields deadline per_turn_limit fallback")
        actions = _unique(_sequence(data["allowed_actions"], _identifier))
        fields = _unique(_sequence(data["fields"], _identifier))
        deadline, limit = data["deadline"], data["per_turn_limit"]
        _require(
            bool(actions)
            and bool(fields)
            and set(fields) <= {"instruction", "arguments", "paths", "guidance"}
            and type(deadline) in (int, float)
            and 0 < deadline <= float_info.max
            and type(limit) is int
            and limit > 0,
            "smart review limits",
        )
        return cls(actions, fields, deadline, limit, _enum(data["fallback"], ("deny", "ask")))


@dataclass(frozen=True)
class ComponentManifest:
    id: str
    target: HostTarget
    entry_points: tuple[ComponentEntry, ...]
    dependency_tree: tuple[PackageDependency, ...]
    allowed_modes: tuple[Mode, ...]
    notices: tuple[str, ...]
    rule_digest: str
    object: ComponentObject
    review: ReviewLimits | None

    @property
    def permissions_provider(self) -> PackageDependency:
        package = next(entry.package for entry in self.entry_points if entry.role == "permissions")
        return next(dep for dep in self.dependency_tree if dep.path == package)

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(dependency.name for dependency in self.dependency_tree)

    @property
    def versions(self) -> tuple[str, ...]:
        return tuple(dependency.version for dependency in self.dependency_tree)

    @classmethod
    def parse(cls, raw: bytes) -> ComponentManifest:
        return cls._parse(_decode(raw))

    @classmethod
    def _parse(cls, value: object) -> ComponentManifest:
        standalone = isinstance(value, dict) and "distribution" in value
        data = _closed(
            value,
            "id host host_version artifact_digest platform architecture runtime loader "
            "entry_points dependency_tree peers allowed_modes notices rule_digest object review"
            + (" distribution" if standalone else ""),
            record=True,
        )
        peers = _sequence(data["peers"], _versioned_name)
        _unique(tuple(name for name, _ in peers))
        _require(all(name in _PI_PEERS for name, _ in peers), "unsupported peer")
        target = HostTarget(
            _enum(data["host"], ("pi",)),
            _version(data["host_version"]),
            _digest(data["artifact_digest"]),
            _enum(data["platform"], ("linux", "darwin")),
            _enum(data["architecture"], ("x86_64", "aarch64")),
            RuntimeIdentity._parse(data["runtime"]),
            RuntimeIdentity._parse(data["loader"]),
            tuple(sorted(peers)),
            HostDistribution.parse(data["distribution"], data["artifact_digest"])
            if standalone
            else None,
        )
        if standalone:
            _require(
                target.runtime.digest == target.loader.digest == target.artifact_digest,
                "embedded loader and runtime",
            )
        modes = _unique(_sequence(data["allowed_modes"], _mode))
        entries = _sequence(data["entry_points"], ComponentEntry._parse)
        dependencies = _sequence(data["dependency_tree"], PackageDependency._parse)
        if any(dep.name == "@aliou/pi-guardrails" for dep in dependencies):
            _require(
                modes == ("manual",)
                and target.host_version == "1.10.0"
                and target.distribution is not None
                and (target.platform, target.architecture) == ("linux", "x86_64"),
                "Guardrails release target",
            )
            _validate_guardrails(dependencies, entries)
        else:
            _require(
                len(modes) == 1 and tuple(entry.role for entry in entries) == _ROLES[modes[0]][:-1],
                "release entry point order",
            )
        _unique(tuple(entry.path for entry in entries))
        tree = ComponentObject._parse(data["object"])
        notices = _unique(_sequence(data["notices"], _path))
        _validate_dependencies(tree, dependencies, entries, notices)
        review = None
        if modes == ("smart",):
            review = ReviewLimits._parse(data["review"])
        else:
            _require(data["review"] is None, "manual review metadata")
        return cls(
            _identifier(data["id"]),
            target,
            entries,
            dependencies,
            modes,
            notices,
            _digest(data["rule_digest"]),
            tree,
            review,
        )


@dataclass(frozen=True)
class Candidate:
    name: str
    revision: str
    mode: Mode
    host_version: str
    reason: str
    components: tuple[tuple[str, str], ...]

    @classmethod
    def _parse(cls, value: object) -> Candidate:
        data = _closed(value, "name revision mode host_version reason components")
        components = _sequence(data["components"], _versioned_name)
        _unique(tuple(name for name, _ in components))
        return cls(
            _identifier(data["name"]),
            _identifier(data["revision"]),
            _mode(data["mode"]),
            _version(data["host_version"]),
            _enum(data["reason"], ("missing-release-evidence",)),
            components,
        )


@dataclass(frozen=True)
class Qualification:
    name: str
    revision: str
    mode: Mode
    manifest: str
    evidence_ids: tuple[str, ...]

    @classmethod
    def _parse(cls, value: object) -> Qualification:
        data = _closed(value, "name revision mode manifest evidence_ids")
        evidence = _unique(_sequence(data["evidence_ids"], _identifier))
        _require(bool(evidence), "release evidence")
        return cls(
            _identifier(data["name"]),
            _identifier(data["revision"]),
            _mode(data["mode"]),
            _identifier(data["manifest"]),
            evidence,
        )


@dataclass(frozen=True)
class Catalog:
    recipes: tuple[RecipeRevision, ...]
    manifests: tuple[ComponentManifest, ...]
    qualifications: tuple[Qualification, ...]
    candidates: tuple[Candidate, ...]

    @classmethod
    def parse(cls, raw: bytes) -> Catalog:
        """Parse release-owned catalog bytes. Callers must not pass offline source metadata."""
        data = _closed(_decode(raw), "recipes manifests qualifications candidates", record=True)
        recipes = _sequence(data["recipes"], RecipeRevision._parse)
        manifests = _sequence(data["manifests"], ComponentManifest._parse)
        qualifications = _sequence(data["qualifications"], Qualification._parse)
        candidates = _unique(_sequence(data["candidates"], Candidate._parse))
        by_recipe = {(recipe.name, recipe.revision): recipe for recipe in recipes}
        by_manifest = {manifest.id: manifest for manifest in manifests}
        _require(
            len(by_recipe) == len(recipes) and len(by_manifest) == len(manifests), "catalog IDs"
        )
        for recipe in recipes:
            for ident in recipe.compatible_manifests:
                manifest = by_manifest.get(ident)
                _require(
                    manifest is not None
                    and manifest.target.host == recipe.host
                    and set(manifest.allowed_modes) <= set(recipe.allowed_modes),
                    "recipe manifest reference",
                )
                if "@aliou/pi-guardrails" in manifest.names:
                    _require(
                        (recipe.name, recipe.revision) == ("pi-lite", "1"),
                        "Guardrails recipe reference",
                    )
        seen = set()
        for pin in qualifications:
            recipe = by_recipe.get((pin.name, pin.revision))
            manifest = by_manifest.get(pin.manifest)
            _require(
                recipe is not None
                and manifest is not None
                and recipe.ui_policy.display.digest is not None
                and pin.manifest in recipe.compatible_manifests
                and pin.mode in manifest.allowed_modes,
                "release qualification reference",
            )
            target = manifest.target
            # Only observed artifact bytes can distinguish standalone releases.
            key = (
                pin.name,
                pin.revision,
                pin.mode,
                target.host,
                target.platform,
                target.architecture,
                target.artifact_digest,
                target.distribution.tree_digest if target.distribution else target,
            )
            _require(key not in seen, "ambiguous release qualification")
            seen.add(key)
        _unique(tuple(evidence for pin in qualifications for evidence in pin.evidence_ids))
        for candidate in candidates:
            _require(
                (candidate.name, candidate.revision) in by_recipe, "candidate recipe reference"
            )
        return cls(recipes, manifests, qualifications, candidates)

    def recipe(self, name: str, revision: str) -> RecipeRevision:
        for recipe in self.recipes:
            if (recipe.name, recipe.revision) == (name, revision):
                return recipe
        raise MissingBindingError(
            "preset recipe revision is unavailable", code="preset_revision_missing"
        )

    def match(
        self,
        recipe: RecipeRevision,
        *,
        host_version: str,
        artifact_digest: str,
        platform: str,
        architecture: str,
        mode: Mode,
    ) -> tuple[ComponentManifest, ...]:
        """Find the pinned artifact choices before verifying runtime, loader and peers."""
        if recipe != self.recipe(recipe.name, recipe.revision) or mode not in recipe.allowed_modes:
            return ()
        admitted = {
            pin.manifest
            for pin in self.qualifications
            if (pin.name, pin.revision, pin.mode) == (recipe.name, recipe.revision, mode)
        }
        return tuple(
            manifest
            for manifest in self.manifests
            if manifest.id in admitted
            and (
                manifest.target.host_version,
                manifest.target.artifact_digest,
                manifest.target.platform,
                manifest.target.architecture,
            )
            == (host_version, artifact_digest, platform, architecture)
        )

    def qualified_manifest(
        self, recipe: RecipeRevision, target: HostTarget, mode: Mode
    ) -> ComponentManifest:
        for manifest in self.match(
            recipe,
            host_version=target.host_version,
            artifact_digest=target.artifact_digest,
            platform=target.platform,
            architecture=target.architecture,
            mode=mode,
        ):
            if manifest.target == target:
                return manifest
        raise HostUnavailableError(
            "no release qualification matches the preset revision, mode and host inputs",
            code="preset_manifest_unqualified",
        )


@lru_cache(maxsize=4)
def _parse_catalog(raw: bytes) -> Catalog:
    # Decoding constructs frozen records with immutable fields and read-only mappings.
    return Catalog.parse(raw)


def load_catalog(name: str) -> Catalog:
    """Load a named catalog from the installed package."""
    try:
        raw, _ = safeio.safe_read_bytes(catalog_dir(), f"{_identifier(name)}.json")
    except FileNotFoundError:
        raise MissingBindingError(
            "preset catalog is unavailable", code="preset_catalog_missing"
        ) from None
    catalog = _parse_catalog(raw)
    _require(
        bool(catalog.recipes) and all(recipe.name == name for recipe in catalog.recipes),
        "catalog name",
    )
    return catalog


def display_path(recipe: RecipeRevision) -> Path:
    """Verify the packaged first-party display before returning its path."""
    asset = recipe.ui_policy.display
    basename = _path(asset.path)
    _require("/" not in basename and basename.endswith(".ts"), "bundled display path")
    root = catalog_dir()
    if asset.digest is not None:
        try:
            raw, _ = safeio.safe_read_bytes(root, basename)
        except FileNotFoundError:
            pass
        else:
            if safeio.sha256_bytes(raw) == asset.digest:
                return root / basename
    raise HostUnavailableError(
        "preset display digest is unavailable or has changed", code="preset_display_unverified"
    )


def _object_check(condition: bool) -> None:
    if not condition:
        raise ConflictOrDeniedError(
            "local component tree does not match the verified inventory",
            code="preset_object_mismatch",
        )


def _child_map(members: tuple[InventoryMember, ...]) -> dict[str, dict[str, InventoryMember]]:
    result: dict[str, dict[str, InventoryMember]] = {"": {}}
    for member in members:
        parent, _, name = member.path.rpartition("/")
        result[parent][name] = member
        if member.type == "directory":
            result[member.path] = {}
    return result


def _children(tree: ComponentObject) -> dict[str, dict[str, InventoryMember]]:
    # Protect filesystem operations even if a caller constructed the dataclass directly.
    return _child_map(
        _members(
            dict(tree_digest=tree.tree_digest, members=[_member_record(m) for m in tree.members]),
            host=False,
        )
    )


def _object_mode(executable: bool) -> int:
    return 0o500 if executable else 0o400


def _object_metadata(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _safe_member_mode(info: os.stat_result, expected: int, private: bool) -> bool:
    mode = stat.S_IMODE(info.st_mode)
    return info.st_uid == os.geteuid() and (mode == expected if private else not mode & 0o7022)


@contextmanager
def _object_dir_at(parent_fd: int, name: str, *, private: bool) -> Iterator[int]:
    info = os.lstat(name, dir_fd=parent_fd)
    _object_check(stat.S_ISDIR(info.st_mode) and _safe_member_mode(info, 0o700, private))
    fd = _open_verified_directory_at(parent_fd, name, info)
    identity = _object_metadata(info)
    try:
        _object_check(_object_metadata(os.fstat(fd)) == identity)
        yield fd
        _object_check(_object_metadata(os.lstat(name, dir_fd=parent_fd)) == identity)
    finally:
        os.close(fd)


def _is_native(raw: bytes) -> bool:
    if raw.startswith(_NATIVE_MAGIC):
        return True
    if raw.startswith(b"MZ") and len(raw) >= 64:
        offset = int.from_bytes(raw[60:64], "little")
        return raw[offset : offset + 4] == b"PE\0\0"
    return False


def _read_object_file(
    fd: int, basename: str, member: InventoryMember, *, private: bool, host: bool = False
) -> bytes:
    initial = os.lstat(basename, dir_fd=fd)
    mode = _object_mode(member.executable)
    _object_check(
        stat.S_ISREG(initial.st_mode)
        and initial.st_nlink == 1
        and _safe_member_mode(initial, mode, private)
        and initial.st_size == member.byte_count
        and bool(initial.st_mode & 0o111) == member.executable
    )
    raw, opened = safeio.safe_read_bytes_at(
        fd,
        basename,
        require_owner=True,
        required_mode=mode if private else None,
        max_bytes=member.byte_count,
    )
    identity = _object_metadata(initial)
    _object_check(
        _object_metadata(opened) == identity
        and _object_metadata(os.lstat(basename, dir_fd=fd)) == identity
        and len(raw) == member.byte_count
        and safeio.sha256_bytes(raw) == member.digest
        and (host or not _is_native(raw))
    )
    return raw


def _walk_object(
    fd: int,
    children: Mapping[str, Mapping[str, InventoryMember]],
    *,
    private: bool,
    contents: dict[str, bytes] | None = None,
    path: str = "",
    host_fd: int | None = None,
) -> None:
    expected = children[path]
    seen = set()
    with os.scandir(fd) as entries:
        for entry in entries:
            member = expected.get(entry.name)
            _object_check(member is not None and entry.name not in seen)
            seen.add(entry.name)
            if member.type == "directory":
                with _object_dir_at(fd, entry.name, private=private) as inner_fd:
                    _walk_object(
                        inner_fd,
                        children,
                        private=private,
                        contents=contents,
                        path=member.path,
                        host_fd=host_fd,
                    )
            elif host_fd is not None and member.path == "pi":
                # Its bytes were already streamed and verified on this exact descriptor.
                info = os.lstat(entry.name, dir_fd=fd)
                _object_check(
                    _object_metadata(info) == _object_metadata(os.fstat(host_fd))
                    and stat.S_ISREG(info.st_mode)
                    and info.st_nlink == 1
                    and info.st_size == member.byte_count
                    and info.st_mode & 0o111
                    and _safe_member_mode(info, 0, False)
                )
            else:
                raw = _read_object_file(
                    fd, entry.name, member, private=private, host=host_fd is not None
                )
                if contents is not None and (host_fd is None or member.path == "package.json"):
                    contents[member.path] = raw
    _object_check(seen == expected.keys())


@contextmanager
def _object_io() -> Iterator[None]:
    try:
        with _redact_os_errors():
            yield
    except FileNotFoundError:
        raise ConflictOrDeniedError(
            "local component tree is missing or has changed", code="preset_object_mismatch"
        ) from None


def _read_object(
    path: Path,
    children: Mapping[str, Mapping[str, InventoryMember]],
    *,
    private: bool,
    contents: dict[str, bytes] | None = None,
    host_fd: int | None = None,
) -> None:
    with safeio.open_pinned_directory(path) as (pinned, fd):
        info = os.fstat(fd)
        _object_check(_safe_member_mode(info, 0o700, private))
        _walk_object(fd, children, private=private, contents=contents, host_fd=host_fd)
        _object_check(_object_metadata(os.fstat(fd)) == _object_metadata(info))
        _object_check(
            safeio.pin_authorized_directory(path) == (pinned.path, pinned.dev, pinned.ino)
        )


PI_STANDALONE_VERSION = "1.10.0"
PI_STANDALONE_DIGEST = "751cbf0ae60a3783a90c9490798cfdd79fa2e49fda1125ea8a87658af6a1b4f2"


@cache
def pi_standalone_target() -> HostTarget:
    """Reuse the packaged distribution manifest independently of preset qualification."""
    return next(
        manifest.target
        for manifest in load_catalog("pi-lite").manifests
        if manifest.target.distribution
        and manifest.target.artifact_digest == PI_STANDALONE_DIGEST
        and manifest.target.host_version == PI_STANDALONE_VERSION
    )


def standalone_identity(
    target: HostTarget, binary: Path, fd: int, hashed: os.stat_result
) -> tuple[dict, Callable[[int], None]] | None:
    """Check a digest-pinned executable, and keep its tree bound through handoff."""
    if (
        target.distribution is None
        or (target.platform, target.architecture) != (sys.platform, os.uname().machine)
        or target.loader.digest != target.artifact_digest
        or target.runtime.digest != target.artifact_digest
        or os.execve not in os.supports_fd
        or not os.pread(fd, 4, 0).startswith(b"\x7fELF")
    ):
        return None
    root = directory(binary.parent)

    def recheck(pinned_fd: int) -> None:
        verify_distribution(target, binary, pinned_fd, hashed)
        if directory(binary.parent) != root:
            raise HostUnavailableError(
                "Pi distribution is missing or changed", code="preset_host_mismatch"
            )

    recheck(fd)
    return (
        dict(
            root=root,
            archive_digest=target.distribution.archive_digest,
            tree_digest=target.distribution.tree_digest,
        ),
        recheck,
    )


def verify_distribution(
    target: HostTarget, binary: Path, host_fd: int, hashed: os.stat_result
) -> None:
    """Check every sibling against release metadata while the verified binary is pinned."""
    distribution = target.distribution
    _require(distribution is not None and binary.name == "pi", "standalone executable")
    guard_roots([binary.parent])
    verified = HostDistribution.parse(
        dict(
            schema_version=1,
            archive_digest=distribution.archive_digest,
            tree_digest=distribution.tree_digest,
            members=[_member_record(m) for m in distribution.members],
        ),
        target.artifact_digest,
    )
    contents = {}
    try:
        with _object_io():
            _read_object(
                binary.parent,
                _child_map(verified.members),
                private=False,
                contents=contents,
                host_fd=host_fd,
            )
        package = json.loads(contents["package.json"].decode("utf-8"))
        _object_check(
            _object_metadata(os.fstat(host_fd)) == _object_metadata(hashed)
            and type(package) is dict
            and package.get("name") == "@earendil-works/pi-coding-agent"
            and package.get("version") == target.host_version
        )
    except (ConflictOrDeniedError, ValueError, RecursionError):
        raise HostUnavailableError(
            "Pi distribution is missing or changed", code="preset_host_mismatch"
        ) from None


def verify_object(
    tree: ComponentObject, path: Path, *, private: bool = False, excluded: Iterable[Path] = ()
) -> None:
    """Verify the complete installed or supplied tree without changing disk state."""
    if private:
        _require(path.name == _digest(tree.tree_digest), "object destination")
    guard_roots((path.parent if private else path,), excluded)
    children = _children(tree)
    with _object_io():
        if private:
            with safeio.open_publish_dir(path.parent, require_exact_mode=0o700) as parent_fd:
                with _object_dir_at(parent_fd, path.name, private=True) as fd:
                    _walk_object(fd, children, private=True)
                _verify_object_parent(parent_fd, path.parent)
        else:
            _read_object(path, children, private=False)


def _stage_object(
    fd: int,
    children: Mapping[str, Mapping[str, InventoryMember]],
    contents: Mapping[str, bytes],
    path: str = "",
) -> None:
    for name, member in children[path].items():
        if member.type == "directory":
            _mkdir_at(fd, name)
            child_fd = safeio.open_directory_fd(name, dir_fd=fd)
            try:
                _stage_object(child_fd, children, contents, member.path)
            finally:
                os.close(child_fd)
        else:
            safeio.atomic_write_at(
                fd,
                name,
                contents[member.path],
                mode=_object_mode(member.executable),
                allow_existing=False,
            )
    _fsync_directory(fd)


def _publish_object(
    parent_fd: int,
    destination: Path,
    children: Mapping[str, Mapping[str, InventoryMember]],
    contents: Mapping[str, bytes],
) -> None:
    with safeio.scoped_private_umask():
        staging = f".object-{token_hex(16)}"
        os.mkdir(staging, 0o700, dir_fd=parent_fd)
    initial = os.lstat(staging, dir_fd=parent_fd)
    try:
        staged_fd = _open_verified_directory_at(parent_fd, staging, initial)
        try:
            _stage_object(staged_fd, children, contents)
            _object_check(
                os.path.samestat(os.fstat(staged_fd), os.lstat(staging, dir_fd=parent_fd))
            )
        finally:
            os.close(staged_fd)
        try:
            _verify_object_parent(parent_fd, destination.parent)
            if not _rename_noreplace_at(parent_fd, staging, destination.name):
                raise ConflictOrDeniedError(
                    "atomic component publication is unavailable",
                    code="preset_object_publish_unsupported",
                )
        except FileExistsError:
            with _object_dir_at(parent_fd, destination.name, private=True) as existing_fd:
                _walk_object(existing_fd, children, private=True)
        else:
            _fsync_directory(parent_fd)
    finally:
        with suppress(FileNotFoundError):
            if os.path.samestat(initial, os.lstat(staging, dir_fd=parent_fd)):
                rmtree(staging, dir_fd=parent_fd)


def _verify_object_parent(fd: int, path: Path) -> None:
    opened = os.fstat(fd)
    _, dev, ino = safeio.pin_authorized_directory(path)
    _object_check(
        (opened.st_dev, opened.st_ino) == (dev, ino) and _safe_member_mode(opened, 0o700, True)
    )


def import_object(
    tree: ComponentObject, source: Path, destination: Path, *, excluded: Iterable[Path] = ()
) -> None:
    """Verify source bytes and atomically publish or verify an existing private object."""
    _require(destination.name == _digest(tree.tree_digest), "object destination")
    # The validated digest is the only component that may resemble a credential label.
    guard_roots((source, destination.parent), excluded)
    children = _children(tree)
    contents: dict[str, bytes] = {}
    with _object_io():
        _read_object(source, children, private=False, contents=contents)
        _install_contents(destination, children, contents)


def publish_source(
    tree: ComponentObject,
    contents: dict[str, bytes],
    destination: Path,
    *,
    excluded: Iterable[Path] = (),
) -> None:
    """Stage a verified archive set for --source, separate from the private digest cache."""
    guard_roots([destination], excluded)
    children = _children(tree)
    files = {m.path: m for m in tree.members if m.type == "file"}
    data = dict(contents)
    _object_check(data.keys() == files.keys())
    for path, raw in data.items():
        _object_check(
            type(raw) is bytes
            and len(raw) == files[path].byte_count
            and safeio.sha256_bytes(raw) == files[path].digest
            and not _is_native(raw)
        )
    with _object_io():
        _install_contents(destination, children, data)


def _install_contents(
    destination: Path,
    children: Mapping[str, Mapping[str, InventoryMember]],
    contents: Mapping[str, bytes],
) -> None:
    safeio.ensure_private_dir(destination.parent)
    with safeio.open_publish_dir(destination.parent, require_exact_mode=0o700) as parent_fd:
        try:
            os.lstat(destination.name, dir_fd=parent_fd)
        except FileNotFoundError:
            _publish_object(parent_fd, destination, children, contents)
        else:
            with _object_dir_at(parent_fd, destination.name, private=True) as existing_fd:
                _walk_object(existing_fd, children, private=True)
        _verify_object_parent(parent_fd, destination.parent)


type SkillCopy = tuple[Path, str]


@dataclass(frozen=True)
class SkillObservation:
    """One host trial, restricted to the skill's name. None means unobserved."""

    available: tuple[SkillCopy, ...] | None
    implicit: tuple[SkillCopy, ...] | None
    explicit: SkillCopy | None
    after_withdrawal: tuple[SkillCopy, ...] | None
    fresh_task: tuple[SkillCopy, ...] | None
    completed_by: tuple[str, ...] = ()


def verify_skill_trial(
    snapshot: SkillSnapshot,
    observed: SkillObservation,
    *,
    opted_in: bool,
    expected_id: str,
    expected_tree: str,
    target: Path,
    invocation: Literal["explicit", "discoverable"],
    notices: Mapping[str, str] | None,
    require_collaboration: bool = False,
) -> None:
    """Compare a collected local tree with trusted same-entry observations.

    Only an independently reviewed set of notice hashes can qualify redistribution.
    Omitting it limits this check to local use. An explicit observation comes from
    the body actually selected, and completion identities from returned work.
    """
    _require(
        opted_in is True
        and snapshot.skill_id == expected_id
        and digest(expected_tree)
        and snapshot.tree_sha256 == expected_tree
        and target.is_absolute()
        and ".." not in target.parts
        and target.name == "SKILL.md",
        "optional skill source",
    )
    if notices is not None:
        actual = {entry.relpath: entry.sha256 for entry in snapshot.entries if entry.is_license}
        _require(bool(actual) and actual == notices, "optional skill attribution")
    selected = (target, expected_tree)
    _require(
        invocation in ("explicit", "discoverable")
        and observed.available == (selected,)
        and observed.implicit == ((selected,) if invocation == "discoverable" else ())
        and observed.explicit == selected,
        "optional skill invocation",
    )
    _require(
        observed.after_withdrawal == () and observed.fresh_task == (), "optional skill withdrawal"
    )
    if require_collaboration:
        _require(
            len({worker.strip() for worker in observed.completed_by if worker.strip()}) >= 2,
            "independent execution",
        )
