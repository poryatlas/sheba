"""Skill and rule collection and resource byte accounting."""

from __future__ import annotations

import json
from collections.abc import Iterable
from os import stat_result
from pathlib import Path

from sheba.pi_daily import PI_DAILY_FILES, PI_DAILY_SKILL_IDS_SET
from sheba.safeio import MAX_DATA_FILE_BYTES, safe_read_bytes, safe_read_skill_tree, sha256_bytes
from sheba.types import (
    ConflictOrDeniedError,
    ExitCode,
    PathError,
    ResourceDeclaration,
    ResourceFootprint,
    RuleResource,
    SkillFileEntry,
    SkillResource,
    SkillSnapshot,
    SourceLayer,
)


def _asset_path(declaration: ResourceDeclaration, path: str) -> tuple[str, str]:
    if path.startswith("/"):
        if declaration.source_layer is not SourceLayer.MACHINE or path.startswith("//"):
            raise PathError("resource path must be relative to its declared root")
        return "/", path[1:]
    if declaration.asset_root is None or not Path(declaration.asset_root).is_absolute():
        raise PathError("resource is missing its declared asset root")
    return declaration.asset_root, path


def _require_utf8(data: bytes) -> None:
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        raise PathError("resource text is not valid UTF-8") from None


def _frontmatter_bytes(markdown: bytes) -> int:
    if not markdown.startswith((b"---\n", b"---\r\n")):
        return 0
    offset = markdown.index(b"\n") + 1
    while offset < len(markdown):
        end = markdown.find(b"\n", offset)
        if end == -1:
            if markdown[offset:] == b"---":
                return len(markdown)
            break
        if markdown[offset:end] in (b"---", b"---\r"):
            return end + 1
        offset = end + 1
    raise PathError("SKILL.md frontmatter lacks its closing delimiter")


def skill_frontmatter(markdown: bytes) -> str:
    """Return the framed frontmatter of a collected UTF-8 skill."""
    header = markdown[: _frontmatter_bytes(markdown)].decode("utf-8")
    lines = header.replace("\r\n", "\n").removesuffix("\n").split("\n")
    return "\n".join(lines[1:-1])


def collect_skill(skill: SkillResource) -> SkillSnapshot:
    """Collect an authorized skill through the bounded descriptor-relative reader."""
    root, path = _asset_path(skill, skill.path)
    return skill_snapshot(skill.id, safe_read_skill_tree(root, path), skill.source_layer)


def skill_snapshot(
    skill_id: str, files: Iterable[tuple[str, bytes, stat_result]], source_layer: SourceLayer
) -> SkillSnapshot:
    """Validate and digest bytes obtained from an already verified skill tree."""
    entries = tuple(
        SkillFileEntry(
            relpath=relpath,
            content=contents,
            exec_bits=0o100 if info.st_mode & 0o111 else 0,
            sha256=sha256_bytes(contents),
            is_license=relpath.rsplit("/", 1)[-1].lower().startswith(("license", "notice")),
        )
        for relpath, contents, info in files
    )
    markdown = next((entry.content for entry in entries if entry.relpath == "SKILL.md"), None)
    if markdown is None:
        raise PathError("skill package requires a top-level SKILL.md")
    if source_layer is SourceLayer.BUNDLED and not any(
        entry.relpath == "LICENSE" for entry in entries
    ):
        raise PathError("bundled skill package requires a top-level LICENSE")
    _require_utf8(markdown)
    index_bytes = _frontmatter_bytes(markdown)
    if source_layer is SourceLayer.BUNDLED and skill_id in PI_DAILY_SKILL_IDS_SET:
        expected_members = ("LICENSE", "SKILL.md")
        if tuple(sorted(entry.relpath for entry in entries)) != expected_members:
            raise ConflictOrDeniedError(
                "Pi Daily skill member set mismatch", code="pi_daily_asset_invalid"
            )
        for entry in entries:
            pin = PI_DAILY_FILES.get(f"skills/{skill_id}/{entry.relpath}")
            if (
                pin is None
                or entry.exec_bits != pin.exec_bits
                or len(entry.content) != pin.bytes
                or entry.sha256 != pin.sha256
            ):
                raise ConflictOrDeniedError(
                    "Pi Daily skill asset digest mismatch", code="pi_daily_asset_invalid"
                )
    if source_layer is SourceLayer.BUNDLED and not index_bytes:
        raise PathError("bundled skill requires SKILL.md frontmatter")
    preimage = json.dumps(
        [[entry.relpath, entry.exec_bits, entry.sha256] for entry in entries],
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return SkillSnapshot(
        skill_id=skill_id,
        entries=entries,
        skill_index_bytes=index_bytes,
        skill_body_bytes=len(markdown) - index_bytes,
        license_files=tuple(entry.relpath for entry in entries if entry.is_license),
        tree_sha256=sha256_bytes(preimage),
    )


def collect_rule(rule: RuleResource) -> bytes:
    """Read an authorized rule as raw UTF-8 bytes, with the same bound as a skill file."""
    if rule.path is not None:
        root, path = _asset_path(rule, rule.path)
        try:
            data, _ = safe_read_bytes(root, path, max_bytes=MAX_DATA_FILE_BYTES)
        except PathError as exc:
            if exc.exit_code is ExitCode.CONFLICT_OR_DENIED:
                raise PathError(exc.message, code=exc.code) from None
            raise
        _require_utf8(data)
        return data
    if rule.text is None:
        raise PathError("rule requires text or a file path")
    try:
        data = rule.text.encode("utf-8")
    except UnicodeEncodeError:
        raise PathError("resource text is not valid UTF-8") from None
    if len(data) > MAX_DATA_FILE_BYTES:
        raise PathError("rule exceeds the read size limit", code="file_too_large")
    return data


def materialized_file_mode(entry: SkillFileEntry, *, host_writable_native: bool) -> int:
    """Return the owner-only permission mode for a materialized skill file."""
    return (0o600 if host_writable_native else 0o400) | entry.exec_bits


def sum_footprints(footprints: Iterable[ResourceFootprint]) -> ResourceFootprint:
    rule_bytes = index_bytes = body_bytes = 0
    for footprint in footprints:
        rule_bytes += footprint.rule_bytes
        index_bytes += footprint.skill_index_bytes
        body_bytes += footprint.skill_body_bytes
    return ResourceFootprint(rule_bytes, index_bytes, body_bytes)
