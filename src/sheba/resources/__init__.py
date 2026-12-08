"""Sheba's resource registry, collection, and projection package."""

from __future__ import annotations

from pathlib import Path

from sheba.types import HostId, PathError, ProvenanceField, SkillResource, SourceLayer, Visibility

BUNDLED_SKILL_IDS = ("multi-model-collab", "adversarial-review", "ai-diff-review")


def bundled_skill(skill_id: str) -> SkillResource:
    """Return the reserved definition of a first-party skill."""
    root = Path(__file__).resolve().parents[1] / "_bundled_skills"
    values = {
        "path": skill_id,
        "visibility": Visibility.PUBLIC,
        "enabled_by_default": False,
        "hosts": tuple(HostId),
    }
    return SkillResource(
        id=skill_id,
        source_layer=SourceLayer.BUNDLED,
        asset_root=str(root),
        path=skill_id,
        visibility=Visibility.PUBLIC,
        hosts=tuple(HostId),
        field_provenance={
            key: ProvenanceField(value, SourceLayer.BUNDLED, "bundled", f"skills.{skill_id}.{key}")
            for key, value in values.items()
        },
    )


def bundled_skills() -> dict[str, SkillResource]:
    """Discover the installed catalog without searching the current directory."""
    import stat

    catalog = {}
    for skill_id in BUNDLED_SKILL_IDS:
        skill = bundled_skill(skill_id)
        root = Path(skill.asset_root)
        try:
            if not stat.S_ISDIR(root.lstat().st_mode):
                raise PathError("bundled skill catalog is not a safe directory")
            (root / skill.path).lstat()
        except FileNotFoundError:
            continue
        catalog[skill_id] = skill
    return catalog
