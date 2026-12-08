"""Sheba's resource registry, collection, and projection package."""

from __future__ import annotations

import importlib.metadata
import json
import os
import stat
from pathlib import Path
from urllib.parse import unquote, urlsplit

from sheba.types import HostId, PathError, ProvenanceField, SkillResource, SourceLayer, Visibility

BUNDLED_SKILL_IDS = ("multi-model-collab", "adversarial-review", "ai-diff-review")


def _is_editable_sheba_checkout(checkout: Path) -> bool:
    try:
        direct_url = importlib.metadata.distribution("sheba").read_text("direct_url.json")
    except (importlib.metadata.PackageNotFoundError, OSError):
        return False
    if not direct_url:
        return False
    try:
        payload = json.loads(direct_url)
    except ValueError:
        return False
    if not isinstance(payload, dict):
        return False
    dir_info = payload.get("dir_info")
    url = payload.get("url")
    if not (
        isinstance(dir_info, dict) and dir_info.get("editable") is True and isinstance(url, str)
    ):
        return False
    parts = urlsplit(url)
    if parts.scheme != "file" or parts.netloc not in {"", "localhost"}:
        return False
    raw_path = unquote(parts.path)
    if not raw_path.startswith("/"):
        return False
    try:
        target = os.path.realpath(raw_path, strict=True)
        candidate = os.path.realpath(str(checkout), strict=True)
    except OSError:
        return False
    return target == candidate


def _bundled_root() -> Path:
    package_file = Path(__file__).resolve()
    installed = package_file.parents[1] / "_bundled_skills"
    try:
        installed.lstat()
        return installed
    except FileNotFoundError:
        pass

    # Hatch's editable install imports from src/. Allow the source fallback only when
    # installed distribution metadata proves this exact checkout is the editable sheba install.
    if package_file.parts[-4:] == ("src", "sheba", "resources", "__init__.py"):
        checkout = package_file.parents[3]
        source = checkout / "skills"
        try:
            if stat.S_ISREG(
                (checkout / "pyproject.toml").lstat().st_mode
            ) and _is_editable_sheba_checkout(checkout):
                source.lstat()
                return source
        except FileNotFoundError:
            pass
    return installed


def bundled_skill(skill_id: str) -> SkillResource:
    """Return the reserved definition of a first-party skill."""
    values = {
        "path": skill_id,
        "visibility": Visibility.PUBLIC,
        "enabled_by_default": False,
        "hosts": tuple(HostId),
    }
    return SkillResource(
        id=skill_id,
        source_layer=SourceLayer.BUNDLED,
        asset_root=str(_bundled_root()),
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
