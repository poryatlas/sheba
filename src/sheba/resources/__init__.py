"""Sheba's resource registry, collection, and projection package."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from sheba.types import HostId, PathError, ProvenanceField, SkillResource, SourceLayer, Visibility

BUNDLED_SKILL_IDS = ("multi-model-collab", "adversarial-review", "ai-diff-review")
PI_DAILY_BUNDLED_SKILL_IDS = (
    "sheba-repo-navigation",
    "sheba-safe-scripting",
    "sheba-adversarial-review",
)


def _is_editable_sheba_checkout(checkout: Path) -> bool:
    import importlib.metadata
    import json
    from urllib.parse import unquote, urlsplit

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
    return _bundled_skill(skill_id, _bundled_root())


def _pi_daily_skills_root() -> Path:
    return Path(__file__).resolve().parents[1] / "data" / "pi-daily" / "v1" / "skills"


def _bundled_skill(
    skill_id: str, root: Path, *, hosts: tuple[HostId, ...] = tuple(HostId)
) -> SkillResource:
    values = {
        "path": skill_id,
        "visibility": Visibility.PUBLIC,
        "enabled_by_default": False,
        "hosts": hosts,
    }
    return SkillResource(
        id=skill_id,
        source_layer=SourceLayer.BUNDLED,
        asset_root=str(root),
        path=skill_id,
        visibility=Visibility.PUBLIC,
        hosts=hosts,
        field_provenance={
            key: ProvenanceField(value, SourceLayer.BUNDLED, "bundled", f"skills.{skill_id}.{key}")
            for key, value in values.items()
        },
    )


def pi_daily_bundled_skill(skill_id: str) -> SkillResource:
    """Return the reserved definition of a first-party Pi Daily skill."""
    return _bundled_skill(skill_id, _pi_daily_skills_root(), hosts=(HostId.PI,))


def pi_daily_bundled_skills() -> dict[str, SkillResource]:
    """Discover installed Pi Daily skills without searching the current directory."""
    root = _pi_daily_skills_root()
    try:
        if not stat.S_ISDIR(root.lstat().st_mode):
            raise PathError("Pi Daily skill catalog is not a safe directory")
    except FileNotFoundError:
        return {}

    catalog = {}
    for skill_id in PI_DAILY_BUNDLED_SKILL_IDS:
        try:
            (root / skill_id).lstat()
        except FileNotFoundError:
            continue
        catalog[skill_id] = _bundled_skill(skill_id, root, hosts=(HostId.PI,))
    return catalog


def bundled_skills() -> dict[str, SkillResource]:
    """Discover the installed catalog without searching the current directory."""
    root = _bundled_root()
    try:
        if not stat.S_ISDIR(root.lstat().st_mode):
            raise PathError("bundled skill catalog is not a safe directory")
    except FileNotFoundError:
        return {}

    catalog = {}
    for skill_id in BUNDLED_SKILL_IDS:
        try:
            (root / skill_id).lstat()
        except FileNotFoundError:
            continue
        catalog[skill_id] = _bundled_skill(skill_id, root)
    return catalog
