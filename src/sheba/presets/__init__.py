"""Offline daily presets. Importing this module does not discover local hosts."""

from pathlib import Path


def catalog_dir() -> Path:
    """Locate the packaged catalog in a source tree or an installed wheel."""
    return Path(__file__).parent / "catalog"
