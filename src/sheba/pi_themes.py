"""Load pinned Pi theme files from the Sheba distribution."""

from __future__ import annotations

import stat
from pathlib import Path

from sheba.resources import _is_editable_sheba_checkout
from sheba.safeio import open_pinned_directory, safe_read_bytes_at, sha256_bytes
from sheba.types import InvalidInputError, ShebaError, StateIOError

_THEME_FILES = {
    "sheba-lytmode": {
        "sheba-lytmode.json": (
            2501,
            "acf088838da8e8c5f90a723d575c37fdd8e638d47895d05b5720610d77f0afef",
        ),
        "sheba-lytmode.LICENSE.txt": (
            1292,
            "9a2a45b543825137071d6d3973a028b5a3e1141de8ad6cc86ed8dfde27ad7f1a",
        ),
    },
    "sheba-tide": {
        "sheba-tide.json": (
            2478,
            "52e9d8786a3734feafdb302e0df34fc41bba975761c60ca8b69bc0ceeaf0b19c",
        ),
    },
    "catppuccin-mocha": {
        "catppuccin-mocha.json": (
            1823,
            "8144f4349655f83c783e2d217923dd8676425fb316a50f32c5d22bf2a66e564a",
        ),
        "catppuccin-mocha.LICENSE.txt": (
            1531,
            "87d9ffde49b400ff90440c0465c1789592a9564e8c414268b8d4f6f72645ec04",
        ),
    },
}


def _theme_root() -> Path:
    package = Path(__file__).parent
    installed = package / "_bundled_pi_themes"
    try:
        installed.lstat()
    except FileNotFoundError:
        if package.parts[-2:] == ("src", "sheba"):
            checkout = package.parents[1]
            if stat.S_ISREG(
                (checkout / "pyproject.toml").lstat().st_mode
            ) and _is_editable_sheba_checkout(checkout):
                return checkout / "assets" / "pi-themes"
    return installed


def load_pi_theme_files(name: str) -> dict[str, bytes]:
    """Return the selected theme JSON and any required notice, keyed by basename."""
    if not isinstance(name, str) or name not in _THEME_FILES:
        raise InvalidInputError("unknown bundled Pi theme", code="invalid_pi_theme")

    try:
        with open_pinned_directory(_theme_root()) as (_, fd):
            files = {}
            for filename, (size, digest) in _THEME_FILES[name].items():
                data, _ = safe_read_bytes_at(fd, filename, max_bytes=size)
                if len(data) != size or sha256_bytes(data) != digest:
                    raise ValueError("bundled Pi theme digest mismatch")
                files[filename] = data
    except (OSError, ShebaError, ValueError, RecursionError):
        raise StateIOError(
            "bundled Pi theme could not be verified", code="pi_theme_unverified"
        ) from None
    return files
