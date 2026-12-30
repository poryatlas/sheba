import hashlib
import json
import unittest
from pathlib import Path

import pytest

from sheba import pi_themes
from sheba.types import InvalidInputError, StateIOError

_THEME_DIR = Path(__file__).resolve().parents[1] / "assets/pi-themes"
_TERMINAL_BG = "#181A20"
_LYTMODE_BG = "#2D3039"

# The complete role set in Pi 1.10.0's built-in dark theme.
_COLOR_ROLES = {
    "accent",
    "border",
    "borderAccent",
    "borderMuted",
    "success",
    "error",
    "warning",
    "muted",
    "dim",
    "text",
    "thinkingText",
    "selectedBg",
    "scrollbarTrack",
    "scrollbarThumb",
    "searchMatchBg",
    "searchMatchText",
    "userMessageBg",
    "userMessageText",
    "customMessageBg",
    "customMessageText",
    "customMessageLabel",
    "toolPendingBg",
    "toolSuccessBg",
    "toolErrorBg",
    "toolTitle",
    "toolOutput",
    "mdHeading",
    "mdLink",
    "mdLinkUrl",
    "mdCode",
    "mdCodeBlock",
    "mdCodeBlockBorder",
    "mdQuote",
    "mdQuoteBorder",
    "mdHr",
    "mdListBullet",
    "toolDiffAdded",
    "toolDiffRemoved",
    "toolDiffContext",
    "syntaxComment",
    "syntaxKeyword",
    "syntaxFunction",
    "syntaxVariable",
    "syntaxString",
    "syntaxNumber",
    "syntaxType",
    "syntaxOperator",
    "syntaxPunctuation",
    "thinkingOff",
    "thinkingMinimal",
    "thinkingLow",
    "thinkingMedium",
    "thinkingHigh",
    "thinkingXhigh",
    "thinkingMax",
    "bashMode",
}


def _relative_luminance(color: str) -> float:
    def linearize(channel: float) -> float:
        if channel <= 0.04045:
            return channel / 12.92
        return ((channel + 0.055) / 1.055) ** 2.4

    red, green, blue = (linearize(int(color[i : i + 2], 16) / 255) for i in (1, 3, 5))
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


def _contrast(first: str, second: str) -> float:
    darker, lighter = sorted((_relative_luminance(first), _relative_luminance(second)))
    return (lighter + 0.05) / (darker + 0.05)


class _PiThemeAssertions(unittest.TestCase):
    theme_path: Path

    @classmethod
    def setUpClass(cls):
        cls.theme = json.loads(cls.theme_path.read_text(encoding="utf-8"))
        cls.palette = cls.theme["vars"]
        cls.colors = {
            role: cls.palette.get(value, value) for role, value in cls.theme["colors"].items()
        }

    def assert_native_theme_shape(self):
        self.assertEqual(
            set(self.theme), {"$schema", "name", "appearance", "vars", "colors", "export"}
        )
        self.assertEqual(self.theme["$schema"], "https://pi.dev/schemas/theme.schema.json")
        self.assertEqual(self.theme["name"], self.theme_path.stem)
        self.assertEqual(self.theme["appearance"], "dark")
        self.assertEqual(set(self.colors), _COLOR_ROLES)
        self.assertEqual(set(self.theme["export"]), {"pageBg", "cardBg", "infoBg"})
        export_colors = {
            role: self.palette.get(value, value) for role, value in self.theme["export"].items()
        }
        for section in (self.palette, self.colors, export_colors):
            for role, value in section.items():
                with self.subTest(role=role):
                    self.assertRegex(value, r"\A#[0-9A-Fa-f]{6}\Z")

    def assert_role_contrast(self, background, foregrounds, minimum=4.5):
        backdrop = self.colors.get(background, background)
        for foreground in foregrounds:
            with self.subTest(foreground=foreground, background=background):
                self.assertGreaterEqual(_contrast(self.colors[foreground], backdrop), minimum)

    def assert_message_and_tool_panels(self):
        self.assert_role_contrast("userMessageBg", ("userMessageText",))
        self.assert_role_contrast("customMessageBg", ("customMessageText", "customMessageLabel"))
        for background in ("toolPendingBg", "toolSuccessBg", "toolErrorBg"):
            self.assert_role_contrast(
                background,
                ("toolTitle", "toolOutput", "toolDiffAdded", "toolDiffRemoved", "toolDiffContext"),
            )


class TestPiTheme(_PiThemeAssertions):
    theme_path = _THEME_DIR / "sheba-tide.json"

    def test_native_theme_shape(self):
        self.assert_native_theme_shape()

    def test_terminal_text_and_selection(self):
        self.assert_role_contrast(_TERMINAL_BG, ("text", "muted", "dim", "thinkingText"), 7)
        self.assert_role_contrast("selectedBg", ("text", "accent"), 7)
        self.assert_role_contrast("selectedBg", ("muted", "dim"))
        self.assertGreaterEqual(_contrast(self.colors["selectedBg"], _TERMINAL_BG), 1.5)
        self.assert_role_contrast("searchMatchBg", ("searchMatchText",))

    def test_message_and_tool_panels(self):
        self.assert_message_and_tool_panels()

    def test_approval_prompts_and_choices(self):
        roles = ("accent", "text", "muted", "dim", "success", "warning", "error")
        for background in (_TERMINAL_BG, "selectedBg"):
            self.assert_role_contrast(background, roles)
        self.assert_role_contrast(_TERMINAL_BG, ("borderAccent",), 3)


class TestLytmodeTheme(_PiThemeAssertions):
    theme_path = _THEME_DIR / "sheba-lytmode.json"

    def test_palette_attribution(self):
        notice = self.theme_path.with_suffix(".LICENSE.txt").read_bytes()
        provenance, license_text = notice.split(b"\n\n", maxsplit=1)
        self.assertIn(b"github-main-user/lytmode.nvim", provenance)
        self.assertIn(b"9ceaa04525edcc9dadfa7ff5cb835e7f49cfc71d", provenance)
        self.assertEqual(
            hashlib.sha256(license_text).hexdigest(),
            "a40b887ebe6b07d5a138c066fd904543d08a5c85d8e628b194e55a1b136e57e1",
        )

    def test_native_theme_shape(self):
        self.assert_native_theme_shape()

    def test_terminal_and_selection_contrast(self):
        prompt_roles = ("accent", "text", "muted", "dim", "success", "warning", "error")
        syntax_roles = sorted(role for role in self.colors if role.startswith("syntax"))
        for background in (_TERMINAL_BG, _LYTMODE_BG):
            self.assert_role_contrast(background, (*prompt_roles, "thinkingText", *syntax_roles))
            self.assert_role_contrast(background, ("borderAccent",), 3)
            self.assertGreaterEqual(_contrast(self.colors["selectedBg"], background), 1.35)
        self.assert_role_contrast("selectedBg", prompt_roles)
        self.assert_role_contrast("searchMatchBg", ("searchMatchText",))

    def test_message_and_tool_panels(self):
        self.assert_message_and_tool_panels()


class TestCatppuccinMochaTheme(unittest.TestCase):
    def test_vendored_theme_and_license(self):
        theme = (_THEME_DIR / "catppuccin-mocha.json").read_bytes()
        notice = (_THEME_DIR / "catppuccin-mocha.LICENSE.txt").read_bytes()
        provenance, license_text = notice.split(b"\n\n", maxsplit=1)
        self.assertIn(b"catppuccin-pi-theme 0.1.6", provenance)
        self.assertEqual(
            hashlib.sha256(theme).hexdigest(),
            "8144f4349655f83c783e2d217923dd8676425fb316a50f32c5d22bf2a66e564a",
        )
        self.assertEqual(
            hashlib.sha256(license_text).hexdigest(),
            "76f8e1d1e7c5a3327e12f441744bf29fe2b9baa172d966166b80a83ecf83a41d",
        )


@pytest.mark.parametrize(
    ("theme", "filenames"),
    [
        ("sheba-lytmode", ("sheba-lytmode.json", "sheba-lytmode.LICENSE.txt")),
        ("sheba-tide", ("sheba-tide.json",)),
        ("catppuccin-mocha", ("catppuccin-mocha.json", "catppuccin-mocha.LICENSE.txt")),
    ],
)
def test_load_pi_theme_files(theme, filenames, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert pi_themes.load_pi_theme_files(theme) == {
        filename: (_THEME_DIR / filename).read_bytes() for filename in filenames
    }


@pytest.mark.parametrize(
    "name", ["system", "lytmode", "sheba-lytmode.json", "../sheba-tide", "/catppuccin-mocha"]
)
def test_rejects_unknown_theme_before_discovery(name, monkeypatch):
    monkeypatch.setattr(pi_themes, "_theme_root", lambda: pytest.fail("opened theme root"))
    with pytest.raises(InvalidInputError, match="unknown bundled Pi theme") as err:
        pi_themes.load_pi_theme_files(name)
    assert err.value.code == "invalid_pi_theme"


@pytest.fixture
def installed_theme_root(tmp_path, monkeypatch):
    root = tmp_path / "site-packages" / "sheba" / "_bundled_pi_themes"
    root.parent.mkdir(parents=True)
    monkeypatch.setattr(pi_themes, "__file__", str(root.parent / "pi_themes.py"))
    monkeypatch.chdir(_THEME_DIR.parents[1])
    return root


def test_missing_installed_bundle_does_not_use_checkout(installed_theme_root):
    assert not installed_theme_root.exists()
    with pytest.raises(StateIOError, match="bundled Pi theme could not be verified") as err:
        pi_themes.load_pi_theme_files("sheba-tide")
    assert err.value.code == "pi_theme_unverified"


def test_missing_editable_bundle_requires_matching_checkout(tmp_path, monkeypatch):
    package = tmp_path / "src" / "sheba"
    package.mkdir(parents=True)
    (tmp_path / "pyproject.toml").touch()
    source = tmp_path / "assets" / "pi-themes"
    source.mkdir(parents=True)
    name = "sheba-tide.json"
    (source / name).write_bytes((_THEME_DIR / name).read_bytes())
    monkeypatch.setattr(pi_themes, "__file__", str(package / "pi_themes.py"))

    with pytest.raises(StateIOError, match="bundled Pi theme could not be verified"):
        pi_themes.load_pi_theme_files("sheba-tide")


def test_present_editable_bundle_with_missing_file_never_falls_back(tmp_path, monkeypatch):
    package = tmp_path / "src" / "sheba"
    (package / "_bundled_pi_themes").mkdir(parents=True)
    monkeypatch.setattr(pi_themes, "__file__", str(package / "pi_themes.py"))
    monkeypatch.setattr(
        pi_themes, "_is_editable_sheba_checkout", lambda _: pytest.fail("tried source fallback")
    )
    with pytest.raises(StateIOError, match="bundled Pi theme could not be verified"):
        pi_themes.load_pi_theme_files("sheba-tide")


@pytest.mark.parametrize("damaged", ["missing", "tampered", "symlink"])
@pytest.mark.parametrize("filename", ["sheba-lytmode.json", "sheba-lytmode.LICENSE.txt"])
def test_rejects_unverified_installed_theme_file(installed_theme_root, damaged, filename):
    installed_theme_root.mkdir()
    for expected in ("sheba-lytmode.json", "sheba-lytmode.LICENSE.txt"):
        (installed_theme_root / expected).write_bytes((_THEME_DIR / expected).read_bytes())
    path = installed_theme_root / filename
    match damaged:
        case "missing":
            path.unlink()
        case "tampered":
            data = path.read_bytes()
            path.write_bytes(b"X" + data[1:])
        case "symlink":
            path.unlink()
            path.symlink_to(_THEME_DIR / filename)

    with pytest.raises(StateIOError, match="bundled Pi theme could not be verified") as err:
        pi_themes.load_pi_theme_files("sheba-lytmode")
    assert err.value.code == "pi_theme_unverified"


def test_rejects_symlinked_installed_theme_directory(installed_theme_root):
    installed_theme_root.symlink_to(_THEME_DIR, target_is_directory=True)
    with pytest.raises(StateIOError, match="bundled Pi theme could not be verified"):
        pi_themes.load_pi_theme_files("sheba-tide")
