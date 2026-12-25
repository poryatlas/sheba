"""Resource collection, diagnostics, and read-only onboarding contracts."""

from __future__ import annotations

import builtins
import errno
import fcntl
import hashlib
import importlib.metadata
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tomllib
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from zipfile import ZipFile

import pytest

from conftest import (
    HermeticEnv,
    SkillTreeFactory,
    WorktreeFixtures,
    add_linked_worktree,
    create_canary_files,
    init_git_repo,
    install_fixture_sheba_launcher,
    make_skill_tree,
    run_sheba_subprocess,
)
from sheba.types import ExitCode, ShebaError, SkillResource, SourceLayer, Visibility

_CHECKOUT = Path(__file__).resolve().parents[1]
_BUNDLED_SKILL_IDS = ("adversarial-review", "ai-diff-review", "multi-model-collab")
_EMPTY_FOOTPRINT = {
    "rule_bytes": 0,
    "skill_index_bytes": 0,
    "skill_body_bytes": 0,
    "mcp_schema_bytes": "unknown",
}


def _skill(root: Path, path: str | None = None) -> SkillResource:
    return SkillResource(
        id=root.name,
        path=root.name if path is None else path,
        asset_root=str(root.parent),
        source_layer=SourceLayer.GLOBAL,
        visibility=Visibility.PUBLIC,
    )


def test_bundled_catalog_uses_only_installed_package_and_allows_trusted_toggles(
    v02_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sheba.resources as resources
    from sheba.config import load_config

    installed = v02_env.root / "installed" / "sheba"
    monkeypatch.setattr(resources, "__file__", str(installed / "resources" / "__init__.py"))
    make_skill_tree(v02_env.root / "skills" / "adversarial-review")
    (v02_env.root / "pyproject.toml").write_text('[project]\nname = "sheba"\n', encoding="utf-8")
    monkeypatch.chdir(v02_env.root)
    assert resources.bundled_skills() == {}

    package = make_skill_tree(installed / "_bundled_skills" / "adversarial-review")
    make_skill_tree(installed / "_bundled_skills" / "third-party")
    catalog = resources.bundled_skills()
    assert set(catalog) == {"adversarial-review"}
    skill = catalog["adversarial-review"]
    assert skill.asset_root == str(package.parent)
    assert skill.path == package.name
    assert skill.visibility is Visibility.PUBLIC
    assert skill.source_layer is SourceLayer.BUNDLED
    assert skill.enabled_by_default is False

    v02_env.write_global_config("[skills.adversarial-review]\nenabled_by_default = true\n")
    v02_env.write_host_toml('[skills.adversarial-review]\nhosts = ["pi"]\n')
    loaded = load_config(v02_env.root, v02_env.env)
    assert loaded is not None
    overridden = loaded.skills["adversarial-review"]
    assert overridden.enabled_by_default is True and overridden.hosts == ("pi",)
    assert overridden.path == package.name and overridden.asset_root == str(package.parent)
    assert overridden.visibility is Visibility.PUBLIC
    assert overridden.field_provenance["path"].source_layer is SourceLayer.BUNDLED
    assert overridden.field_provenance["enabled_by_default"].source_layer is SourceLayer.GLOBAL
    assert overridden.field_provenance["hosts"].source_layer is SourceLayer.MACHINE


def test_bundled_catalog_uses_anchored_editable_checkout_only_when_package_assets_are_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sheba.resources as resources

    package = tmp_path / "src" / "sheba"
    module = package / "resources" / "__init__.py"
    module.parent.mkdir(parents=True)
    module.touch()
    monkeypatch.setattr(resources, "__file__", str(module))
    source = make_skill_tree(tmp_path / "skills" / "adversarial-review")
    assert resources.bundled_skills() == {}
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "sheba"\n', encoding="utf-8")
    # Unrelated checkout without matching editable distribution metadata stays rejected.
    assert resources.bundled_skills() == {}

    class _FakeEditableDist:
        def read_text(self, filename: str) -> str | None:
            if filename != "direct_url.json":
                return None
            return json.dumps({"url": tmp_path.as_uri(), "dir_info": {"editable": True}})

    monkeypatch.setattr(importlib.metadata, "distribution", lambda _: _FakeEditableDist())
    catalog = resources.bundled_skills()
    assert set(catalog) == {source.name}
    assert catalog[source.name].asset_root == str(source.parent)

    installed = package / "_bundled_skills"
    installed.symlink_to(tmp_path / "missing")
    with pytest.raises(ShebaError, match="catalog is not a safe directory"):
        resources.bundled_skills()
    installed.unlink()
    wheel_skill = make_skill_tree(installed / "multi-model-collab")
    catalog = resources.bundled_skills()
    assert set(catalog) == {wheel_skill.name}
    assert catalog[wheel_skill.name].asset_root == str(installed)


def _skill_footprint(markdown: Path) -> dict[str, object]:
    raw = markdown.read_bytes()
    assert raw.startswith(b"---\n")
    _, closing, body = raw[4:].partition(b"\n---\n")
    assert closing
    return {
        "skill_index_bytes": len(raw) - len(body),
        "skill_body_bytes": len(body),
        "license_files": ["LICENSE"],
    }


def _assert_inactive_bundled_catalog(resources: dict, skills_root: Path) -> None:
    assert [item["id"] for item in resources["catalog"]] == list(_BUNDLED_SKILL_IDS)
    for item in resources["catalog"]:
        skill_id = item["id"]
        assert item == {
            "kind": "skill",
            "id": skill_id,
            "source_layer": "bundled",
            "visibility": "public",
            "enabled_by_default": False,
            "hosts": ["pi", "codex", "dsh", "agy"],
            "host_eligible": True,
            "active": False,
            "activation_source": None,
            "footprint": _skill_footprint(skills_root / skill_id / "SKILL.md"),
        }
    assert resources["effective"] == []
    assert resources["effective_footprint"] == _EMPTY_FOOTPRINT


def _filesystem_metadata(root: Path) -> dict[Path, tuple[int, ...]]:
    metadata = {}
    for path in (root, *root.rglob("*")):
        info = path.lstat()
        metadata[path] = (
            info.st_mode,
            info.st_ino,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )
    return metadata


def test_bundled_skills_pass_safe_collection() -> None:
    from sheba.hosts.pi import _has_pi_skill_description
    from sheba.resources import bundled_skills
    from sheba.resources.collect import collect_skill, skill_frontmatter
    from sheba.safeio import (
        contains_secret_component,
        contains_secret_pattern,
        is_protected_segment,
    )

    catalog = bundled_skills()
    assert sorted(catalog) == list(_BUNDLED_SKILL_IDS)
    source = _CHECKOUT / "skills"
    assert sorted(path.name for path in source.iterdir()) == list(_BUNDLED_SKILL_IDS)
    license_text = (_CHECKOUT / "LICENSE").read_bytes()
    for skill_id, skill in catalog.items():
        source_dir = source / skill_id
        assert stat.S_ISDIR(source_dir.lstat().st_mode)
        assert sorted(path.name for path in source_dir.iterdir()) == ["LICENSE", "SKILL.md"]
        snapshot = collect_skill(skill)
        assert snapshot.skill_id == skill_id
        assert snapshot.license_files == ("LICENSE",)
        license_entry, markdown_entry = snapshot.entries
        assert license_entry.relpath == "LICENSE" and license_entry.content == license_text
        assert markdown_entry.relpath == "SKILL.md"
        for entry in snapshot.entries:
            path = source_dir / entry.relpath
            info = path.lstat()
            assert stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            for part in (skill_id, *Path(entry.relpath).parts):
                assert not part.startswith(".") and not is_protected_segment(part)
                assert not contains_secret_component(part)
            assert entry.content == path.read_bytes()
            contents = entry.content.decode("utf-8")
            assert not contains_secret_pattern(contents)
            assert not any(contains_secret_component(token) for token in contents.split())
        markdown = markdown_entry.content
        assert f"name: {skill_id}" in skill_frontmatter(markdown).splitlines()
        assert _has_pi_skill_description(markdown)
        footprint = _skill_footprint(source_dir / "SKILL.md")
        assert snapshot.skill_index_bytes == footprint["skill_index_bytes"]
        assert snapshot.skill_body_bytes == footprint["skill_body_bytes"]


def test_bundled_catalog_inspects_inactive_skills_without_writes(
    v02_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from sheba.cli import main

    def reject_lock(*_args):
        pytest.fail("check acquired a lock")

    env = v02_env
    before = _filesystem_metadata(env.root)
    monkeypatch.setattr(fcntl, "flock", reject_lock)
    monkeypatch.chdir(env.root)
    with patch.dict(os.environ, env.env, clear=True):
        assert main(["check", "--json"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    _assert_inactive_bundled_catalog(json.loads(captured.out)["resources"], _CHECKOUT / "skills")
    assert not env.sheba_state_dir.exists()
    assert _filesystem_metadata(env.root) == before


def test_editable_fallback_ignores_unrelated_vendored_project_skills(
    v02_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sheba.resources as resources

    foreign = v02_env.root / "foreign-project"
    vendored = foreign / "src" / "sheba" / "resources" / "__init__.py"
    vendored.parent.mkdir(parents=True)
    vendored.write_text("", encoding="utf-8")
    (foreign / "pyproject.toml").write_text('[project]\nname = "foreign"\n', encoding="utf-8")
    make_skill_tree(foreign / "skills" / "adversarial-review")
    monkeypatch.setattr(resources, "__file__", str(vendored))
    monkeypatch.chdir(foreign)
    assert resources.bundled_skills() == {}

    class _RelativeEditableDist:
        def read_text(self, filename: str) -> str | None:
            if filename != "direct_url.json":
                return None
            return json.dumps({"url": "file://", "dir_info": {"editable": True}})

    monkeypatch.setattr(importlib.metadata, "distribution", lambda _: _RelativeEditableDist())
    assert resources.bundled_skills() == {}


def test_bundled_skill_collector_rejects_hardlinked_package_files(
    v02_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import sheba.resources as resources
    from sheba.cli import main

    installed = v02_env.root / "hardlinked-site" / "sheba"
    monkeypatch.setattr(resources, "__file__", str(installed / "resources" / "__init__.py"))
    package = make_skill_tree(installed / "_bundled_skills" / "adversarial-review")
    alias = v02_env.root / "cache-link-SKILL.md"
    os.link(package / "SKILL.md", alias)
    assert (package / "SKILL.md").lstat().st_nlink == 2
    monkeypatch.chdir(v02_env.root)
    with patch.dict(os.environ, v02_env.env, clear=True):
        code = main(["check", "--json"])
    captured = capsys.readouterr()
    assert code == 2 and captured.out == ""
    assert "single link" in captured.err or "one link" in captured.err


def test_offline_wheel_discovers_bundled_skills_outside_checkout(v02_env: HermeticEnv) -> None:
    uv = shutil.which("uv")
    assert uv is not None, "uv is required to build and install the test wheel"

    def run_uv(*args: str) -> None:
        result = subprocess.run(
            [uv, *args], cwd=_CHECKOUT, capture_output=True, text=True, check=False, timeout=60
        )
        assert result.returncode == 0, result.stderr

    env = v02_env
    install_root = env.root / "external-install"
    console = install_root / "bin" / "sheba"
    starter_prefix = "sheba/_bundled_starters/standard-v1/"
    starter_files = {"global/config.toml", "catalog.toml", "examples/private-gateway.toml"}
    starter_source = _CHECKOUT / "starters" / "standard-v1"
    with TemporaryDirectory(dir=env.root) as dist:
        run_uv("build", "--offline", "--wheel", "--out-dir", dist)
        (wheel,) = Path(dist).glob("sheba-*.whl")
        assert wheel.name.endswith("-py3-none-any.whl")
        prefix = "sheba/_bundled_skills/"
        with ZipFile(wheel) as archive:
            expected = {
                f"{skill_id}/{name}"
                for skill_id in _BUNDLED_SKILL_IDS
                for name in ("LICENSE", "SKILL.md")
            }
            assert {
                path.removeprefix(prefix) for path in archive.namelist() if path.startswith(prefix)
            } == expected
            for path in expected:
                assert archive.read(prefix + path) == (_CHECKOUT / "skills" / path).read_bytes()
            assert {
                path.removeprefix(starter_prefix)
                for path in archive.namelist()
                if path.startswith(starter_prefix)
            } == starter_files
            for path in starter_files:
                assert archive.read(starter_prefix + path) == (starter_source / path).read_bytes()
        run_uv("venv", "--offline", "--python", sys.executable, str(install_root))
        # A copied installation gives the descriptor reader regular, single-link skill files.
        run_uv(
            "pip",
            "install",
            "--offline",
            "--no-build",
            "--no-compile",
            "--link-mode",
            "copy",
            "--python",
            str(install_root / "bin" / "python"),
            str(wheel),
        )

    (site_packages,) = install_root.glob("lib/python*/site-packages")
    skills_root = site_packages / "sheba" / "_bundled_skills"
    outside = env.root / "unrelated-empty-directory"
    outside.mkdir()
    assert not outside.resolve().is_relative_to(_CHECKOUT)
    audit_dir = env.root / "wheel-audit"
    audit_dir.mkdir()
    (audit_dir / "sitecustomize.py").write_text(
        """\
import atexit
import json
import os
import sys

def require_read_only(event, args):
    if event == "open":
        path, _, flags = args
        if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC):
            raise AssertionError(f"write-capable open: {path}")
        if isinstance(path, (str, bytes)) and os.path.basename(os.fsdecode(path)) == "state.lock":
            raise AssertionError("check opened state.lock")
    if event in {"fcntl.flock", "fcntl.lockf"}:
        raise AssertionError(f"check acquired a lock: {event}")

@atexit.register
def report_bundle_roots():
    from sheba.resources import bundled_skills
    print(json.dumps({name: skill.asset_root for name, skill in bundled_skills().items()}),
          file=sys.stderr)

sys.addaudithook(require_read_only)
""",
        encoding="utf-8",
    )
    isolated_env = env.env | {"PATH": f"{console.parent}{os.pathsep}{env.env['PATH']}"}
    isolated_env.pop("PYTHONDONTWRITEBYTECODE")
    isolated_env["PYTHONPATH"] = str(audit_dir)

    def check(cwd: Path) -> dict:
        assert not list(env.root.rglob("*.pyc"))
        before = _filesystem_metadata(env.root)
        result = subprocess.run(
            [str(console), "check", "--json"],
            cwd=cwd,
            env=isolated_env,
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stderr) == dict.fromkeys(_BUNDLED_SKILL_IDS, str(skills_root))
        assert _filesystem_metadata(env.root) == before
        assert not env.sheba_state_dir.exists()
        return json.loads(result.stdout)["resources"]

    _assert_inactive_bundled_catalog(check(outside), skills_root)
    for path in starter_files:
        installed = site_packages / starter_prefix / path
        assert installed.read_bytes() == (starter_source / path).read_bytes()
        assert installed.stat().st_nlink == 1
    for command in ("list", "status"):
        before = _filesystem_metadata(env.root)
        result = subprocess.run(
            [str(console), "model", command, "--json"],
            cwd=outside,
            env=isolated_env,
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        assert result.returncode == 0, result.stderr
        report = json.loads(result.stdout)
        assert report["recommendations"]["main"] == "pi-sonnet"
        assert ("models" in report) == (command == "list")
        assert _filesystem_metadata(env.root) == before
    repo = init_git_repo(env.root / "external-worktree", env=env.env)
    skill_id = "adversarial-review"
    local_skill = make_skill_tree(repo / "local-example")
    (repo / "sheba.toml").write_text(
        f'schema_version = 1\nskills_enable = ["{skill_id}"]\n'
        f'[skills.local-example]\npath = "{local_skill.name}"\n',
        encoding="utf-8",
    )
    resources = check(repo)
    bundled, local = resources["effective"]
    assert (bundled["id"], bundled["source_layer"]) == (skill_id, "bundled")
    assert (local["id"], local["source_layer"]) == (local_skill.name, "project")
    assert bundled["activation_source"]["source_field"] == "skills_enable"
    assert (
        bundled["activation_source"]["source_layer"]
        == local["activation_source"]["source_layer"]
        == "project"
    )
    assert bundled["footprint"] == _skill_footprint(skills_root / skill_id / "SKILL.md")
    assert local["footprint"] == _skill_footprint(local_skill / "SKILL.md")
    assert resources["effective_footprint"] == _EMPTY_FOOTPRINT | {
        key: bundled["footprint"][key] + local["footprint"][key]
        for key in ("skill_index_bytes", "skill_body_bytes")
    }

    from test_bootstrap import fake_pi

    bootstrap_env = fake_pi(env)
    args = [str(console), "bootstrap", "pi", "--instance", "managed", "--json"]

    def bootstrap(*flags):
        result = subprocess.run(
            [*args, *flags],
            cwd=outside,
            env=bootstrap_env,
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        assert result.returncode == 0, (result.stdout, result.stderr)
        return json.loads(result.stdout)

    before = _filesystem_metadata(env.root)
    preview = bootstrap("--dry-run")
    assert preview["status"] == "preview"
    assert _filesystem_metadata(env.root) == before
    assert bootstrap("--accept-plan", preview["plan_digest"])["status"] == "applied"
    assert bootstrap("--yes")["status"] == "unchanged"
    assert {path.name for path in env.sheba_bin_dir.iterdir()} == {
        "sheba-pi",
        "sheba-codex",
        "sheba-agy",
        "pi-clean",
        "pi-daily",
        "codex-clean",
        "codex-daily",
        "agy-clean",
        "agy-daily",
    }
    assert stat.S_IMODE((env.sheba_config_dir / "host.toml").stat().st_mode) == 0o600
    assert stat.S_IMODE((env.sheba_global_dir / "config.toml").stat().st_mode) == 0o600
    for shell in ("bash", "zsh", "fish"):
        result = subprocess.run(
            [str(console), "completion", shell],
            cwd=outside,
            env=isolated_env,
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        assert result.returncode == 0 and "bootstrap" in result.stdout


def test_collect_curated_skill_preserves_attribution_outside_footprint(tmp_path: Path) -> None:
    from sheba.resources.collect import collect_skill

    header = b"---\nname: curated-example\ndescription: Curated fixture\n---\n"
    body = b"# Curated skill fixture\n"
    package = make_skill_tree(tmp_path / "curated-example", skill_md=header + body)
    attribution = {
        "LICENSE": b"Original license\n",
        "LICENSE-upstream": b"Upstream license\n",
        "NOTICE": b"Original notice\n",
        "scripts/notice.txt": b"Nested notice\n",
    }
    for name, contents in attribution.items():
        (package / name).write_bytes(contents)

    snapshot = collect_skill(replace(_skill(package), source_layer=SourceLayer.BUNDLED))
    assert snapshot.license_files == tuple(sorted(attribution))
    assert {entry.relpath: entry.content for entry in snapshot.entries if entry.is_license} == (
        attribution
    )
    assert (snapshot.skill_index_bytes, snapshot.skill_body_bytes) == (len(header), len(body))


def test_collect_skill_golden_snapshot(skill_tree_factory: SkillTreeFactory) -> None:
    from sheba.resources.collect import collect_skill, materialized_file_mode

    package = skill_tree_factory.corp_runbook()
    snapshot = collect_skill(_skill(package))
    assert snapshot.skill_id == "corp-runbook"
    assert snapshot.skill_index_bytes == 61
    assert snapshot.skill_body_bytes == 43
    assert snapshot.license_files == ("LICENSE",)
    assert (
        snapshot.tree_sha256 == "d0e011703aeacebd2732896eda1be515e1c6b410b61a20ce682cb296b3c838f2"
    )
    assert [(item.relpath, item.exec_bits, item.sha256) for item in snapshot.entries] == [
        ("LICENSE", 0, "267f7a2e19dfa9df99af774520985a0e521925293ea5b7e767ab06969d06bf91"),
        ("SKILL.md", 0, "c72ab921c444f2eeb2879835e81293f466730bf0369ab9f6e253ffd2f40b10a8"),
        ("notes/résumé.md", 0, "fe7f2b9471c95e0418b241b6f9ad71e5c59537d923a7314fe04c9e5e252ebb88"),
        (
            "scripts/check.sh",
            64,
            "306c6ca7407560340797866e077e053627ad409277d1b9da58106fce4cf717cb",
        ),
    ]
    assert {
        item.relpath: materialized_file_mode(item, host_writable_native=True)
        for item in snapshot.entries
    } == {
        "LICENSE": 0o600,
        "SKILL.md": 0o600,
        "notes/résumé.md": 0o600,
        "scripts/check.sh": 0o700,
    }
    assert {
        item.relpath: materialized_file_mode(item, host_writable_native=False)
        for item in snapshot.entries
    } == {
        "LICENSE": 0o400,
        "SKILL.md": 0o400,
        "notes/résumé.md": 0o400,
        "scripts/check.sh": 0o500,
    }
    (package / "notes" / "NOTICE.txt").write_text("Nested attribution\n")
    (package / "scripts" / "license-extra").write_text("Nested license\n")
    snapshot = collect_skill(_skill(package))
    assert snapshot.license_files == ("LICENSE", "notes/NOTICE.txt", "scripts/license-extra")
    assert snapshot.skill_body_bytes == 43


@pytest.mark.parametrize(
    ("case", "index", "body"),
    [
        ("lf", b"---\nname: example\ndescription: Fixture skill\n---\n", b"# Fixture\n"),
        (
            "crlf",
            b"---\r\nname: example\r\ndescription: Fixture skill\r\n---\r\n",
            b"# Fixture\r\n",
        ),
        (
            "multibyte",
            "---\nname: example\ndescription: Café\n---\n".encode(),
            "# Résumé\n".encode(),
        ),
        ("closing-at-eof", b"---\nname: example\ndescription: Fixture skill\n---", b""),
        ("no-frontmatter", b"", b"# Fixture without frontmatter\n"),
    ],
)
def test_collect_skill_preserves_raw_frontmatter_boundaries(
    skill_tree_factory: SkillTreeFactory, case: str, index: bytes, body: bytes
) -> None:
    from sheba.resources.collect import collect_skill

    snapshot = collect_skill(_skill(skill_tree_factory.framing(case)))
    assert (snapshot.skill_index_bytes, snapshot.skill_body_bytes) == (len(index), len(body))


@pytest.mark.parametrize(
    "entry",
    [
        "symlink",
        "symlink-dir",
        "hardlink",
        ".env",
        ".git",
        ".DS_Store",
        "auth.json",
        "sessions",
        "fifo",
        "non-utf8",
    ],
)
def test_collect_skill_rejects_unsafe_entries(
    skill_tree_factory: SkillTreeFactory, entry: str
) -> None:
    from sheba.resources.collect import collect_skill

    with pytest.raises(ShebaError) as raised:
        collect_skill(_skill(skill_tree_factory.unsafe(entry)))
    assert raised.value.exit_code is ExitCode.INVALID_INPUT_OR_SECURITY


def test_collect_skill_handles_dot_directory_root_but_rejects_escape_and_bad_markdown(
    skill_tree_factory: SkillTreeFactory,
) -> None:
    from sheba.resources.collect import collect_skill

    root = skill_tree_factory.dot_directory_root()
    assert (
        collect_skill(
            replace(
                _skill(root), asset_root=str(skill_tree_factory.root), path=".agents/skills/example"
            )
        ).skill_index_bytes
        > 0
    )
    catalog, escape = skill_tree_factory.escaped_root()
    invalid_utf8 = skill_tree_factory.valid("invalid-utf8")
    (invalid_utf8 / "SKILL.md").write_bytes(b"---\n---\n\xff")
    missing_index = skill_tree_factory.valid("missing-index")
    (missing_index / "SKILL.md").unlink()
    for declaration in (
        replace(_skill(root, escape), asset_root=str(catalog)),
        _skill(skill_tree_factory.framing("unclosed")),
        _skill(invalid_utf8),
        _skill(missing_index),
    ):
        with pytest.raises(ShebaError) as raised:
            collect_skill(declaration)
        assert raised.value.exit_code is ExitCode.INVALID_INPUT_OR_SECURITY


@pytest.mark.parametrize(
    "limit", ["file-size", "package-size", "file-count", "entry-count", "depth"]
)
def test_collect_skill_enforces_exact_package_limits(
    skill_tree_factory: SkillTreeFactory, limit: str
) -> None:
    from sheba.resources.collect import collect_skill

    assert collect_skill(_skill(skill_tree_factory.boundary(limit))).entries
    with pytest.raises(ShebaError) as raised:
        collect_skill(_skill(skill_tree_factory.boundary(limit, over=True)))
    assert raised.value.exit_code is ExitCode.INVALID_INPUT_OR_SECURITY


def test_collect_skill_stops_streaming_on_entry_513(
    skill_tree_factory: SkillTreeFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sheba.resources.collect import collect_skill

    root = skill_tree_factory.wide_shallow()
    identity = root.stat()
    real_scandir = os.scandir
    entries_seen = 0

    def count_entries(entries):
        nonlocal entries_seen
        for entry in entries:
            entries_seen += 1
            assert entries_seen <= 513
            yield entry

    @contextmanager
    def tracked_scandir(directory):
        assert isinstance(directory, int)
        with real_scandir(directory) as entries:
            yield (
                count_entries(entries)
                if os.path.samestat(os.fstat(directory), identity)
                else entries
            )

    monkeypatch.setattr(os, "scandir", tracked_scandir)
    with pytest.raises(ShebaError) as raised:
        collect_skill(_skill(root))
    assert raised.value.exit_code is ExitCode.INVALID_INPUT_OR_SECURITY
    assert entries_seen == 513


def _check(env: HermeticEnv, *args: str, command: str = "check", evidence: dict | None = None):
    return run_sheba_subprocess(
        [command, "--json", *args, *(["--evidence", "-"] if evidence is not None else [])],
        env.env,
        cwd=env.root,
        stdin_text=json.dumps(evidence) if evidence is not None else None,
    )


@pytest.mark.parametrize("mcp_count", [0, 1, 2])
@pytest.mark.parametrize("command", ["check", "doctor"])
def test_resource_reports_exact_footprint_under_ascii_locale(
    v02_env: HermeticEnv, skill_tree_factory: SkillTreeFactory, mcp_count: int, command: str
) -> None:
    env = v02_env
    package = skill_tree_factory.corp_runbook()
    env.sheba_global_dir.mkdir()
    (env.sheba_global_dir / "résumé.md").write_bytes("# Café\r\n".encode())
    config = f'''
[skills.runbook]
path = "{package}"
visibility = "public"
enabled_by_default = true
[rules.style]
path = "global/résumé.md"
visibility = "public"
enabled_by_default = true
[rules.disabled]
text = "ignored"
visibility = "public"
'''
    for index in range(mcp_count):
        config += f"""
[mcps.docs-{index}]
transport = "stdio"
command = "bin/docs"
visibility = "public"
enabled_by_default = true
"""
    env.write_host_toml(config)
    env.env.update(LC_ALL="C", PYTHONUTF8="0", PYTHONCOERCECLOCALE="0")
    result = _check(env, command=command)
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    resources = report["resources"]
    assert resources["effective_footprint"] == {
        "rule_bytes": len("# Café\r\n".encode()),
        "skill_index_bytes": 61,
        "skill_body_bytes": 43,
        "mcp_schema_bytes": "unknown",
    }
    assert len([row for row in resources["effective"] if row["kind"] == "mcp"]) == mcp_count
    assert next(row for row in resources["catalog"] if row["id"] == "disabled")["active"] is False
    assert report["runtime_observed"]["resources"] == []
    assert not env.sheba_state_dir.exists()


def _resource_observation(resource_id: str, kind: str = "skill") -> dict[str, str]:
    return {
        "kind": kind,
        "id": resource_id,
        "projected": "passed",
        "enumerated": "passed",
        "selected": "unverified",
    }


def _evidence(env: HermeticEnv, **extra: object) -> dict:
    return {
        "schema_version": 1,
        "entry": "sheba-pi",
        "host": "pi",
        "session_id": "fixture-session",
        "cwd": str(env.root),
        "provider": None,
        "model": None,
        **extra,
    }


@pytest.mark.parametrize(
    "resources",
    [
        None,
        {},
        [None],
        [{"kind": "skill"}],
        [_resource_observation("example") | {"unexpected": "field"}],
        [_resource_observation("example", "plugin")],
        [_resource_observation("example") | {"projected": "PASS"}],
        [_resource_observation("example") | {"selected": []}],
        [_resource_observation("Invalid")],
        [_resource_observation("sk" + "-synthetic-resource999")],
    ],
)
def test_resource_evidence_requires_closed_records(v02_env: HermeticEnv, resources: object) -> None:
    result = _check(v02_env, evidence=_evidence(v02_env, resources=resources))
    assert result.returncode == 2
    assert json.loads(result.stderr)["error"]["code"] == "invalid_evidence"


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("activate_private", [False, True])
def test_private_resource_diagnostics_never_open_assets_or_echo_identifiers(
    v02_env: HermeticEnv,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    command: str,
    activate_private: bool,
) -> None:
    from sheba.cli import main

    env = v02_env
    private = make_skill_tree(env.root / "internal-asset")
    public = make_skill_tree(env.root / "public-asset")
    enabled = str(activate_private).lower()
    env.write_host_toml(f'''
[skills.visible-example]
path = "{public}"
visibility = "public"
[skills.hidden-example]
path = "{private}"
enabled_by_default = {enabled}
[mcps.hidden-mcp]
transport = "stdio"
command = "bin/internal-mcp"
env_var = "INTERNAL_MCP_TOKEN"
''')
    visible = _resource_observation("visible-example")
    records = [
        visible,
        _resource_observation("hidden-example"),
        _resource_observation("hidden-mcp", "mcp"),
        _resource_observation("unknown-skill"),
    ]
    real_open = os.open

    def guarded_open(path, flags, *args, **kwargs):
        assert private.name not in Path(os.fsdecode(path)).parts
        assert Path(os.fsdecode(path)).name != "state.lock"
        assert not flags & (os.O_CREAT | os.O_WRONLY | os.O_RDWR)
        return real_open(path, flags, *args, **kwargs)

    def guard_flock(*_args):
        pytest.fail("read-only diagnostics acquired a lock")

    monkeypatch.setattr(os, "open", guarded_open)
    monkeypatch.setattr(fcntl, "flock", guard_flock)
    evidence = _evidence(
        env, entry="hidden-example", session_id="skill:hidden-example", resources=records
    )
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(evidence)))
    monkeypatch.chdir(env.root)
    with patch.dict(os.environ, env.env, clear=True):
        code = main([command, "--entry", "hidden-example", "--evidence", "-", "--json"])
    captured = capsys.readouterr()
    assert code == (4 if activate_private else 0)
    for secret in (private.name, "hidden-example", "hidden-mcp", "INTERNAL_MCP_TOKEN"):
        assert secret not in captured.out + captured.err
    assert not env.sheba_state_dir.exists()
    if activate_private:
        assert captured.out == ""
        assert json.loads(captured.err)["error"]["code"] == "grant_required:resource"
    else:
        assert json.loads(captured.out)["runtime_observed"]["resources"] == [visible]


@pytest.mark.parametrize("command", ["check", "doctor"])
@pytest.mark.parametrize("host", ["pi", "codex"])
def test_diagnostics_propagate_cross_state_projection_root_denial(
    v02_env: HermeticEnv,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    command: str,
    host: str,
) -> None:
    from sheba.cli import main

    env = v02_env
    projected = env.root / "other-state" / "projected" / "w-0123456789abcdef" / "native"
    projected.mkdir(parents=True)
    ambient_var = "PI_CODING_AGENT_DIR" if host == "pi" else "CODEX_HOME"
    env.env[ambient_var] = str(projected)
    real_open = os.open

    def guard_opens(path, *args, **kwargs):
        assert "other-state" not in Path(os.fsdecode(path)).parts
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", guard_opens)
    monkeypatch.chdir(env.root)
    with patch.dict(os.environ, env.env, clear=True):
        assert main([command, "--host", host, "--json"]) == 4
    captured = capsys.readouterr()
    assert json.loads(captured.err)["error"]["code"] == "projected_root_reuse_denied"
    assert captured.out == ""


def test_collect_rule_requires_utf8_and_respects_byte_limit(tmp_path: Path) -> None:
    from sheba.resources.collect import collect_rule
    from sheba.types import RuleResource

    limit = 4 * 1024 * 1024
    path = tmp_path / "style.md"
    rule = RuleResource(
        id="style",
        source_layer=SourceLayer.GLOBAL,
        asset_root=str(tmp_path),
        visibility=Visibility.PUBLIC,
        path=path.name,
    )
    path.write_bytes(b"a" * limit)
    assert len(collect_rule(rule)) == limit
    for unsafe in (b"a" * (limit + 1), b"\xff"):
        path.write_bytes(unsafe)
        with pytest.raises(ShebaError) as raised:
            collect_rule(rule)
        assert raised.value.exit_code is ExitCode.INVALID_INPUT_OR_SECURITY


def test_check_capabilities_use_exact_transport_and_keep_entry_label(
    v02_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from sheba.cli import main
    from sheba.hosts import get_adapter
    from sheba.hosts.base import NativeObservation, NativeReadiness
    from sheba.types import CapabilityState, McpTransport

    env = v02_env
    env.write_global_config("""
[providers.endpoint]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://example.invalid/mcp"
[mcps.stdio]
transport = "stdio"
command = "bin/docs"
enabled_by_default = true
[mcps.http]
transport = "streamable-http"
endpoint_ref = "endpoint"
enabled_by_default = true
""")
    adapter = get_adapter("codex")
    version = "0.179.0"
    cap = replace(
        adapter.capability(),
        version_resource_capabilities={},
        version_mcp_transport_capabilities={
            (version, "standalone", McpTransport.STDIO): CapabilityState.PASSED,
            (version, "app-server", McpTransport.STREAMABLE_HTTP): CapabilityState.PASSED,
        },
    )
    monkeypatch.setattr(adapter, "capability", lambda: cap)
    monkeypatch.setattr(
        adapter,
        "observe_readonly",
        lambda *_a, **_kw: NativeObservation(
            host_binary_status="available",
            host_binary_version=version,
        ),
    )
    monkeypatch.setattr(
        adapter, "effective_native_readiness_readonly", lambda *_a: NativeReadiness()
    )
    monkeypatch.chdir(env.root)
    with patch.dict(os.environ, env.env, clear=True):
        assert main(["check", "--host", "codex", "--entry", "app-server", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["entry"] == "app-server"
    assert {r["id"]: r["host_capability"] for r in report["resources"]["effective"]} == {
        "stdio": "passed",
        "http": "unverified",
    }
    assert report["readiness"]["host_mcp_transport_capabilities"] == {
        "standalone": {"stdio": "passed", "streamable-http": "unverified"},
        "app-server": {"stdio": "unverified", "streamable-http": "passed"},
    }
    assert report["readiness"]["host_resource_capabilities"] == {
        mode: {"skill": "unverified", "mcp": "passed", "rule": "unverified"}
        for mode in ("standalone", "app-server")
    }


def test_repo_local_alias_cannot_read_denied_private_asset(
    v02_env: HermeticEnv,
    worktree_fixtures: WorktreeFixtures,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from sheba.cli import main

    env = v02_env
    repo = worktree_fixtures.main
    secret_rule = repo / "secret.md"
    secret_rule.write_text("# Private rule\n", encoding="utf-8")
    secret_skill = repo / "corp-skill"
    secret_skill.mkdir()
    (secret_skill / "SKILL.md").write_text("---\nname: secret\n---\n# Secret\n", encoding="utf-8")
    env.write_host_toml(
        "schema_version = 1\n\n"
        "[rules.corp_secret]\n"
        f"path = {json.dumps(str(secret_rule))}\n"
        'visibility = "granted-projects"\n'
        'hosts = ["pi"]\n\n'
        "[skills.corp_skill]\n"
        f"path = {json.dumps(str(secret_skill))}\n"
        'visibility = "granted-projects"\n'
    )
    (repo / "sheba.toml").write_text(
        'schema_version = 1\n\n[rules.local_alias]\npath = "secret.md"\n',
        encoding="utf-8",
    )

    real_open = os.open

    def guard_open(path, *args, **kwargs):
        decoded = Path(os.fsdecode(path))
        if decoded.name == "secret.md" or "corp-skill" in decoded.parts:
            pytest.fail(f"opened denied aliased private asset: {decoded}")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", guard_open)
    monkeypatch.chdir(repo)
    with patch.dict(os.environ, env.env, clear=True):
        # Active alias is denied even when the Machine declaration targets a different host.
        assert main(["check", "--host", "codex", "--json"]) == 4
    captured = capsys.readouterr()
    assert json.loads(captured.err)["error"]["code"] == "grant_required:resource"
    assert "corp_secret" not in captured.out + captured.err
    assert captured.out == ""

    # Disabling the alias still keeps it hidden from catalog with zero opens.
    (repo / "sheba.toml").write_text(
        "schema_version = 1\n"
        'rules_disable = ["local_alias"]\n'
        'skills_disable = ["local_skill_alias"]\n\n'
        '[rules.local_alias]\npath = "secret.md"\n\n'
        '[skills.local_skill_alias]\npath = "corp-skill"\n',
        encoding="utf-8",
    )
    with patch.dict(os.environ, env.env, clear=True):
        assert main(["check", "--host", "codex", "--json"]) == 0
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    catalog_ids = {item["id"] for item in report["resources"]["catalog"]}
    assert "local_alias" not in catalog_ids
    assert "local_skill_alias" not in catalog_ids
    assert "corp_secret" not in captured.out + captured.err
    assert "corp_skill" not in captured.out + captured.err

    # Directory-identity overlap catches case-insensitive aliases via samefile.
    from sheba.policy import _asset_paths_overlap
    from sheba.types import ResourceKind

    upper_skill = repo / "CORP-SKILL"
    real_samefile = os.path.samefile
    monkeypatch.setattr(
        os.path,
        "samefile",
        lambda a, b: (
            True if {Path(a), Path(b)} == {upper_skill, secret_skill} else real_samefile(a, b)
        ),
    )
    assert _asset_paths_overlap(
        ResourceKind.SKILL,
        (upper_skill, upper_skill),
        ResourceKind.SKILL,
        (secret_skill, secret_skill),
    )
    assert _asset_paths_overlap(
        ResourceKind.RULE,
        (upper_skill / "SKILL.md", upper_skill / "SKILL.md"),
        ResourceKind.SKILL,
        (secret_skill, secret_skill),
    )


@pytest.mark.parametrize(
    "profile_name",
    [
        "0123456789abcdef0123456789abcdef01234567",
        "eyjhbgcioijiuzi1nij9.eyjzdwiioiixmjmifq.abc123def456gh",
    ],
)
def test_provenance_redacts_credential_shaped_profile_name(
    v02_env: HermeticEnv,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    profile_name: str,
) -> None:
    from sheba.cli import main

    env = v02_env
    env.write_global_config(
        "schema_version = 1\n\n"
        '[rules.style]\ntext = "# Style"\n\n'
        f'[profiles."{profile_name}"]\n'
        'host = "codex"\n'
        'rules = ["style"]\n'
    )
    monkeypatch.chdir(env.root)
    with patch.dict(os.environ, env.env, clear=True):
        assert main(["check", "--host", "codex", "--profile", profile_name, "--json"]) == 0
    captured = capsys.readouterr()
    assert profile_name not in captured.out + captured.err
    report = json.loads(captured.out)
    assert report["profile"] == "<redacted>"
    assert (
        report["declared"]["provenance"]["rule:style"]["source_field"]
        == "profiles.<redacted>.rules"
    )
    assert (
        report["resources"]["effective"][0]["activation_source"]["source_field"]
        == "profiles.<redacted>.rules"
    )


def test_check_redacts_hidden_resource_id_in_shim_path_and_next_action(
    v02_env: HermeticEnv,
    worktree_fixtures: WorktreeFixtures,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from sheba.cli import main

    env = v02_env
    repo = worktree_fixtures.main
    hidden_id = "hidden-export-rule"
    env.write_host_toml(
        "schema_version = 1\n\n"
        "[export]\n"
        f'bin_dir = "{hidden_id}/bin"\n\n'
        "[profiles.work]\n"
        'host = "codex"\n'
        f'shim_name = "{hidden_id}"\n\n'
        f"[rules.{hidden_id}]\n"
        'text = "# Secret"\n'
        'visibility = "granted-projects"\n'
    )
    monkeypatch.chdir(env.root)
    with patch.dict(os.environ, env.env, clear=True):
        assert (
            main(["check", "--host", "codex", "--profile", "work", "--cwd", str(repo), "--json"])
            == 0
        )
    captured = capsys.readouterr()
    assert hidden_id not in captured.out + captured.err
    report = json.loads(captured.out)
    assert report["shim"]["name"] == "<redacted>"
    assert hidden_id not in report["shim"]["path"]
    assert hidden_id not in report["next_action"]

    with patch.dict(os.environ, env.env, clear=True):
        assert main(["check", "--host", "codex", "--profile", "work", "--cwd", str(repo)]) == 0
    plain = capsys.readouterr()
    assert hidden_id not in plain.out + plain.err


@pytest.mark.parametrize("host", ["pi", "codex"])
def test_cross_state_projection_root_denial_precedes_separate_denied_private_instance(
    v02_env: HermeticEnv,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    host: str,
) -> None:
    from sheba.cli import main

    env = v02_env
    other_state = env.root / "other-state" / "sheba"
    (other_state / "projected").mkdir(parents=True)
    (other_state / "state.lock").write_bytes(b"")
    private_root = env.root / f"private-{host}"
    private_root.mkdir()
    root_key = "agent_dir" if host == "pi" else "codex_home"
    ambient_var = "PI_CODING_AGENT_DIR" if host == "pi" else "CODEX_HOME"
    env.write_host_toml(
        "schema_version = 1\n\n"
        f"[hosts.{host}]\n"
        f"{root_key} = {json.dumps(str(private_root))}\n\n"
        f"[hosts.{host}.instances.corp]\n"
        f"root_dir = {json.dumps(str(private_root))}\n"
        'visibility = "granted-projects"\n'
    )
    env.env[ambient_var] = str(other_state)

    real_lstat = os.lstat

    def guard_lstat(path, *args, **kwargs):
        candidate = Path(os.path.abspath(os.fsdecode(path)))
        if candidate.is_relative_to(private_root) and candidate != private_root:
            pytest.fail(f"probed descendant inside denied private root: {candidate}")
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", guard_lstat)
    monkeypatch.chdir(env.root)
    with patch.dict(os.environ, env.env, clear=True):
        assert main(["check", "--host", host, "--json"]) == 4
    captured = capsys.readouterr()
    assert json.loads(captured.err)["error"]["code"] == "projected_root_reuse_denied"
    assert captured.out == ""

    # A candidate whose `sheba` child symlinks into a denied private root must not probe inside it.
    symlink_holder = env.root / f"holder-{host}"
    symlink_holder.mkdir()
    (symlink_holder / "sheba").symlink_to(private_root)
    env.env[ambient_var] = str(symlink_holder)
    with patch.dict(os.environ, env.env, clear=True):
        assert main(["check", "--host", host, "--json"]) == 0
    capsys.readouterr()


def test_unselected_profile_and_clone_override_reject_unknown_resource_ids(
    v02_env: HermeticEnv,
) -> None:
    from sheba.config import load_config
    from sheba.types import MissingBindingError

    env = v02_env
    env.write_global_config(
        'schema_version = 1\n\n[profiles.unselected]\nhost = "codex"\nmcps_disable = ["absent"]\n'
    )
    with pytest.raises(MissingBindingError):
        load_config(env.root, env.env)

    env.write_global_config("schema_version = 1\n")
    env.write_host_toml(
        f'schema_version = 1\n\n[clone_overrides.{"0" * 32}]\nrules_enable = ["absent"]\n'
    )
    with pytest.raises(MissingBindingError):
        load_config(env.root, env.env)


def test_dual_credential_http_mcp_with_missing_env_ref_exits_2(v02_env: HermeticEnv) -> None:
    from sheba.config import load_config
    from sheba.types import InvalidInputError

    env = v02_env
    env.write_host_toml(
        "schema_version = 1\n\n"
        "[providers.gw]\n"
        'protocol = "openai-compatible"\n'
        'auth_kind = "api-key"\n'
        'base_url = "https://mcp.example.invalid/mcp"\n'
        'env_var = "GW_TOKEN"\n\n'
        "[mcps.first_missing]\n"
        'transport = "stdio"\n'
        'command = "/usr/bin/env"\n'
        'env_ref = "missing_env"\n\n'
        "[mcps.tickets]\n"
        'transport = "streamable-http"\n'
        'endpoint_ref = "gw"\n'
        'env_ref = "missing_env"\n'
    )
    with pytest.raises(InvalidInputError, match="single credential source"):
        load_config(env.root, env.env)


def test_resource_grant_scope_preserves_legacy_missing_scopes_in_denial_hint(
    v02_env: HermeticEnv, worktree_fixtures: WorktreeFixtures
) -> None:
    from sheba.config import load_config
    from sheba.policy import grant_clone, resolve_effective
    from sheba.types import ConflictOrDeniedError

    env = v02_env
    repo = worktree_fixtures.main
    skill_dir = env.xdg_config / "sheba" / "corp-skill"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text("---\nname: corp\n---\n# Corp\n", encoding="utf-8")
    env.write_host_toml(
        "schema_version = 1\n\n"
        "[providers.corp_api]\n"
        'protocol = "openai-compatible"\n'
        'auth_kind = "api-key"\n'
        'base_url = "https://api.corp.invalid/v1"\n'
        'env_var = "CORP_API_KEY"\n'
        'visibility = "granted-projects"\n\n'
        "[models.corp_model]\n"
        'provider = "corp_api"\n'
        'remote_id = "corp-1"\n'
        'visibility = "granted-projects"\n\n'
        "[skills.corp_skill]\n"
        'path = "corp-skill"\n'
        'visibility = "granted-projects"\n'
    )
    (repo / "sheba.toml").write_text(
        'schema_version = 1\ndefault_model = "corp_model"\n', encoding="utf-8"
    )
    grant_clone(repo, env.env, raw_scopes=("skill:corp_skill",))
    loaded = load_config(repo, env.env, worktree_root=str(repo))
    with pytest.raises(ConflictOrDeniedError) as exc:
        resolve_effective(loaded, effective_cwd=str(repo), env=env.env, host="codex")
    assert exc.value.code == "grant_scope_missing:model:corp_model"
    assert exc.value.hint is not None
    assert "model:corp_model" in exc.value.hint
    assert "provider:corp_api" in exc.value.hint
    assert "corp_skill" not in exc.value.hint


def test_repo_local_rule_activation_cites_path_not_enabled_by_default(
    v02_env: HermeticEnv,
    worktree_fixtures: WorktreeFixtures,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from sheba.cli import main

    env = v02_env
    repo = worktree_fixtures.main
    (repo / "local.md").write_text("# Local rule\n", encoding="utf-8")
    (repo / "sheba.toml").write_text(
        'schema_version = 1\n\n[rules.local]\npath = "local.md"\n',
        encoding="utf-8",
    )
    monkeypatch.chdir(repo)
    with patch.dict(os.environ, env.env, clear=True):
        assert main(["check", "--host", "codex", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["declared"]["provenance"]["rule:local"]["source_field"] == "rules.local.path"
    assert report["resources"]["effective"][0]["activation_source"]["source_field"] == (
        "rules.local.path"
    )


def _fixture_codex_cli(
    env: dict[str, str],
    cwd: Path,
    version: str,
    *args: str,
    read_only: bool = False,
    entry_mode: str = "standalone",
    extra_setup: str = "",
) -> subprocess.CompletedProcess[str]:
    from conftest import codex_fixture_subprocess_setup

    program = (
        "import os, sys\nsys.dont_write_bytecode = True\n"
        + codex_fixture_subprocess_setup(version, read_only=read_only, entry_mode=entry_mode)
        + extra_setup
        + "\nfrom sheba.cli import main\nraise SystemExit(main())\n"
    )
    return subprocess.run(
        [sys.executable, "-c", program, *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )


def _projection_selection(repo: Path, *kinds: str) -> None:
    selections = {
        "skill": 'skills_enable = ["corp-runbook"]\n',
        "mcp": 'mcps_enable = ["corp-tickets"]\n',
        "rule": 'rules_enable = ["project-notes"]\n',
    }
    (repo / "sheba.toml").write_text(
        'schema_version = 1\ndefault_host = "codex"\n' + "".join(selections[k] for k in kinds),
        encoding="utf-8",
    )


def _projection_resource_catalog(env: HermeticEnv, skill: Path) -> None:
    env.write_global_config("""
[providers.ticket-gateway]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://mcp.corp.example.invalid/mcp"

[mcps.corp-tickets]
transport = "streamable-http"
endpoint_ref = "ticket-gateway"
env_ref = "corp_jira"

[profiles.shared]
host = "codex"
shim_name = "sheba-work"

[rules.project-notes]
text = "Review fixture notes before proceeding."
""")
    env.write_host_toml(f"""
[skills.corp-runbook]
path = {json.dumps(str(skill))}
visibility = "granted-projects"

[mcp_env.corp_jira]
env_var = "CORP_JIRA_TOKEN"
visibility = "granted-projects"
""")


def _projection_index(env: HermeticEnv):
    from sheba.resources.projections import load_projection_index_readonly

    index = load_projection_index_readonly(env.sheba_state_dir)
    assert index is not None
    return index


@pytest.mark.parametrize("field", ["outputs", "pending_narrow"])
@pytest.mark.parametrize(
    "path", ["native/.env", "native/.git/config", "items/it_1122334455667788/.hidden"]
)
def test_projection_index_rejects_dot_prefixed_output_segments(field: str, path: str) -> None:
    from sheba.resources.projections import ProjectionIndexError, decode_projection_index

    schema = (_CHECKOUT / "specs/002-v02-resources-hosts/contracts/config-schema.md").read_text(
        encoding="utf-8"
    )
    raw = json.loads(schema.split("## 5.", 1)[1].split("```json\n", 1)[1].split("```", 1)[0])
    [generation] = raw["generations"]
    if field == "pending_narrow":
        removed, retained = (item["item_key"] for item in generation["items"])
        affected = [
            output["relative_path"]
            for output in generation["outputs"]
            if removed in output["contributors"]
        ]
        generation.update(
            state="narrowing",
            host_writable_native=False,
            pending_narrow={
                "retained_item_keys": [retained],
                "removed_item_keys": [removed],
                "affected_outputs": affected,
            },
        )
    decode_projection_index(json.dumps(raw).encode())
    if field == "outputs":
        generation["outputs"][0]["relative_path"] = path
    else:
        affected[0] = path

    with pytest.raises(ProjectionIndexError) as caught:
        decode_projection_index(json.dumps(raw).encode())
    assert caught.value.exit_code == 6
    assert caught.value.reason == "invalid_output_path"


def test_projection_root_scan_stops_at_directory_budget(v02_env: HermeticEnv) -> None:
    from sheba.safeio import path_contains_projection_root
    from sheba.types import ConflictOrDeniedError

    root = v02_env.root / "discovery"
    for name in ("one", "two", "three"):
        (root / name).mkdir(parents=True)

    with (
        patch("sheba.safeio.os.scandir", wraps=os.scandir) as scan_directory,
        pytest.raises(ConflictOrDeniedError) as denied,
    ):
        path_contains_projection_root((root,), v02_env.env, max_dirs=3)
    assert denied.value.code == "projection_scan_limit"
    assert denied.value.exit_code == 4
    assert scan_directory.call_count == 3


def test_projection_root_scan_fails_closed_at_depth_limit(v02_env: HermeticEnv) -> None:
    from sheba.safeio import path_contains_projection_root
    from sheba.types import ConflictOrDeniedError

    root = v02_env.root / "discovery"
    foreign = root.joinpath(*(f"level-{n}" for n in range(9))) / "sheba"
    (foreign / "projected").mkdir(parents=True)
    (foreign / "state.lock").touch()

    with pytest.raises(ConflictOrDeniedError) as denied:
        path_contains_projection_root((root,), v02_env.env)
    assert (denied.value.exit_code, denied.value.code) == (4, "projection_scan_limit")


def test_projection_root_scan_follows_directory_links_and_handles_cycles(
    v02_env: HermeticEnv,
) -> None:
    from sheba.safeio import path_contains_projection_root

    root = v02_env.root / "discovery"
    outside = v02_env.root / "outside"
    root.mkdir()
    outside.mkdir()
    (root / "alias").symlink_to(outside, target_is_directory=True)
    (outside / "back").symlink_to(root, target_is_directory=True)

    assert not path_contains_projection_root((root,), v02_env.env, max_dirs=2)

    foreign = outside / "state" / "sheba"
    (foreign / "projected").mkdir(parents=True)
    (foreign / "state.lock").touch()
    assert path_contains_projection_root((root,), v02_env.env)


@pytest.mark.parametrize("is_dir", [True, False], ids=["directory", "skill-file"])
def test_projection_root_scan_checks_symlink_overlap_without_opening_the_target(
    v02_env: HermeticEnv, is_dir: bool
) -> None:
    from sheba.safeio import path_contains_projection_root

    root = v02_env.root / "discovery"
    root.mkdir()
    foreign = v02_env.root / "foreign" / "sheba"
    target = foreign / "projected" / "skill"
    target.mkdir(parents=True)
    (foreign / "state.lock").touch()
    (target / "SKILL.md").touch()
    link = root / ("alias" if is_dir else "SKILL.md")
    link.symlink_to(target if is_dir else target / "SKILL.md", target_is_directory=is_dir)

    with patch("sheba.safeio.os.open", wraps=os.open) as opened:
        assert path_contains_projection_root((root,), v02_env.env)
    assert all(call.args[1] & os.O_DIRECTORY for call in opened.call_args_list)
    assert all("foreign" not in Path(call.args[0]).parts for call in opened.call_args_list)


@pytest.mark.parametrize("fault", [errno.EACCES, errno.EIO], ids=["permission", "io"])
def test_projection_root_scan_denies_unverifiable_symlink_target(
    v02_env: HermeticEnv, fault: int
) -> None:
    from sheba.safeio import path_contains_projection_root
    from sheba.types import ConflictOrDeniedError

    root = v02_env.root / "discovery"
    target = v02_env.root / "target"
    root.mkdir()
    target.mkdir()
    (root / "alias").symlink_to(target, target_is_directory=True)
    stat = os.stat

    def stat_with_fault(path, *args, **kwargs):
        if path == target:
            raise OSError(fault, "injected symlink target stat failure")
        return stat(path, *args, **kwargs)

    with (
        patch("sheba.safeio.os.stat", side_effect=stat_with_fault),
        patch("sheba.safeio.os.open", wraps=os.open) as opened,
        pytest.raises(ConflictOrDeniedError) as denied,
    ):
        path_contains_projection_root((root,), v02_env.env)
    assert (denied.value.exit_code, denied.value.code) == (4, "unverifiable_discovery_path")
    assert all(target.name not in Path(call.args[0]).parts for call in opened.call_args_list)


@pytest.mark.parametrize("target", ["lexical", "canonical"])
def test_projection_root_scan_denies_explicit_protected_paths(
    v02_env: HermeticEnv, target: str
) -> None:
    from sheba.safeio import path_contains_projection_root
    from sheba.types import ConflictOrDeniedError

    ordinary = v02_env.root / "discovery"
    ordinary.mkdir()
    protected = v02_env.root / ".gnupg"
    protected.mkdir()
    lexical = protected / "alias"
    lexical.symlink_to(ordinary, target_is_directory=True)
    canonical = ordinary / "alias"
    canonical.symlink_to(protected, target_is_directory=True)

    with (
        patch("sheba.safeio.os.open", wraps=os.open) as open_directory,
        pytest.raises(ConflictOrDeniedError) as denied,
    ):
        path_contains_projection_root((lexical if target == "lexical" else canonical,), v02_env.env)
    assert (denied.value.exit_code, denied.value.code) == (4, "protected_discovery_path")
    open_directory.assert_not_called()


def test_projection_root_scan_rejects_dangling_cyclic_and_private_instance_symlinks(
    v02_env: HermeticEnv,
) -> None:
    from sheba.safeio import path_contains_projection_root
    from sheba.types import ConflictOrDeniedError

    dangling = v02_env.root / "dangling-skill"
    dangling.symlink_to(v02_env.root / "missing-target")
    cyclic_a = v02_env.root / "cycle-a"
    cyclic_b = v02_env.root / "cycle-b"
    cyclic_a.symlink_to(cyclic_b)
    cyclic_b.symlink_to(cyclic_a)
    for bad in (dangling, cyclic_a):
        with pytest.raises(ConflictOrDeniedError) as denied:
            path_contains_projection_root((bad,), v02_env.env)
        assert (denied.value.exit_code, denied.value.code) == (4, "unverifiable_discovery_path")

    private_root = v02_env.root / "private-pi"
    private_root.mkdir()
    discovery = v02_env.root / "nested-discovery"
    discovery.mkdir()
    (discovery / "private-link").symlink_to(private_root, target_is_directory=True)
    with (
        patch("sheba.safeio.os.open", wraps=os.open) as opened,
        pytest.raises(ConflictOrDeniedError) as denied,
    ):
        path_contains_projection_root((discovery,), v02_env.env, denied_roots=(private_root,))
    assert (denied.value.exit_code, denied.value.code) == (4, "private_instance_denied")
    assert all(private_root.name not in Path(call.args[0]).parts for call in opened.call_args_list)


@pytest.mark.parametrize("name", ["ſessions", "SEſSIONS", "\udcc5\udcbfessions"])
def test_projection_root_scan_casefolds_protected_segments(v02_env: HermeticEnv, name: str) -> None:
    from sheba.safeio import is_protected_segment, path_contains_projection_root
    from sheba.types import ConflictOrDeniedError

    assert is_protected_segment(name)
    if any("\udc80" <= ch <= "\udcff" for ch in name):
        return
    leaf = v02_env.root / "discovery" / name
    leaf.mkdir(parents=True)

    with patch("sheba.safeio.os.open", wraps=os.open) as opened:
        assert not path_contains_projection_root((leaf.parent,), v02_env.env)
        assert all(name not in Path(call.args[0]).parts for call in opened.call_args_list)
        opened.reset_mock()
        with pytest.raises(ConflictOrDeniedError) as denied:
            path_contains_projection_root((leaf,), v02_env.env)
        opened.assert_not_called()
    assert (denied.value.exit_code, denied.value.code) == (4, "protected_discovery_path")


def _generation_directory(env: HermeticEnv, generation) -> Path:
    from sheba.safeio import canonical_rel_gen_dir

    return env.sheba_state_dir / "projected" / canonical_rel_gen_dir(generation)


@pytest.mark.parametrize("skill_id", _BUNDLED_SKILL_IDS)
def test_bundled_skill_worktree_enable_disable_and_retirement(
    v02_env: HermeticEnv, worktree_fixtures: WorktreeFixtures, fake_hosts, skill_id: str
) -> None:
    env, repo = v02_env, worktree_fixtures.main
    host = fake_hosts["codex"]
    project = repo / "sheba.toml"
    source = _CHECKOUT / "skills" / skill_id

    def cli(command: str, *args: str) -> subprocess.CompletedProcess[str]:
        result = _fixture_codex_cli(env.env, repo, host.version, command, "--host", "codex", *args)
        assert result.returncode == 0, result.stderr
        assert not result.stderr
        return result

    project.write_text(f'schema_version = 1\nskills_enable = ["{skill_id}"]\n', encoding="utf-8")
    report = json.loads(cli("check", "--json").stdout)["resources"]
    (active,) = report["effective"]
    assert (active["id"], active["source_layer"]) == (skill_id, "bundled")
    assert active["activation_source"]["source_field"] == "skills_enable"
    assert active["footprint"] == _skill_footprint(source / "SKILL.md")

    assert cli("_launch", "--").stdout == ""
    (generation,) = _projection_index(env).generations
    generation_dir = _generation_directory(env, generation)
    capture = json.loads(host.capture.read_bytes())
    native = generation_dir / "native"
    assert capture["env"]["CODEX_HOME"] == str(native)
    for name in ("SKILL.md", "LICENSE"):
        assert (native / "skills" / skill_id / name).read_bytes() == (source / name).read_bytes()

    env.write_global_config(f"[skills.{skill_id}]\nenabled_by_default = true\n")
    project.write_text(f'schema_version = 1\nskills_disable = ["{skill_id}"]\n', encoding="utf-8")
    report = json.loads(cli("check", "--json").stdout)["resources"]
    assert report["effective"] == []
    assert report["effective_footprint"] == _EMPTY_FOOTPRINT
    by_id = {item["id"]: item for item in report["catalog"]}
    assert by_id[skill_id]["enabled_by_default"] is True
    assert by_id[skill_id]["active"] is False
    assert by_id[skill_id]["activation_source"] is None
    assert cli("_launch", "--").stdout == ""
    capture = json.loads(host.capture.read_bytes())
    assert capture["env"]["CODEX_HOME"] == str(env.codex_home)
    assert not (env.codex_home / "skills" / skill_id).exists()
    assert _projection_index(env).generations == (generation,)
    assert generation_dir.is_dir()

    synced = json.loads(cli("sync", "--json").stdout)
    assert synced["projections_reconciled"]["removed_generations"] == 1
    assert _projection_index(env).generations == ()
    assert not generation_dir.exists()
    assert all(path.is_dir() for path in (env.sheba_state_dir / "projected").rglob("*"))


def test_bundled_skill_profile_sync_retires_only_named_shim_projection(
    v02_env: HermeticEnv, worktree_fixtures: WorktreeFixtures, fake_hosts
) -> None:
    from sheba.resources.projections import profile_key

    env, repo = v02_env, worktree_fixtures.main
    host = fake_hosts["codex"]
    profile = "review"
    skill_id = "adversarial-review"
    config = f"""
[skills.{skill_id}]
enabled_by_default = true

[profiles.{profile}]
host = "codex"
shim_name = "sheba-review"
"""
    env.write_global_config(config + f'skills = ["{skill_id}"]\n')
    launcher = install_fixture_sheba_launcher(
        env.root / "fixture-launcher", codex_version=host.version
    )
    launch_env = env.env | {"PATH": f"{launcher.parent}{os.pathsep}{env.env['PATH']}"}

    def invoke(entrypoint: Path, *args: str) -> str:
        result = subprocess.run(
            [str(entrypoint), *args],
            cwd=repo,
            env=launch_env,
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        assert result.returncode == 0, result.stderr
        return result.stdout

    invoke(launcher, "export-bin")
    for shim in ("sheba-codex", "sheba-review"):
        assert invoke(env.sheba_bin_dir / shim) == ""
    generations = {gen.profile_key: gen for gen in _projection_index(env).generations}
    assert set(generations) == {profile_key(None), profile_key(profile)}
    default = generations[profile_key(None)]
    default_dir = _generation_directory(env, default)
    named_dir = _generation_directory(env, generations[profile_key(profile)])
    for directory in (default_dir, named_dir):
        assert (directory / "native" / "skills" / skill_id / "SKILL.md").is_file()
    default_metadata = _filesystem_metadata(default_dir)

    env.write_global_config(config + f'skills_disable = ["{skill_id}"]\n')
    check_args = ("--host", "codex", "--profile", profile, "--json")
    assert json.loads(invoke(launcher, "check", *check_args))["resources"]["effective"] == []
    assert named_dir.is_dir()
    result = json.loads(invoke(launcher, "sync", *check_args))
    assert result["projections_reconciled"]["removed_generations"] == 1
    assert not named_dir.exists()
    assert _projection_index(env).generations == (default,)
    assert _filesystem_metadata(default_dir) == default_metadata


@pytest.mark.parametrize("writable", [True, False], ids=["writable", "read-only"])
def test_projection_cli_worktree_and_dependency_narrowing(
    v02_env, worktree_fixtures, fake_hosts, skill_tree_factory, request, writable
) -> None:
    from sheba.resources.projections import worktree_key

    env = v02_env
    host = fake_hosts["codex"]
    launch_env = dict(env.env)
    if not writable:
        isolated = request.getfixturevalue("read_only_discovery_adapter")
        host, launch_env = isolated.host, dict(isolated.env)
    launch_env["CORP_JIRA_TOKEN"] = "fixture-ticket-token"
    repos = worktree_fixtures
    _projection_resource_catalog(env, skill_tree_factory.corp_runbook())
    _projection_selection(repos.main, "skill", "mcp", "rule")
    _projection_selection(repos.linked, "skill")

    def cli(cwd, *args):
        return _fixture_codex_cli(launch_env, cwd, host.version, *args, read_only=not writable)

    granted = cli(repos.main, "grant", "--scope", "skill:corp-runbook", "mcp_env:corp_jira")
    assert granted.returncode == 0, granted.stderr
    for index_in_sequence, cwd in enumerate((repos.main, repos.linked, repos.main)):
        if index_in_sequence == 2:
            _projection_selection(repos.main, "skill", "mcp")
        launched = cli(cwd, "_launch", "--host", "codex", "--profile", "shared", "--")
        assert launched.returncode == 0, launched.stderr
        assert not launched.stdout
        index = _projection_index(env)
        gen = index.generations[-1]
        assert gen.namespace_kind == "grant"
        assert gen.worktree_key == worktree_key(cwd)
        assert gen.host_writable_native is writable
        root = _generation_directory(env, gen)
        payload = json.loads(host.capture.read_bytes())
        assert payload["env"]["CODEX_HOME"] == str(root / "native")
        assert "Review fixture notes" not in str(payload["argv"])
        skill = root / "native" / "skills" / "corp-runbook"
        assert stat.S_IMODE((skill / "scripts/check.sh").stat().st_mode) == (
            0o700 if writable else 0o500
        )
        assert stat.S_IMODE((skill / "SKILL.md").stat().st_mode) == (0o600 if writable else 0o400)
        if cwd == repos.main:
            native_mcp = (root / "native" / "config.toml").read_bytes()
            assert len(native_mcp) == 113
            assert hashlib.sha256(native_mcp).hexdigest() == (
                "395b0ee3ebfd1b415730573487bfa5b324116a4898493e43a3f1d98e667dde0d"
            )
        captured = cli(cwd, "check", "--host", "codex", "--json")
        assert captured.returncode == 0, captured.stderr
        disk = json.loads(captured.stdout)["on_disk"]["projected_generations"]
        assert {entry["generation"] for entry in disk} == {
            entry.generation
            for entry in index.generations
            if entry.worktree_key == gen.worktree_key
        }

    first, sibling, latest = _projection_index(env).generations
    assert first.selection_digest != latest.selection_digest
    sibling_path = _generation_directory(env, sibling) / "native/skills/corp-runbook/SKILL.md"
    sibling_stat = sibling_path.stat()
    _projection_selection(repos.unrelated, "skill")
    for cwd in (repos.copy_main(), repos.copy_linked(), repos.unrelated):
        before = host.capture.read_bytes()
        denied = cli(cwd, "_launch", "--host", "codex", "--profile", "shared", "--")
        assert denied.returncode == 4, denied.stderr
        assert host.capture.read_bytes() == before
        assert _projection_index(env).generations == (first, sibling, latest)

    narrowed = cli(repos.main, "grant", "--scope", "skill:corp-runbook", "--json")
    assert narrowed.returncode == 0, narrowed.stderr
    counts = json.loads(narrowed.stdout)["projections_reconciled"]
    assert os.path.samestat(sibling_path.stat(), sibling_stat)
    current = _projection_index(env)
    if writable:
        assert current.generations == (sibling,)
        assert counts["removed_generations"] == 2
        assert not _generation_directory(env, first).exists()
        assert not _generation_directory(env, latest).exists()
    else:
        assert counts["rewritten_generations"] == counts["removed_items"] == 2
        assert current.generations[1] == sibling
        for old, live in zip(
            (first, latest), (current.generations[0], current.generations[2]), strict=True
        ):
            root = _generation_directory(env, live)
            assert live.generation == old.generation
            retained = {"skill", "rule"} if old == first else {"skill"}
            assert {item.kind for item in live.items} == retained
            assert not (root / "native/config.toml").exists()
            assert (root / "native/rules/AGENTS.md").is_file() == ("rule" in retained)
            assert len(list((root / "items").iterdir())) == len(retained)
    revoked = cli(repos.linked, "grant", "--revoke", "--json")
    assert revoked.returncode == 0, revoked.stderr
    assert "in memory until restarted" in json.loads(revoked.stdout)["running_processes_note"]
    assert _projection_index(env).generations == ()
    assert not (repos.main / "AGENTS.md").exists()
    assert not (env.codex_home / "config.toml").exists()


def test_public_mcp_with_private_dependency_uses_revocable_namespace(
    v02_env, worktree_fixtures, fake_hosts, skill_tree_factory
) -> None:
    env, repo = v02_env, worktree_fixtures.main
    host = fake_hosts["codex"]
    _projection_resource_catalog(env, skill_tree_factory.corp_runbook())
    _projection_selection(repo, "mcp")
    settings = env.env | {"CORP_JIRA_TOKEN": "fixture-ticket-token"}
    granted = run_sheba_subprocess(["grant", "--scope", "mcp_env:corp_jira"], settings, cwd=repo)
    assert granted.returncode == 0, granted.stderr
    launched = _fixture_codex_cli(settings, repo, host.version, "_launch", "--host", "codex", "--")
    assert launched.returncode == 0, launched.stderr
    (gen,) = _projection_index(env).generations
    assert gen.namespace_kind == "grant"
    (item,) = gen.items
    assert item.visibility is Visibility.PUBLIC
    assert item.required_scopes == ("mcp_env:corp_jira",)
    result = run_sheba_subprocess(
        ["grant", "--scope", "skill:corp-runbook", "--json"], settings, cwd=repo
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["projections_reconciled"]["removed_generations"] == 1
    assert not _generation_directory(env, gen).exists()


@pytest.mark.parametrize("operation", ["grant", "revoke", "sync", "launch"])
def test_projection_reconciling_commands_clean_stale_unrelated_clone(
    v02_env, worktree_fixtures, fake_hosts, skill_tree_factory, operation
) -> None:
    from sheba.tomledit import commit_host_toml_edits

    env, repos = v02_env, worktree_fixtures
    host = fake_hosts["codex"]
    _projection_resource_catalog(env, skill_tree_factory.corp_runbook())
    for repo in (repos.main, repos.unrelated):
        _projection_selection(repo, "skill")
        assert run_sheba_subprocess(["grant"], env.env, cwd=repo).returncode == 0
        result = _fixture_codex_cli(env.env, repo, host.version, "_launch", "--host", "codex", "--")
        assert result.returncode == 0, result.stderr
    stale, sibling = _projection_index(env).generations
    keep = _generation_directory(env, sibling)
    before = keep.stat()
    commit_host_toml_edits(env.sheba_config_dir, remove_tables=[("grants", stale.clone_id)])
    commands = {
        "grant": ("grant", "--json"),
        "revoke": ("grant", "--revoke", "--json"),
        "sync": ("sync", "--host", "codex", "--json"),
        "launch": ("_launch", "--host", "codex", "--"),
    }
    # A registered but ungranted third repository exercises the revoke retry path.
    cwd = (
        init_git_repo(env.root / "ungranted", env=env.env)
        if operation == "revoke"
        else repos.unrelated
    )
    result = _fixture_codex_cli(env.env, cwd, host.version, *commands[operation])
    assert result.returncode == 0, result.stderr
    if operation != "launch":
        report = json.loads(result.stdout)
        assert report["projections_reconciled"]["removed_generations"] == 1
        if operation in {"grant", "revoke"}:
            assert report["status"] == (
                "unchanged" if operation == "grant" else "already_ungranted"
            )
    assert not _generation_directory(env, stale).exists()
    assert _projection_index(env).generations[0] == sibling
    assert os.path.samestat(keep.stat(), before)


@pytest.mark.parametrize("entry_mode", ["standalone", "app-server"])
def test_global_only_projection_and_wipe_recovery(v02_env, fake_hosts, entry_mode) -> None:
    env = v02_env
    host = fake_hosts["codex"]
    repo = init_git_repo(env.root / "global-only-repo", env=env.env)
    env.write_global_config("""
[rules.notes]
text = "Public fixture rule"
enabled_by_default = true
""")
    env.sheba_config_dir.chmod(0o755)
    assert not (env.sheba_config_dir / "host.toml").exists()
    # App-server resource isolation uses its projected home even without a legacy public root.
    args = ("_launch", "--host", "codex", "--") + (
        ("app-server",) if entry_mode == "app-server" else ()
    )

    def run(*command):
        return _fixture_codex_cli(env.env, repo, host.version, *command, entry_mode=entry_mode)

    before = run(*args)
    assert before.returncode == 0, before.stderr
    (gen,) = _projection_index(env).generations
    assert (
        gen.namespace_dir.startswith("w-")
        if entry_mode == "standalone"
        else gen.namespace_dir == "public"
    )
    assert stat.S_IMODE(env.sheba_config_dir.stat().st_mode) == 0o755
    tool = install_fixture_sheba_launcher(env.root / "fixture-launcher", codex_version=host.version)
    export_env = env.env | {"PATH": f"{tool.parent}{os.pathsep}{env.env['PATH']}"}
    exported = run_sheba_subprocess(["export-bin"], export_env, cwd=repo)
    assert exported.returncode == 0, exported.stderr

    for directory, _, _ in os.walk(env.sheba_state_dir):
        Path(directory).chmod(0o700)
    shutil.rmtree(env.sheba_state_dir)
    checked = run("check", "--host", "codex", "--json")
    assert checked.returncode == 0, checked.stderr
    assert json.loads(checked.stdout)["on_disk"]["projected_generations"] == []
    for command in (("grant", "--revoke"), ("sync", "--host", "codex")):
        result = run(*command)
        assert result.returncode == 0, result.stderr
        assert not env.sheba_state_dir.exists()
    conflict = run_sheba_subprocess(["export-bin"], export_env, cwd=repo)
    assert conflict.returncode == 4, conflict.stderr
    relaunched = run(*args)
    assert relaunched.returncode == 0, relaunched.stderr
    assert _projection_index(env).generations[0].generation != gen.generation


def test_wiped_state_and_cross_state_revoke_use_the_current_grant(
    v02_env,
    worktree_fixtures,
    fake_hosts,
    skill_tree_factory,
):
    env, repo = v02_env, worktree_fixtures.main
    host = fake_hosts["codex"]
    _projection_resource_catalog(env, skill_tree_factory.corp_runbook())
    _projection_selection(repo, "skill")
    args = ("_launch", "--host", "codex", "--")

    def command(*argv, environment=env.env):
        return _fixture_codex_cli(environment, repo, host.version, *argv)

    assert command("grant").returncode == 0
    result = command(*args)
    assert result.returncode == 0, result.stderr
    prior = _projection_index(env).generations[0]
    for directory, _, _ in os.walk(env.sheba_state_dir):
        Path(directory).chmod(0o700)
    shutil.rmtree(env.sheba_state_dir)
    report = command("check", "--host", "codex", "--json")
    assert report.returncode == 0, report.stderr
    assert json.loads(report.stdout)["on_disk"]["projected_generations"] == []
    granted = command("grant", "--json")
    assert granted.returncode == 0 and json.loads(granted.stdout)["status"] == "unchanged"
    assert command("sync", "--host", "codex").returncode == 0
    assert not env.sheba_state_dir.exists()

    handoff = command(*args)
    assert handoff.returncode == 0, handoff.stderr
    (live,) = _projection_index(env).generations
    assert live.generation != prior.generation
    current = _generation_directory(env, live)
    second_instance = env.env | {"XDG_STATE_HOME": str(env.root / "other-state")}
    revoked = command("grant", "--revoke", environment=second_instance)
    assert revoked.returncode == 0, revoked.stderr
    assert current.exists()
    assert command(*args).returncode == 4
    assert current.exists()
    reconciled = command("sync", "--host", "codex", "--json")
    assert reconciled.returncode == 0, reconciled.stderr
    assert json.loads(reconciled.stdout)["projections_reconciled"]["removed_generations"] == 1
    assert not current.exists()


@pytest.mark.parametrize("checkpoint", ["before_fence", "after_fence", "after_witness"])
def test_preset_alternate_state_sync_retirement_interrupted_across_grant_restore(
    preset_lab, monkeypatch, checkpoint
):
    from sheba import policy, safeio, state
    from sheba.config import load_machine_config
    from sheba.presets import consent, store

    lab = preset_lab
    repo = lab.worktrees.main
    active, alternate = lab.workstation, lab.alternate_state
    machine = lab.shared_machine
    applied = policy.grant_clone(repo, active.env, raw_scopes=["model:fixture"])
    config, _ = load_machine_config(active.env)
    grant = config.grants[applied.clone_id]
    with safeio.acquire_state_lock(active.sheba_state_dir), safeio.machine_guard(machine.parent):
        generation = consent.current_generation(active.sheba_state_dir, machine, grant, create=True)
    assert generation
    witness = machine.parent / "preset-grants" / f"{grant.clone_id}.json"
    fence = machine.parent / f".sheba-retired-{grant.clone_id}"
    old_bytes, old_info = machine.read_bytes(), machine.stat()
    changed_bytes = old_bytes.replace(b"model:fixture", b"model:changed")
    assert changed_bytes != old_bytes
    machine.write_bytes(changed_bytes)
    os.utime(machine, ns=(old_info.st_atime_ns, old_info.st_mtime_ns))
    assert os.path.samestat(machine.stat(), old_info)
    config, _ = load_machine_config(active.env)
    changed = config.grants[applied.clone_id]
    assert consent.current_generation(active.sheba_state_dir, machine, changed) is None
    assert not alternate.sheba_state_dir.exists()

    class Interrupted(BaseException):
        pass

    save = store.save_record
    unlink = consent._unlink_record

    def interrupt_fence(path, *args, **kwargs):
        if path == fence:
            raise Interrupted
        return save(path, *args, **kwargs)

    def interrupt_witness(path, *args, **kwargs):
        if path == witness:
            if checkpoint == "after_witness":
                unlink(path, *args, **kwargs)
            raise Interrupted
        return unlink(path, *args, **kwargs)

    with monkeypatch.context() as paused:
        if checkpoint == "before_fence":
            paused.setattr(store, "save_record", interrupt_fence)
        else:
            paused.setattr(consent, "_unlink_record", interrupt_witness)
        with pytest.raises(Interrupted):
            state.sync_target(repo, alternate.env, host="pi")
    assert fence.exists() == (checkpoint != "before_fence")
    assert witness.exists() == (checkpoint != "after_witness")
    assert not (alternate.sheba_state_dir / "projected").exists()

    machine.write_bytes(old_bytes)
    os.utime(machine, ns=(old_info.st_atime_ns, old_info.st_mtime_ns))
    assert os.path.samestat(machine.stat(), old_info)
    config, _ = load_machine_config(active.env)
    restored = config.grants[applied.clone_id]
    assert restored == grant
    observed = consent.current_generation(active.sheba_state_dir, machine, restored)
    if checkpoint == "before_fence":
        # Reversion before the first durable invalidation cannot be inferred on restart.
        assert observed == generation
        machine.write_bytes(changed_bytes)
        state.sync_target(repo, alternate.env, host="pi")
        machine.write_bytes(old_bytes)
    else:
        assert observed is None
        state.sync_target(repo, alternate.env, host="pi")
    assert not witness.exists() and not fence.exists()
    assert consent.current_generation(active.sheba_state_dir, machine, restored) is None


@pytest.mark.parametrize("failures", ["fence", "witness", "both"])
def test_preset_revoke_attempts_independent_invalidations_and_retains_unproven_fence(
    preset_lab, monkeypatch, failures
):
    from sheba import policy, safeio
    from sheba.config import load_machine_config
    from sheba.presets import consent, store
    from sheba.types import ConflictOrDeniedError

    lab = preset_lab
    repo = lab.worktrees.main
    active, alternate = lab.workstation, lab.alternate_state
    machine = lab.shared_machine
    granted = policy.grant_clone(repo, active.env, raw_scopes=["model:fixture"])
    config, _ = load_machine_config(active.env)
    grant = config.grants[granted.clone_id]
    with safeio.acquire_state_lock(active.sheba_state_dir), safeio.machine_guard(machine.parent):
        assert consent.current_generation(active.sheba_state_dir, machine, grant, create=True)
    witness = machine.parent / "preset-grants" / f"{grant.clone_id}.json"
    fence = machine.parent / f".sheba-retired-{grant.clone_id}"
    save, unlink = store.save_record, consent._unlink_record
    attempted = []

    def save_fence(path, *args, **kwargs):
        if path == fence:
            attempted.append("fence")
            if failures in {"fence", "both"}:
                raise OSError("fixture fence failure")
        return save(path, *args, **kwargs)

    def remove_witness(path, *args, **kwargs):
        if path == witness:
            attempted.append("witness")
            if failures in {"witness", "both"}:
                raise OSError("fixture witness failure")
        return unlink(path, *args, **kwargs)

    with monkeypatch.context() as fault:
        fault.setattr(store, "save_record", save_fence)
        fault.setattr(consent, "_unlink_record", remove_witness)
        result = policy.revoke_clone(repo, alternate.env)
        assert attempted[:2] == ["fence", "witness"]
        assert result.status == "revoked"
        assert result.preset_retirement == ("retired" if failures == "fence" else "incomplete")
        config, _ = load_machine_config(active.env)
        assert grant.clone_id not in config.grants
        assert witness.exists() == (failures != "fence")
        assert fence.exists() == (failures == "witness")
        if failures != "fence":
            with pytest.raises(ConflictOrDeniedError, match="retirement is incomplete"):
                policy.grant_clone(repo, alternate.env, raw_scopes=["model:fixture"])

    if failures != "fence":
        retry = policy.revoke_clone(repo, alternate.env)
        assert retry.status == "already_ungranted" and retry.preset_retirement == "retired"
    assert not witness.exists() and not fence.exists()


def test_preset_machine_contention_keeps_cross_state_grant_and_witness_intact(preset_lab):
    from sheba import policy, safeio
    from sheba.config import load_machine_config
    from sheba.presets import consent
    from sheba.types import LockBusyError

    lab = preset_lab
    repo = lab.worktrees.main
    active, alternate = lab.workstation, lab.alternate_state
    machine = lab.shared_machine
    granted = policy.grant_clone(repo, active.env, raw_scopes=["model:fixture"])
    config, _ = load_machine_config(active.env)
    grant = config.grants[granted.clone_id]
    with safeio.acquire_state_lock(active.sheba_state_dir), safeio.machine_guard(machine.parent):
        generation = consent.current_generation(active.sheba_state_dir, machine, grant, create=True)
        assert generation
        before = machine.read_bytes()
        with pytest.raises(LockBusyError):
            policy.revoke_clone(repo, alternate.env)
        assert machine.read_bytes() == before
        assert consent.current_generation(active.sheba_state_dir, machine, grant) == generation
    assert policy.revoke_clone(repo, alternate.env).status == "revoked"
    assert consent.current_generation(active.sheba_state_dir, machine, grant) is None


@pytest.mark.parametrize("point", ["before_machine_replace", "after_machine_replace"])
def test_preset_revoke_preserves_retired_authority_across_interrupted_machine_commit(
    preset_lab, monkeypatch, point
):
    from sheba import policy, safeio, tomledit
    from sheba.config import load_machine_config
    from sheba.presets import consent

    lab = preset_lab
    active, alternate = lab.workstation, lab.alternate_state
    repo = lab.worktrees.main
    machine = lab.shared_machine
    result = policy.grant_clone(repo, active.env, raw_scopes=["model:fixture"])
    config, _ = load_machine_config(active.env)
    grant = config.grants[result.clone_id]
    with safeio.acquire_state_lock(active.sheba_state_dir), safeio.machine_guard(machine.parent):
        assert consent.current_generation(active.sheba_state_dir, machine, grant, create=True)
    old = machine.read_bytes()
    fence = machine.parent / f".sheba-retired-{grant.clone_id}"
    witness = machine.parent / "preset-grants" / f"{grant.clone_id}.json"

    class Interrupted(BaseException):
        pass

    commit = tomledit.commit_host_toml_edits

    def interrupt_commit(*args, **kwargs):
        if point == "after_machine_replace":
            commit(*args, **kwargs)
        raise Interrupted

    with monkeypatch.context() as fault:
        fault.setattr(tomledit, "commit_host_toml_edits", interrupt_commit)
        with pytest.raises(Interrupted):
            policy.revoke_clone(repo, alternate.env)
    assert fence.exists() and not witness.exists()
    assert (machine.read_bytes() == old) == (point == "before_machine_replace")
    machine.write_bytes(old)
    assert consent.current_generation(active.sheba_state_dir, machine, grant) is None
    retry = policy.revoke_clone(repo, alternate.env)
    assert retry.status == "revoked" and retry.preset_retirement == "retired"
    assert not fence.exists() and not witness.exists()


def test_check_and_doctor_report_only_complete_live_generations(
    v02_env,
    worktree_fixtures,
    fake_hosts,
):
    from sheba import safeio
    from sheba.resources import projections
    from sheba.types import ProjectionGenerationState

    env, repo = v02_env, worktree_fixtures.main
    host = fake_hosts["codex"]
    env.write_global_config('[rules.notes]\ntext = "Public rule"\nenabled_by_default = true\n')
    for _ in range(3):
        result = _fixture_codex_cli(env.env, repo, host.version, "_launch", "--host", "codex", "--")
        assert result.returncode == 0, result.stderr
    verified, incomplete, interrupted = _projection_index(env).generations
    incomplete_path = _generation_directory(env, incomplete) / "native/rules/AGENTS.md"
    incomplete_path.unlink()
    with safeio.acquire_state_lock(env.sheba_state_dir):
        projections.save_projection_index_locked(
            env.sheba_state_dir,
            replace(
                _projection_index(env),
                generations=(
                    verified,
                    incomplete,
                    replace(interrupted, state=ProjectionGenerationState.RETIRING),
                ),
            ),
        )
    lock = env.sheba_state_dir / "state.lock"
    lock.unlink()
    index = env.sheba_state_dir / "v1/projections.json"
    before = index.read_bytes()
    for command in ("check", "doctor"):
        result = run_sheba_subprocess([command, "--host", "codex", "--json"], env.env, cwd=repo)
        assert result.returncode == 0, result.stderr
        disk = json.loads(result.stdout)["on_disk"]["projected_generations"]
        assert [row["generation"] for row in disk] == [verified.generation]
        assert not lock.exists()
        assert index.read_bytes() == before
        assert not incomplete_path.exists()
        assert _generation_directory(env, interrupted).is_dir()


def test_phase4_f1_resource_free_grant_dependencies_serialized(
    v02_env: HermeticEnv, worktree_fixtures: WorktreeFixtures, fake_hosts
) -> None:
    from sheba.hosts import get_adapter
    from sheba.policy import grant_clone
    from sheba.shims import _plan_launch

    env, repo = v02_env, worktree_fixtures.main
    codex_home = env.home / ".codex"
    codex_home.mkdir(parents=True, exist_ok=True)
    # Case A: disabled private MCP referencing a public [mcp_env.*] binding.
    env.write_host_toml(
        "schema_version = 1\n\n"
        "[mcp_env.pub_env]\n"
        'env_var = "PUB_MCP_TOKEN"\n'
        'visibility = "public"\n\n'
        "[mcps.priv_mcp]\n"
        'transport = "stdio"\n'
        'command = "/usr/bin/env"\n'
        'env_ref = "pub_env"\n'
        'visibility = "granted-projects"\n'
    )
    grant_clone(repo, env.env, raw_scopes=("mcp:priv_mcp",))
    launch_env = env.env | {"PUB_MCP_TOKEN": "retained-value"}
    adapter = get_adapter("codex")
    plan_a = _plan_launch(
        adapter, None, [], launch_env, str(repo), shim_dir=None, effective_uid_fn=os.geteuid
    )
    assert plan_a.generation is None
    assert "PUB_MCP_TOKEN" in plan_a.resolution.grant_dependent_env_vars
    assert plan_a.grant_dependent is True

    # Case B: Codex native default selects a private model on a public provider.
    (codex_home / "config.toml").write_text('model = "corp-model"\n', encoding="utf-8")
    env.write_host_toml(
        "schema_version = 1\n\n"
        "[providers.openai]\n"
        'protocol = "openai-compatible"\n'
        'auth_kind = "none"\n'
        'visibility = "public"\n\n'
        "[models.corp_model]\n"
        'provider = "openai"\n'
        'remote_id = "corp-model"\n'
        'visibility = "granted-projects"\n'
    )
    grant_clone(repo, env.env, raw_scopes=("model:corp_model",))
    plan_b = _plan_launch(
        adapter, None, [], env.env, str(repo), shim_dir=None, effective_uid_fn=os.geteuid
    )
    assert plan_b.generation is None
    assert plan_b.native.uses_clone_grant is True
    assert plan_b.grant_dependent is True

    # Case C: Pi auth check --model selecting a private model on a public provider.
    pi_agent = env.home / ".pi" / "agent"
    pi_agent.mkdir(parents=True, exist_ok=True)
    pi_adapter = get_adapter("pi")
    env.write_host_toml(
        "schema_version = 1\n\n"
        "[providers.openai]\n"
        'protocol = "openai-compatible"\n'
        'auth_kind = "none"\n'
        'visibility = "public"\n\n'
        "[models.corp_pi]\n"
        'provider = "openai"\n'
        'remote_id = "corp-pi"\n'
        'visibility = "granted-projects"\n'
    )
    grant_clone(repo, env.env, raw_scopes=("model:corp_pi",))
    plan_c = _plan_launch(
        pi_adapter,
        None,
        ["auth", "check", "--model", "openai/corp-pi"],
        env.env,
        str(repo),
        shim_dir=None,
        effective_uid_fn=os.geteuid,
    )
    assert plan_c.generation is None
    assert plan_c.native.uses_clone_grant is True
    assert plan_c.grant_dependent is True


def test_phase4_f2_projection_destination_rejects_source_tree_and_native_root(
    v02_env: HermeticEnv, worktree_fixtures: WorktreeFixtures, fake_hosts
) -> None:
    from sheba.policy import grant_clone

    env, repo = v02_env, worktree_fixtures.main
    host = fake_hosts["codex"]
    public_skill = env.root / "public-skill"
    public_skill.mkdir()
    (public_skill / "SKILL.md").write_text("---\nname: pub\n---\n# Public\n", encoding="utf-8")
    env.write_host_toml(
        "schema_version = 1\n\n"
        "[skills.inactive_pub]\n"
        f"path = {json.dumps(str(public_skill))}\n"
        'visibility = "public"\n\n'
        "[rules.priv_rule]\n"
        'text = "# Private"\n'
        'visibility = "granted-projects"\n'
    )
    (repo / "sheba.toml").write_text(
        'schema_version = 1\nrules_enable = ["priv_rule"]\n', encoding="utf-8"
    )
    grant_clone(repo, env.env, raw_scopes=("rule:priv_rule",))

    for bad_xdg_state in (public_skill / "nested-state", env.home / ".codex" / "nested-state"):
        bad_xdg_state.mkdir(parents=True, exist_ok=True)
        bad_env = env.env | {"XDG_STATE_HOME": str(bad_xdg_state)}
        res = _fixture_codex_cli(bad_env, repo, host.version, "_launch", "--host", "codex", "--")
        assert res.returncode == 4, res.stderr
        assert not (bad_xdg_state / "sheba" / "state.lock").exists()
        assert not (bad_xdg_state / "sheba" / "projected").exists()
    # Also reject single-component relative MCP command overlap and `~/...` PI_CODING_AGENT_DIR.
    mcp_dir = env.sheba_config_dir / "mcp-bin"
    mcp_dir.mkdir(parents=True, exist_ok=True)
    env.write_host_toml(
        "schema_version = 1\n\n"
        "[mcps.local_tool]\n"
        'transport = "stdio"\n'
        'command = "mcp-bin"\n'
        'visibility = "public"\n\n'
        "[rules.priv_rule]\n"
        'text = "# Private"\n'
        'visibility = "granted-projects"\n'
    )
    grant_clone(repo, env.env, raw_scopes=("rule:priv_rule",))
    res_mcp = _fixture_codex_cli(
        env.env | {"XDG_STATE_HOME": str(mcp_dir / "state")},
        repo,
        host.version,
        "_launch",
        "--host",
        "codex",
        "--",
    )
    assert res_mcp.returncode == 4, res_mcp.stderr

    tilde_pi = env.home / "custom-pi"
    tilde_pi.mkdir(parents=True, exist_ok=True)
    res_tilde = _fixture_codex_cli(
        env.env | {"PI_CODING_AGENT_DIR": "~/custom-pi", "XDG_STATE_HOME": str(tilde_pi / "st")},
        repo,
        host.version,
        "_launch",
        "--host",
        "codex",
        "--",
    )
    assert res_tilde.returncode == 4, res_tilde.stderr


def test_phase4_f3_broken_caller_skill_does_not_block_cross_clone_retirement(
    v02_env: HermeticEnv,
    worktree_fixtures: WorktreeFixtures,
    fake_hosts,
    skill_tree_factory: SkillTreeFactory,
) -> None:
    env = v02_env
    repo_a, repo_b = worktree_fixtures.main, worktree_fixtures.unrelated
    host = fake_hosts["codex"]
    _projection_resource_catalog(env, skill_tree_factory.corp_runbook())
    _projection_selection(repo_a, "skill")
    assert _fixture_codex_cli(env.env, repo_a, host.version, "grant").returncode == 0
    assert (
        _fixture_codex_cli(
            env.env, repo_a, host.version, "_launch", "--host", "codex", "--"
        ).returncode
        == 0
    )
    # Publish a surviving worktree generation in repo_b so pruning() runs after repo_a retires.
    (repo_b / "ok.md").write_text("# OK\n", encoding="utf-8")
    (repo_b / "sheba.toml").write_text(
        'schema_version = 1\n\n[rules.local_ok]\npath = "ok.md"\n', encoding="utf-8"
    )
    assert (
        _fixture_codex_cli(
            env.env, repo_b, host.version, "_launch", "--host", "codex", "--"
        ).returncode
        == 0
    )
    stale, surviving = _projection_index(env).generations
    stale_dir = _generation_directory(env, stale)
    assert stale_dir.is_dir()

    # Remove clone A's grant from host.toml while clone B declares a broken missing skill.
    host_toml = env.sheba_config_dir / "host.toml"
    _projection_resource_catalog(env, skill_tree_factory.corp_runbook())
    assert "[grants." not in host_toml.read_text(encoding="utf-8")
    (repo_b / "sheba.toml").write_text(
        'schema_version = 1\n\n[skills.broken_local]\npath = "missing-skill-dir"\n',
        encoding="utf-8",
    )
    res = _fixture_codex_cli(env.env, repo_b, host.version, "sync", "--host", "codex", "--json")
    assert res.returncode != 0
    # Clone A's unauthorized generation MUST already be retired despite clone B's broken skill!
    assert not stale_dir.exists()
    assert [g.generation for g in _projection_index(env).generations] == [surviving.generation]


def test_phase4_f4_retirement_fsyncs_profile_dir_before_dropping_index_record(
    v02_env: HermeticEnv,
    worktree_fixtures: WorktreeFixtures,
    fake_hosts,
    skill_tree_factory: SkillTreeFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import errno

    from sheba import _safe_write, safeio
    from sheba.resources import projections
    from sheba.types import ProjectionGenerationState, StateIOError

    env, repo = v02_env, worktree_fixtures.main
    host = fake_hosts["codex"]
    _projection_resource_catalog(env, skill_tree_factory.corp_runbook())
    _projection_selection(repo, "skill")
    assert _fixture_codex_cli(env.env, repo, host.version, "grant").returncode == 0
    assert (
        _fixture_codex_cli(
            env.env, repo, host.version, "_launch", "--host", "codex", "--"
        ).returncode
        == 0
    )
    (gen,) = _projection_index(env).generations

    real_fsync = safeio._fsync_directory
    fsync_calls: list[int] = []

    def fail_profile_fsync(fd: int, *, strict: bool = False) -> None:
        fsync_calls.append(fd)
        # Let call 1 (persisting state="retiring" in v1/projections.json) succeed; fail the
        # profile-directory fsync with EINVAL (which strict=True must NOT suppress).
        if len(fsync_calls) == 2:
            assert strict is True
            monkeypatch.setattr(
                os, "fsync", lambda _fd: (_ for _ in ()).throw(OSError(errno.EINVAL, "einval"))
            )
            real_fsync(fd, strict=strict)
            return
        real_fsync(fd, strict=strict)

    monkeypatch.setattr(_safe_write, "_fsync_directory", fail_profile_fsync)
    monkeypatch.setattr(safeio, "_fsync_directory", fail_profile_fsync)
    with safeio.acquire_state_lock(env.sheba_state_dir), pytest.raises(StateIOError):
        projections.reconcile_projections_locked(env.sheba_state_dir, lambda: {})
    assert len(fsync_calls) == 2
    # Index MUST retain the retiring recovery record when profile dir fsync fails!
    retained = _projection_index(env).generations
    assert len(retained) == 1
    assert retained[0].generation == gen.generation
    assert retained[0].state is ProjectionGenerationState.RETIRING

    # Normal retry succeeds and completes dropping the record.
    monkeypatch.undo()
    with safeio.acquire_state_lock(env.sheba_state_dir):
        reconciled = projections.reconcile_projections_locked(env.sheba_state_dir, lambda: {})
    assert reconciled.removed_generations == 1
    assert _projection_index(env).generations == ()


def test_phase4_f5_projected_codex_validates_isolated_provider_registry(
    v02_env: HermeticEnv,
    worktree_fixtures: WorktreeFixtures,
    fake_hosts,
) -> None:
    env, repo = v02_env, worktree_fixtures.main
    host = fake_hosts["codex"]
    codex_home = env.home / ".codex"
    codex_home.mkdir(parents=True, exist_ok=True)
    (codex_home / "config.toml").write_text(
        '[model_providers.ambient_only]\nname = "ambient"\n'
        'base_url = "https://ambient.example.invalid/v1"\n',
        encoding="utf-8",
    )
    # Provider defined in ambient CODEX_HOME only (no base_url in Sheba config) -> exit 3!
    env.write_host_toml(
        "schema_version = 1\n\n"
        "[providers.ambient_only]\n"
        'protocol = "openai-compatible"\n'
        'auth_kind = "oauth"\n'
        'visibility = "public"\n\n'
        "[models.m1]\n"
        'provider = "ambient_only"\n'
        'remote_id = "m1"\n'
        'visibility = "public"\n\n'
        "[rules.pub_rule]\n"
        'text = "# Public"\n'
        'visibility = "public"\n'
        "enabled_by_default = true\n"
    )
    (repo / "sheba.toml").write_text('schema_version = 1\ndefault_model = "m1"\n', encoding="utf-8")
    res = _fixture_codex_cli(env.env, repo, host.version, "_launch", "--host", "codex", "--")
    assert res.returncode == 3, res.stderr
    assert not (env.sheba_state_dir / "v1" / "projections.json").exists()
    assert not (env.sheba_state_dir / "projected").exists()

    # Provider with explicit base_url + api-key gets an authorized CLI registration automatically!
    env.write_host_toml(
        "schema_version = 1\n\n"
        "[providers.ambient_only]\n"
        'protocol = "openai-compatible"\n'
        'auth_kind = "api-key"\n'
        'base_url = "https://gw.example.invalid/v1"\n'
        'env_var = "GW_TOKEN"\n'
        'visibility = "public"\n\n'
        "[models.m1]\n"
        'provider = "ambient_only"\n'
        'remote_id = "m1"\n'
        'visibility = "public"\n\n'
        "[rules.pub_rule]\n"
        'text = "# Public"\n'
        'visibility = "public"\n'
        "enabled_by_default = true\n"
    )
    ok = _fixture_codex_cli(
        env.env | {"GW_TOKEN": "valid-token"},
        repo,
        host.version,
        "_launch",
        "--host",
        "codex",
        "--",
    )
    assert ok.returncode == 0, ok.stderr
    launched = json.loads(host.capture.read_text(encoding="utf-8"))
    assert any(
        arg.startswith("model_providers={") and '"ambient_only"' in arg for arg in launched["argv"]
    )


def test_phase4_f6_release_drops_obsolete_codex_mcp_env_vars_field(
    v02_env: HermeticEnv, worktree_fixtures: WorktreeFixtures, fake_hosts
) -> None:
    from sheba import safeio
    from sheba.cli import main
    from sheba.git_identity import resolve_worktree_details
    from sheba.state import compute_target_key, load_ledger_readonly, save_ledger_locked
    from sheba.types import FieldBaseline, LedgerTarget

    env, repo = v02_env, worktree_fixtures.main
    codex_home = env.home / ".codex"
    codex_home.mkdir(parents=True, exist_ok=True)
    # Remove env_ref from docs MCP while keeping docs selected in shared_resources.user_config!
    env.write_host_toml(
        "schema_version = 1\n\n"
        "[mcps.docs]\n"
        'transport = "stdio"\n'
        'command = "/usr/bin/env"\n'
        'visibility = "public"\n'
        "enabled_by_default = true\n\n"
        "[hosts.codex.shared_resources.user_config]\n"
        'mcps = ["docs"]\n'
    )
    identity, git_dir = resolve_worktree_details(repo)
    tkey = compute_target_key(identity.worktree_root, git_dir, "config.toml")
    entry = LedgerTarget(
        target_key=tkey,
        worktree_root=identity.worktree_root,
        git_dir=git_dir,
        relative_path="config.toml",
        target_dev=None,
        target_ino=None,
        fields={
            "/mcp_servers/docs/command": FieldBaseline(
                pointer="/mcp_servers/docs/command",
                value_type="string",
                normalized_sha256="a" * 64,
            ),
            "/mcp_servers/docs/args": FieldBaseline(
                pointer="/mcp_servers/docs/args",
                value_type="array",
                normalized_sha256="b" * 64,
            ),
            "/mcp_servers/docs/env_vars": FieldBaseline(
                pointer="/mcp_servers/docs/env_vars",
                value_type="array",
                normalized_sha256="c" * 64,
            ),
        },
    )
    with safeio.acquire_state_lock(env.sheba_state_dir):
        save_ledger_locked(env.sheba_state_dir, {tkey: entry})
    # Native config.toml is absent — ledger-only release MUST still drop /mcp_servers/docs/env_vars!
    assert not (codex_home / "config.toml").exists()
    with patch.dict(os.environ, env.env, clear=True):
        code = main(["release", "--host", "codex", "--cwd", str(repo), "--json"])
    assert code == 0
    ledger = load_ledger_readonly(env.sheba_state_dir)
    assert ledger is not None and tkey in ledger
    assert set(ledger[tkey].fields) == {"/mcp_servers/docs/command", "/mcp_servers/docs/args"}


def test_phase4_f7_unadmitted_shared_target_never_returns_noop(
    v02_env: HermeticEnv,
    worktree_fixtures: WorktreeFixtures,
    fake_hosts,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from sheba import safeio
    from sheba.cli import main
    from sheba.git_identity import resolve_worktree_details
    from sheba.state import compute_target_key, save_ledger_locked
    from sheba.types import FieldBaseline, LedgerTarget

    env, repo = v02_env, worktree_fixtures.main
    codex_home = env.home / ".codex"
    codex_home.mkdir(parents=True, exist_ok=True)
    config_toml = codex_home / "config.toml"
    config_toml.write_text(
        '[mcp_servers.docs]\ncommand = "/usr/bin/env"\nargs = []\n', encoding="utf-8"
    )
    env.write_host_toml(
        "schema_version = 1\n\n"
        "[mcps.docs]\n"
        'transport = "stdio"\n'
        'command = "/usr/bin/env"\n'
        'visibility = "public"\n'
        "enabled_by_default = true\n\n"
        "[hosts.codex.shared_resources.user_config]\n"
        'mcps = ["docs"]\n'
    )
    identity, git_dir = resolve_worktree_details(repo)
    tkey = compute_target_key(identity.worktree_root, git_dir, "config.toml")
    info = config_toml.stat()
    entry = LedgerTarget(
        target_key=tkey,
        worktree_root=identity.worktree_root,
        git_dir=git_dir,
        relative_path="config.toml",
        target_dev=info.st_dev,
        target_ino=info.st_ino,
        fields={
            "/mcp_servers/docs/command": FieldBaseline(
                pointer="/mcp_servers/docs/command",
                value_type="string",
                normalized_sha256=safeio.normalize_json_sha256("/usr/bin/env"),
            ),
            "/mcp_servers/docs/args": FieldBaseline(
                pointer="/mcp_servers/docs/args",
                value_type="array",
                normalized_sha256=safeio.normalize_json_sha256([]),
            ),
        },
    )
    with safeio.acquire_state_lock(env.sheba_state_dir):
        save_ledger_locked(env.sheba_state_dir, {tkey: entry})
    with patch.dict(os.environ, env.env, clear=True):
        code = main(["sync", "--host", "codex", "--cwd", str(repo), "--json"])
    assert code == 4
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "preview"


def test_phase4_f8_multi_target_claim_and_release_emit_sorted_results_and_exit_precedence(
    v02_env: HermeticEnv,
    worktree_fixtures: WorktreeFixtures,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from sheba import safeio, state
    from sheba.cli import main
    from sheba.git_identity import resolve_worktree_details
    from sheba.types import ConflictOrDeniedError, FieldBaseline, LedgerTarget, StateIOError

    env, repo = v02_env, worktree_fixtures.main
    env.write_host_toml(
        "schema_version = 1\n\n"
        "[mcps.docs]\n"
        'transport = "stdio"\n'
        'command = "/usr/bin/env"\n'
        'visibility = "public"\n'
        "enabled_by_default = true\n\n"
        "[rules.style]\n"
        'text = "# Style"\n'
        'visibility = "public"\n'
        "enabled_by_default = true\n\n"
        "[hosts.agy.shared_resources.user_mcp_config]\n"
        'mcps = ["docs"]\n\n'
        "[hosts.agy.shared_resources.user_plugins]\n"
        'rules = ["style"]\n'
    )
    identity, git_dir = resolve_worktree_details(repo)
    mcp_path = "config/mcp_config.json"
    plugins_path = "config/config.json"
    t1 = state.compute_target_key(identity.worktree_root, git_dir, mcp_path)
    t2 = state.compute_target_key(identity.worktree_root, git_dir, plugins_path)

    # First verify claim error precedence 6 > 4 and sorted target_results without ledger writes.
    def fake_preflight(_cwd, _env, _ledger, _wt, _host, *, target_relpath=None, **_kw):
        if target_relpath == mcp_path:
            raise ConflictOrDeniedError("first target conflict", code="pending_write")
        raise StateIOError("second target io failure", code="filesystem_error")

    monkeypatch.setattr(state, "_preflight_native_auth", fake_preflight)
    with patch.dict(os.environ, env.env, clear=True):
        assert main(["claim", "--host", "agy", "--cwd", str(repo), "--json"]) == 6
    err_claim = json.loads(capsys.readouterr().err)
    assert [r["target"] for r in err_claim["target_results"]] == [
        "user_mcp_config",
        "user_plugins",
    ]
    assert [r["exit_code"] for r in err_claim["target_results"]] == [4, 6]
    assert not (env.sheba_state_dir / "v1" / "ledger.json").exists()

    # Now verify release error precedence 6 > 4 and sorted target_results without ledger writes.
    seed = {
        t1: LedgerTarget(
            target_key=t1,
            worktree_root=identity.worktree_root,
            git_dir=git_dir,
            relative_path=mcp_path,
            target_dev=None,
            target_ino=None,
            fields={
                "/mcpServers/stale": FieldBaseline(
                    pointer="/mcpServers/stale",
                    value_type="object",
                    normalized_sha256="a" * 64,
                )
            },
        ),
        t2: LedgerTarget(
            target_key=t2,
            worktree_root=identity.worktree_root,
            git_dir=git_dir,
            relative_path=plugins_path,
            target_dev=None,
            target_ino=None,
            fields={
                "/plugins/sheba-rule-stale/enabled": FieldBaseline(
                    pointer="/plugins/sheba-rule-stale/enabled",
                    value_type="boolean",
                    normalized_sha256="b" * 64,
                )
            },
        ),
    }
    with safeio.acquire_state_lock(env.sheba_state_dir):
        state.save_ledger_locked(env.sheba_state_dir, seed)
    before_bytes = (env.sheba_state_dir / "v1" / "ledger.json").read_bytes()

    def fake_select(_cwd, _env, _host, _wt, *, target_relpath=None, **_kw):
        if target_relpath == mcp_path:
            raise ConflictOrDeniedError("first target conflict", code="pending_write")
        raise StateIOError("second target io failure", code="filesystem_error")

    monkeypatch.setattr(state, "_select_target", fake_select)
    with patch.dict(os.environ, env.env, clear=True):
        assert main(["release", "--host", "agy", "--cwd", str(repo), "--json"]) == 6
    err_release = json.loads(capsys.readouterr().err)
    assert [r["target"] for r in err_release["target_results"]] == [
        "user_mcp_config",
        "user_plugins",
    ]
    assert [r["exit_code"] for r in err_release["target_results"]] == [4, 6]
    assert (env.sheba_state_dir / "v1" / "ledger.json").read_bytes() == before_bytes

    # Verify clean two-target release AND partial-failure `not_applied` status on sibling abort.
    monkeypatch.undo()
    from sheba.hosts.base import NativeObservation
    from sheba.types import HostAdapterCapability, HostId

    class _FakeAgyAdapter:
        host_id = HostId.AGY
        binary_name = "agy"

        def capability(self):
            return HostAdapterCapability(
                host=HostId.AGY,
                pinned_version="1.6.2",
                subcommand_matrix={},
                write_targets={},
            )

        def native_config_root(self, *_a, **_kw):
            return str(env.home / ".gemini")

        def observe_readonly(self, *_a, **_kw):
            return NativeObservation(host_binary_status="available", host_binary_version="1.6.2")

        def managed_fields(self, *_a, **_kw):
            return ()

    monkeypatch.setattr(state, "get_adapter", lambda host: _FakeAgyAdapter())
    real_select = state._select_target

    def partial_select(*args, target_relpath=None, **kwargs):
        if target_relpath == plugins_path:
            raise ConflictOrDeniedError("second target conflict", code="pending_write")
        return real_select(*args, target_relpath=target_relpath, **kwargs)

    with monkeypatch.context() as scoped:
        scoped.setattr(state, "_select_target", partial_select)
        with patch.dict(os.environ, env.env, clear=True):
            assert main(["release", "--host", "agy", "--cwd", str(repo), "--json"]) == 4
    partial_err = json.loads(capsys.readouterr().err)
    assert [r["status"] for r in partial_err["target_results"]] == ["not_applied", "error"]
    assert (env.sheba_state_dir / "v1" / "ledger.json").read_bytes() == before_bytes
    with patch.dict(os.environ, env.env, clear=True):
        assert main(["release", "--host", "agy", "--cwd", str(repo), "--json"]) == 0
    ok_release = json.loads(capsys.readouterr().out)
    assert ok_release["status"] == "released"
    assert [r["target"] for r in ok_release["target_results"]] == [
        "user_mcp_config",
        "user_plugins",
    ]
    assert state.load_ledger_readonly(env.sheba_state_dir) == {}


def _phase6_cli(env, monkeypatch, capsys, args, *, cwd=None, forbidden=(), zero_open=False):
    from sheba import cli, hosts

    def deny(*_args, **_kwargs):
        pytest.fail("read-only command attempted I/O, locking, or subprocess execution")

    directories = {}
    invocation = cwd or env.root

    def check_open(path, dir_fd=None):
        assert not zero_open, ("unexpected open", path)
        if isinstance(path, int):
            return None
        path = Path(os.fsdecode(path))
        if not path.is_absolute():
            path = directories.get(dir_fd, invocation) / path
        assert path.name not in {".git", "auth.json", "state.lock"}
        assert not {"keychain", "sessions"} & set(path.parts)
        for root in forbidden:
            assert not (path.is_relative_to(root) if root.is_absolute() else path.name == root.name)
        return path

    def wrap_open(open_file):
        def guarded(path, mode="r", *args, **kwargs):
            check_open(path)
            assert not set(mode) & set("wax+")
            return open_file(path, mode, *args, **kwargs)

        return guarded

    real_os_open = os.open

    def guarded_os_open(path, flags, *args, **kwargs):
        resolved = check_open(path, kwargs.get("dir_fd"))
        assert not flags & (os.O_CREAT | os.O_WRONLY | os.O_RDWR | os.O_TRUNC)
        fd = real_os_open(path, flags, *args, **kwargs)
        if flags & os.O_DIRECTORY:
            directories[fd] = resolved
        return fd

    state_before = tuple(sorted(env.sheba_state_dir.rglob("*")))
    state_present = env.sheba_state_dir.exists()
    if not zero_open:
        # Warm up adapters before replacing os.execve, which AGY inspects at import time.
        hosts.ensure_builtin_adapters()
    with monkeypatch.context() as guard, patch.dict(os.environ, env.env, clear=True):
        guard.chdir(invocation)
        guard.setattr(os, "open", guarded_os_open)
        guard.setattr(builtins, "open", wrap_open(builtins.open))
        guard.setattr(io, "open", wrap_open(io.open))
        guard.setattr(fcntl, "flock", deny)
        guard.setattr(os, "execve", deny)
        guard.setattr(subprocess, "Popen", deny)
        if zero_open:
            guard.setattr(cli, "_resolve_cwd", deny)
            guard.setattr(cli, "_environment", deny)
            guard.setattr(hosts, "get_adapter", deny)
        code = cli.main(args)
    assert env.sheba_state_dir.exists() == state_present
    assert tuple(sorted(env.sheba_state_dir.rglob("*"))) == state_before
    return code, capsys.readouterr()


def _phase6_import(env, monkeypatch, capsys, host=None, **kwargs):
    args = ["import", "--dry-run", "--json"]
    if host:
        args.extend(("--host", host))
    return _phase6_cli(env, monkeypatch, capsys, args, **kwargs)


def _phase6_proposal(code, captured, host, status="ok"):
    assert code == {"ok": 0, "absent": 0, "error": 2}[status], captured.err
    assert captured.err == ""
    report = json.loads(captured.out)
    assert report["schema_version"] == 1 and report["dry_run"] is True
    assert report["complete"] == (status != "error")
    [row] = report["hosts"]
    assert (row["host"], row["status"], row["exit_code"]) == (host, status, code)
    if status == "ok":
        assert set(row["proposal_toml"]) == {"global", "machine"}
    else:
        assert row["proposal_toml"] is None
    return row


def test_phase6_import_without_dry_run_needs_no_io(v02_env, monkeypatch, capsys) -> None:
    code, captured = _phase6_cli(v02_env, monkeypatch, capsys, ["import"], zero_open=True)
    assert code == 2 and captured.out == ""
    assert "--dry-run" in captured.err and "--apply" in captured.err


@pytest.mark.parametrize("shell", ["bash", "zsh", "fish"])
def test_phase6_completion_is_static_and_public(v02_env, monkeypatch, capsys, shell) -> None:
    for config in (v02_env.write_global_config, v02_env.write_host_toml):
        config('[profiles.internal-only-profile]\nhost = "pi"\n')
    args = ["completion", shell]
    code, captured = _phase6_cli(v02_env, monkeypatch, capsys, args, zero_open=True)
    assert code == 0 and captured.err == ""
    script = captured.out
    for command in (
        "check",
        "doctor",
        "init",
        "bootstrap",
        "grant",
        "export-bin",
        "claim",
        "release",
        "recover",
        "sync",
        "import",
        "model",
        "list",
        "status",
        "set",
        "completion",
    ):
        assert command in script
    for flag in (
        "target",
        "profile",
        "prune-retired-tombstones",
        "dry-run",
        "apply",
        "accept-plan",
        "instance-name",
        "guardrails",
        "scope",
        "include-unverified",
    ):
        assert flag in script
    for command in ("claim", "release", "recover", "sync"):
        required = (
            ("target", "profile", "prune-retired-tombstones") if command == "sync" else ("target",)
        )
        lines = script.splitlines()
        if shell == "fish":
            options = [line for line in lines if f"__sheba_context {command}'" in line]
            assert all(any(f"-l {flag}" in line for line in options) for flag in required)
        else:
            # The top-level and preset verbs both include recover. Inspect each
            # case in its own command context so their options cannot leak across.
            top_level, _, nested = script.partition('case "$subcommand"')
            [options] = [
                line for line in top_level.splitlines() if line.lstrip().startswith(f"{command}) ")
            ]
            assert all(f"--{flag}" in options for flag in required)
            if command == "recover":
                [preset] = [
                    line for line in nested.splitlines() if line.lstrip().startswith("recover) ")
                ]
                assert "--target" not in preset and "--accept-plan" not in options
                assert "--dry-run" in preset and "--accept-plan" in preset
    for choice in ("project", "pi", "codex", "dsh", "agy", "zsh", "bash", "fish"):
        assert choice in script
    assert "_launch" not in script and "internal-only-profile" not in script
    assert _phase6_cli(v02_env, monkeypatch, capsys, args, zero_open=True)[1].out == script


def test_static_completion_matches_host_and_target_selectors() -> None:
    from sheba import completion
    from sheba.hosts import base
    from sheba.types import HostId

    assert completion._TARGET_IDS == base.NATIVE_TARGET_IDS
    assert tuple(HostId) == completion._HOST_IDS


def test_phase6_completion_rejects_unknown_shell_without_io(v02_env, monkeypatch, capsys) -> None:
    code, captured = _phase6_cli(
        v02_env, monkeypatch, capsys, ["completion", "unsupported"], zero_open=True
    )
    assert code == 2 and captured.out == ""


@pytest.mark.parametrize("shell", ["zsh", "bash", "fish"])
def test_phase6_installed_completion_avoids_user_files(
    v02_env, audited_sheba_entrypoint, shell
) -> None:
    henv = v02_env
    henv.write_global_config('[profiles.internal-only-profile]\nhost = "pi"\n')
    henv.write_host_toml('[profiles.internal-only-profile]\nhost = "pi"\n')
    create_canary_files(henv)
    result, events = audited_sheba_entrypoint(["completion", shell], henv.env, cwd=henv.root)

    assert result.returncode == 0 and not result.stderr
    assert "dry-run" in result.stdout and "scope" in result.stdout
    assert "internal-only-profile" not in result.stdout and "_launch" not in result.stdout
    package_imports = {
        Path(event.path).name.partition(".")[0]
        for event in events
        if "sheba" in Path(event.path).parts[:-1]
    }
    assert "completion" in package_imports
    assert package_imports.isdisjoint({"cli", "types", "safeio"})
    assert not any(Path(event.path).name.startswith("argparse.") for event in events)
    assert not any(event.write_capable for event in events)
    assert not any(
        Path(event.resolved_path or event.path).is_relative_to(root)
        for event in events
        for root in (henv.home, henv.xdg_config, henv.xdg_state)
    )
    assert not henv.sheba_state_dir.exists()


def _phase6_codex_endpoint(root, provider, *, url=None, extra=""):
    root.mkdir(parents=True, exist_ok=True)
    endpoint = url or f"https://{provider}.example.invalid/v1"
    path = root / "config.toml"
    path.write_text(
        f'model = "{provider}-default"\nmodel_provider = "{provider}"\n'
        f'[model_providers.{provider}]\nbase_url = "{endpoint}"\n' + extra
    )
    return path


def test_phase6_installed_import_reads_only_allowed_native_files(
    v02_env, audited_sheba_entrypoint
) -> None:
    henv = v02_env
    repo = init_git_repo(henv.root / "worktree", env=henv.env)
    (repo / "sheba.toml").write_text("unparseable project configuration\n")
    canaries = create_canary_files(henv)
    native = _phase6_codex_endpoint(henv.codex_home, "sample")
    result, events = audited_sheba_entrypoint(
        ["import", "--dry-run", "--host", "codex", "--json"], henv.env, cwd=repo
    )

    assert result.returncode == 0 and not result.stderr
    [proposal] = json.loads(result.stdout)["hosts"]
    assert proposal["status"] == "ok"
    assert tomllib.loads(proposal["proposal_toml"]["machine"])["models"]["sample-default"]
    paths = {Path(event.resolved_path or event.path) for event in events}
    assert native in paths
    assert paths.isdisjoint(canaries.all_paths)
    assert all("sessions" not in path.parts and not path.is_relative_to(repo) for path in paths)
    assert not any(event.write_capable for event in events)
    assert not henv.sheba_state_dir.exists()


@pytest.mark.parametrize("source", ["machine", "ambient", "home"])
def test_phase6_import_primary_root_precedence(v02_env, monkeypatch, capsys, source) -> None:
    henv = v02_env
    repo = init_git_repo(henv.root / "worktree", env=henv.env)
    pi_project = repo / ".pi"
    pi_project.mkdir()
    (pi_project / "settings.json").write_text("unparseable")
    default = henv.home / ".codex"
    named = henv.root / "named-root"
    public = henv.root / "public-root"
    ambient = henv.root / "ambient-root"
    machine = henv.root / "machine-root"
    _phase6_codex_endpoint(default, "home")
    _phase6_codex_endpoint(ambient, "ambient")
    _phase6_codex_endpoint(machine, "machine")
    for root in (named, public):
        _phase6_codex_endpoint(root, root.name)
    henv.env["CODEX_HOME"] = str(ambient)
    prefix = f'[hosts.codex]\ncodex_home = "{machine}"\n' if source == "machine" else ""
    henv.write_host_toml(
        prefix + f'[hosts.codex.instances.custom]\nroot_dir = "{named}"\n'
        f'[hosts.codex.public]\ncodex_home = "{public}"\n'
    )
    if source == "home":
        del henv.env["CODEX_HOME"]
    selected = {"machine": machine, "ambient": ambient, "home": default}[source]
    forbidden = tuple(
        root for root in (named, public, ambient, machine, default, pi_project) if root != selected
    )
    code, captured = _phase6_import(henv, monkeypatch, capsys, cwd=repo, forbidden=forbidden)
    assert code == 0, captured.err
    pi, codex, dsh, agy = json.loads(captured.out)["hosts"]
    assert [row["status"] for row in (pi, codex, dsh, agy)] == ["absent", "ok", "absent", "absent"]
    proposal = tomllib.loads(codex["proposal_toml"]["machine"])
    assert set(proposal["providers"]) == {source}
    if source == "machine":
        assert proposal["hosts"]["codex"] == {"codex_home": str(machine)}


def test_phase6_import_resolves_home_only_for_hosts_without_explicit_roots(
    v02_env, monkeypatch, capsys
) -> None:
    henv = v02_env
    del henv.env["HOME"]
    del henv.env["PI_CODING_AGENT_DIR"]
    _phase6_codex_endpoint(henv.codex_home, "ambient")

    def no_home(cls):
        raise RuntimeError("synthetic missing home")

    monkeypatch.setattr(Path, "home", classmethod(no_home))
    code, captured = _phase6_import(henv, monkeypatch, capsys)
    assert code == 2 and captured.err == ""
    pi, codex, dsh, agy = json.loads(captured.out)["hosts"]
    for row in (pi, agy):
        assert (row["status"], row["proposal_toml"], row["exit_code"]) == ("error", None, 2)
        assert row["diagnostics"][0]["code"] == "native_import_home_unavailable"
    assert (codex["status"], codex["exit_code"]) == ("ok", 0)
    assert tomllib.loads(codex["proposal_toml"]["machine"])["providers"]["ambient"]
    assert dsh["status"] == "absent"


@pytest.mark.parametrize("instance", ["named", "public"])
@pytest.mark.parametrize("canonical_alias", [False, True])
@pytest.mark.parametrize("overridden", [False, True])
def test_phase6_import_excludes_instances_only_from_selected_root(
    v02_env, monkeypatch, capsys, instance, canonical_alias, overridden
) -> None:
    henv = v02_env
    excluded = henv.root / "excluded"
    _phase6_codex_endpoint(excluded, "excluded")
    configured_instance = excluded
    if canonical_alias:
        configured_instance = henv.root / "instance-alias"
        configured_instance.symlink_to(excluded, target_is_directory=True)
    primary = henv.root / "primary"
    _phase6_codex_endpoint(primary, "primary")
    settings = f'[hosts.codex]\ncodex_home = "{primary}"\n' if overridden else ""
    if instance == "named":
        settings += f'[hosts.codex.instances.private]\nroot_dir = "{configured_instance}"\n'
    else:
        settings += f'[hosts.codex.public]\ncodex_home = "{configured_instance}"\n'
    henv.write_host_toml(settings)
    henv.env["CODEX_HOME"] = str(excluded)

    forbidden = (excluded, configured_instance)
    if not overridden:
        forbidden += (primary,)
    row = _phase6_proposal(
        *_phase6_import(henv, monkeypatch, capsys, "codex", forbidden=forbidden),
        "codex",
        "ok" if overridden else "error",
    )
    if overridden:
        assert set(tomllib.loads(row["proposal_toml"]["machine"])["providers"]) == {"primary"}
    else:
        assert row["diagnostics"][0]["code"] == "native_import_instance_root"


def test_phase6_import_excludes_canonical_allowlisted_parent_from_another_host_instance(
    v02_env, monkeypatch, capsys
) -> None:
    henv = v02_env
    root = henv.home / ".gemini"
    settings = root / "antigravity-cli"
    settings.mkdir(parents=True)
    (settings / "settings.json").write_text("{}")
    excluded = henv.root / "excluded-instance"
    excluded.mkdir()
    (excluded / "mcp_config.json").write_text("{}")
    (root / "config").symlink_to(excluded, target_is_directory=True)
    henv.write_host_toml(f'[hosts.codex.instances.private]\nroot_dir = "{excluded}"\n')

    row = _phase6_proposal(
        *_phase6_import(henv, monkeypatch, capsys, "agy", forbidden=(root, excluded)),
        "agy",
        "error",
    )
    assert row["diagnostics"][0]["code"] == "native_import_instance_root"


@pytest.mark.parametrize(
    "host,env_key,root_key",
    [
        ("codex", "CODEX_HOME", "codex_home"),
        ("pi", "PI_CODING_AGENT_DIR", "agent_dir"),
    ],
)
@pytest.mark.parametrize("state_home", ["same", "disjoint"])
def test_phase6_import_rejects_even_overridden_ambient_projection(
    v02_env, monkeypatch, capsys, host, env_key, root_key, state_home
) -> None:
    henv = v02_env
    base = henv.sheba_state_dir if state_home == "same" else henv.root / "other-state" / "sheba"
    projected = base / "projected" / "w-0123456789abcdef" / "native"
    projected.mkdir(parents=True)
    primary = henv.root / "primary-root"
    native = _phase6_codex_endpoint(primary, "primary")
    if host == "pi":
        (primary / "settings.json").write_text("{}")
    henv.write_host_toml(f'[hosts.{host}]\n{root_key} = "{primary}"\n')
    henv.env[env_key] = str(projected)
    row = _phase6_proposal(
        *_phase6_import(henv, monkeypatch, capsys, host, forbidden=(primary, native, projected)),
        host,
        "error",
    )
    assert row["diagnostics"]


def test_phase6_import_ignores_unused_git_ambient_root(v02_env, monkeypatch, capsys) -> None:
    henv = v02_env
    repo = init_git_repo(henv.root / "repoB", env=henv.env)
    unused = repo / "unused"
    _phase6_codex_endpoint(unused, "ignored")
    _phase6_codex_endpoint(henv.codex_home, "trusted")
    henv.write_host_toml(f'[hosts.codex]\ncodex_home = "{henv.codex_home}"\n')
    henv.env["CODEX_HOME"] = str(unused)
    row = _phase6_proposal(
        *_phase6_import(henv, monkeypatch, capsys, "codex", forbidden=(repo, unused)), "codex"
    )
    assert set(tomllib.loads(row["proposal_toml"]["machine"])["providers"]) == {"trusted"}


@pytest.mark.parametrize(
    "kind",
    [
        "absent",
        "stray-marker",
        "other-repo",
        "absent-in-repo",
        "linked",
        "malformed-inner",
        "malformed-inner-file",
        "symlink",
    ],
)
def test_phase6_import_git_root_gate(v02_env, monkeypatch, capsys, kind) -> None:
    henv = v02_env
    invocation = init_git_repo(henv.root / "repoA", env=henv.env)
    parent = henv.root / "ordinary"
    parent.mkdir()
    target = parent / "native"
    if kind == "stray-marker":
        (parent / ".git").mkdir()
    elif kind not in {"absent", "stray-marker"}:
        repo = init_git_repo(henv.root / "repoB", env=henv.env)
        target = repo / "native"
        if kind == "linked":
            worktree = add_linked_worktree(repo, henv.root / "linked", env=henv.env)
            target = worktree / "native"
        elif kind in {"malformed-inner", "malformed-inner-file"}:
            inner = repo / "inner"
            inner.mkdir()
            marker = inner / ".git"
            if kind == "malformed-inner-file":
                marker.write_text("gitdir: \n")
            else:
                marker.mkdir()
            target = inner / "native"
        if kind != "absent-in-repo":
            _phase6_codex_endpoint(target, "private")
        if kind == "symlink":
            alias = parent / "alias"
            alias.symlink_to(target, target_is_directory=True)
            target = alias
    henv.env["CODEX_HOME"] = str(target)
    status = "absent" if kind in {"absent", "stray-marker"} else "error"
    _phase6_proposal(
        *_phase6_import(
            henv,
            monkeypatch,
            capsys,
            "codex",
            cwd=invocation,
            forbidden=(target, Path("config.toml")) if status == "error" else (),
        ),
        "codex",
        status,
    )


@pytest.mark.parametrize("child", ["config", "antigravity-cli"])
@pytest.mark.parametrize("kind", ["ordinary", "linked", "symlink", "projection"])
def test_phase6_import_checks_all_agy_parents_before_open(
    v02_env, monkeypatch, capsys, child, kind
) -> None:
    henv = v02_env
    agy = henv.home / ".gemini"
    agy.mkdir()
    directory = agy / child
    other = agy / ("config" if child == "antigravity-cli" else "antigravity-cli")
    other.mkdir()
    (other / ("mcp_config.json" if other.name == "config" else "settings.json")).write_text("{}")
    if kind == "ordinary":
        init_git_repo(directory, env=henv.env)
    elif kind == "projection":
        projected = henv.root / "elsewhere" / "projected" / "w-0123456789abcdef" / "native"
        projected.mkdir(parents=True)
        directory.symlink_to(projected, target_is_directory=True)
    else:
        repo = init_git_repo(henv.root / "repoB", env=henv.env)
        if kind == "linked":
            add_linked_worktree(repo, directory, env=henv.env)
        else:
            directory.symlink_to(repo, target_is_directory=True)
    (directory / ("mcp_config.json" if child == "config" else "settings.json")).write_text("{}")
    _phase6_proposal(
        *_phase6_import(henv, monkeypatch, capsys, "agy", forbidden=(agy,)),
        "agy",
        "error",
    )


@pytest.mark.parametrize("kind", ["insecure", "malformed", "invalid-schema"])
def test_phase6_import_invalid_machine_config_fails_the_entire_run(
    v02_env, monkeypatch, capsys, kind
) -> None:
    henv = v02_env
    native = _phase6_codex_endpoint(henv.codex_home, "trusted")
    content = {
        "insecure": "schema_version = 1\n",
        "malformed": "[hosts.\n",
        "invalid-schema": "schema_version = 1\n[unrecognized]\n",
    }[kind]
    henv.write_host_toml(content, mode=0o644 if kind == "insecure" else 0o600)
    code, captured = _phase6_import(henv, monkeypatch, capsys, forbidden=(native,))
    assert code == 2 and captured.out == "" and captured.err


def test_phase6_import_inline_credentials_never_escape(v02_env, monkeypatch, capsys) -> None:
    henv = v02_env
    canaries = create_canary_files(henv)
    inline = "-".join(("sk", "fixture", "inline", "credential", "98123"))
    shaped_name = "-".join(("sk", "fixture", "secret", "provider", "777777"))
    _phase6_codex_endpoint(
        henv.codex_home,
        "corp",
        extra=f'api_key = "{inline}"\n[model_providers.{shaped_name}]\n'
        'base_url = "https://other.example.invalid/v1"\n',
    )
    result = _phase6_import(
        henv,
        monkeypatch,
        capsys,
        "codex",
        forbidden=(*canaries.all_paths, canaries.keychain.parent),
    )
    row = _phase6_proposal(*result, "codex")
    assert all(
        secret not in result[1].out + result[1].err
        for secret in (inline, shaped_name, *canaries.all_tokens)
    )
    machine = tomllib.loads(row["proposal_toml"]["machine"])
    assert machine["providers"]["corp"]["env_var"] == "IMPORTED_CODEX_1_TOKEN"
    assert machine["providers"]["corp"]["auth_kind"] == "api-key"
    assert {
        "field": "model_providers.corp.api_key",
        "reason": "inline_credential_redacted",
        "suggested_env_var": "IMPORTED_CODEX_1_TOKEN",
    } in row["redactions"]


@pytest.mark.parametrize("encoded", [False, True])
def test_phase6_import_omits_endpoint_repeating_inline_credential(
    v02_env, monkeypatch, capsys, encoded
) -> None:
    secret = "opaque-fixture-" + "7a3c5b"
    segment = "".join(f"%{ord(char):02X}" for char in secret) if encoded else secret
    url = f"https://gateway.example.invalid/mcp/{segment}/v1"
    _phase6_codex_endpoint(
        v02_env.codex_home,
        "early",
        url=url,
        extra=f'[model_providers.late]\napi_key = "{secret}"\n'
        'base_url = "https://late.example.invalid/api"\n',
    )
    result = _phase6_import(v02_env, monkeypatch, capsys, "codex")
    row = _phase6_proposal(*result, "codex")
    assert secret not in result[1].out + result[1].err
    assert segment not in result[1].out + result[1].err
    assert {
        "field": "model_providers.early",
        "reason": "omitted_unsafe_endpoint",
    } in row["redactions"]
    machine = tomllib.loads(row["proposal_toml"]["machine"])
    assert set(machine["providers"]) == {"late"}
    assert machine["providers"]["late"]["env_var"] == "IMPORTED_CODEX_1_TOKEN"
    code, plain = _phase6_cli(
        v02_env, monkeypatch, capsys, ["import", "--dry-run", "--host", "codex"]
    )
    assert code == 0 and not plain.err and "omitted_unsafe_endpoint" in plain.out
    assert secret not in plain.out + plain.err and segment not in plain.out + plain.err


@pytest.mark.parametrize("reserve_loaded_names", [False, True])
def test_phase6_import_placeholder_skips_explicit_env_references(
    v02_env, monkeypatch, capsys, reserve_loaded_names
) -> None:
    henv = v02_env
    _phase6_codex_endpoint(
        henv.codex_home,
        "early",
        extra='api_key = "opaque-fixture-value"\n'
        '[model_providers.late]\nenv_key = "IMPORTED_CODEX_1_TOKEN"\n',
    )
    if reserve_loaded_names:
        henv.env["IMPORTED_CODEX_2_TOKEN"] = "synthetic-environment-value"
        henv.write_host_toml('[mcp_env.existing]\nenv_var = "IMPORTED_CODEX_3_TOKEN"\n')
    row = _phase6_proposal(*_phase6_import(henv, monkeypatch, capsys, "codex"), "codex")
    providers = tomllib.loads(row["proposal_toml"]["machine"])["providers"]
    expected = "IMPORTED_CODEX_4_TOKEN" if reserve_loaded_names else "IMPORTED_CODEX_2_TOKEN"
    assert providers["early"]["env_var"] == expected
    assert providers["late"]["env_var"] == "IMPORTED_CODEX_1_TOKEN"
    assert row["redactions"][0]["suggested_env_var"] == expected


def test_phase6_import_pi_provider_models_and_extensions(v02_env, monkeypatch, capsys) -> None:
    root = v02_env.pi_agent_dir
    extension = root / "extensions" / "custom.ts"
    extension.parent.mkdir()
    extension.touch()
    (root / "settings.json").write_text(
        json.dumps(
            {
                "defaultProvider": "pi-corp",
                "defaultModel": "vendor/model",
                "extensions": ["extensions/custom.ts"],
            }
        )
    )
    (root / "models.json").write_text(
        json.dumps(
            {
                "providers": {
                    "pi-corp": {
                        "api": "anthropic-messages",
                        "baseUrl": "https://pi.example.invalid/api",
                        "apiKey": "${PI_CORP_TOKEN}",
                        "models": [{"id": "vendor/model"}],
                    }
                },
            }
        )
    )
    row = _phase6_proposal(
        *_phase6_import(v02_env, monkeypatch, capsys, "pi", forbidden=(extension,)), "pi"
    )
    machine = tomllib.loads(row["proposal_toml"]["machine"])
    assert machine["providers"]["pi-corp"]["env_var"] == "PI_CORP_TOKEN"
    assert machine["providers"]["pi-corp"]["protocol"] == "anthropic-messages"
    model = machine["models"][machine["defaults"]["model"]]
    assert model["remote_id"] == "vendor/model" and model["provider"] == "pi-corp"
    assert machine["plugins"]["custom"] == {
        "host": "pi",
        "native_ref": str(extension),
        "enabled_by_default": True,
        "visibility": "granted-projects",
    }


def test_phase6_import_pi_omits_credential_shaped_native_selectors(
    v02_env, monkeypatch, capsys
) -> None:
    from sheba.hosts.pi import _sanitize_native_label

    credential = "-".join(("glrt", "synthetic", "runner", "6755"))
    selector = f"vendor/{credential}"
    (v02_env.pi_agent_dir / "settings.json").write_text(
        json.dumps({"defaultProvider": "fixture", "defaultModel": selector})
    )
    (v02_env.pi_agent_dir / "models.json").write_text(
        json.dumps(
            {
                "providers": {
                    credential: {"models": [{"id": "ignored"}]},
                    "fixture": {"models": [{"id": selector}, {"id": "safe-model"}]},
                }
            }
        )
    )
    result = _phase6_import(v02_env, monkeypatch, capsys, "pi")
    row = _phase6_proposal(*result, "pi")
    machine = tomllib.loads(row["proposal_toml"]["machine"])
    assert set(machine["models"]) == {"safe-model"}
    assert {redaction["reason"] for redaction in row["redactions"]} == {
        "omitted_unsafe_identifier",
        "omitted_unsafe_model",
    }
    assert _sanitize_native_label(selector) == "<redacted>"
    assert credential not in result[1].out + result[1].err


def test_phase6_import_pi_registry_accepts_jsonc(v02_env, monkeypatch, capsys) -> None:
    (v02_env.pi_agent_dir / "models.json").write_text(
        """{
  // Pi model registry comment
  "providers": {
    "sample": {
      // Pi accepts trailing commas in the registry
      "baseUrl": "https://sample.example.invalid/v1",
      "models": [{"id": "sample-model",},],
    },
  },
}
"""
    )
    row = _phase6_proposal(*_phase6_import(v02_env, monkeypatch, capsys, "pi"), "pi")
    machine = tomllib.loads(row["proposal_toml"]["machine"])
    assert machine["models"]["sample-model"]["provider"] == "sample"


def test_phase6_import_agy_settings_plugins_and_http_credentials(
    v02_env, monkeypatch, capsys
) -> None:
    secret = "opaque-import-header-canary"
    userinfo_url = "".join(
        ("https://", "user", ":", "credential", "@", "gateway.example.invalid/mcp")
    )
    config = _phase6_native_mcps(
        v02_env,
        "agy",
        {
            "corp": {
                "serverUrl": "https://agy.example.invalid/mcp",
                "headers": {"Authorization": f"Bearer {secret}"},
            },
            "userinfo": {"serverUrl": userinfo_url},
            "query": {"serverUrl": "https://agy.example.invalid/mcp?token=credential"},
            "fragment": {"serverUrl": "https://agy.example.invalid/mcp#credential"},
        },
    )
    root = config.parent.parent
    settings = root / "antigravity-cli" / "settings.json"
    settings.parent.mkdir()
    settings.write_text(json.dumps({"model": "gemini-example", "effort": "none", "mode": "plan"}))
    (config.parent / "config.json").write_text(
        json.dumps(
            {
                "plugins": {
                    "custom": {"enabled": True},
                    "custom@market": {"enabled": False},
                    "custom-market": {"enabled": True},
                    "custom@@invalid": {"enabled": True},
                    "sheba-rule-imported@market": {"enabled": True},
                },
            }
        )
    )
    result = _phase6_import(v02_env, monkeypatch, capsys, "agy")
    row = _phase6_proposal(*result, "agy")
    machine = tomllib.loads(row["proposal_toml"]["machine"])
    assert set(machine["mcps"]) == {"corp"}
    assert {
        item["native_ref"]: item["enabled_by_default"] for item in machine["plugins"].values()
    } == {
        "custom": True,
        "custom@market": False,
        "custom-market": True,
    }
    endpoint = machine["mcps"]["corp"]["endpoint_ref"]
    assert machine["providers"][endpoint]["env_var"] == "IMPORTED_AGY_1_TOKEN"
    assert machine["models"]["gemini-example"]["native"]["agy"] == {
        "effort": "none",
        "mode": "plan",
    }
    assert all(
        token not in result[1].out + result[1].err
        for token in (
            secret,
            "user:credential@",
            "token=credential",
            "#credential",
        )
    )


def _phase6_native_mcps(env, host, servers):
    if host == "codex":
        config = env.codex_home / "config.toml"
        with config.open("a") as stream:
            for name, fields in servers.items():
                stream.write(f"\n[mcp_servers.{name}]\n")
                for key, value in fields.items():
                    stream.write(f"{key} = {json.dumps(value)}\n")
        return config
    config = env.home / ".gemini" / "config" / "mcp_config.json"
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(json.dumps({"mcpServers": servers}))
    return config


def test_phase6_import_stdio_env_preserves_child_environment_names(
    v02_env, monkeypatch, capsys
) -> None:
    inline = "opaque-fixture-" + "23ac79"
    command = str(v02_env.root / "bin" / "dedicated-mcp")
    _phase6_native_mcps(
        v02_env,
        "agy",
        {
            "remapped": {"command": command, "env": {"SERVICE_KEY": "${OPERATOR_TOKEN}"}},
            "same": {"command": command, "env": {"SERVICE_KEY": "${SERVICE_KEY}"}},
            "bare-same": {"command": command, "env": {"SERVICE_KEY": "$SERVICE_KEY"}},
            "inherited": {"command": command, "env_vars": ["SERVICE_KEY"]},
            "inline-env": {"command": command, "env": {"SERVICE_KEY": inline}},
        },
    )
    result = _phase6_import(v02_env, monkeypatch, capsys, "agy")
    row = _phase6_proposal(*result, "agy")
    machine = tomllib.loads(row["proposal_toml"]["machine"])
    assert "env_ref" not in machine["mcps"]["remapped"]
    for name in ("same", "bare-same", "inherited", "inline-env"):
        assert machine["mcp_env"][machine["mcps"][name]["env_ref"]]["env_var"] == "SERVICE_KEY"
    assert any(
        diagnostic["field"] == "mcpServers.remapped.env"
        and diagnostic["code"] == "omitted_renamed_mcp_env_var"
        for diagnostic in row["diagnostics"]
    )
    assert "OPERATOR_TOKEN" not in result[1].out and inline not in result[1].out


@pytest.mark.parametrize("host", ["codex", "agy"])
def test_phase6_import_mcp_args_are_a_closed_literal_allowlist(
    v02_env, monkeypatch, capsys, host
) -> None:
    binary = v02_env.root / "corp-mcp"
    binary.touch(mode=0o755)
    booleans = [
        "--readonly",
        "--read-only",
        "--stdio",
        "--quiet",
        "--verbose",
        "--debug",
        "--no-telemetry",
        "--disable-telemetry",
    ]
    options = ["--mode", "--transport", "--log-level", "--format"]
    values = [
        "readonly",
        "read-only",
        "stdio",
        "streamable-http",
        "debug",
        "info",
        "warn",
        "warning",
        "error",
        "json",
        "text",
    ]
    allowed = [*booleans]
    for option in options:
        for value in values:
            allowed.extend((f"{option}={value}", option, value))
    canaries = ("CANARY_ARG_SECRET_999", "opaque9x8y7z6w5v4u")
    denied = []
    for token in canaries:
        denied.extend(
            (
                f"--flag={token}",
                "--api-key",
                token,
                "--unknown-opt",
                token,
                "--mode",
                token,
                "--readonly",
                token,
                token,
            )
        )
    denied.append("-p" + canaries[-1])
    _phase6_native_mcps(v02_env, host, {"corp": {"command": str(binary), "args": allowed + denied}})
    result = _phase6_import(v02_env, monkeypatch, capsys, host)
    row = _phase6_proposal(*result, host)
    mcp = tomllib.loads(row["proposal_toml"]["machine"])["mcps"]["corp"]
    assert mcp["args"] == allowed and mcp["visibility"] == "granted-projects"
    assert not tomllib.loads(row["proposal_toml"]["global"]).get("mcps")
    for token in (*canaries, denied[-1]):
        for payload in (
            *row["proposal_toml"].values(),
            str(row["diagnostics"]),
            str(row["redactions"]),
            result[1].out,
            result[1].err,
        ):
            assert token not in payload
    assert any(entry["reason"] == "omitted_unverified_mcp_arg" for entry in row["redactions"])


@pytest.mark.parametrize("host", ["codex", "agy"])
def test_phase6_import_mcp_commands_require_dedicated_absolute_paths(
    v02_env, monkeypatch, capsys, host
) -> None:
    henv = v02_env
    bin_dir = henv.root / "mcp-bin"
    bin_dir.mkdir()
    binary, good_alias, shell, dangling, directory, fifo, git_alias, projected_alias = (
        bin_dir / name
        for name in (
            "corp-mcp",
            "corp-mcp-link",
            "mcp-alias",
            "dangling-mcp",
            "not-a-file",
            "mcp-fifo",
            "mcp-from-git",
            "mcp-from-projection",
        )
    )
    binary.touch(mode=0o755)
    good_alias.symlink_to(binary)
    shell.symlink_to("/bin/dash")
    dangling.symlink_to(bin_dir / "nonexistent")
    directory.mkdir()
    os.mkfifo(fifo)
    repo = init_git_repo(henv.root / "repoB", env=henv.env)
    projection = henv.root / "other-state" / "projected" / "w-0123456789abcdef" / "native"
    projection.mkdir(parents=True)
    for alias, target in (
        (git_alias, repo / "corp-mcp"),
        (projected_alias, projection / "corp-mcp"),
    ):
        target.touch(mode=0o755)
        alias.symlink_to(target)

    denied = [
        "docs-mcp",
        "npx",
        "./bin/mcp",
        "/bin/sh",
        "/bin/dash",
        "/usr/bin/env",
        "/usr/bin/python3",
        "/usr/local/bin/fish4",
        "/usr/bin/python3.12",
        "/usr/local/bin/bash-5.2",
        str(shell),
        str(dangling),
        str(directory),
        str(fifo),
        str(git_alias),
        str(projected_alias),
    ]
    servers = {f"invalid-{i}": {"command": command} for i, command in enumerate(denied)}
    servers.update(dedicated={"command": str(binary)}, alias={"command": str(good_alias)})
    _phase6_native_mcps(henv, host, servers)
    result = _phase6_import(henv, monkeypatch, capsys, host, forbidden=(bin_dir, repo, projection))
    row = _phase6_proposal(*result, host)
    mcps = tomllib.loads(row["proposal_toml"]["machine"])["mcps"]
    assert set(mcps) == {"dedicated", "alias"}
    assert mcps["dedicated"]["command"] == str(binary)
    assert mcps["alias"]["command"] == str(good_alias)
    assert all(mcp["visibility"] == "granted-projects" for mcp in mcps.values())
    assert not tomllib.loads(row["proposal_toml"]["global"]).get("mcps")
    assert sum(
        entry["reason"] == "omitted_unbound_mcp_command" for entry in row["redactions"]
    ) == len(denied)
    assert all(command not in result[1].out + result[1].err for command in denied)


def test_phase6_import_classification_and_combined_loader(v02_env, monkeypatch, capsys) -> None:
    from sheba.config import load_config
    from sheba.hosts.import_config import ImportProposalBuilder

    henv = v02_env
    url = "https://gateway.internal.example.invalid/v1"
    public_url = "https://mcp.public.example.invalid/api"
    henv.write_global_config(
        f'[providers.public_endpoint]\nprotocol = "openai-compatible"\n'
        f'auth_kind = "none"\nbase_url = "{public_url}"\nvisibility = "public"\n'
    )
    henv.write_host_toml(f'[hosts.codex]\ncodex_home = "{henv.codex_home}"\n')
    _phase6_codex_endpoint(henv.codex_home, "internal_ro", url=url)
    _phase6_native_mcps(
        henv,
        "codex",
        {
            "internal_mcp": {"url": "http://mcp.internal.example.invalid/api"},
            "public_endpoint": {"url": public_url},
        },
    )
    row = _phase6_proposal(*_phase6_import(henv, monkeypatch, capsys, "codex"), "codex")
    snippets = row["proposal_toml"]
    public, machine = (tomllib.loads(snippets[key]) for key in ("global", "machine"))
    assert set(public["providers"]) == {"public_endpoint"}
    assert public["providers"]["public_endpoint"]["visibility"] == "public"
    assert machine["providers"]["internal_ro"]["base_url"] == url
    assert machine["providers"]["internal_ro"]["visibility"] == "granted-projects"
    assert machine["models"]["internal_ro-default"]["visibility"] == "granted-projects"
    assert machine["mcps"]["internal_mcp"]["visibility"] == "granted-projects"
    assert (
        machine["providers"][machine["mcps"]["internal_mcp"]["endpoint_ref"]]["visibility"]
        == "granted-projects"
    )
    assert machine["mcps"]["public_endpoint"]["endpoint_ref"] == "public_endpoint"
    assert machine["hosts"]["codex"] == {"codex_home": str(henv.codex_home)}
    assert any(
        entry["code"] == "unclassified_endpoint_defaulted_machine" for entry in row["diagnostics"]
    )

    henv.write_global_config(snippets["global"])
    henv.write_host_toml(snippets["machine"])
    cfg = load_config(henv.root, henv.env)
    assert cfg is not None and cfg.mcps["public_endpoint"].endpoint_ref == "public_endpoint"
    propose = ImportProposalBuilder.proposal

    def drop_endpoint(builder):
        del builder.public["providers", "public_endpoint"]
        return propose(builder)

    monkeypatch.setattr(ImportProposalBuilder, "proposal", drop_endpoint)
    invalid = _phase6_proposal(
        *_phase6_import(henv, monkeypatch, capsys, "codex"), "codex", "error"
    )
    assert invalid["diagnostics"][0]["field"] == "proposal_toml"


def test_phase6_import_reserves_trusted_public_provider_ids(v02_env, monkeypatch, capsys) -> None:
    henv = v02_env
    trusted_url = "https://public.example.invalid/v1"
    private_url = "https://private.example.invalid/v1"
    henv.write_global_config(
        f'[providers.shared]\nprotocol = "openai-compatible"\n'
        f'auth_kind = "none"\nbase_url = "{trusted_url}"\nvisibility = "public"\n'
    )
    _phase6_codex_endpoint(henv.codex_home, "shared", url=private_url)
    _phase6_native_mcps(henv, "codex", {"shared": {"url": trusted_url}})

    proposal = _phase6_proposal(*_phase6_import(henv, monkeypatch, capsys, "codex"), "codex")
    public, machine = (
        tomllib.loads(proposal["proposal_toml"][key]) for key in ("global", "machine")
    )
    assert set(public["providers"]) == {"shared"}
    assert public["providers"]["shared"]["base_url"] == trusted_url
    assert machine["mcps"]["shared"]["endpoint_ref"] == "shared"
    private = machine["models"]["shared-default"]["provider"]
    assert private == "shared-2"
    assert machine["providers"][private]["visibility"] == "granted-projects"
    assert machine["providers"][private]["base_url"] == private_url


@pytest.mark.parametrize("mismatch", ["id", "url"])
def test_phase6_import_rejects_public_provider_without_exact_trusted_match(
    v02_env, monkeypatch, capsys, mismatch
) -> None:
    from sheba.hosts.import_config import ImportProposalBuilder

    henv = v02_env
    trusted_url = "https://public.example.invalid/v1"
    henv.write_global_config(
        f'[providers.shared]\nprotocol = "openai-compatible"\n'
        f'auth_kind = "none"\nbase_url = "{trusted_url}"\nvisibility = "public"\n'
    )
    _phase6_codex_endpoint(henv.codex_home, "sample")
    propose = ImportProposalBuilder.proposal

    def add_untrusted_public_provider(builder):
        name = "untrusted" if mismatch == "id" else "shared"
        url = trusted_url if mismatch == "id" else "https://different.example.invalid/v1"
        builder.public["providers", name] = {
            "protocol": "openai-compatible",
            "auth_kind": "none",
            "visibility": "public",
            "base_url": url,
        }
        return propose(builder)

    monkeypatch.setattr(ImportProposalBuilder, "proposal", add_untrusted_public_provider)
    row = _phase6_proposal(*_phase6_import(henv, monkeypatch, capsys, "codex"), "codex", "error")
    assert row["diagnostics"][0]["code"] == "untrusted_public_import_provider"


@pytest.mark.parametrize("io_failure", [False, True])
def test_phase6_import_mixed_host_status_and_exit_precedence(
    v02_env, monkeypatch, capsys, io_failure
) -> None:
    henv = v02_env
    (henv.pi_agent_dir / "settings.json").write_text("{}")
    (henv.codex_home / "config.toml").write_text("unparseable canary line")
    if io_failure:
        path = _phase6_native_mcps(henv, "agy", {})
        original = os.lstat

        def broken_lstat(name, *args, **kwargs):
            if Path(name) == path.parent:
                raise OSError(errno.EIO, "synthetic I/O failure")
            return original(name, *args, **kwargs)

        monkeypatch.setattr(os, "lstat", broken_lstat)
    dsh_root = henv.root / "dsh-local"
    dsh_root.mkdir()
    (dsh_root / "config.toml").write_text("unverified config")
    henv.write_host_toml(f'[hosts.dsh]\nroot_dir = "{dsh_root}"\n')
    code, captured = _phase6_import(henv, monkeypatch, capsys, forbidden=(dsh_root,))
    assert code == (6 if io_failure else 2) and captured.err == ""
    assert "unparseable canary line" not in captured.out
    report = json.loads(captured.out)
    assert not report["complete"]
    assert [(entry["host"], entry["status"], entry["exit_code"]) for entry in report["hosts"]] == [
        ("pi", "ok", 0),
        ("codex", "error", 2),
        ("dsh", "absent", 0),
        ("agy", "error", 6) if io_failure else ("agy", "absent", 0),
    ]


def test_phase6_import_dsh_empty_allowlist_still_validates_configured_root(
    v02_env, monkeypatch, capsys
) -> None:
    repo = init_git_repo(v02_env.root / "repo", env=v02_env.env)
    v02_env.write_host_toml(f'[hosts.dsh]\nroot_dir = "{repo / "absent"}"\n')
    _phase6_proposal(
        *_phase6_import(v02_env, monkeypatch, capsys, "dsh", forbidden=(repo,)),
        "dsh",
        "error",
    )


@pytest.mark.parametrize("link", ["symlink", "hardlink"])
def test_phase6_import_does_not_open_linked_native_file(v02_env, monkeypatch, capsys, link) -> None:
    henv = v02_env
    target = henv.root / "outside.toml"
    target.write_text('model = "outside"\n')
    native = henv.codex_home / "config.toml"
    if link == "symlink":
        native.symlink_to(target)
    else:
        native.hardlink_to(target)
    _phase6_proposal(
        *_phase6_import(henv, monkeypatch, capsys, "codex", forbidden=(native, target)),
        "codex",
        "error",
    )


def test_phase6_import_screens_cross_host_and_query_param_credentials(
    v02_env, monkeypatch, capsys
) -> None:
    henv = v02_env
    cross = "opaqueCrossHost9x8y"
    encoded_cross = "opaqueCrossHost9x8%79"
    query_secret = "opaqueQueryParam7z6w"
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps(
            {
                "providers": {
                    "pi_corp": {
                        "baseUrl": "https://pi.example.invalid/v1",
                        "apiKey": cross,
                        "models": [{"id": "pi-model"}],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    (henv.codex_home / "config.toml").write_text(
        'model = "codex-model"\n'
        'model_provider = "codex_corp"\n'
        "[model_providers.codex_corp]\n"
        f'base_url = "https://codex.example.invalid/{encoded_cross}/v1"\n'
        "[model_providers.codex_query]\n"
        f'base_url = "https://query.example.invalid/{query_secret}/v1"\n'
        f'query_params = {{ api_key = "{query_secret}" }}\n',
        encoding="utf-8",
    )
    code, captured = _phase6_import(henv, monkeypatch, capsys)
    assert code == 0 and captured.err == ""
    combined = captured.out + captured.err
    assert cross not in combined and encoded_cross not in combined and query_secret not in combined
    codex = next(row for row in json.loads(captured.out)["hosts"] if row["host"] == "codex")
    assert codex["status"] == "ok"
    assert sum(entry["reason"] == "omitted_unsafe_endpoint" for entry in codex["redactions"]) == 2


def test_phase6_import_reserves_placeholders_across_all_hosts(v02_env, monkeypatch, capsys) -> None:
    henv = v02_env
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps(
            {
                "providers": {
                    "pi_corp": {
                        "baseUrl": "https://pi.example.invalid/v1",
                        "apiKey": "${IMPORTED_CODEX_1_TOKEN}",
                        "models": [{"id": "pi-model"}],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    (henv.codex_home / "config.toml").write_text(
        'model = "codex-model"\n'
        'model_provider = "codex_corp"\n'
        "[model_providers.codex_corp]\n"
        'base_url = "https://codex.example.invalid/v1"\n'
        'api_key = "inline-codex-secret-value"\n',
        encoding="utf-8",
    )
    code, captured = _phase6_import(henv, monkeypatch, capsys)
    assert code == 0 and captured.err == ""
    codex = next(row for row in json.loads(captured.out)["hosts"] if row["host"] == "codex")
    machine = tomllib.loads(codex["proposal_toml"]["machine"])
    assert machine["providers"]["codex_corp"]["env_var"] == "IMPORTED_CODEX_2_TOKEN"


def test_phase6_import_handles_unresolvable_home_with_unset_state_home(
    v02_env, monkeypatch, capsys
) -> None:
    henv = v02_env
    _phase6_codex_endpoint(henv.codex_home, "sample")
    env = dict(henv.env)
    env.pop("HOME", None)
    env.pop("XDG_STATE_HOME", None)
    env["CODEX_HOME"] = str(henv.codex_home)
    henv = replace(henv, env=env)

    def fail_home() -> Path:
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.setattr(Path, "home", staticmethod(fail_home))
    code, captured = _phase6_import(henv, monkeypatch, capsys, "codex")
    assert code == 2 and captured.err == ""
    report = json.loads(captured.out)
    assert report["complete"] is False
    (codex,) = report["hosts"]
    assert codex["status"] == "error" and codex["exit_code"] == 2
    assert codex["diagnostics"][0]["code"] == "unresolvable_home_directory"


def test_phase6_import_screens_runner_token_url_and_keeps_benign_mcp_env(
    v02_env, monkeypatch, capsys
) -> None:
    henv = v02_env
    runner_token = "-".join(("glrt", "fixture", "9876543210"))
    binary = henv.root / "bin" / "dedicated-mcp"
    binary.parent.mkdir(parents=True)
    binary.write_text("#!/bin/sh\n")
    binary.chmod(0o755)
    (henv.codex_home / "config.toml").write_text(
        'model = "codex-model"\n'
        'model_provider = "safe_provider"\n'
        "[model_providers.safe_provider]\n"
        'base_url = "https://gateway.internal.example.invalid/v1"\n'
        "[model_providers.leaky_provider]\n"
        f'base_url = "https://leaky.example.invalid/{runner_token}/v1"\n'
        "[mcp_servers.docs]\n"
        f'command = "{binary}"\n'
        'env = { NO_COLOR = "1" }\n',
        encoding="utf-8",
    )
    code, captured = _phase6_import(henv, monkeypatch, capsys, "codex")
    assert code == 0 and captured.err == ""
    assert runner_token not in captured.out + captured.err
    codex = _phase6_proposal(code, captured, "codex")
    machine = tomllib.loads(codex["proposal_toml"]["machine"])
    assert machine["providers"]["safe_provider"]["base_url"] == (
        "https://gateway.internal.example.invalid/v1"
    )
    assert "leaky_provider" not in machine["providers"]
    assert any(entry["reason"] == "omitted_unsafe_endpoint" for entry in codex["redactions"])


def test_optional_skill_qualification_tracks_source_and_invocation(skill_tree_factory):
    from sheba.presets.inventory import SkillObservation, verify_skill_trial
    from sheba.resources.collect import collect_skill

    package = skill_tree_factory.corp_runbook()
    snapshot = collect_skill(_skill(package))
    target = package / "SKILL.md"
    selection = (target, snapshot.tree_sha256)
    observed = SkillObservation(
        available=(selection,),
        implicit=(),
        explicit=selection,
        after_withdrawal=(),
        fresh_task=(),
    )
    expected = dict(
        opted_in=True,
        expected_id=snapshot.skill_id,
        expected_tree=snapshot.tree_sha256,
        target=target,
        invocation="explicit",
        notices=None,
    )
    # A local original can be qualified without claiming redistribution.
    verify_skill_trial(snapshot, observed, **expected)
    notices = {item.relpath: item.sha256 for item in snapshot.entries if item.is_license}
    verify_skill_trial(snapshot, observed, **(expected | {"notices": notices}))
    verify_skill_trial(
        snapshot,
        replace(observed, implicit=(selection,)),
        **(expected | {"invocation": "discoverable"}),
    )
    for invalid in (
        {"opted_in": False},
        {"expected_id": "other"},
        {"expected_tree": "0" * 64},
        {"notices": {}},
        {"notices": {"LICENSE": "0" * 64}},
        {"invocation": "discoverable"},
    ):
        with pytest.raises(ShebaError, match="optional skill"):
            verify_skill_trial(snapshot, observed, **(expected | invalid))
    duplicate = (package.parent / "elsewhere" / "SKILL.md", snapshot.tree_sha256)
    for invalid in (
        {"available": ()},
        {"available": (selection, duplicate)},
        {"implicit": (selection,)},
        {"explicit": None},
        {"explicit": duplicate},
        {"explicit": (target, "f" * 64)},
        {"after_withdrawal": (selection,)},
        {"fresh_task": (selection,)},
        {"fresh_task": (duplicate,)},
        {"after_withdrawal": None},
    ):
        with pytest.raises(ShebaError, match="optional skill"):
            verify_skill_trial(snapshot, replace(observed, **invalid), **expected)

    # A matching workflow description alone is not evidence of independent work.
    with pytest.raises(ShebaError, match="independent execution"):
        verify_skill_trial(snapshot, observed, **expected, require_collaboration=True)
    same_worker = replace(observed, completed_by=("first", "first"))
    with pytest.raises(ShebaError, match="independent execution"):
        verify_skill_trial(snapshot, same_worker, **expected, require_collaboration=True)
    verify_skill_trial(
        snapshot,
        replace(observed, completed_by=("first", "second")),
        **expected,
        require_collaboration=True,
    )
