"""Phase 3 resource collection and read-only diagnostics contracts."""

from __future__ import annotations

import fcntl
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import pytest

from conftest import (
    HermeticEnv,
    SkillTreeFactory,
    WorktreeFixtures,
    init_git_repo,
    install_fixture_sheba_launcher,
    make_skill_tree,
    run_sheba_subprocess,
)
from sheba.types import ExitCode, ShebaError, SkillResource, SourceLayer, Visibility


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
    version = "0.174.0"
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


def _generation_directory(env: HermeticEnv, generation) -> Path:
    from sheba.safeio import canonical_rel_gen_dir

    return env.sheba_state_dir / "projected" / canonical_rel_gen_dir(generation)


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

    from sheba import safeio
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
                pinned_version="1.5.25",
                subcommand_matrix={},
                write_targets={},
            )

        def native_config_root(self, *_a, **_kw):
            return str(env.home / ".gemini")

        def observe_readonly(self, *_a, **_kw):
            return NativeObservation(host_binary_status="available", host_binary_version="1.5.25")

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
