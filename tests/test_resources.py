"""Phase 3 resource collection and read-only diagnostics contracts."""

from __future__ import annotations

import fcntl
import io
import json
import os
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
