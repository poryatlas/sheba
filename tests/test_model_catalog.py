from __future__ import annotations

import json

import pytest

from conftest import init_git_repo, run_sheba_subprocess
from sheba.hosts._pi_catalog import bundled_model_details, bundled_provider_ids
from sheba.model_catalog import inspect_models
from sheba.types import HostId


def _report(henv, *, host=HostId.PI, catalog=True):
    return inspect_models(str(henv.root), henv.env, host=host, include_catalog=catalog).as_report()


def _native_provider(provider, *, key, headers=None):
    return {
        "api": "openai-completions",
        "baseUrl": "https://example.invalid/v1",
        "apiKey": key,
        "models": [{"id": f"{provider}-remote"}],
        "headers": headers or {},
    }


def test_fifteen_native_candidates_are_optional(hermetic_env):
    henv = hermetic_env
    providers = {
        f"route-{index}": _native_provider(f"route-{index}", key=f"$OPTION_{index}")
        for index in range(15)
    }
    (henv.pi_agent_dir / "models.json").write_text(json.dumps({"providers": providers}))
    report = _report(henv)
    assert not any(blocker.startswith("missing_env_var") for blocker in report["blockers"])
    rows = [row for row in report["models"] if row["provider"] in providers]
    assert len(rows) == 15
    assert all(
        row["sources"] == ["native"] and row["env_vars"][0]["present"] is False for row in rows
    )


def test_explicit_binding_still_requires_key_and_keeps_aliases(hermetic_env):
    henv = hermetic_env
    henv.write_host_toml("""schema_version = 1
[defaults]
model = "second"
[providers.anthropic]
protocol = "anthropic-messages"
auth_kind = "api-key"
visibility = "public"
env_var = "ANTHROPIC_API_KEY"
base_url = "https://api.anthropic.com"
hosts = ["pi"]
[models.first]
provider = "anthropic"
remote_id = "claude-sonnet-4-6"
visibility = "public"
[models.second]
provider = "anthropic"
remote_id = "claude-sonnet-4-6"
visibility = "public"
""")
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps(
            {
                "providers": {
                    "fallback": _native_provider("fallback", key="$ANTHROPIC_API_KEY"),
                }
            }
        )
    )
    report = _report(henv)
    assert report["active"]["model"] == "second"
    assert report["active"]["provenance"]["model"]["source_field"] == "defaults.model"
    assert "missing_env_var:ANTHROPIC_API_KEY" in report["blockers"]
    rows = [
        row
        for row in report["models"]
        if row["remote_id"] == "claude-sonnet-4-6" and row["provider"] == "anthropic"
    ]
    assert [(row["id"], row["selected"]) for row in rows] == [("first", False), ("second", True)]
    assert all(row["sources"] == ["machine", "starter", "builtin"] for row in rows)
    order = [(row["provider"], row["remote_id"], row["id"] or "") for row in report["models"]]
    assert order == sorted(order)


@pytest.mark.parametrize(
    ("keys", "expected"),
    [
        ({}, "unverified"),
        ({"AWS_ACCESS_KEY_ID": "synthetic"}, "unverified"),
        ({"AWS_ACCESS_KEY_ID": "synthetic", "AWS_SECRET_ACCESS_KEY": " \ufeff"}, "unverified"),
        ({"AWS_ACCESS_KEY_ID": "synthetic", "AWS_SECRET_ACCESS_KEY": "synthetic"}, "available"),
        ({"AWS_PROFILE": "synthetic"}, "available"),
    ],
)
def test_builtin_credential_groups(hermetic_env, keys, expected):
    hermetic_env.env.update(keys)
    report = _report(hermetic_env)
    row = next(row for row in report["models"] if row["provider"] == "amazon-bedrock")
    assert row["credential_status"] == expected
    assert report["credential"]["native_oauth"] == "unverified"
    assert report["runtime_observed"] == {"status": "unverified"}


def test_private_rows_and_observed_aliases_are_filtered(hermetic_env):
    henv = hermetic_env
    repo = init_git_repo(henv.root / "repo", env=henv.env)
    henv.write_host_toml("""schema_version = 1
[defaults]
model = "hidden-name"
[providers.anthropic]
protocol = "anthropic-messages"
auth_kind = "api-key"
base_url = "https://private.example.invalid"
env_var = "HIDDEN_MODEL_ENV"
hosts = ["pi"]
[models.hidden-name]
provider = "anthropic"
remote_id = "claude-sonnet-4-6"
""")
    (henv.pi_agent_dir / "settings.json").write_text(
        '{"defaultProvider": "anthropic", "defaultModel": "claude-sonnet-4-6"}'
    )
    report = inspect_models(str(repo), henv.env, include_catalog=True).as_report()
    assert report["on_disk"] == {"model": None, "provider": None, "status": "unverified"}
    assert report["recommendations"] == dict.fromkeys(("main", "fast", "deep"))
    assert not any(row["provider"] == "anthropic" for row in report["models"])
    for private in ("hidden-name", "HIDDEN_MODEL_ENV", "private.example.invalid", "pi-sonnet"):
        assert private not in json.dumps(report)

    for scopes, visible in (
        (("model:hidden-name",), False),
        (("model:hidden-name", "provider:anthropic"), True),
    ):
        grant = run_sheba_subprocess(["grant", "--scope", *scopes, "--json"], henv.env, cwd=repo)
        assert grant.returncode == 0, grant.stderr
        report = inspect_models(str(repo), henv.env, include_catalog=True).as_report()
        assert any(row["id"] == "hidden-name" for row in report["models"]) is visible
        assert report["recommendations"]["main"] == ("hidden-name" if visible else None)
        assert "private.example.invalid" not in json.dumps(report)


@pytest.mark.parametrize("host", [HostId.PI, HostId.CODEX, HostId.AGY, HostId.DSH])
def test_disk_observation_is_separate_from_active_and_runtime(hermetic_env, host):
    henv = hermetic_env
    if host is HostId.PI:
        (henv.pi_agent_dir / "settings.json").write_text(
            '{"defaultProvider": "fixture", "defaultModel": "disk-model"}'
        )
    elif host is HostId.CODEX:
        (henv.codex_home / "config.toml").write_text(
            'model_provider = "fixture"\nmodel = "disk-model"\n'
        )
    elif host is HostId.AGY:
        path = henv.home / ".gemini" / "antigravity-cli" / "settings.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('{"model": "disk-model"}')
    report = _report(henv, host=host, catalog=False)
    assert "models" not in report
    assert report["active"] == dict(model=None, provider=None, remote_id=None, provenance={})
    assert report["on_disk"]["model"] == (None if host is HostId.DSH else "disk-model")
    assert report["runtime_observed"] == {"status": "unverified"}
    if host is not HostId.PI:
        assert all(value is None for value in report["recommendations"].values())


def _model_command(henv, command, host, *, cwd=None, as_json=True):
    args = ["model", command, "--host", host]
    if as_json:
        args.append("--json")
    result = run_sheba_subprocess(args, henv.env, cwd=cwd or henv.root)
    assert result.returncode == 0, result.stderr
    return result.stdout


@pytest.mark.parametrize("command", ["list", "status"])
@pytest.mark.parametrize(
    ("host", "native_provider"), [("codex", "acme"), ("pi", "acme"), ("pi", "Acme")]
)
@pytest.mark.parametrize("visibility", ["granted-projects", "project-opt-in"])
def test_denied_native_default_keeps_credential_names_private(
    hermetic_env, command, host, visibility, native_provider
):
    henv = hermetic_env
    repo = init_git_repo(henv.root / "repo", env=henv.env)
    henv.write_host_toml(f'''schema_version = 1
[providers.acme]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "ACME_ACCESS_KEY"
base_url = "https://example.invalid/v1"
hosts = ["{host}"]
visibility = "{visibility}"
''')
    henv.env["ACME_TENANT"] = "synthetic"
    if host == "codex":
        (henv.codex_home / "config.toml").write_text("""
model_provider = "acme"
model = "acme-remote"
[model_providers.acme]
name = "ACME"
base_url = "https://example.invalid/v1"
env_key = "ACME_ACCESS_KEY"
env_http_headers = { "X-Tenant" = "ACME_TENANT" }
""")
    else:
        (henv.pi_agent_dir / "settings.json").write_text(
            json.dumps({"defaultProvider": native_provider, "defaultModel": "acme-remote"})
        )
        provider = _native_provider(
            "acme", key="$ACME_ACCESS_KEY", headers={"X-Tenant": "$ACME_TENANT"}
        )
        (henv.pi_agent_dir / "models.json").write_text(
            json.dumps({"providers": {native_provider: provider}})
        )
    raw = _model_command(henv, command, host, cwd=repo)
    report = json.loads(raw)
    assert report["on_disk"] == {"model": None, "provider": None, "status": "unverified"}
    assert report["credential"]["env_vars"] == []
    assert "native_default_denied" in report["blockers"]
    assert not any(blocker.startswith("missing_env_var") for blocker in report["blockers"])
    assert "ACME_ACCESS_KEY" not in raw and "ACME_TENANT" not in raw


@pytest.mark.parametrize("command", ["list", "status", "check"])
@pytest.mark.parametrize("as_json", [True, False])
@pytest.mark.parametrize("name", ["tok-fixture", "key-fixture", "sq0fixture", "a123456789" * 4])
def test_profile_provenance_redacts_credential_shaped_identifier(
    hermetic_env, command, as_json, name
):
    henv = hermetic_env
    repo = init_git_repo(henv.root / "repo", env=henv.env)
    henv.write_global_config(f"""schema_version = 1
[profiles.{name}]
host = "pi"
default_model = "demo"
[providers.fixture]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://example.invalid/v1"
visibility = "public"
[models.demo]
provider = "fixture"
remote_id = "demo-remote"
visibility = "public"
""")
    (repo / "sheba.toml").write_text(f'schema_version = 1\ndefault_profile = "{name}"\n')
    if command == "check":
        args = ["check", "--host", "pi"]
        result = run_sheba_subprocess(args + (["--json"] if as_json else []), henv.env, cwd=repo)
        assert result.returncode == 0, result.stderr
        raw = result.stdout
    else:
        raw = _model_command(henv, command, "pi", cwd=repo, as_json=as_json)
    assert name not in raw
    if as_json:
        report = json.loads(raw)
        assert report["profile"] == "<redacted>"
        selection = report["declared"] if command == "check" else report["active"]
        assert selection["model"] == "demo"
        for key in ("model", "provider"):
            field = selection["provenance"][key]
            assert field["source_label"] == "<redacted>"
            if command != "check":
                assert field["source_field"] == "profiles.<redacted>.default_model"


@pytest.mark.parametrize("command", ["list", "status"])
def test_project_opt_in_exposes_only_selected_binding(hermetic_env, command):
    henv = hermetic_env
    repo = init_git_repo(henv.root / "repo", env=henv.env)
    henv.write_host_toml("""schema_version = 1
[providers.fixture]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://example.invalid/v1"
visibility = "project-opt-in"
[models.demo]
provider = "fixture"
remote_id = "demo-remote"
visibility = "project-opt-in"
[models.unselected]
provider = "fixture"
remote_id = "unselected-remote"
visibility = "project-opt-in"
""")
    (repo / "sheba.toml").write_text('schema_version = 1\ndefault_model = "demo"\n')
    raw = _model_command(henv, command, "pi", cwd=repo)
    report = json.loads(raw)
    assert report["active"]["model"] == "demo"
    assert report["active"]["provider"] == "fixture"
    assert report["active"]["remote_id"] == "demo-remote"
    assert not any("denied" in blocker for blocker in report["blockers"])
    assert "unselected" not in raw
    if command == "list":
        assert [row["id"] for row in report["models"] if row["selected"]] == ["demo"]


def test_declared_row_requires_native_registry_key_and_headers(hermetic_env):
    henv = hermetic_env
    henv.write_host_toml("""schema_version = 1
[defaults]
model = "demo"
[providers.anthropic]
protocol = "anthropic-messages"
auth_kind = "api-key"
env_var = "ANTHROPIC_API_KEY"
base_url = "https://api.anthropic.com"
visibility = "public"
[models.demo]
provider = "anthropic"
remote_id = "claude-sonnet-4-6"
visibility = "public"
""")
    provider = {
        "api": "anthropic-messages",
        "baseUrl": "https://api.anthropic.com",
        "apiKey": "$SECONDARY_KEY",
        "headers": {"X-Tenant": "$REGISTRY_TENANT"},
        "models": [{"id": "claude-sonnet-4-6"}],
    }
    (henv.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": {"anthropic": provider}})
    )
    henv.env["ANTHROPIC_API_KEY"] = "synthetic"
    report = _report(henv)
    row = next(row for row in report["models"] if row["selected"])
    assert "missing_env_var:SECONDARY_KEY" in report["blockers"]
    assert {item["name"]: item["present"] for item in row["env_vars"]} == {
        "ANTHROPIC_API_KEY": True,
        "REGISTRY_TENANT": False,
        "SECONDARY_KEY": False,
    }
    assert row["credential_status"] == "unverified"
    henv.env.update(SECONDARY_KEY="synthetic", REGISTRY_TENANT="synthetic")
    row = next(row for row in _report(henv)["models"] if row["selected"])
    assert row["credential_status"] == "available"


def test_zero_config_pi_catalog_keeps_every_packaged_model(hermetic_env):
    report = json.loads(_model_command(hermetic_env, "list", "pi"))
    rows = {(row["provider"], row["remote_id"]) for row in report["models"]}
    assert len(report["models"]) == len(rows) == 1693
    assert rows == {
        (provider, remote)
        for provider in bundled_provider_ids() | {"radius"}
        for remote, *_ in bundled_model_details(provider)
    }
    assert any(
        provider == "cloudflare-workers-ai" and remote.startswith("@cf/")
        for provider, remote in rows
    )
    assert any(provider == "openrouter" and "~" in remote for provider, remote in rows)
    assert any(provider == "huggingface" for provider, _ in rows)


def _write_acme_native(henv, host, disk_model):
    if host == "pi":
        (henv.pi_agent_dir / "settings.json").write_text(
            json.dumps({"defaultProvider": "acme", "defaultModel": disk_model})
        )
        provider = _native_provider("acme", key="$NATIVE_API_KEY")
        provider["models"].append({"id": "other-remote"})
        (henv.pi_agent_dir / "models.json").write_text(
            json.dumps({"providers": {"acme": provider}})
        )
    else:
        (henv.codex_home / "config.toml").write_text(f'''
model_provider = "acme"
model = "{disk_model}"
[model_providers.acme]
name = "ACME"
base_url = "https://example.invalid/v1"
env_key = "NATIVE_API_KEY"
''')


@pytest.mark.parametrize("host", ["pi", "codex"])
@pytest.mark.parametrize("command", ["list", "status"])
@pytest.mark.parametrize("disk_model", ["acme-remote", "other-remote", "undeclared-remote"])
def test_opted_in_disk_default_requires_matching_binding(hermetic_env, host, command, disk_model):
    henv = hermetic_env
    repo = init_git_repo(henv.root / "repo", env=henv.env)
    henv.write_host_toml("""schema_version = 1
[providers.acme]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "NATIVE_API_KEY"
base_url = "https://example.invalid/v1"
visibility = "project-opt-in"
[models.demo]
provider = "acme"
remote_id = "acme-remote"
visibility = "project-opt-in"
[models.other]
provider = "acme"
remote_id = "other-remote"
visibility = "project-opt-in"
""")
    (repo / "sheba.toml").write_text('schema_version = 1\ndefault_model = "demo"\n')
    _write_acme_native(henv, host, disk_model)
    henv.env["NATIVE_API_KEY"] = "synthetic"
    raw = _model_command(henv, command, host, cwd=repo)
    report = json.loads(raw)
    assert report["active"]["model"] == "demo"
    if disk_model == "acme-remote":
        assert report["on_disk"] == {"model": disk_model, "provider": "acme", "status": "passed"}
        assert "native_default_denied" not in report["blockers"]
    else:
        assert report["on_disk"] == {"model": None, "provider": None, "status": "unverified"}
        assert "native_default_denied" in report["blockers"]
        assert disk_model not in raw


@pytest.mark.parametrize(
    ("provider", "marker"), [("cloudflare-workers-ai", "@cf/"), ("openrouter", "~")]
)
def test_selected_opt_in_retains_trusted_pi_builtin_remote(hermetic_env, provider, marker):
    henv = hermetic_env
    repo = init_git_repo(henv.root / "repo", env=henv.env)
    remote = next(row[0] for row in bundled_model_details(provider) if marker in row[0])
    henv.write_host_toml(f'''schema_version = 1
[providers.{provider}]
protocol = "openai-compatible"
auth_kind = "none"
visibility = "project-opt-in"
[models.demo]
provider = "{provider}"
remote_id = "{remote}"
visibility = "project-opt-in"
[models.untrusted]
provider = "{provider}"
remote_id = "{remote}-fixture-unknown"
visibility = "project-opt-in"
''')
    project = repo / "sheba.toml"
    project.write_text('schema_version = 1\ndefault_model = "demo"\n')
    (henv.pi_agent_dir / "settings.json").write_text(
        json.dumps({"defaultProvider": provider, "defaultModel": remote})
    )
    report = json.loads(_model_command(henv, "list", "pi", cwd=repo))
    assert report["active"]["remote_id"] == remote
    assert report["on_disk"] == {"model": remote, "provider": provider, "status": "passed"}
    assert "native_default_denied" not in report["blockers"]
    [selected] = [row for row in report["models"] if row["selected"]]
    assert selected["id"] == "demo" and selected["remote_id"] == remote

    project.write_text('schema_version = 1\ndefault_model = "untrusted"\n')
    (henv.pi_agent_dir / "settings.json").write_text(
        json.dumps({"defaultProvider": provider, "defaultModel": f"{remote}-fixture-unknown"})
    )
    raw = _model_command(henv, "list", "pi", cwd=repo)
    assert f"{remote}-fixture-unknown" not in raw
    assert json.loads(raw)["active"]["remote_id"] == "<redacted>"


@pytest.mark.parametrize("selected_alias", [None, "demo", "other"])
def test_codex_native_key_required_by_all_matching_aliases(hermetic_env, selected_alias):
    henv = hermetic_env
    defaults = f'[defaults]\nmodel = "{selected_alias}"\n' if selected_alias else ""
    hidden = (
        """
[models.private-alias]
provider = "acme"
remote_id = "acme-remote"
visibility = "granted-projects"
"""
        if selected_alias == "other"
        else ""
    )
    henv.write_host_toml(f"""schema_version = 1
{defaults}
[providers.acme]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "DECLARED_API_KEY"
base_url = "https://example.invalid/v1"
visibility = "public"
[models.demo]
provider = "acme"
remote_id = "acme-remote"
visibility = "public"
[models.alias]
provider = "acme"
remote_id = "acme-remote"
visibility = "public"
[models.other]
provider = "acme"
remote_id = "other-remote"
visibility = "public"
{hidden}
""")
    _write_acme_native(henv, "codex", "acme-remote")
    henv.env["DECLARED_API_KEY"] = "synthetic"
    for available in (False, True):
        if available:
            henv.env["NATIVE_API_KEY"] = "synthetic"
        report = _report(henv, host=HostId.CODEX)
        assert report["active"]["model"] == selected_alias
        rows = report["models"]
        assert {row["id"] for row in rows} == {"demo", "alias", "other"}
        for row in rows:
            assert row["credential_status"] == ("available" if available else "unverified")
            assert {"name": "NATIVE_API_KEY", "present": available} in row["env_vars"]


@pytest.mark.parametrize("host", ["pi", "codex"])
def test_native_key_does_not_replace_missing_declared_api_key_binding(hermetic_env, host):
    henv = hermetic_env
    henv.write_host_toml("""schema_version = 1
[defaults]
model = "demo"
[providers.acme]
protocol = "openai-compatible"
auth_kind = "api-key"
base_url = "https://example.invalid/v1"
visibility = "public"
[models.demo]
provider = "acme"
remote_id = "acme-remote"
visibility = "public"
""")
    _write_acme_native(henv, host, "acme-remote")
    henv.env["NATIVE_API_KEY"] = "synthetic"
    report = _report(henv, host=HostId(host))
    assert "missing_env_var" in report["blockers"]
    row = next(row for row in report["models"] if row["selected"])
    assert row["env_vars"] == [{"name": "NATIVE_API_KEY", "present": True}]
    assert row["credential_status"] == "unverified"
