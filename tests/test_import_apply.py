import json
import tomllib

import pytest

from conftest import run_sheba_subprocess


def test_import_apply_safe_subset_and_confirmation(v02_env):
    models = v02_env.pi_agent_dir / "models.json"
    gateway = {"baseUrl": "https://gateway.example.invalid/v1", "api": "openai-completions"}
    models.write_text(
        json.dumps(
            {
                "providers": {
                    "gateway": {
                        **gateway,
                        "apiKey": "${GATEWAY_KEY}",
                        "models": [{"id": "safe-model"}],
                    },
                    "inline": {
                        **gateway,
                        "apiKey": "synthetic-inline-canary",
                        "models": [{"id": "inline-model"}],
                    },
                    "command": {
                        **gateway,
                        "apiKey": "!credential-tool",
                        "models": [{"id": "command-model"}],
                    },
                    "headers": {
                        **gateway,
                        "headers": {"Authorization": "$GATEWAY_KEY"},
                        "models": [{"id": "header-model"}],
                    },
                    "unknown": {
                        **gateway,
                        "api": "unknown",
                        "apiKey": "$GATEWAY_KEY",
                        "models": [{"id": "unknown-model"}],
                    },
                }
            }
        )
    )
    (v02_env.pi_agent_dir / "settings.json").write_text(
        '{"defaultProvider":"anthropic","defaultModel":"claude-sonnet-4-6"}'
    )
    machine = v02_env.write_host_toml('# keep this comment\n[defaults]\nhost = "codex"\n')
    args = ["import", "--apply", "--host", "pi", "--json"]
    pending = run_sheba_subprocess(args, v02_env.env, cwd=v02_env.root)
    assert pending.returncode == 4, (pending.stdout, pending.stderr)
    assert "# keep this comment" in machine.read_text()
    plan = json.loads(pending.stdout)["plan"]
    assert "setup_confirmation_required" in plan["blockers"]
    assert "native_auth_unverified" in pending.stdout
    assert "synthetic-inline-canary" not in pending.stdout + pending.stderr
    assert "header-model" not in pending.stdout
    result = run_sheba_subprocess(
        [*args, "--accept-plan", plan["plan_digest"]], v02_env.env, cwd=v02_env.root
    )
    assert result.returncode == 0, (result.stdout, result.stderr)
    raw = machine.read_text()
    assert raw.startswith('# keep this comment\n[defaults]\nhost = "codex"\n')
    parsed = tomllib.loads(raw)
    assert set(parsed["providers"]) == {"gateway"}
    assert parsed["providers"]["gateway"]["env_var"] == "GATEWAY_KEY"
    assert parsed["providers"]["gateway"]["allowed_origins"] == ["https://gateway.example.invalid"]
    assert parsed["models"]["safe-model"]["visibility"] == "granted-projects"
    assert "grants" not in parsed
    repeat = run_sheba_subprocess(args, v02_env.env, cwd=v02_env.root)
    assert repeat.returncode == 0, (repeat.stdout, repeat.stderr)
    assert json.loads(repeat.stdout)["plan"]["status"] == "unchanged"


def test_import_uses_existing_trusted_public_provider(v02_env):
    url = "https://public.example.invalid/v1"
    v02_env.write_global_config(
        f'[providers.trusted]\nprotocol = "openai-compatible"\nauth_kind = "api-key"\n'
        f'base_url = "{url}"\nvisibility = "public"\n'
    )
    (v02_env.pi_agent_dir / "models.json").write_text(
        json.dumps(
            {
                "providers": {
                    "trusted": {
                        "baseUrl": url,
                        "api": "openai-completions",
                        "apiKey": "$PUBLIC_API_KEY",
                        "models": [{"id": "test-model"}],
                    },
                }
            }
        )
    )
    result = run_sheba_subprocess(
        ["import", "--apply", "--host", "pi", "--yes", "--json"], v02_env.env, cwd=v02_env.root
    )
    assert result.returncode == 0, (result.stdout, result.stderr)
    data = tomllib.loads((v02_env.sheba_global_dir / "config.toml").read_text())
    assert set(data["providers"]) == {"trusted"}
    assert data["models"]["test-model"]["visibility"] == "public"
    assert not (v02_env.sheba_config_dir / "host.toml").exists()


def test_apply_refuses_lock_contention_and_confirmed_plan_drift(v02_env):
    import pytest

    from sheba.safeio import acquire_state_lock
    from sheba.setup_plan import apply_setup_plan, plan_import
    from sheba.types import ConflictOrDeniedError, HostId, LockBusyError

    machine = v02_env.write_host_toml("# keep\n")
    (v02_env.pi_agent_dir / "models.json").write_text(
        json.dumps(
            {
                "providers": {
                    "gateway": {
                        "baseUrl": "https://setup.example.invalid/v1",
                        "api": "openai-completions",
                        "apiKey": "$SETUP_KEY",
                        "models": [{"id": "example-model"}],
                    },
                }
            }
        )
    )

    def rebuild():
        return plan_import(v02_env.env, host=HostId.PI)

    plan = rebuild()
    with acquire_state_lock(v02_env.sheba_state_dir), pytest.raises(LockBusyError):
        apply_setup_plan(plan, rebuild=rebuild, env=v02_env.env)
    assert machine.read_text() == "# keep\n"
    machine.write_text("# edit after confirmation\n")
    with pytest.raises(ConflictOrDeniedError, match="plan changed"):
        apply_setup_plan(plan, rebuild=rebuild, env=v02_env.env)
    assert machine.read_text() == "# edit after confirmation\n"


def test_setup_compensates_existing_and_exclusive_config_writes(v02_env, monkeypatch):
    import pytest

    from sheba import setup_plan
    from sheba.types import HostId, StateIOError

    machine = v02_env.write_host_toml("# preserve\n")

    def rebuild():
        _, global_snapshot, machine_snapshot = setup_plan._load_layers(v02_env.env)
        plan = setup_plan.SetupPlan("bootstrap", HostId.PI, (global_snapshot, machine_snapshot))
        plan.configure({("schema_version",): 1}, {("schema_version",): 1})

        def fail(_residuals):
            raise StateIOError("injected publication failure")

        plan.publish = fail
        return plan

    with pytest.raises(StateIOError, match="injected publication failure"):
        setup_plan.apply_setup_plan(rebuild(), rebuild=rebuild, env=v02_env.env)
    assert machine.read_text() == "# preserve\n"
    assert not (v02_env.sheba_global_dir / "config.toml").exists()


def test_add_missing_toml_fields_preserves_inline_and_dotted_declarations():
    import pytest

    from sheba.tomledit import add_missing_toml_fields
    from sheba.types import ConflictOrDeniedError

    original = (
        b'\xef\xbb\xbfdefaults = { host = "pi" } # keep\r\n'
        b'[providers]\r\nexample.auth_kind = "none"\r\n'
    )
    additions = {
        ("defaults", "profiles", "pi"): "pi-clean",
        ("providers", "example", "visibility"): "granted-projects",
    }
    result = add_missing_toml_fields(original, additions)
    assert b"# keep\r\n" in result and b'example.auth_kind = "none"\r\n' in result
    assert add_missing_toml_fields(result, additions) == result
    with pytest.raises(ConflictOrDeniedError):
        add_missing_toml_fields(result, {("defaults", "host"): "codex"})


def test_import_tty_requires_the_entire_confirmation_line(v02_env, monkeypatch, capsys):
    import io
    import sys

    from sheba import cli

    (v02_env.pi_agent_dir / "models.json").write_text(
        json.dumps(
            {
                "providers": {
                    "gateway": {
                        "baseUrl": "https://setup.example.invalid/v1",
                        "api": "openai-completions",
                        "apiKey": "$SETUP_KEY",
                        "models": [{"id": "example-model"}],
                    },
                }
            }
        )
    )
    monkeypatch.setattr(cli, "_environment", lambda: v02_env.env)
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True)

    class TtyInput(io.StringIO):
        def isatty(self):
            return True

    args = ["import", "--apply", "--host", "pi"]
    monkeypatch.setattr(sys, "stdin", TtyInput("yes please\n"))
    assert cli.main(args) == 4
    assert "[y/N]" in capsys.readouterr().err
    assert not v02_env.sheba_state_dir.exists()
    monkeypatch.setattr(sys, "stdin", TtyInput("yes\n"))
    assert cli.main(args) == 0
    assert "[y/N]" in capsys.readouterr().err
    assert (v02_env.sheba_config_dir / "host.toml").exists()


@pytest.mark.parametrize(
    ("declaration", "relative"),
    [
        (
            '[hosts.codex.instances.work]\nroot_dir = "{root}"\nvisibility = "granted-projects"\n',
            "config.toml",
        ),
        ('[hosts.codex.public]\ncodex_home = "{root}"\n', "config.toml"),
        ('[hosts.agy.public]\nroot_dir = "{root}"\n', "config.toml"),
        ('[hosts.dsh]\nroot_dir = "{root}"\n', "config.toml"),
        ("", ".codex/config.toml"),
    ],
)
def test_setup_rejects_native_config_targets_before_snapshot(
    v02_env, monkeypatch, declaration, relative
):
    from sheba import setup_plan
    from sheba.types import InvalidInputError

    root = v02_env.root / "native"
    target = root / relative
    target.parent.mkdir(parents=True)
    target.touch()
    v02_env.write_host_toml(declaration.format(root=root))
    real_snapshot = setup_plan._snapshot

    def snapshot(path, **kwargs):
        assert path != target
        return real_snapshot(path, **kwargs)

    monkeypatch.setattr(setup_plan, "_snapshot", snapshot)
    with pytest.raises(InvalidInputError, match="unsafe setup destination"):
        setup_plan._load_layers(v02_env.env | {"SHEBA_GLOBAL_CONFIG": str(target)})


def _pi_route(v02_env, **changes):
    route = {
        "baseUrl": "https://public.example.invalid/v1",
        "api": "openai-completions",
        "apiKey": "$PUBLIC_API_KEY",
        "models": [{"id": "sample-model"}],
    }
    (v02_env.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": {"sample": route | changes}})
    )


def test_effective_machine_override_blocks_public_provider_reuse(v02_env):
    global_config = v02_env.write_global_config(
        '[providers.sample]\nprotocol = "openai-compatible"\nauth_kind = "api-key"\n'
        'base_url = "https://public.example.invalid/v1"\nvisibility = "public"\n'
    )
    machine = v02_env.write_host_toml(
        global_config.read_text().replace("public.example.invalid", "other.example.invalid")
    )
    before = global_config.read_bytes(), machine.read_bytes()
    _pi_route(v02_env)
    result = run_sheba_subprocess(
        ["import", "--apply", "--host", "pi", "--yes", "--json"], v02_env.env, cwd=v02_env.root
    )
    assert result.returncode == 4, result
    assert "import_binding_conflict" in result.stdout
    assert before == (global_config.read_bytes(), machine.read_bytes())


@pytest.mark.parametrize(
    "models",
    [
        "broken",
        [{}],
        [{"id": "valid"}, {}],
        [{"id": "valid"}, {"id": "model-1", "contextWindow": "broken"}],
        [{"id": "valid"}, {"id": "model-1", "reasoning": "invalid"}],
    ],
)
def test_corrupt_pi_models_do_not_produce_writes(v02_env, models):
    _pi_route(v02_env, models=models)
    result = run_sheba_subprocess(
        ["import", "--apply", "--host", "pi", "--yes", "--json"], v02_env.env, cwd=v02_env.root
    )
    assert result.returncode == 0, result
    assert "invalid_native_models" in result.stdout
    assert json.loads(result.stdout)["plan"]["changes"] == []


@pytest.mark.parametrize(
    "scope",
    [
        "http_headers",
        "model_providers.sample.http_headers",
        "env_http_headers",
        "profiles.selected.http_headers",
    ],
)
def test_codex_compound_auth_does_not_produce_writes(v02_env, scope):
    (v02_env.codex_home / "config.toml").write_text(
        'model = "model-one"\nmodel_provider = "sample"\nprofile = "selected"\n'
        '[model_providers.sample]\nbase_url = "https://public.example.invalid/v1"\n'
        f'env_key = "SAMPLE_API_KEY"\n[{scope}]\nauthorization = "EXTRA_API_KEY"\n'
    )
    result = run_sheba_subprocess(
        ["import", "--apply", "--host", "codex", "--yes", "--json"], v02_env.env, cwd=v02_env.root
    )
    assert result.returncode == 0, result
    assert "native_auth_unverified" in result.stdout
    assert json.loads(result.stdout)["plan"]["changes"] == []


def test_rebuild_preserves_native_import_io_error(v02_env, monkeypatch):
    import errno

    from sheba import safeio, setup_plan
    from sheba.types import ExitCode, HostId, StateIOError

    _pi_route(v02_env)

    def rebuild():
        return setup_plan.plan_import(v02_env.env, host=HostId.PI)

    preview = rebuild()
    assert preview.changes
    real_read = safeio.safe_read_bytes_at

    def fail_models(*args, **kwargs):
        if "models.json" in args:
            raise OSError(errno.EIO, "injected native I/O error")
        return real_read(*args, **kwargs)

    monkeypatch.setattr(safeio, "safe_read_bytes_at", fail_models)
    with pytest.raises(StateIOError) as caught:
        setup_plan.apply_setup_plan(preview, rebuild=rebuild, env=v02_env.env)
    assert caught.value.exit_code == ExitCode.IO_OR_CORRUPT_STATE
    assert caught.value.code == "native_import_io_error"


def test_single_host_json_preview_digest_can_apply_and_rejects_duplicate_host(v02_env):
    _pi_route(v02_env)
    args = ["import", "--host", "pi", "--json"]
    preview = run_sheba_subprocess([*args, "--dry-run"], v02_env.env, cwd=v02_env.root)
    assert preview.returncode == 0, preview
    report = json.loads(preview.stdout)
    assert report["dry_run"] and report["plan"]["status"] == "preview"
    applied = run_sheba_subprocess(
        [*args, "--apply", "--accept-plan", report["plan"]["plan_digest"]],
        v02_env.env,
        cwd=v02_env.root,
    )
    assert applied.returncode == 0, applied
    assert json.loads(applied.stdout)["plan"]["status"] == "applied"
    duplicate = run_sheba_subprocess(
        [*args, "--dry-run", "--host", "codex"], v02_env.env, cwd=v02_env.root
    )
    assert duplicate.returncode == 2


def test_import_proposal_omits_credential_shaped_native_root(v02_env):
    root = v02_env.root / "key-sample"
    root.mkdir()
    (root / "config.toml").touch()
    env = v02_env.env | {"CODEX_HOME": str(root)}
    result = run_sheba_subprocess(
        ["import", "--dry-run", "--host", "codex", "--json"], env, cwd=v02_env.root
    )
    assert result.returncode == 0, result
    assert "omitted_unsafe_root_override" in result.stdout
    assert "key-sample" not in result.stdout + result.stderr


@pytest.mark.parametrize(
    "original",
    [
        b'[hosts.pi.instances.work]\nroot_dir = "fixture"\n',
        b'[hosts.pi.public]\nroot_dir = "fixture"\n',
    ],
)
def test_toml_adds_missing_parent_after_existing_child(original):
    from sheba.tomledit import add_missing_toml_fields

    edited = add_missing_toml_fields(original, {("hosts", "pi", "binary"): "fixture-pi"})
    assert edited.startswith(original)
    assert tomllib.loads(edited.decode())["hosts"]["pi"]["binary"] == "fixture-pi"


def test_generated_toml_validation_failure_is_controlled(monkeypatch):
    from sheba import tomledit
    from sheba.types import ConflictOrDeniedError

    monkeypatch.setattr(tomledit, "_format_inline_value", lambda _value: "[")
    with pytest.raises(ConflictOrDeniedError, match="existing TOML field"):
        tomledit.add_missing_toml_fields(
            b"[hosts.pi.instances.work]\n", {("hosts", "pi", "binary"): "pi"}
        )


@pytest.mark.parametrize("fail_restore", [False, True])
def test_setup_compensates_machine_replace_before_callback(v02_env, monkeypatch, fail_restore):
    import errno
    import os

    from sheba import setup_plan
    from sheba._errors import PathError
    from sheba.types import HostId, StateIOError

    machine = v02_env.write_host_toml("# preserve\n")

    def rebuild():
        _, global_snapshot, machine_snapshot = setup_plan._load_layers(v02_env.env)
        plan = setup_plan.SetupPlan("bootstrap", HostId.PI, (global_snapshot, machine_snapshot))
        plan.configure({("schema_version",): 1}, {("schema_version",): 1})
        return plan

    real_replace = os.replace
    machine_replaced = False

    def replace(src, dst, **kwargs):
        nonlocal machine_replaced
        if dst != machine.name:
            return real_replace(src, dst, **kwargs)
        if not machine_replaced:
            real_replace(src, dst, **kwargs)
            machine_replaced = True
            raise OSError(errno.EIO, "injected after Machine replace")
        if fail_restore:
            raise OSError(errno.EIO, "injected during Machine restore")
        return real_replace(src, dst, **kwargs)

    monkeypatch.setattr(os, "replace", replace)
    with pytest.raises(StateIOError if fail_restore else PathError) as error:
        setup_plan.apply_setup_plan(rebuild(), rebuild=rebuild, env=v02_env.env)
    assert machine_replaced
    assert not (v02_env.sheba_global_dir / "config.toml").exists()
    if fail_restore:
        assert error.value.code == "setup_compensation_incomplete"
        assert str(machine) in error.value.message
        assert "preview setup again" in error.value.message
        assert "schema_version" in machine.read_text()
    else:
        assert machine.read_text() == "# preserve\n"


@pytest.mark.parametrize("host", ["pi", "codex"])
@pytest.mark.parametrize("output", [[], ["--json"]], ids=["text", "json"])
def test_import_omits_credential_shaped_plugin_and_mcp_paths(v02_env, host, output):
    if host == "pi":
        (v02_env.pi_agent_dir / "settings.json").write_text(
            json.dumps({"extensions": ["pi-key-sample/fixture.js"]})
        )
        omitted = "omitted_unsafe_plugin"
    else:
        command = v02_env.root / "key-sample" / "fixture-mcp"
        safe_command = v02_env.root / "fixture-mcp"
        (v02_env.codex_home / "config.toml").write_text(
            f'[mcp_servers.unsafe]\ncommand = "{command}"\n'
            f'[mcp_servers.safe]\ncommand = "{safe_command}"\n'
            f'args = ["--config", "{command}", "--stdio"]\n'
        )
        omitted = "omitted_unbound_mcp_command"
    for operation in (["--dry-run"], ["--apply", "--yes"]):
        result = run_sheba_subprocess(
            ["import", "--host", host, *operation, *output], v02_env.env, cwd=v02_env.root
        )
        assert result.returncode == 0, result
        assert omitted in result.stdout
        assert "key-sample" not in result.stdout + result.stderr
        if host == "codex":
            assert str(safe_command) in result.stdout
            assert "omitted_unverified_mcp_arg" in result.stdout


@pytest.mark.parametrize("source", ["env", "machine"])
def test_codex_import_treats_tilde_home_literally(v02_env, source):
    literal_dir = v02_env.root / "~" / "bin"
    expanded_dir = v02_env.home / "bin"
    literal_dir.mkdir(parents=True, mode=0o700)
    expanded_dir.mkdir(parents=True, mode=0o700)
    (literal_dir / "config.toml").write_text(
        '[model_providers.literal_gw]\nbase_url = "https://literal.example.invalid/v1"\n'
        'env_key = "LITERAL_GW_KEY"\n'
    )
    (expanded_dir / "config.toml").write_text(
        '[model_providers.expanded_gw]\nbase_url = "https://expanded.example.invalid/v1"\n'
        'env_key = "EXPANDED_GW_KEY"\n'
    )
    env = {key: value for key, value in v02_env.env.items() if key != "CODEX_HOME"}
    if source == "env":
        env["CODEX_HOME"] = "~/bin"
    else:
        v02_env.write_host_toml('[hosts.codex]\ncodex_home = "~/bin"\n')

    preview = run_sheba_subprocess(
        ["import", "--host", "codex", "--dry-run", "--json"], env, cwd=v02_env.root
    )
    assert preview.returncode == 0, preview
    payload = json.loads(preview.stdout)
    digest = payload["plan"]["plan_digest"]
    applied = run_sheba_subprocess(
        ["import", "--host", "codex", "--apply", "--accept-plan", digest, "--json"],
        env,
        cwd=v02_env.root,
    )
    assert applied.returncode == 0, applied
    machine_text = (v02_env.sheba_config_dir / "host.toml").read_text()
    assert "literal_gw" in machine_text
    assert "expanded_gw" not in machine_text


def test_single_host_text_dry_run_reports_binding_conflict(v02_env):
    v02_env.write_host_toml(
        '[providers.sample]\nprotocol = "openai-compatible"\nauth_kind = "api-key"\n'
        'visibility = "public"\nbase_url = "https://existing.example.invalid/v1"\n'
        'env_var = "PUBLIC_API_KEY"\n'
    )
    _pi_route(v02_env, baseUrl="https://other.example.invalid/v1")
    text_preview = run_sheba_subprocess(
        ["import", "--host", "pi", "--dry-run"], v02_env.env, cwd=v02_env.root
    )
    json_preview = run_sheba_subprocess(
        ["import", "--host", "pi", "--dry-run", "--json"], v02_env.env, cwd=v02_env.root
    )
    assert text_preview.returncode == 4, text_preview
    assert json_preview.returncode == 4, json_preview
    assert "pi import blocked" in text_preview.stdout
    assert "import_binding_conflict" in text_preview.stdout
    assert "import_binding_conflict" in json_preview.stdout
