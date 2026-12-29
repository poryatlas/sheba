"""Pi Daily Guardrails launch and check regressions using a synthetic Pi distribution."""

from __future__ import annotations

import builtins
import hashlib
import io
import json
import os
from contextlib import contextmanager
from pathlib import Path

import pytest

from conftest import HermeticEnv
from sheba import bootstrap, cli, inspection, pi_daily_store, pi_guardrails, shims
from sheba.config import load_config
from sheba.hosts import get_adapter, pi
from sheba.pi_daily import PI_DAILY_FOOTER_RELPATH, PI_FOOTER_NERD_FONT_ENV
from sheba.policy import resolve_effective
from sheba.types import (
    CapabilityState,
    ConflictOrDeniedError,
    ExitCode,
    HostId,
    InvalidInputError,
    MissingBindingError,
    Surface,
    SurfaceContext,
)
from test_pi_daily_guardrails import _fake_pi, _mini_source, _unlock_tree
from test_pi_daily_plan import _daily_global


@pytest.fixture
def guardrails_env(v02_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    _, env = _fake_pi(v02_env)
    v02_env.write_global_config(_daily_global(guardrails=True))
    monkeypatch.setattr(pi, "verify_sealed_guardrails_tree", lambda *_: "verified")
    monkeypatch.setattr(pi, "verify_guardrails_host_target", lambda *_, **__: None)
    monkeypatch.setattr(shims, "_launch_tty", lambda _: True)
    monkeypatch.setattr(cli, "_environment", lambda: env.copy())
    return env


def _launch_plan(v02_env: HermeticEnv, env: dict[str, str], args: list[str]):
    return shims._plan_launch(
        get_adapter(HostId.PI),
        "pi-daily",
        args,
        env,
        str(v02_env.root),
        public_selectors=True,
        shim_dir=None,
        effective_uid_fn=os.geteuid,
    )


@pytest.mark.parametrize(
    ("args", "settings"),
    [
        (["--mode", "rpc", "--continue", "--no-skills"], {}),
        (["--no-skills"], {"packages": ["npm:synthetic"]}),
    ],
    ids=["rpc-continue", "npm-package"],
)
def test_disabling_public_daily_skill_preserves_unrelated_launch_options(
    v02_env: HermeticEnv, args: list[str], settings: dict
) -> None:
    _, env = _fake_pi(v02_env)
    v02_env.write_global_config(_daily_global(skills=["sheba-repo-navigation"]))
    (v02_env.pi_agent_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")

    plan = _launch_plan(v02_env, env, args)
    assert "--no-skills" in plan.argv
    assert "--skill" not in plan.argv

    skill = v02_env.root / "private-skill"
    skill.mkdir()
    v02_env.write_host_toml(
        f"[skills.private]\npath = {json.dumps(str(skill))}\n"
        'hosts = ["pi"]\nvisibility = "granted-projects"\n'
    )
    with pytest.raises(ConflictOrDeniedError) as exc:
        _launch_plan(v02_env, env, args)
    assert exc.value.code == "surface_suppression_unverified"

    v02_env.write_host_toml(
        f"[skills.masked]\npath = {json.dumps(str(skill))}\n"
        'hosts = ["pi"]\nvisibility = "public"\nsurfaces = ["headless-json"]\n'
    )
    with pytest.raises(ConflictOrDeniedError) as exc:
        _launch_plan(v02_env, env, args)
    assert exc.value.code == "surface_suppression_unverified"


def test_isolated_disables_automatic_restricted_resources_but_checks_system_prompts(
    v02_env: HermeticEnv,
) -> None:
    _, env = _fake_pi(v02_env)
    v02_env.write_global_config(_daily_global(loading="isolated", tools_add=[]))
    restricted = v02_env.root / "private.md"
    restricted.write_text("Synthetic private text.\n", encoding="utf-8")
    v02_env.write_host_toml(
        f"[rules.private]\npath = {json.dumps(str(restricted))}\n"
        'hosts = ["pi"]\nvisibility = "granted-projects"\n'
    )
    agent = v02_env.pi_agent_dir
    for key in ("skills", "prompts"):
        directory = agent / key
        directory.mkdir(exist_ok=True)
        (directory / "alias.md").hardlink_to(restricted)
    (v02_env.root / "AGENTS.md").symlink_to(restricted)
    (agent / "settings.json").write_text(
        json.dumps({"skills": [str(restricted)], "prompts": [str(restricted)]}),
        encoding="utf-8",
    )

    plan = _launch_plan(v02_env, env, [])
    assert {"--no-skills", "--no-prompt-templates", "--no-context-files"} <= set(plan.argv)
    for option in ("--skill", "--prompt-template", "--system-prompt", "--append-system-prompt"):
        with pytest.raises(ConflictOrDeniedError) as exc:
            _launch_plan(v02_env, env, [option, str(restricted)])
        assert exc.value.code == "resource_discovery_override"

    for name in ("SYSTEM.md", "APPEND_SYSTEM.md"):
        path = agent / name
        path.hardlink_to(restricted)
        with pytest.raises(ConflictOrDeniedError) as exc:
            _launch_plan(v02_env, env, [])
        assert exc.value.code == "surface_suppression_unverified"
        path.unlink()


def test_caller_skill_prunes_protected_entries_and_rejects_credential_alias(
    v02_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, env = _fake_pi(v02_env)
    v02_env.write_global_config(_daily_global())
    discovery = v02_env.root / "caller-skills"
    (discovery / "keychains").mkdir(parents=True)
    credential = v02_env.pi_agent_dir / "auth.json"
    credential.write_text("{}", encoding="utf-8")
    (discovery / "auth.json").hardlink_to(credential)
    real_open = os.open

    def checked_open(path, *args, **kwargs):
        assert {"keychains", "auth.json"}.isdisjoint(Path(os.fsdecode(path)).parts)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", checked_open)
    args = ["--skill", str(discovery)]
    assert "--skill" in _launch_plan(v02_env, env, args).argv

    (discovery / "readme.md").hardlink_to(credential)
    with pytest.raises(ConflictOrDeniedError) as exc:
        _launch_plan(v02_env, env, args)
    assert exc.value.code == "protected_discovery_path"


def test_automatic_skill_discovery_stops_at_verified_skill_entry(
    v02_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, env = _fake_pi(v02_env)
    v02_env.write_global_config(_daily_global())
    skill = v02_env.home / ".agents" / "skills" / "example"
    skill.joinpath(*(f"nested-{level}" for level in range(9))).mkdir(parents=True)
    entry = skill / "SKILL.md"
    content = "---\nname: example\ndescription: Synthetic skill.\n---\n"
    entry.write_text(content, encoding="utf-8")
    _launch_plan(v02_env, env, [])
    _launch_plan(v02_env, env, ["--no-skills"])

    with pytest.raises(ConflictOrDeniedError, match="scan limit"):
        _launch_plan(v02_env, env, ["--skill", str(skill)])

    settings = v02_env.pi_agent_dir / "settings.json"
    settings.write_text(json.dumps({"skills": [str(skill)]}), encoding="utf-8")
    with pytest.raises(ConflictOrDeniedError, match="metadata scan limit"):
        _launch_plan(v02_env, env, [])
    settings.unlink()

    with monkeypatch.context() as probe:
        probe.setattr(pi, "read_pi_package_version", lambda *_, **__: "1.9.0")
        for args in ([], ["--no-skills"]):
            with pytest.raises(ConflictOrDeniedError, match="metadata scan limit"):
                _launch_plan(v02_env, env, args)

    entry.unlink()
    with pytest.raises(ConflictOrDeniedError, match="metadata scan limit"):
        _launch_plan(v02_env, env, [])

    entry.write_text(content, encoding="utf-8")
    for directory, name in ((skill.parent, ".gitignore"), (skill, ".fdignore")):
        ignore = directory / name
        ignore.touch()
        with pytest.raises(ConflictOrDeniedError, match="metadata scan limit"):
            _launch_plan(v02_env, env, [])
        ignore.unlink()

    credential = v02_env.pi_agent_dir / "auth.json"
    credential.write_text("{}", encoding="utf-8")
    hardlink = skill / "readme.md"
    hardlink.hardlink_to(credential)
    for args in ([], ["--no-skills"]):
        with pytest.raises(ConflictOrDeniedError) as exc:
            _launch_plan(v02_env, env, args)
        assert exc.value.code == "protected_discovery_path"
    hardlink.unlink()

    (skill / "nested-0").rename(v02_env.root / "outside-automatic-discovery")
    entry.unlink()
    entry.symlink_to(credential)
    for args in ([], ["--no-skills"]):
        with pytest.raises(ConflictOrDeniedError) as exc:
            _launch_plan(v02_env, env, args)
        assert exc.value.code == "protected_discovery_path"


def test_pi_lite_disabled_skills_keep_verified_automatic_skill_boundary(
    v02_env: HermeticEnv,
) -> None:
    _, env = _fake_pi(v02_env)
    instance = v02_env.root / "dedicated-pi"
    instance.mkdir()
    v02_env.write_host_toml(f"""
[hosts.pi.instances.dedicated]
root_dir = {json.dumps(str(instance))}
visibility = "public"
""")
    skill = v02_env.home / ".agents" / "skills" / "example"
    skill.joinpath(*(f"nested-{level}" for level in range(9))).mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        "---\nname: example\ndescription: Synthetic skill.\n---\n", encoding="utf-8"
    )
    plan = shims._plan_launch(
        get_adapter(HostId.PI),
        "pi-lite",
        ["--no-approve", "--no-extensions", "--no-skills", "--no-mcp"],
        env,
        str(v02_env.root),
        shim_dir=None,
        effective_uid_fn=os.geteuid,
        preset_instance="dedicated",
    )
    assert "--no-skills" in plan.argv


def _order_discovery_entries(
    discovery: Path, monkeypatch: pytest.MonkeyPatch, *, alias_first: bool
) -> None:
    discovery_info = discovery.stat()
    real_scandir = os.scandir

    @contextmanager
    def ordered_scandir(path):
        with real_scandir(path) as entries:
            if isinstance(path, int) and os.path.samestat(os.fstat(path), discovery_info):
                yield iter(sorted(entries, key=lambda entry: entry.name, reverse=not alias_first))
            else:
                yield entries

    monkeypatch.setattr(os, "scandir", ordered_scandir)


@pytest.mark.parametrize("args", [[], ["--no-skills"]], ids=["enabled", "disabled"])
@pytest.mark.parametrize("alias_first", [False, True], ids=["directory-first", "alias-first"])
@pytest.mark.parametrize("alias_to_parent", [False, True], ids=["skill", "parent"])
def test_automatic_skill_pruning_does_not_replace_full_alias_scan(
    v02_env: HermeticEnv,
    monkeypatch: pytest.MonkeyPatch,
    alias_first: bool,
    alias_to_parent: bool,
    args: list[str],
) -> None:
    _, env = _fake_pi(v02_env)
    v02_env.write_global_config(_daily_global())
    discovery = v02_env.home / ".agents" / "skills"
    target = discovery / "example"
    skill = target / "nested-skill" if alias_to_parent else target
    skill.joinpath(*(f"nested-{level}" for level in range(9))).mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        "---\nname: example\ndescription: Synthetic skill.\n---\n", encoding="utf-8"
    )
    (discovery / "alias").symlink_to(target, target_is_directory=True)
    _order_discovery_entries(discovery, monkeypatch, alias_first=alias_first)
    with pytest.raises(ConflictOrDeniedError, match="metadata scan limit") as exc:
        _launch_plan(v02_env, env, args)
    assert exc.value.code == "surface_suppression_unverified"


@pytest.mark.parametrize("alias_first", [False, True], ids=["directory-first", "alias-first"])
def test_automatic_skill_and_alias_share_discovery_entry_limit(
    v02_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch, alias_first: bool
) -> None:
    _, env = _fake_pi(v02_env)
    v02_env.write_global_config(_daily_global())
    discovery = v02_env.home / ".agents" / "skills"
    skill = discovery / "example"
    attachments = skill / "attachments"
    attachments.mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        "---\nname: example\ndescription: Synthetic skill.\n---\n", encoding="utf-8"
    )
    (discovery / "alias").symlink_to(skill, target_is_directory=True)
    (attachments / "one.txt").touch()
    _order_discovery_entries(discovery, monkeypatch, alias_first=alias_first)
    monkeypatch.setattr(pi, "_DISCOVERY_SCAN_MAX_ENTRIES", 5)

    _launch_plan(v02_env, env, [])

    (attachments / "two.txt").touch()
    with pytest.raises(ConflictOrDeniedError, match="metadata scan limit") as exc:
        _launch_plan(v02_env, env, [])
    assert exc.value.code == "surface_suppression_unverified"


def _check(v02_env: HermeticEnv, capsys: pytest.CaptureFixture[str], *extra: str) -> dict:
    assert (
        cli.main(
            [
                "check",
                "--host",
                "pi",
                "--profile",
                "daily",
                "--surface",
                "terminal-tui",
                "--cwd",
                str(v02_env.root),
                "--json",
                *extra,
            ]
        )
        == 0
    )
    return json.loads(capsys.readouterr().out)


@pytest.mark.parametrize(
    ("project_tools", "args", "codemode", "delta"),
    [
        (["read"], ["--tools", "+codemode"], True, ()),
        (["+codemode"], ["--tools", "+grep"], True, ()),
        (["+codemode"], ["--tools=-codemode"], False, ()),
        (["+codemode"], ["--exclude-tools", "codemode"], False, ("+grep", "+find", "+ls")),
        (["-codemode"], [], False, ("+grep", "+find", "+ls")),
    ],
)
def test_guardrails_tool_choice_matches_trust_and_replay(
    v02_env: HermeticEnv,
    guardrails_env: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    project_tools: list[str],
    args: list[str],
    codemode: bool,
    delta: tuple[str, ...],
) -> None:
    (v02_env.pi_agent_dir / "settings.json").write_text(
        '{"defaultProjectTrust":"never"}', encoding="utf-8"
    )
    settings = v02_env.root / ".pi" / "settings.json"
    settings.parent.mkdir()
    settings.write_text(json.dumps({"defaultTools": project_tools}), encoding="utf-8")

    def evidence(*, footer_enabled, codemode_enabled, **_):
        assert footer_enabled is False
        assert codemode_enabled is codemode
        return CapabilityState.PASSED

    monkeypatch.setattr(pi, "guardrails_evidence_state", evidence)
    plan = _launch_plan(v02_env, guardrails_env, args)
    daily = plan.native.pi_daily
    assert daily is not None
    assert daily.guardrails_state is not None
    assert daily.guardrails_state.qualification is CapabilityState.PASSED
    assert dict(daily.observations)["trust"] == "unresolved"
    assert daily.tool_delta == delta
    assert daily.replay_codemode_builtin is codemode
    assert ("builtin:codemode" in plan.argv) is codemode
    assert plan.argv.count("--no-extensions") == 1


def test_missing_guardrails_cache_preserves_prospective_codemode_selection(
    v02_env: HermeticEnv,
    guardrails_env: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (v02_env.pi_agent_dir / "settings.json").write_text(
        '{"defaultProjectTrust":"never","defaultTools":["read"]}', encoding="utf-8"
    )
    project_settings = v02_env.root / ".pi" / "settings.json"
    project_settings.parent.mkdir()
    project_settings.write_text('{"defaultTools":["codemode"]}', encoding="utf-8")
    monkeypatch.setattr(pi, "verify_sealed_guardrails_tree", lambda *_: "missing")
    cwd = str(v02_env.root)
    loaded = load_config(cwd, guardrails_env)
    context = SurfaceContext(HostId.PI, Surface.TERMINAL_TUI, "standalone", False, True, True)
    resolution = resolve_effective(
        loaded,
        effective_cwd=cwd,
        env=guardrails_env,
        host=HostId.PI,
        cli_profile="pi-daily",
        surface_context=context,
    )
    parsed = get_adapter(HostId.PI).parse_args([], cwd)
    plan = pi._plan_pi_assistant(
        parsed,
        resolution,
        loaded,
        str(v02_env.pi_agent_dir),
        str(v02_env.home),
        guardrails_env,
        denied_roots=(),
        for_readiness=True,
        public_only=False,
    )
    assert plan.guardrails_error is not None
    assert plan.guardrails_error.detail == "source_missing"
    assert plan.guardrails_codemode_enabled is True


def test_previous_guardrails_cache_requires_reimport_for_terminal_launch(
    v02_env: HermeticEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, env = _fake_pi(v02_env)
    v02_env.write_global_config(_daily_global(guardrails=True))
    monkeypatch.setattr(shims, "_launch_tty", lambda _: True)

    legacy = pi_guardrails.guardrails_sealed_root(
        v02_env.sheba_state_dir, pi_guardrails.PI_GUARDRAILS_SOURCE_TREE_SHA256
    )
    legacy.mkdir(parents=True, mode=0o700)
    for directory in (*legacy.parents[:3], v02_env.sheba_state_dir):
        directory.chmod(0o700)
    previous_entry = legacy / "legacy-marker"
    previous_entry.write_bytes(b"original cache fixture")
    before = legacy.stat()

    with pytest.raises(pi_guardrails.GuardrailsError) as exc:
        _launch_plan(v02_env, env, [])
    assert exc.value.detail == "source_missing"
    assert exc.value.exit_code == ExitCode.CONFLICT_OR_DENIED
    assert "--profile daily --with-guardrails --guardrails-source <DIR>" in exc.value.hint
    assert "original Guardrails 0.24.2 source" in exc.value.hint

    rpc = _launch_plan(v02_env, env, ["--mode", "rpc"])
    assert not any(str(legacy) in arg for arg in rpc.argv)
    assert not pi_guardrails.guardrails_sealed_root(v02_env.sheba_state_dir).exists()
    assert legacy.stat() == before
    assert previous_entry.read_bytes() == b"original cache fixture"


def test_guardrails_rechecks_current_tree_inside_lock_through_handoff(
    v02_env: HermeticEnv,
    guardrails_env: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lock_held = False
    checks = []
    acquire = shims.acquire_state_lock

    @contextmanager
    def track_lock(state_dir):
        nonlocal lock_held
        with acquire(state_dir) as lock:
            lock_held = True
            try:
                yield lock
            finally:
                lock_held = False

    def verify_tree(state_dir):
        assert state_dir == v02_env.sheba_state_dir
        checks.append(lock_held)
        return "missing" if len(checks) == 3 else "verified"

    def unexpected_exec(*args, **kwargs):
        pytest.fail("handoff executed Pi after the sealed Guardrails tree disappeared")

    monkeypatch.setattr(shims, "acquire_state_lock", track_lock)
    monkeypatch.setattr(pi, "verify_sealed_guardrails_tree", verify_tree)
    monkeypatch.setattr(pi, "guardrails_evidence_state", lambda **_: CapabilityState.PASSED)
    monkeypatch.setattr(shims, "_exec_host", unexpected_exec)
    with pytest.raises(ConflictOrDeniedError) as exc:
        shims.launch_host(HostId.PI, "pi-daily", [], guardrails_env, v02_env.root)

    assert exc.value.code == "launch_inputs_changed"
    assert checks == [False, True, True]
    assert not lock_held


def test_missing_guardrails_cache_checks_project_scoped_endpoint_lock(
    v02_env: HermeticEnv,
    guardrails_env: dict[str, str],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (v02_env.pi_agent_dir / "settings.json").write_text(
        '{"defaultProjectTrust":"never"}', encoding="utf-8"
    )
    settings = v02_env.root / ".pi" / "settings.json"
    settings.parent.mkdir()
    settings.write_text('{"enabledModels":["locked/locked-model"]}', encoding="utf-8")
    origin = "https://example.invalid"
    config = ["schema_version = 1\n"]
    native = {}
    for provider in ("ordinary", "locked"):
        config.append(
            f"[providers.{provider}]\n"
            'protocol = "openai-compatible"\n'
            'auth_kind = "none"\n'
            f'base_url = "{origin}/v1"\n'
            'visibility = "public"\n'
        )
        if provider == "locked":
            config.append(f'allowed_origins = ["{origin}"]\n')
        config.append(
            f"[models.{provider}-model]\n"
            f'provider = "{provider}"\n'
            f'remote_id = "{provider}-model"\n'
            'visibility = "public"\n'
        )
        native[provider] = {
            "baseUrl": f"{origin}/v1",
            "api": "openai-completions",
            "models": [{"id": f"{provider}-model"}],
        }
    host_toml = v02_env.write_host_toml("".join(config))
    original_toml = host_toml.read_bytes()
    (v02_env.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": native}), encoding="utf-8"
    )

    manifest, source, files = _mini_source(v02_env.root)
    defaults_digest = hashlib.sha256(files[pi_guardrails.PI_GUARDRAILS_DEFAULTS_RELPATH])
    monkeypatch.setattr(pi_guardrails, "PI_GUARDRAILS_DEFAULTS_SHA256", defaults_digest.hexdigest())
    monkeypatch.setattr(pi_guardrails, "load_guardrails_manifest", lambda: manifest)
    monkeypatch.setattr(pi_guardrails, "load_guardrails_source_manifest", lambda: manifest)
    monkeypatch.setattr(bootstrap, "verify_guardrails_host_target", lambda *_, **__: manifest)
    monkeypatch.setattr(bootstrap, "guardrails_evidence_state", lambda **_: CapabilityState.PASSED)
    monkeypatch.setattr(pi, "verify_sealed_guardrails_tree", lambda *_: "missing")
    argv = [
        "bootstrap",
        "pi",
        "--profile",
        "daily",
        "--instance",
        "native",
        "--model",
        "ordinary-model",
        "--with-guardrails",
        "--guardrails-source",
        str(source),
        "--cwd",
        str(v02_env.root),
        "--json",
    ]
    for mode in ("--dry-run", "--yes", "--yes"):
        code = cli.main([*argv, mode])
        report = json.loads(capsys.readouterr().out)
        assert report["blockers"] == ["endpoint_lock_violation"]
        assert code == ExitCode.INVALID_INPUT_OR_SECURITY
        assert not report["changes"]
    assert host_toml.read_bytes() == original_toml
    assert not pi_guardrails.guardrails_store_parent(v02_env.sheba_state_dir).exists()

    check = _check(v02_env, capsys, "--model", "ordinary-model")
    assert "endpoint_lock_violation" in check["blockers"]
    assert "pi_guardrails_unverified" not in check["blockers"]
    assert check["readiness"]["launch"]["pi"]["guardrails"]["detail"] == "endpoint_lock_violation"
    with pytest.raises(InvalidInputError) as exc:
        _launch_plan(v02_env, guardrails_env, ["--model", "ordinary-model"])
    assert (exc.value.code, exc.value.exit_code) == (
        "endpoint_lock_violation",
        ExitCode.INVALID_INPUT_OR_SECURITY,
    )


def test_guardrails_replays_explicit_codemode_once_before_guardrails_and_footer(
    v02_env: HermeticEnv, guardrails_env: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    v02_env.write_global_config(_daily_global(guardrails=True, footer=True))

    def evidence(*, footer_enabled, codemode_enabled, **_):
        assert footer_enabled and codemode_enabled
        return CapabilityState.PASSED

    monkeypatch.setattr(pi, "guardrails_evidence_state", evidence)
    args = [
        "--extension=builtin:codemode",
        "-e",
        "builtin:codemode",
        "--exclude-tools",
        "codemode",
    ]
    tail = ["--", "--extension", "literal-prompt"]
    plan = _launch_plan(v02_env, guardrails_env, [*args, *tail])
    daily = plan.native.pi_daily
    assert daily is not None
    assert plan.argv[-len(tail) :] == tuple(tail)
    assert plan.argv.count("builtin:codemode") == 1
    assert not any(arg.partition("=")[0] == "--extension" for arg in plan.argv[: -len(tail)])
    assert [plan.argv[i + 1] for i, arg in enumerate(plan.argv) if arg == "-e"] == [
        "builtin:codemode",
        *daily.guardrails,
        str(pi_daily_store.planned_asset_path(v02_env.sheba_state_dir, PI_DAILY_FOOTER_RELPATH)),
    ]
    assert plan.argv.index("--no-extensions") < plan.argv.index("-e")
    assert plan.argv[plan.argv.index("--exclude-tools") + 1] == "codemode"
    assert "+codemode" not in daily.tool_delta

    other_extension = v02_env.root / "other.ts"
    other_extension.write_text("export default () => {}\n", encoding="utf-8")
    with pytest.raises(ConflictOrDeniedError) as exc:
        _launch_plan(v02_env, guardrails_env, [*args, "--extension", str(other_extension)])
    assert exc.value.code == "pi_guardrails_unverified"
    assert exc.value.detail == "extension_conflict"


@pytest.mark.parametrize("caller_has_binding", [False, True])
@pytest.mark.parametrize(
    "env_var", ["JITI_FS_CACHE", "JITI_NATIVE_MODULES", "BUN_RUNTIME_TRANSPILER_CACHE_PATH"]
)
def test_check_rejects_forced_loader_environment_as_provider_credential(
    v02_env: HermeticEnv,
    guardrails_env: dict[str, str],
    capsys: pytest.CaptureFixture[str],
    caller_has_binding: bool,
    env_var: str,
) -> None:
    v02_env.write_host_toml(
        "schema_version = 1\n"
        "[providers.test]\n"
        'protocol = "openai-compatible"\n'
        'auth_kind = "api-key"\n'
        f'env_var = "{env_var}"\n'
        'base_url = "https://example.invalid/v1"\n'
        'visibility = "public"\n'
        "[models.m]\n"
        'provider = "test"\n'
        'remote_id = "m"\n'
        'visibility = "public"\n'
    )
    if caller_has_binding:
        guardrails_env[env_var] = "synthetic-binding"
    plan = _launch_plan(v02_env, guardrails_env, ["--model", "m"])
    assert plan.final_env[env_var] == pi_guardrails.GUARDRAILS_FORCED_LOADER_ENV[env_var]
    with pytest.raises(MissingBindingError, match="missing after sanitization"):
        shims._verify_launch_environment(plan)

    report = _check(v02_env, capsys, "--model", "m")
    assert report["readiness"]["launch"]["pi"]["guardrails"]["planned"] is True
    assert {"name": env_var, "present": False} in report["readiness"]["env_vars"]
    assert f"missing_env_var:{env_var}" in report["blockers"]


@pytest.mark.parametrize(
    ("field", "env_var", "selection"),
    [
        ("apiKey", "JITI_NATIVE_MODULES", "explicit"),
        ("headers", "BUN_RUNTIME_TRANSPILER_CACHE_PATH", "explicit"),
        ("modelHeaders", "JITI_FS_CACHE", "explicit"),
        ("apiKey", "JITI_NATIVE_MODULES", "saved"),
        ("compositeKey", "JITI_NATIVE_MODULES", "saved"),
        ("modelOverrides", "JITI_NATIVE_MODULES", "scoped"),
    ],
)
def test_guardrails_rejects_forced_values_in_selected_native_credentials(
    v02_env: HermeticEnv,
    guardrails_env: dict[str, str],
    capsys: pytest.CaptureFixture[str],
    field: str,
    env_var: str,
    selection: str,
) -> None:
    v02_env.write_host_toml(
        "schema_version = 1\n"
        "[providers.test]\n"
        'protocol = "openai-compatible"\n'
        'auth_kind = "api-key"\n'
        'env_var = "TEST_API_KEY"\n'
        'base_url = "https://example.invalid/v1"\n'
        'visibility = "public"\n'
        "[models.m]\n"
        'provider = "test"\n'
        'remote_id = "m"\n'
        'visibility = "public"\n'
        "[models.other]\n"
        'provider = "test"\n'
        'remote_id = "other"\n'
        'visibility = "public"\n'
    )
    guardrails_env["TEST_API_KEY"] = "synthetic-provider-key"
    if selection != "saved":
        guardrails_env[env_var] = "synthetic-native-binding"
    model = {"id": "m"}
    route = {
        "baseUrl": "https://example.invalid/v1",
        "api": "openai-completions",
        "apiKey": "$TEST_API_KEY",
        "models": [model, {"id": "other"}],
    }
    if field == "apiKey":
        route["apiKey"] = f"${env_var}"
    elif field == "compositeKey":
        v02_env.write_global_config(_daily_global(guardrails=True, footer=True))
        route["apiKey"] = "${SHEBA_PI_FOOTER_NERD_FONT}${JITI_NATIVE_MODULES}"
    elif field == "headers":
        route["headers"] = {"X-Api-Key": f"${{{env_var}}}"}
    elif field == "modelOverrides":
        route["modelOverrides"] = {"m": {"headers": {"X-Api-Key": f"${env_var}"}}}
    else:
        model["headers"] = {"X-Api-Key": f"${env_var}"}
    (v02_env.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": {"test": route}}), encoding="utf-8"
    )
    args = ["--model", "m"]
    if selection == "saved":
        (v02_env.pi_agent_dir / "settings.json").write_text(
            '{"defaultProvider":"test","defaultModel":"m"}', encoding="utf-8"
        )
        args = []
    elif selection == "scoped":
        (v02_env.pi_agent_dir / "settings.json").write_text(
            '{"enabledModels":["test/m"]}', encoding="utf-8"
        )
        args = ["--model", "other"]

    report = _check(v02_env, capsys, *args)
    if selection != "saved":
        assert {"name": "TEST_API_KEY", "present": True} in report["readiness"]["env_vars"]
    assert {"name": env_var, "present": False} in report["readiness"]["env_vars"]
    assert f"missing_env_var:{env_var}" in report["blockers"]
    with pytest.raises(MissingBindingError) as exc:
        plan = _launch_plan(v02_env, guardrails_env, args)
        shims._verify_launch_environment(plan)
    assert exc.value.code == "missing_env_var"

    if field == "modelHeaders":
        unaffected = _launch_plan(v02_env, guardrails_env, ["--model", "other"])
        shims._verify_launch_environment(unaffected)

        # A guaranteed scoped model also displaces the saved default.
        (v02_env.pi_agent_dir / "settings.json").write_text(
            '{"enabledModels":["test/other"],"defaultProvider":"test","defaultModel":"m"}',
            encoding="utf-8",
        )
        shims._verify_launch_environment(_launch_plan(v02_env, guardrails_env, []))
        assert f"missing_env_var:{env_var}" not in _check(v02_env, capsys)["blockers"]

    v02_env.write_global_config(_daily_global())
    guardrails_env[env_var] = "synthetic-native-binding"
    plan = _launch_plan(v02_env, guardrails_env, args)
    assert plan.final_env[env_var] == "synthetic-native-binding"
    shims._verify_launch_environment(plan)


@pytest.mark.parametrize("guardrails", [False, True], ids=["footer", "with-guardrails"])
@pytest.mark.parametrize("field", ["apiKey", "headers", "modelHeaders"])
def test_footer_env_conflicts_with_selected_native_credentials(
    v02_env: HermeticEnv,
    guardrails_env: dict[str, str],
    capsys: pytest.CaptureFixture[str],
    guardrails: bool,
    field: str,
) -> None:
    v02_env.write_global_config(_daily_global(guardrails=guardrails, footer=True))
    v02_env.write_host_toml("""
[providers.test]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "TEST_API_KEY"
base_url = "https://example.invalid/v1"
visibility = "public"

[models.m]
provider = "test"
remote_id = "m"
visibility = "public"

[models.other]
provider = "test"
remote_id = "other"
visibility = "public"
""")
    guardrails_env["TEST_API_KEY"] = "synthetic-provider-key"
    guardrails_env[PI_FOOTER_NERD_FONT_ENV] = "synthetic-native-binding"
    model = {"id": "m"}
    route = {
        "baseUrl": "https://example.invalid/v1",
        "api": "openai-completions",
        "apiKey": "$TEST_API_KEY",
        "models": [model, {"id": "other"}],
    }
    ref = f"${{{PI_FOOTER_NERD_FONT_ENV}}}"
    if field == "apiKey":
        route["apiKey"] = ref
    elif field == "headers":
        route["headers"] = {"X-Api-Key": ref}
    else:
        model["headers"] = {"X-Api-Key": ref}
    (v02_env.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": {"test": route}}), encoding="utf-8"
    )
    args = ["--model", "m"]
    if field == "apiKey":
        (v02_env.pi_agent_dir / "settings.json").write_text(
            '{"defaultProvider":"test","defaultModel":"m"}', encoding="utf-8"
        )
        args = []

    blocker = f"missing_env_var:{PI_FOOTER_NERD_FONT_ENV}"
    report = _check(v02_env, capsys, *args)
    assert {"name": PI_FOOTER_NERD_FONT_ENV, "present": False} in report["readiness"]["env_vars"]
    assert blocker in report["blockers"]
    with pytest.raises(MissingBindingError) as exc:
        shims._verify_launch_environment(_launch_plan(v02_env, guardrails_env, args))
    assert exc.value.code == "missing_env_var"

    if field == "modelHeaders":
        assert blocker not in _check(v02_env, capsys, "--model", "other")["blockers"]
        plan = _launch_plan(v02_env, guardrails_env, ["--model", "other"])
        assert plan.final_env[PI_FOOTER_NERD_FONT_ENV] == "0"
        shims._verify_launch_environment(plan)

    v02_env.write_global_config(_daily_global(guardrails=guardrails))
    plan = _launch_plan(v02_env, guardrails_env, args)
    assert PI_FOOTER_NERD_FONT_ENV not in plan.final_env
    shims._verify_launch_environment(plan)


@pytest.mark.parametrize(
    "restore_args",
    [("--continue",), ("--resume",), ("--session", "synthetic-session.jsonl")],
    ids=["continue", "resume", "session"],
)
@pytest.mark.parametrize("field", ["modelHeaders", "modelOverrides", "providerHeaders"])
def test_footer_env_conflicts_with_restorable_native_credentials(
    v02_env: HermeticEnv,
    guardrails_env: dict[str, str],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    restore_args: tuple[str, ...],
    field: str,
) -> None:
    v02_env.write_global_config(_daily_global(footer=True))
    origin = "https://example.invalid/v1"
    provider_config = f"""
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "TEST_API_KEY"
base_url = "{origin}"
visibility = "public"
"""
    resumed_provider = "second" if field == "providerHeaders" else "test"
    v02_env.write_host_toml(f"""
[providers.test]
{provider_config}
[providers.second]
{provider_config}
[models.first]
provider = "test"
remote_id = "first"
visibility = "public"
[models.resumed]
provider = "{resumed_provider}"
remote_id = "resumed"
visibility = "public"
""")
    guardrails_env["TEST_API_KEY"] = "synthetic-provider-key"
    guardrails_env[PI_FOOTER_NERD_FONT_ENV] = "synthetic-native-binding"
    native_provider = {"baseUrl": origin, "api": "openai-completions", "apiKey": "$TEST_API_KEY"}
    providers = {
        "test": native_provider | {"models": [{"id": "first"}]},
        "second": native_provider | {"models": []},
    }
    resumed = {"id": "resumed"}
    route = providers[resumed_provider]
    route["models"].append(resumed)
    headers = {"X-Api-Key": f"${PI_FOOTER_NERD_FONT_ENV}"}
    if field == "providerHeaders":
        route["headers"] = headers
    elif field == "modelOverrides":
        route["modelOverrides"] = {"resumed": {"headers": headers}}
    else:
        resumed["headers"] = headers
    (v02_env.pi_agent_dir / "models.json").write_text(
        json.dumps({"providers": providers}), encoding="utf-8"
    )
    (v02_env.pi_agent_dir / "settings.json").write_text(
        '{"defaultProvider":"test","defaultModel":"first"}', encoding="utf-8"
    )
    session = v02_env.pi_agent_dir / "sessions" / "synthetic-session.jsonl"
    session.parent.mkdir(exist_ok=True)
    session.write_text('{"type":"model_change","modelId":"resumed"}\n', encoding="utf-8")

    def no_session_open(original):
        def checked_open(path, *args, **kwargs):
            if not isinstance(path, int):
                assert Path(os.fsdecode(path)).name != session.name
            return original(path, *args, **kwargs)

        return checked_open

    for module in (builtins, io, os):
        monkeypatch.setattr(module, "open", no_session_open(module.open))
    # The public check command previews a surface; inject the parsed restore args for this case.
    monkeypatch.setitem(inspection._PREVIEW_ARGS, (HostId.PI, Surface.TERMINAL_TUI), restore_args)

    with pytest.raises(MissingBindingError) as exc:
        _launch_plan(v02_env, guardrails_env, list(restore_args))
    assert exc.value.code == "missing_env_var"
    blocker = f"missing_env_var:{PI_FOOTER_NERD_FONT_ENV}"
    report = _check(v02_env, capsys)
    assert blocker in report["blockers"]
    assert {"name": PI_FOOTER_NERD_FONT_ENV, "present": False} in report["readiness"]["env_vars"]

    args = [*restore_args, "--model", "first"]
    plan = _launch_plan(v02_env, guardrails_env, args)
    assert plan.final_env[PI_FOOTER_NERD_FONT_ENV] == "0"
    shims._verify_launch_environment(plan)
    assert blocker not in _check(v02_env, capsys, "--model", "first")["blockers"]

    with pytest.raises(MissingBindingError) as exc:
        _launch_plan(v02_env, guardrails_env, [*restore_args, "--model", "resumed"])
    assert exc.value.code == "missing_env_var"
    assert blocker in _check(v02_env, capsys, "--model", "resumed")["blockers"]

    monkeypatch.setitem(inspection._PREVIEW_ARGS, (HostId.PI, Surface.TERMINAL_TUI), ())
    shims._verify_launch_environment(_launch_plan(v02_env, guardrails_env, []))
    assert blocker not in _check(v02_env, capsys)["blockers"]


def test_check_reports_native_readiness_failure_with_guardrails(
    v02_env: HermeticEnv,
    guardrails_env: dict[str, str],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def invalid_external_auth(*args):
        raise ValueError("unverifiable fixture")

    monkeypatch.setattr(pi, "_possible_external_pi_auth", invalid_external_auth)
    report = _check(v02_env, capsys)
    assert "native_config_unverified" in report["blockers"]


@pytest.mark.parametrize("shadow", [False, True], ids=["sealed-tree", "parent-node-modules"])
def test_guardrails_invalid_cache_hint_preserves_repair_command(
    v02_env: HermeticEnv,
    guardrails_env: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    shadow: bool,
) -> None:
    def reject_cache(*args):
        raise pi_guardrails.GuardrailsError("Synthetic cache failure", detail="tree_invalid")

    monkeypatch.setattr(
        pi,
        "check_guardrails_shadow_node_modules" if shadow else "verify_sealed_guardrails_tree",
        reject_cache,
    )
    with pytest.raises(pi_guardrails.GuardrailsError) as exc:
        _launch_plan(v02_env, guardrails_env, [])
    assert exc.value.detail == "tree_invalid"
    hint = exc.value.hint
    assert hint is not None
    assert "store location, parent node_modules directories, and sealed contents" in hint
    assert "sheba bootstrap pi --profile daily --with-guardrails --guardrails-source <DIR>" in hint
    assert "remove" not in hint.lower()


def test_check_blocks_guardrails_when_the_daily_asset_batch_is_invalid(
    v02_env: HermeticEnv,
    guardrails_env: dict[str, str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    v02_env.write_global_config(_daily_global(guardrails=True, footer=True))
    state_dir = v02_env.sheba_state_dir
    pi_daily_store.publish_public_assets_locked(state_dir, [PI_DAILY_FOOTER_RELPATH])
    footer = pi_daily_store.planned_asset_path(state_dir, PI_DAILY_FOOTER_RELPATH)
    try:
        footer.chmod(0o600)
        footer.write_text("corrupt fixture\n", encoding="utf-8")
        footer.chmod(0o400)
        report = _check(v02_env, capsys)
    finally:
        _unlock_tree(state_dir / "pi-daily")

    launch = report["readiness"]["launch"]
    assert "pi_daily_asset_invalid" in report["blockers"]
    assert launch["pi"]["guardrails"]["qualification"] == "passed"
    assert launch["pi"]["guardrails"]["planned"] is False
    assert launch["pi"]["guardrails"]["detail"] == "pi_daily_asset_invalid"
    assert {
        "scope": "pi.guardrails",
        "action": "blocked",
        "reason": "pi_daily_asset_invalid",
    } in launch["components"]
