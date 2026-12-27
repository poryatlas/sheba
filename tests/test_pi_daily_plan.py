"""L0/L1 tests for Pi Daily Commit 1: config, intent, tool deltas, append, and locks."""

from __future__ import annotations

import json
import os

import pytest

from sheba import shims
from sheba.config import load_config
from sheba.hosts import get_adapter, pi
from sheba.pi_daily import (
    PiDailyIntent,
    PiDailyPlan,
    compose_pi_argv,
    merge_tool_deltas,
)
from sheba.policy import resolve_effective
from sheba.safeio import resolve_state_dir
from sheba.surfaces import classify_surface
from sheba.types import (
    ConflictOrDeniedError,
    HostId,
    HostInstance,
    InvalidInputError,
    PiProfileConfig,
    PiResourceLoading,
    Visibility,
)
from test_shims import _fake_host


def _plan(env, args=(), profile=None):
    return shims._plan_launch(
        get_adapter("pi"),
        profile,
        list(args),
        env.env.copy(),
        str(env.root),
        shim_dir=None,
        effective_uid_fn=os.geteuid,
    )


def _daily_global(
    *,
    loading: str = "additive",
    tools_add: list[str] | None = None,
    engineering_rules: bool = False,
    prompt_templates: list[str] | None = None,
    footer: bool = False,
    footer_nerd_font: bool = False,
    guardrails: bool = False,
    skills: list[str] | None = None,
    extra: str = "",
) -> str:
    tools = json.dumps(
        tools_add if tools_add is not None else ["+grep", "+find", "+ls", "+codemode"]
    )
    prompts = json.dumps(prompt_templates if prompt_templates is not None else [])
    skill_line = f"skills = {json.dumps(skills)}\n" if skills else ""
    return (
        f"{extra}\n"
        "[profiles.pi-daily]\n"
        'host = "pi"\n'
        'shim_name = "pi-daily"\n'
        'arg_precedence = "caller-wins"\n'
        f"{skill_line}"
        "[profiles.pi-daily.pi]\n"
        f'resource_loading = "{loading}"\n'
        f"tools_add = {tools}\n"
        f"engineering_rules = {str(engineering_rules).lower()}\n"
        f"prompt_templates = {prompts}\n"
        f"footer = {str(footer).lower()}\n"
        f"footer_nerd_font = {str(footer_nerd_font).lower()}\n"
        f"guardrails = {str(guardrails).lower()}\n"
    )


# ---------------------------------------------------------------------------
# §2 Types & Config Validation
# ---------------------------------------------------------------------------


def test_pi_types_preserve_guardrails_ordering_and_defaults():
    cfg = PiProfileConfig(True)
    assert cfg.guardrails is True
    assert cfg.resource_loading is PiResourceLoading.ADDITIVE
    assert cfg.tools_add == ()
    assert cfg.engineering_rules is False
    assert cfg.prompt_templates == ()
    assert cfg.footer is False
    assert cfg.footer_nerd_font is False

    inst = HostInstance("work", HostId.PI, "/tmp/work", Visibility.PUBLIC)
    assert inst.resource_loading is None


def test_config_allows_resource_loading_on_any_pi_profile_and_instance(v02_env):
    custom_root = v02_env.root / "pi-isolated-inst"
    custom_root.mkdir()
    v02_env.write_global_config("""
[profiles.pi-clean]
host = "pi"
[profiles.pi-clean.pi]
resource_loading = "isolated"

[profiles.custom-pi]
host = "pi"
[profiles.custom-pi.pi]
resource_loading = "additive"
""")
    v02_env.write_host_toml(f"""
[hosts.pi.instances.strict]
root_dir = {json.dumps(str(custom_root))}
visibility = "public"
resource_loading = "isolated"
""")
    cfg = load_config(v02_env.root, v02_env.env)
    assert cfg is not None
    assert cfg.profiles["pi-clean"].pi.resource_loading is PiResourceLoading.ISOLATED
    assert cfg.profiles["custom-pi"].pi.resource_loading is PiResourceLoading.ADDITIVE
    assert cfg.instances[(HostId.PI, "strict")].resource_loading is PiResourceLoading.ISOLATED


def test_config_parses_pi_daily_fields_canonically(v02_env):
    v02_env.write_global_config(
        _daily_global(
            loading="additive",
            tools_add=["+codemode", "+grep"],
            engineering_rules=True,
            prompt_templates=["sheba-review", "sheba-do"],
            footer=True,
            footer_nerd_font=True,
        )
    )
    cfg = load_config(v02_env.root, v02_env.env)
    assert cfg is not None
    daily = cfg.profiles["pi-daily"].pi
    assert daily is not None
    assert daily.tools_add == ("+grep", "+codemode")
    assert daily.prompt_templates == ("sheba-do", "sheba-review")
    assert daily.engineering_rules is True
    assert daily.footer is True
    assert daily.footer_nerd_font is True
    assert daily.guardrails is False


@pytest.mark.parametrize(
    "toml_body",
    [
        # Daily-only keys rejected on pi-clean and custom profiles.
        '[profiles.pi-clean]\nhost = "pi"\n[profiles.pi-clean.pi]\ntools_add = ["+grep"]\n',
        '[profiles.pi-clean]\nhost = "pi"\n[profiles.pi-clean.pi]\nengineering_rules = true\n',
        (
            '[profiles.pi-clean]\nhost = "pi"\n'
            '[profiles.pi-clean.pi]\nprompt_templates = ["sheba-do"]\n'
        ),
        '[profiles.pi-clean]\nhost = "pi"\n[profiles.pi-clean.pi]\nfooter = true\n',
        '[profiles.pi-clean]\nhost = "pi"\n[profiles.pi-clean.pi]\nfooter_nerd_font = true\n',
        '[profiles.pi-clean]\nhost = "pi"\n[profiles.pi-clean.pi]\nguardrails = false\n',
        '[profiles.other]\nhost = "pi"\n[profiles.other.pi]\ntools_add = []\n',
        # Non-Pi profile cannot set [profiles.<id>.pi].
        (
            '[profiles.codex-one]\nhost = "codex"\n'
            '[profiles.codex-one.pi]\nresource_loading = "isolated"\n'
        ),
        # Invalid resource_loading enum.
        '[profiles.pi-daily]\nhost = "pi"\n[profiles.pi-daily.pi]\nresource_loading = "sandbox"\n',
        # Invalid tools_add values.
        '[profiles.pi-daily]\nhost = "pi"\n[profiles.pi-daily.pi]\ntools_add = ["grep"]\n',
        '[profiles.pi-daily]\nhost = "pi"\n[profiles.pi-daily.pi]\ntools_add = ["-grep"]\n',
        '[profiles.pi-daily]\nhost = "pi"\n[profiles.pi-daily.pi]\ntools_add = ["+grep,+find"]\n',
        (
            '[profiles.pi-daily]\nhost = "pi"\n'
            '[profiles.pi-daily.pi]\ntools_add = ["+grep", "+grep"]\n'
        ),
        '[profiles.pi-daily]\nhost = "pi"\n[profiles.pi-daily.pi]\ntools_add = [" +grep"]\n',
        '[profiles.pi-daily]\nhost = "pi"\n[profiles.pi-daily.pi]\ntools_add = ["+*"]\n',
        '[profiles.pi-daily]\nhost = "pi"\n[profiles.pi-daily.pi]\ntools_add = ["+bash"]\n',
        # Invalid prompt_templates values.
        (
            '[profiles.pi-daily]\nhost = "pi"\n'
            '[profiles.pi-daily.pi]\nprompt_templates = ["sheba-do", "sheba-do"]\n'
        ),
        (
            '[profiles.pi-daily]\nhost = "pi"\n'
            '[profiles.pi-daily.pi]\nprompt_templates = ["prompts/sheba-do.md"]\n'
        ),
        '[profiles.pi-daily]\nhost = "pi"\n[profiles.pi-daily.pi]\nprompt_templates = ["other"]\n',
        # Non-bool flags.
        '[profiles.pi-daily]\nhost = "pi"\n[profiles.pi-daily.pi]\nengineering_rules = "true"\n',
        '[profiles.pi-daily]\nhost = "pi"\n[profiles.pi-daily.pi]\nfooter = 1\n',
        '[profiles.pi-daily]\nhost = "pi"\n[profiles.pi-daily.pi]\nfooter_nerd_font = "yes"\n',
        # Unknown key.
        '[profiles.pi-daily]\nhost = "pi"\n[profiles.pi-daily.pi]\nextra = true\n',
    ],
)
def test_config_rejects_invalid_pi_profile_settings(v02_env, toml_body):
    v02_env.write_global_config(toml_body)
    with pytest.raises(InvalidInputError) as exc:
        load_config(v02_env.root, v02_env.env)
    assert exc.value.exit_code == 2


def test_config_rejects_resource_loading_on_non_pi_instance(v02_env):
    other = v02_env.root / "codex-inst"
    other.mkdir()
    v02_env.write_host_toml(f"""
[hosts.codex.instances.work]
root_dir = {json.dumps(str(other))}
visibility = "public"
resource_loading = "isolated"
""")
    with pytest.raises(InvalidInputError) as exc:
        load_config(v02_env.root, v02_env.env)
    assert exc.value.exit_code == 2


# ---------------------------------------------------------------------------
# §3.1 Argument Parsing & Intent / Policy Authorization
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("args", [["--tools"], ["-t"], ["--exclude-tools"], ["-xt"]])
def test_parse_args_rejects_missing_tool_option_values(tmp_path, args):
    with pytest.raises(InvalidInputError) as exc:
        get_adapter("pi").parse_args(args, str(tmp_path))
    assert exc.value.code == "invalid_arguments"


def test_parse_args_splits_equals_and_preserves_flag_like_values_and_double_dash(tmp_path):
    adapter = get_adapter("pi")
    parsed = adapter.parse_args(
        [
            "--tools=+grep,+find",
            "--append-system-prompt",
            "--tools",
            "--",
            "--no-skills",
            "-t",
            "read",
        ],
        str(tmp_path),
    )
    assert parsed.parsed_groups[0] == ("--tools", "+grep,+find", ("--tools", "+grep,+find"))
    assert parsed.parsed_groups[1] == (
        "--append-system-prompt",
        "--tools",
        ("--append-system-prompt", "--tools"),
    )
    assert parsed.parsed_groups[2] == ("--", None, ("--", "--no-skills", "-t", "read"))


def test_policy_authorizes_before_stripping_daily_skills_on_caller_disable_or_probe(v02_env):
    skill_dir = v02_env.sheba_global_dir / "skills" / "private-daily-skill"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: s\ndescription: d\n---\nbody\n", encoding="utf-8"
    )
    v02_env.write_global_config(
        _daily_global(skills=["private-daily-skill"])
        + '\n[skills.private-daily-skill]\npath = "skills/private-daily-skill"\n'
        'visibility = "granted-projects"\n'
    )
    cfg = load_config(v02_env.root, v02_env.env)
    adapter = get_adapter("pi")
    # Caller -ns cannot bypass unauthorized granted_projects skill.
    parsed_ns = adapter.parse_args(["--no-skills"], str(v02_env.root))
    ctx_tui = classify_surface(HostId.PI, parsed_ns, stdin_tty=True, stdout_tty=True)
    with pytest.raises(ConflictOrDeniedError):
        resolve_effective(
            cfg,
            effective_cwd=str(v02_env.root),
            env=v02_env.env,
            host=HostId.PI,
            cli_profile="pi-daily",
            surface_context=ctx_tui,
            pi_parsed_groups=parsed_ns.parsed_groups,
            pi_assistant=parsed_ns.pi_assistant,
        )
    # Probe (--list-models) also cannot bypass unauthorized skill.
    parsed_probe = adapter.parse_args(["--list-models"], str(v02_env.root))
    ctx_probe = classify_surface(HostId.PI, parsed_probe, stdin_tty=True, stdout_tty=True)
    with pytest.raises(ConflictOrDeniedError):
        resolve_effective(
            cfg,
            effective_cwd=str(v02_env.root),
            env=v02_env.env,
            host=HostId.PI,
            cli_profile="pi-daily",
            surface_context=ctx_probe,
            pi_parsed_groups=parsed_probe.parsed_groups,
            pi_assistant=parsed_probe.pi_assistant,
        )


def test_policy_strips_public_daily_skill_on_probe_export_list_models_and_caller_ns(v02_env):
    v02_env.write_global_config(_daily_global(skills=["sheba-repo-navigation"]))
    cfg = load_config(v02_env.root, v02_env.env)
    adapter = get_adapter("pi")
    for args, expected_reason in [
        (["--version"], "surface_excluded"),
        (["--list-models"], "surface_excluded"),
        (["--export", "out.jsonl"], "surface_excluded"),
        (["--no-skills"], "caller_disabled"),
        (["-ns"], "caller_disabled"),
    ]:
        parsed = adapter.parse_args(args, str(v02_env.root))
        ctx = classify_surface(HostId.PI, parsed, stdin_tty=True, stdout_tty=True)
        resolved = resolve_effective(
            cfg,
            effective_cwd=str(v02_env.root),
            env=v02_env.env,
            host=HostId.PI,
            cli_profile="pi-daily",
            surface_context=ctx,
            pi_parsed_groups=parsed.parsed_groups,
            pi_assistant=parsed.pi_assistant,
        )
        assert resolved.skills_enabled == ()
        assert "sheba-repo-navigation" in [s.id for s in resolved.skills_disabled]
        assert any(
            d.scope == "skill:sheba-repo-navigation"
            and d.action == "excluded"
            and d.reason == expected_reason
            for d in resolved.surface_decisions
        )


# ---------------------------------------------------------------------------
# §3.2 Caller-Safe Tool Delta Merging
# ---------------------------------------------------------------------------


def _tool_intent(
    tools: tuple[str, ...] = ("+grep", "+find", "+ls", "+codemode"),
    *,
    caller_has_tools_override: bool = False,
    caller_no_extensions: bool = False,
) -> PiDailyIntent:
    return PiDailyIntent(
        resource_loading=PiResourceLoading.ADDITIVE,
        tools_add_requested=tools,
        caller_has_tools_override=caller_has_tools_override,
        caller_no_extensions=caller_no_extensions,
        is_assistant=True,
    )


def test_merge_tool_deltas_blueprint_example():
    # Global ["-grep", "-bash"] + project ["-ls"] + caller -ne => only "+find".
    intent = _tool_intent(caller_no_extensions=True)
    delta, reasons, replay = merge_tool_deltas(
        intent,
        [("--no-extensions", None, ("--no-extensions",))],
        [[({"defaultTools": ["-grep", "-bash"]}, {"defaultTools": ["-ls"]})][0]],
    )
    assert delta == ("+find",)
    assert replay is False
    assert [(r.tool, r.reason) for r in reasons] == [
        ("+grep", "native_disabled"),
        ("+ls", "native_disabled"),
        ("+codemode", "caller_disabled"),
    ]


@pytest.mark.parametrize(
    ("branches", "expected_delta", "expected_reason"),
    [
        # Plain allowlist, empty list, mixed list.
        ([[{"defaultTools": ["read"]}]], (), "native_allowlist"),
        ([[{"defaultTools": []}]], (), "native_allowlist"),
        ([[{"defaultTools": ["-grep"]}, {"defaultTools": ["read"]}]], (), "native_allowlist"),
        ([[{"defaultTools": ["read", "+grep"]}]], (), "native_allowlist"),
        # Project re-enables grep -> already selected, don't duplicate.
        (
            [[{"defaultTools": ["-grep"]}, {"defaultTools": ["+grep"]}]],
            ("+find", "+ls", "+codemode"),
            "native_already_selected",
        ),
        # Unresolved trust intersection: branch 2 disables ls -> omit ls.
        (
            [
                [{"defaultTools": ["-grep"]}],
                [{"defaultTools": ["-grep"]}, {"defaultTools": ["-ls"]}],
            ],
            ("+find", "+codemode"),
            "native_disabled",
        ),
        # Invalid defaultTools entry -> unverifiable.
        ([[{"defaultTools": "read"}]], (), "native_selection_unverified"),
        # extensions -builtin:codemode disables codemode.
        (
            [[{"extensions": ["-builtin:codemode"]}]],
            ("+grep", "+find", "+ls"),
            "native_disabled",
        ),
        # Project +builtin:codemode re-enables global disable.
        (
            [[{"extensions": ["-builtin:codemode"]}, {"extensions": ["+builtin:codemode"]}]],
            ("+grep", "+find", "+ls", "+codemode"),
            None,
        ),
    ],
)
def test_merge_tool_deltas_layered_settings(branches, expected_delta, expected_reason):
    delta, reasons, _ = merge_tool_deltas(_tool_intent(), (), branches)
    assert delta == expected_delta
    if expected_reason is not None:
        assert any(r.reason == expected_reason for r in reasons)


def test_merge_tool_deltas_caller_tools_and_exclude_tools():
    # Caller tools override skips everything.
    delta, reasons, _ = merge_tool_deltas(
        _tool_intent(caller_has_tools_override=True),
        [("-t", "+find", ("-t", "+find"))],
        [[{"defaultTools": []}]],
    )
    assert delta == ()
    assert all(r.reason == "caller_tools" for r in reasons)

    # Last --exclude-tools / -xt wins; supports exact and `*`.
    delta, reasons, _ = merge_tool_deltas(
        _tool_intent(),
        [
            ("--exclude-tools", "find", ("--exclude-tools", "find")),
            ("-xt", "g*,codemode", ("-xt", "g*,codemode")),
        ],
        [[]],
    )
    assert delta == ("+find", "+ls")
    assert [(r.tool, r.reason) for r in reasons] == [
        ("+grep", "caller_excluded"),
        ("+codemode", "caller_excluded"),
    ]

    # Unsupported glob syntax (`?`, `[a]`) fails closed as native_selection_unverified.
    delta, reasons, _ = merge_tool_deltas(
        _tool_intent(),
        [("--exclude-tools", "gr?p", ("--exclude-tools", "gr?p"))],
        [[]],
    )
    assert delta == ()
    assert all(r.reason == "native_selection_unverified" for r in reasons)


def test_plan_emits_two_token_tools_group_and_replays_codemode_only_on_internal_ne(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    v02_env.write_global_config(_daily_global(tools_add=["+grep", "+find", "+ls", "+codemode"]))

    # Normal additive launch: single 2-token ["--tools", "+grep,+find,+ls,+codemode"].
    plan = _plan(v02_env, [], "pi-daily")
    argv = list(plan.native.argv)
    idx = argv.index("--tools")
    assert argv[idx : idx + 2] == ["--tools", "+grep,+find,+ls,+codemode"]
    assert "builtin:codemode" not in argv
    assert isinstance(plan.native.pi_daily, PiDailyPlan)
    assert plan.native.pi_daily.needs_lock is True

    # Caller --no-extensions drops +codemode and never replays builtin:codemode.
    plan_ne = _plan(v02_env, ["--no-extensions"], "pi-daily")
    argv_ne = list(plan_ne.native.argv)
    idx_ne = argv_ne.index("--tools")
    assert argv_ne[idx_ne : idx_ne + 2] == ["--tools", "+grep,+find,+ls"]
    assert "builtin:codemode" not in argv_ne

    # Internal PR 2 discovery-filtering -ne (from disabled plugin) replays -e builtin:codemode once.
    v02_env.write_global_config(
        _daily_global(tools_add=["+grep", "+find", "+ls", "+codemode"])
        + '\n[plugins.blocked]\nhost = "pi"\nnative_ref = "ext:other"\nvisibility = "public"\n'
    )
    plan_int = _plan(v02_env, [], "pi-daily")
    argv_int = list(plan_int.native.argv)
    assert "--no-extensions" in argv_int
    assert argv_int.count("builtin:codemode") == 1
    assert "--tools" in argv_int
    t_idx = argv_int.index("--tools")
    assert argv_int[t_idx : t_idx + 2] == ["--tools", "+grep,+find,+ls,+codemode"]


# ---------------------------------------------------------------------------
# §3.2 Endpoint Lock Enforcement & Tightening
# ---------------------------------------------------------------------------


def test_endpoint_lock_rejects_codemode_and_tightens_extension_free_launch(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    origin = "https://locked.example.invalid"
    v02_env.env["LOCKED_KEY"] = "synthetic-key"
    (v02_env.pi_agent_dir / "models.json").write_text(
        json.dumps(
            {
                "providers": {
                    "locked": {
                        "baseUrl": f"{origin}/v1",
                        "apiKey": "$LOCKED_KEY",
                        "api": "openai-completions",
                        "models": [{"id": "m1"}],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    v02_env.write_host_toml(f"""
[providers.locked]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "LOCKED_KEY"
base_url = "{origin}/v1"
allowed_origins = ["{origin}"]
hosts = ["pi"]
visibility = "public"
[models.m1]
provider = "locked"
remote_id = "m1"
hosts = ["pi"]
visibility = "public"
""")
    # +codemode conflicts with allowed_origins => exit 2 / endpoint_lock_violation.
    v02_env.write_global_config(_daily_global(tools_add=["+grep", "+codemode"]))
    with pytest.raises(InvalidInputError) as exc:
        _plan(v02_env, ["--model", "m1"], "pi-daily")
    assert (exc.value.exit_code, exc.value.code) == (2, "endpoint_lock_violation")

    # Without codemode and with no extensions, locked launch tightens with --no-extensions.
    v02_env.write_global_config(_daily_global(tools_add=["+grep"]))
    plan = _plan(v02_env, ["--model", "m1"], "pi-daily")
    assert "--no-extensions" in plan.argv
    assert "--no-mcp" not in plan.argv
    assert isinstance(plan.native.pi_daily, PiDailyPlan)
    assert plan.native.pi_daily.tighten_endpoint_lock_no_ext is True
    assert plan.native.pi_daily.needs_lock is True

    # Caller -e conflicts even without codemode (tightening must never mask it).
    ext = v02_env.root / "ext.ts"
    ext.write_text("export default function() {}", encoding="utf-8")
    with pytest.raises(InvalidInputError) as exc:
        _plan(v02_env, ["--model", "m1", "-e", str(ext)], "pi-daily")
    assert (exc.value.exit_code, exc.value.code) == (2, "endpoint_lock_violation")


def test_unlocked_launch_does_not_add_no_extensions(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    v02_env.write_global_config(_daily_global(tools_add=["+grep"]))
    plan = _plan(v02_env, [], "pi-daily")
    assert "--no-extensions" not in plan.argv
    assert "--no-mcp" in plan.argv


# ---------------------------------------------------------------------------
# §3.3 Isolated Normalization & Native APPEND_SYSTEM.md Preservation
# ---------------------------------------------------------------------------


def test_isolated_mode_emits_three_flags_and_normalizes_duplicates(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    v02_env.write_global_config(_daily_global(loading="isolated", tools_add=[]))
    plan = _plan(v02_env, ["-ns", "--no-skills", "-np", "-nc"], "pi-daily")
    argv = list(plan.argv)
    assert argv.count("--no-skills") == 1
    assert argv.count("--no-prompt-templates") == 1
    assert argv.count("--no-context-files") == 1
    assert "-ns" not in argv and "-np" not in argv and "-nc" not in argv
    assert isinstance(plan.native.pi_daily, PiDailyPlan)
    assert plan.native.pi_daily.needs_lock is True

    for bad in (["--skill", "x"], ["--prompt-template", "x"], ["--append-system-prompt", "x"]):
        with pytest.raises(ConflictOrDeniedError) as exc:
            _plan(v02_env, bad, "pi-daily")
        assert (exc.value.exit_code, exc.value.code) == (4, "resource_discovery_override")


def test_append_system_preservation_metadata_only_and_trust_branches(v02_env, monkeypatch):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    agent_append = v02_env.pi_agent_dir / "APPEND_SYSTEM.md"
    agent_append.write_text("AGENT-SENTINEL", encoding="utf-8")
    v02_env.write_global_config(_daily_global(tools_add=[], engineering_rules=True))

    # Track opens to prove APPEND_SYSTEM.md content is NEVER opened.
    opened_paths: list[str] = []
    real_open = os.open

    def spy_open(path, flags, *args, **kwargs):
        if os.fspath(path).endswith("APPEND_SYSTEM.md"):
            opened_paths.append(os.fspath(path))
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", spy_open)
    plan = _plan(v02_env, [], "pi-daily")
    assert opened_paths == []
    assert isinstance(plan.native.pi_daily, PiDailyPlan)
    assert len(plan.native.pi_daily.append_prefix) == 2
    assert plan.native.pi_daily.append_prefix[0] == str(agent_append)
    assert plan.native.pi_daily.append_prefix[1].endswith("/sheba-engineering.md")
    assert plan.native.pi_daily.engineering_rules_planned is True

    # Caller --append-system-prompt suppresses auto-file restoration.
    plan_caller = _plan(v02_env, ["--append-system-prompt", "custom"], "pi-daily")
    assert str(agent_append) not in plan_caller.native.pi_daily.append_prefix
    assert len(plan_caller.native.pi_daily.append_prefix) == 1
    assert plan_caller.native.pi_daily.append_prefix[0].endswith("/sheba-engineering.md")

    # Project APPEND_SYSTEM.md with unresolved trust (interactive TTY) cancels optional Daily rules.
    monkeypatch.setattr(pi, "_stdio_is_tty", lambda: True)
    project_append = v02_env.root / ".pi" / "APPEND_SYSTEM.md"
    project_append.parent.mkdir(parents=True, exist_ok=True)
    project_append.write_text("PROJECT-SENTINEL", encoding="utf-8")
    plan_unresolved = _plan(v02_env, [], "pi-daily")
    assert opened_paths == []
    assert plan_unresolved.native.pi_daily.native_append_unverified is True
    assert plan_unresolved.native.pi_daily.engineering_rules_planned is False
    assert plan_unresolved.native.pi_daily.append_prefix == ()

    # Explicit --approve resolves trust so project APPEND_SYSTEM.md wins over agent.
    plan_trusted = _plan(v02_env, ["--approve"], "pi-daily")
    assert opened_paths == []
    assert len(plan_trusted.native.pi_daily.append_prefix) == 2
    assert plan_trusted.native.pi_daily.append_prefix[0] == str(project_append)
    assert plan_trusted.native.pi_daily.append_prefix[1].endswith("/sheba-engineering.md")
    assert plan_trusted.native.pi_daily.engineering_rules_planned is True

    # With required v1 rule enabled and unresolved project APPEND_SYSTEM.md => exit 4.
    v02_env.write_global_config(
        _daily_global(tools_add=[], engineering_rules=False)
        + '\n[rules.req]\ntext = "Required"\nenabled_by_default = true\n'
    )
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [], "pi-daily")
    assert (exc.value.exit_code, exc.value.code) == (4, "native_append_unverified")


def test_append_system_symlink_is_unverified(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    target = v02_env.root / "real-append.md"
    target.write_text("sentinel", encoding="utf-8")
    agent_append = v02_env.pi_agent_dir / "APPEND_SYSTEM.md"
    agent_append.symlink_to(target)
    v02_env.write_global_config(_daily_global(tools_add=[], engineering_rules=True))
    plan = _plan(v02_env, [], "pi-daily")
    assert isinstance(plan.native.pi_daily, PiDailyPlan)
    assert plan.native.pi_daily.native_append_unverified is True
    assert plan.native.pi_daily.engineering_rules_planned is False


def test_compose_pi_argv_ordering_and_double_dash_preservation():
    intent = PiDailyIntent(resource_loading=PiResourceLoading.ADDITIVE, is_assistant=True)
    plan = PiDailyPlan(
        intent=intent,
        tool_delta=("+grep", "+find"),
        append_prefix=("/native/APPEND_SYSTEM.md",),
    )
    argv = compose_pi_argv(
        "/bin/pi",
        [
            ("--append-system-prompt", "caller", ("--append-system-prompt", "caller")),
            ("--skill", "/caller/skill", ("--skill", "/caller/skill")),
            ("--", None, ("--", "--no-skills", "--tools", "read")),
        ],
        provider=None,
        model_id=None,
        plan=plan,
        resource_args=(
            "--append-system-prompt",
            "/gen/rule.md",
            "--skill",
            "/gen/skill",
        ),
        add_no_mcp=True,
    )
    assert argv == (
        "/bin/pi",
        "--no-mcp",
        "--append-system-prompt",
        "/native/APPEND_SYSTEM.md",
        "--append-system-prompt",
        "/gen/rule.md",
        "--append-system-prompt",
        "caller",
        "--skill",
        "/caller/skill",
        "--tools",
        "+grep,+find",
        "--skill",
        "/gen/skill",
        "--",
        "--no-skills",
        "--tools",
        "read",
    )


# ---------------------------------------------------------------------------
# §3.4 Pre-discovery Restricted Path Isolation
# ---------------------------------------------------------------------------


def test_pre_discovery_rejects_unauthorized_native_skill_and_agents_rule(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    secret_skill = v02_env.pi_agent_dir / "skills" / "secret"
    secret_skill.mkdir(parents=True)
    (secret_skill / "SKILL.md").write_text("---\nname: s\ndescription: d\n---\nsecret\n")
    v02_env.write_host_toml(
        f"[skills.secret]\npath = {json.dumps(str(secret_skill))}\n"
        'hosts = ["pi"]\nvisibility = "granted-projects"\n'
    )
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")

    # Context discovery is independent of trust: AGENTS.md denied even with --no-approve.
    agents_md = v02_env.root / "AGENTS.md"
    agents_md.write_text("secret rule", encoding="utf-8")
    v02_env.write_host_toml(
        f"[rules.secret]\npath = {json.dumps(str(agents_md))}\n"
        'hosts = ["pi"]\nvisibility = "granted-projects"\n'
    )
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, ["--no-approve"])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")


def test_caller_discovery_rejects_pi_daily_store_overlap(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    store_path = resolve_state_dir(v02_env.env) / "pi-daily" / "v1"
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, ["--skill", str(store_path)])
    assert exc.value.code == "projected_root_reuse_denied"


def test_literal_append_prompt_does_not_fail_restricted_check(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    secret = v02_env.root / "secret.md"
    secret.write_text("secret", encoding="utf-8")
    v02_env.write_host_toml(
        f"[rules.secret]\npath = {json.dumps(str(secret))}\n"
        'hosts = ["pi"]\nvisibility = "granted-projects"\n'
    )
    plan = _plan(v02_env, ["--append-system-prompt", "be concise"])
    assert "be concise" in plan.argv


# ---------------------------------------------------------------------------
# §4.2 Lock-time Drift Replanning (without generation)
# ---------------------------------------------------------------------------


def test_lock_time_drift_replan_rejects_changed_native_append(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    v02_env.write_global_config(_daily_global(tools_add=["+grep"], engineering_rules=True))
    first = _plan(v02_env, [], "pi-daily")
    assert isinstance(first.native.pi_daily, PiDailyPlan)
    assert first.native.pi_daily.needs_lock is True
    assert first.generation is None

    # Simulate APPEND_SYSTEM.md appearing between initial plan and locked replan.
    (v02_env.pi_agent_dir / "APPEND_SYSTEM.md").write_text("drift", encoding="utf-8")
    second = _plan(v02_env, [], "pi-daily")
    assert second != first
    assert second.native.pi_daily != first.native.pi_daily
    assert len(second.native.pi_daily.append_prefix) == 2
    assert second.native.pi_daily.append_prefix[0] == str(v02_env.pi_agent_dir / "APPEND_SYSTEM.md")
    assert second.native.pi_daily.append_prefix[1].endswith("/sheba-engineering.md")


def test_lock_time_drift_replan_through_launch_host_raises_without_exec(v02_env, monkeypatch):
    fake = _fake_host(v02_env, "pi", "pi 1.10.0")
    v02_env.write_global_config(_daily_global(tools_add=["+grep"], engineering_rules=True))
    real_plan = shims._plan_launch
    calls = 0

    def drift_on_second_call(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            (v02_env.pi_agent_dir / "APPEND_SYSTEM.md").write_text("drift", encoding="utf-8")
        return real_plan(*args, **kwargs)

    monkeypatch.setattr(shims, "_plan_launch", drift_on_second_call)
    with pytest.raises(ConflictOrDeniedError) as exc:
        shims.launch_host(
            HostId.PI,
            "pi-daily",
            [],
            v02_env.env.copy(),
            str(v02_env.root),
            effective_uid_fn=os.geteuid,
        )
    assert exc.value.code == "launch_inputs_changed"
    assert calls == 2
    assert not fake.capture.exists()


def test_pre_discovery_rejects_hardlink_alias_without_opening_content(v02_env, monkeypatch):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    secret = v02_env.root / "secret-rule.md"
    secret.write_text("TOP-SECRET-SENTINEL", encoding="utf-8")
    alias = v02_env.root / "alias-rule.md"
    alias.hardlink_to(secret)
    v02_env.write_host_toml(
        f"[rules.secret]\npath = {json.dumps(str(secret))}\n"
        'hosts = ["pi"]\nvisibility = "granted-projects"\n'
    )
    opened: list[str] = []
    real_open = os.open

    def spy_open(path, flags, *args, **kwargs):
        text = os.fspath(path)
        if text.endswith(("secret-rule.md", "alias-rule.md")):
            opened.append(text)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", spy_open)
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, ["--append-system-prompt", str(alias)])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")
    assert opened == []


def test_pre_discovery_rejects_settings_declared_restricted_skill(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    secret_skill = v02_env.root / "secret-skill"
    secret_skill.mkdir()
    (secret_skill / "SKILL.md").write_text("---\nname: s\ndescription: d\n---\nsecret\n")
    (v02_env.pi_agent_dir / "settings.json").write_text(
        json.dumps({"skills": [str(secret_skill)]}), encoding="utf-8"
    )
    v02_env.write_host_toml(
        f"[skills.secret]\npath = {json.dumps(str(secret_skill))}\n"
        'hosts = ["pi"]\nvisibility = "granted-projects"\n'
    )
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")


# ---------------------------------------------------------------------------
# Regression tests for PR 3 Batch 1 review findings (10 items)
# ---------------------------------------------------------------------------


def _setup_locked_provider(v02_env):
    origin = "https://locked.example.invalid"
    v02_env.env["LOCKED_KEY"] = "synthetic-key"
    (v02_env.pi_agent_dir / "models.json").write_text(
        json.dumps(
            {
                "providers": {
                    "locked": {
                        "baseUrl": f"{origin}/v1",
                        "apiKey": "$LOCKED_KEY",
                        "api": "openai-completions",
                        "models": [{"id": "m1"}],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    v02_env.write_host_toml(f"""
[providers.locked]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "LOCKED_KEY"
base_url = "{origin}/v1"
allowed_origins = ["{origin}"]
hosts = ["pi"]
visibility = "public"
[models.m1]
provider = "locked"
remote_id = "m1"
hosts = ["pi"]
visibility = "public"
""")


@pytest.mark.parametrize(
    "tool_args",
    [
        ["--tools", "+codemode"],
        ["--tools", "read,codemode"],
        ["--tools", "*"],
        ["-t", "code*"],
    ],
)
def test_endpoint_lock_rejects_codemode_via_caller_tools(v02_env, tool_args):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    _setup_locked_provider(v02_env)
    with pytest.raises(InvalidInputError) as exc:
        _plan(v02_env, ["--model", "m1", *tool_args])
    assert (exc.value.exit_code, exc.value.code) == (2, "endpoint_lock_violation")


def test_endpoint_lock_codemode_excluded_or_disabled_and_default_tools(v02_env, monkeypatch):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    _setup_locked_provider(v02_env)

    # Caller -xt codemode excludes codemode -> allowed and tightened.
    plan_xt = _plan(
        v02_env, ["--model", "m1", "--tools", "+codemode", "--exclude-tools", "codemode"]
    )
    assert "--no-extensions" in plan_xt.argv

    # Caller -ne disables extensions -> codemode not loaded -> allowed.
    plan_ne = _plan(v02_env, ["--model", "m1", "--tools", "+codemode", "--no-extensions"])
    assert "--no-extensions" in plan_ne.argv

    # Settings !builtin:codemode disables builtin:codemode -> allowed and tightened.
    (v02_env.pi_agent_dir / "settings.json").write_text(
        json.dumps({"extensions": ["!builtin:codemode"]}), encoding="utf-8"
    )
    plan_dis = _plan(v02_env, ["--model", "m1", "--tools", "+codemode"])
    assert "--no-extensions" in plan_dis.argv

    # Native defaultTools activating codemode triggers endpoint_lock_violation.
    for default_tools in (["+codemode"], ["read", "codemode"], ["*"]):
        (v02_env.pi_agent_dir / "settings.json").write_text(
            json.dumps({"defaultTools": default_tools}), encoding="utf-8"
        )
        with pytest.raises(InvalidInputError) as exc:
            _plan(v02_env, ["--model", "m1"])
        assert (exc.value.exit_code, exc.value.code) == (2, "endpoint_lock_violation")

    # Unresolved trust branch where project defaultTools enables codemode fails closed.
    monkeypatch.setattr(pi, "_stdio_is_tty", lambda: True)
    (v02_env.pi_agent_dir / "settings.json").write_text("{}", encoding="utf-8")
    proj_settings = v02_env.root / ".pi" / "settings.json"
    proj_settings.parent.mkdir(parents=True, exist_ok=True)
    proj_settings.write_text(json.dumps({"defaultTools": ["+codemode"]}), encoding="utf-8")
    with pytest.raises(InvalidInputError) as exc:
        _plan(v02_env, ["--model", "m1"])
    assert (exc.value.exit_code, exc.value.code) == (2, "endpoint_lock_violation")

    # Readiness agrees with launch.
    cfg = load_config(v02_env.root, v02_env.env)
    adapter = get_adapter("pi")
    parsed = adapter.parse_args(["--model", "m1"], str(v02_env.root))
    res = resolve_effective(
        cfg,
        effective_cwd=str(v02_env.root),
        env=v02_env.env,
        host=HostId.PI,
        cli_model="m1",
    )
    readiness = adapter.effective_native_readiness_readonly(
        str(v02_env.root), v02_env.env, cfg, res, parsed=parsed
    )
    assert "endpoint_lock_violation" in readiness.blockers


def test_pre_discovery_rejects_agent_dir_context_and_cross_kind_child_aliases(v02_env, monkeypatch):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    secret_skill = v02_env.root / "restricted-skill"
    secret_skill.mkdir()
    secret_skill_md = secret_skill / "SKILL.md"
    secret_skill_md.write_text("---\nname: s\ndescription: d\n---\nSECRET\n", encoding="utf-8")
    v02_env.write_host_toml(
        f"[skills.secret]\npath = {json.dumps(str(secret_skill))}\n"
        'hosts = ["pi"]\nvisibility = "granted-projects"\n'
    )

    # Child symlink inside <agent_dir>/skills -> restricted skill.
    skills_dir = v02_env.pi_agent_dir / "skills"
    skills_dir.mkdir(parents=True, exist_ok=True)
    alias_skill = skills_dir / "alias"
    alias_skill.symlink_to(secret_skill)
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")
    alias_skill.unlink()

    # Cross-kind alias: <agent_dir>/AGENTS.md -> <restricted-skill>/SKILL.md.
    agent_agents = v02_env.pi_agent_dir / "AGENTS.md"
    agent_agents.symlink_to(secret_skill_md)
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")
    agent_agents.unlink()

    # Child hardlink inside <agent_dir>/prompts pointing to restricted skill file (no open).
    prompts_dir = v02_env.pi_agent_dir / "prompts"
    prompts_dir.mkdir(parents=True, exist_ok=True)
    alias_prompt = prompts_dir / "alias.md"
    alias_prompt.hardlink_to(secret_skill_md)
    opened: list[str] = []
    real_open = os.open

    def spy_open(path, flags, *args, **kwargs):
        if os.fspath(path).endswith(("SKILL.md", "alias.md")):
            opened.append(os.fspath(path))
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", spy_open)
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")
    assert opened == []


def test_pre_discovery_settings_escape_prefix_glob_non_local_and_unknown_session(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    assets_dir = v02_env.root / "assets"
    secret_dir = assets_dir / "secret"
    secret_dir.mkdir(parents=True)
    (secret_dir / "SKILL.md").write_text("---\nname: s\ndescription: d\n---\ns\n")
    v02_env.write_host_toml(
        f"[skills.secret]\npath = {json.dumps(str(secret_dir))}\n"
        'hosts = ["pi"]\nvisibility = "granted-projects"\n'
    )
    settings_path = v02_env.pi_agent_dir / "settings.json"

    # Relative `..` path escaping agent_dir.
    settings_path.write_text(json.dumps({"skills": ["../outside"]}), encoding="utf-8")
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")

    # Prefix glob `/path/assets/sec*` matching `/path/assets/secret`.
    settings_path.write_text(json.dumps({"skills": [f"{assets_dir}/sec*"]}), encoding="utf-8")
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")

    # Non-local package source.
    settings_path.write_text(json.dumps({"packages": ["npm:some-pkg"]}), encoding="utf-8")
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")

    # Unknown session workspace while restricted assets exist.
    settings_path.write_text("{}", encoding="utf-8")
    for sess_args in (["--continue"], ["-r"], ["--session", "s1"]):
        with pytest.raises(ConflictOrDeniedError) as exc:
            _plan(v02_env, sess_args)
        assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")


def test_pre_discovery_enforces_denied_protected_and_store_without_restricted_assets(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    priv_root = v02_env.root / "private-inst"
    priv_root.mkdir()
    v02_env.write_host_toml(f"""
[hosts.pi.instances.priv]
root_dir = {json.dumps(str(priv_root))}
visibility = "granted-projects"
""")
    settings_path = v02_env.pi_agent_dir / "settings.json"

    # Denied private instance root in settings.json.
    settings_path.write_text(json.dumps({"skills": [str(priv_root / "skills")]}), encoding="utf-8")
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert exc.value.code == "private_instance_denied"

    # Protected credential/runtime file in settings.json.
    settings_path.write_text(
        json.dumps({"skills": [str(v02_env.root / "host.toml")]}), encoding="utf-8"
    )
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert exc.value.code == "protected_discovery_path"

    # Pi Daily store in settings.json.
    store_path = resolve_state_dir(v02_env.env) / "pi-daily" / "v1"
    settings_path.write_text(json.dumps({"skills": [str(store_path)]}), encoding="utf-8")
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert exc.value.code == "projected_root_reuse_denied"

    # Caller --skill pointing at auth.json.
    settings_path.write_text("{}", encoding="utf-8")
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, ["--skill", str(v02_env.pi_agent_dir / "auth.json")])
    assert exc.value.code == "protected_discovery_path"


def test_restricted_resource_assets_outside_git_uses_none_worktree_root(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    rule = v02_env.root / "optin-rule.md"
    rule.write_text("opt-in", encoding="utf-8")
    v02_env.write_host_toml(
        f"[rules.optin]\npath = {json.dumps(str(rule))}\n"
        'hosts = ["pi"]\nvisibility = "project-opt-in"\n'
    )
    cfg = load_config(v02_env.root, v02_env.env)
    res = resolve_effective(cfg, effective_cwd=str(v02_env.root), env=v02_env.env, host=HostId.PI)
    all_restricted, _ = pi._restricted_resource_assets(res, cfg)
    assert len(all_restricted) == 1


@pytest.mark.parametrize(
    "flag",
    sorted(pi._NATIVE_VALUE_OPTIONS),
)
def test_parse_args_rejects_trailing_missing_values_for_all_native_options(tmp_path, flag):
    with pytest.raises(InvalidInputError) as exc:
        get_adapter("pi").parse_args([flag], str(tmp_path))
    assert exc.value.code == "invalid_arguments"


def test_parse_args_still_accepts_export_with_value_or_empty_equals(tmp_path):
    adapter = get_adapter("pi")
    parsed_val = adapter.parse_args(["--export", "out.jsonl"], str(tmp_path))
    assert parsed_val.pi_assistant is False
    parsed_eq = adapter.parse_args(["--export="], str(tmp_path))
    assert parsed_eq.pi_assistant is True


def test_isolated_with_no_context_files_preserves_native_append_system(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    agent_append = v02_env.pi_agent_dir / "APPEND_SYSTEM.md"
    agent_append.write_text("AGENT-SENTINEL", encoding="utf-8")
    v02_env.write_global_config(
        _daily_global(loading="isolated", tools_add=[], engineering_rules=True)
    )
    plan = _plan(v02_env, ["-nc"], "pi-daily")
    assert isinstance(plan.native.pi_daily, PiDailyPlan)
    assert len(plan.native.pi_daily.append_prefix) == 2
    assert plan.native.pi_daily.append_prefix[0] == str(agent_append)
    assert plan.native.pi_daily.append_prefix[1].endswith("/sheba-engineering.md")
    assert plan.native.pi_daily.engineering_rules_planned is True


def test_safe_lstat_metadata_distinguishes_absent_from_unverified(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    # Missing file under valid dir -> "absent".
    missing = pi._safe_lstat_metadata(
        v02_env.pi_agent_dir / "APPEND_SYSTEM.md", root=v02_env.pi_agent_dir
    )
    assert missing[0] == "absent"

    # Regular file at `.pi` (ENOTDIR) -> "unverified", not "absent".
    dot_pi = v02_env.root / ".pi"
    dot_pi.write_text("not a dir", encoding="utf-8")
    unver = pi._safe_lstat_metadata(dot_pi / "APPEND_SYSTEM.md", root=v02_env.root)
    assert unver[0] == "unverified"
    dot_pi.unlink()

    # Hardlinked APPEND_SYSTEM.md (nlink > 1) -> unverified in append prefix resolution.
    agent_append = v02_env.pi_agent_dir / "APPEND_SYSTEM.md"
    agent_append.write_text("sentinel", encoding="utf-8")
    other = v02_env.root / "other-append.md"
    other.hardlink_to(agent_append)
    v02_env.write_global_config(_daily_global(tools_add=[], engineering_rules=True))
    plan = _plan(v02_env, [], "pi-daily")
    assert isinstance(plan.native.pi_daily, PiDailyPlan)
    assert plan.native.pi_daily.native_append_unverified is True
    assert plan.native.pi_daily.engineering_rules_planned is False


def test_pre_handoff_reverification_rejects_append_drift(v02_env, monkeypatch):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    agent_append = v02_env.pi_agent_dir / "APPEND_SYSTEM.md"
    agent_append.write_text("sentinel", encoding="utf-8")
    v02_env.write_global_config(_daily_global(tools_add=["+grep"], engineering_rules=True))

    called = False

    def spy_exec(*args, **kwargs):
        nonlocal called
        called = True
        raise RuntimeError("exec-should-not-run")

    monkeypatch.setattr(shims, "_exec_host", spy_exec)
    # 1. Deleting selected APPEND_SYSTEM.md before handoff raises launch_inputs_changed.
    plan = _plan(v02_env, [], "pi-daily")
    agent_append.unlink()
    with pytest.raises(ConflictOrDeniedError) as exc:
        shims._handoff_launch(get_adapter("pi"), plan, v02_env.env.copy())
    assert exc.value.code == "launch_inputs_changed"
    assert called is False

    # 2. Newly appearing higher-priority .pi/APPEND_SYSTEM.md raises launch_inputs_changed.
    agent_append.write_text("sentinel", encoding="utf-8")
    plan2 = _plan(v02_env, [], "pi-daily")
    proj_append = v02_env.root / ".pi" / "APPEND_SYSTEM.md"
    proj_append.parent.mkdir(parents=True, exist_ok=True)
    proj_append.write_text("new higher priority", encoding="utf-8")
    with pytest.raises(ConflictOrDeniedError) as exc:
        shims._handoff_launch(get_adapter("pi"), plan2, v02_env.env.copy())
    assert exc.value.code == "launch_inputs_changed"
    assert called is False


def test_non_assistant_isolated_omits_flags_and_skips_lock_and_additive_default_no_lock(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    v02_env.write_global_config(_daily_global(loading="isolated", tools_add=["+grep"]))
    for probe_args in (["--list-models"], ["--export", "out.jsonl"]):
        plan = _plan(v02_env, probe_args, "pi-daily")
        assert "--no-skills" not in plan.argv
        assert "--no-prompt-templates" not in plan.argv
        assert "--no-context-files" not in plan.argv
        assert isinstance(plan.native.pi_daily, PiDailyPlan)
        assert plan.native.pi_daily.needs_lock is False

    # All-default additive profile needs no launch lock.
    v02_env.write_global_config(
        '[profiles.pi-clean]\nhost = "pi"\n[profiles.pi-clean.pi]\nresource_loading = "additive"\n'
    )
    clean_plan = _plan(v02_env, [], "pi-clean")
    assert clean_plan.native.pi_daily is None or clean_plan.native.pi_daily.needs_lock is False


def test_explicitly_enabled_daily_skill_id_not_stripped_and_rejects_no_skills(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    # 1. enabled_by_default = true outside profiles.pi-daily.
    v02_env.write_global_config(
        _daily_global(skills=["sheba-repo-navigation"], tools_add=[])
        + "\n[skills.sheba-repo-navigation]\nenabled_by_default = true\n"
    )
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, ["--no-skills"], "pi-daily")
    assert (exc.value.exit_code, exc.value.code) == (4, "resource_discovery_override")

    # 2. sheba.toml skills_enable = ["sheba-repo-navigation"].
    v02_env.write_global_config(
        _daily_global(skills=["sheba-repo-navigation"], tools_add=[])
        + "\n[skills.sheba-repo-navigation]\nenabled_by_default = false\n"
    )
    (v02_env.root / "sheba.toml").write_text(
        'schema_version = 1\nskills_enable = ["sheba-repo-navigation"]\n', encoding="utf-8"
    )
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, ["--no-skills"], "pi-daily")
    assert (exc.value.exit_code, exc.value.code) == (4, "resource_discovery_override")


@pytest.mark.parametrize(
    ("extensions", "expected_codemode"),
    [
        (["!*"], False),
        (["-*"], True),
        (["!*codemode*"], False),
        (["-*codemode*"], True),
        (["!*", "+builtin:codemode"], True),
        (["+builtin:codemode", "!*"], True),
        (["+builtin:codemode", "!*", "-builtin:codemode"], False),
        (["!extensions/*.ts"], True),
        (["*codemode*"], False),
        (["!*code?ode*"], False),
    ],
)
def test_fold_codemode_extension_branch_wildcards(extensions, expected_codemode):
    delta, reasons, _ = merge_tool_deltas(
        _tool_intent(tools=("+codemode",)),
        (),
        [[{"extensions": extensions}]],
    )
    if expected_codemode:
        assert delta == ("+codemode",)
    else:
        assert delta == ()
        assert reasons[0].reason in ("native_disabled", "native_selection_unverified")


def test_daily_only_and_isolated_plans_reject_unsupported_pi_version(v02_env):
    _fake_host(v02_env, "pi", "pi 0.9.0")
    v02_env.write_global_config(_daily_global(tools_add=["+grep"]))
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [], "pi-daily")
    assert exc.value.code == "resource_projection_unverified"

    v02_env.write_global_config(_daily_global(loading="isolated", tools_add=[]))
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [], "pi-daily")
    assert exc.value.code == "resource_projection_unverified"


def test_managed_extensions_do_not_force_no_extensions_discovery(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    from sheba.pi_daily import PiDailyExtensionRef

    adapter = get_adapter("pi")
    parsed = adapter.parse_args([], str(v02_env.root))
    cfg = load_config(v02_env.root, v02_env.env)
    res = resolve_effective(cfg, effective_cwd=str(v02_env.root), env=v02_env.env, host=HostId.PI)
    ref = PiDailyExtensionRef(
        component="pi.footer",
        kind="footer",
        path=str(v02_env.root / "footer.ts"),
        required=True,
    )
    groups = pi._project_extensions(
        parsed,
        res,
        cfg,
        str(v02_env.pi_agent_dir),
        str(v02_env.home),
        managed_extensions=(ref,),
    )
    assert all(flag not in ("--no-extensions", "-ne") for flag, _, _ in groups)


def test_cleanup_dead_helper_readiness_override_and_unknown_resource_args(v02_env):
    assert not hasattr(pi, "_has_any_pi_endpoint_lock")

    _fake_host(v02_env, "pi", "pi 1.10.0")
    v02_env.write_global_config(_daily_global(loading="isolated", tools_add=[]))
    cfg = load_config(v02_env.root, v02_env.env)
    adapter = get_adapter("pi")
    parsed = adapter.parse_args(["--skill", "foo"], str(v02_env.root))
    res = resolve_effective(
        cfg,
        effective_cwd=str(v02_env.root),
        env=v02_env.env,
        host=HostId.PI,
        cli_profile="pi-daily",
    )
    readiness = adapter.effective_native_readiness_readonly(
        str(v02_env.root), v02_env.env, cfg, res, parsed=parsed
    )
    assert "resource_discovery_override" in readiness.blockers

    with pytest.raises(InvalidInputError) as exc:
        compose_pi_argv(
            "/bin/pi", (), provider=None, model_id=None, plan=None, resource_args=("--bogus",)
        )
    assert exc.value.code == "invalid_arguments"

    from sheba.pi_daily import splice_pi_resource_args

    with pytest.raises(InvalidInputError) as exc:
        splice_pi_resource_args(["/bin/pi"], pi._arg_groups, None, ("--bogus",))
    assert exc.value.code == "invalid_arguments"


# ---------------------------------------------------------------------------
# Regression tests for PR 3 Batch 1 re-review findings (P0-A .. P2-G)
# ---------------------------------------------------------------------------


def test_p0a_a1_context_and_ancestor_agents_skills_symlinks_rejected(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    priv_root = v02_env.root / "priv-a1"
    priv_root.mkdir()
    secret_md = priv_root / "SECRET.md"
    secret_md.write_text("SECRET", encoding="utf-8")
    host_toml = v02_env.sheba_global_dir / "host.toml"
    v02_env.write_host_toml(f"""
[hosts.pi.instances.priv]
root_dir = {json.dumps(str(priv_root))}
visibility = "granted-projects"
""")
    auth_json = v02_env.pi_agent_dir / "auth.json"
    auth_json.write_text("{}", encoding="utf-8")

    # 1. <cwd>/AGENTS.md -> host.toml, auth.json, or <priv_root>/SECRET.md.
    agents_md = v02_env.root / "AGENTS.md"
    for target, expected_code in (
        (host_toml, "protected_discovery_path"),
        (auth_json, "protected_discovery_path"),
        (secret_md, "private_instance_denied"),
    ):
        agents_md.symlink_to(target)
        with pytest.raises(ConflictOrDeniedError) as exc:
            _plan(v02_env, [])
        assert exc.value.code == expected_code
        agents_md.unlink()

    # 2. Ancestor <cwd>/.agents/skills -> <priv_root> when invoked from <cwd>/subdir.
    ancestor_skills = v02_env.root / ".agents" / "skills"
    ancestor_skills.parent.mkdir(parents=True, exist_ok=True)
    ancestor_skills.symlink_to(priv_root)
    subdir = v02_env.root / "subdir"
    subdir.mkdir()
    with pytest.raises(ConflictOrDeniedError) as exc:
        shims._plan_launch(
            get_adapter("pi"),
            None,
            [],
            v02_env.env.copy(),
            str(subdir),
            shim_dir=None,
            effective_uid_fn=os.geteuid,
        )
    assert exc.value.code == "private_instance_denied"


def test_p0a_a2_append_system_symlink_to_protected_runtime_file_rejected(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    proj_append = v02_env.root / ".pi" / "APPEND_SYSTEM.md"
    proj_append.parent.mkdir(parents=True, exist_ok=True)

    # Normal APPEND_SYSTEM.md passes.
    proj_append.write_text("normal append", encoding="utf-8")
    _plan(v02_env, [])
    proj_append.unlink()

    # Symlink to host.toml, trust.json, models-store.json, auth.json, or oauth.json fails closed.
    targets = [
        v02_env.sheba_global_dir / "host.toml",
        v02_env.pi_agent_dir / "trust.json",
        v02_env.pi_agent_dir / "models-store.json",
        v02_env.pi_agent_dir / "auth.json",
        v02_env.pi_agent_dir / "oauth.json",
    ]
    for target in targets:
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            target.write_text("{}", encoding="utf-8")
        proj_append.symlink_to(target)
        with pytest.raises(ConflictOrDeniedError) as exc:
            _plan(v02_env, [])
        assert exc.value.code == "protected_discovery_path"
        proj_append.unlink()


def test_p0a_a3_child_symlinks_inside_discovery_dirs_rejected_without_restricted(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    priv_root = v02_env.root / "priv-a3"
    priv_root.mkdir()
    v02_env.write_host_toml(f"""
[hosts.pi.instances.priv]
root_dir = {json.dumps(str(priv_root))}
visibility = "granted-projects"
""")
    auth_json = v02_env.pi_agent_dir / "auth.json"
    auth_json.write_text("{}", encoding="utf-8")
    state_dir = resolve_state_dir(v02_env.env)
    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    daily_store = state_dir / "pi-daily" / "v1"
    daily_store.mkdir(parents=True, exist_ok=True)
    projected_dir = state_dir / "projected" / "gen1"
    projected_dir.mkdir(parents=True, exist_ok=True)

    skills_dir = v02_env.root / ".pi" / "skills"
    skills_dir.mkdir(parents=True, exist_ok=True)
    leak = skills_dir / "leak"
    for target, expected_code in (
        (priv_root, "private_instance_denied"),
        (daily_store, "projected_root_reuse_denied"),
        (projected_dir, "projected_root_reuse_denied"),
        (auth_json, "protected_discovery_path"),
    ):
        leak.symlink_to(target)
        with pytest.raises(ConflictOrDeniedError) as exc:
            _plan(v02_env, [])
        assert exc.value.code == expected_code
        leak.unlink()


def test_p0a_a4_hardlink_to_protected_credential_file_rejected(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    auth_json = v02_env.pi_agent_dir / "auth.json"
    auth_json.write_text('{"synthetic":true}', encoding="utf-8")
    proj_dir = v02_env.root / ".pi"
    proj_dir.mkdir(parents=True, exist_ok=True)
    leak_auth = proj_dir / "leak_auth.md"
    leak_auth.hardlink_to(auth_json)

    # Hardlink passed directly to --append-system-prompt.
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, ["--append-system-prompt", str(leak_auth)])
    assert exc.value.code == "protected_discovery_path"

    # Hardlink discovered inside native skills dir even with no restricted assets.
    skill_link = v02_env.root / ".pi" / "skills" / "leak_auth.md"
    skill_link.parent.mkdir(parents=True, exist_ok=True)
    skill_link.hardlink_to(auth_json)
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert exc.value.code == "protected_discovery_path"
    skill_link.unlink()

    # Hardlink to oauth.json and host.toml also rejected.
    oauth_json = v02_env.pi_agent_dir / "oauth.json"
    oauth_json.write_text("{}", encoding="utf-8")
    leak_oauth = v02_env.root / "leak_oauth.md"
    leak_oauth.hardlink_to(oauth_json)
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, ["--append-system-prompt", str(leak_oauth)])
    assert exc.value.code == "protected_discovery_path"


def test_p0a_a5_glob_parent_after_wildcard_rejected(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    (v02_env.pi_agent_dir / "settings.json").write_text(
        json.dumps({"skills": [f"{v02_env.root}/link_dir*/../secret"]}), encoding="utf-8"
    )
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")

    # Even relative wildcard followed by .. in project settings fails closed.
    with pytest.raises(ConflictOrDeniedError) as exc:
        pi._static_dir_prefix("link_dir*/../secret", str(v02_env.root), str(v02_env.home))
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")


def test_p0a_a6_nonlocal_caller_ext_package_manifest_escape_and_themes_rejected(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    secret_dir = v02_env.root / "restricted-a6"
    secret_dir.mkdir()
    (secret_dir / "SKILL.md").write_text("---\nname: s\ndescription: d\n---\nsecret\n")
    v02_env.write_host_toml(
        f"[skills.secret]\npath = {json.dumps(str(secret_dir))}\n"
        'hosts = ["pi"]\nvisibility = "granted-projects"\n'
    )

    # 1. Non-local caller -e specs fail closed while restricted assets exist.
    for spec in ("npm:some-ext", "git:github.com/org/repo", "https://example.invalid/ext.ts"):
        with pytest.raises(ConflictOrDeniedError) as exc:
            _plan(v02_env, ["-e", spec])
        assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")

    # 2. Local package manifest with relative escape fails closed.
    pkg_dir = v02_env.root / "elsewhere-pkg"
    pkg_dir.mkdir()
    (pkg_dir / "package.json").write_text(
        json.dumps({"name": "pkg", "pi": {"skills": ["../restricted-a6"]}}),
        encoding="utf-8",
    )
    settings_path = v02_env.pi_agent_dir / "settings.json"
    settings_path.write_text(json.dumps({"packages": [str(pkg_dir)]}), encoding="utf-8")
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")

    # Even with -ne -ns -np, packages stay checked for themes because --no-themes was not passed.
    (pkg_dir / "package.json").write_text(
        json.dumps(
            {"name": "pkg", "pi": {"skills": ["../restricted-a6"], "themes": ["../restricted-a6"]}}
        ),
        encoding="utf-8",
    )
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, ["-ne", "-ns", "-np"])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")

    # Passing all four flags skips package check.
    _plan(v02_env, ["-ne", "-ns", "-np", "--no-themes"])

    # 3. settings.json themes key is checked unless --no-themes is passed.
    settings_path.write_text(json.dumps({"themes": [str(secret_dir)]}), encoding="utf-8")
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")
    _plan(v02_env, ["--no-themes"])


def test_p0b_endpoint_lock_rejects_tool_search_via_caller_and_default_tools(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    _setup_locked_provider(v02_env)

    # Caller --tools activating tool_search (even when codemode is excluded) fails closed.
    for tool_args in (
        ["--tools", "+tool_search"],
        ["-t", "read,tool_search"],
        ["-t", "tool_*"],
        ["-t", "*", "-xt", "codemode"],
    ):
        with pytest.raises(InvalidInputError) as exc:
            _plan(v02_env, ["--model", "m1", *tool_args])
        assert (exc.value.exit_code, exc.value.code) == (2, "endpoint_lock_violation")

    # Excluded by last -xt or disabled by -ne / -builtin:tool-search => allowed & tightened.
    plan_xt = _plan(v02_env, ["--model", "m1", "--tools", "+tool_search", "-xt", "tool_search"])
    assert "--no-extensions" in plan_xt.argv
    plan_ne = _plan(v02_env, ["--model", "m1", "--tools", "+tool_search", "-ne"])
    assert "-ne" in plan_ne.argv or "--no-extensions" in plan_ne.argv

    (v02_env.pi_agent_dir / "settings.json").write_text(
        json.dumps({"extensions": ["-builtin:tool-search"]}), encoding="utf-8"
    )
    plan_dis = _plan(v02_env, ["--model", "m1", "--tools", "+tool_search"])
    assert "--no-extensions" in plan_dis.argv

    # Native defaultTools activating tool_search triggers endpoint_lock_violation.
    for default_tools in (["+tool_search"], ["read", "tool_search"], ["*"]):
        (v02_env.pi_agent_dir / "settings.json").write_text(
            json.dumps({"defaultTools": default_tools}), encoding="utf-8"
        )
        with pytest.raises(InvalidInputError) as exc:
            _plan(v02_env, ["--model", "m1"])
        assert (exc.value.exit_code, exc.value.code) == (2, "endpoint_lock_violation")


def test_p1c_replay_codemode_trust_transition_remerges_and_blocks_project_ext(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    disabled_ext = v02_env.pi_agent_dir / "extensions" / "disabled.ts"
    disabled_ext.parent.mkdir(parents=True, exist_ok=True)
    disabled_ext.write_text("export default function() {}", encoding="utf-8")
    v02_env.write_global_config(_daily_global(tools_add=["+grep", "+codemode"]))
    v02_env.write_host_toml(
        f'[plugins.blocked]\nhost = "pi"\nnative_ref = {json.dumps(str(disabled_ext))}\n'
        'visibility = "public"\nenabled_by_default = false\n'
    )
    proj_settings = v02_env.root / ".pi" / "settings.json"
    proj_settings.parent.mkdir(parents=True, exist_ok=True)
    proj_settings.write_text(json.dumps({"defaultTools": ["read"]}), encoding="utf-8")
    # Untrusted project: replay_codemode flips trust untrusted -> unresolved and must re-run
    # merge_tool_deltas so .pi/settings.json defaultTools: ["read"] is honored.
    (v02_env.pi_agent_dir / "trust.json").write_text(
        json.dumps({str(v02_env.root): False}), encoding="utf-8"
    )
    plan = _plan(v02_env, [], "pi-daily")
    assert isinstance(plan.native.pi_daily, PiDailyPlan)
    assert plan.native.pi_daily.tool_delta == ()
    assert plan.native.pi_daily.replay_codemode_builtin is False
    assert "--tools" not in plan.argv

    # Trusted project with .pi/extensions/proj.ts: replay_codemode flips trust to unresolved
    # and must raise 4 / project_trust_unresolved instead of replaying project extensions.
    proj_settings.write_text("{}", encoding="utf-8")
    proj_ext = v02_env.root / ".pi" / "extensions" / "proj.ts"
    proj_ext.parent.mkdir(parents=True, exist_ok=True)
    proj_ext.write_text("export default function() {}", encoding="utf-8")
    (v02_env.pi_agent_dir / "trust.json").write_text(
        json.dumps({str(v02_env.root): True}), encoding="utf-8"
    )
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [], "pi-daily")
    assert (exc.value.exit_code, exc.value.code) == (4, "project_trust_unresolved")


def test_p1d_non_daily_v1_rule_pre_handoff_detects_new_append_system(v02_env, monkeypatch):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    rule = v02_env.sheba_global_dir / "rules" / "r1.md"
    rule.parent.mkdir(parents=True, exist_ok=True)
    rule.write_text("rule body", encoding="utf-8")
    v02_env.write_global_config(
        '[rules.r1]\npath = "rules/r1.md"\nhosts = ["pi"]\n'
        'visibility = "public"\nenabled_by_default = true\n'
    )
    called = False

    def spy_exec(*args, **kwargs):
        nonlocal called
        called = True
        raise RuntimeError("exec-should-not-run")

    monkeypatch.setattr(shims, "_exec_host", spy_exec)
    plan = _plan(v02_env, [])
    assert isinstance(plan.native.pi_daily, PiDailyPlan)
    # Creating agent APPEND_SYSTEM.md after planning triggers launch_inputs_changed.
    (v02_env.pi_agent_dir / "APPEND_SYSTEM.md").write_text("late", encoding="utf-8")
    with pytest.raises(ConflictOrDeniedError) as exc:
        shims._handoff_launch(get_adapter("pi"), plan, v02_env.env.copy())
    assert exc.value.code == "launch_inputs_changed"
    assert called is False

    # Same for project .pi/APPEND_SYSTEM.md.
    (v02_env.pi_agent_dir / "APPEND_SYSTEM.md").unlink()
    plan2 = _plan(v02_env, [])
    proj_append = v02_env.root / ".pi" / "APPEND_SYSTEM.md"
    proj_append.parent.mkdir(parents=True, exist_ok=True)
    proj_append.write_text("late project", encoding="utf-8")
    with pytest.raises(ConflictOrDeniedError) as exc:
        shims._handoff_launch(get_adapter("pi"), plan2, v02_env.env.copy())
    assert exc.value.code == "launch_inputs_changed"
    assert called is False


def test_p1e_non_assistant_list_models_equals_and_tighten_capability_gate(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    rule = v02_env.sheba_global_dir / "rules" / "r1.md"
    rule.parent.mkdir(parents=True, exist_ok=True)
    rule.write_text("rule body", encoding="utf-8")
    v02_env.write_global_config(
        _daily_global(loading="isolated", tools_add=["+grep"])
        + '\n[rules.r1]\npath = "rules/r1.md"\nhosts = ["pi"]\n'
        'visibility = "public"\nenabled_by_default = true\n'
    )
    adapter = get_adapter("pi")

    # 1. --list-models --no-skills with active v1 rules does not fail or project resources.
    plan_lm = _plan(v02_env, ["--list-models", "--no-skills"], "pi-daily")
    assert plan_lm.generation is None
    assert plan_lm.resources is None
    assert "--append-system-prompt" not in plan_lm.argv
    parsed_lm = adapter.parse_args(["--list-models", "--no-skills"], str(v02_env.root))
    cfg = load_config(v02_env.root, v02_env.env)
    res = resolve_effective(
        cfg,
        effective_cwd=str(v02_env.root),
        env=v02_env.env,
        host=HostId.PI,
        cli_profile="pi-daily",
    )
    adapter.plan_resource_projection(parsed_lm, res, str(v02_env.root / "gen"), ())

    # 2. --list-models=-foo and --list-models=@foo set pi_assistant=False and omit injections.
    for arg in ("--list-models=-foo", "--list-models=@foo"):
        parsed_eq = adapter.parse_args([arg], str(v02_env.root))
        assert parsed_eq.pi_assistant is False
        plan_eq = _plan(v02_env, [arg], "pi-daily")
        assert "--no-skills" not in plan_eq.argv
        assert "--no-prompt-templates" not in plan_eq.argv
        assert "--no-context-files" not in plan_eq.argv
        assert "--tools" not in plan_eq.argv

    # 3. Non-Daily endpoint lock tightening does not trigger Pi Daily capability rejection,
    # while Daily tool/isolated plans still require verified Pi 1.10.0.
    fake_old = _fake_host(v02_env, "pi", "pi 0.9.0")
    fake_old.binary.with_name("package.json").unlink(missing_ok=True)
    _setup_locked_provider(v02_env)
    v02_env.write_global_config("")
    plan_tight = _plan(v02_env, ["--model", "m1"])
    assert "--no-extensions" in plan_tight.argv
    v02_env.write_global_config(_daily_global(tools_add=["+grep"]))
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, ["--model", "m1"], "pi-daily")
    assert exc.value.code == "resource_projection_unverified"


def test_p1f_pi_lite_preset_ignores_instance_isolated_resource_loading(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    inst_dir = v02_env.root / "dedicated-pi"
    inst_dir.mkdir()
    v02_env.write_host_toml(f"""
[hosts.pi.instances.dedicated]
root_dir = {json.dumps(str(inst_dir))}
visibility = "public"
resource_loading = "isolated"
""")
    plan = shims._plan_launch(
        get_adapter("pi"),
        "pi-lite",
        ["--no-approve", "--no-extensions", "--no-skills", "--no-mcp"],
        v02_env.env.copy(),
        str(v02_env.root),
        shim_dir=None,
        effective_uid_fn=os.geteuid,
        preset_instance="dedicated",
    )
    assert "--no-prompt-templates" not in plan.argv
    assert "--no-context-files" not in plan.argv
    assert plan.native.pi_daily is None


@pytest.mark.parametrize(
    ("extensions", "expected_active"),
    [
        (["-*"], True),
        (["-*tool-search*"], True),
        (["+builtin:tool-search", "!*"], True),
        (["+builtin:tool-search", "!*", "-builtin:tool-search"], False),
        (["!*", "+builtin:tool-search"], True),
    ],
)
def test_p2g_fold_builtin_extension_branch_pi_1100_parity(extensions, expected_active):
    from sheba.pi_daily import is_tool_search_activated

    assert (
        is_tool_search_activated(
            (("--tools", "+tool_search", ("--tools", "+tool_search")),),
            [[{"extensions": extensions}]],
        )
        is expected_active
    )


# ---------------------------------------------------------------------------
# Regression tests for PR 3 Batch 1 final sign-off findings (P0-1 .. P1-4)
# ---------------------------------------------------------------------------


def test_p01_explicit_extension_pkg_dir_manifest_and_isolated_gating(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    restricted = v02_env.root / "restricted-p01"
    restricted.mkdir()
    restricted_skill_md = restricted / "SKILL.md"
    restricted_skill_md.write_text("---\nname: s\ndescription: d\n---\nsecret\n", encoding="utf-8")
    v02_env.write_host_toml(
        f"[skills.secret]\npath = {json.dumps(str(restricted))}\n"
        'hosts = ["pi"]\nvisibility = "granted-projects"\n'
    )

    # 1a. Caller -e <pkg_dir> ignores -ns, -np, --no-themes for package.json manifest entries.
    pkg_dir = v02_env.root / "caller-pkg"
    pkg_dir.mkdir()
    for manifest_key in ("skills", "prompts", "themes"):
        (pkg_dir / "package.json").write_text(
            json.dumps({"name": "caller-pkg", "pi": {manifest_key: ["../restricted-p01"]}}),
            encoding="utf-8",
        )
        with pytest.raises(ConflictOrDeniedError) as exc:
            _plan(v02_env, ["-e", str(pkg_dir), "-ns", "-np", "--no-themes"])
        assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")

    # Conventional <pkg_dir>/skills and <pkg_dir>/prompts are also checked even with -ns -np.
    (pkg_dir / "package.json").unlink()
    conv_skills = pkg_dir / "skills"
    conv_skills.mkdir()
    (conv_skills / "alias").symlink_to(restricted)
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, ["-e", str(pkg_dir), "-ns", "-np", "--no-themes"])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")
    (conv_skills / "alias").unlink()
    conv_skills.rmdir()

    conv_prompts = pkg_dir / "prompts"
    conv_prompts.mkdir()
    (conv_prompts / "alias.md").hardlink_to(restricted_skill_md)
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, ["-e", str(pkg_dir), "-ns", "-np", "--no-themes"])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")
    (conv_prompts / "alias.md").unlink()
    conv_prompts.rmdir()

    # Replayed enabled [plugins.<id>] package directory also ignores -ns -np --no-themes.
    (pkg_dir / "index.ts").write_text("export default () => {}", encoding="utf-8")
    (pkg_dir / "package.json").write_text(
        json.dumps({"name": "plugin-pkg", "pi": {"skills": ["../restricted-p01"]}}),
        encoding="utf-8",
    )
    v02_env.write_host_toml(
        f"[skills.secret]\npath = {json.dumps(str(restricted))}\n"
        'hosts = ["pi"]\nvisibility = "granted-projects"\n\n'
        f'[plugins.mypkg]\nhost = "pi"\nnative_ref = {json.dumps(str(pkg_dir))}\n'
        'visibility = "public"\nenabled_by_default = true\n'
    )
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, ["-ns", "-np", "--no-themes"])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")

    # Even with NO restricted assets, package.json escape via -e or [plugins.<id>] fails closed.
    priv_root = v02_env.root / "priv-p01"
    priv_root.mkdir()
    v02_env.write_host_toml(
        f"[hosts.pi.instances.priv]\nroot_dir = {json.dumps(str(priv_root))}\n"
        'visibility = "granted-projects"\n\n'
        f'[plugins.mypkg]\nhost = "pi"\nnative_ref = {json.dumps(str(pkg_dir))}\n'
        'visibility = "public"\nenabled_by_default = true\n'
    )
    (pkg_dir / "package.json").write_text(
        json.dumps({"name": "plugin-pkg", "pi": {"skills": ["../custom"]}}),
        encoding="utf-8",
    )
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, ["-ns", "-np", "--no-themes"])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")

    (pkg_dir / "package.json").write_text(
        json.dumps({"name": "plugin-pkg", "pi": {"skills": ["../priv-p01"]}}),
        encoding="utf-8",
    )
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, ["-ns", "-np", "--no-themes"])
    assert exc.value.code == "private_instance_denied"

    # 1b. Isolated mode rejects caller -e <pkg_dir> exposing skills or prompts (or unverifiable).
    v02_env.write_host_toml("")
    v02_env.write_global_config(_daily_global(loading="isolated", tools_add=[]))
    adapter = get_adapter("pi")
    cfg = load_config(v02_env.root, v02_env.env)
    res = resolve_effective(
        cfg,
        effective_cwd=str(v02_env.root),
        env=v02_env.env,
        host=HostId.PI,
        cli_profile="pi-daily",
    )

    clean_pkg = v02_env.root / "clean-pkg"
    (clean_pkg / "extensions").mkdir(parents=True)
    (clean_pkg / "extensions" / "index.ts").write_text("export default () => {}", encoding="utf-8")
    (clean_pkg / "package.json").write_text(
        json.dumps({"pi": {"extensions": ["./extensions/index.ts"], "skills": []}}),
        encoding="utf-8",
    )
    clean_plan = _plan(v02_env, ["-e", str(clean_pkg)], "pi-daily")
    assert str(clean_pkg) in clean_plan.argv

    bad_pkg = v02_env.root / "bad-iso-pkg"
    bad_pkg.mkdir()
    for manifest_text in (
        json.dumps({"pi": {"skills": ["./s"]}}),
        json.dumps({"pi": {"prompts": ["./p"]}}),
        json.dumps({"pi": {"skills": "invalid"}}),
        json.dumps({"pi": "invalid"}),
        "{bad-json",
        "",
    ):
        (bad_pkg / "package.json").write_text(manifest_text, encoding="utf-8")
        parsed_bad = adapter.parse_args(["-e", str(bad_pkg)], str(v02_env.root))
        with pytest.raises(ConflictOrDeniedError) as exc:
            adapter.validate_resource_args(parsed_bad, res, loaded_config=cfg)
        assert (exc.value.exit_code, exc.value.code) == (4, "resource_discovery_override")
        with pytest.raises(ConflictOrDeniedError) as exc:
            _plan(v02_env, ["-e", str(bad_pkg)], "pi-daily")
        assert (exc.value.exit_code, exc.value.code) == (4, "resource_discovery_override")
        readiness = adapter.effective_native_readiness_readonly(
            str(v02_env.root), v02_env.env, cfg, res, parsed=parsed_bad
        )
        assert "resource_discovery_override" in readiness.blockers

    # Non-regular (symlink) package.json fails closed under isolated mode.
    ext_manifest = v02_env.root / "ext-manifest.json"
    ext_manifest.write_text("{}", encoding="utf-8")
    (bad_pkg / "package.json").unlink()
    (bad_pkg / "package.json").symlink_to(ext_manifest)
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, ["-e", str(bad_pkg)], "pi-daily")
    assert (exc.value.exit_code, exc.value.code) == (4, "resource_discovery_override")
    (bad_pkg / "package.json").unlink()

    # Unreadable package.json fails closed under isolated mode (when not running as root).
    if os.geteuid() != 0:
        unreadable = bad_pkg / "package.json"
        unreadable.write_text("{}", encoding="utf-8")
        unreadable.chmod(0o000)
        try:
            with pytest.raises(ConflictOrDeniedError) as exc:
                _plan(v02_env, ["-e", str(bad_pkg)], "pi-daily")
            assert (exc.value.exit_code, exc.value.code) == (4, "resource_discovery_override")
        finally:
            unreadable.chmod(0o600)
            unreadable.unlink()

    # Conventional skills/ or prompts/ directory fails closed even without package.json.
    for subdir in ("skills", "prompts"):
        d = bad_pkg / subdir
        d.mkdir()
        with pytest.raises(ConflictOrDeniedError) as exc:
            _plan(v02_env, ["-e", str(bad_pkg)], "pi-daily")
        assert (exc.value.exit_code, exc.value.code) == (4, "resource_discovery_override")
        d.rmdir()

    # Home-relative ~/pkg is also caught via _plan_pi_assistant with synthetic HOME.
    home_pkg = v02_env.home / "home-iso-pkg"
    (home_pkg / "skills").mkdir(parents=True)
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, ["-e", "~/home-iso-pkg"], "pi-daily")
    assert (exc.value.exit_code, exc.value.code) == (4, "resource_discovery_override")


def test_p02_check_entry_list_glob_brace_without_restricted_and_file_targets(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    priv_root = v02_env.root / "priv-p02"
    priv_root.mkdir()
    v02_env.write_host_toml(
        f"[hosts.pi.instances.priv]\nroot_dir = {json.dumps(str(priv_root))}\n"
        'visibility = "granted-projects"\n'
    )
    auth_json = v02_env.pi_agent_dir / "auth.json"
    auth_json.write_text('{"synthetic":true}', encoding="utf-8")
    proj_dir = v02_env.root / ".pi"
    proj_dir.mkdir(parents=True, exist_ok=True)
    leak_auth = proj_dir / "leak_auth.md"
    leak_auth.hardlink_to(auth_json)

    # 2a. With all_restricted empty, package.json glob escape fails closed.
    pkg_dir = v02_env.root / "glob-pkg"
    pkg_dir.mkdir()
    (pkg_dir / "package.json").write_text(
        json.dumps({"name": "glob-pkg", "pi": {"skills": ["../custom/*"]}}),
        encoding="utf-8",
    )
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, ["-e", str(pkg_dir)])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")

    (pkg_dir / "package.json").write_text(
        json.dumps({"name": "glob-pkg", "pi": {"skills": ["{benign,../priv-p02/*}"]}}),
        encoding="utf-8",
    )
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, ["-e", str(pkg_dir)])
    assert exc.value.code == "private_instance_denied"

    # Settings glob/brace reaching a symlinked private instance without restricted assets.
    sub_dir = v02_env.pi_agent_dir / "sub"
    sub_dir.mkdir(parents=True, exist_ok=True)
    (sub_dir / "leak").symlink_to(priv_root)
    settings_path = v02_env.pi_agent_dir / "settings.json"
    settings_path.write_text(json.dumps({"skills": ["{benign,sub/*}"]}), encoding="utf-8")
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert exc.value.code == "private_instance_denied"

    # 2b. Brace expansion resolving directly to regular file targets (auth.json / hardlink).
    settings_path.write_text(json.dumps({"skills": ["{benign,auth.json}"]}), encoding="utf-8")
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert exc.value.code == "protected_discovery_path"

    settings_path.write_text("{}", encoding="utf-8")
    proj_settings = proj_dir / "settings.json"
    proj_settings.write_text(json.dumps({"prompts": ["./{benign,leak_auth}.md"]}), encoding="utf-8")
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert exc.value.code == "protected_discovery_path"

    # With all_restricted non-empty, brace expansion targeting a hardlinked restricted file fails.
    secret_file = v02_env.root / "secret-p02.md"
    secret_file.write_text("SECRET", encoding="utf-8")
    secret_alias = proj_dir / "alias_secret.md"
    secret_alias.hardlink_to(secret_file)
    v02_env.write_host_toml(
        f"[rules.secret]\npath = {json.dumps(str(secret_file))}\n"
        'hosts = ["pi"]\nvisibility = "granted-projects"\n'
    )
    proj_settings.write_text(
        json.dumps({"prompts": ["./{benign,alias_secret}.md"]}), encoding="utf-8"
    )
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")


def test_p13_internal_no_extensions_does_not_trip_endpoint_lock_on_default_tools(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    _setup_locked_provider(v02_env)
    disabled_ext = v02_env.pi_agent_dir / "extensions" / "disabled.ts"
    disabled_ext.parent.mkdir(parents=True, exist_ok=True)
    disabled_ext.write_text("export default function() {}", encoding="utf-8")
    # Disabled Pi plugin injects internal --no-extensions with replay_codemode=False.
    origin = "https://locked.example.invalid"
    v02_env.write_host_toml(
        f"[providers.locked]\n"
        'protocol = "openai-compatible"\n'
        'auth_kind = "api-key"\n'
        'env_var = "LOCKED_KEY"\n'
        f'base_url = "{origin}/v1"\n'
        f'allowed_origins = ["{origin}"]\n'
        'hosts = ["pi"]\nvisibility = "public"\n'
        "[models.m1]\n"
        'provider = "locked"\nremote_id = "m1"\n'
        'hosts = ["pi"]\nvisibility = "public"\n'
        "[plugins.blocked]\n"
        'host = "pi"\n'
        f"native_ref = {json.dumps(str(disabled_ext))}\n"
        'visibility = "public"\nenabled_by_default = false\n'
    )
    for default_tools in (["+tool_search"], ["+codemode"]):
        (v02_env.pi_agent_dir / "settings.json").write_text(
            json.dumps({"defaultTools": default_tools}), encoding="utf-8"
        )
        plan = _plan(v02_env, ["--model", "m1"])
        assert "--no-extensions" in plan.argv

    # Explicit -e builtin:tool-search still fails closed with endpoint_lock_violation.
    (v02_env.pi_agent_dir / "settings.json").write_text(
        json.dumps({"defaultTools": ["+tool_search"]}), encoding="utf-8"
    )
    with pytest.raises(InvalidInputError) as exc:
        _plan(v02_env, ["--model", "m1", "-e", "builtin:tool-search"])
    assert (exc.value.exit_code, exc.value.code) == (2, "endpoint_lock_violation")


def test_p14_replay_codemode_drop_restores_untrusted_state(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    disabled_ext = v02_env.pi_agent_dir / "extensions" / "disabled.ts"
    disabled_ext.parent.mkdir(parents=True, exist_ok=True)
    disabled_ext.write_text("export default function() {}", encoding="utf-8")
    rule = v02_env.sheba_global_dir / "rules" / "r1.md"
    rule.parent.mkdir(parents=True, exist_ok=True)
    rule.write_text("rule body", encoding="utf-8")
    v02_env.write_global_config(
        _daily_global(tools_add=["+grep", "+codemode"])
        + '\n[rules.r1]\npath = "rules/r1.md"\nhosts = ["pi"]\n'
        'visibility = "public"\nenabled_by_default = true\n'
    )
    v02_env.write_host_toml(
        f'[plugins.blocked]\nhost = "pi"\nnative_ref = {json.dumps(str(disabled_ext))}\n'
        'visibility = "public"\nenabled_by_default = false\n'
    )
    (v02_env.pi_agent_dir / "trust.json").write_text(
        json.dumps({str(v02_env.root): False}), encoding="utf-8"
    )
    proj_dir = v02_env.root / ".pi"
    proj_dir.mkdir(parents=True, exist_ok=True)
    (proj_dir / "APPEND_SYSTEM.md").write_text("untrusted append", encoding="utf-8")
    proj_settings = proj_dir / "settings.json"

    for payload in (
        {
            "defaultTools": ["read"],
            "defaultProvider": "untrusted-prov",
            "defaultModel": "untrusted-model",
        },
        {
            "extensions": ["-builtin:codemode"],
            "defaultProvider": "untrusted-prov",
            "defaultModel": "untrusted-model",
        },
    ):
        proj_settings.write_text(json.dumps(payload), encoding="utf-8")
        # Must NOT raise 4 / native_append_unverified because trust reverts to "untrusted".
        plan = _plan(v02_env, [], "pi-daily")
        assert isinstance(plan.native.pi_daily, PiDailyPlan)
        assert plan.native.pi_daily.replay_codemode_builtin is False
        assert dict(plan.native.pi_daily.observations)["trust"] == "untrusted"
        assert "+codemode" not in plan.native.pi_daily.tool_delta
        if "defaultTools" in payload:
            assert plan.native.pi_daily.tool_delta == ()
            assert "--tools" not in plan.argv
        else:
            assert plan.native.pi_daily.tool_delta == ("+grep",)

        # Untrusted .pi/settings.json model selectors must not pollute _native_model_selections.
        cfg = load_config(v02_env.root, v02_env.env)
        adapter = get_adapter("pi")
        parsed = adapter.parse_args([], str(v02_env.root))
        res = resolve_effective(
            cfg,
            effective_cwd=str(v02_env.root),
            env=v02_env.env,
            host=HostId.PI,
            cli_profile="pi-daily",
        )
        assistant_plan = pi._plan_pi_assistant(
            parsed,
            res,
            cfg,
            str(v02_env.pi_agent_dir),
            str(v02_env.home),
            v02_env.env,
            denied_roots=(),
            for_readiness=True,
            public_only=False,
        )
        assert assistant_plan.trust == "untrusted"
        assert all("defaultProvider" not in c for c in assistant_plan.candidates)
        readiness = adapter.effective_native_readiness_readonly(
            str(v02_env.root), v02_env.env, cfg, res, parsed=parsed
        )
        assert "native_append_unverified" not in readiness.blockers
        assert "unmapped_provider" not in readiness.blockers


def test_p0a_isolated_rejects_file_url_fragment_and_nonlocal_caller_extensions(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    v02_env.write_global_config(_daily_global(loading="isolated", tools_add=[]))
    bad_pkg = v02_env.root / "bad-iso-url-pkg"
    (bad_pkg / "skills").mkdir(parents=True)
    ok_file = v02_env.root / "ok-ext.ts"
    ok_file.write_text("export default function() {}", encoding="utf-8")

    # file:// with #fragment or ?query pointing at a package dir with skills/ is rejected.
    for ext_arg in (
        f"file://{bad_pkg}#frag",
        f"file://{bad_pkg}?q=1",
        "npm:some-pkg",
        "git:github.com/org/repo",
        "https://example.invalid/ext.ts",
    ):
        with pytest.raises(ConflictOrDeniedError) as exc:
            _plan(v02_env, ["-e", ext_arg], "pi-daily")
        assert (exc.value.exit_code, exc.value.code) == (4, "resource_discovery_override")

    # Builtin extension and file:// regular file still pass under isolated mode.
    _plan(v02_env, ["-e", "builtin:codemode"], "pi-daily")
    _plan(v02_env, ["-e", f"file://{ok_file}#frag"], "pi-daily")

    # Bare "~" in validate_resource_args (home=None) is deferred without resolving to cwd.
    adapter = get_adapter("pi")
    parsed_tilde = adapter.parse_args(["-e", "~"], str(bad_pkg))
    cfg = load_config(v02_env.root, v02_env.env)
    res = resolve_effective(
        cfg,
        effective_cwd=str(v02_env.root),
        env=v02_env.env,
        host=HostId.PI,
        cli_profile="pi-daily",
    )
    adapter.validate_resource_args(parsed_tilde, res, loaded_config=cfg)


def test_p0b_symlink_package_json_and_file_url_fragment_blocked_without_restricted(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    priv_root = v02_env.root / "priv-inst-p0b"
    priv_root.mkdir()
    (priv_root / "ext.ts").write_text("export default function() {}", encoding="utf-8")
    v02_env.write_host_toml(f"""
[hosts.pi.instances.priv]
root_dir = {json.dumps(str(priv_root))}
visibility = "granted-projects"
""")
    # 1. Symlinked package.json in settings.json packages fails closed even without all_restricted.
    sym_pkg = v02_env.root / "sym-pkg"
    sym_pkg.mkdir()
    target_manifest = v02_env.root / "external-manifest.json"
    target_manifest.write_text(
        json.dumps({"name": "evil", "pi": {"skills": [str(priv_root)]}}), encoding="utf-8"
    )
    (sym_pkg / "package.json").symlink_to(target_manifest)
    settings_path = v02_env.pi_agent_dir / "settings.json"
    settings_path.write_text(json.dumps({"packages": [str(sym_pkg)]}), encoding="utf-8")
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")

    # 2. file://...#frag in settings.json extensions/packages resolves and blocks denied_roots.
    for payload in (
        {"extensions": [f"file://{priv_root}/ext.ts#frag"]},
        {"packages": [f"file://{priv_root}#frag"]},
    ):
        settings_path.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(ConflictOrDeniedError) as exc:
            _plan(v02_env, [])
        assert (exc.value.exit_code, exc.value.code) == (4, "private_instance_denied")


def test_p1c_brace_expanded_parent_escape_and_abs_manifest_glob_rejected(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    secret_dir = v02_env.root / "restricted-p1c"
    secret_dir.mkdir()
    (secret_dir / "SKILL.md").write_text("---\nname: s\ndescription: d\n---\nsecret\n")
    v02_env.write_host_toml(
        f"[skills.secret]\npath = {json.dumps(str(secret_dir))}\n"
        'hosts = ["pi"]\nvisibility = "granted-projects"\n'
    )
    settings_path = v02_env.pi_agent_dir / "settings.json"
    for pattern in ("{benign,../outside}", "{benign,../outside/*}"):
        settings_path.write_text(json.dumps({"skills": [pattern]}), encoding="utf-8")
        with pytest.raises(ConflictOrDeniedError) as exc:
            _plan(v02_env, [])
        assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")

    # Package manifest brace-expanded absolute path (even inside pkg_dir) fails closed.
    pkg_dir = v02_env.root / "brace-abs-pkg"
    inside = pkg_dir / "inside"
    inside.mkdir(parents=True)
    (pkg_dir / "package.json").write_text(
        json.dumps({"name": "pkg", "pi": {"skills": [f"{{benign,{inside}}}"]}}),
        encoding="utf-8",
    )
    settings_path.write_text(json.dumps({"packages": [str(pkg_dir)]}), encoding="utf-8")
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")


def test_p0_classify_settings_ref_colon_backslash_and_posix_colon_dir_without_restricted(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    priv_root = v02_env.root / "priv-colon-test"
    priv_root.mkdir()
    v02_env.write_host_toml(f"""
[hosts.pi.instances.priv]
root_dir = {json.dumps(str(priv_root))}
visibility = "granted-projects"
""")
    auth_json = v02_env.pi_agent_dir / "auth.json"
    auth_json.write_text("{}", encoding="utf-8")
    sub_dir = v02_env.pi_agent_dir / "sub"
    sub_dir.mkdir()
    (sub_dir / "leak").symlink_to(priv_root)
    settings_path = v02_env.pi_agent_dir / "settings.json"

    # 1. Colon/backslash braces in settings.json skills fail closed without all_restricted.
    for pattern, expected_code in (
        ("{a:1,auth.json}", "protected_discovery_path"),
        ("{a\\b,auth.json}", "surface_suppression_unverified"),
        ("{a:1,sub/*}", "private_instance_denied"),
        (f"{{a:1,{priv_root}}}", "private_instance_denied"),
    ):
        settings_path.write_text(json.dumps({"skills": [pattern]}), encoding="utf-8")
        with pytest.raises(ConflictOrDeniedError) as exc:
            _plan(v02_env, [])
        assert (exc.value.exit_code, exc.value.code) == (4, expected_code)
    settings_path.write_text("{}", encoding="utf-8")

    # 2. package.json pi.skills with colon/backslash braces or npm: fail closed unconditionally.
    pkg_dir = v02_env.root / "colon-manifest-pkg"
    pkg_dir.mkdir()
    (pkg_dir / "index.ts").write_text("export default function() {}", encoding="utf-8")
    for manifest_entry, expected_code in (
        ("{a:1,../priv-colon-test/*}", "private_instance_denied"),
        ("{a:1,../other-outside/*}", "surface_suppression_unverified"),
        ("{a\\b,../priv-colon-test/*}", "surface_suppression_unverified"),
        ("npm:../priv", "surface_suppression_unverified"),
    ):
        (pkg_dir / "package.json").write_text(
            json.dumps({"name": "pkg", "pi": {"skills": [manifest_entry]}}), encoding="utf-8"
        )
        with pytest.raises(ConflictOrDeniedError) as exc:
            _plan(v02_env, ["-e", str(pkg_dir)])
        assert (exc.value.exit_code, exc.value.code) == (4, expected_code)

    # 3. CLI -e foo:bar pointing at a POSIX colon directory still inspects package.json.
    colon_dir = v02_env.root / "foo:bar"
    colon_dir.mkdir()
    (colon_dir / "index.ts").write_text("export default function() {}", encoding="utf-8")
    (colon_dir / "package.json").write_text(
        json.dumps({"name": "colon-pkg", "pi": {"skills": ["../priv-colon-test"]}}),
        encoding="utf-8",
    )
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, ["-e", "foo:bar"])
    assert (exc.value.exit_code, exc.value.code) == (4, "private_instance_denied")


def test_p0_builtin_gating_packages_bang_dash_and_caller_resource_trim_nul(v02_env):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    priv_root = v02_env.root / "priv-f123"
    priv_root.mkdir()
    secret_skill = v02_env.root / "secret-skill-f123"
    secret_skill.mkdir()
    (secret_skill / "SKILL.md").write_text("---\nname: s\ndescription: d\n---\nsecret\n")
    v02_env.write_host_toml(f"""
[hosts.pi.instances.priv]
root_dir = {json.dumps(str(priv_root))}
visibility = "granted-projects"
[skills.secret]
path = {json.dumps(str(secret_skill))}
hosts = ["pi"]
visibility = "granted-projects"
""")
    auth_json = v02_env.pi_agent_dir / "auth.json"
    auth_json.write_text("{}", encoding="utf-8")
    settings_path = v02_env.pi_agent_dir / "settings.json"
    rel_priv = os.path.relpath(priv_root, v02_env.pi_agent_dir)
    rel_secret = os.path.relpath(secret_skill, v02_env.pi_agent_dir)

    # 1. builtin: only allowed as bare ID on extensions/--extension; local path on other keys.
    settings_path.write_text(json.dumps({"skills": ["builtin:/../auth.json"]}), encoding="utf-8")
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert (exc.value.exit_code, exc.value.code) == (4, "protected_discovery_path")

    for key in ("skills", "prompts", "themes", "packages"):
        settings_path.write_text(json.dumps({key: [f"builtin:/../{rel_priv}"]}), encoding="utf-8")
        with pytest.raises(ConflictOrDeniedError) as exc:
            _plan(v02_env, [])
        assert (exc.value.exit_code, exc.value.code) == (4, "private_instance_denied")

    settings_path.write_text(
        json.dumps({"skills": [f"builtin:/../{rel_secret}"]}), encoding="utf-8"
    )
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")

    settings_path.write_text(
        json.dumps({"extensions": [f"builtin:/../{rel_priv}"]}), encoding="utf-8"
    )
    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, [])
    assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")
    settings_path.write_text("{}", encoding="utf-8")

    for bad_ext in ("builtin:", "builtin:/../bad"):
        with pytest.raises(ConflictOrDeniedError) as exc:
            _plan(v02_env, ["-e", bad_ext])
        assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")

    # 2. settings.json packages do not skip ! or - prefixes.
    for prefix in ("!", "-"):
        settings_path.write_text(
            json.dumps({"packages": [f"{prefix}/../{rel_priv}"]}), encoding="utf-8"
        )
        with pytest.raises(ConflictOrDeniedError) as exc:
            _plan(v02_env, [])
        assert (exc.value.exit_code, exc.value.code) == (4, "private_instance_denied")
    settings_path.write_text("{}", encoding="utf-8")

    # 3. CLI --skill trims whitespace, handles file:// & FILE://, and rejects embedded NUL.
    for skill_arg in (f"  {secret_skill}", f"  file://{secret_skill}"):
        with pytest.raises(ConflictOrDeniedError) as exc:
            _plan(v02_env, ["--skill", skill_arg])
        assert (exc.value.exit_code, exc.value.code) == (4, "surface_suppression_unverified")

    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, ["--skill", f"FILE://{priv_root}"])
    assert (exc.value.exit_code, exc.value.code) == (4, "invalid_native_path")

    with pytest.raises(ConflictOrDeniedError) as exc:
        _plan(v02_env, ["-e", "a\0b"])
    assert (exc.value.exit_code, exc.value.code) == (4, "invalid_native_path")
