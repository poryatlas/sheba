from __future__ import annotations

import os
from dataclasses import replace
from pathlib import Path

import pytest

from conftest import init_git_repo
from sheba import starters
from sheba.config import load_config, merge_preferences
from sheba.hosts._pi_catalog import bundled_model_details
from sheba.presets.planning import with_profile
from sheba.types import (
    CloneOverride,
    HostId,
    InvalidInputError,
    MissingBindingError,
    SourceLayer,
    StateIOError,
)


def test_standard_starter_is_candidate_only():
    kit = starters.load_standard_starter()
    config = kit.global_config
    assert not config.providers and not config.models
    assert config.default_host is config.default_model is None
    assert config.default_profiles == {}
    assert set(config.profiles) == {
        f"{host}-{flavor}" for host in ("pi", "codex", "agy") for flavor in ("clean", "daily")
    }
    assert set(config.model_templates) == set(kit.catalog.models)
    assert len(config.model_templates) == 5
    for name, model in kit.catalog.models.items():
        assert config.model_templates[name].remote_id in {
            row[0] for row in bundled_model_details(model.provider)
        }


@pytest.mark.parametrize(
    ("section", "error"),
    [
        ('[defaults]\nunknown = "x"', InvalidInputError),
        ('[defaults.profiles]\nunknown = "x"', InvalidInputError),
        ("[defaults.profiles]\npi = false", InvalidInputError),
        ('[defaults.profiles]\npi = "missing"', MissingBindingError),
        ('[defaults.profiles]\ncodex = "pi-daily"', MissingBindingError),
        ('[profiles.pi-daily.pi]\nicons = "plain"', InvalidInputError),
        ('[profiles.pi-daily.pi]\nguardrails = "true"', InvalidInputError),
        ("[profiles.pi-clean.pi]\nguardrails = true", InvalidInputError),
    ],
)
@pytest.mark.parametrize("machine", [False, True])
def test_trusted_starter_schema_is_closed(hermetic_env, section, error, machine):
    kit = starters.load_standard_starter()
    henv = hermetic_env
    if machine:
        henv.write_global_config(kit.global_bytes.decode())
        henv.write_host_toml("schema_version = 1\n" + section)
    else:
        henv.write_global_config(kit.global_bytes.decode() + "\n" + section)
    with pytest.raises(error):
        load_config(str(henv.root), henv.env)


def test_default_profile_precedence_and_preset(hermetic_env):
    henv = hermetic_env
    repo = init_git_repo(henv.root / "repo", env=henv.env)
    henv.write_global_config(
        starters.load_standard_starter()
        .global_bytes.decode()
        .replace("# guardrails = false", "guardrails = true")
        + '\n[defaults]\nhost = "pi"\n[defaults.profiles]\npi = "pi-clean"\n'
    )
    henv.write_host_toml(
        'schema_version = 1\n[defaults.profiles]\npi = "pi-daily"\n'
        "[hosts.pi.instances.preset-test]\n"
        f'root_dir = "{henv.pi_agent_dir}"\nvisibility = "public"\n'
    )

    def preferences(**kwargs):
        config = load_config(str(repo), henv.env, worktree_root=str(repo))
        return merge_preferences(config, **kwargs)

    merged = preferences()
    assert merged.profile.name == "pi-daily"
    assert merged.profile.pi.guardrails is True
    assert merged.provenance["profile"].source_field == "defaults.profiles.pi"
    assert merged.provenance["profile"].source_layer is SourceLayer.MACHINE
    assert merged.provenance["host"].source_layer is SourceLayer.GLOBAL
    assert merged.opt_in_sources_for_profile == {SourceLayer.MACHINE}
    project = repo / "sheba.toml"
    project.write_text('schema_version = 1\ndefault_profile = "pi-clean"\n')
    assert preferences().profile.name == "pi-clean"
    with project.open("a") as stream:
        stream.write('[hosts.pi]\nprofile = "pi-daily"\n')
    assert preferences().profile.name == "pi-daily"
    assert preferences(cli_profile="pi-clean").profile.name == "pi-clean"

    config = load_config(str(repo), henv.env, worktree_root=str(repo))
    clone_id = "a" * 32
    clone = CloneOverride(clone_id, profile="pi-clean")
    config = replace(
        config,
        machine_config=replace(config.machine_config, clone_overrides={clone_id: clone}),
    )
    clone_preferences = merge_preferences(config, verified_clone_id=clone_id)
    assert clone_preferences.profile.name == "pi-clean"
    assert clone_preferences.provenance["profile"].source_layer is SourceLayer.MACHINE_CLONE

    config = with_profile(config, HostId.PI, "pi-lite", "preset-test")
    preset = merge_preferences(
        config, host=HostId.PI, cli_profile="pi-lite", verified_clone_id=clone_id
    )
    assert preset.profile.name == "pi-lite"
    assert preset.profile.pi is None


@pytest.mark.parametrize(
    "fault",
    [
        "missing",
        "malformed",
        "hardlink",
        "symlink",
        "root-link",
        "empty-catalog",
        "empty-example",
        "unknown-remote",
        "unknown-remote-override",
        "dangling-profile-model",
    ],
)
def test_starter_assets_are_fail_closed(tmp_path, monkeypatch, fault):
    kit = starters.load_standard_starter()
    root = tmp_path / "standard-v1"
    for path, data in (
        ("global/config.toml", kit.global_bytes),
        ("catalog.toml", kit.catalog_bytes),
        ("examples/private-gateway.toml", kit.private_gateway_bytes),
    ):
        asset = root / path
        asset.parent.mkdir(parents=True, exist_ok=True)
        asset.write_bytes(data)
    alias = tmp_path / "aliased"
    catalog = root / "catalog.toml"
    if fault == "malformed":
        catalog.write_text("[")
    elif fault == "empty-catalog":
        catalog.write_text("")
    elif fault == "empty-example":
        (root / "examples/private-gateway.toml").write_text("")
    elif fault == "unknown-remote":
        config = root / "global/config.toml"
        config.write_text(config.read_text().replace("claude-sonnet-4-6", "unknown-model"))
    elif fault == "unknown-remote-override":
        catalog.write_text(
            catalog.read_text().replace(
                'template = "pi-sonnet"', 'template = "pi-sonnet"\nremote_id = "unknown-model"'
            )
        )
    elif fault == "dangling-profile-model":
        config = root / "global/config.toml"
        config.write_text(
            config.read_text().replace(
                "[profiles.pi-clean]", '[profiles.pi-clean]\ndefault_model = "unknown-model"'
            )
        )
    elif fault == "hardlink":
        os.link(catalog, alias)
    elif fault == "symlink":
        catalog.rename(alias)
        catalog.symlink_to(alias)
    elif fault == "root-link":
        root.rename(alias)
        root.symlink_to(alias, target_is_directory=True)
    else:
        catalog.unlink()
    monkeypatch.setattr(starters, "_starter_root", lambda: Path(root))
    with pytest.raises(StateIOError, match="starter assets") as error:
        starters.load_standard_starter()
    assert error.value.exit_code == 6


@pytest.mark.parametrize("target", ["model", "provider", "instance", "plugin", "skill"])
def test_default_profile_does_not_opt_in_to_private_bindings(hermetic_env, target):
    from sheba.policy import resolve_effective

    henv = hermetic_env

    def visibility(item):
        return "project-opt-in" if item == target else "public"

    henv.write_host_toml(f'''schema_version = 1
[defaults.profiles]
pi = "daily"

[profiles.daily]
host = "pi"
default_model = "fixture"
instance_id = "fixture"
plugins_enable = ["fixture"]
skills = ["fixture"]

[models.fixture]
provider = "fixture"
remote_id = "fixture"
visibility = "{visibility("model")}"

[providers.fixture]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://fixture.example.invalid/v1"
visibility = "{visibility("provider")}"

[hosts.pi.instances.fixture]
root_dir = "{henv.pi_agent_dir}"
visibility = "{visibility("instance")}"

[plugins.fixture]
host = "pi"
native_ref = "ext:fixture"
visibility = "{visibility("plugin")}"

[skills.fixture]
path = "fixture"
visibility = "{visibility("skill")}"
''')
    fixture = henv.sheba_config_dir / "fixture"
    fixture.mkdir()
    (fixture / "SKILL.md").write_text("---\nname: fixture\ndescription: Fixture\n---\n")
    config = load_config(str(henv.root), henv.env)
    params = dict(effective_cwd=str(henv.root), env=henv.env, raise_on_denied=False)
    implicit = resolve_effective(config, **params)
    assert implicit.authorization_verdict == "denied"
    explicit = resolve_effective(config, cli_profile="daily", **params)
    assert explicit.authorization_verdict == "allowed"


def test_sdist_allowlists_only_packaged_starter_files(tmp_path):
    import shutil
    import subprocess
    from tarfile import open as open_tar

    checkout = Path(__file__).resolve().parents[1]
    copy = tmp_path / "checkout"
    copy.mkdir()
    for name in ("pyproject.toml", "README.md"):
        shutil.copyfile(checkout / name, copy / name)
    shutil.copytree(checkout / "starters", copy / "starters")
    shutil.copytree(checkout / "assets" / "pi-themes", copy / "assets" / "pi-themes")
    shutil.copytree(
        checkout / "src" / "sheba" / "data" / "pi-daily" / "v1",
        copy / "src" / "sheba" / "data" / "pi-daily" / "v1",
    )
    (copy / "starters" / "standard-v1" / "examples" / "stray.txt").write_text("stray")
    (copy / "starters" / "unrelated.toml").write_text("stray")
    uv = shutil.which("uv")
    assert uv is not None
    dist = tmp_path / "dist"
    result = subprocess.run(
        [uv, "build", "--offline", "--sdist", "--out-dir", str(dist)],
        cwd=copy,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    (sdist,) = dist.glob("*.tar.gz")
    with open_tar(sdist) as archive:
        assert {
            member.name.split("/", 1)[1]
            for member in archive.getmembers()
            if member.isfile() and "/starters/" in member.name
        } == {
            "starters/standard-v1/global/config.toml",
            "starters/standard-v1/catalog.toml",
            "starters/standard-v1/examples/private-gateway.toml",
        }


def test_v031_surface_explicit_short_names_and_implicit_sources(hermetic_env):
    from sheba.config import resolve_profile_selector

    hermetic_env.write_global_config("""
schema_version = 1
[defaults]
host = "codex"
[defaults.profiles]
codex = "daily"
[profiles.daily]
host = "codex"
[profiles.codex-daily]
host = "codex"
[profiles.clean]
host = "codex"
[profiles.pi-daily]
host = "pi"
""")
    config = load_config(hermetic_env.root, hermetic_env.env)
    assert resolve_profile_selector(config, HostId.CODEX, "clean", allow_short=True) == "clean"
    assert resolve_profile_selector(config, HostId.CODEX, "daily", allow_short=False) == "daily"
    implicit = merge_preferences(config, allow_short_profile=True)
    explicit = merge_preferences(config, cli_profile="daily", allow_short_profile=True)
    assert implicit.profile_name == "daily" and explicit.profile_name == "codex-daily"
    assert implicit.provenance["profile"].source_layer is SourceLayer.GLOBAL
    assert explicit.provenance["profile"].source_layer is SourceLayer.CLI
    with pytest.raises(MissingBindingError):
        resolve_profile_selector(config, HostId.CODEX, "pi-daily", allow_short=True)


def test_v031_surface_winning_profile_bypasses_invalid_lower_default(hermetic_env):
    hermetic_env.write_global_config("""
schema_version = 1
[defaults.profiles]
pi = "missing"
[profiles.pi-daily]
host = "pi"
""")
    with pytest.raises(MissingBindingError):
        load_config(hermetic_env.root, hermetic_env.env)
    config = load_config(hermetic_env.root, hermetic_env.env, defer_profile_defaults=True)
    merged = merge_preferences(config, cli_profile="daily", allow_short_profile=True)
    assert merged.profile_name == "pi-daily"
    with pytest.raises(MissingBindingError):
        merge_preferences(config, allow_short_profile=True)
