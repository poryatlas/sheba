"""Pi Daily manifest verification is scoped to a single batch of assets."""

from shutil import copyfile
from unittest.mock import Mock

import pytest

from sheba import pi_daily_store
from sheba.config import load_config
from sheba.hosts import get_adapter, pi
from sheba.pi_daily import PI_DAILY_ENGINEERING_RULES_RELPATH, PI_DAILY_MANIFEST_RELPATH
from sheba.policy import resolve_effective
from sheba.types import ConflictOrDeniedError, ExitCode, HostId
from test_pi_daily_plan import _daily_global, _plan
from test_shims import _fake_host

_ASSETS = (
    PI_DAILY_ENGINEERING_RULES_RELPATH,
    "prompts/sheba-do.md",
    "prompts/sheba-review.md",
)


@pytest.fixture
def distribution(tmp_path, monkeypatch):
    source = pi_daily_store.pi_daily_distribution_root()
    root = tmp_path / "distribution"
    for relpath in (PI_DAILY_MANIFEST_RELPATH, *_ASSETS):
        target = root / relpath
        target.parent.mkdir(parents=True, exist_ok=True)
        copyfile(source / relpath, target)
    monkeypatch.setattr(pi_daily_store, "pi_daily_distribution_root", lambda: root)
    return root


@pytest.fixture
def distribution_calls(monkeypatch):
    read = Mock(wraps=pi_daily_store._read_distribution_file)
    parse = Mock(wraps=pi_daily_store.parse_pi_daily_manifest)
    monkeypatch.setattr(pi_daily_store, "_read_distribution_file", read)
    monkeypatch.setattr(pi_daily_store, "parse_pi_daily_manifest", parse)
    return read, parse


def _corrupt_bytes(raw: bytes) -> bytes:
    return bytes((raw[0] ^ 1,)) + raw[1:]


@pytest.mark.parametrize("phase", ["readiness", "projection"])
def test_static_assets_are_read_and_verified_once_per_phase(
    v02_env, monkeypatch, distribution, distribution_calls, phase
):
    _fake_host(v02_env, "pi", "pi 1.10.0")
    v02_env.write_global_config(
        _daily_global(
            tools_add=[], engineering_rules=True, prompt_templates=["sheba-do", "sheba-review"]
        )
    )
    sealed = Mock(wraps=pi_daily_store.verify_sealed_asset_readonly)
    monkeypatch.setattr(pi, "verify_sealed_asset_readonly", sealed)
    read, parse = distribution_calls
    expected_reads = [PI_DAILY_MANIFEST_RELPATH, *_ASSETS]

    def run_phase():
        if phase == "projection":
            return _plan(v02_env, profile="pi-daily").native.pi_daily, ()
        cwd = str(v02_env.root)
        config = load_config(cwd, v02_env.env)
        resolution = resolve_effective(
            config, effective_cwd=cwd, env=v02_env.env, host=HostId.PI, cli_profile="pi-daily"
        )
        adapter = get_adapter("pi")
        readiness = adapter.effective_native_readiness_readonly(
            cwd, v02_env.env, config, resolution, parsed=adapter.parse_args([], cwd)
        )
        return readiness.pi_daily, readiness.blockers

    plan, blockers = run_phase()
    assert "pi_daily_asset_invalid" not in blockers
    assert tuple(asset.relpath for asset in plan.static_assets) == _ASSETS
    assert [call.args[1] for call in read.call_args_list] == expected_reads
    assert parse.call_count == 1
    assert [call.args[1] for call in sealed.call_args_list] == (
        list(_ASSETS) if phase == "readiness" else []
    )

    last_asset = distribution / _ASSETS[-1]
    last_asset.write_bytes(_corrupt_bytes(last_asset.read_bytes()))
    if phase == "readiness":
        _, blockers = run_phase()
        assert "pi_daily_asset_invalid" in blockers
        assert [call.args[1] for call in sealed.call_args_list] == [*_ASSETS, *_ASSETS[:-1]]
    else:
        with pytest.raises(ConflictOrDeniedError) as exc:
            run_phase()
        assert exc.value.code == "pi_daily_asset_invalid"
        assert exc.value.exit_code is ExitCode.CONFLICT_OR_DENIED
    assert parse.call_count == 2
    assert [call.args[1] for call in read.call_args_list] == expected_reads * 2


def test_publication_batches_disk_reads_and_verifies_supplied_snapshots(
    v02_env, distribution, distribution_calls
):
    read, parse = distribution_calls
    first, *rest = _ASSETS
    source = distribution / first
    snapshot = source.read_bytes()
    corrupt = _corrupt_bytes(snapshot)
    source.write_bytes(corrupt)

    paths = pi_daily_store.publish_public_assets_locked(
        v02_env.sheba_state_dir, _ASSETS, env=v02_env.env, snapshots={first: snapshot}
    )
    assert tuple(paths) == _ASSETS
    assert paths[first].read_bytes() == snapshot
    assert [call.args[1] for call in read.call_args_list] == [PI_DAILY_MANIFEST_RELPATH, *rest]
    assert parse.call_count == 1

    fresh_state = v02_env.root / "fresh-state"
    with pytest.raises(ConflictOrDeniedError) as exc:
        pi_daily_store.publish_public_assets_locked(
            fresh_state, _ASSETS, env=v02_env.env, snapshots={first: corrupt}
        )
    assert exc.value.code == "pi_daily_asset_invalid"
    assert str(exc.value) == "Pi Daily snapshot digest mismatch"
    assert parse.call_count == 1
    assert not fresh_state.exists()
