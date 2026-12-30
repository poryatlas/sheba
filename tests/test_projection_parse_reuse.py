"""Launch reuses only a strictly decoded index within the current state lock."""

from __future__ import annotations

import os
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from sheba import safeio, shims
from sheba.resources import projections
from sheba.types import ProjectionGenerationState, ProjectionIndex
from test_sync_recover import _projection_generation, _projection_plan, _projection_rule


@pytest.mark.parametrize(
    ("change", "reason", "decodes", "tree_checks"),
    [
        ("unchanged", None, 1, 2),
        ("same-length replacement", None, 2, 2),
        ("same-length corruption", "invalid_projection_schema", 2, 1),
        ("unsafe index mode", "unsafe_projection_index_file", 1, 1),
        ("unsafe output", "unsafe_projection_output", 1, 2),
        ("noncanonical index", None, 2, 2),
    ],
)
def test_launch_revalidates_fresh_index_and_tree(
    v02_env,
    worktree_fixtures,
    codex_resource_capabilities,
    monkeypatch: pytest.MonkeyPatch,
    change: str,
    reason: str | None,
    decodes: int,
    tree_checks: int,
) -> None:
    env, repo = v02_env, worktree_fixtures.main
    env.write_global_config('[rules.notes]\ntext = "Public notes"\nenabled_by_default = true\n')
    state_dir = env.sheba_state_dir
    index_path = state_dir / "v1/projections.json"
    exec_host = Mock()
    monkeypatch.setattr(shims, "_exec_host", exec_host)

    def launch() -> None:
        with patch.dict(os.environ, env.env, clear=True):
            shims.launch_host("codex", None, [], env.env, repo, effective_uid_fn=lambda: 1001)

    launch()
    exec_host.assert_called_once()
    exec_host.reset_mock()
    index = projections.load_projection_index_readonly(state_dir)
    assert index is not None
    (old,) = index.generations
    if change == "noncanonical index":
        index_path.write_bytes(index_path.read_bytes() + b" ")
    raw = index_path.read_bytes()
    stamp = index_path.stat()
    reconcile = projections.reconcile_projections_locked

    def reconcile_then_change(*args, **kwargs):
        result = reconcile(*args, **kwargs)
        if change == "same-length replacement":
            new = replace(index, generations=(replace(old, host_version="0.179.1"),))
            changed = projections.serialize_projection_index(new)
        elif change == "same-length corruption":
            changed = raw.replace(b'"schema_version":1', b'"schema_version":2')
        elif change == "unsafe index mode":
            index_path.chmod(0o640)
            return result
        elif change == "unsafe output":
            output = next(out for out in old.outputs if out.relative_path.startswith("items/"))
            root = state_dir / "projected" / projections.canonical_rel_gen_dir(old)
            (root / output.relative_path).chmod(0o644)
            return result
        else:
            return result

        assert len(changed) == len(raw) and changed != raw
        safeio.atomic_write_bytes(state_dir, "v1/projections.json", changed)
        os.utime(index_path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        return result

    monkeypatch.setattr(projections, "reconcile_projections_locked", reconcile_then_change)
    with (
        patch.object(
            projections, "_read_projection_index", wraps=projections._read_projection_index
        ) as read,
        patch.object(
            projections, "decode_projection_index", wraps=projections.decode_projection_index
        ) as decode,
        patch.object(
            projections, "_verify_generation_tree", wraps=projections._verify_generation_tree
        ) as verify,
    ):
        if reason is None:
            launch()
            exec_host.assert_called_once()
        else:
            with pytest.raises(projections.ProjectionIndexError) as denied:
                launch()
            assert denied.value.reason == reason
            exec_host.assert_not_called()
    assert read.call_count == 2
    assert decode.call_count == decodes
    assert [call.args[2] for call in verify.call_args_list].count(old) == (
        1 if change == "same-length replacement" else tree_checks
    )
    assert verify.call_count == tree_checks
    if change == "same-length replacement":
        published = projections.load_projection_index_readonly(state_dir)
        assert published is not None
        assert published.generations[0].host_version == "0.179.1"


@pytest.mark.parametrize("present", [False, True], ids=["absent", "explicit-empty"])
def test_projection_parse_reuse_is_scoped_even_for_empty_index(
    tmp_path: Path, present: bool
) -> None:
    state_dir = tmp_path / "sheba"
    inputs = (_projection_rule(1),)
    gen = _projection_generation(tmp_path, 1, inputs)
    empty = ProjectionIndex()
    with safeio.acquire_state_lock(state_dir):
        if present:
            projections.save_projection_index_locked(state_dir, empty)

    with patch.object(
        projections, "decode_projection_index", wraps=projections.decode_projection_index
    ) as decode:
        with (
            safeio.acquire_state_lock(state_dir),
            projections.projection_index_parse_reuse() as reuse,
        ):
            reconciled = projections.reconcile_projections_locked(
                state_dir, dict, index_parse_reuse=reuse
            )
            assert reconciled.index == empty
            assert (reuse._parsed is not None) is present
        assert reuse._parsed is None
        assert decode.call_count == int(present)
        with (
            safeio.acquire_state_lock(state_dir),
            projections.projection_index_parse_reuse() as reuse,
        ):
            reconciled = projections.reconcile_projections_locked(
                state_dir, dict, index_parse_reuse=reuse
            )
            assert reconciled.index == empty
            projections.publish_projection_locked(
                state_dir, gen, _projection_plan(inputs), index_parse_reuse=reuse
            )
    assert decode.call_count == 2 * int(present)


def test_projection_parse_reuse_discards_index_rewritten_by_reconcile(tmp_path: Path) -> None:
    state_dir = tmp_path / "sheba"
    inputs = (_projection_rule(1),)
    old = _projection_generation(tmp_path, 1, inputs)
    new = _projection_generation(tmp_path, 2, inputs)
    plan = _projection_plan(inputs)
    with safeio.acquire_state_lock(state_dir):
        live = projections.publish_projection_locked(state_dir, old, plan)
        retiring = replace(live, state=ProjectionGenerationState.RETIRING)
        projections.save_projection_index_locked(
            state_dir, ProjectionIndex(generations=(retiring,))
        )

    with (
        safeio.acquire_state_lock(state_dir),
        projections.projection_index_parse_reuse() as reuse,
        patch.object(
            projections, "decode_projection_index", wraps=projections.decode_projection_index
        ) as decode,
    ):
        reconciled = projections.reconcile_projections_locked(
            state_dir, dict, index_parse_reuse=reuse
        )
        assert reconciled.index == ProjectionIndex()
        # A later byte mismatch alone would also force a decode. Check invalidation now.
        assert reuse._parsed is None
        decode.reset_mock()
        published = projections.publish_projection_locked(
            state_dir, new, plan, index_parse_reuse=reuse
        )
        assert [call.args[0] for call in decode.call_args_list] == [
            projections.serialize_projection_index(reconciled.index)
        ]
    assert projections.load_projection_index_readonly(state_dir) == ProjectionIndex(
        generations=(published,)
    )
