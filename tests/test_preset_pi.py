import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest

from sheba._errors import ShebaError
from sheba.hosts.pi import verify_preset_instance
from sheba.presets.inventory import display_path, load_catalog

_CHECKOUT = Path(__file__).resolve().parents[1]
_RULE_PATH = "extensions/pi-permission-system/config.json"
_RULES = {
    "permission": {"*": "ask"},
    "authorizerChain": [],
    "permissionReviewLog": False,
    "debugLog": False,
}


def _write_json(path, data):
    raw = json.dumps(data).encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


@pytest.fixture
def pi_instance(tmp_path):
    root = tmp_path / "dedicated"
    cwd = tmp_path / "worktree" / "src"
    cwd.mkdir(parents=True)
    _write_json(root / "settings.json", {"packages": []})
    digest = _write_json(root / _RULE_PATH, _RULES)
    return root, cwd, digest


def test_dedicated_instance_preserves_project_context_and_negative_trust(pi_instance):
    root, cwd, digest = pi_instance
    context = cwd / "AGENTS.md"
    context.write_text("synthetic project instructions")
    _write_json(root / "trust.json", {str(cwd.parent): False})
    verify_preset_instance(root, str(cwd), digest)
    assert context.read_text() == "synthetic project instructions"


def test_only_the_expected_native_changelog_marker_is_inert(pi_instance):
    root, cwd, digest = pi_instance
    settings = root / "settings.json"
    marker = {"packages": [], "lastChangelogVersion": "1.10.0"}
    original = _write_json(settings, marker)
    before = settings.stat().st_mtime_ns
    verify_preset_instance(root, str(cwd), digest, host_version="1.10.0")
    assert settings.stat().st_mtime_ns == before
    assert hashlib.sha256(settings.read_bytes()).hexdigest() == original
    with pytest.raises(ShebaError):
        verify_preset_instance(root, str(cwd), digest)
    for change in (
        {"lastChangelogVersion": "1.10.1"},
        {"lastChangelogVersion": None},
        {"lastChangelogVersion": ["1.10.0"]},
        {"packages": ["npm:example"]},
        {"unknown": True},
    ):
        _write_json(settings, marker | change)
        with pytest.raises(ShebaError):
            verify_preset_instance(root, str(cwd), digest, host_version="1.10.0")


@pytest.mark.parametrize(
    "change",
    [
        "packages",
        "extension",
        "mcp",
        "trust",
        "parent-config",
        "session",
        "session-link",
        "rule-link",
        "rule-bytes",
        "rule-missing",
    ],
)
def test_instance_blockers_preserve_existing_files(pi_instance, change):
    root, cwd, digest = pi_instance
    if change == "packages":
        _write_json(root / "settings.json", {"packages": ["npm:synthetic"]})
    elif change == "extension":
        (root / "extensions" / "extra.ts").write_text("synthetic extension")
    elif change == "mcp":
        _write_json(root / "mcp.json", {"mcpServers": {}})
    elif change == "trust":
        _write_json(root / "trust.json", {str(cwd.parent): True})
    elif change == "parent-config":
        _write_json(cwd.parent / ".pi" / _RULE_PATH, _RULES)
    elif change == "session":
        _write_json(root / "settings.json", {"packages": [], "sessionDir": str(cwd)})
    elif change == "session-link":
        (root / "sessions").symlink_to(cwd, target_is_directory=True)
    elif change == "rule-link":
        previous = root / _RULE_PATH
        target = previous.rename(cwd / "fixture-rules.json")
        previous.symlink_to(target)
    elif change == "rule-bytes":
        _write_json(root / _RULE_PATH, _RULES | {"yoloMode": False})
    else:
        (root / _RULE_PATH).unlink()
    before = sorted((path.relative_to(root), path.lstat().st_mtime_ns) for path in root.rglob("*"))
    with pytest.raises(ShebaError):
        verify_preset_instance(root, str(cwd), digest)
    assert (
        sorted((path.relative_to(root), path.lstat().st_mtime_ns) for path in root.rglob("*"))
        == before
    )


@pytest.mark.parametrize(
    "update",
    [
        {"permission": {"*": "allow"}},
        {"permission": {"*": "ask", "write": "allow"}},
        {"authorizerChain": ["synthetic"]},
        {"permissionReviewLog": True},
        {"debugLog": 0},
        {"yoloMode": True},
        {"permissionDialogKeys": {"allow": "y"}},
    ],
)
def test_pinned_digest_does_not_enable_unsafe_manual_configuration(pi_instance, update):
    root, cwd, _ = pi_instance
    digest = _write_json(root / _RULE_PATH, _RULES | update)
    with pytest.raises(ShebaError):
        verify_preset_instance(root, str(cwd), digest)


def test_installed_wheel_loads_pi_catalog_and_exact_first_party_display(tmp_path):
    uv = shutil.which("uv")
    assert uv is not None, "uv is required for the wheel test"
    install = tmp_path / "install"
    wheel_dir = tmp_path / "dist"

    def run_uv(*args):
        run = subprocess.run(
            [uv, *args], cwd=_CHECKOUT, capture_output=True, text=True, check=False, timeout=60
        )
        assert run.returncode == 0, run.stderr

    run_uv("build", "--offline", "--wheel", "--out-dir", str(wheel_dir))
    (wheel,) = wheel_dir.glob("sheba-*.whl")
    with ZipFile(wheel) as archive:
        prefix = "sheba/presets/catalog/"
        assert {
            name.removeprefix(prefix) for name in archive.namelist() if name.startswith(prefix)
        } == {"pi-lite.json", "pi-footer.ts", "pi-footer-v2.ts"}
        assert (
            archive.read(f"{prefix}pi-footer.ts")
            == display_path(load_catalog("pi-lite").recipe("pi-lite", "1")).read_bytes()
        )
        assert any(name.endswith("/licenses/LICENSE") for name in archive.namelist())
        assert not any(
            set(Path(name).parts)
            & {"node_modules", "host.toml", "auth.json", "trust.json", "sessions"}
            for name in archive.namelist()
        )
    run_uv("venv", "--offline", "--python", sys.executable, str(install))
    python = install / "bin" / "python"
    run_uv(
        "pip",
        "install",
        "--offline",
        "--no-build",
        "--no-deps",
        "--link-mode",
        "copy",
        "--python",
        str(python),
        str(wheel),
    )
    outside = tmp_path / "outside"
    outside.mkdir()
    run = subprocess.run(
        [
            python,
            "-I",
            "-B",
            "-c",
            """from sheba.presets.inventory import load_catalog, display_path
catalog = load_catalog('pi-lite')
assert not catalog.qualifications
assert display_path(catalog.recipe('pi-lite','2')).name == 'pi-footer-v2.ts'
print(display_path(catalog.recipe('pi-lite', '1')))
""",
        ],
        cwd=outside,
        env={"HOME": str(outside), "PATH": os.defpath},
        check=True,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert Path(run.stdout.strip()).is_relative_to(install)


@pytest.mark.parametrize("revision", ["1", "2"])
def test_footer_widths_events_and_disposal(tmp_path, revision):
    node = shutil.which("node")
    if node is None:
        pytest.skip("BLOCKED/unverified: Node.js is unavailable")
    resolver = tmp_path / "node_modules/@earendil-works/pi-tui"
    resolver.mkdir(parents=True)
    (resolver / "package.json").write_text('{"type":"module","exports":"./index.js"}')
    (resolver / "index.js").write_text("""
const width = (char) => /[\u3000-\u9fff]/.test(char) ? 2 : 1;
export const visibleWidth = (line) => [...line].reduce((total, char) => total + width(char), 0);
export function truncateToWidth(text, cells) {
  let result = '';
  for (const char of text) {
    if (visibleWidth(result + char) > cells) break;
    result += char;
  }
  return result;
}
""")
    filename = tmp_path / "footer.ts"
    shutil.copyfile(display_path(load_catalog("pi-lite").recipe("pi-lite", revision)), filename)
    run = subprocess.run(
        [node, "--input-type=module", "-"],
        cwd=tmp_path,
        env={"HOME": str(tmp_path), "PATH": os.defpath, "REVISION": revision},
        input=r"""
import assert from 'node:assert/strict';
import { visibleWidth } from '@earendil-works/pi-tui';
import activate from './footer.ts';
const handlers = new Map();
let redraws = 0;
let clearCount = 0;
let branch = '開始';
let branchChanged;
let footer;
const ctx = {
  mode: 'tui', cwd: '/tmp/測試專案',
  model: { id: '模型測試', provider: 'fixture', contextWindow: 20000 },
  getContextUsage: () => ({ tokens: 5000, contextWindow: 20000 }),
  ui: { setFooter: (build) => {
    footer?.dispose();
    footer = build?.({ requestRender() { redraws++; } }, { fg: (_, text) => text }, {
      getGitBranch: () => branch,
      onBranchChange: (listener) => { branchChanged = listener; return () => { clearCount++; }; },
    });
  } },
};
const permissions = new Map();
activate({ events: {on(name, callback) {
  assert.ok(!permissions.has(name));
  permissions.set(name, callback);
  return () => permissions.delete(name);
}}, on: (event, handler) => {
  assert.ok(!handlers.has(event));
  handlers.set(event, handler);
  return () => handlers.delete(event);
}, getThinkingLevel: () => 'low' });
const fire = (event, fields = {}) => handlers.get(event)(fields, ctx);
fire('session_start', { reason: 'startup' });
for (const [width, rows] of [[60, 1], [69, 1], [70, 2], [90, 2], [119, 2], [120, 3], [130, 3]]) {
  const lines = footer.render(width);
  assert.equal(lines.length, rows);
  assert.ok(lines.every((line) => visibleWidth(line) <= width && !line.includes('�')));
}
assert.match(footer.render(130)[0], /開始/);
const before = redraws;
branch = '分支';
branchChanged();
assert.ok(redraws > before);
assert.match(footer.render(130)[0], /分支/);
fire('ui_prompt_start', { title: 'PRIVATE_PROMPT_PAYLOAD' });
assert.match(footer.render(60)[0], /^Waiting for you/);
assert.ok(!footer.render(130).join(' ').includes('PRIVATE_PROMPT_PAYLOAD'));
fire('ui_prompt_end');
if (process.env.REVISION === '2') {
  assert.match(footer.render(130)[2], /Reviewer unknown/);
  permissions.get('permissions:decision')({result:'deny',value:'PRIVATE_PAYLOAD'});
  assert.match(footer.render(130)[0], /Refused/);
  assert.ok(!footer.render(130).join(' ').includes('PRIVATE_PAYLOAD'));
  permissions.get('permissions:decision')({result:'allow',resolution:'authorizer_allowed'});
  assert.match(footer.render(130)[2], /Reviewer unknown/);
}
const usage = { input: 12, output: 7, cacheRead: 8, cost: { total: 0.02 } };
fire('message_end', { message: { role: 'assistant', usage } });
assert.match(footer.render(130)[2], /12 in/);
assert.match(footer.render(130)[2], /\$0\.02/);
fire('session_shutdown', { reason: 'reload' });
assert.equal(clearCount, 1);
assert.equal(permissions.size, 0);
assert.deepEqual([...handlers.keys()], ['session_start', 'session_shutdown']);
fire('session_start', { reason: 'reload' });
assert.match(footer.render(130)[0], /^Manual prompts unverified\. Restart Pi\./);
assert.match(footer.render(130)[2], /-- in/);
""",
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert run.returncode == 0, run.stderr
