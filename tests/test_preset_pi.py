import errno
import hashlib
import json
import os
import shutil
import subprocess
import sys
from contextlib import contextmanager
from io import StringIO
from pathlib import Path
from zipfile import ZipFile

import pytest

from sheba._errors import ShebaError
from sheba.hosts.pi import verify_preset_instance
from sheba.presets.inventory import display_path, load_catalog
from test_preset_inventory import guardrails_catalog as guardrails_catalog
from test_preset_inventory import release_catalog as release_catalog

_CHECKOUT = Path(__file__).resolve().parents[1]
_LEGACY_PROVIDER = "@gotgenes/pi-permission-system"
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
    verify_preset_instance(root, str(cwd), digest, provider=_LEGACY_PROVIDER)
    assert context.read_text() == "synthetic project instructions"


def test_only_the_expected_native_changelog_marker_is_inert(pi_instance):
    root, cwd, digest = pi_instance
    settings = root / "settings.json"
    marker = {"packages": [], "lastChangelogVersion": "1.10.0"}
    original = _write_json(settings, marker)
    before = settings.stat().st_mtime_ns
    verify_preset_instance(root, str(cwd), digest, provider=_LEGACY_PROVIDER, host_version="1.10.0")
    assert settings.stat().st_mtime_ns == before
    assert hashlib.sha256(settings.read_bytes()).hexdigest() == original
    with pytest.raises(ShebaError):
        verify_preset_instance(root, str(cwd), digest, provider=_LEGACY_PROVIDER)
    for change in (
        {"lastChangelogVersion": "1.10.1"},
        {"lastChangelogVersion": None},
        {"lastChangelogVersion": ["1.10.0"]},
        {"packages": ["npm:example"]},
        {"unknown": True},
    ):
        _write_json(settings, marker | change)
        with pytest.raises(ShebaError):
            verify_preset_instance(
                root, str(cwd), digest, provider=_LEGACY_PROVIDER, host_version="1.10.0"
            )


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
        verify_preset_instance(root, str(cwd), digest, provider=_LEGACY_PROVIDER)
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
        verify_preset_instance(root, str(cwd), digest, provider=_LEGACY_PROVIDER)


@pytest.mark.parametrize("extra", [None, "", "guardrails.json", "extra.ts", "project", "parent"])
def test_guardrails_instance_requires_no_overrides(tmp_path, extra):
    root = tmp_path / "dedicated"
    cwd = tmp_path / "project" / "subdir"
    cwd.mkdir(parents=True)
    _write_json(root / "settings.json", {"packages": [], "lastChangelogVersion": "1.10.0"})
    _write_json(root / "trust.json", {str(cwd.parent): False})
    if extra == "":
        (root / "extensions").mkdir()
    blocker = None
    if extra in ("guardrails.json", "extra.ts"):
        blocker = root / "extensions" / extra
    elif extra in ("project", "parent"):
        directory = cwd if extra == "project" else cwd.parent
        blocker = directory / ".pi/extensions/guardrails.json"

    def verify():
        verify_preset_instance(
            root,
            str(cwd),
            "unused for built-in defaults",
            provider="@aliou/pi-guardrails",
            host_version="1.10.0",
        )

    if blocker:
        _write_json(blocker, {"synthetic": True})
        before = blocker.stat().st_mtime_ns
        with pytest.raises(ShebaError, match="Guardrails overrides") as error:
            verify()
        assert str(blocker.parent) in str(error.value)
        assert json.loads(blocker.read_bytes()) == {"synthetic": True}
        assert blocker.stat().st_mtime_ns == before
    else:
        verify()
        for change, message in [
            ({"sessionDir": str(cwd)}, "session settings"),
            ({"lastChangelogVersion": "1.9.0"}, "session settings"),
            ({"packages": ["npm:example"]}, "session settings"),
        ]:
            _write_json(root / "settings.json", change)
            with pytest.raises(ShebaError, match=message):
                verify()


@pytest.mark.parametrize("ancestor", [False, True])
@pytest.mark.parametrize(
    "kind", ["unreadable", "eloop", "symlink", "symlink_loop", "file", "extensions_link"]
)
def test_guardrails_project_inspection_fails_closed(pi_instance, monkeypatch, ancestor, kind):
    root, cwd, _ = pi_instance
    shutil.rmtree(root / "extensions")
    project_pi = (cwd.parent if ancestor else cwd) / ".pi"
    if kind in ("unreadable", "eloop"):
        project_pi.mkdir()
        actual_open = os.open
        error = errno.EACCES if kind == "unreadable" else errno.ELOOP

        def open_directory(name, flags, mode=0o777, *, dir_fd=None):
            if name == ".pi" and dir_fd is not None:
                raise OSError(error, "synthetic .pi inspection error")
            return actual_open(name, flags, mode, dir_fd=dir_fd)

        monkeypatch.setattr(os, "open", open_directory)
    elif kind == "file":
        project_pi.touch()
    elif kind == "extensions_link":
        project_pi.mkdir()
        (project_pi / "extensions").symlink_to(root)
    else:
        project_pi.symlink_to(project_pi if kind == "symlink_loop" else root)

    with pytest.raises(ShebaError, match="Guardrails overrides") as caught:
        verify_preset_instance(root, str(cwd), "", provider="@aliou/pi-guardrails")
    assert caught.value.code == "preset_guardrails_override"
    assert str(project_pi) in caught.value.message


@pytest.fixture
def guardrails_cli(preset_lab, guardrails_catalog, monkeypatch):
    from sheba import cli
    from sheba.policy import grant_clone
    from sheba.presets import inventory
    from test_pi_distribution import BINARY, _distribution, _host, _sha

    host = preset_lab.laptop
    binary = _host(host.root / "standalone") / "pi"
    secret_shaped = "sk-" + "Synthetic0123456789" * 2
    root = host.root / "dedicated"
    _write_json(root / "settings.json", {"packages": []})
    worktree = preset_lab.worktrees.main
    cwd = worktree / secret_shaped / "child"
    cwd.mkdir(parents=True)
    host.write_host_toml(f'''schema_version=1
[defaults]
model="coding"
[hosts.pi]
binary="{binary}"
[hosts.pi.instances.personal]
root_dir="{root}"
visibility="granted-projects"
[providers.openai]
protocol="openai-compatible"
auth_kind="none"
base_url="https://api.openai.com/v1"
visibility="public"
[models.coding]
provider="openai"
remote_id="synthetic"
visibility="public"
''')
    grant_clone(str(worktree), host.env)
    manifest = guardrails_catalog["manifests"][0]
    manifest.update(
        artifact_digest=_sha(BINARY),
        distribution=_distribution(),
        platform=sys.platform,
        architecture=os.uname().machine,
    )
    manifest["runtime"] = dict(name="bun", version="1.4.4", digest=_sha(BINARY))
    manifest["loader"]["digest"] = _sha(BINARY)
    guardrails_catalog["qualifications"] = [
        dict(
            name="pi-lite",
            revision="1",
            mode="manual",
            manifest=manifest["id"],
            evidence_ids=["fixture"],
        )
    ]
    catalog = inventory.Catalog.parse(json.dumps(guardrails_catalog).encode())
    monkeypatch.setattr(inventory, "load_catalog", lambda name: catalog)
    monkeypatch.setattr(os, "supports_fd", os.supports_fd | {os.execve})
    monkeypatch.setattr(cli, "_environment", lambda: host.env)

    def run(arguments, *, as_json=False, directory=cwd):
        return cli.main([*arguments, "--cwd", str(directory), *(["--json"] if as_json else [])])

    return run, root, cwd, secret_shaped


_PREVIEW_COMMANDS = [
    ["preset", "apply", "pi-lite", "--dry-run"],
    ["check", "--preset", "pi-lite"],
]


def _assert_cli_blocker(output, code, secret_shaped, *, as_json):
    assert secret_shaped not in output.out + output.err
    if as_json:
        report = json.loads(output.out)
        assert code in report["blockers"]
        return report["next_action"]
    assert f"Blocker {code}" in output.out
    return output.out


@pytest.mark.parametrize("arguments", _PREVIEW_COMMANDS)
@pytest.mark.parametrize("as_json", [False, True])
@pytest.mark.parametrize("kind", ["override", "unsafe-mode"])
def test_guardrails_global_extensions_cli(guardrails_cli, capsys, arguments, as_json, kind):
    run, root, _, secret_shaped = guardrails_cli
    extensions = root / "extensions"
    extensions.mkdir()
    if kind == "override":
        _write_json(extensions / "guardrails.json", {"synthetic": True})
    else:
        extensions.chmod(0o775)

    assert run(arguments, as_json=as_json) == 0
    action = _assert_cli_blocker(
        capsys.readouterr(), "preset_guardrails_override", secret_shaped, as_json=as_json
    )
    assert "/dedicated/extensions" in action
    assert "set its mode to 0700" in action
    assert "remove unexpected overrides" in action


@pytest.mark.parametrize("arguments", _PREVIEW_COMMANDS)
@pytest.mark.parametrize("as_json", [False, True])
@pytest.mark.parametrize("kind", ["file", "symlink"])
def test_guardrails_granted_project_pi_cli(guardrails_cli, capsys, arguments, as_json, kind):
    run, root, cwd, secret_shaped = guardrails_cli
    project_pi = cwd / ".pi"
    if kind == "file":
        project_pi.touch()
    else:
        project_pi.symlink_to(root, target_is_directory=True)

    assert run(arguments, as_json=as_json) == 0
    action = _assert_cli_blocker(
        capsys.readouterr(), "session_directory_outside_agent_root", secret_shaped, as_json=as_json
    )
    assert "/<redacted>/child/.pi" in action
    assert "remove or relocate any conflicting file or symlink" in action


@pytest.mark.parametrize("arguments", [*_PREVIEW_COMMANDS, ["preset", "apply", "pi-lite"]])
@pytest.mark.parametrize(
    "location,operation",
    [("ancestor", "open"), ("ancestor", "lstat"), ("global", "open"), ("global", "listdir")],
)
def test_guardrails_inspection_io_cli(
    guardrails_cli, monkeypatch, capsys, arguments, location, operation
):
    run, root, cwd, _ = guardrails_cli
    directory = cwd.parent / ".pi" if location == "ancestor" else root / "extensions"
    directory.mkdir()
    parent_info = directory.parent.stat()
    directory_info = directory.stat()
    original = getattr(os, operation)

    def fail_if_target(name, *args, **kwargs):
        fd = kwargs.get("dir_fd")
        if operation == "listdir":
            matches = isinstance(name, int) and os.path.samestat(os.fstat(name), directory_info)
        else:
            matches = (
                name == directory.name
                and fd is not None
                and os.path.samestat(os.fstat(fd), parent_info)
            )
        if matches:
            raise OSError(errno.EIO, "synthetic filesystem error")
        return original(name, *args, **kwargs)

    monkeypatch.setattr(os, operation, fail_if_target)
    assert run(arguments, as_json=True) == 6
    output = capsys.readouterr()
    assert json.loads(output.err)["error"]["message"] == "filesystem operation failed"


@pytest.mark.parametrize("location", ["ancestor", "global"])
def test_guardrails_apply_locked_replan_reports_io(
    guardrails_cli, guardrails_catalog, monkeypatch, capsys, location, tmp_path
):
    from sheba import safeio
    from sheba.presets import inventory, planning
    from test_pi_distribution import _sha
    from test_preset_inventory import _dir, _file, _tree

    run, root, cwd, _ = guardrails_cli
    cwd = cwd.parent.parent / "ordinary" / "child"
    cwd.mkdir(parents=True)
    directory = cwd.parent / ".pi" if location == "ancestor" else root / "extensions"
    directory.mkdir()
    manifest = guardrails_catalog["manifests"][0]
    defaults = planning._GUARDRAILS_DEFAULTS
    manifest["object"] = _tree(
        [
            *manifest["object"]["members"],
            *[_dir(str(path)) for path in list(Path(defaults).parents)[:3]],
            _file(defaults, b"synthetic defaults"),
        ]
    )
    manifest["rule_digest"] = _sha(b"synthetic defaults")
    monkeypatch.setattr(planning, "_GUARDRAILS_DEFAULTS_DIGEST", manifest["rule_digest"])
    source = tmp_path / "source"
    contents = {
        _sha(raw): raw for raw in (b"synthetic defaults", b"synthetic extension", b"{}", b"fixture")
    }
    for member in manifest["object"]["members"]:
        path = source / member["path"]
        if member["type"] == "directory":
            path.mkdir(parents=True, exist_ok=True)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(contents[member["digest"]])
    catalog = inventory.Catalog.parse(json.dumps(guardrails_catalog).encode())
    monkeypatch.setattr(inventory, "load_catalog", lambda _: catalog)
    footer = tmp_path / "footer.ts"
    footer.write_text("synthetic footer")
    monkeypatch.setattr(inventory, "display_path", lambda _: footer)
    answers = StringIO("y\ny\n")
    monkeypatch.setattr(answers, "isatty", lambda: True)
    monkeypatch.setattr(sys, "stdin", answers)
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True)
    parent = directory.parent.stat()
    acquire = safeio.acquire_state_lock
    open_file = os.open
    locked = False
    inspected = []

    @contextmanager
    def observe_lock(*args, **kwargs):
        nonlocal locked
        with acquire(*args, **kwargs) as value:
            locked = True
            try:
                yield value
            finally:
                locked = False

    def fail_locked_open(name, flags, mode=0o777, *, dir_fd=None):
        if name == directory.name and dir_fd is not None:
            matches = os.path.samestat(os.fstat(dir_fd), parent)
            if matches:
                inspected.append(locked)
                if locked:
                    raise OSError(errno.EIO, "synthetic locked replan error")
        return open_file(name, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(safeio, "acquire_state_lock", observe_lock)
    monkeypatch.setattr(os, "open", fail_locked_open)
    assert run(["preset", "apply", "pi-lite", "--source", str(source)], directory=cwd) == 6
    assert inspected == [False, True]
    output = capsys.readouterr()
    assert "filesystem operation failed" in output.err
    assert "preset_plan_changed" not in output.out + output.err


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
        assert (
            archive.read(f"{prefix}pi-lite.json")
            == (Path(__file__).resolve().parents[1] / "src" / prefix / "pi-lite.json").read_bytes()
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
[pin] = catalog.qualifications
assert (pin.name, pin.revision, pin.mode) == ('pi-lite', '1', 'manual')
assert pin.manifest == catalog.recipe('pi-lite','1').compatible_manifests[0]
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
assert.doesNotMatch(footer.render(130)[0], /Restart Pi\./);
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
if (process.env.REVISION === '1') {
  const opened = () => permissions.get('guardrails:prompt:opened');
  const closed = () => permissions.get('guardrails:prompt:closed');
  const payload = (id) => ({prompt: {id, command: 'PRIVATE_GUARDRAILS_PAYLOAD'}});
  opened()(payload('one'));
  opened()(payload('two'));
  closed()(payload('unknown'));
  closed()(payload('one'));
  assert.match(footer.render(60)[0], /^Waiting for you/);
  assert.ok(!footer.render(130).join(' ').includes('PRIVATE_GUARDRAILS_PAYLOAD'));
  fire('ui_prompt_start');
  closed()(payload('two'));
  assert.match(footer.render(60)[0], /^Waiting for you/);
  fire('ui_prompt_end');
  assert.doesNotMatch(footer.render(60)[0], /^Waiting for you/);
  for (const reason of ['reload', 'new', 'resume', 'fork']) {
    opened()(payload('old-session'));
    assert.match(footer.render(130)[0], /^Waiting for you/);
    fire('session_start', {reason});
    assert.match(footer.render(130)[0], /^Manual prompts unverified\. Restart Pi\./);
    assert.equal(permissions.size, 2);
  }
  assert.equal(clearCount, 4);
  opened()(payload('shutdown'));
}
const usage = { input: 12, output: 7, cacheRead: 8, cost: { total: 0.02 } };
fire('message_end', { message: { role: 'assistant', usage } });
assert.match(footer.render(130)[2], /12 in/);
assert.match(footer.render(130)[2], /\$0\.02/);
fire('session_shutdown', { reason: 'reload' });
assert.equal(clearCount, process.env.REVISION === '1' ? 5 : 1);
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
