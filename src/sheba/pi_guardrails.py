"""Offline qualification, sealed store, and runtime checks for Pi Daily Guardrails 0.24.2."""

from __future__ import annotations

import errno
import json
import os
import re
import stat
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import ExitStack, suppress
from dataclasses import dataclass, replace
from functools import cache
from pathlib import Path, PurePosixPath
from secrets import token_hex
from types import MappingProxyType
from typing import Literal

from sheba import safeio
from sheba._safe_write import _fsync_directory, _rename_noreplace_at
from sheba.pi_daily import (
    PI_DAILY_FOOTER_PIN,
    PI_DAILY_GUARDRAILS_VERSION,
    PI_DAILY_LAUNCHER_POLICY_REVISION,
    PI_DAILY_PI_VERSION,
    PiDailyGuardrailsState,
)
from sheba.pi_daily_store import (
    _open_dir_strict,
    _open_or_create_private_dir,
    guard_store_destination,
    store_base_root,
)
from sheba.presets.inventory import (
    PI_STANDALONE_DIGEST,
    ComponentManifest,
    ComponentObject,
    InventoryMember,
    _child_map,
    _is_native,
    _member_record,
    _validate_guardrails,
    load_catalog,
    standalone_identity,
    verify_object,
)
from sheba.presets.store import fingerprint
from sheba.types import (
    CapabilityState,
    ConflictOrDeniedError,
    ExitCode,
    HostUnavailableError,
    InvalidInputError,
    LoadedConfig,
    PathError,
    StateIOError,
    Surface,
)

PI_GUARDRAILS_MANIFEST_ID = "pi-lite-r1-linux-x86_64-1.10.0-guardrails-0.24.2"
PI_GUARDRAILS_DIST_TREE_SHA256 = "166feba72473c362821dabd11b56db4e8a7d1deaad372feba6991d9c621bfabd"
PI_GUARDRAILS_DIST_ENTRY_COUNT = 234
PI_GUARDRAILS_DIST_FILE_COUNT = 209
PI_GUARDRAILS_SOURCE_TREE_SHA256 = (
    "1f7c494a52cbf30d2138cc4d628af5249ee2fdbecc3f3fff5e92c726c6215b68"
)
PI_GUARDRAILS_TREE_SHA256 = "0cf87eb04e69eb8f7d9bd55a17d9eb8c8219b08f4d70272c400dbb1c12f7e46c"
PI_GUARDRAILS_ENTRY_COUNT = 334
PI_GUARDRAILS_FILE_COUNT = 283
PI_GUARDRAILS_TOTAL_BYTES = 1_147_370
PI_GUARDRAILS_DEFAULTS_RELPATH = "node_modules/@aliou/pi-guardrails/src/shared/config/defaults.ts"
PI_GUARDRAILS_DEFAULTS_SHA256 = "8a89cb1f3de418a90f1ea46d4d1b77f7b9d4f8ce080e35d5787e819a45bc290c"
PI_GUARDRAILS_RUNTIME = ("bun", "1.4.4", PI_STANDALONE_DIGEST)
PI_GUARDRAILS_LOADER = ("jiti", "2.7.0", PI_STANDALONE_DIGEST)
PI_GUARDRAILS_PEERS = (
    ("@earendil-works/pi-coding-agent", "1.10.0"),
    ("@earendil-works/pi-tui", "1.10.0"),
)
PI_GUARDRAILS_ORDERED_ENTRIES = (
    "node_modules/@aliou/pi-guardrails/extensions/guardrails/index.ts",
    "node_modules/@aliou/pi-guardrails/extensions/permission-gate/index.ts",
)
PI_GUARDRAILS_EXPECTED_DEPS = (
    ("@aliou/pi-guardrails", "0.24.2"),
    ("@aliou/pi-utils-settings", "0.24.3"),
    ("@aliou/pi-utils-ui", "0.6.1"),
    ("@aliou/sh", "0.4.1"),
)
PI_GUARDRAILS_IMPORT_KEY = "guardrails-0.24.2"
PI_GUARDRAILS_DEFAULT_SOURCE_RELPATH = ("sheba-inputs", "pi-lite-r1-source")

PI_GUARDRAILS_DETAIL_ENUM: frozenset[str] = frozenset(
    {
        "source_missing",
        "tree_invalid",
        "host_mismatch",
        "policy_override",
        "extension_conflict",
        "workspace_unknown",
        "evidence_missing",
        "endpoint_lock_violation",
    }
)

# Explicit dangerous loader/runtime override variables scrubbed whenever Daily Guardrails runs.
GUARDRAILS_SCRUB_ENV_KEYS: frozenset[str] = frozenset(
    {
        "NODE_OPTIONS",
        "NODE_PATH",
        "NODE_PRESERVE_SYMLINKS",
        "NODE_PRESERVE_SYMLINKS_MAIN",
        "NODE_REPL_EXTERNAL_MODULE",
        "NODE_USE_ENV_PROXY",
        "NODE_EXTRA_CA_CERTS",
        "NODE_TLS_REJECT_UNAUTHORIZED",
        "NODE_DISABLE_COMPILE_CACHE",
        "NODE_COMPILE_CACHE",
        "TSX_TSCONFIG_PATH",
        "NPM_CONFIG_REGISTRY",
        "npm_config_registry",
        "JITI_CACHE",
        "JITI_FS_CACHE",
        "JITI_ALIAS",
        "JITI_INTEROP_DEFAULT",
        "JITI_MODULES",
        "JITI_EXTENSIONS",
        "JITI_DEBUG",
        "JITI_REQUIRE_CACHE",
        "JITI_SOURCE_MAPS",
        "JITI_ESM_RESOLVE",
        "JITI_TRY_NATIVE",
        "JITI_TRANSFORM_MODULES",
        "BUN_OPTIONS",
        "BUN_CONFIG_FILE",
        "BUN_CONFIG_REGISTRY",
        "BUN_INSTALL",
        "BUN_INSTALL_CACHE_DIR",
        "BUN_RUNTIME_TRANSPILER_CACHE_PATH",
        "BUN_TRANSPILER_CACHE_PATH",
        "BUN_DEBUG_QUIET_LOGS",
        "BUN_FEATURE_FLAG_DISABLE_NATIVE_DEPENDENCY_LINKER",
        "BUN_BE_BUN",
    }
)
GUARDRAILS_SCRUB_ENV_PREFIXES: tuple[str, ...] = ("BUN_", "JITI_")
_GUARDRAILS_NATIVE_MODULES = (
    "@aliou/pi-guardrails/src/core",
    "@aliou/pi-guardrails/src/shared/config/migration",
)
GUARDRAILS_FORCED_LOADER_ENV: Mapping[str, str] = MappingProxyType(
    {
        "JITI_FS_CACHE": "0",
        "JITI_NATIVE_MODULES": json.dumps(_GUARDRAILS_NATIVE_MODULES, separators=(",", ":")),
        "BUN_RUNTIME_TRANSPILER_CACHE_PATH": "0",
    }
)
GUARDRAILS_FORCED_LOADER_ENV_KEYS = frozenset(GUARDRAILS_FORCED_LOADER_ENV)

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
_READ_FLAGS = (
    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC
)
_WRITE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
_SHADOW_SCOPES = ("@aliou", "@earendil-works")

_UI_EXPORTS_PATH = "node_modules/@aliou/pi-utils-ui/src/index.ts"
_SETTINGS_EXPORTS_PATH = "node_modules/@aliou/pi-utils-settings/src/index.ts"
_GUARDRAILS_COMMANDS = "node_modules/@aliou/pi-guardrails/extensions/guardrails/commands/"
_USED_UI_EXPORTS = (b'from "./containers/panel";\n', b'from "./shared/truncate";\n')
_UNUSED_SETTINGS_EXPORTS = re.compile(
    rb'export \{[^{}]*\} from "\./components/'
    rb'(?:array-editor|fuzzy-multi-selector|path-array-editor)";\n'
)


@dataclass(frozen=True)
class _DerivedMember:
    source_digest: str
    byte_count: int
    digest: str
    replacements: tuple[tuple[bytes, bytes], ...] = ()


_GUARDRAILS_DERIVED_MEMBERS = MappingProxyType(
    {
        _UI_EXPORTS_PATH: _DerivedMember(
            source_digest="56f544cb98ed7680168dd5d59ca189a858a2502753b97777cde9608c4c966aa8",
            byte_count=134,
            digest="0af6ea150362197bd77b408694981024ab9bde1c736d77ec3b332473aee7c841",
        ),
        _SETTINGS_EXPORTS_PATH: _DerivedMember(
            source_digest="c6875e0454f74cd250a8c1d3ff1213b7f7d4512e93812cebac4f21f6b0e8a54b",
            byte_count=2263,
            digest="e7102dad339af8a5e4cbfcc0c8b8779910025dd168961c23e144b5a2e7f4fcc2",
        ),
        _GUARDRAILS_COMMANDS + "settings/index.ts": _DerivedMember(
            source_digest="cfa8b2002b7d4273e4fd53cb1718f9c4bee12cf2a32dc1f23518cf77bf8ee4b9",
            byte_count=23315,
            digest="28244ed5e8e061cf22a9265dd091ae0beb5ae257c90c1deb68da5934a77f5ef3",
            replacements=(
                (
                    b'    title: "Guardrails Settings",\n',
                    b'    title: "Guardrails Settings",\n    contentHeight: 16,\n',
                ),
            ),
        ),
        _GUARDRAILS_COMMANDS + "settings/add-rule-wizard.ts": _DerivedMember(
            source_digest="21fc519b6c5d086ca3955cfde87f1538b702af1366099e42ab6828363e4adc7b",
            byte_count=7863,
            digest="6203815583d45f4e68e4571ed0cb0e94f09cdb8010e7cb7d77094cdbac9cce45",
            replacements=(
                (b"      minContentHeight: 12,\n", b"      minContentHeight: 8,\n"),
                (
                    '      hintSuffix: "complete steps · Ctrl+S create",\n'.encode(),
                    b'      hintSuffix: "finish all steps first",\n',
                ),
                (
                    b'      label: "Policy patterns",\n      context: "file",\n',
                    b'      label: "Policy patterns",\n      context: "file",\n'
                    b"      maxVisible: 5,\n",
                ),
                (
                    b"class PolicyPatternsStep implements Component {\n"
                    b"  private readonly editor: PatternEditor;\n\n"
                    b"  constructor(\n"
                    b"    theme: SettingsListTheme,",
                    b"class PolicyPatternsStep implements Component {\n"
                    b"  private readonly editor: PatternEditor;\n\n"
                    b"  constructor(\n"
                    b"    private readonly theme: SettingsListTheme,",
                ),
                (
                    b"    return this.editor.render(width);\n",
                    """    const lines = this.editor.render(width).filter((line) => line !== "");
    // The wizard renders its own Tab and Esc bindings. Only adjust the editor footer.
    const last = lines.length - 1;
    const formHint = this.theme.hint(
      "  Tab: switch field · Ctrl+R: toggle regex · Enter: next/submit · Esc: cancel",
    );
    const listHint = this.theme.hint("  a: add · e/Enter: edit · d: delete · Esc: back");
    if (lines[last] === formHint) {
      lines[last] = this.theme.hint("  Enter: next field/submit · Ctrl+R: toggle regex");
    } else if (lines[last] === listHint) {
      lines[last] = this.theme.hint("  a: add · e/Enter: edit · d: delete");
    }
    return lines;
""".encode(),
                ),
                (
                    b'      this.theme.hint("  Review"),\n      "",\n',
                    b'      this.theme.hint("  Review"),\n',
                ),
                (
                    b"  Input,\n  type SettingsListTheme,",
                    b"  Input,\n  Key,\n  matchesKey,\n  type SettingsListTheme,",
                ),
                (
                    b"""    private readonly theme: SettingsListTheme,
    state: NewPolicyDraft,
    onComplete: () => void,
  ) {
    this.editor = new PatternEditor""",
                    b"""    private readonly theme: SettingsListTheme,
    state: NewPolicyDraft,
    onChange: (complete: boolean) => void,
    onDone: () => void,
  ) {
    this.editor = new PatternEditor""",
                ),
                (
                    b"""          .filter((item): item is PatternConfig => item !== null);
      },
      onDone: () => {
        if (state.patterns.length > 0) {
          onComplete();
        }
      },""",
                    b"""          .filter((item): item is PatternConfig => item !== null);
        onChange(state.patterns.length > 0);
      },
      onDone: () => {
        if (state.patterns.length > 0) onDone();
      },""",
                ),
                (
                    b"    private readonly state: NewPolicyDraft,\n  ) {}",
                    b"    private readonly state: NewPolicyDraft,\n"
                    b"    private readonly onSubmit: () => void,\n  ) {}",
                ),
                (
                    "  Ctrl+S: create + open editor · Esc: cancel".encode(),
                    b"  Enter: add to settings draft and open editor",
                ),
                (
                    b"  handleInput(_data: string): void {}",
                    b"""  handleInput(data: string): void {
    if (matchesKey(data, Key.enter)) this.onSubmit();
  }""",
                ),
                (
                    b"    this.wizard = new Wizard({",
                    b"""    const submit = () => {
      if (!state.name.trim() || state.patterns.length === 0) return;
      const index = onCreate(state);
      if (index === null) return;
      this.activeEditor = openEditor(index, (value) => {
        this.activeEditor = null;
        onDone(value);
      });
    };

    this.wizard = new Wizard({""",
                ),
                (
                    b"""            new PolicyPatternsStep(theme, state, () => {
              if (state.patterns.length === 0) {
                ctx.markIncomplete();
                return;
              }
              ctx.markComplete();
              ctx.goNext();
            }),""",
                    b"""            new PolicyPatternsStep(
              theme,
              state,
              (complete) => {
                if (complete) ctx.markComplete();
                else ctx.markIncomplete();
              },
              ctx.goNext,
            ),""",
                ),
                (
                    b"return new PolicyReviewStep(theme, state);",
                    b"return new PolicyReviewStep(theme, state, submit);",
                ),
                (
                    b"""      onComplete: () => {
        if (!state.name.trim() || state.patterns.length === 0) return;
        const index = onCreate(state);
        if (index === null) return;
        this.activeEditor = openEditor(index, (value) => {
          this.activeEditor = null;
          onDone(value);
        });
      },""",
                    b"      onComplete: submit,",
                ),
                (
                    b"    return this.wizard.render(width);\n  }\n\n  handleInput",
                    b"""    const lines = this.wizard.render(width);
    // The panel has already padded this row. Keep both labels the same width.
    const footer = lines.length - 2;
    lines[footer] = lines[footer].replace("Ctrl+S submit", "Review: Enter");
    return lines;
  }

  getShortcuts(): string {
    return "Ctrl+S save settings";
  }

  handleInput""",
                ),
            ),
        ),
        _GUARDRAILS_COMMANDS + "examples/index.ts": _DerivedMember(
            source_digest="18de695dce9c61adde5f5b04048ad3feb4064d598d158cfa929e61e8df25e010",
            byte_count=16736,
            digest="73c14bd6b560837d87375d221779a8c67ff8d0d90967d73d7cd563bec25b5386",
            replacements=(
                (
                    b'import { join } from "node:path";\n',
                    b'import { homedir } from "node:os";\nimport { join, sep } from "node:path";\n',
                ),
                (
                    b'import { Key, matchesKey } from "@earendil-works/pi-tui";\n',
                    b'import { Key, matchesKey, visibleWidth } from "@earendil-works/pi-tui";\n',
                ),
                (
                    b"""function scopePath(scope: ExampleScope): string {
  if (scope === "local") return ".pi/extensions/guardrails.json";
  return join(getAgentDir(), "extensions", "guardrails.json");
}
""",
                    b"""function scopePath(scope: ExampleScope, width: number): string {
  if (scope === "local") return ".pi/extensions/guardrails.json";
  const path = join(getAgentDir(), "extensions", "guardrails.json");
  const home = join(homedir(), sep);
  const display = path.startsWith(home) ? `~${sep}${path.slice(home.length)}` : path;
  if (visibleWidth(display) <= width) return display;

  const suffix = `${sep}guardrails.json`;
  const budget = Math.max(1, width - visibleWidth(suffix));
  return truncateToWidth(display.slice(0, -suffix.length), budget) + suffix;
}
""",
                ),
                (
                    b'      const prefix = selected ? this.theme.cursor : "  ";\n'
                    b"      lines.push(\n"
                    b"        `${prefix}${this.theme.value(scopeLabel(scope), selected)} "
                    b"${this.theme.hint(`(${scopePath(scope)})`)}`,\n"
                    b"      );",
                    b"""      const prefix = selected ? this.theme.cursor : "  ";
      const label = `${prefix}${this.theme.value(scopeLabel(scope), selected)} `;
      const path = scopePath(scope, width - visibleWidth(label) - 2);
      lines.push(label + this.theme.hint(`(${path})`));""",
                ),
                (
                    b"    const lines = [\n"
                    b'      "  Review selected presets.",\n'
                    b'      "",\n'
                    b"      this.theme.hint(\n"
                    b"        `  Scope: ${this.state.scope ? `${scopeLabel(this.state.scope)} "
                    b'(${scopePath(this.state.scope)})` : "not selected"}`,\n'
                    b"      ),",
                    b"""    const scope = this.state.scope;
    const label = scope ? `  Scope: ${scopeLabel(scope)} ` : "  Scope: not selected";
    const scopeText = scope
      ? `${label}(${scopePath(scope, width - visibleWidth(label) - 2)})`
      : label;
    const lines = [
      "  Review selected presets.",
      "",
      this.theme.hint(scopeText),""",
                ),
                (
                    b"const EXAMPLES_CONTENT_HEIGHT = 19;\n",
                    b"const EXAMPLES_CONTENT_HEIGHT = 16;\n",
                ),
                (
                    b"class ExamplesReviewStep implements Component {\n",
                    b"class ExamplesReviewStep implements Component {\n"
                    b"  private scrollOffset = 0;\n\n",
                ),
                (
                    b"    return padStepLines(lines);\n  }\n\n  handleInput(): void {}\n",
                    """    if (lines.length <= EXAMPLES_CONTENT_HEIGHT) {
      this.scrollOffset = 0;
      return padStepLines(lines);
    }

    const visibleRows = EXAMPLES_CONTENT_HEIGHT - 1;
    this.scrollOffset = Math.min(this.scrollOffset, lines.length - visibleRows);
    const end = this.scrollOffset + visibleRows;
    return [
      ...lines.slice(this.scrollOffset, end),
      this.theme.hint(
        `  ↑/↓ scroll · Showing ${this.scrollOffset + 1}-${end} of ${lines.length}`,
      ),
    ];
  }

  handleInput(data: string): void {
    if (matchesKey(data, Key.up) || data === "k") {
      this.scrollOffset = Math.max(0, this.scrollOffset - 1);
    } else if (matchesKey(data, Key.down) || data === "j") {
      this.scrollOffset++;
    }
  }
""".encode(),
                ),
            ),
        ),
    }
)


type GuardrailsMaterialization = Literal["not_checked", "missing", "verified", "invalid"]
type GuardrailsPolicyObservation = tuple[str, tuple[str, ...], tuple[int, ...] | None]


@dataclass(frozen=True)
class DailyGuardrailsEvidenceKey:
    """Exact qualification key binding host, Guardrails tree, policy, UI, and codemode."""

    pi_artifact_sha256: str
    dist_tree_sha256: str
    runtime: tuple[str, str, str]
    loader: tuple[str, str, str]
    peer_set: tuple[tuple[str, str], ...]
    guardrails_tree_sha256: str
    ordered_entries: tuple[str, ...]
    defaults_sha256: str
    daily_launcher_policy_revision: int
    loader_env: tuple[tuple[str, str], ...]
    footer_digest: str | None
    codemode_enabled: bool
    surface: Surface


@dataclass(frozen=True)
class DailyGuardrailsEvidenceRecord:
    """Compile-time Daily Guardrails L2 evidence status for one exact combination."""

    key: DailyGuardrailsEvidenceKey
    state: CapabilityState
    evidence_id: str | None


class GuardrailsError(ConflictOrDeniedError):
    """Structured denial carrying a redacted Guardrails detail enum."""

    def __init__(self, message: str, *, detail: str, hint: str | None = None) -> None:
        if detail not in PI_GUARDRAILS_DETAIL_ENUM:
            raise ValueError(f"invalid guardrails detail: {detail!r}")
        self.detail = detail
        super().__init__(message, code="pi_guardrails_unverified", hint=hint)


def _observed_evidence_key(
    *, footer_digest: str | None, codemode_enabled: bool
) -> DailyGuardrailsEvidenceKey:
    artifact = "751cbf0ae60a3783a90c9490798cfdd79fa2e49fda1125ea8a87658af6a1b4f2"
    return DailyGuardrailsEvidenceKey(
        pi_artifact_sha256=artifact,
        dist_tree_sha256="166feba72473c362821dabd11b56db4e8a7d1deaad372feba6991d9c621bfabd",
        runtime=("bun", "1.4.4", artifact),
        loader=("jiti", "2.7.0", artifact),
        peer_set=(
            ("@earendil-works/pi-coding-agent", "1.10.0"),
            ("@earendil-works/pi-tui", "1.10.0"),
        ),
        guardrails_tree_sha256="0cf87eb04e69eb8f7d9bd55a17d9eb8c8219b08f4d70272c400dbb1c12f7e46c",
        ordered_entries=(
            "node_modules/@aliou/pi-guardrails/extensions/guardrails/index.ts",
            "node_modules/@aliou/pi-guardrails/extensions/permission-gate/index.ts",
        ),
        defaults_sha256="8a89cb1f3de418a90f1ea46d4d1b77f7b9d4f8ce080e35d5787e819a45bc290c",
        daily_launcher_policy_revision=4,
        loader_env=(
            ("BUN_RUNTIME_TRANSPILER_CACHE_PATH", "0"),
            ("JITI_FS_CACHE", "0"),
            (
                "JITI_NATIVE_MODULES",
                '["@aliou/pi-guardrails/src/core","@aliou/pi-guardrails/src/shared/config/migration"]',
            ),
        ),
        footer_digest=footer_digest,
        codemode_enabled=codemode_enabled,
        surface=Surface.TERMINAL_TUI,
    )


# Keep the evidence key independent of the launch pins.
_OBSERVED_FOOTER_SHA256 = "0bde5c50d5cc4645d0c597364453ef956f419d89d82d714cbacc2f1b4e497676"

# Policy 4 combinations observed by test_v031_daily_guardrails_bootstrap_and_tui_matrix.
DAILY_GUARDRAILS_EVIDENCE: tuple[DailyGuardrailsEvidenceRecord, ...] = (
    DailyGuardrailsEvidenceRecord(
        key=_observed_evidence_key(footer_digest=None, codemode_enabled=False),
        state=CapabilityState.PASSED,
        evidence_id="pi-daily-r4-tui-no-footer-no-cm",
    ),
    DailyGuardrailsEvidenceRecord(
        key=_observed_evidence_key(footer_digest=None, codemode_enabled=True),
        state=CapabilityState.PASSED,
        evidence_id="pi-daily-r4-tui-no-footer-cm",
    ),
    DailyGuardrailsEvidenceRecord(
        key=_observed_evidence_key(footer_digest=_OBSERVED_FOOTER_SHA256, codemode_enabled=False),
        state=CapabilityState.PASSED,
        evidence_id="pi-daily-r4-tui-footer-0bde5c50-no-cm",
    ),
    DailyGuardrailsEvidenceRecord(
        key=_observed_evidence_key(footer_digest=_OBSERVED_FOOTER_SHA256, codemode_enabled=True),
        state=CapabilityState.PASSED,
        evidence_id="pi-daily-r4-tui-footer-0bde5c50-cm",
    ),
)


def guardrails_evidence_state(
    *,
    footer_enabled: bool,
    codemode_enabled: bool,
    surface: Surface = Surface.TERMINAL_TUI,
    manifest: ComponentManifest | None = None,
    evidence_table: Sequence[DailyGuardrailsEvidenceRecord] | None = None,
) -> CapabilityState:
    """Return the compile-time Daily Guardrails evidence state for an exact launch combo."""
    loaded_manifest = load_guardrails_manifest() if manifest is None else manifest
    target = loaded_manifest.target
    dist = target.distribution
    if dist is None:
        return CapabilityState.UNVERIFIED
    key = DailyGuardrailsEvidenceKey(
        pi_artifact_sha256=target.artifact_digest,
        dist_tree_sha256=dist.tree_digest,
        runtime=(target.runtime.name, target.runtime.version, target.runtime.digest),
        loader=(target.loader.name, target.loader.version, target.loader.digest),
        peer_set=target.peers,
        guardrails_tree_sha256=loaded_manifest.object.tree_digest,
        ordered_entries=tuple(entry.path for entry in loaded_manifest.entry_points),
        defaults_sha256=guardrails_defaults_digest(loaded_manifest),
        daily_launcher_policy_revision=PI_DAILY_LAUNCHER_POLICY_REVISION,
        loader_env=tuple(sorted(GUARDRAILS_FORCED_LOADER_ENV.items())),
        footer_digest=PI_DAILY_FOOTER_PIN.sha256 if footer_enabled else None,
        codemode_enabled=codemode_enabled,
        surface=surface,
    )
    records = DAILY_GUARDRAILS_EVIDENCE if evidence_table is None else evidence_table
    for record in records:
        if record.key == key:
            return record.state
    return CapabilityState.UNVERIFIED


def guardrails_defaults_digest(manifest: ComponentManifest) -> str:
    """Return the pinned SHA-256 of ``src/shared/config/defaults.ts`` from the manifest."""
    for member in manifest.object.members:
        if member.type == "file" and member.path == PI_GUARDRAILS_DEFAULTS_RELPATH:
            if member.digest is None:
                break
            return member.digest
    raise GuardrailsError(
        "Guardrails manifest is missing pinned defaults.ts metadata",
        detail="tree_invalid",
    )


def _guardrails_inventory_digest(members: tuple[InventoryMember, ...]) -> str:
    return fingerprint([_member_record(member) for member in members])


@cache
def load_guardrails_source_manifest() -> ComponentManifest:
    """Load the pinned, unmodified Guardrails 0.24.2 source manifest from ``pi-lite``."""
    catalog = load_catalog("pi-lite")
    matches = [m for m in catalog.manifests if m.id == PI_GUARDRAILS_MANIFEST_ID]
    if len(matches) != 1:
        raise GuardrailsError(
            "Guardrails release manifest is missing or ambiguous",
            detail="tree_invalid",
        )
    manifest = matches[0]
    target = manifest.target
    dist = target.distribution
    if (
        target.host != "pi"
        or target.host_version != PI_DAILY_PI_VERSION
        or target.artifact_digest != PI_STANDALONE_DIGEST
        or target.platform != "linux"
        or target.architecture != "x86_64"
        or (target.runtime.name, target.runtime.version, target.runtime.digest)
        != PI_GUARDRAILS_RUNTIME
        or (target.loader.name, target.loader.version, target.loader.digest) != PI_GUARDRAILS_LOADER
        or target.peers != PI_GUARDRAILS_PEERS
        or dist is None
        or dist.tree_digest != PI_GUARDRAILS_DIST_TREE_SHA256
        or len(dist.members) != PI_GUARDRAILS_DIST_ENTRY_COUNT
        or sum(1 for m in dist.members if m.type == "file") != PI_GUARDRAILS_DIST_FILE_COUNT
    ):
        raise GuardrailsError(
            "Guardrails manifest host target does not match pinned standalone Pi 1.10.0",
            detail="host_mismatch",
        )
    _validate_guardrails(manifest.dependency_tree, manifest.entry_points)
    dep_pairs = tuple(sorted((d.name, d.version) for d in manifest.dependency_tree))
    files = [m for m in manifest.object.members if m.type == "file"]
    total_bytes = sum(m.byte_count for m in files)
    if (
        manifest.object.tree_digest != PI_GUARDRAILS_SOURCE_TREE_SHA256
        or _guardrails_inventory_digest(manifest.object.members) != PI_GUARDRAILS_SOURCE_TREE_SHA256
        or len(manifest.object.members) != PI_GUARDRAILS_ENTRY_COUNT
        or len(files) != PI_GUARDRAILS_FILE_COUNT
        or total_bytes != PI_GUARDRAILS_TOTAL_BYTES
        or tuple(e.path for e in manifest.entry_points) != PI_GUARDRAILS_ORDERED_ENTRIES
        or dep_pairs != PI_GUARDRAILS_EXPECTED_DEPS
        or guardrails_defaults_digest(manifest) != PI_GUARDRAILS_DEFAULTS_SHA256
    ):
        raise GuardrailsError(
            "Guardrails manifest tree does not match pinned 0.24.2 inventory",
            detail="tree_invalid",
        )
    # Verify notices/licenses are present inside the manifest object.
    file_paths = {m.path for m in files}
    for dep in manifest.dependency_tree:
        if not dep.notices or any(notice not in file_paths for notice in dep.notices):
            raise GuardrailsError(
                "Guardrails manifest is missing required license or notice files",
                detail="tree_invalid",
            )
    return manifest


@cache
def load_guardrails_manifest() -> ComponentManifest:
    """Load the pinned Pi Daily policy 4 inventory for the sealed tree."""
    source_manifest = load_guardrails_source_manifest()
    members = []
    for member in source_manifest.object.members:
        pin = _GUARDRAILS_DERIVED_MEMBERS.get(member.path)
        if pin is not None:
            if member.type != "file" or member.digest != pin.source_digest:
                raise GuardrailsError(
                    "Guardrails derived member does not match the pinned source digest",
                    detail="tree_invalid",
                )
            member = replace(member, byte_count=pin.byte_count, digest=pin.digest)
        members.append(member)
    derived_members = tuple(members)
    if _guardrails_inventory_digest(derived_members) != PI_GUARDRAILS_TREE_SHA256:
        raise GuardrailsError(
            "Guardrails derived inventory does not match the pinned tree digest",
            detail="tree_invalid",
        )
    return replace(
        source_manifest, object=ComponentObject(derived_members, PI_GUARDRAILS_TREE_SHA256)
    )


def _require_guardrails_manifest(
    supplied: ComponentManifest | None, pinned: ComponentManifest
) -> ComponentManifest:
    if supplied is not None and supplied != pinned:
        raise GuardrailsError(
            "Guardrails manifest does not match the pinned inventory", detail="tree_invalid"
        )
    return pinned


def guardrails_store_parent(state_dir: str | Path) -> Path:
    """Return ``<state_dir>/pi-daily/v1/guardrails``."""
    return store_base_root(state_dir) / "v1" / "guardrails"


def guardrails_sealed_root(
    state_dir: str | Path, tree_sha256: str = PI_GUARDRAILS_TREE_SHA256
) -> Path:
    """Return ``<state_dir>/pi-daily/v1/guardrails/<tree_sha256>``."""
    return guardrails_store_parent(state_dir) / tree_sha256


def guardrails_entry_paths(
    state_dir: str | Path, tree_sha256: str = PI_GUARDRAILS_TREE_SHA256
) -> tuple[str, str]:
    """Return the exact ordered sealed Guardrails entrypoint paths."""
    root = guardrails_sealed_root(state_dir, tree_sha256)
    return (
        str(root / PI_GUARDRAILS_ORDERED_ENTRIES[0]),
        str(root / PI_GUARDRAILS_ORDERED_ENTRIES[1]),
    )


def default_guardrails_source_dir(env: Mapping[str, str]) -> Path | None:
    """Return ``${XDG_DATA_HOME:-$HOME/.local/share}/sheba-inputs/pi-lite-r1-source``."""
    xdg_data = env.get("XDG_DATA_HOME")
    if xdg_data:
        if not os.path.isabs(xdg_data):
            return None
        base = Path(os.path.abspath(xdg_data))
    else:
        try:
            home = safeio.resolve_home_dir(dict(env))
        except RuntimeError:
            return None
        base = Path(os.path.abspath(Path(home) / ".local" / "share"))
    return base.joinpath(*PI_GUARDRAILS_DEFAULT_SOURCE_RELPATH)


def guardrails_scrub_env_keys(env: Mapping[str, str]) -> frozenset[str]:
    """Return loader override keys to remove before setting the pinned environment."""
    keys = set(GUARDRAILS_SCRUB_ENV_KEYS)
    for name in env:
        if name.startswith(GUARDRAILS_SCRUB_ENV_PREFIXES):
            keys.add(name)
    return frozenset(keys) - GUARDRAILS_FORCED_LOADER_ENV_KEYS


def guardrails_loader_env_matches(env: Mapping[str, str]) -> bool:
    """Validate the effective loader environment for a planned Guardrails launch."""
    return all(
        env.get(name) == value for name, value in GUARDRAILS_FORCED_LOADER_ENV.items()
    ) and env.keys().isdisjoint(guardrails_scrub_env_keys(env))


def validate_guardrails_source_arg(raw: str) -> Path:
    """Validate explicit ``--guardrails-source DIR`` syntax and canonical directory shape."""
    if not raw or "\0" in raw or "\n" in raw or "\r" in raw:
        raise InvalidInputError("invalid --guardrails-source path", code="invalid_arguments")
    lower = raw.casefold()
    if (
        "://" in raw
        or lower.startswith(("npm:", "git:", "github:", "gitlab:", "bitbucket:"))
        or lower.endswith((".tgz", ".tar.gz", ".tar", ".zip", ".whl"))
    ):
        raise InvalidInputError(
            "--guardrails-source requires a restored local directory, not a URL or archive",
            code="invalid_arguments",
        )
    if not os.path.isabs(raw):
        raise InvalidInputError(
            "--guardrails-source must be an absolute canonical directory path",
            code="invalid_arguments",
        )
    raw_norm = raw.rstrip("/") if raw != "/" else raw
    if ".." in PurePosixPath(raw_norm).parts or os.path.normpath(raw_norm) != raw_norm:
        raise InvalidInputError(
            "--guardrails-source must be a canonical directory path without '..'",
            code="invalid_arguments",
        )
    path = Path(raw_norm)
    try:
        info = os.lstat(path)
    except OSError as exc:
        safeio.reraise_if_io_error(exc)
        raise InvalidInputError(
            "--guardrails-source directory does not exist", code="invalid_arguments"
        ) from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise InvalidInputError(
            "--guardrails-source must be a real directory (not a symlink or file)",
            code="invalid_arguments",
        )
    try:
        resolved = Path(safeio.realpath_preserving_io(path))
    except OSError as exc:
        safeio.reraise_if_io_error(exc)
        raise InvalidInputError(
            "--guardrails-source could not be resolved", code="invalid_arguments"
        ) from None
    if resolved != path:
        raise InvalidInputError(
            "--guardrails-source must be canonical (no symlinked ancestors)",
            code="invalid_arguments",
        )
    nm = path / "node_modules"
    try:
        nm_info = os.lstat(nm)
    except OSError as exc:
        safeio.reraise_if_io_error(exc)
        raise InvalidInputError(
            "--guardrails-source must contain a direct child node_modules directory",
            code="invalid_arguments",
        ) from None
    if stat.S_ISLNK(nm_info.st_mode) or not stat.S_ISDIR(nm_info.st_mode):
        raise InvalidInputError(
            "--guardrails-source node_modules must be a real directory",
            code="invalid_arguments",
        )
    return path


def _is_canonical_restored_dir(path: Path) -> bool:
    if not path.is_absolute():
        return False
    try:
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            return False
        if Path(safeio.realpath_preserving_io(path)) != path:
            return False
        nm_info = os.lstat(path / "node_modules")
        return not stat.S_ISLNK(nm_info.st_mode) and stat.S_ISDIR(nm_info.st_mode)
    except OSError as exc:
        safeio.reraise_if_io_error(exc)
        return False


def _meta(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _check_non_writable_ancestors_strict(root: Path, *, detail: str = "tree_invalid") -> None:
    lexical = Path(os.path.abspath(root))
    canonical = Path(safeio.realpath_preserving_io(root))
    seen: set[Path] = set()
    queue: list[Path] = [lexical, canonical]
    while queue:
        current = queue.pop()
        if current in seen:
            continue
        seen.add(current)
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            parent = current.parent
            if parent != current and parent not in seen:
                queue.append(parent)
            continue
        except OSError as exc:
            safeio.reraise_if_io_error(exc)
            raise GuardrailsError(
                "Guardrails directory ancestor is inaccessible", detail=detail
            ) from None
        if stat.S_ISLNK(info.st_mode):
            raise GuardrailsError("Guardrails path must not traverse symlinks", detail=detail)
        if not stat.S_ISDIR(info.st_mode):
            raise GuardrailsError("Guardrails path ancestor is not a directory", detail=detail)
        mode = stat.S_IMODE(info.st_mode)
        if (mode & 0o022) and not (mode & stat.S_ISVTX):
            raise GuardrailsError(
                "Guardrails ancestor directory is group/world writable", detail=detail
            )
        parent = current.parent
        if parent != current and parent not in seen:
            queue.append(parent)


def _read_file_verified_at(
    dir_fd: int,
    name: str,
    member: InventoryMember,
    *,
    require_owner: int | None = None,
    exact_mode: int | None = None,
    forbid_go_write: bool = True,
) -> bytes:
    try:
        initial = os.lstat(name, dir_fd=dir_fd)
    except OSError as exc:
        safeio.reraise_if_io_error(exc)
        raise GuardrailsError(
            "Guardrails member is missing or inaccessible", detail="tree_invalid"
        ) from None
    mode = stat.S_IMODE(initial.st_mode)
    if (
        not stat.S_ISREG(initial.st_mode)
        or initial.st_nlink != 1
        or initial.st_size != member.byte_count
        or (exact_mode is None and bool(mode & 0o111) != member.executable)
        or (require_owner is not None and initial.st_uid != require_owner)
        or (exact_mode is not None and mode != exact_mode)
        or (forbid_go_write and (mode & 0o022))
    ):
        raise GuardrailsError("Guardrails member metadata mismatch", detail="tree_invalid")
    try:
        fd = os.open(name, _READ_FLAGS, dir_fd=dir_fd)
    except OSError as exc:
        safeio.reraise_if_io_error(exc)
        raise GuardrailsError(
            "Guardrails member could not be opened safely", detail="tree_invalid"
        ) from None
    try:
        before = os.fstat(fd)
        if _meta(before) != _meta(initial):
            raise GuardrailsError("Guardrails member changed during open", detail="tree_invalid")
        buf = bytearray()
        limit = member.byte_count + 1
        while len(buf) < limit:
            chunk = os.read(fd, min(64 * 1024, limit - len(buf)))
            if not chunk:
                break
            buf.extend(chunk)
        after = os.fstat(fd)
    except OSError as exc:
        safeio.reraise_if_io_error(exc)
        raise GuardrailsError("Guardrails member read failed", detail="tree_invalid") from None
    finally:
        os.close(fd)
    try:
        final_entry = os.lstat(name, dir_fd=dir_fd)
    except OSError as exc:
        safeio.reraise_if_io_error(exc)
        raise GuardrailsError(
            "Guardrails member vanished during verification", detail="tree_invalid"
        ) from None
    if _meta(before) != _meta(after) or _meta(before) != _meta(final_entry):
        raise GuardrailsError(
            "Guardrails member changed during verification", detail="tree_invalid"
        )
    raw = bytes(buf)
    if (
        len(raw) != member.byte_count
        or safeio.sha256_bytes(raw) != member.digest
        or _is_native(raw)
    ):
        raise GuardrailsError("Guardrails member digest mismatch", detail="tree_invalid")
    return raw


def _walk_verified_tree(
    dir_fd: int,
    children: Mapping[str, Mapping[str, InventoryMember]],
    *,
    require_owner: int | None,
    exact_dir_mode: int | None,
    exact_file_mode: int | None,
    contents: dict[str, bytes] | None = None,
    capture_only: str | None = None,
    path: str = "",
) -> None:
    expected = children[path]
    seen: set[str] = set()
    try:
        with os.scandir(dir_fd) as entries:
            entry_names = [entry.name for entry in entries]
    except OSError as exc:
        safeio.reraise_if_io_error(exc)
        raise GuardrailsError(
            "Guardrails directory cannot be listed", detail="tree_invalid"
        ) from None
    for name in entry_names:
        member = expected.get(name)
        if member is None or name in seen:
            raise GuardrailsError(
                "Guardrails tree contains unexpected entry", detail="tree_invalid"
            )
        seen.add(name)
        if member.type == "directory":
            try:
                child_fd, child_info = _open_dir_strict(
                    dir_fd,
                    name,
                    require_owner=require_owner,
                    exact_mode=exact_dir_mode,
                    forbid_go_write=True,
                )
            except FileNotFoundError:
                raise GuardrailsError(
                    "Guardrails directory vanished", detail="tree_invalid"
                ) from None
            except ConflictOrDeniedError:
                raise GuardrailsError(
                    "Guardrails directory ownership or permission mismatch",
                    detail="tree_invalid",
                ) from None
            try:
                before = _meta(child_info)
                _walk_verified_tree(
                    child_fd,
                    children,
                    require_owner=require_owner,
                    exact_dir_mode=exact_dir_mode,
                    exact_file_mode=exact_file_mode,
                    contents=contents,
                    capture_only=capture_only,
                    path=member.path,
                )
                if _meta(os.fstat(child_fd)) != before:
                    raise GuardrailsError(
                        "Guardrails directory changed during verification", detail="tree_invalid"
                    )
            finally:
                os.close(child_fd)
        else:
            raw = _read_file_verified_at(
                dir_fd,
                name,
                member,
                require_owner=require_owner,
                exact_mode=exact_file_mode,
            )
            if contents is not None and (capture_only is None or member.path == capture_only):
                contents[member.path] = raw
    if seen != expected.keys():
        raise GuardrailsError("Guardrails tree is missing required entries", detail="tree_invalid")


def _verify_sealed_tree_at(
    parent_fd: int,
    tree_name: str,
    manifest: ComponentManifest,
    expected_uid: int,
) -> None:
    try:
        root_fd, info = _open_dir_strict(
            parent_fd,
            tree_name,
            require_owner=expected_uid,
            exact_mode=0o500,
            forbid_go_write=True,
        )
    except FileNotFoundError:
        raise
    except ConflictOrDeniedError:
        raise GuardrailsError(
            "Guardrails sealed tree ownership or permission mismatch",
            detail="tree_invalid",
        ) from None
    try:
        before = _meta(info)
        children = _child_map(manifest.object.members)
        contents: dict[str, bytes] = {}
        _walk_verified_tree(
            root_fd,
            children,
            require_owner=expected_uid,
            exact_dir_mode=0o500,
            exact_file_mode=0o400,
            contents=contents,
            capture_only=PI_GUARDRAILS_DEFAULTS_RELPATH,
        )
        if _meta(os.fstat(root_fd)) != before:
            raise GuardrailsError(
                "Guardrails sealed tree changed during verification", detail="tree_invalid"
            )
        defaults_raw = contents.get(PI_GUARDRAILS_DEFAULTS_RELPATH)
        if (
            defaults_raw is None
            or safeio.sha256_bytes(defaults_raw) != PI_GUARDRAILS_DEFAULTS_SHA256
        ):
            raise GuardrailsError("Guardrails defaults digest mismatch", detail="tree_invalid")
    finally:
        os.close(root_fd)


def verify_sealed_guardrails_tree(
    state_dir: str | Path,
    *,
    manifest: ComponentManifest | None = None,
    expected_uid: int | None = None,
) -> GuardrailsMaterialization:
    """Strictly verify ``<state_dir>/pi-daily/v1/guardrails/<tree_sha256>`` read-only.

    Enforces ``0700`` parent dirs, ``0500`` tree dirs, ``0400`` files, owner UID,
    single-link regular files, non-writable ancestors, exact inventory closure,
    zero extra entries, and pinned ``defaults.ts`` digest.
    """
    loaded_manifest = _require_guardrails_manifest(manifest, load_guardrails_manifest())
    uid = os.geteuid() if expected_uid is None else expected_uid
    state = Path(os.path.abspath(Path(state_dir)))
    tree_name = loaded_manifest.object.tree_digest
    fds: list[int] = []
    try:
        _check_non_writable_ancestors_strict(state, detail="tree_invalid")
        state_fd, _ = _open_dir_strict(None, str(state), require_owner=uid, exact_mode=0o700)
        fds.append(state_fd)
        cur_fd = state_fd
        for segment in ("pi-daily", "v1", "guardrails"):
            cur_fd, _ = _open_dir_strict(cur_fd, segment, require_owner=uid, exact_mode=0o700)
            fds.append(cur_fd)
        try:
            os.lstat(tree_name, dir_fd=cur_fd)
        except FileNotFoundError:
            return "missing"
        _verify_sealed_tree_at(cur_fd, tree_name, loaded_manifest, uid)
        return "verified"
    except FileNotFoundError:
        return "missing"
    except GuardrailsError:
        raise
    except ConflictOrDeniedError:
        raise GuardrailsError(
            "Guardrails sealed store directory is invalid or tampered",
            detail="tree_invalid",
        ) from None
    except OSError as exc:
        safeio.reraise_if_io_error(exc)
        raise GuardrailsError(
            "Guardrails sealed store cannot be verified",
            detail="tree_invalid",
        ) from None
    finally:
        for fd in reversed(fds):
            os.close(fd)


def read_and_verify_guardrails_source(
    source: Path,
    *,
    manifest: ComponentManifest | None = None,
    excluded: Iterable[Path] = (),
    denied_roots: Sequence[str] = (),
) -> dict[str, bytes]:
    """Verify restored Guardrails source directory and capture exact verified bytes."""
    from sheba.shim_state import path_uses_denied_instance_root

    if path_uses_denied_instance_root((source,), denied_roots, check_overlap=True):
        raise GuardrailsError(
            "Guardrails source overlaps an unauthorized private instance",
            detail="tree_invalid",
            hint="Supply a verified restored Guardrails 0.24.2 source outside private instances.",
        )
    loaded_manifest = _require_guardrails_manifest(manifest, load_guardrails_source_manifest())
    if not _is_canonical_restored_dir(source):
        raise GuardrailsError(
            "Guardrails source must be an absolute canonical directory containing node_modules",
            detail="tree_invalid",
        )
    _check_non_writable_ancestors_strict(source, detail="tree_invalid")
    try:
        verify_object(loaded_manifest.object, source, private=False, excluded=excluded)
    except (ConflictOrDeniedError, InvalidInputError, PathError) as exc:
        safeio.reraise_if_io_error(exc)
        raise GuardrailsError(
            "Guardrails source tree does not match the pinned 0.24.2 inventory",
            detail="tree_invalid",
        ) from None

    # Re-read and verify every file through strict dirfd handles into memory.
    uid = os.geteuid()
    contents: dict[str, bytes] = {}
    root_fd = None
    try:
        root_fd, info = _open_dir_strict(None, str(source), require_owner=uid, forbid_go_write=True)
        before = _meta(info)
        _walk_verified_tree(
            root_fd,
            _child_map(loaded_manifest.object.members),
            require_owner=uid,
            exact_dir_mode=None,
            exact_file_mode=None,
            contents=contents,
        )
        if _meta(os.fstat(root_fd)) != before:
            raise GuardrailsError(
                "Guardrails source changed during verification", detail="tree_invalid"
            )
    except GuardrailsError:
        raise
    except (FileNotFoundError, ConflictOrDeniedError, OSError) as exc:
        safeio.reraise_if_io_error(exc)
        raise GuardrailsError(
            "Guardrails source tree could not be verified safely",
            detail="tree_invalid",
        ) from None
    finally:
        if root_fd is not None:
            os.close(root_fd)

    _verify_guardrails_snapshot(contents, loaded_manifest)
    return contents


def _verify_guardrails_snapshot(contents: dict[str, bytes], manifest: ComponentManifest) -> None:
    files = {m.path: m for m in manifest.object.members if m.type == "file"}
    if contents.keys() != files.keys():
        raise GuardrailsError("Guardrails snapshot has a different file set", detail="tree_invalid")
    for relpath, member in files.items():
        raw = contents[relpath]
        if (
            type(raw) is not bytes
            or len(raw) != member.byte_count
            or safeio.sha256_bytes(raw) != member.digest
            or _is_native(raw)
        ):
            raise GuardrailsError("Guardrails snapshot digest mismatch", detail="tree_invalid")
    if guardrails_defaults_digest(manifest) != PI_GUARDRAILS_DEFAULTS_SHA256:
        raise GuardrailsError("Guardrails defaults.ts digest mismatch", detail="tree_invalid")


def derive_guardrails_contents(contents: Mapping[str, bytes]) -> dict[str, bytes]:
    """Verify a complete source snapshot and derive the pinned Pi Daily policy 4 bytes."""
    derived = dict(contents)
    _verify_guardrails_snapshot(derived, load_guardrails_source_manifest())

    # Keep only Panel and truncateToWidth from the UI barrel, and omit the three
    # unused editors from the settings barrel to reduce eager module loading.
    ui_exports = derived[_UI_EXPORTS_PATH].splitlines(keepends=True)
    derived[_UI_EXPORTS_PATH] = b"".join(
        line for line in ui_exports if line.endswith(_USED_UI_EXPORTS)
    )
    derived[_SETTINGS_EXPORTS_PATH], removed = _UNUSED_SETTINGS_EXPORTS.subn(
        b"", derived[_SETTINGS_EXPORTS_PATH]
    )
    if removed != 3:
        raise GuardrailsError(
            "Guardrails settings export trim does not match the pinned source",
            detail="tree_invalid",
        )
    for path, pin in _GUARDRAILS_DERIVED_MEMBERS.items():
        for original, compact in pin.replacements:
            if derived[path].count(original) != 1:
                raise GuardrailsError(
                    "Guardrails compact layout does not match the pinned source",
                    detail="tree_invalid",
                )
            derived[path] = derived[path].replace(original, compact, 1)
    _verify_guardrails_snapshot(derived, load_guardrails_manifest())
    return derived


def _stage_sealed_tree(
    dir_fd: int,
    children: Mapping[str, Mapping[str, InventoryMember]],
    contents: Mapping[str, bytes],
    uid: int,
    created_dirs: list[tuple[int, str, tuple[int, int]]],
    path: str = "",
) -> None:
    """Populate a staging directory tree with 0400 files and chmod subdirs bottom-up to 0500."""
    for name, member in sorted(children[path].items()):
        if member.type == "directory":
            os.mkdir(name, 0o700, dir_fd=dir_fd)
            child_fd, child_info = _open_dir_strict(
                dir_fd, name, require_owner=uid, exact_mode=None, forbid_go_write=False
            )
            try:
                mode = stat.S_IMODE(child_info.st_mode)
                if mode == (0o700 | stat.S_ISGID):
                    os.fchmod(child_fd, 0o700)
                    child_info = os.fstat(child_fd)
                if stat.S_IMODE(child_info.st_mode) != 0o700:
                    raise GuardrailsError(
                        "Guardrails staging directory permission mismatch", detail="tree_invalid"
                    )
                child_id = (child_info.st_dev, child_info.st_ino)
                created_dirs.append((dir_fd, name, child_id))
                _stage_sealed_tree(child_fd, children, contents, uid, created_dirs, member.path)
                _fsync_directory(child_fd)
                os.fchmod(child_fd, 0o500)
            finally:
                os.close(child_fd)
        else:
            raw = contents[member.path]
            file_fd = os.open(name, _WRITE_FLAGS, 0o600, dir_fd=dir_fd)
            try:
                view = memoryview(raw)
                written = 0
                while written < len(view):
                    step = os.write(file_fd, view[written:])
                    if step <= 0:
                        raise OSError(errno.EIO, "short write")
                    written += step
                os.fsync(file_fd)
                os.fchmod(file_fd, 0o400)
            finally:
                os.close(file_fd)
    _fsync_directory(dir_fd)


def _remove_staging_recursive(dir_fd: int, expected_id: tuple[int, int]) -> None:
    """Best-effort cleanup of a staging tree created by this process (matched by inode)."""
    info = os.fstat(dir_fd)
    if (info.st_dev, info.st_ino) != expected_id:
        return
    if stat.S_IMODE(info.st_mode) != 0o700:
        with suppress(OSError):
            os.fchmod(dir_fd, 0o700)
    with suppress(OSError):
        with os.scandir(dir_fd) as entries:
            items = [(entry.name, entry.stat(follow_symlinks=False)) for entry in entries]
        for name, child_info in items:
            if stat.S_ISDIR(child_info.st_mode):
                with suppress(OSError):
                    child_fd = os.open(name, _DIR_FLAGS, dir_fd=dir_fd)
                    try:
                        _remove_staging_recursive(child_fd, (child_info.st_dev, child_info.st_ino))
                    finally:
                        os.close(child_fd)
                    os.rmdir(name, dir_fd=dir_fd)
            else:
                with suppress(OSError):
                    os.unlink(name, dir_fd=dir_fd)


def publish_guardrails_tree_locked(
    state_dir: str | Path,
    source: Path | None = None,
    *,
    manifest: ComponentManifest | None = None,
    contents: Mapping[str, bytes] | None = None,
    config: LoadedConfig | None = None,
    env: Mapping[str, str] | None = None,
    denied_roots: Sequence[str] = (),
    shim_dir: str | Path | None = None,
    effective_uid_fn: Callable[[], int] = os.geteuid,
    on_staged: Callable[[Path, tuple[int, int], tuple[int, int]], None] | None = None,
) -> Path:
    """Atomically publish the derived Guardrails tree under ``state.lock``.

    Both ``source`` and ``contents`` refer to the original pinned source inventory.
    """
    uid = effective_uid_fn()
    if uid == 0:
        raise ConflictOrDeniedError(
            "root execution is unsupported for writable projections",
            code="root_execution_unsupported_for_writable_projection",
        )
    loaded_manifest = _require_guardrails_manifest(manifest, load_guardrails_manifest())
    guard_store_destination(
        state_dir, config=config, env=env, denied_roots=denied_roots, shim_dir=shim_dir
    )
    if contents is None:
        if source is None:
            raise GuardrailsError("Guardrails source directory is missing", detail="source_missing")
        contents = read_and_verify_guardrails_source(
            source,
            excluded=(Path(os.path.abspath(Path(state_dir))),),
            denied_roots=denied_roots,
        )
    derived_bytes = derive_guardrails_contents(contents)

    state = Path(os.path.abspath(Path(state_dir)))
    tree_name = loaded_manifest.object.tree_digest
    target = guardrails_sealed_root(state, tree_name)
    check_guardrails_shadow_node_modules(state, sealed_root=target)
    children = _child_map(loaded_manifest.object.members)
    fds: list[int] = []
    with safeio.scoped_private_umask():
        try:
            with safeio._directory_fd(state, required_mode=0o700, create_root=True) as state_fd:
                cur_fd = state_fd
                for segment in ("pi-daily", "v1", "guardrails"):
                    cur_fd = _open_or_create_private_dir(cur_fd, segment, uid)
                    fds.append(cur_fd)
                parent_fd = cur_fd
                try:
                    os.lstat(tree_name, dir_fd=parent_fd)
                except FileNotFoundError:
                    pass
                else:
                    # Existing target must pass strict verification; never overwrite corrupt trees.
                    _verify_sealed_tree_at(parent_fd, tree_name, loaded_manifest, uid)
                    return target

                stage_name = f".stage-{token_hex(8)}"
                os.mkdir(stage_name, 0o700, dir_fd=parent_fd)
                stage_fd, stage_info = _open_dir_strict(
                    parent_fd, stage_name, require_owner=uid, exact_mode=None, forbid_go_write=False
                )
                stage_id = (stage_info.st_dev, stage_info.st_ino)
                committed = False
                try:
                    mode = stat.S_IMODE(stage_info.st_mode)
                    if mode == (0o700 | stat.S_ISGID):
                        os.fchmod(stage_fd, 0o700)
                        stage_info = os.fstat(stage_fd)
                    if stat.S_IMODE(stage_info.st_mode) != 0o700:
                        raise GuardrailsError(
                            "Guardrails staging directory permission mismatch",
                            detail="tree_invalid",
                        )
                    _stage_sealed_tree(stage_fd, children, derived_bytes, uid, [])
                    os.fchmod(stage_fd, 0o500)
                    os.close(stage_fd)
                    stage_fd = -1
                    check_guardrails_shadow_node_modules(state, sealed_root=target)
                    if on_staged is not None:
                        parent_info = os.fstat(parent_fd)
                        on_staged(target, (parent_info.st_dev, parent_info.st_ino), stage_id)
                    _verify_sealed_tree_at(parent_fd, stage_name, loaded_manifest, uid)
                    try:
                        if not _rename_noreplace_at(parent_fd, stage_name, tree_name):
                            raise GuardrailsError(
                                "Guardrails publication requires atomic no-replace rename",
                                detail="tree_invalid",
                            )
                        committed = True
                    except OSError as exc:
                        if exc.errno in (errno.EEXIST, errno.ENOTEMPTY):
                            raise GuardrailsError(
                                "Guardrails sealed object appeared concurrently",
                                detail="tree_invalid",
                            ) from None
                        raise
                    _fsync_directory(parent_fd)
                finally:
                    if stage_fd >= 0:
                        _remove_staging_recursive(stage_fd, stage_id)
                        os.close(stage_fd)
                    if not committed:
                        with suppress(OSError):
                            info = os.lstat(stage_name, dir_fd=parent_fd)
                            if (
                                stat.S_ISDIR(info.st_mode)
                                and (info.st_dev, info.st_ino) == stage_id
                            ):
                                cleanup_fd = os.open(stage_name, _DIR_FLAGS, dir_fd=parent_fd)
                                try:
                                    _remove_staging_recursive(cleanup_fd, stage_id)
                                finally:
                                    os.close(cleanup_fd)
                                os.rmdir(stage_name, dir_fd=parent_fd)
        except (GuardrailsError, ConflictOrDeniedError, StateIOError):
            raise
        except PathError as exc:
            if exc.exit_code == ExitCode.IO_OR_CORRUPT_STATE:
                raise StateIOError(
                    "Guardrails sealed tree publication failed", code="pi_daily_asset_io_error"
                ) from None
            raise GuardrailsError(
                "Guardrails sealed tree publication failed", detail="tree_invalid"
            ) from None
        except InvalidInputError:
            raise GuardrailsError(
                "Guardrails sealed store directory is invalid", detail="tree_invalid"
            ) from None
        except OSError as exc:
            if exc.errno != errno.EROFS and safeio.is_io_oserror(exc):
                raise StateIOError(
                    "Guardrails sealed tree publication failed", code="pi_daily_asset_io_error"
                ) from None
            raise GuardrailsError(
                "Guardrails sealed tree publication failed", detail="tree_invalid"
            ) from None
        finally:
            for fd in reversed(fds):
                os.close(fd)
    return target


def rollback_guardrails_preparation(
    target: Path, parent_identity: tuple[int, int], stage_identity: tuple[int, int]
) -> Path | None:
    """Withdraw a newly published, unchanged object and return any residual path."""

    def changed() -> GuardrailsError:
        return GuardrailsError("Guardrails preparation changed", detail="tree_invalid")

    def check_entry(fd: int, name: str, expected: os.stat_result) -> None:
        if _meta(os.lstat(name, dir_fd=fd)) != _meta(expected):
            raise changed()

    residual = target
    try:
        with ExitStack() as stack:
            _check_non_writable_ancestors_strict(target.parent)
            try:
                parent_fd = stack.enter_context(
                    safeio.open_publish_dir(target.parent, require_exact_mode=0o700)
                )
            except FileNotFoundError:
                return None
            parent = os.fstat(parent_fd)
            if (parent.st_dev, parent.st_ino) != parent_identity:
                raise changed()
            try:
                original = os.lstat(target.name, dir_fd=parent_fd)
            except FileNotFoundError:
                return None
            if (original.st_dev, original.st_ino) != stage_identity:
                raise changed()

            uid = os.geteuid()
            manifest = load_guardrails_manifest()
            if target.name != manifest.object.tree_digest:
                raise changed()
            _verify_sealed_tree_at(parent_fd, target.name, manifest, uid)
            quarantine = f".rollback-{token_hex(16)}"

            def before_rename() -> None:
                current_parent = os.lstat(target.parent)
                if (
                    not os.path.samestat(parent, current_parent)
                    or stat.S_IMODE(current_parent.st_mode) != 0o700
                    or current_parent.st_uid != uid
                ):
                    raise changed()
                check_entry(parent_fd, target.name, original)

            if not _rename_noreplace_at(
                parent_fd, target.name, quarantine, before_replace=before_rename
            ):
                raise changed()
            residual = target.with_name(quarantine)
            quarantined = os.lstat(quarantine, dir_fd=parent_fd)
            try:
                if not os.path.samestat(original, quarantined):
                    raise changed()
                _verify_sealed_tree_at(parent_fd, quarantine, manifest, uid)
                check_entry(parent_fd, quarantine, quarantined)
            except (Exception, KeyboardInterrupt):
                if _rename_noreplace_at(
                    parent_fd,
                    quarantine,
                    target.name,
                    before_replace=lambda: check_entry(parent_fd, quarantine, quarantined),
                ):
                    residual = target
                    _fsync_directory(parent_fd)
                raise

            children = _child_map(manifest.object.members)

            def remove_tree(fd: int, name: str, expected: os.stat_result, relpath: str) -> None:
                opened_fd, info = _open_dir_strict(fd, name, require_owner=uid, exact_mode=0o500)
                try:
                    if _meta(info) != _meta(expected):
                        raise changed()
                    members = children[relpath]
                    if set(os.listdir(opened_fd)) != members.keys():
                        raise changed()
                    os.fchmod(opened_fd, 0o700)
                    for child_name, member in members.items():
                        child = os.lstat(child_name, dir_fd=opened_fd)
                        if member.type == "directory":
                            remove_tree(opened_fd, child_name, child, member.path)
                        else:
                            _read_file_verified_at(
                                opened_fd, child_name, member, require_owner=uid, exact_mode=0o400
                            )
                            check_entry(opened_fd, child_name, child)
                            os.unlink(child_name, dir_fd=opened_fd)
                    if not os.path.samestat(info, os.lstat(name, dir_fd=fd)):
                        raise changed()
                    os.rmdir(name, dir_fd=fd)
                finally:
                    os.close(opened_fd)

            remove_tree(parent_fd, quarantine, quarantined, "")
            residual = target
            _fsync_directory(parent_fd)
            try:
                os.lstat(target.name, dir_fd=parent_fd)
            except FileNotFoundError:
                return None
    except (Exception, KeyboardInterrupt):
        pass
    return residual


def verify_guardrails_host_target(
    binary: str | Path,
    *,
    denied_roots: Sequence[str] = (),
    manifest: ComponentManifest | None = None,
) -> ComponentManifest:
    """Verify the launch binary matches the pinned standalone Pi 1.10.0 distribution tree."""
    from sheba.shim_state import open_digest_pinned_artifact, path_uses_denied_instance_root

    loaded_manifest = load_guardrails_manifest() if manifest is None else manifest
    path = Path(binary)
    if denied_roots and path_uses_denied_instance_root(
        (path, path.parent), denied_roots, check_overlap=True
    ):
        raise GuardrailsError(
            "Guardrails host binary overlaps a denied instance root", detail="host_mismatch"
        )
    if path.name != "pi":
        raise GuardrailsError(
            "Guardrails requires the pinned standalone Pi 1.10.0 binary",
            detail="host_mismatch",
        )
    try:
        with open_digest_pinned_artifact(str(path), loaded_manifest.target.artifact_digest) as art:
            if art is None:
                raise GuardrailsError(
                    "Pi binary does not match the pinned standalone Pi 1.10.0 digest",
                    detail="host_mismatch",
                )
            fd, hashed = art
            if standalone_identity(loaded_manifest.target, path, fd, hashed) is None:
                raise GuardrailsError(
                    "Pi standalone distribution failed Guardrails qualification checks",
                    detail="host_mismatch",
                )
    except GuardrailsError:
        raise
    except (HostUnavailableError, ConflictOrDeniedError, PathError, OSError) as exc:
        safeio.reraise_if_io_error(exc)
        raise GuardrailsError(
            "Pi standalone distribution does not match Guardrails qualification pins",
            detail="host_mismatch",
        ) from None
    return loaded_manifest


def check_guardrails_shadow_node_modules(
    state_dir: str | Path,
    *,
    sealed_root: Path | None = None,
) -> None:
    """Reject writable or shadowing ``node_modules`` above the sealed Guardrails tree."""
    state = Path(os.path.abspath(Path(state_dir)))
    target = (
        guardrails_sealed_root(state) if sealed_root is None else Path(os.path.abspath(sealed_root))
    )
    # Jiti matches these strings anywhere in the filename. An ancestor match
    # would send the entire sealed tree through the native loader.
    if any(f"node_modules/{module}/" in f"{target}/" for module in _GUARDRAILS_NATIVE_MODULES):
        raise GuardrailsError(
            "Guardrails store path overlaps a native loader module",
            detail="tree_invalid",
            hint="Choose a Sheba state directory outside the native loader module paths.",
        )
    hint = "Remove writable or shadowing node_modules from ancestors of the sealed Guardrails tree."
    for ancestor in target.parents:
        candidate = ancestor / "node_modules"
        try:
            info = os.lstat(candidate)
        except FileNotFoundError:
            continue
        except OSError as exc:
            safeio.reraise_if_io_error(exc)
            raise GuardrailsError(
                "cannot verify absence of shadow node_modules above Guardrails store",
                detail="tree_invalid",
                hint=hint,
            ) from None
        inside_state = ancestor == state or ancestor.is_relative_to(state)
        if inside_state:
            raise GuardrailsError(
                "shadow node_modules detected inside Sheba state directory",
                detail="tree_invalid",
                hint=hint,
            )
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise GuardrailsError(
                "unsafe node_modules entry above Guardrails store",
                detail="tree_invalid",
                hint=hint,
            )
        mode = stat.S_IMODE(info.st_mode)
        if mode & 0o222:
            raise GuardrailsError(
                "writable shadow node_modules detected above Guardrails store",
                detail="tree_invalid",
                hint=hint,
            )
        for scope in _SHADOW_SCOPES:
            try:
                os.lstat(candidate / scope)
            except FileNotFoundError:
                continue
            except OSError as exc:
                safeio.reraise_if_io_error(exc)
                raise GuardrailsError(
                    "shadow node_modules scope could not be verified",
                    detail="tree_invalid",
                    hint=hint,
                ) from None
            raise GuardrailsError(
                "shadow scoped packages detected above Guardrails store",
                detail="tree_invalid",
                hint=hint,
            )


def _lstat_rel_chain(root: Path, rel_parts: tuple[str, ...]) -> tuple[tuple[int, ...] | None, bool]:
    """Metadata-only lstat along ``root / rel_parts`` without opening any file.

    Returns ``(metadata_or_none, exists_as_policy_override)``. Raises ``GuardrailsError``
    with ``detail="policy_override"`` on symlink/ENOTDIR/unverifiable intermediate paths.
    """
    current = root
    for idx, part in enumerate(rel_parts):
        current = current / part
        is_leaf = idx == len(rel_parts) - 1
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            return None, False
        except OSError as exc:
            safeio.reraise_if_io_error(exc)
            raise GuardrailsError(
                "Guardrails policy override location cannot be verified",
                detail="policy_override",
            ) from None
        if is_leaf:
            return _meta(info), True
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise GuardrailsError(
                "Guardrails policy override directory is a symlink or non-directory",
                detail="policy_override",
            )
    return None, False


def check_guardrails_policy_overrides(
    cwd: str | Path,
    agent_dir: str | Path,
) -> tuple[GuardrailsPolicyObservation, ...]:
    """Metadata-only ``lstat`` check forbidding any ``guardrails.json`` override file.

    Never opens, reads, migrates, or moves ``guardrails.json``. Returns observations
    that ``verify_pi_daily_pre_handoff`` re-checks right before ``execve``.
    """
    agent = Path(os.path.abspath(Path(agent_dir)))
    project = Path(os.path.abspath(Path(cwd)))
    targets: list[tuple[Path, tuple[str, ...]]] = [(agent, ("extensions", "guardrails.json"))]
    for directory in (project, *project.parents):
        targets.append((directory, (".pi", "extensions", "guardrails.json")))
    observations: list[GuardrailsPolicyObservation] = []
    for root, rel_parts in targets:
        meta, exists = _lstat_rel_chain(root, rel_parts)
        if exists:
            raise GuardrailsError(
                "Guardrails policy override file (guardrails.json) is forbidden for qualified "
                "launches",
                detail="policy_override",
                hint=(
                    "Remove the guardrails.json override or set guardrails = false "
                    "in [profiles.pi-daily.pi]."
                ),
            )
        observations.append((str(root), rel_parts, meta))
    return tuple(observations)


def verify_guardrails_policy_observations(
    observations: Sequence[GuardrailsPolicyObservation],
) -> bool:
    """Re-verify recorded ``guardrails.json`` absence observations right before handoff."""
    for root_str, rel_parts, recorded in observations:
        try:
            meta, exists = _lstat_rel_chain(Path(root_str), rel_parts)
        except GuardrailsError:
            return False
        if exists or meta != recorded:
            return False
    return True


def build_guardrails_state(
    *,
    requested: bool,
    planned: bool = False,
    materialization: GuardrailsMaterialization = "not_checked",
    qualification: CapabilityState = CapabilityState.UNVERIFIED,
    detail: str | None = None,
    tree_sha256: str | None = None,
    sealed_root: str | None = None,
    entry_paths: tuple[str, ...] = (),
) -> PiDailyGuardrailsState:
    if detail is not None and detail not in PI_GUARDRAILS_DETAIL_ENUM:
        raise ValueError(f"invalid guardrails detail: {detail!r}")
    return PiDailyGuardrailsState(
        requested=requested,
        planned=planned,
        version=PI_DAILY_GUARDRAILS_VERSION,
        materialization=materialization,
        qualification=qualification,
        detail=detail,
        tree_sha256=tree_sha256,
        sealed_root=sealed_root,
        entry_paths=entry_paths,
    )
