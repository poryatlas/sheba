"""L0 static and live Pi-runtime unit tests for extensions/sheba-pi-footer.ts."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

import pytest

_CHECKOUT = Path(__file__).resolve().parents[1]
_FOOTER_PATH = (
    _CHECKOUT / "src" / "sheba" / "data" / "pi-daily" / "v1" / "extensions" / "sheba-pi-footer.ts"
)


def test_pi_daily_footer_static_invariants() -> None:
    src = _FOOTER_PATH.read_text(encoding="utf-8")
    imports = re.findall(r'^import\s+(type\s+)?[^;]+from\s+"([^"]+)";', src, flags=re.M)
    assert imports == [
        ("type ", "@earendil-works/pi-coding-agent"),
        ("", "@earendil-works/pi-tui"),
        ("", "node:path"),
    ]
    assert 'if (ctx.mode !== "tui") return;' in src
    assert 'process.env.SHEBA_PI_FOOTER_NERD_FONT === "1"' in src
    assert ".unref" in src
    for forbidden in (
        "console.",
        "ctx.ui.notify",
        "ctx.ui.confirm",
        "ctx.ui.select",
        "ctx.ui.input",
        "ctx.ui.editor",
        "registerTool",
        "registerProvider",
        "registerCommand",
        "child_process",
        "node:fs",
        "process.cwd(",
        "fetch(",
        "pi-footer.ts",
        "guardrails",
        "$0.00",
    ):
        assert forbidden not in src, forbidden


def _require_pinned_pi() -> Path:
    raw_bin = os.environ.get("SHEBA_TEST_PI_BIN", "")
    expected_sha = os.environ.get("SHEBA_TEST_PI_EXPECTED_SHA256", "")
    if not raw_bin or not expected_sha:
        pytest.skip(
            "set SHEBA_TEST_PI_BIN and SHEBA_TEST_PI_EXPECTED_SHA256 to run Footer TS tests"
        )
    binary = Path(raw_bin)
    if not binary.is_absolute() or not binary.is_file():
        pytest.skip("SHEBA_TEST_PI_BIN is not an existing absolute file")
    if hashlib.sha256(binary.read_bytes()).hexdigest() != expected_sha:
        pytest.fail("SHEBA_TEST_PI_BIN SHA-256 mismatch")
    return binary


def test_pi_daily_footer_behavior_matrix_in_pi_runtime(tmp_path: Path) -> None:
    binary = _require_pinned_pi()
    home = tmp_path / "home"
    agent = tmp_path / "agent"
    home.mkdir()
    agent.mkdir()
    harness = tmp_path / "footer-harness.ts"
    result_file = tmp_path / "result.json"

    harness.write_text(
        f"""
import type {{ ExtensionAPI }} from "@earendil-works/pi-coding-agent";
import {{ visibleWidth }} from "@earendil-works/pi-tui";
import {{ writeFileSync }} from "node:fs";
import registerFooter, {{ createFooterState }} from {str(_FOOTER_PATH)!r};

function assert(cond: unknown, msg: string): void {{
  if (!cond) throw new Error(msg);
}}

export default function (pi: ExtensionAPI) {{
  pi.on("session_start", () => {{
    // 1. Default export RPC/json/print guard: never calls setFooter when mode !== "tui".
    for (const mode of ["rpc", "json", "print"] as const) {{
      const handlers: Record<string, Function> = {{}};
      let setFooterCalls = 0;
      registerFooter({{
        on: (name: string, fn: Function) => {{ handlers[name] = fn; }},
        getThinkingLevel: () => "high",
      }} as any);
      handlers.session_start({{}}, {{
        mode,
        hasUI: true,
        model: {{ provider: "p", id: "m" }},
        getContextUsage: () => ({{ tokens: 100, contextWindow: 1000, percent: 10 }}),
        sessionManager: {{ getBranch: () => [], getLeafId: () => null }},
        ui: {{ setFooter: () => {{ setFooterCalls += 1; }} }},
      }});
      assert(setFooterCalls === 0, `setFooter called in ${{mode}}`);
    }}

    // 2. Width matrix + ANSI/OSC/C0/C1/bidi sanitization + CJK/emoji + empty branch.
    let now = 1000;
    let branchCalls = 0;
    let unsubCount = 0;
    let renderCount = 0;
    const entries: Record<string, any> = {{
      u1: {{ type: "message", id: "u1", parentId: null, message: {{ role: "user" }} }},
      a1: {{
        type: "message",
        id: "a1",
        parentId: "u1",
        message: {{
          role: "assistant",
          usage: {{
            input: 1000,
            output: 300,
            cacheRead: 9999,
            cacheWrite: 8888,
            cost: {{ total: 0.004 }},
          }},
        }},
      }},
    }};
    let branchSeq = [entries.u1, entries.a1];
    let leafId: string | null = "a1";
    let branchVal = "\\x1b]0;evil\\x07\\x1b[31mfeat/中文🚀\\r\\n\\u202e\\x9b31mdev";
    let branchListener: (() => void) | undefined;
    let forbidBranchScan = false;
    const ctx = {{
      cwd: "/private-parent/nested/\\x1b[31m流光\\x9d0;hidden\\x9c笔记🚀\\u202e\\r/",
      model: {{ provider: "prov\\x1b[32m", id: "模型名-long-🚀\\nname" }},
      getContextUsage: () => ({{ tokens: 31000, contextWindow: 100000, percent: 31 }}),
      sessionManager: {{
        getBranch: () => {{
          if (forbidBranchScan) throw new Error("getBranch scanned during render!");
          branchCalls += 1;
          return branchSeq;
        }},
        getEntry: (id: string) => entries[id],
        getLeafId: () => leafId,
      }},
    }} as any;
    const state = createFooterState(
      {{ getThinkingLevel: () => "high" }} as any,
      ctx,
      false,
      1000,
      () => now,
    );
    assert(branchCalls === 1, "expected initial recompute");
    const comp = state.mount(
      {{ requestRender: () => {{ renderCount += 1; }} }},
      {{ fg: (_c: string, s: string) => s }},
      {{
        getGitBranch: () => branchVal,
        onBranchChange: (cb: () => void) => {{
          branchListener = cb;
          return () => {{ unsubCount += 1; }};
        }},
      }},
    );

    const widths = [0, 1, 20, 60, 69, 70, 90, 119, 120, 130];
    const samples: Record<string, string[]> = {{}};
    forbidBranchScan = true;
    for (const w of widths) {{
      const lines = comp.render(w);
      samples[String(w)] = lines;
      if (w <= 0) {{
        assert(lines.length === 0, "width 0 must return []");
      }} else if (w <= 69) {{
        assert(lines.length === 1, `width ${{w}} must have 1 line`);
      }} else if (w <= 119) {{
        assert(lines.length === 2, `width ${{w}} must have 2 lines`);
      }} else {{
        assert(lines.length === 3, `width ${{w}} must have 3 lines`);
      }}
      for (const line of lines) {{
        assert(visibleWidth(line) <= w, `width ${{w}} overflow: ${{visibleWidth(line)}}`);
        assert(!/[\\x00-\\x1f\\x7f-\\x9f\\u202e]/.test(line), `control char leaked at ${{w}}`);
        assert(!/private-parent|nested|hidden|evil|31m/.test(line), `unsafe text at ${{w}}`);
      }}
    }}
    forbidBranchScan = false;

    const compact = samples["60"][0];
    assert(compact.startsWith("流光笔记🚀"), `compact project basename missing: ${{compact}}`);
    assert(compact.includes("ctx 31%"), `compact context needs a label: ${{compact}}`);
    assert(!compact.includes("1k/300"), `compact row should omit secondary totals: ${{compact}}`);
    const mid = samples["70"];
    assert(mid[0].startsWith("流光笔记🚀 · branch feat/中文🚀 dev"), `mid identity: ${{mid[0]}}`);
    assert(mid[1].startsWith("ctx 31% (31k/100k)"), `mid context: ${{mid[1]}}`);
    assert(mid[1].endsWith("elapsed 00:00"), `mid elapsed: ${{mid[1]}}`);
    assert(mid.every((line) => visibleWidth(line) === 70), "mid right groups must align");

    const wide = comp.render(130).join("\\n");
    assert(wide.includes("prov/模型名-long-🚀 name"), `wide provider and model: ${{wide}}`);
    assert(wide.includes("in/out 1k/300"), `cache tokens must not be double counted: ${{wide}}`);
    assert(wide.includes("<$0.01"), `sub-cent positive cost expected <$0.01: ${{wide}}`);
    assert(!wide.includes("$0.00"), `never render $0.00: ${{wide}}`);
    assert(samples["130"].every((line) => visibleWidth(line) === 130), "wide groups must align");

    // 3. Incremental turn_end with tool result uses O(1) getEntry (no getBranch scan).
    const beforeBranches = branchCalls;
    entries.u2 = {{ type: "message", id: "u2", parentId: "a1", message: {{ role: "user" }} }};
    entries.a2 = {{
      type: "message",
      id: "a2",
      parentId: "u2",
      message: {{
        role: "assistant",
        usage: {{ input: 200, output: 100, cost: {{ total: 0.02 }} }},
      }},
    }};
    entries.t2 = {{ type: "toolResult", id: "t2", parentId: "a2" }};
    leafId = "t2";
    state.onTurnEnd({{ messageEntryId: "a2", toolResultEntryIds: ["t2"] }}, ctx);
    assert(branchCalls === beforeBranches, "normal turn_end should update incrementally");
    now = 125000;
    const afterTurn = comp.render(130).join("\\n");
    assert(afterTurn.includes("1.2k/400"), `expected 1.2k/400: ${{afterTurn}}`);
    assert(afterTurn.includes("$0.02"), `expected $0.02: ${{afterTurn}}`);
    assert(afterTurn.includes("02:04"), `expected elapsed 02:04: ${{afterTurn}}`);

    // 4. Fork/missed event falls back to recompute; zero/missing/negative/NaN cost renders —.
    branchSeq = [
      entries.u1,
      entries.a1,
      {{
        type: "message",
        id: "x",
        parentId: "a1",
        message: {{ role: "assistant", usage: {{ input: 50, output: 50, cost: {{ total: 0 }} }} }},
      }},
    ];
    leafId = "x";
    state.onTurnEnd({{ messageEntryId: "missing" }}, ctx);
    assert(branchCalls === beforeBranches + 1, "missed event must recompute");
    assert(comp.render(130).join("\\n").includes("cost —"), "zero cost must render —");
    assert(!comp.render(90)[1].includes("cost"), "mid row should omit unknown cost");

    // Mixed valid + NaN cost renders —.
    branchSeq = [
      entries.a1,
      {{
        type: "message",
        id: "n",
        parentId: "a1",
        message: {{
          role: "assistant",
          usage: {{ input: 10, output: 10, cost: {{ total: Number.NaN }} }},
        }},
      }},
    ];
    state.onTreeOrCompact(ctx);
    assert(comp.render(130).join("\\n").includes("cost —"), "NaN cost must render —");

    // Negative cost renders —.
    branchSeq = [
      {{
        type: "message",
        id: "neg",
        parentId: null,
        message: {{ role: "assistant", usage: {{ input: 10, output: 10, cost: {{ total: -1 }} }} }},
      }},
    ];
    state.onTreeOrCompact(ctx);
    assert(comp.render(130).join("\\n").includes("cost —"), "negative cost must render —");

    // 5. Empty branch never fakes main.
    branchVal = "";
    branchListener?.();
    const emptyBranch = comp.render(130).join("\\n");
    assert(!emptyBranch.includes("main"), `empty branch must not fake main: ${{emptyBranch}}`);
    assert(!emptyBranch.includes("branch "), "empty branch should omit its label");

    // Priority fields fit with long names, native foregrounds and an unknown context.
    const colors: Record<string, number> = {{ accent: 35, text: 37, muted: 90 }};
    const sessionHandlers: Record<string, Function> = {{}};
    let footer: ReturnType<ReturnType<typeof createFooterState>["mount"]>;
    let sessionBranch = "feature/中文搜索";
    registerFooter({{
      on: (name: string, fn: Function) => {{ sessionHandlers[name] = fn; }},
      getThinkingLevel: () => "medium",
    }} as any);
    const sessionCtx = {{
      ...ctx,
      mode: "tui",
      cwd: "/private-parent/流光笔记",
      model: {{ provider: "demo", id: "local-demo" }},
      getContextUsage: () => ({{ tokens: 3700, contextWindow: 32000, percent: 12 }}),
      ui: {{
        setFooter: (factory: ReturnType<typeof createFooterState>["mount"]) => {{
          footer = factory(
            {{ requestRender() {{}} }},
            {{ fg: (color: string, value: string) => {{
              assert(color in colors, `unexpected theme color ${{color}}`);
              return `\\x1b[${{colors[color]}}m${{value}}\\x1b[39m`;
            }} }},
            {{ getGitBranch: () => sessionBranch, onBranchChange: () => () => {{}} }},
          );
        }},
      }},
    }};
    sessionHandlers.session_start({{}}, sessionCtx);
    function unstyle(line: string): string {{ return line.replace(/\\x1b\\[[0-9]+m/g, ""); }}
    const styledCompact = footer!.render(60)[0];
    const compactText = unstyle(styledCompact);
    assert(styledCompact.includes("\\x1b[35m流光笔记"), "project should use the accent color");
    assert(styledCompact.includes("\\x1b[37m12%"), "context value should use foreground text");
    assert(compactText.startsWith("流光笔记 · git feature/中文搜索"), compactText);
    assert(compactText.endsWith("ctx 12%"), `compact context: ${{compactText}}`);
    assert(visibleWidth(styledCompact) === 60, "ANSI styling should preserve column alignment");

    const newModel = {{ provider: "next", id: "other-model" }};
    const unknownCtx = {{ ...sessionCtx, getContextUsage: () => null }};
    sessionHandlers.model_select({{ model: newModel }}, unknownCtx);
    sessionHandlers.thinking_level_select({{ level: "high" }}, sessionCtx);
    const noContextCompact = footer!.render(69).map(unstyle).join("\\n");
    assert(!/ctx|—/.test(noContextCompact), `omit unknown compact ctx: ${{noContextCompact}}`);
    const selectedModel = footer!.render(120).map(unstyle);
    assert(selectedModel[0].endsWith("next/other-model · effort high"), selectedModel[0]);
    assert(selectedModel[1].startsWith("context —"), "remove stale context after model switch");

    const previousFooter = footer!;
    sessionBranch = "feature/" + "分支🚀".repeat(32);
    sessionHandlers.session_shutdown({{}}, sessionCtx);
    const nextCwd = "/another-parent/" + "新项目🚀".repeat(24);
    sessionHandlers.session_start({{}}, {{ ...sessionCtx, cwd: nextCwd }});
    assert(previousFooter.render(120).length === 0, "retire the old footer on session replacement");
    const replacement = footer!.render(70).map(unstyle);
    assert(/^新项目🚀.*… · branch feature/u.test(replacement[0]), replacement[0]);
    assert(/… {{2,}}local-demo/.test(replacement[0]), replacement[0]);
    assert(!replacement[0].includes("another-parent"), "replacement must use only cwd basename");
    assert(replacement.every((line) => visibleWidth(line) <= 70), "long CJK names must fit");
    sessionHandlers.session_start({{}}, {{ ...sessionCtx, cwd: "/" }});
    const rootIdentity = unstyle(footer!.render(70)[0]);
    assert(rootIdentity.startsWith("branch feature/"), rootIdentity);
    sessionHandlers.session_shutdown({{}}, sessionCtx);

    // 6. Nerd Font icons appear when room and drop first when tight.
    const nerdState = createFooterState(
      {{ getThinkingLevel: () => "low" }} as any,
      {{
        model: {{ provider: "p", id: "very-long-model-identifier-for-drop-check" }},
        getContextUsage: () => ({{ tokens: 10, contextWindow: 100, percent: 10 }}),
        sessionManager: {{ getBranch: () => [], getLeafId: () => null }},
      }} as any,
      true,
      0,
      () => 0,
    );
    const nerdComp = nerdState.mount(
      {{ requestRender() {{}} }},
      {{ fg: (_c: string, s: string) => s }},
      {{ getGitBranch: () => "dev", onBranchChange: () => () => {{}} }},
    );
    assert(nerdComp.render(130)[0].includes("\\uf2db"), "nerd icon expected when wide");
    assert(!nerdComp.render(50)[0].includes("\\uf2db"), "nerd icon must drop first when tight");
    nerdComp.dispose();

    // 7. Remount and overlapping stale unmount keep session state alive.
    let remountUnsub = 0;
    let remountRenders = 0;
    let remountListener: (() => void) | undefined;
    const remountCtx = {{
      model: {{ provider: "p", id: "remount-model" }},
      getContextUsage: () => ({{ tokens: 100, contextWindow: 1000, percent: 10 }}),
      sessionManager: {{ getBranch: () => [], getLeafId: () => null }},
    }} as any;
    const remountState = createFooterState(
      {{ getThinkingLevel: () => "medium" }} as any,
      remountCtx,
      false,
      0,
      () => 5000,
    );
    const comp1 = remountState.mount(
      {{ requestRender: () => {{ remountRenders += 1; }} }},
      {{ fg: (_c: string, s: string) => s }},
      {{
        getGitBranch: () => "feat/one",
        onBranchChange: (cb: () => void) => {{
          remountListener = cb;
          return () => {{ remountUnsub += 1; }};
        }},
      }},
    );
    assert(comp1.render(120).length === 3, "comp1 must render 3 lines");
    comp1.dispose();
    comp1.dispose();
    assert(remountUnsub === 1, "comp1 unsub must run once");
    assert(comp1.render(120).length === 0, "disposed comp1 renders []");
    const staleListener = remountListener;
    let remountUnsub2 = 0;
    let remountRenders2 = 0;
    let remountListener2: (() => void) | undefined;
    const comp2 = remountState.mount(
      {{ requestRender: () => {{ remountRenders2 += 1; }} }},
      {{ fg: (_c: string, s: string) => s }},
      {{
        getGitBranch: () => "feat/two",
        onBranchChange: (cb: () => void) => {{
          remountListener2 = cb;
          return () => {{ remountUnsub2 += 1; }};
        }},
      }},
    );
    assert(comp2.render(120).length === 3, "comp2 after remount must render non-empty lines");
    staleListener?.();
    assert(remountRenders2 === 0, "stale listener must not trigger remount render");
    remountListener2?.();
    assert(remountRenders2 === 1, "comp2 branch listener must trigger render");

    // Overlapping mount: stale compA.dispose() must not tear down compB.
    let unsubA = 0;
    let unsubB = 0;
    let rendersB = 0;
    let listenerB: (() => void) | undefined;
    const overlapState = createFooterState(
      {{ getThinkingLevel: () => "high" }} as any,
      remountCtx,
      false,
      0,
      () => 5000,
    );
    const compA = overlapState.mount(
      {{ requestRender() {{}} }},
      {{ fg: (_c: string, s: string) => s }},
      {{ getGitBranch: () => "a", onBranchChange: () => () => {{ unsubA += 1; }} }},
    );
    const compB = overlapState.mount(
      {{ requestRender: () => {{ rendersB += 1; }} }},
      {{ fg: (_c: string, s: string) => s }},
      {{
        getGitBranch: () => "b",
        onBranchChange: (cb: () => void) => {{
          listenerB = cb;
          return () => {{ unsubB += 1; }};
        }},
      }},
    );
    assert(unsubA === 1, "mounting compB must detach compA");
    compA.dispose();
    assert(unsubA === 1 && unsubB === 0, "stale compA.dispose() must be a no-op");
    assert(compB.render(120).length === 3, "compB must stay alive after stale compA.dispose()");
    listenerB?.();
    assert(rendersB === 1, "compB listener must keep firing after stale compA.dispose()");
    overlapState.dispose();
    overlapState.dispose();
    assert(unsubB === 1, "state.dispose() must detach compB exactly once");
    assert(compB.render(120).length === 0, "state.dispose() must silence compB");
    const inertComp = overlapState.mount(
      {{ requestRender() {{}} }},
      {{ fg: (_c: string, s: string) => s }},
      {{ getGitBranch: () => "c", onBranchChange: () => () => {{}} }},
    );
    assert(inertComp.render(120).length === 0, "mount after state.dispose() must be inert");
    remountState.dispose();

    // 8. Idempotent dispose stops branch listener and prevents further renders.
    const beforeDispose = renderCount;
    comp.dispose();
    comp.dispose();
    assert(unsubCount === 1, "unsub must run exactly once");
    branchListener?.();
    state.onThinkingSelect({{ level: "max" }}, ctx);
    assert(renderCount === beforeDispose, "no render after dispose");
    assert(comp.render(120).length === 0, "disposed component renders []");

    writeFileSync({str(result_file)!r}, JSON.stringify({{ ok: true, samples }}));
  }});
}}
""",
        encoding="utf-8",
    )

    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "PI_CODING_AGENT_DIR": str(agent),
        "PI_OFFLINE": "1",
        "JITI_FS_CACHE": "0",
    }
    proc = subprocess.run(
        [str(binary), "--mode", "rpc", "--no-session", "-ne", "-e", str(harness)],
        input="",
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result_file.exists(), (proc.stdout, proc.stderr)
    payload = json.loads(result_file.read_text(encoding="utf-8"))
    assert payload["ok"] is True
