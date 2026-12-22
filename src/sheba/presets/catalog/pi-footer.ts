import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { truncateToWidth, visibleWidth } from "@earendil-works/pi-tui";

function safeLabel(value: string | undefined): string {
  return (value ?? "").replace(/[\x00-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069]/g, "");
}

function known(value: number | undefined): value is number {
  return Number.isFinite(value) && (value ?? -1) >= 0;
}

function sum(total: number | undefined, value: number | undefined): number | undefined {
  return known(value) ? (total ?? 0) + value : total;
}

function contextRows(ctx: ExtensionContext, bar: boolean): string {
  const usage = ctx.getContextUsage();
  const tokens = usage?.tokens ?? undefined;
  const capacity = usage?.contextWindow ?? ctx.model?.contextWindow;
  if (!known(tokens) || !known(capacity) || !capacity) return "Context --";
  const ratio = tokens / capacity;
  const filled = Math.min(24, Math.round(ratio * 24));
  const graph = bar ? ` ${"█".repeat(filled)}${"░".repeat(24 - filled)}` : "";
  return `Context ${Math.round(ratio * 100)}%${graph}${bar ? ` ${tokens}/${capacity}` : ""}`;
}

export default function activate(pi: ExtensionAPI): void {
  let redraw: (() => void) | undefined;
  let dispose: (() => void) | undefined;
  let started = 0;
  let waiting = false;
  let stale = false;
  let running = false;
  let model: ExtensionContext["model"];
  let effort = "";
  let input: number | undefined;
  let output: number | undefined;
  let cacheRead: number | undefined;
  let totalCost: number | undefined;
  const tools = new Set<string>();
  const guardrailsPrompts = new Set<string>();

  function promptId(event: unknown): string | undefined {
    const id = (event as { prompt?: { id?: unknown } } | null)?.prompt?.id;
    return typeof id === "string" && id ? id : undefined;
  }

  function resetUsage(): void {
    input = output = cacheRead = totalCost = undefined;
  }

  pi.on("session_start", (event, ctx) => {
    dispose?.();
    if (ctx.mode !== "tui") return;
    started = performance.now();
    waiting = running = false;
    stale = event.reason !== "startup";
    model = ctx.model;
    effort = pi.getThinkingLevel();
    resetUsage();
    tools.clear();

    ctx.ui.setFooter((tui, theme, data) => {
      const request = () => tui.requestRender();
      const unsubscribers = [
        data.onBranchChange(request),
        pi.events.on("guardrails:prompt:opened", (event) => {
          const id = promptId(event);
          if (id) {
            guardrailsPrompts.add(id);
            request();
          }
        }),
        pi.events.on("guardrails:prompt:closed", (event) => {
          const id = promptId(event);
          if (id && guardrailsPrompts.delete(id)) request();
        }),
        pi.on("ui_prompt_start", () => { waiting = true; request(); }),
        pi.on("ui_prompt_end", () => { waiting = false; request(); }),
        pi.on("agent_start", () => { running = true; request(); }),
        pi.on("agent_end", () => { running = false; tools.clear(); request(); }),
        pi.on("tool_execution_start", (event) => { tools.add(event.toolCallId); request(); }),
        pi.on("tool_execution_end", (event) => { tools.delete(event.toolCallId); request(); }),
        pi.on("model_select", (event) => { model = event.model; request(); }),
        pi.on("thinking_level_select", (event) => { effort = event.level; request(); }),
        pi.on("session_compact", request),
        pi.on("session_tree", () => {
          resetUsage();
          waiting = false;
          guardrailsPrompts.clear();
          stale = true;
          request();
        }),
        pi.on("message_end", ({ message }) => {
          if (message.role !== "assistant") return;
          const usage = message.usage;
          input = sum(input, usage.input);
          output = sum(output, usage.output);
          cacheRead = sum(cacheRead, usage.cacheRead);
          totalCost = sum(totalCost, usage.cost?.total);
          request();
        }),
      ];
      const detach = () => {
        if (dispose !== detach) return;
        for (const unsubscribe of unsubscribers) unsubscribe();
        waiting = false;
        guardrailsPrompts.clear();
        redraw = undefined;
        dispose = undefined;
      };
      redraw = request;
      dispose = detach;

      return {
        dispose: detach,
        invalidate() {},
        render(width: number): string[] {
          const compact = width < 70;
          const wide = width >= 120;
          const prompt = waiting || guardrailsPrompts.size ? "Waiting for you" : stale ? "Manual prompts unverified. Restart Pi."
            : compact ? "Prompts unverified" : "Manual prompts unverified";
          const identity = safeLabel(model?.id) || "Model --";
          const activity = running ? "Working" : "Idle";
          const labels = [theme.fg("warning", prompt), theme.fg("accent", identity), effort, activity];
          if (compact) labels.push(contextRows(ctx, false));
          else if (model?.provider) labels.push(theme.fg("muted", safeLabel(model.provider)));
          let top = labels.filter(Boolean).join(" · ");

          if (!compact) {
            const project = safeLabel(ctx.cwd.split(/[/\\]/).filter(Boolean).at(-1));
            const branch = safeLabel(data.getGitBranch() ?? undefined);
            const right = [project, branch].filter(Boolean).join(" · ");
            const padding = width - visibleWidth(top) - visibleWidth(right);
            if (right && padding >= 2) top += " ".repeat(padding) + theme.fg("muted", right);
          }

          const lines = [top];
          if (!compact) {
            const context = contextRows(ctx, wide);
            lines.push(`${theme.fg("muted", context)} · ${tools.size} active tools`);
          }
          if (wide) {
            const cache = known(input) && known(cacheRead) && input + cacheRead > 0
              ? `${Math.round(cacheRead / (input + cacheRead) * 100)}% cache` : "-- cache";
            const cost = known(totalCost) && totalCost > 0 ? `$${totalCost.toFixed(2)} est.` : "-- cost";
            const elapsed = Math.floor((performance.now() - started) / 1000);
            lines.push(theme.fg("dim", `${input ?? "--"} in · ${output ?? "--"} out · ${cache} · ${cost} · ${elapsed}s`));
          }
          return lines.map((line) => truncateToWidth(line, width));
        },
      };
    });
  });

  pi.on("session_shutdown", () => {
    running = waiting = false;
    stale = true;
    tools.clear();
    redraw?.();
    dispose?.();
  });
}
