import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { truncateToWidth, visibleWidth } from "@earendil-works/pi-tui";

interface TuiLike {
	requestRender(): void;
}

interface ThemeLike {
	fg?(color: string, text: string): string;
}

interface FooterDataLike {
	getGitBranch(): string | null;
	onBranchChange(cb: () => void): () => void;
}

interface UsageCostLike {
	total?: unknown;
}

interface UsageLike {
	input?: unknown;
	output?: unknown;
	cost?: UsageCostLike | null;
}

interface MessageLike {
	role?: unknown;
	usage?: UsageLike | null;
}

interface SessionEntryLike {
	type?: unknown;
	id?: unknown;
	parentId?: unknown;
	message?: MessageLike | null;
}

interface SessionManagerLike {
	getBranch(): readonly SessionEntryLike[];
	getEntry?(id: string): SessionEntryLike | undefined;
	getLeafId?(): string | null;
}

interface ContextUsageLike {
	tokens?: unknown;
	contextWindow?: unknown;
	percent?: unknown;
}

interface ModelLike {
	provider?: unknown;
	id?: unknown;
}

interface FooterComponent {
	render(width: number): string[];
	invalidate(): void;
	dispose(): void;
}

interface FooterSegment {
	key: string;
	text: string;
	icon: string;
}

const OSC_RE = /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g;
const DCS_RE = /\x1b[PX^_][\s\S]*?\x1b\\/g;
const CSI_RE = /\x1b\[[0-?]*[ -/]*[@-~]/g;
const ESC_RE = /\x1b[@-Z\\-_]/g;
const CTRL_RE = /[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g;
const SPACE_RE = /\s+/g;

const ICON_MODEL = "\uf2db ";
const ICON_BRANCH = "\uf126 ";
const ICON_CLOCK = "\uf017 ";
const ICON_CTX = "\uf080 ";

const MAX_INCREMENTAL_HOPS = 12;

const COMPACT_DROP_ORDER = ["branch", "tokens", "cost", "elapsed", "effort", "ctx"] as const;
const MID_ROW1_DROP_ORDER = ["branch", "effort"] as const;
const MID_ROW2_DROP_ORDER = ["tokens", "cost", "elapsed"] as const;
const WIDE_ROW1_DROP_ORDER = ["effort"] as const;
const WIDE_ROW2_DROP_ORDER = ["branch"] as const;
const WIDE_ROW3_DROP_ORDER = ["tokens", "cost"] as const;

export interface FooterStateController {
	mount(tui: TuiLike, theme: ThemeLike, data: FooterDataLike): FooterComponent;
	onModelSelect(event: { model?: ModelLike | null }, ctx: ExtensionContext): void;
	onThinkingSelect(event: { level?: unknown }, ctx: ExtensionContext): void;
	onTurnEnd(
		event: { messageEntryId?: unknown; toolResultEntryIds?: unknown },
		ctx: ExtensionContext,
	): void;
	onTreeOrCompact(ctx: ExtensionContext): void;
	dispose(): void;
}

function cleanText(value: unknown): string {
	if (typeof value !== "string") return "";
	return value
		.replace(OSC_RE, "")
		.replace(DCS_RE, "")
		.replace(CSI_RE, "")
		.replace(ESC_RE, "")
		.replace(CTRL_RE, " ")
		.replace(SPACE_RE, " ")
		.trim();
}

function isFiniteNonNegative(value: unknown): value is number {
	return typeof value === "number" && Number.isFinite(value) && value >= 0;
}

function formatTokens(n: number): string {
	if (!Number.isFinite(n) || n < 0) return "0";
	if (n < 1000) return `${Math.round(n)}`;
	if (n < 1_000_000) return `${(n / 1000).toFixed(1).replace(/\.0$/, "")}k`;
	return `${(n / 1_000_000).toFixed(1).replace(/\.0$/, "")}m`;
}

function formatElapsed(elapsedMs: number): string {
	const totalSeconds = Number.isFinite(elapsedMs) && elapsedMs > 0 ? Math.floor(elapsedMs / 1000) : 0;
	const hours = Math.floor(totalSeconds / 3600);
	const minutes = Math.floor((totalSeconds % 3600) / 60);
	const seconds = totalSeconds % 60;
	const mm = String(minutes).padStart(2, "0");
	const ss = String(seconds).padStart(2, "0");
	if (hours > 0) return `${String(hours).padStart(2, "0")}:${mm}:${ss}`;
	return `${mm}:${ss}`;
}

function formatCost(costValid: boolean, costTotal: number, assistantCount: number): string {
	if (assistantCount === 0 || !costValid || !Number.isFinite(costTotal) || costTotal <= 0) {
		return "—";
	}
	if (costTotal < 0.01) return "<$0.01";
	return `$${costTotal.toFixed(2)}`;
}

function computeContextSummary(usage: ContextUsageLike | null | undefined): {
	short: string;
	detail: string;
} {
	if (!usage || typeof usage !== "object") return { short: "—", detail: "—" };
	const windowVal = usage.contextWindow;
	const tokensVal = usage.tokens;
	const percentVal = usage.percent;
	const hasWindow = typeof windowVal === "number" && Number.isFinite(windowVal) && windowVal > 0;
	if (!hasWindow) return { short: "—", detail: "—" };
	let pct: number | null = null;
	if (isFiniteNonNegative(percentVal)) {
		pct = Math.round(percentVal);
	} else if (isFiniteNonNegative(tokensVal)) {
		pct = Math.round((tokensVal / windowVal) * 100);
	}
	if (pct === null || !Number.isFinite(pct)) return { short: "—", detail: "—" };
	const short = `${pct}%`;
	if (isFiniteNonNegative(tokensVal)) {
		return { short, detail: `${short} (${formatTokens(tokensVal)}/${formatTokens(windowVal)})` };
	}
	return { short, detail: short };
}

function clip(text: string, maxCols: number): string {
	if (maxCols <= 0) return "";
	if (visibleWidth(text) <= maxCols) return text;
	if (maxCols > 1) {
		const withEllipsis = truncateToWidth(text, maxCols, "…").replace(/\x1b\[0m$/g, "");
		if (visibleWidth(withEllipsis) <= maxCols) {
			return visibleWidth(withEllipsis) === 0 ? "" : withEllipsis;
		}
	}
	const plain = truncateToWidth(text, maxCols, "").replace(/\x1b\[0m$/g, "");
	return visibleWidth(plain) === 0 ? "" : plain;
}

function joinSegments(segments: readonly FooterSegment[], useIcons: boolean): string {
	return segments
		.filter((seg) => seg.text.length > 0)
		.map((seg) => (useIcons && seg.icon ? `${seg.icon}${seg.text}` : seg.text))
		.join(" ");
}

function fitRow(
	segments: readonly FooterSegment[],
	dropOrder: readonly string[],
	width: number,
	nerd: boolean,
): string {
	if (width <= 0) return "";
	const present = segments.filter((seg) => seg.text.length > 0);
	if (present.length === 0) return "";
	if (nerd) {
		const withIcons = joinSegments(present, true);
		if (visibleWidth(withIcons) <= width) return withIcons;
	}
	const plain = joinSegments(present, false);
	if (visibleWidth(plain) <= width) return plain;

	const dropped = new Set<string>();
	for (const key of dropOrder) {
		dropped.add(key);
		const remaining = present.filter((seg) => !dropped.has(seg.key));
		if (remaining.length === 0) break;
		const candidate = joinSegments(remaining, false);
		if (visibleWidth(candidate) <= width) return candidate;
	}
	const lastRemaining = present.filter((seg) => !dropped.has(seg.key));
	const fallback = lastRemaining.length > 0 ? joinSegments(lastRemaining, false) : present[0].text;
	return clip(fallback, width);
}

function styleLine(theme: ThemeLike, color: string, line: string): string {
	if (!line) return "";
	if (typeof theme?.fg === "function") {
		return theme.fg(color, line);
	}
	return line;
}

function readThinkingLevel(pi: ExtensionAPI, ctx: ExtensionContext): string {
	const fromPi = typeof pi?.getThinkingLevel === "function" ? pi.getThinkingLevel() : undefined;
	const raw = fromPi ?? (ctx as { thinkingLevel?: unknown } | undefined)?.thinkingLevel;
	return cleanText(raw);
}

function readContextUsage(ctx: ExtensionContext): { short: string; detail: string } {
	if (typeof ctx?.getContextUsage !== "function") return { short: "—", detail: "—" };
	return computeContextSummary(ctx.getContextUsage() as ContextUsageLike | null | undefined);
}

export function createFooterState(
	pi: ExtensionAPI,
	initialCtx: ExtensionContext,
	nerd: boolean,
	startMs: number,
	nowFn: () => number = () => performance.now(),
): FooterStateController {
	let modelId = cleanText((initialCtx?.model as ModelLike | null | undefined)?.id);
	let providerId = cleanText((initialCtx?.model as ModelLike | null | undefined)?.provider);
	let effort = readThinkingLevel(pi, initialCtx);
	let branch = "";
	let contextSummary = readContextUsage(initialCtx);

	let inputTokens = 0;
	let outputTokens = 0;
	let costTotal = 0;
	let costValid = false;
	let assistantCount = 0;
	let lastLeafId: string | null = null;

	let disposed = false;
	let mountId = 0;
	let activeTui: TuiLike | null = null;
	let activeTheme: ThemeLike = {};
	let activeBranchUnsub: (() => void) | null = null;
	let timer: ReturnType<typeof setInterval> | null = null;

	const resetUsage = (): void => {
		inputTokens = 0;
		outputTokens = 0;
		costTotal = 0;
		costValid = true;
		assistantCount = 0;
	};

	const applyAssistantMessage = (message: MessageLike | null | undefined): void => {
		if (!message || message.role !== "assistant") return;
		const usage = message.usage;
		if (usage && typeof usage === "object") {
			if (isFiniteNonNegative(usage.input)) inputTokens += usage.input;
			if (isFiniteNonNegative(usage.output)) outputTokens += usage.output;
			const total = usage.cost && typeof usage.cost === "object" ? usage.cost.total : undefined;
			if (typeof total === "number" && Number.isFinite(total) && total > 0) {
				if (costValid) costTotal += total;
			} else {
				costValid = false;
			}
		} else {
			costValid = false;
		}
		assistantCount += 1;
	};

	const recomputeUsage = (ctx: ExtensionContext): void => {
		resetUsage();
		const sm = ctx?.sessionManager as SessionManagerLike | undefined;
		const entries = sm && typeof sm.getBranch === "function" ? sm.getBranch() : [];
		for (const entry of entries) {
			if (entry && entry.type === "message" && entry.message?.role === "assistant") {
				applyAssistantMessage(entry.message);
			}
		}
		if (assistantCount === 0) costValid = false;
		lastLeafId = sm && typeof sm.getLeafId === "function" ? (sm.getLeafId() ?? null) : null;
		contextSummary = readContextUsage(ctx);
	};

	const tryIncrementalTurnEnd = (
		event: { messageEntryId?: unknown; toolResultEntryIds?: unknown },
		ctx: ExtensionContext,
	): boolean => {
		const sm = ctx?.sessionManager as SessionManagerLike | undefined;
		if (!sm || typeof sm.getEntry !== "function" || typeof sm.getLeafId !== "function") {
			return false;
		}
		const entryId = typeof event?.messageEntryId === "string" ? event.messageEntryId : null;
		if (!entryId) return false;
		const entry = sm.getEntry(entryId);
		if (!entry || entry.type !== "message" || entry.message?.role !== "assistant") {
			return false;
		}

		// Verify unbroken link from lastLeafId to entry.parentId without extra assistant entries.
		let cursor = typeof entry.parentId === "string" ? entry.parentId : null;
		let reached = cursor === lastLeafId;
		let hops = 0;
		while (!reached && cursor !== null && hops < MAX_INCREMENTAL_HOPS) {
			const node = sm.getEntry(cursor);
			if (!node) return false;
			if (node.type === "compaction" || node.type === "branch_summary") return false;
			if (node.type === "message" && node.message?.role === "assistant") return false;
			cursor = typeof node.parentId === "string" ? node.parentId : null;
			if (cursor === lastLeafId) {
				reached = true;
				break;
			}
			hops += 1;
		}
		if (!reached) return false;

		// Verify tail from current leaf back to entryId holds only non-assistant entries.
		const newLeafId = sm.getLeafId() ?? entryId;
		let tail = newLeafId;
		let tailMatched = tail === entryId;
		let tailHops = 0;
		while (!tailMatched && tailHops < MAX_INCREMENTAL_HOPS) {
			const node = sm.getEntry(tail);
			if (!node) return false;
			if (node.type === "compaction" || node.type === "branch_summary") return false;
			if (node.type === "message" && node.message?.role === "assistant") return false;
			const nextParent = typeof node.parentId === "string" ? node.parentId : null;
			if (nextParent === entryId) {
				tailMatched = true;
				break;
			}
			if (nextParent === null) return false;
			tail = nextParent;
			tailHops += 1;
		}
		if (!tailMatched) return false;

		if (assistantCount === 0) costValid = true;
		applyAssistantMessage(entry.message);
		if (assistantCount === 0) costValid = false;
		lastLeafId = newLeafId;
		contextSummary = readContextUsage(ctx);
		return true;
	};

	const requestRender = (): void => {
		if (!disposed && activeTui && typeof activeTui.requestRender === "function") {
			activeTui.requestRender();
		}
	};

	const detachMount = (): void => {
		if (timer !== null) {
			clearInterval(timer);
			timer = null;
		}
		if (activeBranchUnsub !== null) {
			const unsub = activeBranchUnsub;
			activeBranchUnsub = null;
			unsub();
		}
		activeTui = null;
	};

	const dispose = (): void => {
		if (disposed) return;
		disposed = true;
		mountId += 1;
		detachMount();
	};

	const renderLines = (width: number): string[] => {
		if (disposed || width <= 0) return [];
		const shortModel = modelId || "no-model";
		const fullModel =
			providerId && modelId ? `${providerId}/${modelId}` : modelId || providerId || "no-model";
		const safeBranch = branch;
		const elapsed = formatElapsed(nowFn() - startMs);
		const cost = formatCost(costValid, costTotal, assistantCount);
		const tokens = `${formatTokens(inputTokens)}/${formatTokens(outputTokens)}`;

		if (width <= 69) {
			const row = fitRow(
				[
					{ key: "model", text: shortModel, icon: ICON_MODEL },
					{ key: "effort", text: effort, icon: "" },
					{ key: "ctx", text: contextSummary.short, icon: ICON_CTX },
					{ key: "elapsed", text: elapsed, icon: ICON_CLOCK },
					{ key: "cost", text: cost, icon: "" },
					{ key: "tokens", text: tokens, icon: "" },
					{ key: "branch", text: safeBranch, icon: ICON_BRANCH },
				],
				COMPACT_DROP_ORDER,
				width,
				nerd,
			);
			return [styleLine(activeTheme, "dim", row)];
		}

		if (width <= 119) {
			const row1 = fitRow(
				[
					{ key: "model", text: shortModel, icon: ICON_MODEL },
					{ key: "effort", text: effort, icon: "" },
					{ key: "branch", text: safeBranch, icon: ICON_BRANCH },
				],
				MID_ROW1_DROP_ORDER,
				width,
				nerd,
			);
			const row2 = fitRow(
				[
					{ key: "ctx", text: `ctx ${contextSummary.short}`, icon: ICON_CTX },
					{ key: "tokens", text: `in/out ${tokens}`, icon: "" },
					{ key: "cost", text: `cost ${cost}`, icon: "" },
					{ key: "elapsed", text: `elapsed ${elapsed}`, icon: ICON_CLOCK },
				],
				MID_ROW2_DROP_ORDER,
				width,
				nerd,
			);
			return [styleLine(activeTheme, "muted", row1), styleLine(activeTheme, "dim", row2)];
		}

		const row1 = fitRow(
			[
				{ key: "model", text: fullModel, icon: ICON_MODEL },
				{ key: "effort", text: effort ? `effort ${effort}` : "", icon: "" },
			],
			WIDE_ROW1_DROP_ORDER,
			width,
			nerd,
		);
		const row2 = fitRow(
			[
				{ key: "branch", text: safeBranch ? `branch ${safeBranch}` : "", icon: ICON_BRANCH },
				{ key: "ctx", text: `context ${contextSummary.detail}`, icon: ICON_CTX },
			],
			WIDE_ROW2_DROP_ORDER,
			width,
			nerd,
		);
		const row3 = fitRow(
			[
				{ key: "tokens", text: `tokens ${tokens}`, icon: "" },
				{ key: "cost", text: `cost ${cost}`, icon: "" },
				{ key: "elapsed", text: `elapsed ${elapsed}`, icon: ICON_CLOCK },
			],
			WIDE_ROW3_DROP_ORDER,
			width,
			nerd,
		);
		return [
			styleLine(activeTheme, "muted", row1),
			styleLine(activeTheme, "dim", row2),
			styleLine(activeTheme, "dim", row3),
		];
	};

	recomputeUsage(initialCtx);

	return {
		mount(tui: TuiLike, theme: ThemeLike, data: FooterDataLike): FooterComponent {
			if (disposed) {
				return { render: () => [], invalidate() {}, dispose() {} };
			}
			detachMount();
			const id = ++mountId;
			activeTui = tui;
			activeTheme = theme ?? {};
			branch = cleanText(typeof data?.getGitBranch === "function" ? data.getGitBranch() : "");
			if (typeof data?.onBranchChange === "function") {
				const unsub = data.onBranchChange(() => {
					if (disposed || mountId !== id) return;
					branch = cleanText(typeof data.getGitBranch === "function" ? data.getGitBranch() : "");
					requestRender();
				});
				if (mountId === id && !disposed) {
					activeBranchUnsub = unsub;
				} else if (typeof unsub === "function") {
					unsub();
				}
			}
			if (mountId === id && !disposed) {
				timer = setInterval(() => {
					if (!disposed && mountId === id) requestRender();
				}, 1000);
				if (timer && typeof (timer as { unref?: () => void }).unref === "function") {
					(timer as { unref: () => void }).unref();
				}
			}
			return {
				render: (width: number) => (disposed || mountId !== id ? [] : renderLines(width)),
				invalidate() {},
				dispose() {
					if (mountId === id) {
						mountId += 1;
						detachMount();
					}
				},
			};
		},
		onModelSelect(event: { model?: ModelLike | null }, ctx: ExtensionContext): void {
			if (disposed) return;
			const next = event?.model ?? (ctx?.model as ModelLike | null | undefined);
			modelId = cleanText(next?.id);
			providerId = cleanText(next?.provider);
			effort = readThinkingLevel(pi, ctx);
			contextSummary = readContextUsage(ctx);
			requestRender();
		},
		onThinkingSelect(event: { level?: unknown }, ctx: ExtensionContext): void {
			if (disposed) return;
			const next = cleanText(event?.level);
			effort = next || readThinkingLevel(pi, ctx);
			requestRender();
		},
		onTurnEnd(
			event: { messageEntryId?: unknown; toolResultEntryIds?: unknown },
			ctx: ExtensionContext,
		): void {
			if (disposed) return;
			if (!tryIncrementalTurnEnd(event, ctx)) {
				recomputeUsage(ctx);
			}
			requestRender();
		},
		onTreeOrCompact(ctx: ExtensionContext): void {
			if (disposed) return;
			recomputeUsage(ctx);
			requestRender();
		},
		dispose,
	};
}

export default function (pi: ExtensionAPI) {
	let active: FooterStateController | undefined;

	pi.on("session_start", (_event, ctx) => {
		active?.dispose();
		active = undefined;
		if (ctx.mode !== "tui") return;
		const nerd = process.env.SHEBA_PI_FOOTER_NERD_FONT === "1";
		const state = createFooterState(pi, ctx, nerd, performance.now());
		active = state;
		ctx.ui.setFooter((tui, theme, data) => state.mount(tui, theme, data));
	});

	pi.on("model_select", (event, ctx) => {
		active?.onModelSelect(event as { model?: ModelLike | null }, ctx);
	});

	pi.on("thinking_level_select", (event, ctx) => {
		active?.onThinkingSelect(event as { level?: unknown }, ctx);
	});

	pi.on("turn_end", (event, ctx) => {
		active?.onTurnEnd(
			event as { messageEntryId?: unknown; toolResultEntryIds?: unknown },
			ctx,
		);
	});

	pi.on("session_tree", (_event, ctx) => {
		active?.onTreeOrCompact(ctx);
	});

	pi.on("session_compact", (_event, ctx) => {
		active?.onTreeOrCompact(ctx);
	});

	pi.on("session_shutdown", () => {
		active?.dispose();
		active = undefined;
	});
}
