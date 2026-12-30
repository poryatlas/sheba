import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { truncateToWidth, visibleWidth } from "@earendil-works/pi-tui";
import { basename } from "node:path";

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

interface FooterField {
	value: string;
	label?: string;
	icon?: string;
	color?: "accent" | "muted";
}

const OSC_RE = /(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)/g;
const DCS_RE = /(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[\s\S]*?(?:\x1b\\|\x9c|$)/g;
const CSI_RE = /(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]/g;
const ESC_RE = /\x1b[@-Z\\-_]/g;
const CTRL_RE = /[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g;
const SPACE_RE = /\s+/g;

const ICON_MODEL = "\uf2db ";
const ICON_BRANCH = "\uf126 ";
const ICON_CLOCK = "\uf017 ";
const ICON_CTX = "\uf080 ";

const MAX_INCREMENTAL_HOPS = 12;
const MAX_PROJECT_WIDTH = 24;
const FIELD_SEPARATOR = " · ";
const MIN_GROUP_GAP = 2;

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
		// The TUI helper emits its reset before the ellipsis even for plain text.
		const withEllipsis = truncateToWidth(text, maxCols, "…").replace(/\x1b\[0m/g, "");
		if (visibleWidth(withEllipsis) <= maxCols) {
			return visibleWidth(withEllipsis) === 0 ? "" : withEllipsis;
		}
	}
	const plain = truncateToWidth(text, maxCols, "").replace(/\x1b\[0m/g, "");
	return visibleWidth(plain) === 0 ? "" : plain;
}

function joinFields(fields: readonly FooterField[], icons: boolean, theme?: ThemeLike): string {
	return fields
		.map(({ value, label, icon, color }) => {
			const prefix = `${icons && icon ? icon : ""}${label ? `${label} ` : ""}`;
			return styleText(theme, "muted", prefix) + styleText(theme, color ?? "text", value);
		})
		.join(styleText(theme, "muted", FIELD_SEPARATOR));
}

function fitRow(
	leftFields: readonly FooterField[],
	rightFields: readonly FooterField[],
	width: number,
	nerd: boolean,
	theme: ThemeLike,
	dropOrder: readonly FooterField[] = [],
): string {
	let left = leftFields.filter((field) => field.value);
	let right = rightFields.filter((field) => field.value);
	const place = (icons: boolean): string | undefined => {
		const gap =
			width - visibleWidth(joinFields(left, icons)) - visibleWidth(joinFields(right, icons));
		const twoGroups = left.length > 0 && right.length > 0;
		if (gap < (twoGroups ? MIN_GROUP_GAP : 0)) return undefined;
		return (
			joinFields(left, icons, theme) +
			(twoGroups ? " ".repeat(gap) : "") +
			joinFields(right, icons, theme)
		);
	};

	if (nerd) {
		const withIcons = place(true);
		if (withIcons !== undefined) return withIcons;
	}
	let plain = place(false);
	for (const field of dropOrder) {
		if (plain !== undefined) return plain;
		left = left.filter((candidate) => candidate !== field);
		right = right.filter((candidate) => candidate !== field);
		plain = place(false);
	}
	return plain ?? styleText(theme, "text", clip(joinFields([...left, ...right], false), width));
}

function styleText(theme: ThemeLike | undefined, color: string, text: string): string {
	if (text && typeof theme?.fg === "function") {
		return theme.fg(color, text);
	}
	return text;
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
	const cwd = initialCtx?.cwd;
	// Session replacement provides a new context. Keep only the final path component.
	const projectName = typeof cwd === "string" ? cleanText(basename(cwd)) : "";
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
		if (disposed || !Number.isSafeInteger(width) || width <= 0) return [];
		const compact = width < 70;
		const wide = width >= 120;
		const project: FooterField = {
			value: clip(projectName, Math.min(MAX_PROJECT_WIDTH, Math.floor(width / 3))),
			color: "accent",
		};
		const modelName =
			wide && providerId && modelId ? `${providerId}/${modelId}` : modelId || providerId || "no-model";
		const model: FooterField = {
			value: clip(modelName, project.value || branch ? Math.max(1, Math.floor(width / 2)) : width),
			icon: ICON_MODEL,
		};
		const thinking: FooterField = {
			value: effort,
			label: wide ? "effort" : undefined,
			color: "muted",
		};
		const branchLabel = compact ? "git" : "branch";
		// Leave room for the model and effort before clipping a long branch on the identity row.
		const identityRight = [model, thinking];
		const modelWidth = visibleWidth(joinFields(identityRight.filter((field) => field.value), false));
		const projectWidth = project.value ? visibleWidth(project.value) + FIELD_SEPARATOR.length : 0;
		const branchWidth = compact
			? 22
			: width - projectWidth - modelWidth - MIN_GROUP_GAP - branchLabel.length - 1;
		const git: FooterField = {
			value: clip(branch, branchWidth),
			label: branchLabel,
			icon: ICON_BRANCH,
		};
		const elapsed: FooterField = {
			value: formatElapsed(nowFn() - startMs),
			label: "elapsed",
			icon: ICON_CLOCK,
		};
		const draw = (left: FooterField[], right: FooterField[], drop?: FooterField[]): string =>
			fitRow(left, right, width, nerd, activeTheme, drop);

		if (compact) {
			const ctx: FooterField = {
				value: contextSummary.short === "—" ? "" : contextSummary.short,
				label: "ctx",
				icon: ICON_CTX,
			};
			return [
				draw([project, git], [model, thinking, ctx, elapsed], [elapsed, thinking, git, ctx, project]),
			];
		}

		const identity = draw([project, git], identityRight, [thinking, git, project]);
		const ctx: FooterField = {
			value: contextSummary.detail,
			label: wide ? "context" : "ctx",
			icon: ICON_CTX,
		};
		const tokens: FooterField = {
			value: `${formatTokens(inputTokens)}/${formatTokens(outputTokens)}`,
			label: "in/out",
		};
		const knownCost = formatCost(costValid, costTotal, assistantCount);
		const cost: FooterField = { value: wide || knownCost !== "—" ? knownCost : "", label: "cost" };
		if (!wide) {
			return [identity, draw([ctx], [tokens, cost, elapsed], [cost, tokens, elapsed])];
		}
		return [identity, draw([ctx], [elapsed], [elapsed]), draw([tokens], [cost], [cost])];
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
