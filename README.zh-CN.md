<p align="center">
  <img src="assets/icon.svg" width="72" height="72" alt="Sheba Logo">
</p>

<h1 align="center">Sheba</h1>

<p align="center">
  <strong>面向本地 Coding Agent 的跨入口配置观测台与有条件字段级对账器。</strong>
</p>

<p align="center">
  <a href="README.md">English</a> · 简体中文
</p>

<p align="center">
  <a href="docs/DESIGN.md">顶层设计（English）</a> ·
  <a href="ROADMAP.md">路线图（English）</a> ·
  <a href="CONTRIBUTING.md">贡献指南（English）</a> ·
  <a href="SECURITY.md">安全策略（English）</a> ·
  <a href="LICENSE">MIT 协议</a>
</p>

---

> **当前状态**：处于代码开工前的顶层设计与仓库护栏阶段（`v0.1` 尚未发布）。下文示例为规划中的 `v0.1` 接口预览；技术设计、路线图与贡献规范以英文版为唯一权威来源。

## Sheba 解决什么问题？

当你同时从**直接终端**与**编排器**（如 T3 Code）在同一 Git worktree 中运行本地 Coding Agent（**Pi**、**Codex CLI**）时，两个入口常会静默选中不同模型或配置。

Sheba 先把最急需的一件事做扎实：**零配置、只读解释最终生效的是什么以及为什么**，不碰凭据、不读会话、不改宿主文件。

- **零配置只读诊断（`v0.1`）**：任意仓库直接跑 `sheba check`，无需 `sheba.toml`，零初始化、零写盘。
- **诚实证据边界**：拆开 `Declared`、`On-Disk`、`Runtime Observed` 与宿主托管策略；缺少原会话读数时明确输出 `unverified` 与候选原因，绝不拿磁盘状态或新探针冒充原会话结果。
- **零秘密打开**：默认命令永不打开凭据与会话文件（`auth.json`、系统钥匙串、`sessions/`）。
- **有条件的窄字段写入（`v0.3`）**：仅在锁定宿主版本与排他写窗口通过实证后，才支持更新 `.pi/settings.json`（`/defaultProvider` + `/defaultModel`）并提供十一态漂移保护与恢复；否则保持只读并给出原生操作指引。

## 规划预览（`v0.1`）

```sh
# 只读检查当前工作树的 Pi 模型解析（零写入）
sheba check --json
```

```json
{
  "schema_version": 1,
  "host": "pi",
  "entry": "t3:pi-base-local",
  "declared": null,
  "on_disk": { "provider": "corp", "model": "fast-v2", "source": ".pi/settings.json" },
  "runtime_observed": {
    "status": "unverified",
    "missing": ["session_bound_host_readout"],
    "candidate_causes": ["trust_gate", "explicit_cli_override", "cwd_or_instance_mismatch"]
  }
}
```

## 交付计划速览

- **`v0.1`**：只读 `sheba check [--json]`，诊断 Pi 在终端与编排器间的模型分歧。
- **`v0.2`**：只读 `sheba check --host codex [--json]`，解释 Codex 原生配置层叠、信任与 profile。
- **`v0.3`**：在排他写窗口获实证后，开放 `.pi/settings.json` 两字段的安全交互写入（`claim`/`release`/`sync`/`recover`/`grant`）。
- **`Future`**：按真实需求推进 `sheba check --ci`、可选 `sheba.nvim`、更多配置层/宿主、全局登记与 OS 级加固。

完整英文权威文档请查阅 [docs/DESIGN.md](docs/DESIGN.md)、[ROADMAP.md](ROADMAP.md) 与 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 本地贡献护栏

提交代码前请启用仓库自带的 Git 钩子：

```sh
git config --local core.hooksPath .githooks
```

## 开源协议

基于 [MIT License](LICENSE) 开源发布。
