<p align="center">
  <img src="assets/icon.svg" width="72" height="72" alt="Sheba Logo">
</p>

<h1 align="center">Sheba</h1>

<p align="center">
  <strong>面向本地 Coding Agent（Pi、Codex、dsh、agy）的统一配置、资源与工作台控制面。</strong>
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

> **当前状态**：`v0.1` 核心启动与控制面实现已通过 Launch Release Gate 验收（已通过固定版本 **Pi `0.85.1`** 与 **Codex `0.172.0`** 启动/插件投影、`sheba export-bin` 启动器导出及双层零秘密打开审计）。受能力门控保护的共享原生文件写入（`claim`/`release`/`sync`/`recover`）目前**仅**对固定版本 **`pi@0.85.1` 的 `.pi/settings.json`** 开放，其余未验证版本及其他原生目标（含 Codex `config.toml` 与 Pi `models.json`）保持只读/脱敏预览，`dsh`/`agy` 仍按计划归属 `v0.2`。架构设计、路线图与贡献规范以英文版为唯一权威来源。

## Sheba 解决什么问题？

当你同时在多仓库、多 Git worktree、直接终端以及 **T3 Code** 等编排器中使用 **Pi**、**Codex CLI**、**dsh** 和 **agy** 时，各宿主的配置文件、默认模型、插件、`skill`/`mcp`/`rule` 资源以及终端/编辑器协作往往高度分散且难以治理。

Sheba 提供一套离线优先、不修改上游宿主二进制、不向 Git 泄露明文凭据的统一控制面：

- **三层配置与可见性治理（`v0.1`）**：组合 **Git 同步全局默认层**、**`0600` 机器本地私有层（`host.toml`）** 与 **项目级配置（`sheba.toml`）**，通过 `public` / `granted-projects`（私有项默认闭失败）/ `project-opt-in` 与防复制 clone/worktree 授权控制各项目可见资源。
- **多宿主配置、默认模型与插件管理（`v0.1`–`v0.2`）**：`v0.1` 率先支持 **Pi** 与 **Codex**，`v0.2` 扩展至 **dsh** 与 **agy**；优先通过启动期投影生效，共享原生文件写入按 `host@version × target` 独立验收开放并带三向漂移保护。
- **导出 T3 Code 可直接调用的启动器（`v0.1`–`v0.2`）**：通过 `sheba export-bin` 同时导出默认宿主入口（`v0.1`：`sheba-pi`、`sheba-codex`；`v0.2`：`sheba-dsh`、`sheba-agy`）与命名 profile 入口（如 `pi-corp`、`codex-fast`），输出可直接填入 T3 Code 的绝对路径，并以 `execve` 透明拉起原生宿主。
- **统一 `skill` / `mcp` / `rule` 与内置协作技能（`v0.2`）**：单一规范注册表、可撤销的私有授权隔离投影、平铺 preset、诚实字节占用报告，以及内置多模型协作（`multi-model-collab`）、对抗评审与 AI diff review 技能。
- **可插拔终端复用器桥接与 AI Diff Review 接口（`v0.3`）**：先围绕“AI 可操作、高性能、低资源开销”完成多路复用器选型评估，优先落地 `tmux` 并预留 `zellij`/`wezterm` 接口；通过零注入 `ReviewBridge v1` 契约对接自研 Neovim AI diff review 插件。
- **Neovim 交互式管理前端（`v0.4`）**：基于 `sheba --json` 构建轻量 `sheba.nvim`（`0.10+`）管理界面，不重复实现配置核心逻辑，不做独立全屏 TUI。
- **零秘密打开与诚实证据边界**：Git 仓库与导出启动器零明文密钥，默认永不读取 `auth.json`/钥匙串/`sessions/`，测试执行状态与能力实证状态严格分离。

## 首日使用路径（`v0.1`）

```sh
# 1. 零配置只读诊断与就绪检查（零写入、零锁文件）
sheba check --json   # 别名：sheba doctor --json

# 2. 生成最小公开 <worktree>/sheba.toml（遇已有文件自动保留）
sheba init

# 3. 预览并导出 T3 Code 启动器，输出可直接填入 T3 Code 的绝对路径
sheba export-bin --dry-run
sheba export-bin
# -> /home/<user>/.local/share/sheba/bin/sheba-pi
# -> /home/<user>/.local/share/sheba/bin/sheba-codex

# 4. 在 T3 Code 中填入上述绝对路径，随后核对该入口证据
sheba check --host pi --entry t3:sheba-pi --json
```

> **关于复用 Codex `app-server` 进程的公开边界提示**：当 T3 Code 复用单个 `codex app-server` 进程服务多个仓库线程时，纯 `execve` 启动器无法对后续 RPC 线程逐一重新鉴权。`v0.1` 中默认 `sheba-codex app-server` 将所有 Sheba 托管绑定（剔除父进程中 `host.toml` 声明的 `granted-projects` 私有环境变量）与可发现的 Sheba 资源严格限定为 **`public`-only**；需要 `granted-projects` 私有绑定的 profile 启动器在 `app-server` 上默认闭失败（`exit 4`），而在单会话 `codex` 与逐线程 Pi `--mode rpc` 下正常生效。

```json
{
  "schema_version": 1,
  "host": "pi",
  "profile": null,
  "entry": "t3:sheba-pi",
  "declared": {
    "provider": "public-default",
    "model": "fast-v2",
    "visibility": "public",
    "provenance": {
      "model": {
        "value": "fast-v2",
        "source_layer": "project",
        "source_label": "project:sheba.toml"
      }
    }
  },
  "on_disk": { "provider": "public-default", "model": "fast-v2", "source": ".pi/settings.json" },
  "shim": { "name": "sheba-pi", "status": "current" },
  "runtime_observed": {
    "status": "unverified",
    "missing": ["session_bound_host_readout"],
    "candidate_causes": ["trust_gate", "explicit_cli_override", "cwd_or_instance_mismatch"]
  },
  "next_action": "Supply redacted thread readout via `sheba check --host pi --entry t3:sheba-pi --evidence -` to verify runtime selection."
}
```

## 交付计划速览

- **`v0.1`**：三层配置 + 防复制授权 + 最终态门禁、`check`/`doctor`/`init`、Pi & Codex 启动器导出（`sheba export-bin`），以及按 `host@version × target` 独立开放的安全原生写。
- **`v0.2`**：统一 `skill` / `mcp` / `rule` 可撤销投影、`dsh` & `agy` 适配器和启动器、只读 `import --dry-run`、`model set`、静态 `completion` 及内置多模型协作等工作流技能。
- **`v0.3`**：多路复用器选型评估、可插拔 `MuxAdapter`（先 `tmux`，预留 `zellij`/`wezterm` 接口）与面向自研 Neovim AI diff review 插件的 `ReviewBridge v1` 契约。
- **`v0.4`**：基于 `sheba --json` 消费同一能力与错误模型的 `sheba.nvim`（`0.10+`）交互式管理前端。
- **`Future`（可能支持，暂未确定）**：候选方向包括 `sheba check --ci`、固定 commit SHA 的 `sheba skill add <repo>@<sha>`、`zellij`/`wezterm`、worktree-mux 绑定、命名代理、`prompt`/`hook`/`subagent`、实验性 OSC 7501、显式 `sheba run` 与 OS 加固（均尚未排期承诺）。

完整英文权威文档请查阅 [docs/DESIGN.md](docs/DESIGN.md)、[ROADMAP.md](ROADMAP.md) 与 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 本地贡献护栏

提交代码前请启用仓库自带的 Git 钩子：

```sh
git config --local core.hooksPath .githooks
```

## 开源协议

基于 [MIT License](LICENSE) 开源发布。
