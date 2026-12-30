<h1 align="center" id="sheba"><img src="assets/banner.webp" width="100%" alt="Sheba — 夜色中，三道青光汇向小卡比兽所在的传送台"></h1>

<p align="center">
  开发者可以用 Sheba 按项目设置 Pi 和 Codex 使用的模型与技能。
</p>

<p align="center">
  <strong><a href="#从-wheel-安装">安装</a></strong> ·
  <a href="README.md">English</a> · 简体中文
</p>

## 从 wheel 安装

准备 Python 3.12+ 和 `uv`，选择尚无 `.venv` 的目录，确保 `dist/` 下只有一个可信的 Sheba wheel。可在新检出的仓库中运行 `uv build --wheel` 构建。

```sh
uv venv
uv pip install --offline \
  --no-build --link-mode copy --compile-bytecode \
  dist/sheba-*.whl
. .venv/bin/activate
sheba check --json
```

这项检查只读，无需登录。请查看 `readiness` 和 `blockers`。如果缺少宿主（`missing_host_binary`），请参阅[宿主设置与恢复](#初次设置)。

可选的 `--compile-bytecode` 会预编译虚拟环境中的 Python 文件，有助于缩短启动时间，但会增加安装耗时和磁盘占用。无论是否预编译，已安装的 `sheba` 启动器都不会在启动时写入字节码。

`--link-mode copy` 使内置技能文件通过单硬链接检查。运行 `deactivate` 退出虚拟环境。只要导出的启动器还指向该环境，就应保留它。[离线安装与验证](specs/002-v02-resources-hosts/quickstart.md#2-offline-l0--l1-core-suites--wheel-packaging-check)。

---

> **当前状态。** `v0.1` 启动发布门禁已通过。当前固定版本为 Pi `1.10.0`、Codex `0.179.0` 和 AGY `1.6.2`。`v0.2` 命令和四种宿主适配器已实现，发布门禁仍为 **BLOCKED**，等待托管 Pi MCP、AGY 认证后的运行时选择以及固定版本的独立 DSH 验证。
>
> `v0.3` 已实现并在 Linux 上验证，涵盖 `MuxAdapter`（`rex` CLI 与服务端 `1.0.1`，`api_revision: 31`，以及 `tmux` `3.5a`）、宿主本地 Neovim `0.11.2` 的 `ReviewBridge v1`、更新后的 `ai-diff-review` 技能及静态 `completion`。预留的 `zellij` 插槽返回 `exit 5`。`zellij` 与 `herdr-core` 实机评估、Darwin `posix_spawn` / `LOCAL_PEERCRED`、Linux 非特权环境下 fork 子进程的 `os_strace` 仍为 **BLOCKED** / `unverified`。

## Sheba 解决什么问题？

当你同时在多仓库、多 Git worktree、直接终端以及 **T3 Code** 等编排器中使用 **Pi**、**Codex CLI**、**dsh** 和 **agy** 时，各宿主的配置文件、默认模型、插件、`skill`/`mcp`/`rule` 资源以及终端/编辑器协作往往高度分散且难以治理。

Sheba 提供一套离线优先、不修改上游宿主二进制、不向 Git 泄露明文凭据的统一控制面：

- **三层配置与可见性治理（`v0.1`）**：组合 **Git 同步全局默认层**、**`0600` 机器本地私有层（`host.toml`）** 与 **项目级配置（`sheba.toml`）**，通过 `public` / `granted-projects`（私有项默认闭失败）/ `project-opt-in` 与防复制 clone/worktree 授权控制各项目可见资源。
- **多宿主配置、默认模型与插件管理（`v0.1`–`v0.2`）**：`v0.1` 率先支持 **Pi** 与 **Codex**，`v0.2` 扩展至 **dsh** 与 **agy**；优先通过启动期投影生效，共享原生文件写入按 `host@version × target` 独立验收开放并带三向漂移保护。
- **导出 T3 Code 可直接调用的启动器（`v0.1`–`v0.2`）**：通过 `sheba export-bin` 同时导出默认宿主入口（`sheba-pi`、`sheba-codex`、`sheba-agy`）与命名 profile 入口（如 `pi-corp`、`codex-fast`），输出可直接填入 T3 Code 的绝对路径，并以 `execve` 透明拉起原生宿主。DSH 尚未验证，保留的 `sheba-dsh` 入口需通过 `--include-unverified` 显式导出。
- **统一 `skill` / `mcp` / `rule` 与内置协作技能（`v0.2`）**：单一规范注册表、可撤销的私有授权隔离投影、平铺 preset、诚实字节占用报告，以及内置多模型协作（`multi-model-collab`）、对抗评审与 AI diff review 技能。
- **可插拔终端复用器桥接与 AI Diff Review 接口（`v0.3`）**：先围绕“AI 可操作、高性能、低资源开销与远程接续”完成多路复用器选型评估，首批并行落地 `rex`（跨设备/内置 Tailscale 首选）与 `tmux`（开源/纯 SSH 基线）双一等后端（显式选择、不静默回退）并预留 `zellij` 接口插槽；通过零注入 `ReviewBridge v1` 契约对接自研 Neovim AI diff review 插件。
- **Neovim 交互式管理前端（`v0.4`）**：基于 `sheba --json` 构建轻量 `sheba.nvim`（`0.10+`）管理界面，不重复实现配置核心逻辑，不做独立全屏 TUI。
- **零秘密打开与诚实证据边界**。Git 仓库与导出启动器零明文密钥，凭据、会话记录文件与用户自有会话目录始终保持关闭。Sheba 仅在清理退役投影时枚举该投影的临时会话目录。执行状态与能力状态分别记录。

## 初次设置

确保能从 `PATH` 找到 Pi `1.10.0`，或在 `host.toml` 中配置其可执行文件路径。使用 Codex `0.179.0` 或 AGY `1.6.2` 时，把命令中的 `pi` 换成 `codex` 或 `agy`。在准备启动宿主的工作树中运行以下命令，记下初始检查结果以便对照。

```sh
sheba check --host pi --json
sheba bootstrap pi --profile daily --dry-run --json
```

预览不写入文件。请核对 `changes`、`instance`、`entries` 和 `blockers`。Bootstrap 会添加标准 `clean` 和 `daily` profile，并为多个宿主发布启动器。工作树中的 `sheba.toml` 保持不变。

**确认前**先暂停其他写入操作。把以下文件一起备份到私密位置，保留原权限，并记下哪些路径原先不存在。下列路径为默认值，请以实际的 XDG 目录和自定义配置为准。

- `~/.config/sheba/global/config.toml` 和 `~/.config/sheba/host.toml`（本机配置，权限 `0600`）。
- `~/.local/share/sheba/bin/` 下受影响的启动器及其清单 `~/.local/state/sheba/v1/shims.json`。

**实例数据。** Sheba 默认优先沿用所选 profile 已绑定的实例，其次复用已有原生目录，两者都没有时查找名为 `default` 的托管实例。应用前请记下哪些目录已经存在。

- `--instance native` 复用宿主原生目录，初始化时不改写其中的内容。`--instance managed --instance-name ID` 按名称选择托管实例。两种方式都不能覆盖与之冲突的 profile 绑定。
- 对所有托管实例名（包括 `default`），初始化时可复用已登记的公共实例及其配置指定的目录，遇到私有实例则拒绝操作。仅当名称未登记且目标路径安全、不存在时，才在 `~/.local/share/sheba/instances/<host>/<ID>/` 下创建实例。新实例使用最小配置，对所有项目可见。
- 即使选择原生模式，初始化也可能为 Codex app-server 或 AGY ACP 创建独立的公共目录（`instances/` 下的 `codex-public` 或 `agy-public`）。

**应用并检查。** 在交互式终端中核对最终计划再确认。预期状态为 `applied` 或 `unchanged`。请核对选中的 profile、`shim.status` 和 `blockers`。启动器处于最新状态不能证明运行时实际选择。

```sh
sheba bootstrap pi --profile daily
sheba check --host pi --json
```

自动化时，保留相同的设置选项，将 `--dry-run` 换成 `--accept-plan DIGEST`，其中 `DIGEST` 取自预览的 `plan_digest`。也可用 `--yes` 确认当前计划。省略 `--profile` 时，全新配置默认使用 `daily`，已有选择时沿用。用 `--model` 显式选择模型。

**登录。** 默认启动器为 `sheba-pi`、`sheba-codex` 和 `sheba-agy`。如需登录 Pi，请从选定的交互式启动器进入。登录 Codex 时，将 `CODEX_HOME` 指向目标目录，再走 Codex 原生登录流程。app-server 的公共目录可能需要单独登录。托管 AGY 独立启动仍未验证，启动保护返回退出码 4。DSH 需显式使用 `sheba export-bin --include-unverified` 导出。

**手动恢复。** Bootstrap 没有撤销命令。

1. 停止相关宿主和写入操作，对照备份处理后来发生的修改。
2. 按原权限一并还原配置、启动器和清单，仅移走其中本次新增的文件。保留原生数据和状态锁文件（`~/.local/state/sheba/state.lock`）。
3. 原有目录一律保留在原处。仅在确认托管或公共目录由本次操作新建且不再使用时，才将整个目录移到私密位置，保留其中的登录和会话数据。
4. 重新运行 `sheba check --host pi --json`，将 profile、启动器状态和阻塞项与初始结果对照。

运行 `sheba import --dry-run --host pi --json` 查看原生配置候选。用 `sheba import --apply --host pi` 预览并确认可安全写入的绑定。未知网关按授权项目可见性写入 Machine，默认选择和项目授权由用户管理。

### Pi Daily 终端设置

日常使用可直接运行 `sheba run pi --profile daily`。默认配方增加 `grep`、`find`、`ls` 和 `codemode`，提供仓库导航、脚本编写、反例审查三个 Sheba 技能，以及 `/sheba-do`、`/sheba-review` 两条提示词命令、工程规范和自适应终端状态栏。

状态栏显示当前目录名和模型，空间足够时还会显示 Git 分支。用标准 Pi Daily 配方新建托管实例时，首屏保留 Pi 版本和快捷键提示，收起启动资源清单。运行 `sheba run pi --profile daily -- --verbose` 可临时查看完整清单。

Bootstrap 保留原生实例和已有实例的设置。已有实例可在 `settings.json` 中设置 `"quietStartup": "header"` 来精简首屏。这个偏好适用于共用该实例的所有入口，包括 `clean`。

交互式使用标准 Pi Daily 配方新建托管实例时，可选深色终端主题。推荐 `lytmode`。直接按 **Enter** 选择 `system`，沿用 Pi 默认主题。也可以显式指定主题。

```sh
sheba bootstrap pi --profile daily --instance managed --theme lytmode --dry-run --json
sheba bootstrap pi --profile daily --instance managed --theme lytmode
```

可选 `lytmode`、`mocha`、`tide` 或 `system`。非交互设置省略 `--theme`，或选择 `system` 时，沿用 Pi 默认主题，不写入主题偏好。Pi 自行识别终端外观，深色时使用所选主题，浅色时使用 Pi System。偏好按实例生效，`clean` 共用该实例时也会使用同一偏好。

已有托管实例和定制 Daily profile 会跳过主题设置。原生模式、其他宿主和 `clean` 均拒绝此 bootstrap 选项。参见[随包分发的主题、单次试用及已有托管实例的手动选用方法](assets/pi-themes/README.md)。

**人工审批默认关闭**。由 Sheba 管理的 Pi Daily 可在固定的 Linux x86_64 Pi 1.10.0 独立发行版交互终端上选用 Guardrails 0.24.2。Guardrails 支持会话授权，不能保证每次操作都弹窗，也不提供 Shell 命令隔离。Pi RPC 和无头启动会跳过此扩展。

Daily 策略 4 缩短了 Guardrails 的设置、示例和 Add policy 面板。示例的 Review 内容较长时，可用方向键或 `j`/`k` 滚动。新增策略时，在 Review 页按 **Enter** 创建草稿并打开编辑器。**Ctrl+S** 会保存设置中所有待处理的更改。要临时试用，请选择 Memory，退出当前 Pi 进程后策略即失效。固定版本的 Linux 原生终端已通过页脚和 codemode 四种开关组合的验证。

首次设置或一次性升级到策略 4 时，先离线还原原版 Guardrails 0.24.2 的完整依赖树，并沿用已有的 Pi 实例选择。先运行 `sheba bootstrap pi --profile daily --with-guardrails --dry-run --json`，查看计划中可能对既有导出启动器的更新，再去掉 `--dry-run --json` 并确认执行。如果依赖树还原在其他位置，用 `--guardrails-source DIR` 指定绝对路径。启用了 Guardrails 的交互终端启动需要策略 4 的封存副本。升级会保留旧封存副本和 Pi Lite。详见[离线准备、适用范围和回退方法](docs/daily-presets.md#8-pi-daily-offline-guardrails)。

如果设置受阻，先查看预览中的 `blockers`。已有 Daily 配置时，可运行 `sheba check --host pi --profile daily --surface terminal-tui --json`。目录冲突或上层的 `node_modules` 也可能导致 `tree_invalid`，请先检查这些路径，再决定是否需要处理缓存。

## 启动与诊断

可以直接执行 `sheba run`，也可以在终端与 T3 Code 中使用 `$XDG_DATA_HOME/sheba/bin` 下的同一个启动器。未设置 `XDG_DATA_HOME` 时使用 `$HOME/.local/share`。`clean` 保留仍适用的原生发现与用户配置。

```sh
sheba run pi --profile daily -- --mode rpc --no-session
sheba run codex --profile daily -- app-server
sheba run agy --profile daily -- acp --stdio
sheba doctor --host pi --profile daily --instance work --surface t3-rpc --json
```

`--instance` 选择已有实例 ID，仍受优先级和授权限制。可信 v1 插件和资源可以用 `surfaces` 限制启用界面。`check` 和 `doctor` 预览过滤结果及审批归属。Pi RPC 审批由 RPC 客户端负责，Sheba 的验证状态为 `unverified`。Codex app-server 和 AGY ACP 使用各自专用的公开映射。Pi Lite r1 保留独立的终端启动器及原有资格条件。详细语义以[英文设计](docs/DESIGN.md#32-t3-code-exported-launchers-sheba-export-bin--invocation-topologies)为准。

## 首日使用路径（`v0.1`）

```sh
# 1. 零配置只读诊断与就绪检查（零写入、零锁文件）
sheba check --json   # 别名：sheba doctor --json

# 2. 生成最小公开 <worktree>/sheba.toml（遇已有文件自动保留）
sheba init

# 3. 预览并导出 T3 Code 启动器，输出可直接填入 T3 Code 的绝对路径
sheba export-bin --dry-run
sheba export-bin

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
    "provider": null,
    "model": null,
    "visibility": null,
    "provenance": {
      "host": {
        "value": "pi",
        "source_layer": "cli",
        "source_label": "cli"
      }
    }
  },
  "on_disk": { "provider": null, "model": null, "source": null },
  "shim": { "name": "sheba-pi", "status": "current" },
  "runtime_observed": {
    "status": "unverified",
    "missing": ["session_bound_host_readout"],
    "candidate_causes": ["trust_gate", "explicit_cli_override", "cwd_or_instance_mismatch"]
  },
  "next_action": "Supply redacted thread readout via `sheba check --host pi --entry t3:sheba-pi --evidence -` to verify runtime selection."
}
```

## v0.2 资源与命令

在统一注册表的 `skills`、`mcps`、`rules` 中声明资源。Profile 使用平铺资源 ID 列表，worktree 可在 `sheba.toml` 中启停资源，私有资源须经 clone 授权。`check --json` 报告可见资源的字节占用，动态 MCP schema 大小标为 `unknown`。内置 `multi-model-collab`、`adversarial-review`、`ai-diff-review` 默认关闭。

```sh
sheba import --dry-run --json
sheba model set team-fast --scope project --host codex --json
sheba completion zsh  # 也支持 bash 和 fish
sheba sync --host pi --target project_settings --profile pi-corp --json
sheba sync --prune-retired-tombstones --json
```

从 v0.3 起，安装后的 `sheba completion` 默认直接输出预生成的 Bash、Fish 或 Zsh 补全脚本，编码为 UTF-8。如果环境依赖 Python 启动或退出钩子，可运行 `SHEBA_COMPLETION_PYTHON=1 sheba completion zsh`，使用安装时选定的 Python 解释器。`PYTHONIOENCODING` 非空时也会自动使用 Python。

`import --dry-run` 输出脱敏 TOML 建议。`model set --scope project` 保存模型声明并报告下次启动的生效模型。`sync --target` 选择原生目标，`--profile` 指定清理已被替代投影的 profile。运行跨宿主和 profile 压缩退役记录的 `sync --prune-retired-tombstones` 前，请先重启旧宿主进程。

### 宿主能力状态

- Pi `1.10.0` 的 standalone 和 RPC 技能、规则均为 `PASS` / `passed`。托管 stdio 和 streamable HTTP MCP 投影均为 `unverified`。启用面向 Pi 的 MCP 会使启动退出 `4`。
- Codex `0.179.0` 在 standalone 和 `app-server` 的八项资源探测均为 `PASS` / `passed`，覆盖两种 MCP 传输。
- AGY `1.6.2` 的未登录终端、MCP 和插件清单，以及 ACP 协议 1 探测均为 `PASS`。需要认证的模型、配置档、插件及资源运行时选择仍为 `BLOCKED` / `unverified`。
- `dsh` 为 `BLOCKED` / `unverified`，原生 TUI 和 Web 集成留待后续验证。

普通 Pi 会话要求使用 Pi `1.10.0`。Shim 支持固定的 Linux x86_64 独立发行版，以及该版本已识别的 npm 启动器布局。

共享原生文件写入按宿主版本和具体目标独立准入。Pi `1.10.0` 的 `.pi/settings.json` 已准入。固定版本的 Linux x86_64 独立发行版通过了原生锁竞争、过期锁回收以及 claim、sync 和 RPC 重新加载验证。Pi `.pi/models.json`、Codex `0.179.0` 的 `config.toml`、AGY `1.6.2` 的 `user_mcp_config` 和 `user_plugins` 以及 `dsh` 均未准入。[历史 Phase 8 门禁证据](specs/002-v02-resources-hosts/tasks.md#final-gate-evidence-summary)。

## v0.3 多路复用器桥接与 AI Diff Review

```sh
sheba mux status --json
sheba mux open src/sheba/cli.py:42 --json
sheba mux run --wait --json -- pytest -q
sheba review main..HEAD --annotations notes/findings.json --wait --json
```

只在本机 `0600` 的 `host.toml` 中设置 `[mux]` 与 `[review_plugin]`（写入 `sheba.toml` 或 `global/config.toml` 会返回 `exit 2`），并显式选择后端（不可用时返回 `exit 5`，不静默回退）。
`ReviewBridge v1` 通过 `lua_module`、`ex_command` 或将 `{request_path}` 当作数据的受信 `argv_template` 包装程序，无注入地对接宿主本地 Neovim，并在 `0700` 运行时目录内交换原子写入的 `0600` `ReviewRequest v1` 与 `ReviewResult v1` 文件（`--wait` 在正常关闭且未产生结果时返回 `closed_without_result`，退出码为 `0`，编辑器失败或结果无效时返回 `exit 6`）。
双层零秘密打开审计通过 Python 审计钩子和操作系统跟踪覆盖 CLI 与复用器启动的 `_exec` 辅助进程。

| Linux 能力检查 | 执行状态 | 能力状态 |
| --- | --- | --- |
| 隔离的 `rex` 与 `tmux` 窗格生命周期 | `PASS` | `passed` |
| Neovim 审查往返与正常取消 | `PASS` | `passed` |
| 预留的 `zellij` 插槽在 `L0`/`L1` 验证中拒绝选择 | `PASS` | `passed` |
| `zellij` 与 `herdr-core` 实机探测 | `BLOCKED` | `unverified` |

两种后端均通过了隔离 Linux 环境下的窗格创建、等待与清理测试。第 25 阶段普通 wheel 安装的最终三轮测量中，两种后端的预热窗格中位耗时均达标。Rex 为 `159.60–169.70 ms`（目标 `< 250 ms`），tmux 为 `59.93–94.47 ms`（目标 `< 100 ms`）。tmux 的 p95 为 `127.04–172.16 ms`。

同一份 wheel 单独预编译安装后，两种后端的三轮测量也均达标。[基准结果与此前未达标记录](specs/003-v03-mux-review/mux-evaluation.md#phase-25-paired-wheel-runs) · [v0.3 快速上手](specs/003-v03-mux-review/quickstart.md)。

## v0.3 补充版的日常配方

[日常配方命令](docs/daily-presets.md)可以检查本机缺少的条件。下面三条命令只读。预览退出码为 0 时，仍要看 `blockers` 和 `can_apply`。

```sh
sheba preset apply pi-lite --dry-run --json
sheba check --preset pi-lite --json
sheba doctor --preset dsh-lite --json
```

**Pi Lite 修订版 1 已通过人工审批交互终端验收，仅适用于固定的 Linux x86_64 Pi 1.10.0 独立发行版与 Guardrails 0.24.2。** 验收使用同一台物理机上的两套隔离 HOME、已安装的 wheel 和原生 L2 PTY 测试。第二台物理机验证为可选，尚未运行。Pi r1 智能审批、r2 两种模式以及 DSH 两种模式仍未开放。

按 [Pi 离线准备指南](specs/004-v03-daily-presets/quickstart.md#offline-pi-rehearsal) 将已核验的组件还原到 `SOURCE`。配置专用实例。如果普通 Pi 入口使用不同的可执行文件，请在本机配置中用 `hosts.pi.preset_binary` 指定固定版本。先确认实例允许可选辅助，再单独确认安装。专用实例可能需要单独登录。

```sh
sheba preset apply pi-lite --revision 1 --instance personal --source "$SOURCE"
"${XDG_DATA_HOME:-$HOME/.local/share}/sheba/preset-bin/pi-lite"
sheba preset remove pi-lite
```

确认 `sheba/preset-bin` 在 `PATH` 中位于任何同名程序之前（可通过 `sheba check --preset pi-lite --json` 查看 `path_precedence`）后，即可直接运行 `pi-lite`。普通编辑无需逐次确认，同一命令可以复用会话授权。重载可能丢失保护，原生编辑预览可能读取敏感文件。`JITI_FS_CACHE=0` 继续关闭 Jiti 文件系统缓存。中断后可用 `sheba preset recover pi-lite --dry-run` 查看恢复计划，移除入口会保留原生 Pi 和宿主数据。

智能审批将按工作树单独征得同意。旧同意失效后会阻止启动，可以在对应工作树用 `--approval manual` 撤回。旧进程需要单独退出。Codex 撤下技能后，请新建任务，避免下一次请求再次发送历史内容。

## 交付计划速览

- **`v0.1`**：三层配置 + 防复制授权 + 最终态门禁、`check`/`doctor`/`init`、Pi & Codex 启动器导出（`sheba export-bin`），以及按 `host@version × target` 独立开放的安全原生写。
- **`v0.2`**：统一 `skill` / `mcp` / `rule` 可撤销投影、`dsh` & `agy` 适配器和启动器、只读 `import --dry-run`、`model set`、静态 `completion` 及内置多模型协作等工作流技能。
- **`v0.3`**：多路复用器选型评估、可插拔 `MuxAdapter`（`rex` 与 `tmux` 双一等后端，预留 `zellij` 插槽）与面向自研 Neovim AI diff review 插件的 `ReviewBridge v1` 契约。
- **`v0.4`**：基于 `sheba --json` 消费同一能力与错误模型的 `sheba.nvim`（`0.10+`）交互式管理前端。
- **`Future`（可能支持，暂未确定）**：候选方向包括 `sheba check --ci`、固定 commit SHA 的 `sheba skill add <repo>@<sha>`、`zellij` / `herdr-core`、worktree-mux 绑定、命名代理、`prompt`/`hook`/`subagent`、实验性 OSC 7501、外部凭据管理器集成（例如 `op run` 式注入）与 OS 加固（均尚未排期承诺）。

完整英文权威文档请查阅[顶层设计](docs/DESIGN.md)和[路线图](ROADMAP.md)。

## 本地贡献护栏

[贡献指南](CONTRIBUTING.md) · [安全策略](SECURITY.md) · [MIT 许可证](LICENSE)

提交代码前请启用仓库自带的 Git 钩子：

```sh
git config --local core.hooksPath .githooks
```

## 开源协议

Sheba 的代码采用 [MIT 许可证](LICENSE)。

<img align="left" src="assets/icon.svg" width="48" height="48" alt="小卡比兽抱着终端，举起朱红齿轮">

这里沿用 Pory Atlas 的 [Sheba 标准图标](https://github.com/poryatlas/poryatlas/blob/faef3e520bc75c57fa13937e981eac817a015389/assets/sheba.svg)。横幅由[原始 PNG](https://github.com/poryatlas/poryatlas/blob/fd65c8c0832ef86fd9b7f7397616969817ee696d/assets/banners/sheba.png) 压缩为 WebP，保留了 2172 × 724 的完整画面。两幅图均为描绘《宝可梦》中小卡比兽的[非官方同人作品](https://github.com/poryatlas/poryatlas/blob/fd65c8c0832ef86fd9b7f7397616969817ee696d/docs/ARTWORK.zh-CN.md#sheba)。代码许可不涵盖该角色。
