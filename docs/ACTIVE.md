# 当前活跃任务：`v3.1` Mac / Windows 免容器原生桌面扩展

- **目标与分支**：在 `main` 基线上落地 `v3.1`（路线 B · 免自编译 C++ 的 macOS / Windows 原生桌面扩展），交付 `bp-node` + `bp-center` 三端（`linux` / `darwin` / `windows`）静态产物与自更新、六平台预编译 `Chromix v157` / `Camoufox v159` 目录与 `.app` Bundle 保护、`direct` 本机桌面弹窗驱动与 Windows `CREATE_SUSPENDED` `JobObject` / macOS 进程组零竞态排空、回环 `cdpTarget` + `bidiTarget` 后台 MCP 与静默 FP5 探针、`.bpbundle` 逻辑 `session/` 提取与跨 OS 干净注入（严防 `account_round` 污染基线），以及控制台跨 `os_persona` 风控提示、本机协同状态页与 Mac/Win 原生接入向导。
- **环境安全边界**：所有单测与双内核实测全程使用独立临时目录与随机回环端口，绝不触碰 `/srv/browser-platform*` 生产实例，保留 `agent-development-workflow-templates/` 原样不动，公开记录零凭据。

## 切片进度表

| 切片 | 范围 | 负责人 | 状态 | 验证命令 |
| :--- | :--- | :--- | :--- | :--- |
| `S1` | `osutil` 三端遥测与 Windows DACL/只读防护 + `engines` 六端目录/`.app` 保留/平台启动参数 + `selfupdate` & CI 多端构建与升级命令修正 | `codex` + Leader 严审 | `DONE` | `./scripts/ci-check.sh` |
| `S2` | `DirectDriver` + Windows `JobObject` / macOS PGID 排空 + 关窗自动封存 + `--detach` + `nodeweb` 驱动放行与空闲豁免 | `codex` + Leader 严审 | `DONE` | `./scripts/ci-check.sh` |
| `S3` | 回环 `ProtocolTarget`（`cdpTarget` + `bidiTarget`）真实双内核门禁 + MCP 分派 + 静默后台标签 FP5 探针 | `codex` + Leader 严审 | `DONE` | `./scripts/ci-check.sh` |
| `S4` | `logical_session` 提取（协议导出 + 内存镜像 + 离线 SQLite 兜底）+ `account_round` 硬隔离 + `SessionFiles` 全链路跨 OS 注入 | `codex` + Leader 严审 | `DONE` | `./scripts/ci-check.sh` |
| `S5` | 管理中心跨 `os_persona` 风控提示 + `direct` 本机协同状态页 + `/nodes/enroll` Mac/Win 原生接入向导 | Leader | `IN_PROGRESS` | `./scripts/ci-check.sh` |
| `S6` | 真实双内核端到端验收 + 6 篇常青文档与 `roadmap.md` 更新 + `.agents/notes/` 取舍笔记同步与收口 | Leader | `PENDING` | `./scripts/ci-check.sh && npm run verify-notes` |

## 当前检查点与资源处置

- `S1`（`2c56b892`）、`S2`（`2e36e973`）、`S3`（`f2962c77`）与 `S4` 均已完成 `./scripts/ci-check.sh` 全量校验与真实双内核实测（含 `Chromix v157` / `Camoufox v159` 受控关停协议导出、用户关窗离线 SQLite 解密提取、`account_round` 零会话落盘硬隔离与跨 OS 干净注入），当前由 Leader 直接推进 `S5`（管理中心 `os_persona` 跨平台风控提示、`direct` 本机协同控制页与 Mac/Win 原生接入向导）。
