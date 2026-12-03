# 当前活跃任务：待命（无进行中需求）

- **目标与分支**：暂无进行中需求（当前基线位于 `main`，已完整交付 `v3.1` 免容器 Mac / Windows 原生桌面扩展：含 `bp-node` + `bp-center` 五平台静态产物与在线自更新、六平台预编译 `Chromix v157` / `Camoufox v159` 目录与 `.app` Bundle 保留、`direct` 本机桌面弹窗驱动与 Windows `JobObject` / macOS 进程组零竞态排空、回环 `ProtocolTarget` 后台无感 MCP 与静默后台标签 FP5 探针、逻辑 `session/` 提取与跨 OS 干净注入、`account_round` 零污染硬隔离，以及管理中心本机协同控制页、跨 `os_persona` 提示与 Mac/Win 原生接入向导）。
- **环境安全边界**：所有新任务单测与隔离实测继续使用独立临时目录与回环端口，未经用户明确指令不触碰 `/srv/browser-platform*` 生产目录，保留 `agent-development-workflow-templates/` 原样不动，公开记录零凭据。

## 切片进度表

| 切片 | 范围 | 负责人 | 状态 | 验证命令 |
| :--- | :--- | :--- | :--- | :--- |
| — | 待确认新需求 | — | `IDLE` | `./scripts/ci-check.sh` |

## 当前检查点与资源处置

- 无未收口任务，无临时测试容器、临时 QA 镜像、临时浏览器实例或构建缓存残留。
