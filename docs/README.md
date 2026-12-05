# 文档导航与维护准则

本目录遵循 [AGENTS.md](../AGENTS.md) 确立的**零堆积常青文档制度**：不设任何历史子目录，所有说明文档只反映当前最新设计或已落地事实，原地覆盖更新，严禁追加日期流水账。

## 文档清单

1. **[ACTIVE.md](ACTIVE.md)**：全仓唯一滚动施工板，跟踪当前活跃任务的切片状态、验证命令与检查点（结案重置）。
2. **[architecture.md](architecture.md)**：`v3.1` 全平台解耦拓扑、`.bpbundle v1` 流式分块加密与跨系统 `session/` 逻辑会话规格、`owner_epoch` 单写租约状态机。
3. **[engines.md](engines.md)**：六平台预编译 `Chromix v157` 与 `Camoufox v159` 制品规范、12 区域 / 6 显示内置模板、回环 `ProtocolTarget` 静默 FP5 与 Tier 1 / Tier 2 网络防漏等级。
4. **[automation-and-ui.md](automation-and-ui.md)**：统一中心控制台与 `uikit` 视觉规范、`xvnc`/`selkies`/`direct` 三正交显示模式与本机协同控制页、中心 `/mcp` 后台回环自动化接口及 `cred-broker` 凭据注入。
5. **[operations.md](operations.md)**：`--dir` 单目录与 `--detach` 后台部署、Linux（DooD / AIO / Native）与 macOS / Windows 免容器原生桌面接入矩阵、S3/R2 异地备份与全平台在线自更新。
6. **[packages-and-sizing.md](packages-and-sizing.md)**：当前正式版本中心与节点各部署方式（原生 / AIO / Docker DooD / macOS / Windows）的实测程序包与镜像体积、外置浏览器引擎占用，以及纯跳板节点 vs 算力节点最低/推荐资源配置。
7. **[roadmap.md](roadmap.md)**：`v3.1`（Linux 容器/原生 + macOS / Windows 免容器原生桌面）当前已交付基线与后续演进边界。
