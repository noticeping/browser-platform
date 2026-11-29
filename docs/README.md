# 文档导航与维护准则

本目录遵循 [AGENTS.md](../AGENTS.md) 确立的**零堆积常青文档制度**：不设任何历史子目录，所有说明文档只反映当前最新设计或已落地事实，原地覆盖更新，严禁追加日期流水账。

## 文档清单

1. **[ACTIVE.md](ACTIVE.md)**：全仓唯一滚动施工板，跟踪当前活跃任务的切片状态、验证命令与检查点（结案重置）。
2. **[architecture.md](architecture.md)**：`v3.0` 解耦拓扑、`.bpbundle v1` 流式分块加密规格、`owner_epoch` 单写租约状态机及 `v3.1` 全平台原生预留接口。
3. **[engines.md](engines.md)**：`Chromix FP3` 与 `Camoufox` 制品规范、12 区域 / 6 显示内置模板、Resin 100ms 动态轮次及 Tier 1 / Tier 2 网络防漏等级。
4. **[automation-and-ui.md](automation-and-ui.md)**：共享 `uikit` 视觉规范、自治节点面板与中心面板、Unix Socket 看屏鉴权、`/mcp` 自动化接口及 `cred-broker` 凭据注入。
5. **[operations.md](operations.md)**：`--dir` 单目录部署、Rootful Docker / Native / All-in-One 安装矩阵、S3/R2 异地备份与 mTLS 双阶段换证。
6. **[roadmap.md](roadmap.md)**：`v3.0`（路线 A 纯 Linux 底座）交付门槛与 `v3.1`（路线 B 免自编译 Mac/Win 原生扩展）演进边界。
