# Agent Note: v3.0 零堆积三件套文档工作流

Status: implemented

## Problem

在 `v2.x` 开发周期中，尽管经过两轮精简，仓库仍累积了 240 个 Markdown 文件（60 篇 `docs/work-items/`、26 篇 `docs/deviations/`、38 篇 `docs/*.md`、57 篇笔记与 59 篇组件说明），且存在“同一改动在笔记、工作项、偏差单、组件 README 倒序日记、进度表中重复记五遍”的问题，既消耗上下文又造成旧事实误导。开启全新不兼容的 `v3.0` 开发时，需要从制度和 CI 门禁上根治文档无限堆积。

本笔记在 `v3-decoupled` 分支取代 `v2.x` 时期的文档清理与工作项适配约定（完整 `v2.9.0` 历史文档与笔记已永久封存于 Git 标签 `v2.9.0-archive`），并与 [Leader 与本地 Codex 协作分工](./2026-11-24-leader-codex-collaboration.md) 协同生效。

## Decision

全仓采用职责完全正交、文件数封顶的**零堆积三件套文档制度**：

1. **唯一滚动施工板 `docs/ACTIVE.md`（Doing）**：取代 `docs/work-items/`、`docs/deviations/` 与 `docs/acceptance/`。同一时间仅跟进当前活跃任务（切片表、最新检查点、真实执行的验证命令与资源收尾）；发现实现与设计不符时直接修代码或原地改设计文档，不单建偏差单；任务结案后重置为空白模板，历史过程归 Git 提交历史。
2. **固定 7 篇常青说明书 `docs/*.md`（What & How）**：仅保留 `README.md`、`architecture.md`、`engines.md`、`automation-and-ui.md`、`operations.md`、`packages-and-sizing.md`、`roadmap.md`。所有常青文档只描述当前最新事实、原地覆盖修改，严禁追加日期流水账（其中 `packages-and-sizing.md` 在每次正式发版全绿后由 `./scripts/sync-release-sizes.sh <tag>` 原地刷新实测包体与配置）。
3. **同主题就地演进的 `.agents/notes/`（Why）**：仅在非平凡架构、协议与格式取舍时编写或就地更新同主题笔记，不为常规切片拆出大量碎片笔记。
4. **CI 文档门禁**：在 `scripts/ci-check.sh` 中强制校验 `docs/` 下无子目录、Markdown 文件总数不超过 8 篇（7 篇常青 + `ACTIVE.md`），且常青文档正文禁止出现文首日期流水头，同时继续运行 `npm run verify-notes`。

## Alternatives considered

- **继续保留 `docs/work-items/` 与 `docs/deviations/` 并定期人工大扫除**：最强理由是每次任务都有独立编号文件可供直接文件名检索；但 `v2.x` 两周内即再次堆积近百篇过程文件，每次改一处行为要同步五处文档，维护负担与过时风险远大于收益，因此弃用。
- **完全取消一切仓库内过程与决策文档，仅靠聊天记录和代码注释**：最强理由是零文档维护成本；但跨会话接续时会丢失当前切片验证进度与被否决方案的防坑背景（如 CAP 租约边界、OS 密钥链限制），因此保留 `docs/ACTIVE.md` 单文件施工板与精简 `.agents/notes/`。

## Consequences

- **收益**：`docs/` 从 131 个文件收敛至固定 8 个文件（7 篇常青 + `ACTIVE.md`），每一类信息（当前施工进度、现行系统规格、最新发版包体与资源选型、历史取舍原因）全局只有唯一落点，彻底消除多重记账与倒序日记污染。
- **代价**：追溯 `v2.9.0` 及更早期的历史施工单与验收报告需通过 `git show v2.9.0-archive:<path>` 查询；已完成切片的过程细节在 `docs/ACTIVE.md` 结案重置后通过 `git log` 查阅。
