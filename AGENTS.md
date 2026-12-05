# Browser Platform 开发与协作约定（v3.0）

## 零堆积三件套文档制度（2026-11-28 用户确认）

全仓文档严格收敛为**职责正交、总数封顶的三类文件**，严禁创建 `work-items/`、`deviations/`、`acceptance/`、`archive/` 等只增不减的过程目录（`v2.x` 历史过程已完整封存于 Git 标签 `v2.9.0-archive`）：

1. **滚动施工板（Doing）—— 唯一 `docs/ACTIVE.md`**：
   - 全仓同一时间只推进一个任务，在 `docs/ACTIVE.md` 记录目标、范围、切片状态、当前检查点、真实执行的验证命令与资源处置。
   - 实施中发现代码与设计不一致时，直接修复实现或原地修订对应常青文档，不单立偏差文件。
   - 整个需求验收收尾后，`docs/ACTIVE.md` 重置为空白待命模板，过程历史由 Git Commit 与 Tag 留档。
2. **常青说明书（What & How）—— 固定 7 篇 `docs/*.md`**：
   - 仅保留 [docs/README.md](docs/README.md)、[docs/architecture.md](docs/architecture.md)、[docs/engines.md](docs/engines.md)、[docs/automation-and-ui.md](docs/automation-and-ui.md)、[docs/operations.md](docs/operations.md)、[docs/packages-and-sizing.md](docs/packages-and-sizing.md)、[docs/roadmap.md](docs/roadmap.md)。
   - **只写当前生效事实，原地覆盖更新**；严禁在任何文档顶部或正文追加 `2026-xx-xx` 倒序日期流水账。
3. **关键取舍笔记（Why）—— `.agents/notes/`**：
   - 非平凡架构/协议/格式/工具链取舍遵循 `write-notes-like-deepseek/SKILL.md`；**优先就地更新同主题笔记**，不为常规切片编码拆碎新建大量笔记。
   - 被放弃方案先写其最强理由再解释弃用原因；提交前必须跑通 `npm run verify-notes`。

## v3.0 版本与生产安全边界

1. **全新绿地 `v3.0`**：不兼容 `v2.x` 旧格式、旧复合 ID 或旧密文，不做 `v2.9.0` 升级迁移或双写回退兼容层；按 `v3.0` 最简清晰结构直接设计（并预留 `v3.1` 免容器原生 6 处正交接口）。
2. **保护现存运行环境与用户文件**：开发与隔离测试全程使用独立目录与独立端口，未经用户明确指令绝不触碰本机正在运行的 `/srv/browser-platform*` 生产实例，保留未跟踪目录 `agent-development-workflow-templates/` 原样不动。
3. **凭据与资源收尾**：公开记录不得包含凭据、私钥、Cookie、种子或会话 URL；每阶段清理临时测试容器、构建缓存与失败 QA 目录，只做最小充分定向测试与必要的端到端实测，不把静态编译冒充运行验收。
4. **先定方案、确认再改代码（硬纪律）**：任何功能需求、架构改动或代码修改前，**必须先输出清晰的设计与改动方案，待用户明确确认后才允许修改代码（严禁未经用户确认擅自改代码或派发编码任务）**；未确认前仅允许执行只读检查与方案讨论；实施中若遇到需求边界不明确或架构取舍分歧，也必须立即停下来与用户讨论确认，不擅自猜测扩围。
5. **发版包体与中文发布说明同步（硬纪律）**：
   - 发版打 Annotated Tag（`git tag -a <tag>`）时，在 Tag 附注中填写面向用户的精炼中文更新要点（CI 会自动优先将其拼入 GitHub Release 正文并附升级范围提示与实测包体表；未填附注时自动回退至 commit 列表）；日常 Git 提交信息统一采用 `feat(scope): 中文说明` / `fix(scope): 中文说明` 风格，保证兜底汇总也保持中文可读。
   - 每次正式发布新版本 Tag（GitHub Actions `Release Binaries & GHCR Images` 全绿并产出 Release 资产与 GHCR 多架构镜像后），必须运行 `./scripts/sync-release-sizes.sh <tag>`，以该版本真实实测的中心/节点各部署方式程序包与镜像体积为依据，**原地更新** [docs/packages-and-sizing.md](docs/packages-and-sizing.md) 及内嵌基线 [v3/internal/selfupdate/release_sizes.json](v3/internal/selfupdate/release_sizes.json)，确保文档与 `/nodes/enroll` 节点接入向导始终反映最新实测体积与资源配置要求。

## 协作分工（Leader + 本地 Codex）

1. **Leader（主会话 Agent）职责**：负责需求对齐、架构与接口契约设计、全部 **UI / 前端改动**（HTML、CSS、JS、模板与视觉交互）、审查 `codex` 产出的 `git diff` 与测试结果、同步常青文档与笔记、执行本地阶段性精准 Git commit、线上排障及部署。
2. **本地 `codex` CLI 职责**：后端编码任务（Go 后端模块、协议与存储实现、引擎脚本、单元测试）优先通过 `codex exec` 执行，并与 Leader 串行写入同一工作区。
3. **启动参数会话确认**：每轮新会话首次调用 `codex` 前，Leader 须先向用户确认 **toml 配置**（如 `-p <profile>`）、**模型**（`-m`）与 **思考等级**（`-c model_reasoning_effort=...`）；同会话确认后沿用。
4. **派活与严审纪律**：派给 `codex` 的任务单必须明确目标文件、精简接口契约、**不要考虑太复杂、结构清晰、不过度防御编程**及验证命令；完成后 Leader 逐文件审查 `git diff`，若出现过度设计、冗余包装或违反下方代码硬约束，立即精简修正或打回重写。

## 代码硬约束（反过度防御、扁平清晰）

1. **入口校验一次，内部直接信任类型**：只在外部数据真正进入系统的边界（CLI 参数、HTTP/RPC 请求解码、磁盘文件读取入口）做一次校验；内部结构体、已校验参数与构造函数返回值直接使用，**严禁层层重复做 nil/空字符串/范围防御检查**。
2. **最小化错误处理噪音**：只在真正可能失败且必须处理的 I/O 或系统边界处理错误；不写针对假想失败的兜底回退、重试套娃或空壳包装。
3. **扁平控制流与内联表达**：**Go 代码严禁使用 `else`**，统一使用早返回（Early Return）；优先使用不可变绑定，只用一次的临时变量直接内联；纯同步逻辑保持同步函数形态。
4. **拒绝过度抽象**：不提前抽取仅调用一次的 helper，不为未定需求预留复杂工厂或兼容层；禁用 `any` 动态类型逃生舱（JSON 通用载荷解码边界除外）。
5. **测试直测真实实现**：测试直接驱动真实模块（真实 SQLite 临时库、真实本地流与 loopback 套接字），尽量不用 Mock；不写显而易见的废话注释，完成当前切片后精准提交，不顺手重构无关文件。
