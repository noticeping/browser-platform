# Agent Note: 中心全量加密热备、一键新机恢复与移动端管理界面重构

Status: implemented

## Problem

在 [v3.0 解耦架构](../architecture/2026-11-28-v3-decoupled-architecture.md) 与 [真实版本号注入与在线自更新](./2026-11-30-versioning-and-online-self-update.md) 落地后，实际生产部署暴露出两个明显缺口：

1. **中心自身缺少零信任定时异地热备与一键恢复闭环**：浏览器 `.bpbundle` 胶囊已支持自动上传 S3 / R2，但管理中心自身数据目录里的 4 个核心文件（`center.db`、`ca.json`、`secret.key`、`vault_key.json`）此前只有手动下载明文 `center.db` 的单文件按钮。中心宿主机一旦整盘损毁，管理员不仅会丢失节点注册表、加密代理池、MCP 令牌与设置，还会因丢失 `ca.json` 根私钥而被迫逐台边缘节点手动执行 `--replace-center` 重注册；
2. **浏览器胶囊异地备份缺少独立开关和每实例保留策略**：节点上传与中心存储目标配置耦合，管理员不能在保留中心自身灾备时单独关闭节点上传，也不能按浏览器裁剪远端历史胶囊；
3. **版本升级与备份界面在桌面与手机窄屏下体验粗糙**：新增的 `/settings?tab=system`、`/nodes` 升级弹窗及 `/settings?tab=backup` 沿用了宽表格与堆叠表单块，在手机窄屏（`<= 760px`）下出现标签换行拥挤、5 列版本表横向裁切、命令块撑破视口及弹窗体验生硬的问题。

## Decision

1. **新增独立加密归档包 `v3/internal/centerbackup` 与 `backupsink.SeqLister`**：
   - 将中心全部状态严格收敛为 4 个固定白名单文件：`center.db`（由 `VACUUM INTO` 在线生成的无锁一致性快照）、`ca.json`、`secret.key`、`vault_key.json`；
   - 复用中心既有的 `vaultKey`（X25519 公钥 + 已落盘的 `Argon2id` 恢复主口令 `PassSlot`）对单次随机 `DEK` 做混合封装，外层采用单帧 `zstd` + `AES-256-GCM`（AAD 绑定无签名规范 JSON 头的 `SHA-256`）并由中心 CA `Ed25519` 私钥自签名，生成 `BPCNTR01` 格式的 `.bpcenter` 归档；后台定时热备全程只读 `vaultKey` 公钥，**服务器磁盘与内存永不落盘明文恢复主口令**；
   - 扩展 `backupsink.LocalSink` 与 `backupsink.S3Sink` 实现 `SeqLister`（`ListSeqs(ctx, scopeID)`），复用于中心独立命名空间 `_center` 的单调序列号递增、滚动裁剪（保留 `1..30` 份）以及恢复时的自动定位最新快照；
   - **恢复主口令显式配置门禁**：中心在 `kv_settings` 中记录 `recovery_passphrase_configured = "1"`（仅当启动传入 `--passphrase` 或管理员在面板显式设置主口令后置位），避免首次无参启动自动生成并丢弃的随机口令被误用于加密热备导致灾难时无法解包。
2. **中心后台定时调度、Web 入口与 `bp-center restore` 一键恢复 CLI**：
   - `center.Server` 内置可优雅排空（`Server.Close()` 等待退出后再关库）的后台调度循环，支持 `1 / 6 / 12 / 24` 小时周期热备、立即触发上传（`POST /settings/backup/center-now`）与离线加密包下载（`POST /settings/backup/center-download`），所有写/下载入口均纳入同源 `Origin` 与 CSRF 校验；
   - `bp-center restore` 支持 `--file`、 `--local-dir` 与 `--s3-*` 三类互斥源（支持 `BP_S3_SECRET_KEY`、`BP_RECOVERY_PASSPHRASE` 环境变量，避免密钥留在命令行历史），`--seq 0` 自动经 `ListSeqs` 选取云端最新快照，校验 CA 签名、解包 `PassSlot` 并经 `os.OpenRoot` 原子写入 `0600` 文件（非空目录默认拒绝覆盖，须显式 `--force`，写入异常自动回滚）。
3. **桌面与移动端响应式界面重设计（`uikit.css` / `uikit.js` / `pages.html`）**：
   - 将 `/settings?tab=backup` 扩展为 URL 参数可控（`data-tab-param="subtab"`）的四标签结构：「存储目标」「浏览器备份」「中心灾备」「浏览器恢复」——「存储目标」按所选目标类型（`none` / `s3` / `local`）动态展示对应输入项；「浏览器备份」统一配置中心本地金库保留份数（`1..30`，目录固定 `<--dir>/capsules` 只读展示）与外部存储开关及保留份数；「中心灾备」提供状态 Hero 卡、4 格紧凑元数据网格、定时策略表单、立即执行/下载操作栏与按当前存储配置自动生成的 `bp-center restore` 命令卡；「浏览器恢复」聚合中心本地金库、外部存储（按需扫描 + 流式拉取）与本地文件上传三来源恢复；
   - 重构 `/settings?tab=system` 与 `/nodes` 升级弹窗为统一的 Hero 状态卡 + 2×2 元数据网格 + 卡片式集群节点版本清单（`.fleet-ver-list`）+ 可横向滚动不撑破布局的命令卡（`.sys-cmd-card`）；
   - 在 `uikit.css` 的 `@media (max-width: 760px)` 中新增横向惯性滑动胶囊标签栏（`uikit.js` 自动滚动当前选中项入视口）、移动端底部抽屉弹窗（`dialog` 贴底圆角滑出）及 `/nodes` 手机端卡片布局（`.nodes-mobile-cards`），基础规则严格置于媒体查询之前以保证层叠优先级正确。
4. **浏览器胶囊双副本保留与三来源安全恢复**：中心将外部备份开关、外部保留份数（`0..30`）与中心本地金库保留份数（`1..30`）保存至 `browser_capsule_backup_json`（默认启用、双边各留 5 份）；保存时立即按上限裁剪中心已有金库目录（同时保护活跃实例当前引用的胶囊）。节点上传外部存储与中心 `mirrorCapsule` 兜底上传均受开关控制并在上传后执行 `Prune`，关闭开关不影响节点向中心本地金库的强制同步。`backupsink` 新增 `ScopeLister` 支持按需枚举外部存储中的 `br-*` 备份；节点 `writeCapsuleFile` 封存 `capsule.Manifest` 时将 `cache_mode`、`lease_policy`、`tags` 与 `os_persona` 写入顶层字段（激活时优先读取顶层字段并兼容回退 `manifest.policy`），避免跨节点搬家或恢复导致 `ephemeral_cache` 降级为 `local_cached`、`strict_lease` 丢失或标签清空。`ImportCapsuleToNode` 在写入中心 DB 与胶囊库前用已解封的 DEK 读取 manifest 并校验目标引擎，再按目标节点能力适配显示驱动，并将 `lease_policy` 同步落库（已有期望配置一并更新 `cache_mode`、`lease_policy`、`display_driver` 与非空 `engine`）；同时综合胶囊序号、活跃目录序号、中心金库最大序号与外部存储 `ListSeqs` 最大序号计算 `resume_seq`，保证删除实例后再恢复旧序号胶囊仍单调递增、不覆写历史胶囊。节点 `centerActivateCapsule` 拒绝覆盖运行中实例、跨节点恢复自动递增 `OwnerEpoch`；`ephemeral_cache` 在清理解封的 profile 前用目标节点自己的密钥与签名重封有效序号的本地胶囊，`local_cached` 保留原始 profile 与下载胶囊记录。`seal-for-move` 对序号大于零的实例先校验本地胶囊并计算摘要再围栏源节点，序号为零的新建实例直接围栏并迁移配置；`ActivateFailoverTarget` 在修改归属与纪元前同样执行目标节点引擎预检。Failover 复活与 `getCapsule` 在本地缺胶囊时通过 `ensureCenterCapsule` 自动从外部存储拉取兜底；中心本地 `deleted_browser_names_json` 仅记录本机已删除实例名称（云端自动热备时剔除，保持云端零明文）。

## Wire & Crypto Contract

- **文件魔数与帧结构**：`Magic("BPCNTR01", 8B) || HeaderLen(uint32 BE, <= 64 KiB) || CanonicalHeaderJSON || AES-256-GCM(zstd(tar(4 files)))`；
- **固定白名单成员**：`center.db`、`ca.json`、`secret.key`、`vault_key.json`（解压严格拒绝缺失、重复、软硬链接与路径穿越，单档解压上限 512 MiB）；
- **单调序列保护**：每次云端上传前先通过 `ListSeqs(ctx, "_center")` 与本地 `LastSeq` 取最大值再 `+1`，确保新机恢复后继续备份不会覆写或倒退已有云端序号。
- **节点胶囊保留契约**：`backup_config_json.keep_count` 表示每个浏览器远端保留的最近份数，范围 `0..30`；大于零时节点每次上传成功后裁剪，中心与节点使用各自的存储配置状态。
- **胶囊 Manifest 策略保真契约**：`capsule.Manifest` 顶层携带可选字段 `cache_mode`、`lease_policy`、`tags` 与 `os_persona`，与纯业务策略 JSON（`policy`）解耦；目标节点与中心导入路径均优先读取顶层字段，缺省时兼容回退至旧版 `policy` 内嵌字段。

## Alternatives considered

- **要求管理员在中心配置独立灾备加密口令并落盘到 `center.db`（用 `secret.key` 加密）**：最强理由是灾备口令可独立于胶囊主口令且配置流更直接；但一旦中心磁盘损毁，`secret.key` 也随之丢失，若管理员不额外记住独立口令仍无法恢复，且新增了一套口令心智负担。直接复用中心已有的 `vaultKey` 公钥 + `Argon2id` 恢复主口令 `PassSlot`，全平台只需牢记唯一一份恢复主口令，同时定时热备零明文常驻。
- **通过 `rclone` / `cron` 外部脚本或 Litestream 复制 `center.db`**：最强理由是利用成熟外部工具且可实现更细粒度的 WAL 持续复制；但外部脚本只能同步单文件 `center.db` 而漏掉 `ca.json`、`secret.key`、`vault_key.json` 导致节点证书与加密库失效，且大幅增加 Docker `distroless:nonroot` 与非 Root 单目录部署的运维复杂度。内置单文件全量加密归档将中心身份与数据原子打包，保持单二进制零外部依赖。
- **直接复用 `.bpbundle v1` 浏览器胶囊格式来存中心状态**：最强理由是无需新增 `BPCNTR01` 魔数与解析代码；但 `.bpbundle` 强绑定 `browser_id` / `owner_epoch` / `manifest.json` 语义，若混用会导致管理员误将中心包当浏览器胶囊导入或反之。使用独立魔数 `BPCNTR01` 并在内部复用 `capsule.WrapDEK` / `capsule.UnwrapVaultKey` / `capsule.ValidatePassphraseSlot`，既做到物理防混用又零密码学重复代码。
- **在手机端继续保留表格并仅加 `overflow-x: auto` 横向滚动**：最强理由是 CSS 改动量最小、无需调整 DOM 语义；但窄屏下管理节点版本、状态徽章与操作按钮仍需来回左右拖拽，体验割裂。通过 `.nodes-mobile-cards` 与卡片式 `.fleet-ver-list` 在桌面端保持紧凑信息密度、在手机端自然折排为卡片与底部抽屉。
- **将节点胶囊开关并入中心存储目标配置**：最强理由是减少一项独立设置并沿用现有配置同步入口；但这会让停止节点上传同时影响中心灾备，无法表达两种备份目标的独立生命周期，因此使用单独配置并在节点同步时合并为一份生效配置。
- **在 Web 界面开放修改中心本地金库目录（`<--dir>/capsules`）**：最强理由是允许管理员在界面里把胶囊临时改写到其他数据盘；但这直接破坏 `--dir` 单目录契约，在 `systemd`（`ProtectSystem=strict` + `ReadWritePaths=<--dir>`）下会立刻触发权限失败，在 Docker 部署下若改到未挂载路径会导致容器重建丢数据。因此中心本地金库路径固定为 `<--dir>/capsules` 只读展示，通过可配置的保留份数上限（`1..30`）与独立的外部存储目标解决空间管理需求。

## Consequences

- **收益**：管理中心获得与边缘浏览器同级的零信任异地灾备闭环，支持整机毁盘后单行命令秒级重建中心且全部存量节点免重注册自动重连；版本更新与备份管理界面在桌面与手机窄屏下均具备清晰层次与一致触控体验；节点上传可独立关闭并按浏览器滚动裁剪远端胶囊。
- **代价与边界**：开启定时灾备或手动导出 `.bpcenter` 前必须先在「密码与主口令」显式配置恢复主口令；中心加密归档采用整包快照（RPO 取决于配置的 `1 / 6 / 12 / 24` 小时间隔，若关键变更后需零丢失可点击「立即加密热备到云端」）。
- **实测验证**：全量 `./scripts/ci-check.sh`（24 个 Go 包单测、三端 `go vet`、8 端交叉构建、零 `else`/零 `any`、JS 语法检查）全部通过；并在独立临时目录完成真实多进程 E2E 实测——启动 `bp-center` + 注册 `bp-node` → 配置本地回环 S3 → 连续 4 次备份验证 `keep=3` 裁剪与跨域 `403` 防护及 `.bpcenter` 离线下载 → 彻底停机并删除原中心目录（保持 `bp-node` 持续运行）→ 验证错误口令拒解、非空目录无 `--force` 拒覆与正确口令自动选取最新 `seq 4` 一键恢复至新目录（4 文件均 `0600`）→ 启动新中心（无 `--admin-password`/`--passphrase`）后使用原密码登录成功、存量 `bp-node` 自动恢复 mTLS 在线、继续备份单调递增至 `seq 5`。
- **节点保留验证**：`go test -C v3 ./internal/backupsink ./internal/noderuntime ./internal/nodeweb ./internal/center -count=1` 覆盖节点真实本地 sink 上传后保留 `[2, 3]`、中心经真实 mTLS 隧道同步禁用与启用配置及 S3 secret、设置默认值/范围校验和 HTTP 保存路由。
