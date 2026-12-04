# Agent Note: 直连看屏会话滑动续期、按实例 Cookie 隔离与失效无缝重签

Status: implemented

## Problem

在 [无头执行节点收敛与直连域名免重启热同步](../simplification/2026-11-30-headless-node-direct-origin-sync.md) 落地后，真实生产直连看屏（如 Selkies 节点 `https://<direct-origin>/view/<browser_id>/`）暴露出三个耦合缺陷：

1. **30 分钟绝对过期无滑动续期**：`v3/internal/displayauth` 默认 `CookieTTL` 为 30 分钟且仅在 `/view/center-handoff` 签发一次，不随活跃访问续期；用户离开画面超过 30 分钟（或节点升级重启清空内存 `sessions` 表）后刷新页面，直接收到裸 `401 viewer session required` 报错，必须手动切回中心控制台重新打开。
2. **同节点多开浏览器 Cookie 互相覆盖**：`bp_viewer` Cookie 原本写入 `Path: "/"`，但每个会话强绑定单个 `browser_id`；在同一节点直连域名下同时打开两个浏览器时，后打开实例的 `bp_viewer` 会直接覆写前一个实例的 Cookie，导致前者刷新或重连直接报 `401 viewer session rejected`。
3. **直连凭据悬浮窗时长失配**：`IssueDirectViewTicket` 内嵌的 `bpcred1.*` 凭据令牌与节点 `directCredMeta` 均硬编码 30 分钟，延长直连会话后若不对齐会导致凭据悬浮窗提前失效；同时部分节点注册时的 `enrollment.CenterURL` 可能指向内网或回环地址，节点侧缺少可靠的中心公网来源 `center_origin` 用于安全回跳。

## Decision

建立三段式直连会话生命周期与失效恢复契约，兼顾长时看屏体验、单域名多实例并发隔离与原有安全边界：

1. **`v3/internal/displayauth` 12 小时滑动续期与按实例路径隔离**：
   - 默认 `CookieTTL` 提升至 `12 * time.Hour`；`bp_viewer` Cookie 的 `Path` 精确限定为 `/view/<url.PathEscape(browserID)>/`，同时写入一致的 `MaxAge` 与 `Expires`（向上取整至至少 1 秒，避免亚秒测试 TTL 在 HTTP 1 秒粒度 `Expires` 下被 `cookiejar` 提前丢弃）。
   - `authenticate` 扫描请求中全部同名 `bp_viewer` Cookie，按 `browser_id` 精确匹配有效会话，既避免与历史 `Path=/` 旧 Cookie 冲突，也保证多实例并行打开互不干扰。
   - 活跃访问触发节流滑动续期（默认间隔 `min(5m, CookieTTL/4)`）：`ProxyHandler` 在 `s.track` 成功后于 HTTP 响应与 WebSocket `101` 握手头下发更新后的 `Set-Cookie`，`TouchSession` 为节点 `_bp/*` 悬浮窗接口同步续期；跨源非法 WebSocket 与跨源 `_bp/*` POST 必须先判源再决定续期，禁止被第三方跨源请求续命；`RevokeBrowser` / `RevokeSession` 仍实时销毁会话与活跃连接。
2. **中心公网来源同步与节点失效回跳（协同 [v3 节点心跳周期与增量快照同步](../architecture/2026-11-29-v3-heartbeat-sync.md)）**：
   - 中心心跳响应新增可选字段 `center_origin`（`s.cfg.PanelOrigin`），节点收到心跳或验签通过 `/view/center-handoff` 票据后将合法 `http(s)` 来源持久化至 `node.db:kv_settings`（`center_origin` 键），读取时优先使用 `center_origin`、缺失时回退至 `enrollment.CenterURL`。
   - 节点 `handleViewer` 对无有效会话的顶层 HTML 导航请求（`GET`、`subpath` 为空或 `index.html`、非 WebSocket 且 `Accept` 包含 `text/html`）返回 `Cache-Control: no-store` 与 `303 See Other` 跳转至 `<center_origin>/view/<browser_id>/?direct=1`；API、静态子资源、`_bp/*`、WebSocket 与非 `GET` 请求一律保持 `401`。
3. **中心 `GET /view/<id>/?direct=1` 无感重签与安全护栏**：
   - `bp-center` 将直连票据内嵌 `IssueCredToken` 及节点 `directCredMeta` 同步对齐至 12 小时，并将直连 handoff 表单的 `ticket` 统一改为 POST 隐藏域提交（不暴露在查询串或日志中）。
   - 中心 `handleCenterView` 处理已通过管理员会话校验的 `GET /view/<id>/?direct=1`：实例运行中且节点仍配置 `direct_origin` 时，直接签发 45s 一次性票据并渲染自动提交的 `RenderHandoff` 页面无缝回到直连看屏（若节点已清空 `direct_origin` 则自然回落至中心转发看屏）；实例已停止时仅 `303` 跳转至 `/browsers/<id>`，**严禁在 `GET` 请求上自动启动浏览器**。
   - **中心登录 `next` 回跳补齐**：`handleCenterView` 与 `handleAdminSessionRoute` 对未登录的顶层看屏页导航（`/view/<id>/`、`/view/<id>/?direct=1`、`/sessions/<sid>/view/`，不含子资源/API/WS）统一跳转 `/login?next=<encoded>`；`GET /login` 与失败重试的 `renderLogin` 经 `safeNextPath` 校验（拦截外域、`//`、换行及 `/login`/`/logout` 回环）后将合法 `next` 透传进隐藏表单域，使中心管理员会话过期重新登录后自动回到原看屏页面（同时修复 OAuth 授权跳转丢失 `next` 的缺口）。

## Alternatives considered

- **在 `node.db` 持久化 `bp_viewer` 会话表以跨节点重启保留 Cookie**：最强理由是节点升级重启后无需经历一次重定向即可继续访问；但持久化看屏会话会把内存态短期凭证落盘并引入重启后已停机/已搬家实例的残留清理复杂度，且仍无法解决用户离开超过 TTL 后的刷新报错。采用 12h 滑动续期 + 失效自动经中心无感重签，既覆盖长时间离开与节点重启两种场景，又保持节点侧零看屏会话落盘且天然复核中心管理员登录态与实例当前归属节点。
- **通过不同 Cookie 名称（如 `bp_viewer_<browser_id>`）实现同节点多实例隔离**：最强理由是所有路径下都能靠名字区分不同实例；但会导致浏览器在每次访问任一子路径时把该节点打开过的全部实例 Cookie 一并发送在请求头中，既膨胀请求头又增加跨实例凭据暴露面。使用标准 RFC 6265 `Path=/view/<browser_id>/` 隔离由浏览器按路径自动收敛，仅向对应实例发送唯一 Cookie。
- **在 `GET /view/<id>/?direct=1` 发现实例已停止时自动启动浏览器**：最强理由是用户刷新旧标签页可直接拉起关机实例；但违反 HTTP `GET` 幂等与无副作用语义，浏览器预加载、历史记录回退或跨站链接跳转都会误触发启动远端容器。改为已停止实例统一跳转 `/browsers/<id>` 详情页由管理员显式点击启动。

## Consequences

- **收益**：用户正常使用直连浏览器期间 Cookie 持续滑动保活，离开半天内刷新零中断；即使超过 12 小时未操作或节点刚完成升级重启，刷新顶层页面也能在中心登录态有效时自动无感重签回到画面；同节点并发打开多个直连实例彻底消除 Cookie 互相覆盖；`ticket` 移出查询串降低日志泄露风险。
- **代价与边界**：`bpcred1.*` 凭据令牌仍采用初始签发 12 小时固定上限（不随看屏无限滑动延长），连续滑动超过 12 小时后若需使用直连凭据悬浮窗需重新经历一次重签或从中心打开；旧 `v3.1.1` 节点升级后首次心跳完成前若 `enrollment.CenterURL` 为内网地址，将在首次心跳或首次 handoff 写入 `center_origin` 后生效。
- **验证**：已通过 `displayauth`、`nodeweb` 与 `center` 新增的 `-race` 真实单测与端到端实测（覆盖 12h 默认值、RFC 6265 `cookiejar` 双实例并发隔离、历史多 Cookie 顺序兼容、跨源 WS 不续期、滑动续期与吊销、非 HTML/API/WS 保持 `401`、心跳同步 `center_origin`、失效回跳中心无感重签、清空 `direct_origin` 回落中心代理及停机实例 `GET` 不自启），并通过全量 `./scripts/ci-check.sh` 与 `npm run verify-notes`。
