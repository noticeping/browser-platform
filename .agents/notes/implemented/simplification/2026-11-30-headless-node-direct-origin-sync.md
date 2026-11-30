# Agent Note: 无头执行节点收敛与直连域名免重启热同步

Status: implemented

## Problem

在 [v3.0 解耦架构](../architecture/2026-11-28-v3-decoupled-architecture.md) 落地后，`bp-center` 已持续演进为完整控制台（涵盖自定义地区/屏幕模板、加密代理池与离线 GeoIP、OAuth 2.0 PKCE + 全局 `/mcp`、FP5 指纹健康总览、Vaultwarden `cred-broker`、节点内核一键在线安装、多选批量运维、操作审计与 TOTP 2FA），而 `bp-node` 仍并行维护一套早期独立管理 Web 面板、管理员密码、外部 `/mcp`（`bpnode1.*`）以及 `node.db` 本地模板/代理/令牌表。

继续保留节点侧管理面板会带来三类长期代价：
1. 任何新增交互或配置字段都面临双写与持续漂移风险，而 `bp-center` 本身已是约 14 MiB 单静态二进制，单机场景下并没有跳过中心维护第二套面板的必要；
2. 节点额外暴露 `/login`、管理路由与外部 `/mcp` 增加了边缘节点攻击面与运维心智负担；
3. 既有节点直连看屏（`direct_origin`）依赖启动参数 `--origin` 固定注入，节点运行后若需开启或切换直连域名必须重启 `bp-node`，进而中断正在运行的浏览器会话。

## Decision

彻底收敛为「`bp-center` 唯一 Web 控制台与 `/mcp` 入口 + `bp-node` 纯无头执行 Agent」，并实现 `DirectOrigin` 经反向 `mTLS` 免重启热同步：

1. **彻底移除节点侧管理面与本地冗余池**：
   - 删除 `v3/internal/nodeweb/ui.go`、`v3/internal/nodeweb/templates/pages.html` 及 `v3/internal/mcpserver/token.go`；
   - `bp-node` 移除 `--admin-password` 参数、初始管理员密码、会话/CSRF/登录路由、全部管理页、`/view/handoff`、`/assets/*`、外部 `/mcp` 入口与 `panel_origin` 心跳上报；`ServeHTTP` 仅处理 `/view/center-handoff` 与 `/view/<browser_id>/*`（含 `_bp/` 悬浮窗接口），其余路径一律返回 `404`；
   - `node.db` 移除 `local_templates`、`local_proxies`、`local_tokens` 三张本地表（保留中心端共用的 `sqlstore.LocalToken` 类型及 `node.db` 的 `automation_leases`、`cred_tickets` 等运行时表）；节点内部 `/_center/mcp` 仅校验每条反向隧道生成的随机 `tunnelToken`；
   - 单机部署（Docker DooD / AIO、宿主机原生 Root、宿主机原生非 Root）均统一按「同机运行 `bp-center` + `bp-node` 并通过回环地址接入」交付，不引入合并二进制或自动注册魔法。
2. **默认回环监听 + 可选零监听 + 单节点单端口复用**：
   - 每个运行中浏览器仅监听私有 Unix Socket（`<dir>/runtime/<id>/display/view.sock`），由单个 `bp-node` HTTP 端口按路径 `/view/<browser_id>/*` 多路复用给该节点全部实例，因此每台节点开启直连看屏只需 **1 个端口 + 1 个域名**；
   - `bp-node serve` 默认绑定本机回环 `--listen 127.0.0.1:17980`（默认无公网暴露面，且预留本地直连入口），同时支持显式传入 `--listen ""` 完全关闭入站 HTTP 监听（纯出站反向 `mTLS` 通道）；中心 `/nodes/enroll` 向导提供「默认中心转发（回环 17980）/ 纯零监听（`--listen ""`）/ 预配直连（`--origin`）」三档切换。
3. **`DirectOrigin` 免重启实时推送 + 心跳收敛（协同 [v3 节点心跳周期与增量快照同步](../architecture/2026-11-29-v3-heartbeat-sync.md)）**：
   - `v3/internal/displayauth` 增加并发安全的 `AllowedOrigin()` 与 `SetAllowedOrigin(origin)`，按新 Origin 实时更新允许源与 `Cookie.Secure`（`https://` 自动置 `Secure=true`）；
   - `bp-center` 在 `SaveNodeSettings` 保存或清空节点 `direct_origin` 时，若节点反向 `mTLS` 隧道在线，立即推送 `POST /_center/direct-origin`；同时每次心跳响应持续携带 `direct_origin` 字段，确保离线节点重连自动补齐或清空回退；
   - `bp-node` 收到推送或心跳收敛后原子更新内存 `displayauth.AllowedOrigin` 并持久化至 `node.db:kv_settings`（`direct_origin` 键），清空时恢复为启动默认回环 Origin，启动重启时自动回放已持久化的 `direct_origin`，全程**无需重启 `bp-node` 也不中断运行中浏览器**。

## Alternatives considered

- **通过共享 HTML 模板与双面板抽象持续把中心功能同步到节点面板**：最强理由是单机无中心用户仍可只起一个 `bp-node` 容器获得完整界面；但模板复用只能共享静态表单与样式，无法消除两套数据库 Schema（代理池、自定义模板、OAuth 令牌、操作审计、金库/迁移状态）和两套后端 Handler 的长期双写成本，且 `bp-center` 单二进制不足 14 MiB，单机直接同机运行中心与节点维护成本显著更低。
- **推出合并二进制或合并单镜像（内置 `bp-center` + `bp-node` 自动注册）专供单机场景**：最强理由是单机首次体验只需运行一个进程或容器；但会在既有「Docker / 原生 Root / 原生非 Root × `xvnc` / `selkies`」矩阵之外额外分叉出单机专属打包、启动编排与数据目录迁移路径，破坏拓扑正交性，因此坚持全场景统一分离部署。
- **默认 `--listen ""`（默认零 HTTP 监听，启用直连看屏时再改参数重启 `bp-node`）**：最强理由是默认状态下进程不绑定任何 TCP 端口；但代价是节点一旦进入生产并运行多个浏览器，事后启用直连看屏必须修改启动参数并重启 `bp-node` 导致运行中浏览器全部中断。选择默认仅监听 `127.0.0.1:17980`（回环无公网暴露）叠加 `DirectOrigin` 经 `mTLS` 热同步，同时显式保留 `--listen ""` 给强合规纯转发节点，兼顾了默认安全、免重启热切与零端口可选性。
- **为每个浏览器实例分配独立 TCP 监听端口或独立子域名**：最强理由是可绕开节点级路径前缀转发直接反代单实例；但会导致端口池管理复杂、动态加减反代规则困难且无法使用单一证书域名，而现有 Unix Socket + `/view/<browser_id>/*` 路径复用与实例级 `bp_viewer` 会话校验已天然支持单端口单域名安全隔离。

## Consequences

- **代码精简与安全收敛**：`v3/internal/nodeweb/server.go` 由约 2451 行缩减至 1174 行，移除节点侧模板渲染、`argon2` 口令登录、外部 `/mcp` 与三张本地冗余表；`bp-node` 全部非看屏 HTTP 路径固定返回 `404`，`--listen ""` 实测绑定零监听 TCP 套接字。
- **实测验证**：全量 `./scripts/ci-check.sh`（三端 `go vet`、20 个 Go 包单测、零 `else`/零 `any` 检查、8 端交叉编译、JS 与文档笔记门禁）全部通过；并在隔离临时目录实测编译后的 `bp-center` + 双 `bp-node` 真实多进程联调，验证了无头路由 404、`node.db` 去表、热注册入网、运行中浏览器免重启热切 `https://` 直连（实时签发 `Secure` Cookie 与切换 `_bp/collab` `Origin` 校验）及清空回退、以及 `--listen ""` 节点零监听端口入网。
- **运维边界与代价**：不再支持无 `bp-center` 的纯单机 `bp-node` Web 登录或本地 `/mcp` 调用；离线 `.bpbundle` 灾备恢复与单机体验均需部署 `bp-center` 控制台；Docker 模式下若先前移除 `ports:` 并采用 `--listen ""`，后续改开直连仍需恢复本机回环映射 `127.0.0.1:17980:17980`。
