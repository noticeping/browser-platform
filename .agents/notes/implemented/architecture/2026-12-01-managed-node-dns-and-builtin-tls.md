# Agent Note: 受管节点直连权威 DNS 与可选内置 DNS-01 自动 HTTPS

Status: implemented

## Problem

在 [无头执行节点收敛与直连域名免重启热同步](../simplification/2026-11-30-headless-node-direct-origin-sync.md) 之后，单台 `bp-node` 开启直连看屏已收敛为单端口单域名，但每次新接入执行节点仍需手工配置外部 DNS 记录或依赖第三方通配符域名（如 `v2.9.0` 曾使用的 `sslip.io`），且节点若已在宿主机运行 Caddy 占用 `80/443`，引入新的直连入口容易产生端口冲突或配置耦合。

同时，未来多项目可能统一收敛至独立中心 DNS 服务，因此在落地当前能力时必须守住清晰的模块边界，避免把权威 DNS 逻辑与 `bp-center` 或 `sqlstore` 揉死。

## Decision

采用「两处零耦合内部包 + 中心默认内嵌权威 DNS + 节点按需三模式并存」架构：

1. **纯 Go 权威 DNS 包（`v3/internal/nodedns`）与 `Provider` / `Publisher` 边界**：
   - 仅依赖 Go 标准库实现 RFC 1035 UDP/TCP 权威 DNS，支持 `A`、`AAAA`、`NS`、`SOA`、`TXT`、`CAA`（`NODATA + Authority SOA`）、EDNS0 OPT 回显与 DNS 0x20 大小写保留，严格非递归（`RA=0`，区外查询返回 `REFUSED`）；TCP 同时连接数上限为 128、每连接最多处理 32 个请求，UDP 瞬时写错误不会停止监听循环；
   - 通过 `Provider`（只读查区/节点/TXT）与 `Publisher`（`SyncZone`/`UpsertNode`/`DeleteNode`/`SetACMETXT`/`ClearACMETXT`）彻底隔离 `bp-center` 与具体 DNS 实现。当前由同进程 `MemoryStore` 实现两者并通过 `--dns-listen` 显式开启（默认关闭）；未来切换外部统一中心 DNS 时，只需向 `center.Config.DNSPublisher` 注入远端客户端即可零返工切换。
2. **仅解析已注册节点且拒绝私网/回环地址**：
   - 默认节点子域前缀为 `n-<nodeID前8位>`（支持管理员在节点配置里可选覆写全局唯一的合法 DNS label），不随节点显示名改动失效且避免在公开 CT 日志暴露机器/业务名；
   - 节点公网 IP 默认由中心 mTLS 心跳观测自动更新，并支持单节点显式覆写 `public_ipv4`/`public_ipv6`；`nodedns.IsPublicUnicast` 严格拦截回环、RFC1918、CGNAT、文档网段与 ULA 地址，避免同机回环节点把 `127.0.0.1` 发布到公网 DNS。
3. **节点三直连模式并存与单节点限权 mTLS DNS-01（`v3/internal/nodetls`）**：
   - 单节点可在 `manual`（手填域名或纯中心转发）、`managed_caddy`（受管 DNS + 现有 443 Caddy 反代 `127.0.0.1:17980`）、`managed_builtin`（受管 DNS + `bp-node --tls-listen` 高位端口内置自动 HTTPS，默认 `28443`）三者间独立选择；
   - `bp-center` 暴露 `POST /api/v3/nodes/<id>/acme-dns01`（双向 mTLS 鉴权 `verifyNode`），强制校验节点处于 `managed_builtin` 模式且目标 `fqdn` 精确等于该节点唯一绑定子域，跨节点或非合法 43 位 base64url DNS-01 摘要一律拒绝（403/400）；写入 TXT 带 5 分钟自动过期并在签发后清理；
   - `v3/internal/nodetls` 复用 `v3/go.mod` 既有 `golang.org/x/crypto/acme`（零新增依赖），私钥 `0600` 存于节点 `<dir>/acme/` 永不外泄，账户密钥按 ACME 目录哈希隔离，通过 `atomic.Pointer` 在 `GetCertificate` 热加载并在到期前 30 天自动续期（续期失败时保留仍有效的旧证书）。

## Wire & Storage Contracts

- `center.db:kv_settings` 新增 `node_dns_config_json`（随 `.bpcenter` 灾备一并备份恢复）；`node_direct_<nodeID>` JSON 以向后兼容方式追加 `direct_mode`、`dns_label`、`public_ipv4`、`public_ipv6`、`tls_port`。
- 中心向节点推送 `/_center/direct-origin` 与心跳响应 `heartbeatResponse` 同步携带可选 `managed_tls`（`host`、`directory_url`、`email`）；节点落盘至 `node.db:kv_settings` 的 `managed_tls_json` 并在心跳能力中回传 `tls_listen_addr` 与 `tls_cert_*` 状态。

## Alternatives considered

- **继续使用第三方 `sslip.io` / `nip.io`**：最强理由是零运维成本、自带 Public Suffix List 额度；但依赖第三方可用性、URL 直接暴露裸 IP，且节点换 IP 会导致域名变化重签证书，因此改由用户自有主域的单一委派子域（不影响主域留在 Cloudflare）自主掌控。
- **直接做成开放通配符 `ip-to-dns`（任何人查询任意 IP 均返回 A 记录）**：最强理由是免维护节点表、无需同步 IP；但用户自有域名不在 PSL 中，默认按主域受 Let's Encrypt 每周 50 张证书限额，开放解析易被外部扫描滥用刷爆配额，故收敛为仅解析已注册节点白名单。
- **立刻拆分为独立 `bp-dns` 进程**：最强理由是重启隔离、`CAP_NET_BIND_SERVICE` 权限面分离及天然支持多机 `ns1/ns2`；但现阶段打破 `bp-center + bp-node` 双进程极简运维并引入进程间状态/TXT 同步复杂度，因此先以独立包 `internal/nodedns` + `Publisher` 接口内嵌，保留未来零返工外置抽取通道。
- **由 `bp-center` 对接 Cloudflare DNS API 托管记录**：最强理由是免开放中心机 UDP/TCP 53 且具备 Cloudflare Anycast 高可用；但需向中心托付云厂商 DNS API Token 并强绑定单一云商。自建权威 DNS 在单子域 NS 委派下即可独立工作，后续若需接入 Cloudflare 也可直接实现同一 `nodedns.Publisher` 接口扩展。
- **将 Cloudflare API Token 下发至边缘节点做 DNS-01**：最强理由是节点无需经中心中转 TXT；但任意边缘节点失陷即危及整个域名的 DNS 控制权，因此强制走中心 mTLS 单节点限权 `acme-dns01` 接口。

## Consequences

- **收益**：彻底摆脱第三方 `sslip.io` 依赖；单节点自由兼容原有 Caddy 443 反代与免 Caddy 高位端口自动 HTTPS，零新增 Go 第三方依赖；与未来统一中心 DNS 保持清晰的 `Provider`/`Publisher` 解耦边界。
- **代价与运维约束**：启用中心内嵌权威 DNS 需中心机开放公网 `UDP/TCP 53`（`bp-center.service` 加 `AmbientCapabilities=CAP_NET_BIND_SERVICE` 或防火墙转发至高端口）并在上游 DNS 完成一次性 `A` + `NS` 委派；高位端口内置 HTTPS 在极少数仅放行 `80/443` 的受限网络中可能被拦，此时仍可通过「经中心转发打开」兜底。
- **验证**：`internal/nodedns`、`internal/nodetls`、`internal/nodeweb`、`internal/center`、`cmd/bp-center`、`cmd/bp-node` 全部通过 `-race` 实测（含真实回环 UDP/TCP + Go `net.Resolver`、真实本地 ACME v2 服务验证真实 UDP TXT 并完成真实 TLS 握手与 `/view/center-handoff` 闭环），`npm run verify-notes` 与 `./scripts/ci-check.sh --quick` 全绿，桌面 `1280px` 与手机 `390px` 真实无头 Chromium 截屏检视通过。
