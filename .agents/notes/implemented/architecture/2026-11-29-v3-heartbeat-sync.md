# Agent Note: v3 节点心跳周期与增量快照同步

Status: implemented

## Problem

节点心跳周期和离线窗口固定，无法按节点调整。每次心跳重复发送浏览器快照也会增加 mTLS 流量，且本地状态变化只能等周期心跳上报。

## Decision

`BrowserDefaults` 保存全局心跳周期，默认 60 秒，范围为 10 到 300 秒。节点直接设置中的 0 表示跟随全局，非零值表示节点覆写。中心向节点推送该节点生效的周期，心跳响应也返回生效周期（同时心跳响应携带节点生效的 `direct_origin` 以保障离线节点重连收敛，见 [无头执行节点收敛与直连域名免重启热同步](../simplification/2026-11-30-headless-node-direct-origin-sync.md)）。中心对未显式提供租约的运行实例使用 `max(180, interval × 3)` 秒。

节点以 mTLS 地址和证书序列号为缓存键复用一个 HTTP 客户端，在地址变化、证书轮换或节点关闭时释放旧连接。节点按浏览器快照 SHA-256 记录已成功上报的版本，仅在快照变化时发送快照内容。中心发现快照缺失时通过 `NeedSnapshots` 请求补发。节点从持久化浏览器默认项读取心跳周期，并允许中心策略或心跳响应即时更新定时器。节点本地浏览器和引擎状态变化通过非阻塞通知触发 200 毫秒防抖同步。

中心 API 与心跳待下发流程可能并发创建同一浏览器。节点将分发创建中的存在性检查、创建和配置写入串行化，避免重复创建冲突。

未注册启动的 `bp-node serve` 不再在启动检查缺失 `enrollment_json` 后直接放弃同步，而是拉起单个受 `stopSync` / `syncWG` 管控的 2 秒轮询协程；一旦外部 `bp-node enroll` 写入有效注册元数据，节点立即调用 `applyEnrollmentVaultKey` 同步中心金库公钥，随即启动 mTLS 反向隧道池并进入 `centerSyncLoop()`，实现注册后免重启自动入网。

## Alternatives considered

曾考虑仅移除中心操作后的即时同步通知以避开并发创建；这无法阻止中心 API 与心跳待下发同时创建同一浏览器，因此节点保留分发创建临界区互斥。

## Consequences

心跳可按全局策略或节点覆写周期运行，重复快照不再占用每次心跳的流量，状态变化可提前同步。节点为每个实例保存一个快照哈希，进程重启后首次心跳会重新发送快照。mTLS 空闲连接在周期上限内保持复用。

验证通过 `GOPATH=/tmp/bp-go-work GOMODCACHE=/tmp/bp-go-work/pkg/mod GOCACHE=/tmp/bp-go-cache go test -C v3 ./internal/noderuntime ./internal/nodeweb ./internal/center ./internal/sqlstore`。
