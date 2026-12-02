# Agent Note: 引擎上游版本关系与节点检查联动

Status: implemented

## Problem

节点能力快照只记录已安装引擎版本，管理员无法判断上游版本是否可升级。直接按字符串差异提示会把自定义构建误报为更新，也无法区分本机已领先上游的情况。节点列表读取还必须保持无网络 I/O。

## Decision

`engines.CompareVersion` 将规范化后的核心版本与标准预发布段比较，并将无法识别的版本或自定义预发布后缀标为 `custom`，避免把用户分支误判为可升级版本。关系值区分 `up_to_date`、`ahead`、`update_patch`、`update_major` 与 `custom`，只有两种 `update_*` 关系表示可升级。

`UpstreamChecker.Cached` 只读取未过期平台缓存并返回副本。节点摘要使用该方法填充引擎上游版本字段，不触发网络请求。节点引擎检查接口在保留原有发布数据字段的同时返回已安装引擎的关系映射。`/nodes` 表单沿用平台版本检查入口，按节点平台去重刷新引擎上游缓存，并在 Flash 汇总有可升级引擎的节点数及去重后的引擎版本。

## Alternatives considered

无。关系语义、缓存读取边界与 `/nodes` 联动入口均按已确认契约实现，没有额外方案取舍。

## Consequences

- 节点列表只在已有有效缓存时展示上游更新，已领先版本与自定义版本不会标为可升级。
- 进入节点引擎页面可复用平台缓存，手动检查响应同时提供逐引擎关系供前端展示。
- `/nodes` 的版本检查会为每个唯一平台执行一次引擎上游检查，等待时间随节点平台种类增加。缓存只在全部引擎检查成功时更新，失败状态会进入 Flash。
- 隔离验证命令 `CGO_ENABLED=0 go test -count=1 ./internal/engines ./internal/center` 已通过，覆盖真实上游 HTTP 测试服务器与中心路由。
