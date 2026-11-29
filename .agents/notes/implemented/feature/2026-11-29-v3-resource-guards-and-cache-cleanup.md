# Agent Note: v3 节点资源保护与浏览器缓存停机清理

Status: implemented

## Problem

节点缺少启动前磁盘和可用内存底线，持久化浏览器的引擎缓存也会随运行增长。手动清理面向管理员，不能作为每次停机时的默认动作，因为它会清除更多站点存储。

## Decision

`BrowserDefaults` 为配置加入档案磁盘预警和节点最小可用磁盘、内存阈值。旧 JSON 缺字段时解析器填入默认值，显式保存的 0 保持为 0 并关闭对应行为。节点在创建运行目录、实例锁和恢复胶囊前检查宿主资源，统计未知时跳过该项。

持久化浏览器退出时，节点读取浏览器策略与全局默认值并计算有效缓存上限。上限为 0 时跳过自动清理。Chromix 和 Camoufox 都先清理指定的易再生缓存，再按缓存总量和突发上限处理 Code Cache / startupCache 与 Cache / cache2。每个删除目标先用 `Lstat` 排除符号链接。Cookies、IndexedDB、Local Storage、Service Worker、Extensions、Preferences 与 `cookies.sqlite*` 保持不变。现有管理员手动全清入口保持原有范围。

中心端摘要行结合单浏览器 `DiskWarnMode`/`DiskWarnMiB` 覆写与全局默认值计算生效预警阈值和停机兜底线，并在浏览器列表、详情页与三分区策略表单中区分展示；胶囊封存自动跳过 `Downloads/`，详情页提供独立「清空 Downloads」操作。

## Alternatives considered

曾考虑停机时直接复用管理员的全清逻辑、自动停机删除 `Downloads/`，或将 v2.9.0 整套自动/手动容量推导与每 Worker 内存预算账本迁入 v3.0。自动全清会误删 Service Worker 缓存，停机盲删 `Downloads/` 会丢失刚下载未取走的文件，而整套容量推导会引入过高维护成本，因此采用分级引擎缓存回收、胶囊跳过 `Downloads/` 加人工清空入口、单实例覆写 Home 预警与极简宿主机余量启动底线保护。

## Consequences

启动保护在运行资源创建前拒绝低于配置底线的新实例。停机清理优先去除可再生目录，热缓存未超过突发上限时保留，超出时才删除。阈值为 0 可关闭对应保护或清理。中心端列表、详情页与策略表单已完整展示预警徽章与配置入口。

真实临时目录、SQLite 与模板渲染测试覆盖策略边界、缓存分级、Manager 启停与页面渲染。验证命令为 `./scripts/ci-check.sh --quick`。
