# nodectl 生命周期与架构审查 P0 细则与反例

## P0-1 依赖方向与预设纯净度
- **反例**：`nodectl-dom-cn-warp` 直接在 `Cargo.toml` 中引入 `nodectl-dom-web-services` 以复用静态资产拷贝；或在 `nodectl-dom-admin` 中硬编码 `"dmit"` 路径/不可变白名单。
- **正道**：静态资产安全发布能力下沉至 `nodectl-sys-host::static_pub`；DMIT 默认路径与安全策略由 `nodectl-preset-dmit` 实现 `PresetProvider` 注入通用 `SafetyPolicy`。

## P0-2 停机排空与子进程回收
- **反例**：`Command::spawn()` 后未设进程组超时，超时仅 `kill()` 父进程导致孙进程继续占住 `80`/`19081` 端口；或在 Tokio async 函数内直接同步调用阻塞式 `Command::output()` / `fs2::lock_exclusive()`。
- **正道**：所有外部命令统一经 `nodectl-sys-host::exec`（独立进程组 + `env_clear` + 超时先 `SIGTERM` 后 `SIGKILL` 整组）；异步服务关闭严格按 `CancellationToken` 停准入 → `TaskTracker` 有界排空 → LIFO 释放资源。

## P0-3 事务回滚与单向门保护
- **反例**：`RollbackLedger` 某一步恢复报错后用 `?` 提前返回，跳过其余入口与服务的恢复；或修改 `node.toml` 字段时直接删掉旧 v1 反序列化兼容导致现役 VPS 升级报错。
- **正道**：回滚账本逐项执行全部剩余回滚动作并聚合错误，回滚不完整时写脏事务标记阻断后续写入；所有持久化结构演进均通过 `compat::v1` 黄金测试验证。

## P0-4 安全边界与错误纯净度
- **反例**：把 Cloudflare Token 拼进 `curl -H "Authorization: Bearer ..."` 参数（在 `/proc/<pid>/cmdline` 可见）；或在 Rust API 返回 `"端口冲突，请修改配置"` 替代结构化 `ErrorCode::PortConflict`。
- **正道**：敏感凭据经 stdin 或 `0600` 临时凭据文件传递；Rust 仅返回稳定 `ErrorCode` 与结构化字段参数，由 `console/` 词包完成多语种排障文案映射。
