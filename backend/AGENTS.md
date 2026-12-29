# backend/AGENTS.md — nodectl Rust 微内核四象限工作区指南

本文件说明 `backend/` Rust 多 Crate Cargo Workspace 的单向分层边界、纯内核纪律、预设解耦与验证入口。通用推演与系统工程心法按需激活 [`master-rust-systems`](../.agents/skills/master-rust-systems/SKILL.md)、[`master-networking-proxy-ops`](../.agents/skills/master-networking-proxy-ops/SKILL.md)、[`master-systems-hashimoto-fitzpatrick`](../.agents/skills/master-systems-hashimoto-fitzpatrick/SKILL.md) 与 [`master-data-kleppmann-ousterhout`](../.agents/skills/master-data-kleppmann-ousterhout/SKILL.md)。

## 一、编译期强 DAG 与四象限边界

- **严格单向无环依赖**：`crates/kernel/nodectl-kernel` ← `crates/kernel/nodectl-contracts` ← `crates/system/*` ← `crates/platform/*` ← `crates/domains/*` & `crates/integrations/*` ← `crates/presets/*` ← `crates/app/nodectl-assemble` ← `crates/app/nodectl`。
- **纯内核与纯契约零 OS 副作用**：`nodectl-kernel` 与 `nodectl-contracts` 禁止调用 `std::process::Command`、`axum` 或宿主机网络/systemd 操作，可在任意操作系统纯内存秒级跑测。
- **自治业务域零横向互导**：`crates/domains/*` 彼此在 `Cargo.toml` 零直接依赖（含 `dev-dependencies`），跨叶协作经 `nodectl-contracts` 窄 Trait 由 `nodectl-assemble` 显式装配；可选业务域由 Cargo Feature 门控，支持 `--no-default-features` 物理拔除编译验证。
- **通用引擎与 DMIT 默认预设物理隔离**：`kernel`、`contracts`、`system`、`platform` 与 `domains` 禁止硬编码 `"dmit"` 场景特判；DMIT 最佳实践蓝图与默认安全策略独立收口在 `crates/presets/nodectl-preset-dmit/`（既有 `/etc/dmit-node` 路径与 v1 schema 兼容仅存在于 `nodectl-contracts::compat::v1`）。
- **单一版本锁与纯净错误码**：`versions.lock.toml` 仅由 `nodectl-kernel::versions_lock` 单点嵌入解析；业务错误统一返回 `DomainError` + 机器 `ErrorCode`，严禁在 Rust API 硬编码面向用户的中文文案。

## 二、验证命令（在 `backend/` 下执行）

| 命令 | 用途 |
|---|---|
| `make arch-check` | 执行 Cargo Workspace DAG、零跨叶互导、纯内核、错误码纯净度与预设隔离架构守卫 |
| `make schema-check` | 核验 `nodectl schema` 与 `backend/schemas/node.schema.json` 零漂移 |
| `make openapi-check` | 导出 `backend/.cache/final-openapi.json` 并校验 `utoipa` 与路由 1:1 对齐 |
| `make surface-check` | 核验 `backend/docs/specs/surface-lock.json` 契约表面锁 |
| `make doccheck` | 校验全仓 Markdown 链接、锚点、敏感标识脱敏、Skill Frontmatter 与命令存活 |
| `make verify` | 全套门禁：`fmt` + `clippy -D warnings` + `arch-check` + `schema/openapi/surface/doccheck` + 全量单测 + `--no-default-features` 冷拔除检查 |
