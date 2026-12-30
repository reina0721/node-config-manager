# backend/AGENTS.md — nodectl Rust 微内核四象限工作区指南

本文件说明 `backend/` Rust 22-Crate Cargo Workspace 的单向分层边界、微内核生命周期纪律、自治域契约与验证入口。通用推演与系统工程心法按需激活 [`master-rust-systems`](../.agents/skills/master-rust-systems/SKILL.md)、[`master-networking-proxy-ops`](../.agents/skills/master-networking-proxy-ops/SKILL.md)、[`master-systems-hashimoto-fitzpatrick`](../.agents/skills/master-systems-hashimoto-fitzpatrick/SKILL.md) 与 [`master-data-kleppmann-ousterhout`](../.agents/skills/master-data-kleppmann-ousterhout/SKILL.md)。

## 一、编译期强 DAG 与四象限边界

- **严格单向无环依赖**：`crates/kernel/nodectl-kernel` ← `crates/kernel/nodectl-contracts` ← `crates/system/*` ← `crates/platform/{nodectl-render,nodectl-tx,nodectl-http}` ← `crates/domains/*` & `crates/integrations/*` ← `crates/presets/*` ← `crates/app/nodectl-assemble` ← `crates/app/nodectl`。同层 `platform/*` 间零耦合（`nodectl-http` 与 `nodectl-tx` 互不依赖）。
- **纯内核、类型状态主机与 RAII 事务**：`nodectl-kernel`（`KernelHost<Bound -> Ready -> Stopped>`、Kahn `topo_sort`、RAII `RollbackStack`、`ErrorCode::ALL`）与 `nodectl-contracts` 禁止调用 `std::process::Command`、`axum` 或宿主机网络/systemd 操作；`nodectl-tx` 为纯无 HTTP 事务引擎。
- **自治业务域零横向互导与编译期鉴权证明**：`crates/domains/*` 彼此在 `Cargo.toml` 零直接依赖（含 `dev-dependencies`），各域独立拥有其 HTTP Handler（通过 `nodectl-http` 的 `AuthedRead`/`AuthedWrite`/`StepUpWrite`/`PeerAuthed` 提取器在函数签名证明权限）、私有 `dto.rs`、`#[utoipa::path]` 注解与独占状态文件路径；跨叶协作经 `nodectl-contracts` 窄 Trait 由 `nodectl-assemble` 显式装配；可选业务域由 Cargo Feature 门控，经 `xtask cold-check` 四画像物理拔除验证。
- **通用引擎与 DMIT 默认预设物理隔离**：`kernel`、`contracts`、`system`、`platform` 与 `domains` 禁止硬编码 `"dmit"` 场景特判；DMIT 最佳实践蓝图与默认安全策略独立收口在 `crates/presets/nodectl-preset-dmit/`（既有 `/etc/dmit-node` 路径与 v1 schema 兼容仅存在于 `nodectl-contracts::compat::v1`）。
- **单一版本锁与纯净错误码**：`versions.lock.toml` 仅由 `nodectl-kernel::versions_lock` 单点嵌入解析；业务错误统一返回 `DomainError` + 机器 `ErrorCode`，严禁在 Rust API 硬编码面向用户的中文文案或泄漏底层原始错误字符串。

## 二、验证命令（在 `backend/` 下执行）

| 命令 | 用途 |
|---|---|
| `make arch-check` | 执行 Cargo DAG、零跨叶/同层互导、纯内核、预设隔离及 `syn` AST 守卫 G1–G7 与 `xtask` 负对照单测 |
| `make schema-check` | 核验 `nodectl schema` 与 `backend/schemas/node.schema.json` 零漂移 |
| `make openapi-check` | 由 `OpenApiComposer` 合成并导出 `backend/.cache/final-openapi.json`，核验路由与 OpenAPI 3.1 零漂移 |
| `make surface-check` | 核验 `backend/docs/specs/surface-lock.json`（v2：HTTP 路由、OpenAPI 路径、Schema 属性与 `ErrorCode::ALL`） |
| `make cold-check` | 核验 `minimal`、`no-fleet`、`no-proxy-access`、`full` 四种 Cargo Feature 画像的物理拔除与零泄漏 |
| `make gate-auto` | 基于 `git diff` + `cargo metadata` 依赖闭包自动计算最小充分受影响验证集与上下游波及项 |
| `make doccheck` | 校验全仓 Markdown 链接、锚点、敏感标识脱敏、Skill Frontmatter 与命令存活 |
| `make verify` | 全套门禁：`fmt` + `clippy -D warnings` + `arch-check` + `schema/openapi/surface/doccheck` + 全量单测 + 四画像 `cold-check` |
