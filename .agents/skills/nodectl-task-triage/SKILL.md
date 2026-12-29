---
name: nodectl-task-triage
description: Use before starting non-trivial feature work, multi-crate refactors, or parallel agent fan-out in node-config-manager to identify concurrency hotspots, classify write scopes, and choose clean seam ordering.
---

# nodectl 任务分诊、并发热点与写域协调工作流

动工前先核查改动波及的层级与并发写域，避免多会话或并行代理在共享契约与装配热点上互相覆盖。

## 1. 全仓并发修改热点清单

以下文件为多域汇聚热点，严禁多个并行任务无协调地同时修改：
- **Rust 底座与汇聚点**：`backend/Cargo.toml`、`backend/Cargo.lock`、`backend/versions.lock.toml`、`backend/crates/kernel/nodectl-kernel/`、`backend/crates/kernel/nodectl-contracts/`、`backend/crates/app/nodectl-assemble/`、`backend/schemas/node.schema.json`、`backend/docs/specs/surface-lock.json`
- **控制台汇聚点**：`console/nuxt.config.ts`、`console/package.json`、`console/sdk/generated/openapi.d.ts`、`console/platform/shell/registry.ts`
- **跨端发布入口**：`install.sh`、`deploy/scripts/`、`.github/workflows/`

## 2. 写域分级与推进策略

| 任务类型 | 特征 | 推进策略 |
|---|---|---|
| **单叶自治（Class-1）** | 仅改动单个 `backend/crates/domains/<leaf>/` 或单个 `console/domains/<leaf>/` 内部实现与测试 | 直接在当前工作区快速推进；单测秒级闭环，合流前跑 `make -C backend arch-check` / `pnpm --dir console run arch:check` |
| **契约/底座演进（Base-L3）** | 改动 `nodectl-kernel`、`nodectl-contracts`、SPI Trait、OpenAPI DTO、`node.schema.json` 或 `console/{ui,sdk,platform}` | 按 [nodectl-seam-refactor](../nodectl-seam-refactor/SKILL.md) 先提交极薄契约接缝并全量过编译，再迁移消费方 |
| **多域横切扇出（Fan-out）** | 需要对多个互不相交的 `domains/*` 同步补齐能力、测试或文档 | 先锁死 `nodectl-contracts` 与共享装配，再按单域不相交写域并行扇出，最后由主控统一收口门禁 |
