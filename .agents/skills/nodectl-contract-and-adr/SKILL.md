---
name: nodectl-contract-and-adr
description: Use when changing CLI flags, node.toml schema, persisted state file formats, Admin/Share HTTP routes, utoipa OpenAPI DTOs, or ErrorCode definitions in node-config-manager, or when authoring, promoting, or closing proposals and ADRs.
---

# nodectl 契约表面演进与五维文档决策闭环工作流

参考 [plan-and-adr-skeletons.md](templates/plan-and-adr-skeletons.md) 维护提案、ADR 与升级说明。

## 1. 契约表面锁与三真源对齐

凡修改 CLI 子命令、`nodectl-contracts` 声明式配置模型（`node.schema.json`）、磁盘状态文件结构、`utoipa` Admin/Share HTTP DTO、路由、权限门槛或 `ErrorCode`：
1. 同步刷新受影响的领域 Crate 就近 `README.md` 与 `backend/docs/specs/{domain-catalog,configuration,http-and-auth,state-and-transactions}.md`；
2. 导出并核验单一机器契约真源：
   ```sh
   make -C backend schema-check
   make -C backend openapi-check
   make -C backend surface-check
   ```
3. **兼容增量变更**（新增可选配置字段、新路由、新错误码）：在 `backend/` 运行 `cargo xtask surface-record` 更新 `backend/docs/specs/surface-lock.json` 并同提交入库；若触及 Admin API，同步在 `console/` 执行 `pnpm run sync:openapi`。
4. **破坏性删改或重命名**（改写/删除既有路由、CLI 参数、配置字段或状态文件字段）：
   - 必须先核实双向读写与回滚安全（新版能否无损读取旧版状态文件，触发降级底线校验是否正确拦住不安全回退）；
   - 同提交新增 `backend/docs/changelog/upgrades/v<版本>-<主题>.md`（含 `## 变更`、`## 迁移`、`## 回切与双向兼容`）；
   - 执行 `cargo xtask surface-record --upgrade-guide docs/changelog/upgrades/v<版本>-<主题>.md`。

## 2. 一事一文件：提案与 ADR 流转

- 动工前重大提案置于 `backend/docs/plans/YYYY-MM-DD-<topic>.md`（大型跨端重构专题置于 `project_plan/YYYY-MM-DD-<topic>/`）；
- 收官转正时：将当前态事实原位刷新进 `docs/`、`backend/docs/{architecture,specs}/` 或 `console/docs/`；有长期权衡价值的决策沉淀为 `docs/decisions/NNNN-<topic>.md`（或 `backend/docs/changelog/adr/`），并物理删除已核销的临时提案文件；
- 提交前运行 `make -C backend doccheck` 确保全仓链接、锚点与命令存活零错误。
