---
name: nodectl-scoped-gates
description: Use before committing, pushing, or claiming verification passes in node-config-manager to run the minimal sufficient Linux/WSL verification commands matched to the actual blast radius without skipping required checks or redundantly running heavy integration matrices on tiny docs edits.
---

# nodectl 分层精准门禁工作流

按实际变更的爆炸半径选取最小充分实跑门禁，杜绝“零验证空口声称通过”与“改一行文档盲跑全量 Docker 矩阵”两个极端。

| 变更面 | 必跑最小验证命令（在 Linux / WSL / 容器环境执行） |
|---|---|
| **仅 `.md` 文档、Skill 或 `AGENTS.md`** | `make -C backend doccheck` + `node --test .agents/hooks/*.test.mjs` |
| **单个业务域 Crate 内部逻辑** | `cargo test --manifest-path backend/Cargo.toml -p nodectl-dom-<name> --locked` + `make -C backend arch-check` |
| **纯内核 / 契约 / 预设 / 渲染 / 事务平台** | `make -C backend arch-check` + `make -C backend schema-check` + `make -C backend openapi-check` + `make -C backend surface-check` + `cargo test --manifest-path backend/Cargo.toml --workspace --locked` + `cargo check --manifest-path backend/Cargo.toml -p nodectl-assemble --no-default-features --locked` |
| **Admin HTTP DTO / OpenAPI 路由变更** | 上述后端门禁 + `pnpm --dir console run sync:openapi:check` + `pnpm --dir console run verify` |
| **`console/` 管理控制台改动** | `pnpm --dir console run arch:check` + `pnpm --dir console run typecheck` + `pnpm --dir console run test:unit` + `pnpm --dir console run build`（涉及页面交互/视觉必补 `pnpm --dir console run test:e2e` 或真实浏览器走查） |
| **收官合流 / 发行脚本 / `install.sh` / systemd 事务改动** | 全量 `make -C backend verify` + `pnpm --dir console run verify` + `sh -n install.sh` + `deploy/scripts/` 冒烟或 Docker systemd 集成测试 |

## 诚实实跑纪律

- 仅报告本次亲手运行过的命令与真实结果；
- 若某项重型验收（如 5 发行版 systemd 矩阵）因本地缺少特定宿主环境未能实跑，必须显式注明未覆盖范围与替代验证边界，严禁将未执行项表述为已通过。
