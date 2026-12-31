# AGENTS.md — node-config-manager (`nodectl`) 工程指南

本文件是仓库根目录版本化跟踪并自动激活的全局工程边界与验证入口路标。各子工作区细则见 [`backend/AGENTS.md`](backend/AGENTS.md)、[`console/AGENTS.md`](console/AGENTS.md) 与 [`deploy/AGENTS.md`](deploy/AGENTS.md)。

**上下文分工（零重复）**：本文件仅陈述代码树无法直接推断的**当前仓库客观架构契约、单向门底线与验证命令**。通用推演认知、创作者团队心性、Rust/网络/前端第一性原理、生产交付关卡及本仓工作流，统一由运行时按 `.agents/skills/*/SKILL.md` 顶部的 `description` 按需激活，不在此处重复铺陈。

## 一、系统架构边界与运行因果

1. **通用架构引擎 + 默认场景预设分离（零内核硬编码）**：
   - `backend/` 是 100% 通用的裸机节点配置、事务编排与多协议代理控制面引擎；所有协议、监听、隧道、出站链路、分流规则、网站服务与安全护栏均建模为通用一等声明式资源。
   - DMIT VPS 最佳实践（TLS 1.3 + H2/H3 + 双 UDS XHTTP/WS + 8443 REALITY + 80/15/5 权重 + 5/2/3/1 指纹 + 不接管默认路由的独立 WARP + 共享 443 `/nc/` 控制台）独立沉淀在 `backend/crates/presets/nodectl-preset-dmit/`：部署即开箱生效，且全部参数落入标准通用配置可自由修改，严禁在内核、平台或业务域 Crate 中硬编码 `"dmit"` 特判。
2. **Rust 多 Crate 四象限编译期强 DAG 与单叶自治**：
   - `nodectl-kernel`（类型状态 `KernelHost` + Kahn 拓扑校验 + RAII `RollbackStack`）← `nodectl-contracts` ← `system/*` ← `platform/{nodectl-render,nodectl-tx,nodectl-http}` ← `domains/*` & `integrations/*` ← `presets/*` ← `nodectl-assemble` ← `nodectl`，依赖方向与 `syn` AST 守卫 G1–G7 由 Cargo 编译期与 `xtask arch-check` 双重强制。
   - `backend/crates/domains/*` 彼此在 `Cargo.toml` 零直接依赖（含 `dev-dependencies`），各自治域独立持有 HTTP Handler（编译期鉴权提取器 `AuthedRead`/`AuthedWrite`/`StepUpWrite`/`PeerAuthed`）、`#[utoipa::path]` 契约与状态文件所有权；跨叶协作统一声明窄 Trait 于 `nodectl-contracts`，由 `nodectl-assemble` 显式静态装配，禁止可变全局单例与 `ctor`/`inventory` 隐式自注册；进程停机按**停新准入 → 有界排空在途任务 → 拓扑逆序 LIFO 释放锁与子进程组**收敛。
3. **单一机器契约真源与纯静态零 Node 运行时控制台**：
   - 各自治域通过 `#[utoipa::path]` 直接在真实 Handler 上声明 OpenAPI 3.1，由 `nodectl-http::OpenApiComposer` 在 `nodectl-assemble` 编译期合成并经 `cargo xtask openapi-export` 输出 `backend/.cache/final-openapi.json`（驱动 `GET /nc/api/openapi`）；`console/`（Nuxt 4 + Vue 3 + Vite 8 + Reka UI 单包五层架构）经 `pnpm run sync:openapi` 派生强类型 SDK 并在 `sdk/client.ts` 以 `ApiPath` 编译期锁定所有调用路径，零手写影子 DTO。
   - `console/` 以 `ssr: false` + `nuxt generate`（`app.baseURL: '/nc/'`）构建纯静态产物，部署到裸机 VPS 零 Node.js 运行时；错误语义统一由 Rust 返回结构化 `ErrorCode`，禁止在 Rust API 硬编码面向用户的中文长句。
4. **单向门向后兼容红线**：
   - 根目录保留自包含 POSIX 引导脚本 `install.sh`（守护公开 Raw URL 与 `cosign` OIDC 验签链路）；`backend/crates/app/nodectl` 产出单一静态 Linux 二进制 `nodectl`；发行归档内继续保留 `webui/` + `webui-manifest.json` 布局；既有 `node.toml`（schema v1）、`secrets.json`、`installation.json`、`transaction.json`、`uninstall.json`、`deployment.json`（v1–v3）、`proxy-access/access.json`、模板 v1–v5 历史快照校验、`/nc/api/*`、`/admin/api/*` 与 `/nodes/*` 契约必须保持向后兼容。
5. **跨平台验证边界与零 Python 原则**：
   - 项目自身开发、构建、测试、发布与运行严禁引入 Python 依赖（由 `xtask check-native` 守卫）；本项目不生产桌面/移动端客户端应用，仅提供服务端控制面、纯静态控制台与标准 Clash/Mihomo/Xray 订阅导出；Linux systemd 集成测试与 Debian 12 发行打包统一在 Linux / WSL / Docker 容器内执行。

## 二、并发热点与 `.agents/` 开放式认知体系

- **并发修改热点**：`backend/{Cargo.toml,Cargo.lock,versions.lock.toml}`、`backend/crates/kernel/*`、`backend/crates/app/nodectl-assemble/`、`backend/schemas/node.schema.json`、`backend/docs/specs/surface-lock.json`、`console/{nuxt.config.ts,package.json,sdk/generated/openapi.d.ts}`、`install.sh`。
- **`.agents/skills/` 六维开放认知架构**（除 `nodectl-*`、`meta-skill-distiller`、`repo-facade-design` 保留 `/` 斜杠入口外，其余背景心法通过 `disable-slash-command: true` 按需自动激活）：
  - **跨领域通用认知与蒸馏底座**：`autonomous-thinking-and-breakthrough`、`systemic-deduction-and-walkthrough`、`meta-skill-distiller`、`architect-design-mindset`、`oss-leverage-and-build-vs-buy`、`autonomous-delivery-loop-and-orchestration`、`zero-hallucination-empirical-verification`、`frontend-design-mindset`、`frontend-system-composition`、`api-contract-and-usage-design`、`context-ripple-and-sync`、`direct-technical-writing`、`repo-facade-design`；
  - **技术栈与基础设施专项**：`master-rust-systems`、`master-networking-proxy-ops`、`nginx-edge-and-3tier-boundaries`、`proxy-panel-resource-modeling`、`control-plane-reconciliation-and-actuation`、`resilient-admin-session-and-sudo`、`master-systems-hashimoto-fitzpatrick`、`master-data-kleppmann-ousterhout`、`master-monolith-dhh-linsley`、`master-vue-evan-you`、`master-web-roe-harris`、`master-craft-rauno-emil`；
  - **通用生产交付关卡与控制台场域美学**：`lifecycle-{wedge-and-scope,adversarial-qa,security-and-antiabuse,ship-and-deploy,sre-and-antifragile,public-launch-readiness}`、`break-glass-recovery-and-live-ops` 与 `master-design-karri-jobs`；
  - **创作者心性与本仓工作流**：`creator-craft-ethos` 及 9 项 `nodectl-*` 工作流（`task-triage`、`domain-crate`、`seam-refactor`、`arch-lifecycle-review`、`contract-and-adr`、`scoped-gates`、`tooling-governance`、`test-reliability`、`prose-and-cot-hygiene`）；
  - **持久化只读复核伙伴（`.agents/agents/`）**：后端架构与安全审计 `rust-arch-auditor`、控制台分层与静态 CSP 审计 `console-craft-reviewer`。

## 三、分层验证命令

| 工作区 | 适用变更面 | 验证命令 |
|---|---|---|
| **后端（`backend/`）** | 单域快测 / 架构 DAG 守卫 | `cargo test --manifest-path backend/Cargo.toml -p <crate> --locked`、`make -C backend arch-check` |
| **后端（`backend/`）** | Schema / OpenAPI / 表面锁 / 文档与命令存活 | `make -C backend schema-check`、`make -C backend openapi-check`、`make -C backend surface-check`、`make -C backend doccheck` |
| **后端（`backend/`）** | 全量编译、Clippy、测试、四画像冷检、自动门禁 | `make -C backend verify`、`make -C backend cold-check`、`make -C backend gate-auto` |
| **控制台（`console/`）** | OpenAPI 零漂移、五层架构守卫、类型与单测 | `pnpm --dir console run sync:openapi:check`、`pnpm --dir console run arch:check`、`pnpm --dir console run typecheck`、`pnpm --dir console run test:unit` |
| **控制台（`console/`）** | 纯静态构建、性能预算与端到端 | `pnpm --dir console run build`、`pnpm --dir console run test:e2e`、`pnpm --dir console run verify` |
| **护栏与交付** | Agent Hooks 单测与 Linux 隔离打包/验收 | `node --test .agents/hooks/*.test.mjs`、`bash deploy/scripts/release-package.sh`、`sudo bash deploy/scripts/test-integration.sh debian:12` |
