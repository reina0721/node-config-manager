# console/AGENTS.md — nodectl 管理控制台工作区指南

本文件说明 `console/` 管理控制台工作区（直接移植自 `project-dokidoki/console` 的单包 Nuxt 4 + Vue 3 + Vite 8 + Reka UI 纯静态 SPA）的架构边界、OpenAPI 派生纪律与静态 CSP 部署约定。设计哲学协同 [`master-design-karri-jobs`](../.agents/skills/master-design-karri-jobs/SKILL.md)、[`master-vue-evan-you`](../.agents/skills/master-vue-evan-you/SKILL.md)、[`master-craft-rauno-emil`](../.agents/skills/master-craft-rauno-emil/SKILL.md)、[`frontend-system-composition`](../.agents/skills/frontend-system-composition/SKILL.md) 与 [`creator-craft-ethos`](../.agents/skills/creator-craft-ethos/SKILL.md)。

## 一、单包五层单向边界与纯静态 VPS 部署

1. **严格单向依赖**：`ui/`（零网络、零业务、封装 Reka UI 与 `v-ripple`）← `sdk/`（纯 TS OpenAPI 派生类型、`/nc/api` 客户端、CSRF/Job/Fleet 传输与 `ErrorCode` 模型，零 Vue/Nuxt 依赖）← `platform/{auth,data,i18n,shell}` ← `domains/{overview,access,traffic,operations,config,system}` ← `app/` 与 `server/`。
2. **业务域零横向互导与显式导入**：`domains/<A>` 与 `domains/<B>` 彼此零导入；`nuxt.config.ts` 保持 `components: []` 与 `imports.scan: false`；支持通过 `NODECTL_EXCLUDE_DOMAINS` 验证单域物理拔除零断链。
3. **单一 OpenAPI 3.1 真源（零影子 DTO）**：所有后端接口类型由 `pnpm run sync:openapi` 从 `backend/.cache/final-openapi.json` 自动生成至 `sdk/generated/openapi.d.ts`，严禁手写 Zod 影子 DTO 复刻后端结构；`ErrorCode` 排障提示由 `platform/i18n` 与各域 `locales/` 映射。
4. **纯静态导出与严格 SHA-256 CSP**：配置 `ssr: false` 与 `app.baseURL: '/nc/'`，生产构建通过 `nuxt generate` 产出纯静态文件至 `.output/public/`（VPS 零 Node 运行时），由 `deploy/scripts/package-console.mjs` 打入发行归档 `webui/` + `webui-manifest.json`；`server/routes/nc/api/[...path].ts` 仅用于本地开发代理，构建期预渲染仅注入单段确定性首帧零闪白 `boot-script`。

## 二、验证命令（在 `console/` 下执行）

| 命令 | 用途 |
|---|---|
| `pnpm run sync:openapi` / `pnpm run sync:openapi:check` | 同步或核验 `sdk/generated/openapi.d.ts` 与后端 OpenAPI 3.1 零漂移 |
| `pnpm run arch:check` | 执行 `dependency-cruiser`、Oxlint、ESLint 与 `tests/arch/*` 静态守卫 |
| `pnpm run typecheck` | 运行 `nuxt typecheck` 全量严格类型检查 |
| `pnpm run test:unit` | 运行 `ui/`、`sdk/`、`platform/` 与 `domains/` 单元测试 |
| `pnpm run build` | 执行 `nuxt generate` 纯静态构建并核验静态资产完整性 |
| `pnpm run verify` | 全量门禁（契约漂移 + 架构守卫 + 类型检查 + 单元测试 + 纯静态构建） |
