# ADR-0003: Pure-Static Nuxt 4 Console (`/nc/`) & OpenAPI 3.1 Single Source of Truth

- **Status**: Accepted
- **Date**: 2026-12-29

## Context

The legacy `webui/` frontend grafted a 12-package `@community-go/*` Next.js monorepo with unused SaaS packages, 237 MB of upstream design archive history, and hand-duplicated TypeScript DTOs that drifted from the Rust Admin API. Production bare-metal VPS deployments must never require a Node.js runtime.

## Decision

1. **Single-Package Nuxt 4 Console (`console/`) with 5 Unidirectional Layers**:
   - `ui/ <- sdk/ <- platform/ <- domains/* <- app/ & server/`
   - `ui/`: Unified Vue 3 + Reka UI + Material 3 HCT OKLab design system, 4D appearance customization, deterministic zero-FOUC theme hydration (`boot-script.ts`), and single tactile ripple physics.
   - `sdk/`: Pure TypeScript HTTP/CSRF/Step-Up client and `sdk/generated/openapi.d.ts`. Zero Vue, Nuxt, Pinia, TanStack, or UI-primitive imports.
   - `platform/`: Single-admin token auth + 300s in-place Step-Up unlock modal preserving drafts (`platform/auth`), TanStack Query + fleet context + async job tracker (`platform/data`), bilingual `zh-Hans`/`en` i18n with complete backend `ErrorCode` mapping (`platform/i18n`), and static domain registry + command palette + legacy `/dmit/*` redirect (`platform/shell`).
   - `domains/*`: 6 vertically isolated autonomous domains (`overview`, `access`, `traffic`, `operations`, `config`, `system`) with zero cross-domain imports, per-domain Vite/Rolldown chunks (`domain-<name>`), and `NODECTL_EXCLUDE_DOMAINS` physical removability.

2. **Compile-Time OpenAPI 3.1 Contract Truth**:
   - Rust `nodectl-dom-admin::AdminApiDoc` (`utoipa`) exports `backend/.cache/final-openapi.json` (`cargo run -p xtask -- openapi-export`).
   - `console/` runs `pnpm run sync:openapi` (`openapi-typescript`) to emit `console/sdk/generated/openapi.d.ts`.
   - `tests/arch/openapi-contract-derivation.test.ts` rejects any hand-copied shadow DTO in `platform/` or `domains/`.

3. **Zero-Node VPS Pure-Static Packaging**:
   - `console/nuxt.config.ts` sets `ssr: false`, `app.baseURL: '/nc/'`, `components: []`, `imports: { scan: false }`, and `nitro.preset: 'static'`.
   - `pnpm run build` (`nuxt generate`) emits pure static assets into `console/.output/public/`, including the prerendered zero-FOUC boot `<script>` whose SHA-256 hash is computed automatically by `nodectl-dom-admin::install` into Nginx's strict CSP.
   - `deploy/scripts/package-console.mjs` packages `.output/public/` into release-compatible `webui/` + `webui-manifest.json` (`{ version, files }`), preserving 100% compatibility with `install.sh` and `nodectl admin install`.

## Consequences

- Zero production Node.js dependency on target VPS hosts.
- Architectural boundaries (`depcruise`, `oxlint`, custom ESLint rules, and 8 Vitest arch guards) enforce isolation automatically on every build.
- Legacy `webui/` and its 237 MB archive bloat are physically retired.
