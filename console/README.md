# nodectl Console (`console/`)

Single-package **Nuxt 4 + Vue 3 + Vite 8 (Rolldown) + Reka UI** administration console compiled to **100% pure static assets** (`nuxt generate`) mounted at `/nc/` with zero production Node.js runtime on VPS hosts.

## Architecture

5 strictly unidirectional layers enforced automatically by `depcruise`, `oxlint`, custom ESLint rules, and 8 Vitest architectural guards:

```text
ui/  <--  sdk/  <--  platform/  <--  domains/*  <--  app/ & server/
```

- **`ui/`**: Unified Vue 3 + Reka UI + Material 3 HCT OKLab design system, 4D appearance customization, zero-FOUC theme hydration (`boot-script.ts`), single tactile ripple engine.
- **`sdk/`**: Pure TypeScript HTTP/CSRF/Step-Up client and `sdk/generated/openapi.d.ts` generated directly from Rust `utoipa` (`backend/.cache/final-openapi.json`). Zero Vue/Nuxt/Pinia/TanStack imports.
- **`platform/`**: Single-admin token authentication + 300s in-place Step-Up unlock modal preserving drafts (`auth/`), TanStack Query + fleet context + async job tracker (`data/`), bilingual `zh-Hans`/`en` i18n with complete backend `ErrorCode` mapping (`i18n/`), and static domain registry + command palette + legacy `/dmit/*` redirect (`shell/`).
- **`domains/*`**: 6 vertically isolated autonomous domains (`overview`, `access`, `traffic`, `operations`, `config`, `system`) with zero cross-domain imports, per-domain Vite/Rolldown lazy chunks (`domain-<name>`), and `NODECTL_EXCLUDE_DOMAINS` removability.
- **`app/` & `server/`**: Thin Nuxt boot glue (`00-kernel.client.ts`), build-time zero-FOUC boot-script prerender hook (`server/plugins/theme-hydration.ts`), and dev-only `/nc/api/*` proxy.

## Commands

```bash
pnpm install --config.strict-dep-builds=false
pnpm run sync:openapi         # Derive sdk/generated/openapi.d.ts from backend/.cache/final-openapi.json
pnpm run verify               # OpenAPI drift + depcruise + oxlint + eslint + typecheck + unit + build + chunk isolation
NODECTL_EXCLUDE_DOMAINS=operations,traffic pnpm run build   # Prove domain removability
node ../deploy/scripts/package-console.mjs                  # Stage dist/admin-static/{webui/,webui-manifest.json}
```

See [docs/README.md](docs/README.md) for deep architecture guides.
