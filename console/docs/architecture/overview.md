# Console Architecture Overview

## Layering & Automated Guards

| Guard | Tool | Enforced Invariant |
|---|---|---|
| Guard 01 | `boundaries.test.ts` + `depcruise` | Single package, zero circular edges, strict `ui <- sdk <- platform <- domains/*` |
| Guard 02 | `auto-import-isolation.test.ts` | `components: []`, `imports.scan: false`, `ssr: false`, `app.baseURL: '/nc/'` |
| Guard 03 | `ui-encapsulation.test.ts` + ESLint | Third-party UI libraries confined to `ui/`; zero raw native form controls or raw `v-ripple` outside `ui/` |
| Guard 04 | `state-boundary.test.ts` + ESLint | Pinia stores hold ephemeral client chrome state only; zero `~/sdk` or `useApiClient()` imports |
| Guard 05 | `i18n-parity.test.ts` | 100% key, placeholder, and module-prefix parity across `zh-Hans` and `en` |
| Guard 06 | `manifest-closure.test.ts` | All 6 domain manifests register cleanly with valid nav/command i18n keys |
| Guard 07 | `openapi-contract-derivation.test.ts` | Zero hand-copied shadow DTOs; every domain API module derives types from `components['schemas']` |
| Guard 08 | `chunk-isolation.test.ts` | Per-domain lazy chunks (`domain-<name>-*.js`), no monolithic `dk-ui-*` chunk, zero eager cross-domain entry imports |

## Pure-Static VPS Packaging & Strict CSP

1. `pnpm run build` executes `nuxt generate` with `nitro.preset: 'static'` and `app.baseURL: '/nc/'`.
2. `server/plugins/theme-hydration.ts` injects the deterministic zero-FOUC `boot-script` inline `<script>` during HTML generation.
3. `deploy/scripts/package-console.mjs` stages `.output/public/` into `webui/` + `webui-manifest.json` (`{ version, files }`) with SHA-256 checksums and zero dot-prefixed paths.
4. On target VPS install, `nodectl-dom-admin::install` computes SHA-256 CSP hashes of all inline `<script>` tags and writes Nginx's strict `Content-Security-Policy` plus `try_files $uri $uri/ /nc/200.html =404;`.
