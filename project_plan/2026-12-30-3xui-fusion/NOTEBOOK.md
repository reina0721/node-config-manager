# nodectl 3x-ui Fusion & Structural Evolution Notebook

Compact living ledger for the `v0.28.x` architectural & UX fusion cycle. Keep entries short, factual, and sanitized (zero real host IPs, domains, or credentials).

## 1. Historical Inventory (v0.1 -> v0.27.3 + Wave 3 Local `main`)
- **v0.1–v0.23**: Bare-metal DMIT preset (Nginx 443 TLS 1.3 H2/H3 + Network Lab/LibreSpeed/OpenList + UDS XHTTP/WS + 8443 REALITY + independent non-hijacking WARP/CN-WARP + ACME DNS + transactional `releases/` symlink flips & `RollbackStack` + `/nodes/` share portal + multi-node fleet + Cosign OIDC self-update).
- **v0.24–v0.25**: `systemd Type=notify` + `WatchdogSec`, feature-gated pre-release break-glass rescue plane (`pre-release-rescue`, `nodectl rescue-init|serve|disable`, 5 allowlisted endpoints, GA `major == 0` compile guard), `backend/` 22-crate 4-quadrant Cargo DAG, `console/` 5-layer Nuxt 4 pure-static SPA (`/nc/`).
- **v0.26–v0.27.3 (Live on VPS)**: 4D proxy model (`Inbound -> N Hosts`, `Groups`, `Clients/Devices`, `Outbounds/Routing`), 15-protocol capability matrix, Share URI/QR compiler, DMIT preset materialization.
- **Wave 3 (6 unpushed commits on `main`, `1db6ffd..5453dc0`)**: Template v6 Xray stats, `BuiltinInboundPatch`, `ReorderHosts`, `SubSortMode`, Host extensions (`hidden`, `remark_template`, `ech_config_list`, `xhttp_extra`), `Inbound.sniffing`, Xray traffic ledger (`/traffic/stats`), 3-tier telemetry (`10m|24h|7d`), account `quota_bytes`/`expires_at`/`online_devices`, Admin TOTP 2FA, `DkTrafficPill.vue`, synced `openapi.d.ts` + `surface-lock.json`.

## 2. Root Causes of Structural Confusion (Empirical Audit)
1. **Sidebar Explosion**: 23 main routes + 7 settings tabs (Conway's Law). Proxy delivery split across 7 pages (`hosts`, `inbounds`, `groups`, `clients`, `share`, `clients-export`, `traffic/nodes`); heavy internal jargon in primary nav.
2. **Wave 3 Unwired & P0 Leaks**:
   - 0% of Wave 3 backend features wired in `console/domains/*` or `console/platform/auth/*` (TOTP lockout footgun).
   - Quota & expiry only checked at static `xray.json` render, bypassed in `claim_authenticate`/`claim_status`/`ProxyClientLookupPort`, and not enforced live.
   - `xray_stats.rs` smuggled domain state into `nodectl-sys-host` + `pub use` in `nodectl-http` + destructive `-reset` polling.
   - `auth.rs` hand-rolls ~300 LOC crypto (PBKDF2/HMAC/SHA1) despite `ring` in `Cargo.toml`; stringly `"totp_required"` instead of `ErrorCode::TotpRequired`/`TotpInvalid`; unescaped `otpauth://`.
   - Unused deps: `prost`, `httparse` (Rust), `zod` (Console).
3. **Broken One-Click Subscription Pull**: `/nodes/api/profiles/...` requires custom `X-Share-Token` header, ignores `?device=<uuid>`, lacks UA auto-format & `Subscription-Userinfo` header.
4. **Live UI Bugs**: Hosts table horizontal overflow at 1440px hiding toggle/actions; duplicate refresh buttons; literal `[REDACTED]` in password/token inputs; `Ctrl+K` missing 8 routes; raw backticks in release notes.

## 3. Target Unified IA (6 Flat 3x-ui-Intuitive Workspaces)
| # | Workspace | Primary Route | Consolidated In-Page Tabs (`DkTabs`) |
|---|---|---|---|
| 1 | **Overview** (`总览`) | `/` | `10m/24h/7d` telemetry, gauges, total `DkTrafficPill`, core services quick bar, update/recovery banner |
| 2 | **Inbounds & Hosts** (`入站与入口`) | `/access/inbounds` | Tab 1: Unified Core+Managed Inbounds (`DkTrafficPill`, inline `BuiltinInboundPatch`, 1-step default Host) · Tab 2: Edge Hosts (`hidden`, `remark_template`, `ech_config_list`, `xhttp_extra`, reorder, `sub_sort_mode`, zero 1440px overflow) |
| 3 | **Clients & Subscriptions** (`客户端与订阅`) | `/access/clients` | Tab 1: Clients & Devices (`DkDataTable`, online dot, `DkTrafficPill` quota bar, expiry, 1-click QR/Sub/Reset) · Tab 2: Groups · Tab 3: Subscription & Export (`/nodes/` portal + Clash/Xray export) |
| 4 | **Routing & Outbounds** (`路由与出站`) | `/traffic/routing` | Tab 1: Routing Rules & Simulator · Tab 2: Outbounds & WARP (per-outbound `DkTrafficPill`, WARP/CN-WARP status) · Tab 3: Xray Snapshot |
| 5 | **Web, TLS & Node** (`站点、证书与节点`) | `/config/node` | Tab 1: Domains & TLS (ACME/Cloudflare) · Tab 2: 443 Camouflage & Web Services (Network Lab/LibreSpeed/OpenList) · Tab 3: Presets & `node.toml` Workbench |
| 6 | **Nodes & Operations** (`集群与系统运维`) | `/operations/fleet` | Tab 1: Multi-Node Fleet · Tab 2: Services, Logs (SSE) & Diagnostics (Dirty-Tx + Rescue runbook) · Tab 3: Backups, Releases & Upgrade · Tab 4: Panel Security (TOTP 2FA, Sudo, Sessions, Secrets, OpenAPI) |

Legacy routes (`/access/hosts`, `/access/groups`, `/access/share`, `/access/clients-export`, `/traffic/nodes`, `/traffic/egress`, `/traffic/dns`, `/operations/*`, `/config/presets`, `/system/*`) stay valid via redirects/tab-deep-links for zero breakage.

## 4. Pipelined Wave Execution Log
- **Wave A (Backend Hardening & One-Click Subs — Neon Med + Neon High Review)**:
  - Fix `ErrorCode::{TotpRequired, TotpInvalid}`, percent-encode `otpauth://`, replace hand-rolled PBKDF2/HMAC-SHA1/SHA256 in `auth.rs` with `ring`, remove unused `prost`/`httparse`/`zod`.
  - Unify `is_account_eligible` across `claim_authenticate`/`claim_status`/`ProxyClientLookupPort`/`ProxyAccessRenderer` + live quota/expiry reconciliation trigger.
  - Upgrade `/nodes/` subscription endpoint for capability-token URL pull, `?device=` `transit_uuid` scoping, UA auto-format, and `Subscription-Userinfo` header.
  - Decouple `xray_stats` state smuggling (`TrafficMeterPort` in `nodectl-contracts`, remove `pub use nodectl_sys_host` from `nodectl-http`, crash-safe monotonic delta tracking).
  - Sync OpenAPI 3.1 + `surface-lock.json` + `docs/operations.md` rescue runbook.
- **Wave B (Console 6-Workspace Fusion & Wave 3 Full Wiring — 3 Parallel Coders)**:
  - **Coder B1 (Shell IA + Overview + System/TOTP)**: 6-workspace sidebar + full `Ctrl+K` indexing + Overview `10m/24h/7d` telemetry & `DkTrafficPill` & quick services + Login/Panel TOTP 2FA + fix `[REDACTED]` inputs & release-notes markdown.
  - **Coder B2 (Inbounds & Hosts + Clients & Subscriptions)**: Unified Inbounds+Hosts workspace (no 1440px overflow, no duplicate refresh, `BuiltinInboundPatch`, 1-step default Host, Host Wave 3 extensions/reorder/`sub_sort_mode`) + Clients/Groups/Subs unified workspace (`DkTrafficPill`, online dots, quotas/expiry, 1-click Sub URL & QR).
  - **Coder B3 (Routing & Outbounds + Web/TLS/Node + Operations/Fleet/Rescue)**: Unified Routing/Outbounds/Xray tabs (per-outbound `DkTrafficPill`, WARP summary), Web Services & DNS/TLS cards, Operations/Fleet/SSE logs/Dirty-Tx recovery banner & Break-Glass Rescue guide.
- **Wave C (Adversarial Audit, Gates, Release `v0.28.0`+, Live Deploy & Browser E2E)**:
  - `console-craft-reviewer` (Neon High): PASS after fixing 2 P1s (`hasVersionsRoute` checking `commands` + `NavContribution.matchPaths` for `/access/*` secondary tabs).
  - `rust-arch-auditor` (Neon High): PASS after fixing 1 P1 (`uds_server.rs` `base64`/`v2ray`/`links` export now reads `cfg.management.hosts` with `enabled && !hidden`, `device_groups`, and `sub_sort_mode`).
  - Pruned unused deps: `prost`, `httparse`, `maxminddb`, `serde_urlencoded` (Rust), `zod` (Console).
  - `v0.28.0` (`43a74cd`) tagged and pushed; pipelined **Wave D** (`v0.28.1` version-hop):
    - `feat/w5-live-quota-reconciler` (`2e595c3`): `PolicyReconcilerPort` + `ReleaseStore::try_lock` + `PolicyReconcileTracker` closed-loop live quota/expiry eviction.
    - `feat/w5-console-sse-and-batch` (`02e62b6`): Live SSE log streaming (`/diagnostics/logs/stream`), Hosts `DkBatchTaskBar` multi-select atomic actions, and Clients JSON export.
  - Live `v0.28.0` browser E2E walkthrough (`1440×900`): PASS (0 console errors, 0 HTTP 4xx/5xx); caught 2 minor visual blemishes (expanded-sidebar 1440px table overflow on Hosts/Inbounds + single-item duplicate breadcrumbs) -> fixed and version-hopped directly to `v0.28.2`.
  - Live `v0.28.2` (`5320031`) online signed upgrade (`v0.28.0 -> v0.28.2`, `post-update doctor checks passed`) & final browser E2E sign-off: **PASS** (0 console errors, 0 HTTP 4xx/5xx, deduplicated breadcrumbs, Hosts actions + sticky batch bar visible, Clients JSON export, Diagnostics Live Follow SSE `LIVE` stream verified, 8/8 systemd services healthy). Minor backlog note: `/access/inbounds` table scrolls horizontally at narrow `<main>` widths (`~712px`) when sidebar is expanded.
