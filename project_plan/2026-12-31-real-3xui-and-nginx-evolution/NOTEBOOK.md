# nodectl Real 3x-ui Fusion & Nginx Visual Edge Evolution Notebook

Compact living ledger for the `v0.30.x`–`v0.31.x+` evolution cycle. Keep entries short, empirical, and sanitized (zero real host IPs, domains, or credentials).

## 1. Empirical Baseline (2026-12-31)
- **Real 3x-ui Reference (`v3.9.0` / `v3.13.5` live read-only recon + `MHSanaei/3x-ui` source)**:
  - **Zero welded inbounds**: Every row is a standard editable/toggleable/cloneable/deletable row.
  - **Flat 12-item sidebar + `Ctrl+K` Command Palette**: `Overview`, `Inbounds`, `Clients`, `Groups`, `Nodes`, `Hosts`, `Outbounds`, `Routing`, `Panel Settings`, `Xray Configs`, `API Docs`.
  - **Clients**: First-class N:M page with status filter pills (`All/Online/Depleted/Soon/Disabled/Enabled`), sort dropdown, 1-click **QR Code Modal** (Sub/JSON/Clash + per-node URIs), **Client Info Modal**, 3-tab Edit Modal (`Basic/Credentials/External Links`).
  - **Inbounds**: Table shows attached hosts beneath remark, client count pill + popover, `More` menu; **6-Tab Modal** with **1-click server-backed keygens** (`X25519`, `ML-DSA-65`, `VLESS-Enc`, `SS-2022`, `ShortId`, `UUID`), conditional `Fallbacks`, rich `XHTTP`/`XMUX`/`Sockopt`, 4-slice `Advanced JSON` (`All/Settings/Stream/Sniffing`).
  - **Routing**: 3 tabs (`Basic Routing` 1-click toggles for BT/PrivateIP/CN + `Routing Rules` + `Route Tester`).
  - **Xray**: Multi-tab workbench (`Basic` [Log/Policy/Stats] + `Balancers` + `DNS` + `Advanced JSON` [`All/Inbounds/Outbounds/Routing`]).
  - **Outbounds**: Table with live TCP/HTTP latency test + WARP integration.
- **Live `nodectl v0.29.0` Defects & Gaps**:
  1. **Backend welding/desync bugs**:
     - Fresh setup desync (`nodectl-dom-deploy/src/lib.rs:294-305` vs `nodectl-preset-dmit/src/lib.rs:195`): random paths, custom `reality_port`, and `vless_encryption` only mutate legacy `config.transport.*`/`ports.*` after `materialized_builtins = true`!
     - `validate_with_policy` (`config.rs:703-815`) still unconditionally validates legacy `ports.reality`/`transport.*` even when `materialized_builtins == true`.
     - `derive_inbound_secret_bytes` (`catalogue.rs:1274`) couples custom inbound secrets to `reality_private_key` (needs immutable `Secrets.master_seed`).
     - `XTLS REALITY` materialized inbound leaves `reality_target` & `reality_server_names` blank in `Catalogue` while `inbound_compile.rs` falls back to defaults -> UI vs `xray.json` mismatch!
     - Egress shows `warp` as enabled while `xray.json` only has `direct`/`block`/`cn-warp`.
     - `nodectl-proxy-access` omitted from Operations Services list (8 vs 9 units).
  2. **Console v0.29.0 defects**:
     - Hosts table clips uTLS/TLS badges behind `Enable` switch at 1280px.
     - Inbounds remark truncates; traffic badge touches Reset button; expanded host truncates domain.
     - Overview Health Check shows mixed English strings in Chinese UI.
     - Breadcrumb stuck on `/nc/access/share`.
     - Secrets page helper text promises `"点击显示"` Reveal button that doesn't exist.
     - Client-side route transitions cancel in-flight fetches (`status: 0`) and leave stale DOM or blank white body.
     - `ResizeObserver loop completed` console error on `/nc/system/panel`.
  3. **Nginx hidden & fragmented**:
     - Nginx is spliced via raw strings across 5 crates (`NginxFragments`) and hidden behind `/nc/config/node?view=web` with no sidebar entry.

## 2. Three-Tier Control-Plane Boundary Matrix (Industry Grounded)
- **Tier 1 (Implicit Auto-Managed Invariants)**: `/nc/` console anti-lockout guard, port 80 `/.well-known/acme-challenge/` + `301` HTTPS redirect, single-emission `quic reuseport` per address family, UDS `0660` socket wiring for `SharedHttps` inbounds, `node_safe` query-stripping log format, atomic `nginx -t` + `xray run -test` + RAII `RollbackStack`, non-hijacking WARP RPDB `fwmark 5271`.
- **Tier 2 (Materialized Editable Defaults)**: 3 DMIT Inbounds + 6 Hosts + default Group + Primary/Companion/IP Nginx Sites & Locations (`Network Lab`, `/librespeed/`, `OpenList`) + default WARP/CN routing rules -> all materialized into normal editable/deletable resources (`materialized_builtins` / `materialized_edge`), never resurrected once deleted.
- **Tier 3 (Explicit Visual First-Class Resources)**: Inbounds, Clients (w/ QR & Info modals), Groups, Hosts, Outbounds (w/ WARP + latency test), Routing (3-tab), Xray (multi-tab), **Nginx & Sites** (Virtual Hosts, Locations, Effective Port-443 Route Map, TLS/ACME Certificates, live `nginx.conf` preview + `nginx -t` reload), Nodes, Panel Settings, Operations.

## 3. Break-Glass Safety Gate
- `nodectl-rescue.service` (`pre-release-rescue` feature, documented in `docs/operations.md`) remains active throughout `0.x` evolution; disable only after final perfected release sign-off.

## 4. Wave Execution Log & Empirical Receipts
- **Wave 1 (`v0.30.0`, `1c6e904`) — COMPLETED & LIVE VERIFIED**:
  - **Backend (`a1ae56fa`)**: Fixed fresh-setup materialization desync, populated explicit REALITY `target`/`server_names`, gated legacy `validate_with_policy` on `!materialized_builtins`, added immutable `Secrets.master_seed` (with legacy pinning on `rotate_reality_keys`), added `POST /catalogue/keygen` (7 crypto kinds), fixed Egress WARP active-state parity, included `nodectl-proxy-access` in Operations Services, and added structured `HealthCheck.{check_id,params}`. Audited by `rust-arch-auditor` (Neon High); P1/P2 fixed.
  - **Console (`bc82974` + `16a0f58`)**: Fixed route-transition abort/blank-DOM lifecycle, Hosts 1280px clipping, Inbounds layout + Client Popover + More menu, `/nc/access/share` breadcrumb, Overview health-check Chinese localization, Secrets write-only copy, and `ResizeObserver` rAF guards; delivered Clients status filter pills + sort + 1-click QR/Info modal, 3-tab Routing (`Basic/Rules/Tester`), and global `Ctrl+K` Command Palette. Audited by `console-craft-reviewer` (Neon High); P0/P1 fixed.
  - **Round 1 Live VPS Upgrade (`v0.29.0 -> v0.30.0`)**: PASS (Cosign OIDC verified, 0 HTTP 4xx/5xx; caught 1440px expanded-sidebar overflow on Inbounds/Hosts/Secrets and breadcrumb `/nc/` prefix -> fixed in Wave 2/3).
- **Wave 2 & Wave 3 (`v0.31.1`, `b24f464` + skills `818de7d`) — COMPLETED & LIVE VERIFIED**:
  - **Backend (`af94ddc4` + `198d367`)**: Added `nodectl-contracts::edge` (`EdgeConfig`/`EdgeSite`/`EdgeLocation`/`EdgeBackend` zero-directive-injection model + `Effective443RouteMap` + idempotent `adapt_legacy_v1_to_edge`) & `Config.xray`; unified `TEMPLATE_VERSION = "8"` `edge_compile.rs` preserving byte-identical `v1`–`v7` snapshot parity; evolved `nodectl-dom-web-services` with 4 OpenAPI endpoints (`GET /web/nginx/overview`, `POST /web/nginx/sites/commit`, `GET /web/nginx/rendered`, `POST /web/nginx/test`); added `POST /catalogue/egress/probe` bounded async latency prober. Audited by `rust-arch-auditor` (Neon High); P1/P2 hardened (blocked port `10085` Xray StatsService, blocked IPv4-mapped IPv6 SSRF, enforced `/nodes/` collision on `IpDefault`, RAII temp-file guard before write).
  - **Console (`d42909d2` + `d07fcd8c` + `b6447ef7`)**: Built 4-tab **Sites & Nginx (`/nc/web/sites`)** (`Virtual Hosts & Routes` + `SiteEditorDrawer` | `Effective Port-443 Route Map` | `TLS & Certificates` | `nginx.conf Preview & nginx -t`), 3-tab **Xray Workbench (`/nc/system/xray`)** (`Basic` | `DNS` | `Advanced JSON` 5 slices), **Inbound 6-tab Editor 1-click server keygens + 4-slice JSON preview**, **Egress live latency probe (`Test` / `Test All`)**, and Wave 3 polish. Audited by `console-craft-reviewer` (Neon High); P0/P1/P2 fixed (`type="textarea"` on hostnames, `onSiteKindChange`, commit job failure check, 1280px/1440px column budgets, unmount guards).
  - **Skill Codification (`818de7d`)**: Distilled `.agents/skills/nginx-edge-and-3tier-boundaries/SKILL.md` and synchronized `AGENTS.md` index (`doccheck` 0 issues, agent hooks 6/6 pass).
  - **Round 2 Live VPS Upgrade (`v0.30.0 -> v0.31.1`) & Side-by-Side QA**: **PASS**
    - GitHub Actions (`Backend Verification`, `Console Verification`, `Docs & Governance Gates`, `Verified release v0.31.1`): 4/4 **SUCCESS**.
    - Live VPS online signed upgrade (`v0.30.0 -> v0.31.1`, Cosign v3.1.3 + GitHub OIDC): **PASS** (`post-update doctor checks passed`).
    - `1440×900` expanded-sidebar walkthrough: **0px horizontal table overflow** across `/nc/web/sites`, `/nc/access/inbounds`, `/nc/access/hosts`, `/nc/system/secrets`; **0 HTTP 4xx/5xx errors**; live `nginx -t` on VPS returned `ok: true, exit_code: 0, duration_ms: 24ms`; live server keygens (`X25519`, `VLESS-Enc`, `ShortId`, `UUID`) returned HTTP 200 and populated live keys; live Egress `direct` probe returned HTTP 200 (`0 ms`); all 3 materialized DMIT inbounds and all 3 materialized Nginx sites render as equal editable rows with zero locks; break-glass rescue plane (`pre-release-rescue`) remains intact in `0.x` builds.
