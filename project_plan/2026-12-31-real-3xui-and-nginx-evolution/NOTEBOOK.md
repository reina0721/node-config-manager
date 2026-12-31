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

## 4. Wave Execution Log
- **Wave 1 (In Progress -> `v0.30.0`)**:
  - **Architect (Neon High)**: Locking `v0.31.0` Nginx `EdgeSite`/`EdgeLocation`/`Effective443Route` four-quadrant Rust+OpenAPI+Console contract spec.
  - **Backend Coder 1 (Neon Medium, branch)**: Fix all 5 un-welding/desync bugs + immutable `master_seed` + `POST /catalogue/keygen` + Egress WARP parity + `nodectl-proxy-access` unit visibility + Health Check i18n codes + Secrets reveal/audit.
  - **Console Coder 1 (Neon Medium, branch)**: Fix all 10 live `v0.29.0` console bugs (route-switch blank/stale DOM, Hosts 1280px clipping, Inbounds layout, breadcrumb, Overview i18n, Secrets UI, ResizeObserver) + Clients QR/Info Modal + Status Filter Pills + Sort + Routing 3-tab (`Basic/Rules/Tester`) + Global `Ctrl+K` Command Palette.
- **Wave 2 (Queued -> `v0.31.0`)**:
  - Backend + Console Nginx Visual Edge Gateway (`EdgeSite` / `EdgeLocation` / `Effective443Route` / `nginx.conf` preview + `nginx -t` test + consolidated TLS/ACME Certificates) + 6-tab Inbound Editor 1-click Keygen UI + Xray Multi-Tab Workbench + Egress Latency Test.
- **Wave 3+ (Iterative Side-by-Side QA & Polish)**:
  - Live VPS upgrade -> side-by-side real 3x-ui vs nodectl browser audit -> nitpick & fix loop until zero rough edges.
