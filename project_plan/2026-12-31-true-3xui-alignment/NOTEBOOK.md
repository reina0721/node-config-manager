# nodectl True 3x-ui Alignment & Unwelded Default Architecture Notebook

Compact living ledger for the `v0.29.x` alignment cycle. Keep entries short, empirical, and sanitized (zero real host IPs, domains, or credentials).

## 1. Mission & Core Empirical Questions
- **Q1**: In latest `MHSanaei/3x-ui`, how are navigation, inbounds table, inbound/client modals, external proxy / reverse-proxy TLS-to-UDS, subscriptions, Xray routing/outbounds, and settings actually modeled & rendered? How would our DMIT default topology look in real 3x-ui?
- **Q2**: Why are our current default inbounds welded-in (`BuiltinInboundPatch` + hardcoded template rendering vs `managed_inbounds`)? Does real 3x-ui weld defaults? If not, eliminate dual-track welding so preset-materialized resources are 100% standard editable/deletable resources.
- **Boundary**: Align product UX, config model, & interactions faithfully to real 3x-ui while naturally integrating our existing superpowers (Nginx 443 web/camouflage, ACME/DNS, independent WARP/CN-WARP, multi-node fleet, transactional rollback/releases, `/nodes/` share portal, TOTP 2FA, break-glass rescue, signed self-update). Ground Rust backend architecture in Stalwart & proven OSS patterns while preserving 4-quadrant Cargo DAG, 5-layer Console, and backward-compatible one-way doors.

## 2. Break-Glass Safety Gate
- Pre-release rescue plane (`nodectl rescue-init`, `nodectl-rescue.service`, 5 allowlisted endpoints, `pre-release-rescue` feature gate) is documented in `docs/operations.md` and active in `0.x` builds. Keep enabled until final sign-off; never push unverified builds to live VPS.

## 3. Research Findings (Phase 1 Completed — Empirical Primary-Source Facts)
- **3x-ui `v3.13.5` (`MHSanaei/3x-ui` React 19 + TS)**:
  - **Zero welded inbounds**: Fresh DB has 0 rows; every inbound is an equal row (`Enable` switch, full 6-tab modal `Basic|Protocol|Transport|Security|Sniffing|Advanced JSON`, `Clone`, `Delete`, Client count pills, attached Host chips).
  - **Flat 1-click object-noun sidebar**: `Overview`, `Inbounds`, `Clients`, `Groups`, `Nodes`, `Hosts`, `Outbounds`, `Routing`, `Settings`, `Xray`, `API Docs`.
  - **DMIT topology in real 3x-ui**: 3 ordinary rows in `/inbounds` (UDS XHTTP `port=0 security=none`, UDS WS `port=0 security=none`, 8443 REALITY `security=reality`) + `/hosts` edge projections overriding `security="tls"` on `:443` + `/clients` M:N + `/outbound` & `/routing`. (3x-ui lacks Nginx 443/ACME/non-hijacking WARP/fleet rollback — those are our unique superpowers to fuse cleanly.)
- **Backend Dual-Track Root Cause (`backend/crates/`)**:
  - `nodectl-render/src/engine.rs` hardcodes 3–4 welded inbounds (`vless-xhttp`, `vless-ws`, `vless-reality`, `vless-reality-ipv6`) + `base_transports` Nginx UDS routes; `nodectl-dom-catalogue` appends an incomplete `managed-*` track (missing streamSettings/REALITY/TLS/PQ/IPv6/hardened Nginx UDS directives and broken device `transit_uuid` on custom inbounds).
  - Fix: `catalogue.materialized_builtins: bool` + idempotent `adapt_legacy_v1_to_catalogue` + unified `Inbound -> XrayInboundJson/NginxLocation` compiler in `nodectl-render` + `Secrets.inbounds` map. Historical `verify_release` (v5/v6) remains byte-identical; deleted/disabled defaults never resurrect once `materialized_builtins == true`.
  - Stalwart insights: discriminated-union/self-contained resource records over flat sparse `Option<T>` bags; `arc-swap` lock-free snapshots for high-QPS readers; shrink `nodectl-contracts` mutation gravity.
- **Live `v0.28.2` Baseline**:
  - Healthy (`10/10` checks, `8/8` services), 3 welded core inbounds (locked, non-deletable) + 1 custom `cf1` (0 hosts -> silently omitted), 6 seeded hosts, 1 client (`alice`), 4 built-in outbounds.
  - UX bugs: 1440px horizontal table overflow hiding `启用`/`操作`, `域名与 TLS` buried inside `路由与出站`, Overview duplicate CPU/service cards, stacked alert banners, `[REDACTED]` pre-filled in Cloudflare Token input, raw `604800s`, blank async flashes.

## 4. Architecture & Wave Log (`v0.29.0` Blueprint)
- **Wave 1A (Contracts + Preset + Unified Render — Coder 1A, Neon Medium)**:
  - `Catalogue.materialized_builtins: bool` (default `false`), `seed_inbound_uuid("xhttp"|"ws"|"reality")`, `Inbound` self-contained fields (`tag`, `uds_socket`, `reality_server_names`, `reality_target`, `xver`, `listen`, `sniffing_override`, `route_only`, `stream_extra`), `Secrets.inbounds: BTreeMap<Uuid, InboundSecret>`.
  - `adapt_legacy_v1_to_catalogue` & `materialize_legacy_v1_into_catalogue`: fresh presets write `materialized_builtins = true` with 3 real `Inbound` + 6 real `Host` entries; existing VPS transparently adapts on read and flips `materialized_builtins = true` on first write (deleted/disabled defaults never resurrect).
  - `TEMPLATE_VERSION = "7"` unified `Inbound -> XrayInboundJson + NginxLocation` compiler in `nodectl-render/src/inbound_compile.rs` (preserves v1–v6 byte-identical `verify_release` SHA-256 parity!).
- **Wave 1B (Domains + Assembly + OpenAPI/Surface/SDK Sync — Coder 1B, Neon Medium)**:
  - `nodectl-dom-catalogue`: skip duplicate v7 rendering, return `builtin_inbounds: vec![]` & `using_implicit_hosts: false` once adapted.
  - Device `transit_uuid` injected across ALL enabled VLESS inbounds (`nodectl-dom-proxy-access` + `nodectl-dom-share`).
  - Generic `*-ipv6` traffic alias in `HostTrafficMeter`; sync `node.schema.json`, `final-openapi.json`, `surface-lock.json`, `console/sdk/generated/openapi.d.ts`, and split i18n overlay seam (`shell`, `access`, `infra`).
- **Wave 2 (Console True 3x-ui Alignment — 3 Parallel Coders, Neon Medium)**:
  - **Coder 2A**: Flat 1-click 3x-ui sidebar (`workspace`/`proxy`/`infra`), Overview deduplication, Panel Settings (`[REDACTED]` & `604800s` hygiene).
  - **Coder 2B**: Unified Inbounds table (zero locked `核心`, real `Enable`/`Clone`/`Delete`, Client count pills, zero 1440px overflow), **6-tab 3x-ui Inbound Editor Drawer**, real Hosts table, streamlined Clients & Groups.
  - **Coder 2C**: Inline Outbounds/WARP controls, Routing + Tester, Xray JSON inspector, `Sites & TLS` consolidation, `DkAsyncBoundary` skeletons & banner declutter.
- **Wave 3 (Adversarial Audit + Release `v0.29.0` + Live VPS Upgrade + Browser E2E)**:
  - `rust-arch-auditor` (Neon High) audited `f99fc98`: caught 1 P0 (`uds_socket` SSRF prefix allowlist + uniqueness), 3 P1s (skip disabled inbounds in all profile/Mihomo/share exports; zero host resurrection when `materialized_builtins && hosts.is_empty()`; `seed_default_hosts` surviving-inbound check + canonical UUID remap), and 4 P2s -> all 8 fixed by Coder 1C with regression unit tests (`cargo test --workspace --locked`, `clippy -D warnings`, `arch-check`, `schema-check`, `openapi-check`, `surface-check`, `doccheck` all PASS).
  - `console-craft-reviewer` (Neon High) audited Wave 2 console rebuild: 0 P0, 1 P1 (`DkIconButton` `size="sm"` + column width math in `hosts.vue`/`inbounds.vue`/`clients.vue`), 2 P2s (`routing.vue` simulator fallback order + `trafficApi.ts` default) -> all fixed, `pnpm --dir console run verify` 100% PASS (9/9 arch tests, 14/14 unit tests, static build 492 kB gzip).
  - **Live `v0.29.0` (`a365cc9`) Release & E2E Sign-Off**:
    - GitHub Actions CI (`Backend Verification`, `Console Verification`, `Docs & Governance Gates`) + `Verified release v0.29.0` (`x86_64`, `aarch64`, Cosign OIDC, 8 assets) + local 4-profile `cold-check` (4/4): **PASS**.
    - Live VPS online signed upgrade (`v0.28.2 -> v0.29.0`): **PASS** (`post-update doctor checks passed`, 8/8 systemd services healthy).
    - Full `1440×900` expanded-sidebar browser E2E walkthrough: **PASS** — 0 console errors, 0 unexpected HTTP 4xx/5xx; flat 1-click 3x-ui sidebar (`代理核心` / `节点与系统`); all 3 materialized DMIT default inbounds render as equal first-class rows (zero `核心` lock, real `Enable` switches, `Edit`/`Clone`/`Share`/`Delete`, 6-tab 3x-ui Inbound Editor with 15 editable controls & 0 disabled controls); all 6 Hosts render as real editable rows (zero ghost banner); **0px horizontal table overflow** across Inbounds/Hosts/Clients (`1117.375px === 1117.375px`); compact Clients gateway strip with `7 天` TTL; Xray 4-tab JSON slice inspector; `Sites & TLS` consolidated with zero literal `[REDACTED]` pre-fill; pre-release break-glass rescue plane remains intact in `0.x` builds.
