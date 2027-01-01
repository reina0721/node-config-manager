# Orthogonal 3x-ui Alignment & UX Overhaul — Living Notebook

Concise empirical ledger tracking alignment between real `3x-ui v3.9.0`, upstream `Xray-core v26.12.22`, `Stalwart` factored-capability patterns, and `nodectl` (`v0.36.0` -> `v0.37.0+`).
Sanitized: zero real IPs, domains, or credentials.

## 0. Baseline & Break-Glass Gate
- **Starting commit**: `5a29403` (`v0.36.0` live on VPS).
- **Break-Glass**: `nodectl-rescue.service` (`pre-release-rescue`, `docs/operations.md`) remains ARMED throughout `0.x`. Do NOT disable until final perfect sign-off.
- **Prior Waves (`v0.35.0`–`v0.36.0`)**: Added 15 protocols, 6 transports, Sockopt, Sniffing, ECH/ML-DSA-65 keygens, Global Xray workbench, Outbounds/Routing depth, and Sites/Nginx controls — **but left hardcoded `Stack` combo whitelists in `nodectl-contracts`, critical plaintext exporter bugs in `nodectl-render`, and scrambled/non-3x-ui UI flows in `console/`**.

## 1. Empirical Root Causes Found (Phase 1 Four-Way Audit)

### A. Backend Artificial Locks (`nodectl-contracts` & `nodectl-render`)
1. **Hardcoded 20-item `Stack` whitelist (`catalogue.rs:307-451`)**:
   - `SHARED_WS` forces `ws` to `Listener::SharedHttps + Security::Tls` only (impossible to create standalone `vless/vmess/trojan + ws + none` or `ws + tls` on a custom port!).
   - `SHARED_XHTTP` forces `xhttp + tls` to `SharedHttps` (no dedicated `xhttp + tls`, no `xhttp + none`, no `vmess/trojan + xhttp`).
   - `raw + none`, `grpc + none`, `httpupgrade + none` banned for `vless`/`vmess`/`trojan`.
   - `trojan` artificially locked to `raw/grpc + tls` only (missing `ws`, `xhttp`, `httpupgrade`, `none`, `reality`, `shared-https`).
   - `Listener::Fallback` locked to `trojan` only (missing `vless`).
2. **Over-strict Inbound & Host validation**:
   - `Dedicated` port collision checks `port` globally instead of `(listen_ip, port)`.
   - `Dedicated` paths forced through `config::route()` (2 segments, banned keywords) instead of allowing `/ws`, `/xhttp`, `/`.
   - `uds_socket` banned on `Dedicated` (preventing 3x-ui-style UDS with `port = 0`).
   - `Host.addresses` lacks per-address `:port` / `[ipv6]:port` support, and `Host.port` forbids `0` (inherit inbound port).
   - `Host::resolve_security` forbids `HostSecurity::Tls` over `Raw + None` and forbids `HostSecurity::None` over `Tls`.
   - `Catalogue::resolve_inbound_target` sets `default_sni = ""` for `Security::None` inbounds, causing empty `serverName: ""` when a `Host` overrides `security = tls` with blank `sni`.
3. **Critical Compiler & Exporter Bugs (`nodectl-render`)**:
   - `mihomo_node` (`client_export.rs:119`) hardcodes `"tls": true` for VLESS even on `security == "none"`.
   - `mihomo_transport` (`client_export.rs:67-99`) unconditionally injects `alpn` on plaintext.
   - `share_uri.rs:536-546` Trojan URI hardcodes `security=tls` and omits `ws`/`xhttp`/`httpupgrade`/`authority`.
   - `inbound_compile.rs:315-317` & `engine.rs:902-907` emit `flow: "xtls-rprx-vision"` without gating on `Raw && (Tls | Reality)`.
   - `inbound_compile.rs:1112-1122` drops `Grpc` in `compile_nginx_transports_at`.
   - `engine.rs:845-851` emits wrong default ALPNs for `httpupgrade` (`["http/1.1"]`), `grpc` (`["h2"]`), `hysteria` (`["h3"]`), and emits empty `Host: ""` headers on plaintext.
   - `render_profiles` & `expand_explicit_mihomo_hosts` return empty when `m.hosts.is_empty()` under `materialized_builtins == true`.
   - Multi-address `Host` multiplies Mihomo SWRR weight by `addresses.len()`.

### B. Console UX Divergences vs. Real `3x-ui v3.9.0`
1. **Inbounds (`InboundEditorDrawer.vue`)**:
   - Splits `listener`/`protocol`/`transport`/`security` across 4 tabs with silent cross-tab `snapToValidCombination()` hijacking (`ws` forces `shared-https` + `tls`; switching to `dedicated` silently overwrites `security` to `reality`!).
   - Defaults new inbound to `shared-https` (443) instead of standalone `dedicated` port with random port & `security = none`.
   - Leaves `Listen IP` visible on `shared-https` and gives zero Nginx TLS explanation on `Security` tab.
2. **Hosts (`HostEditorDrawer.vue`)**:
   - Un-tabbed 34-field mega-scroll instead of 3x-ui's crisp 4 tabs (`基本` / `安全` / `高级` / `Clash (Mihomo)`).
   - No multi-address chip/tag input with optional `:port`; plain free-text `node` instead of dropdown; destructive watchers wiping `port`/`alpn`/`hostHeader`; silent `|| 443` coercion; misleading `"TLS 1.3"` label.
3. **Full-Panel & Table Overflow**:
   - All 4 primary tables (`入站`, `客户端`, `主机`, `站点与 Nginx`) clip rightmost `启用`/`操作` columns at `1015px` viewport.
   - `Clients` & `Groups`: missing `全选`/`全部清除` on checklists, legacy `Device Claim` noise, missing quota/expiry presets.
   - `Outbounds`: 1,692-line un-tabbed drawer, free-text `uTLS`/`ALPN`/`TCP Congestion`, stream fields leaked onto non-stream protocols.
   - `Routing`: `domainStrategy`/`domainMatcher` stranded in `Xray`, rules hidden behind `基本路由`, no quick geosite/geoip chips or multi-port string input.
   - `Xray`: misleading `Xray Snapshot` nav label, disabled DNS/FakeDNS fields stay active.
   - `Panel Settings`: 1,125-line un-tabbed scroll mixing Subscription, Security, Audit, and internal Microkernel DAG.
   - `Sites / Nginx`: `443 伴生 Web 服务` switch has no visual effect on sites table; no warning when Nginx is inactive or global HTTP/3 is off; `attach_shared_inbounds` shows no attached count.

## 2. Wave Plan & Progress
- **Wave 1 + 2 Combined (`v0.37.0`) — IMPLEMENTED, AUDITED (Neon High) & LOCALLY VERIFIED**:
  - `[DONE]` **B1 (Backend, `0034d16` + `ad60cba`)**: Stalwart axis-factored `ProtocolCapabilityMatrix`, orthogonal `Inbound`/`Host` validation (`addr:port` chips, `port=0` inherit, relaxed `HostSecurity`, UDS on `Dedicated`), all `nodectl-render` compiler/exporter fixes, plus all 5 `rust-arch-auditor` P1/P2 fixes (`Vision` dual gate, `SharedHttps` `Same->Tls`, URI default ALPN, gRPC `host_header`, `synthesize_direct_host` ALPN).
  - `[DONE]` **C1 (Console Inbounds, `7e16f14`)**: 3x-ui-aligned `InboundEditorDrawer` (protocol on Basic, default standalone port + `none`, zero silent hijacking, `Sockopt` Cloudflare real-IP preset, Nginx 443 boundary clarity, zero 1015px overflow).
  - `[DONE]` **C2 (Console Hosts, `0b855f2`)**: 3x-ui-aligned 4-tab `HostEditorDrawer` (`基本`/`安全`/`高级`/`Clash`), true multi-address `:port` chip input (`HostChipInput`), node dropdown, zero destructive watchers, zero 1015px overflow.
  - `[DONE]` **C3 (Console Clients/Groups/Outbounds/Routing, `e078bd4`)**: 3x-ui alignment + overflow fixes.
  - `[DONE]` **C4 (Console Xray/Panel/Sites-Nginx, `a42086a`)**: 3x-ui alignment + clear Nginx show/hide boundaries + overflow fixes.
  - `[DONE]` **`console-craft-reviewer` P1/P2 fixes**: `SharedHttps + none + Same -> tls` in `HostEditorDrawer`/`hosts.vue`, `grpc` added to `supportsHostHeader`, `HostChipInput` reset + distinct invalid-address banner, Dedicated UDS endpoint label, XFF placeholder, `sticky: 'right'` on `egress.vue`/`routing.vue`.
- **Live Dual-Panel Adversarial QA (`v0.37.0 -> v0.37.1 -> v0.37.2`) — PASS**:
  - `v0.37.0` (`6c21e33`) live upgrade caught legacy `v0.34–v0.36` on-disk `flow = "vision"` compatibility during `verify_binary` -> fixed in `v0.37.1` (`afe68c7`) while keeping strict compiler/exporter gating.
  - `v0.37.1` live VPS upgrade (`v0.36.0 -> v0.37.1`) succeeded with Cosign OIDC verification & post-update doctor checks; verified **0 HTTP 4xx/5xx**, **0 JS errors**, Cloudflare CDN port `8080` plaintext `vless + ws + none` + multi-address `:port` chip Hosts, standalone TLS (`2053`), direct REALITY (`2443`), Nginx 443 shared boundary, and full-panel 3x-ui alignment across all 9 pages.
  - `v0.37.1` live QA caught 2 defects (new Host pre-checking `h3,h2` ALPN on `ws + tls`, and `/nc/access/hosts` `1015px` sticky actions overlap) + 2 UX nits -> fixed in `v0.37.2` (`6e072b9`).
  - `v0.37.2` live VPS upgrade (`v0.37.1 -> v0.37.2`) & regression QA **PASSED**: **0 HTTP 4xx/5xx**, **0 JS errors**, Cloudflare CDN `vless+ws+none:8080` + multi-address `:443`/`:8443` TLS override Host auto-exported exact **`alpn=http%2F1.1`** + `security=tls` + `sni` + `host` + `path=%2Fws`; `传输路径 (Path)` dedicated label & `shared-https` clean Nginx TLS banner verified; all 8 systemd units (`xray`, `nginx`, `nodectl-admin`, `nodectl-share`, `usque-warp`, `usque-cn`, `librespeed`, `openlist`) healthy after QA cleanup; final 8px `actions` width bump (`148px`) committed on `main`; break-glass `pre-release-rescue` remains ARMED for `0.x`.
  - Durable design rules & live QA checklist codified in `.agents/skills/proxy-panel-resource-modeling/SKILL.md` (`45a5f2e`).
