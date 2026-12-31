# nodectl Full Protocol & Panel Alignment Living Notebook

Compact, empirical ledger for zero-omission alignment against real `3x-ui v3.9.0`, upstream `XTLS/Xray-core v26.12.22` (`cb0b20ee851d`), `Nginx`, and `Stalwart` patterns.
Sanitized: zero real host IPs, domains, or credentials.

## 0. Baseline & Break-Glass Status
- **Starting commit**: `3fa4cb2` (`v0.34.0` live on VPS, Wave E completed).
- **Pinned upstreams (`backend/versions.lock.toml`)**: `Xray-core v26.12.22`, `mihomo v1.19.36`, `sing-box v1.14.12`, `usque v5.0.0`, `nginx` (TLSv1.3 + http_v2 + http_v3).
- **Break-Glass Rescue Plane**: `nodectl-rescue.service` (`pre-release-rescue`, `docs/operations.md`) stays ARMED throughout `0.x`; disable only after final sign-off.

## 1. Confirmed Upstream-Removed / Deprecated in `Xray-core v26.12.22` (Primary-Source Citations)
Do NOT blindly copy these legacy fields from old panels; reject with structured `ErrorCode` where applicable:
1. **`h2`/`h3`/`http` transport**: HARD-REMOVED (`infra/conf/transport_internet.go:34-35`, replaced by XHTTP `stream-one` H2/H3).
2. **`quic` transport**: HARD-REMOVED (`infra/conf/transport_internet.go:36-37`, replaced by XHTTP `stream-one` H3).
3. **`domainsocket` transport**: HARD-REMOVED (`infra/conf/transport_internet.go:44-45`; UDS uses `inbound.listen = "/path.sock"`).
4. **`security: "xtls"`**: HARD-REMOVED (`infra/conf/transport_internet.go:133-134`).
5. **`tls.allowInsecure`**: HARD-REMOVED (`infra/conf/transport_security.go:299-301`, replaced by `pinnedPeerCertSha256` & `verifyPeerCertByName`). **Action**: stop emitting `allowInsecure` into Xray v26 configs!
6. **`tls.echForceQuery`**: REMOVED (`infra/conf/transport_security.go`).
7. **`vmess.alterId` & `vmess.detour`**: REMOVED (`infra/conf/vmess.go:17-57`).
8. **`shadowsocks` `"none"` cipher & `ivCheck`**: REMOVED (`infra/conf/shadowsocks.go:17-49`).
9. **`wireguard.workers` & `wireguard.domainStrategy`**: REMOVED (`infra/conf/wireguard.go:53-63`).
10. **`kcp.congestion`, `readBufferSize`, `writeBufferSize`, `kcp.header`/`seed`**: REMOVED/DEAD in `KCPConfig` (`infra/conf/transport_method.go:468-513`); `header`/`seed` moved to **`streamSettings.finalmask.udp`** (`type: "mkcp-legacy"`).
11. **`inbound.allocate`**: REMOVED (`infra/conf/xray.go:110-118`).
12. **`outbound.proxySettings` & `outbound.mux`**: `proxySettings` HARD-REMOVED (`xray.go:284-286` -> `sockopt.dialerProxy`); `mux` IGNORED (`xray.go:336-338` -> `settings.multiplex` on VLESS/VMess).
13. **Global `reverse` & global `transport`**: HARD-REMOVED (`xray.go:536-538, 577-579`).
14. **VLESS inbound `flow: "xtls-rprx-vision-udp443"`**: Outbound-only (`vless.go:35-38, 56-62, 206-210`); inbound accepts strictly `""` or `"xtls-rprx-vision"`.

## 2. Verified Gap Matrix (Real `3x-ui v3.9.0` + `Xray-core v26.12.22` vs `nodectl v0.34.0`)

### Wave F (`v0.35.0`) — Full Protocol / Transport / Security / Sniffing / Sockopt Alignment + Compiler Fixes + Viewport Fixes
1. **Stalwart-Inspired Backend `ProtocolCapabilityMatrix`** (`nodectl-contracts` -> OpenAPI): single source of truth for allowed transports, allowed securities per transport (REALITY strictly `raw|xhttp|grpc`), Vision flow eligibility, Fallbacks eligibility, listen-mode constraints, and exporter support.
2. **Protocol-Specific Inbound Settings** (typed backward-compatible optional sub-configs on `Inbound`, compiled to `xray.json` / daemons & exported to subscriptions):
   - `vless`: `flow` (`""`|`"xtls-rprx-vision"`), `decryption` (ML-KEM-768 / X25519PQ), `testseed` (`[u32; 4]`), `fallbacks[]` (`name`, `alpn`, `path`, `dest`, `xver`, forbidden when `decryption != "none"`).
   - `vmess`: `default_level`.
   - `trojan`: `fallbacks[]`.
   - `shadowsocks` & `shadowsocks-2022`: persisted `ss_method` (all 7 Xray v26 ciphers: 3 SS-2022 + 4 AEAD), `ss_network` (`tcp,udp`|`tcp`|`udp`).
   - `wireguard`: `mtu`, `addresses` (CIDR), `reserved` (`[u8; 3]`), `no_kernel_tun`, `remote_dns`, `peers[]` (`public_key`, `pre_shared_key`, `endpoint`, `keep_alive`, `allowed_ips`, `email`); **FIX** `compile_xray_inbounds` to use `resolve_inbound_wg_private_key`.
   - `hysteria2`: `udp_idle_timeout`, `masquerade` (`none`|`file`|`proxy`|`string`), `salamander_password`, `udphop_ports`/`interval`, `congestion` (`bbr`|`brutal`|`force-brutal`|`reno`), `brutal_up_mbps`/`down_mbps` -> compiles to Xray v26 `hysteriaSettings` + `finalmask.quicParams` + `finalmask.udp`.
   - `http`: `accounts[]`, `allow_transparent`, `user_level`.
   - `mixed`: `auth` (`noauth`|`password`), `accounts[]`, `udp`, `ip`, `user_level`.
   - `tunnel`: `follow_redirect`, `port_map`, `user_level` + fix `listen`/`sources` compilation.
   - `masque`: `addresses[]`, `mtu`.
   - `tun`: `mtu`, `dns[]`, `user_level`, `auto_system_routing[]`, `auto_outbounds_interface`.
   - `tuic`, `amneziawg`, `mtproto`: typed daemon knobs (`congestion_control`/`zero_rtt`/`alpn`, `jc..h4`/`mtu`/`subnet`, `fake_tls_domain`/`max_connections`/`accept_proxy_protocol`).
3. **Transport Settings + Shared `Sockopt`**:
   - `raw`: `accept_proxy_protocol`, HTTP header obfuscation.
   - `xhttp`: `host`, `headers`, `x_padding_bytes`, `no_grpc_header`, `no_sse_header`, `sc_max_each_post_bytes`, `sc_min_posts_interval_ms`, `sc_max_buffered_posts`, `sc_stream_up_server_secs`, `server_max_header_bytes`, `xmux` (`max_concurrency`, `max_connections`, `c_max_reuse_times`, `h_max_request_times`, `h_max_reusable_secs`, `h_keep_alive_period`).
   - `ws`: `host`, `headers`, `heartbeat_period`, `accept_proxy_protocol`.
   - `grpc`: `service_name`, `authority`, `multi_mode`, `idle_timeout`, `health_check_timeout`, `permit_without_stream`, `initial_windows_size`.
   - `httpupgrade`: `host`, `headers`, `accept_proxy_protocol`.
   - `mkcp`: expose in UI + `mtu`, `tti`, `uplink_capacity`, `downlink_capacity`, `cwnd_multiplier`, `max_sending_window`, `header_type`, `seed` (compiles `header_type`/`seed` into Xray v26 `finalmask.udp` `mkcp-legacy`).
   - Shared `sockopt`: `mark`, `tcp_fast_open`, `tproxy`, `accept_proxy_protocol`, `domain_strategy`, `dialer_proxy`, `tcp_keep_alive_interval`, `tcp_keep_alive_idle`, `tcp_congestion`, `tcp_window_clamp`, `tcp_max_seg`, `tcp_user_timeout`, `tcp_mptcp`, `v6only`, `penetrate`, `interface`, `trusted_x_forwarded_for`.
4. **Security & Sniffing**:
   - `tls`: `server_name`, `alpn`, `min_version`, `max_version`, `cipher_suites`, `curve_preferences` (incl. `X25519MLKEM768`), `reject_unknown_sni`, `enable_session_resumption`, `ech_server_keys`, `cert_file`/`key_file`, `ocsp_stapling`.
   - `reality`: `show`, `min_client_ver`, `max_client_ver`, `max_time_diff`, `spider_x`, `mldsa65_seed` (+ keygen), `limit_fallback_upload`/`download`.
   - `sniffing`: add `fakedns+others` to UI, `metadata_only`, `domains_excluded`, `ips_excluded`.
5. **Critical Compiler/Exporter & UI Bug Fixes**:
   - Enforce `Inbound.expires` in compiler & exporters; wire `fallback_parent` & `fallbacks[]`; fix `Distribution.public_base_url` & `?format=singbox` on `/nodes/sub`; fix Direct Host fallback parity; fix `buildDefaultHostForInbound` (`fingerprint` on `Security::None`); fix `ClientEditorDrawer` `protocol_password` on `device_claim` create; expose `Host.node`; fix all 4 viewport/sticky-column occlusion bugs (`/nc/web/sites`, `/nc/access/clients`, `/nc/access/inbounds`, `/nc/access/hosts`).

### Wave G (`v0.36.0`) — Global Xray Workbench, Outbounds Depth, Routing Depth, Nginx/Panel Polish
1. **Xray Global Config (`/nc/system/xray`)**: `Log` (`access`/`error`/`dns_log`/`mask_address`), `Policy` (`handshake`/`conn_idle`/`uplink_only`/`downlink_only`/`buffer_size`/per-direction stats), `FakeDNS`, enhanced `DNS` (`client_ip`/`enable_parallel_query`/`use_system_hosts`/`serve_stale`/per-server `timeout_ms`/`final_query`), 4th `Balancers` tab + `Observatory`.
2. **Outbounds (`/nc/traffic/egress`)**: Replace removed `allowInsecure` with `pinned_peer_cert_sha256` & `verify_peer_cert_by_name`; add REALITY outbound fields (`public_key`/`short_id`/`spider_x`/`mldsa65_verify`), `sockopt`, `multiplex`, `WireGuard` outbound, fix `parseOutboundUri.ts` credentials, expose `CnWarp.config_file`.
3. **Routing (`/nc/traffic/routing`)**: `source_ips`, `source_ports`, `users`, `balancer_tag`, Import/Export rules JSON.
4. **Panel Settings, Clients & Sites/Nginx**: Inline `distribution.enabled` toggle + policy access badges on `/nc/system/panel`; `EdgeEdit::SetWebServicesEnabled`, `domain_cert_dir`, `acme_email_configured`, `disable_gzip`/`gzip_override` unification on `/nc/web/sites`; Clients `批量添加` & Inbound JSON Import/Export.

## 3. Wave Execution & Live Dual-Panel QA Log
- **Phase 1 Recon**: COMPLETED (4-way parallel: 5-agent `run_workflow` codebase inventory + real `3x-ui v3.9.0` browser recon + live `nodectl v0.34.0` browser recon + `Carbon Medium` `Xray-core v26.12.22`/`3x-ui`/`Stalwart` primary-source audit).
- **Wave F (`v0.35.0`, `6c43e52`) — COMPLETED, AUDITED & LIVE VERIFIED**:
  - Backend Stage 0 (`13a6446`) + Stage 1 (`57fe712`) + `rust-arch-auditor` P0/P1/P2 fixes (`fb217ac`, 2 P0s + 5 P1s caught & resolved: `mkcp-aes128gcm`/`header-*`, non-stream `streamSettings` omission, `ech_server_keys` moved to `Secrets`, `fallback.dest`/`hy2_masquerade` hardening, `singbox_config_doc_for_client` filter, WireGuard distinct client IP + auto-registered peer, `hy2_udphop` on client exporters).
  - Console Layout Fixes (`c10f916`) + Capability-Driven 6-Tab Inbound Editor (`5502fec`) + `console-craft-reviewer` P1/P2 fixes (`6a94b39`).
  - **Live VPS Upgrade (`v0.34.0 -> v0.35.0`) & Adversarial QA**: Cosign OIDC upgrade PASS; all 15 protocols, 6 transports, `Sockopt`, `Sniffing`, `ML-DSA-65` keygen HTTP 200, and all 4 viewport layout fixes VERIFIED LIVE; caught 4 bare-metal/upstream bugs (`xray tls ech` 2-line stdout format, `http`/`mixed` needing `Security::None`, `domain_cert_dir` `0700` causing `xray.service` `permission denied`, and long keygen label vertical wrap) -> all 4 fixed in `00c4325`.
- **Wave G (`v0.36.0`, `b95ae59`) — COMPLETED, AUDITED & BUILDING FOR FINAL LIVE DUAL-PANEL QA**:
  - Backend G0 (`2aa5f53`) + `rust-arch-auditor` P1/P2 fixes (`0eb2279`): Global Xray `Log`/`Policy`/`FakeDNS`/`DNS`/`Observatory`, Outbounds `allowInsecure` removed + `pcs`/`vcn`/REALITY/`sockopt`/`settings.multiplex`/WireGuard, Routing `source_ips`/`source_ports`/`users`/`balancer_tag`, `distribution.enabled` policy allowlist, `subscription_access`, `cn_warp_defaults`, `MAX_COMMIT_EDITS = 128`.
  - Console G1 (`dbd1b61`) + G2 (`fe56c7d`) + G3 (`64fb80c`) + `console-craft-reviewer` P0/P1/P2 fixes (`a12501a`) + Live QA Hotfixes (`00c4325`).
  - Durable skill codified in `.agents/skills/proxy-panel-resource-modeling/SKILL.md`.
  - **Final Live VPS Upgrade (`v0.35.0 -> v0.36.0`) & Adversarial E2E QA**: **PASS** (Cosign v3.1.3 + OIDC verified, `post-update doctor checks passed`; **0 HTTP 4xx/5xx**, **0 application JS errors**; `Generate ECH` HTTP 200 + `Generate ML-DSA-65` HTTP 200 + stacked keygen layout verified; live plaintext `mixed` inbound `qa-v36-mixed-tmp` compiled into `xray.json` and cleaned up; live dedicated TLS inbound `qa-v36-tls-tmp` restarted `xray.service` cleanly with zero `fullchain.pem` permission errors and cleaned up; `/nc/system/xray` 4 tabs + `xray configuration test passed` HTTP 200; `/nc/system/panel` inline `distribution.enabled` + policy; `/nc/traffic/egress` `pcs`/`vcn`/REALITY/`Multiplex`/`Sockopt`/`WireGuard` live keygen HTTP 200 + `CN-WARP` `config_file`; `/nc/traffic/routing` Outbound/Balancer + `source_ips`/`source_ports`/`users` + JSON Import/Export; `/nc/access/clients` `批量添加`; `/nc/access/inbounds` JSON Import/Export; `/nc/web/sites` `web_services_enabled` + `domain_cert_dir` + `acme_email_configured` + live `nginx -t` HTTP 200 `20ms`; break-glass `pre-release-rescue` remains ARMED for `0.x`).
