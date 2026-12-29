# ADR-0004: Direct Script Deployment, Minimal Setup Initialization, Client Retirement, and Clash/Xray Protocol Alignment

- **Status**: Accepted
- **Date**: 2026-12-29

## Context

1. **Bloated Terminal Setup**: Running `install.sh` previously forced a multi-step interactive terminal wizard (`nodectl deploy --wizard`) prompting for over a dozen configuration items (subdomains, aliases, IPs, ports, WARP, CN WARP, companion web services, distribution, DNS, ACME, and terms) before the control plane was even installed.
2. **Latest Clash / Mihomo & Xray Compatibility**:
   - Upstream `Xray-core v26.12.22` removed legacy nested `settings.vnext` / `settings.servers` structures in client outbounds and tightened REALITY handshake verification.
   - Upstream `MetaCubeX/mihomo v1.19.36` still reports REALITY client version `1.8.2` (`component/tls/reality.go`) and strips `X25519MLKEM768` unless `reality-opts.support-x25519mlkem768: true` is set with a PQ-capable fingerprint (`chrome`).
   - Fresh nodes with forced ML-KEM-768 VLESS Encryption could lock out Clash clients without post-quantum VLESS encryption support.
3. **Client App Maintenance Burden**: Building and signing a forked Windows Clash Verge Rev installer (`clients/clash-verge` + `windows-adapter.yml`) coupled GPL-3.0 desktop packaging to server releases even though standard Mihomo/Clash subscriptions already work natively across upstream Clash clients.

## Decision

1. **Direct Script Deployment + Minimal Setup Dual Entry**:
   - `install.sh` defaults to direct verified deployment: installs `nodectl` + pure-static `/nc/` console assets, initializes a one-time admin token on fresh hosts, and starts `nodectl-admin` in bootstrap mode with zero interactive questionnaire.
   - Node configuration and secrets are initialized via a unified `SetupPort` (`nodectl-contracts` narrow trait implemented by `nodectl-dom-deploy`, injected into `nodectl-dom-admin` by `nodectl-assemble`), exposed through both Web `/nc/setup` (`GET /nc/api/setup/status`, `POST /nc/api/setup/initialize`) and CLI (`nodectl setup --domain <domain> --execute`).
   - Setup collects only minimal identity data (domain, with optional overrides); public IPv4/IPv6 are auto-detected and all transport paths, keys, ports, and weights materialize from the default preset. Optional subsystems (WARP, CN WARP, LibreSpeed/OpenList, VLESS ML-KEM Encryption) remain toggleable in the `/nc/` console after initialization.
2. **Latest Clash/Mihomo & Xray-core v26.12.22 Alignment**:
   - Pin `xray` to `v26.12.22`, `mihomo` to `v1.19.36`, `sing-box` to `v1.14.12`, `usque` to `v5.0.0`, `acme.sh` to `3.1.8`, and `geodata` to `202612290344`.
   - Emit flat Xray v26.12+ client outbound `settings` (with backward-compatible reader support for legacy `vnext`), explicit `"minClientVer": ""` in server `realitySettings`, `chrome`-only REALITY fingerprint with `support-x25519mlkem768: true`, and complete Mihomo `xhttp-opts` / `ws-opts` / `alpn` / `encryption` / `flow` / `mihomo-weighted` exports.
3. **Retire Client Application Production**:
   - Physically remove `clients/` and `.github/workflows/windows-adapter.yml`, simplifying `.github/workflows/release.yml` to Linux control-plane + pure-static console releases.

## Consequences

- Fresh deployments complete script installation in seconds without interactive TTY blocking; domain initialization takes one form or one CLI flag.
- Latest Clash Verge Rev, FlClash, Clash Party, and Mihomo v1.19.36 clients work out-of-the-box with exported subscriptions while existing `node.toml` deployments retain 100% of their settings and keys on upgrade.
- Release pipelines drop Windows Tauri/NSIS build latency and GPL-3.0 client distribution coupling.
