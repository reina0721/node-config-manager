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

1. **Single-Lifecycle Direct Bootstrap + One-Click Setup**:
   - `install.sh` is reduced to a pure verified POSIX installer (Cosign OIDC + SHA-256 + ELF + atomic binary install) that delegates all Day-0 and upgrade orchestration to `nodectl bootstrap --archive <verified-archive>`.
   - `NodePhase` (`Uninitialized | Provisioning | Active | RecoveryRequired`) is the single authoritative lifecycle state machine in `nodectl-contracts`. On `Uninitialized` hosts, `nodectl bootstrap` selects `443` when free (fallback `9443`), provisions a bootstrap TLS cert via Q1 `HostProvisionerPort`, starts `nodectl-admin` (serving HTTP/HTTPS via `nodectl-dom-admin::server` with typed `OriginPolicy`), and issues a 30-minute single-use `#claim=` token (`POST /nc/api/setup/claim`), eliminating manual 64-hex token copy-paste.
   - Node configuration and provisioning run through a 5-step `SetupPort` pipeline (`config -> dependencies -> dns_tls -> render_verify -> cutover`) tracked in `JobRunner` (`steps: Vec<JobStep>`) with automatic fresh-input rollback on failure, exposed through both Web `/nc/setup` and CLI `nodectl setup --domain <domain> --execute`. Preset wizard defaults (`PresetDescriptor.wizard_defaults`) drive domain derivation with zero hardcoded frontend assumptions.
2. **Latest Clash/Mihomo & Xray-core v26.12.22 Alignment**:
   - Pin `xray` to `v26.12.22`, `mihomo` to `v1.19.36`, `sing-box` to `v1.14.12`, `usque` to `v5.0.0`, `acme.sh` to `3.1.8`, and `geodata` to `202612290344`.
   - Emit flat Xray v26.12+ client outbound `settings` (with backward-compatible reader support for legacy `vnext`), explicit `"minClientVer": ""` in server `realitySettings`, `chrome`-only REALITY fingerprint with `support-x25519mlkem768: true`, and complete Mihomo `xhttp-opts` / `ws-opts` / `alpn` / `encryption` / `flow` / `mihomo-weighted` exports.
3. **Retire Client Application Production**:
   - Physically remove `clients/` and `.github/workflows/windows-adapter.yml`, simplifying `.github/workflows/release.yml` to Linux control-plane + pure-static console releases.

## Consequences

- Fresh deployments complete script installation in seconds without interactive TTY blocking; domain initialization takes one form or one CLI flag.
- Latest Clash Verge Rev, FlClash, Clash Party, and Mihomo v1.19.36 clients work out-of-the-box with exported subscriptions while existing `node.toml` deployments retain 100% of their settings and keys on upgrade.
- Release pipelines drop Windows Tauri/NSIS build latency and GPL-3.0 client distribution coupling.
