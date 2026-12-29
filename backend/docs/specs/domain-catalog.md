# Backend Domain & Crate Catalog

| Layer | Crate | Path | Responsibility |
|---|---|---|---|
| Layer 0 | `nodectl-kernel` | `crates/kernel/nodectl-kernel` | Structured `DomainError` + 27 `ErrorCode`s, atomic writes, flock, rollback stack, `ShutdownCoordinator`, `versions.lock.toml` |
| Layer 0 | `nodectl-contracts` | `crates/kernel/nodectl-contracts` | `Config`, `ValidatedConfig`, `SafetyPolicy`, catalogue/egress models, narrow ports, extension SPI, `utoipa` API DTOs |
| Preset | `nodectl-preset-dmit` | `crates/presets/nodectl-preset-dmit` | Built-in default DMIT optimized preset + provider-neutral `GenericPreset` + colocated `node.example.toml` |
| Q1 System | `nodectl-sys-host` | `crates/system/nodectl-sys-host` | Subprocess runner with timeouts, systemd control, host telemetry, pinned ELF verifier, static file publishing |
| Q1 System | `nodectl-sys-store` | `crates/system/nodectl-sys-store` | Immutable release store, atomic input storage, append-only audit log, backup snapshots |
| Q2 Platform | `nodectl-render` | `crates/platform/nodectl-render` | Deterministic MiniJinja release synthesis, client exports (Xray/Mihomo), external link parser, colocated templates |
| Q2 Platform | `nodectl-tx` | `crates/platform/nodectl-tx` | `Transaction<Unstaged\|Staged\|Applied>` typestate, persistent async `JobRunner`, staged `PlanCache`, HTTP policy |
| Q3 Domain | `nodectl-dom-catalogue` | `crates/domains/nodectl-dom-catalogue` | Multi-inbound protocol catalogue & transport capability contributions |
| Q3 Domain | `nodectl-dom-egress` | `crates/domains/nodectl-dom-egress` | Outbound groups, deterministic routing simulator, DNS & isolated egress contributions |
| Q3 Domain | `nodectl-dom-cn-warp` | `crates/domains/nodectl-dom-cn-warp` | Isolated CN WARP interface, routing table, systemd unit & downgrade floor |
| Q3 Domain | `nodectl-dom-web-services` | `crates/domains/nodectl-dom-web-services` | Optional LibreSpeed & OpenList companion services, assets & Nginx locations |
| Q3 Domain | `nodectl-dom-share` | `crates/domains/nodectl-dom-share` | Loopback `/nodes/` subscription share server, token rotation & SVG QR generation |
| Q3 Domain | `nodectl-dom-fleet` | `crates/domains/nodectl-dom-fleet` | Multi-node HTTPS peer registry, scoped access grants & forwarding |
| Q3 Domain | `nodectl-dom-proxy-access` | `crates/domains/nodectl-dom-proxy-access` | Client CRUD, browser claim enrollment, revocations & downgrade floor |
| Q3 Domain | `nodectl-dom-deploy` | `crates/domains/nodectl-dom-deploy` | Preset-driven initialization, `PromptPort` wizard, render & downgrade-floor aggregation |
| Q3 Domain | `nodectl-dom-admin` | `crates/domains/nodectl-dom-admin` | Axum control-plane router (`/nc/api` + `/admin/api`), session/CSRF/Step-Up auth, static CSP hash installer, OpenAPI 3.1 |
| Q4 Integration | `nodectl-int-infra` | `crates/integrations/nodectl-int-infra` | Cloudflare DNS, ACME certificate hooks, Xray ML-KEM-768 keygen |
| Q4 Integration | `nodectl-int-proxy-adapters` | `crates/integrations/nodectl-int-proxy-adapters` | Optional TUIC (`sing-box`), MTProto (`mtg-multi`), AmneziaWG & MASQUE runtime adapters |
| App | `nodectl-assemble` | `crates/app/nodectl-assemble` | Explicit static composition root with Cargo feature gates (`--no-default-features` verified) |
| App | `nodectl` | `crates/app/nodectl` | Thin CLI entrypoint + TTY `PromptPort` adapter + graceful SIGINT/SIGTERM drain |
| Tooling | `xtask` | `tools/xtask` | `arch-check`, `doccheck`, `openapi-export/check`, `schema-export/check`, `surface-record/check`, `check-workflows`, `check-native` |
