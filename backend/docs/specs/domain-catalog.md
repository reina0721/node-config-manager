# Backend Domain & Crate Catalog

| Layer | Crate | Path | Responsibility |
|---|---|---|---|
| Layer 0 | `nodectl-kernel` | `crates/kernel/nodectl-kernel` | Structured `DomainError` + exhaustive `ErrorCode::ALL`, `KernelHost<Bound\|Ready\|Stopped>`, Kahn `topo_sort`, atomic writes, flock, RAII `RollbackStack`, `ShutdownCoordinator`, `versions.lock.toml` |
| Layer 0 | `nodectl-contracts` | `crates/kernel/nodectl-contracts` | `Config`, `ValidatedConfig`, `SafetyPolicy`, catalogue/egress models, narrow ports (`FleetAuthPort`, `ManagedUnitsPort`, `EnrollmentPort`, etc.), `DomainModule` SPI, shared `utoipa` DTOs |
| Preset | `nodectl-preset-dmit` | `crates/presets/nodectl-preset-dmit` | Built-in default DMIT optimized preset + provider-neutral `GenericPreset` + colocated `node.example.toml` |
| Q1 System | `nodectl-sys-host` | `crates/system/nodectl-sys-host` | Subprocess runner with timeouts, systemd control, host telemetry, pinned ELF verifier, static file publishing |
| Q1 System | `nodectl-sys-store` | `crates/system/nodectl-sys-store` | Immutable release store, atomic input storage, append-only audit log, backup snapshots |
| Q2 Platform | `nodectl-render` | `crates/platform/nodectl-render` | Deterministic MiniJinja release synthesis, client exports (Xray/Mihomo), external link parser, colocated templates |
| Q2 Platform | `nodectl-tx` | `crates/platform/nodectl-tx` | Pure HTTP-free `Transaction<Unstaged\|Staged\|Applied>` engine (`apply_full`, multi-unit rollback, `BackupStore` auto-snapshot, `recover_interrupted`) and staged `PlanCache` |
| Q2 Platform | `nodectl-http` | `crates/platform/nodectl-http` | Compile-time auth extractors (`AuthedRead`, `AuthedWrite`, `StepUpWrite`, `PeerAuthed`), `DomainState<D>`, bounded `BlockingPool`, `JobRunner`, `OpenApiComposer`, peer forwarding, static `/nc/` SPA hosting |
| Q3 Domain | `nodectl-dom-catalogue` | `crates/domains/nodectl-dom-catalogue` | Multi-inbound protocol catalogue, copy-closure preview, Xray/Mihomo client subscription exports |
| Q3 Domain | `nodectl-dom-egress` | `crates/domains/nodectl-dom-egress` | Outbound groups, deterministic routing simulator (`match_route`), async TCP egress probes, Xray routing rendering |
| Q3 Domain | `nodectl-dom-cn-warp` | `crates/domains/nodectl-dom-cn-warp` | Isolated CN WARP interface, routing table, systemd unit, health check & downgrade floor |
| Q3 Domain | `nodectl-dom-web-services` | `crates/domains/nodectl-dom-web-services` | Optional LibreSpeed & OpenList companion services, assets, health checks & Nginx locations |
| Q3 Domain | `nodectl-dom-share` | `crates/domains/nodectl-dom-share` | Fail-closed UDS `/nodes/` subscription portal server, admin token rotation/revocation & SVG QR generation |
| Q3 Domain | `nodectl-dom-fleet` | `crates/domains/nodectl-dom-fleet` | Multi-node HTTPS peer registry, SHA-256 scoped grants, live peer probe & incoming `/peer/*` endpoints |
| Q3 Domain | `nodectl-dom-proxy-access` | `crates/domains/nodectl-dom-proxy-access` | Account/device CRUD, batch import, browser claim enrollment (`EnrollmentPort`), revocations & Xray UUID rendering |
| Q3 Domain | `nodectl-dom-deploy` | `crates/domains/nodectl-dom-deploy` | Preset setup pipeline, `nodectl-tx` apply/rollback/backup restore, credentials, DNS/ACME & renew hooks |
| Q3 Domain | `nodectl-dom-admin` | `crates/domains/nodectl-dom-admin` | Core control-plane session/step-up, overview aggregation, panel security, dynamic systemd services/logs, jobs, audit, OpenAPI & architecture diagnostics |
| Q4 Integration | `nodectl-int-infra` | `crates/integrations/nodectl-int-infra` | Cloudflare DNS, ACME certificate hooks, Xray ML-KEM-768 keygen |
| Q4 Integration | `nodectl-int-proxy-adapters` | `crates/integrations/nodectl-int-proxy-adapters` | Optional TUIC (`sing-box`), MTProto (`mtg-multi`), AmneziaWG & MASQUE runtime adapters |
| App | `nodectl-assemble` | `crates/app/nodectl-assemble` | Explicit static composition root (`KernelHost` + `OpenApiComposer`) with 4-profile Cargo feature gates |
| App | `nodectl` | `crates/app/nodectl` | Thin CLI entrypoint (`bootstrap`, `setup`, `check`, `apply`, `rollback`, `recover`, `share`, `admin`, `renew-hook`) + graceful drain |
| Tooling | `xtask` | `tools/xtask` | `arch-check` (DAG + `syn` G1–G7), `cold-check` (4 profiles), `gate-auto`, `doccheck`, `openapi-export/check`, `schema-export/check`, `surface-record/check`, `check-workflows`, `check-native` |
