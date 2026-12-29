# ADR-0002: Rust Microkernel Workspace & Deployment Preset Decoupling

- **Status**: Accepted
- **Date**: 2026-12-29

## Context

Prior to the v0.14 architecture evolution, the Rust backend lived in a single flat crate (`src/`, 57 files, ~32k LOC) with ~18 modules forming a strongly connected cycle (`config <-> host <-> admin_install <-> proxy_access <-> deploy <-> render`). Provider-specific DMIT assumptions (including `"dmit_invariant"` literals and hardcoded transport paths/weights) were coupled directly into the configuration validator and transaction engine, while interactive TTY prompts (`std::io::stdin`) leaked into domain modules.

## Decision

1. **4-Quadrant Cargo Workspace Microkernel (`backend/crates/`)**:
   - **Layer 0 (`kernel/`)**: `nodectl-kernel` (structured `DomainError` + 27 machine `ErrorCode`s, atomic filesystem writes, flock locks, rollback stack, `ShutdownCoordinator`, single embedded `versions.lock.toml`) and `nodectl-contracts` (`Config`, `ValidatedConfig` typestate, configurable `SafetyPolicy`, narrow ports, extension SPI traits, `utoipa::ToSchema` API DTOs). Zero OS subprocess, Tokio, Axum, or Clap dependencies.
   - **Quadrant 1 (`system/`)**: `nodectl-sys-host` (OS subprocesses with hard timeouts, systemd, host telemetry, pinned ELF verification) and `nodectl-sys-store` (immutable release store, audit log, atomic backup store).
   - **Quadrant 2 (`platform/`)**: `nodectl-render` (deterministic MiniJinja snapshot renderer with colocated templates) and `nodectl-tx` (`Transaction<Unstaged | Staged | Applied>` typestate, persistent async job runner, HTTP security headers).
   - **Quadrant 3 (`domains/`)**: 9 vertically isolated autonomous domain leaves (`catalogue`, `egress`, `cn-warp`, `web-services`, `share`, `fleet`, `proxy-access`, `deploy`, `admin`). Cross-leaf Cargo dependencies are forbidden at compile time and enforced by `xtask arch-check`.
   - **Quadrant 4 (`integrations/`)**: `nodectl-int-infra` (Cloudflare DNS, ACME, Xray ML-KEM-768 keygen) and `nodectl-int-proxy-adapters` (optional TUIC, MTProto, AmneziaWG, MASQUE adapters).
   - **Composition Root (`app/`)**: `nodectl-assemble` (explicit static wiring with Cargo feature gates; `--no-default-features` proves physical removability of every optional leaf) and thin CLI binary `nodectl`.

2. **Built-in Default Preset Isolation (`presets/nodectl-preset-dmit`)**:
   - All proven DMIT VPS defaults (TLS 1.3 + H2/H3, dual-UDS XHTTP/WS, 8443 REALITY, 80/15/5 weights, 5/2/3/1 fingerprints, non-hijacking WARP) live strictly inside `nodectl-preset-dmit` implementing `PresetProvider`.
   - Deployments materialize the DMIT preset by default for zero-friction out-of-the-box operation while writing standard generic `node.toml` fields governed by editable `SafetyPolicy` rather than hardcoded provider lock-ins.

3. **Machine-First Error Contract**:
   - Rust API handlers emit structured `ApiErrorResponse { error, message, params, field_errors }` with stable snake_case `ErrorCode` identifiers and English machine diagnostics. Localized operator UI copy lives exclusively in `console/` locales.

## Consequences

- Cross-leaf coupling and layer inversions fail fast in `cargo check` and `cargo run -p xtask -- arch-check`.
- Optional domain leaves can be compiled out cleanly (`cargo check -p nodectl-assemble --no-default-features`).
- All public One-Way Doors (`install.sh`, single static Linux `nodectl` binary, `node.toml` v1, `/nc/api/*`, `/admin/api/*`, `/nodes/*`) remain 100% preserved.
