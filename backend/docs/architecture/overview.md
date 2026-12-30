# Backend Architecture Overview

`backend/` implements `nodectl` as a 22-crate Cargo Workspace following a strict 4-quadrant microkernel DAG with compile-time domain autonomy.

## Dependency Layers

```mermaid
graph TD
    App[app/nodectl + nodectl-assemble] --> Domains[domains/* 9 autonomous leaves]
    App --> Integrations[integrations/* 2 crates]
    App --> Presets[presets/nodectl-preset-dmit]
    Domains --> Platform[platform/nodectl-render + nodectl-tx + nodectl-http]
    Domains --> System[system/nodectl-sys-host + nodectl-sys-store]
    Integrations --> System
    Platform --> System
    System --> Contracts[kernel/nodectl-contracts]
    Presets --> Contracts
    Contracts --> Kernel[kernel/nodectl-kernel]
```

## Hard Invariants Enforced by `xtask`

1. **Zero cycles, zero cross-leaf edges, zero platform-to-platform coupling**: `domains/A` can never import `domains/B`; `nodectl-http` and `nodectl-tx` never depend on each other; cross-domain interactions flow through narrow trait ports in `nodectl-contracts::ports` wired statically in `nodectl-assemble`.
2. **Pure Layer 0 & Typestate Microkernel**: `nodectl-kernel` (`KernelHost<Bound -> Ready -> Stopped>`, `graph::topo_sort`, RAII `RollbackStack`, `ErrorCode::ALL`) and `nodectl-contracts` forbid `axum`, `clap`, `tokio`, `libc`, `minijinja`, and `std::process::Command`.
3. **Compile-Time Auth Proof & Distributed OpenAPI (`syn`-AST Guards G1–G7)**: Every domain owns its own HTTP routes, `dto.rs`, `#[utoipa::path]` annotations, and state file paths. `xtask arch-check` enforces zero detached `doc_*` OpenAPI stubs, single state-path ownership, zero undocumented `let _ =` discards, zero blocking I/O in `async fn`, compile-time auth extractors (`AuthedRead` / `AuthedWrite` / `StepUpWrite` / `PeerAuthed`), zero raw error leaks, and anti-pileup DTO budgets.
4. **Preset decoupling**: `nodectl-preset-dmit` owns all DMIT defaults (`PresetProvider`). Core crates never reference provider lock-ins.
5. **Physical leaf removability (`xtask cold-check`)**: Verified across 4 Cargo feature profiles (`minimal`, `no-fleet`, `no-proxy-access`, `full`), ensuring disabled domains emit zero HTTP routes, zero OpenAPI paths, and zero managed systemd units.
6. **Single contract truth & v2 surface lock**: `OpenApiComposer` composes OpenAPI 3.1 directly from registered domain `utoipa` handlers (`backend/.cache/final-openapi.json`), `schemars` generates `backend/schemas/node.schema.json`, and `backend/docs/specs/surface-lock.json` locks HTTP operations, OpenAPI paths, schema properties, and `ErrorCode::ALL`.

## Verification

Run `make verify` (or `make gate-auto` for DAG-scoped verification) inside `backend/`.
