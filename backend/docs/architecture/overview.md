# Backend Architecture Overview

`backend/` implements `nodectl` as a 21-crate Cargo Workspace following a strict 4-quadrant microkernel DAG.

## Dependency Layers

```mermaid
graph TD
    App[app/nodectl + nodectl-assemble] --> Domains[domains/* 9 isolated leaves]
    App --> Integrations[integrations/* 2 crates]
    App --> Presets[presets/nodectl-preset-dmit]
    Domains --> Platform[platform/nodectl-render + nodectl-tx]
    Domains --> System[system/nodectl-sys-host + nodectl-sys-store]
    Integrations --> System
    Platform --> System
    System --> Contracts[kernel/nodectl-contracts]
    Presets --> Contracts
    Contracts --> Kernel[kernel/nodectl-kernel]
```

## Hard Invariants Enforced by `xtask`

1. **Zero cycles & zero cross-leaf edges**: `domains/A` can never import `domains/B`; cross-domain interactions flow through narrow trait ports in `nodectl-contracts::ports` wired statically in `nodectl-assemble`.
2. **Pure Layer 0**: `nodectl-kernel` and `nodectl-contracts` forbid `axum`, `clap`, `tokio`, `libc`, `minijinja`, and `std::process::Command`.
3. **Preset decoupling**: `nodectl-preset-dmit` owns all DMIT defaults (`PresetProvider`). Core crates never reference provider lock-ins.
4. **Physical leaf removability**: `cargo check -p nodectl-assemble --no-default-features` compiles warning-free without optional domain leaves or presets.
5. **Single contract truth**: `AdminApiDoc` (`utoipa`) generates OpenAPI 3.1 (`backend/.cache/final-openapi.json`), `schemars` generates `backend/schemas/node.schema.json`, and `backend/docs/specs/surface-lock.json` locks public error codes and API routes.

## Verification

Run `make verify` inside `backend/` (or run inside `dev-scaffold/toolchain.Dockerfile` via Linux Docker).
