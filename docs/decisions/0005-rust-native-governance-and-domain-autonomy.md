# ADR-0005: Rust-Native Governance Architecture, Q2 HTTP Platform Extraction, and Autonomous Domain Slices

- **Status**: Accepted
- **Date**: 2026-12-30

## Context

`nodectl` v0.19.0 established a 21-crate 4-quadrant Cargo DAG, `utoipa` OpenAPI generation, and a pure-static Console. However, structural inspection revealed a critical governance gap:

1. **Disguised Monolith in `nodectl-dom-admin`**: `nodectl-dom-admin` had grown to 2,736 lines spanning auth, HTTP server/middleware, OpenAPI `doc_*` stubs, and direct route handlers for fleet, proxy-access, share, catalogue, egress, and deployment. As a result, turning off Cargo features (`--no-default-features`) only skipped `RenderContributor` registration while leaving broken HTTP routes, OpenAPI docs, and auth surfaces compiled into `nodectl-dom-admin`.
2. **Detached `utoipa` Stubs and Unconstrained Frontend Paths**: OpenAPI documentation lived in manually maintained `doc_*` stub functions in `nodectl-dom-admin/src/openapi.rs` instead of real Axum handlers, allowing handler drift and letting frontend calls slip past compile-time checks (e.g., `/fleet/grants` vs `/fleet/grant`).
3. **Under-Utilized Kernel, Transaction, and Domain Capabilities**:
   - `nodectl-kernel` lacked a typestate lifecycle host (`KernelHost<Bound -> Ready -> Stopped>`) with topological startup and reverse-topology quiescent shutdown.
   - `nodectl-tx::Transaction` was not wired into `nodectl-dom-deploy` apply/rollback/restore paths and leaked `axum` HTTP concerns (`http_policy`, `jobs`) inside the transaction crate.
   - `nodectl-dom-proxy-access` (`execute_action`), `nodectl-dom-share` (UDS `/nodes/` server), `nodectl-dom-egress` (`match_route` & async probe), and `nodectl-dom-fleet` (live peer probe & scoped grants) had incomplete implementations.
   - Governance guards relied on text regex checks instead of `syn` Rust AST parsing and lacked multi-profile cold-removability verification and dependency-graph-driven verification planning.

## Decision

Rather than porting Go-style runtime reflection or code generation, `nodectl` enforces domain autonomy and lifecycle invariants using **Rust-native compile-time primitives**:

1. **Typestate Microkernel & RAII Transaction Engine**:
   - `nodectl-kernel` introduces deterministic Kahn topological sort (`graph::topo_sort`), `KernelHost<Bound -> Ready -> Stopped>` with `ResourceLedger` LIFO reverse-topology teardown and prerequisite retention when consumer `quiesce()` blocks, `#[must_use]` + `Drop` automatic LIFO rollback on `RollbackStack`, and compile-time exhaustive `ErrorCode::ALL`.
   - `nodectl-tx` drops all HTTP/Axum dependencies to become a pure transactional engine (`Transaction::preflight_and_check_with_adapters`, `Transaction::apply_full` with automatic `BackupStore` snapshotting and multi-unit systemd rollback, and `recover_interrupted`).
2. **Dedicated Q2 `nodectl-http` Platform Crate & Compile-Time Proof Extractors**:
   - Extract session/CSRF/Step-Up auth, `PeerAuthed` forwarding middleware, bounded `BlockingPool`, persistent `JobRunner`, static `/nc/` SPA hosting, and `OpenApiComposer` into Q2 `crates/platform/nodectl-http`.
   - Every handler proves its authorization class in its Rust function signature via Axum extractors (`AuthedRead`, `AuthedWrite`, `StepUpWrite`, `PeerAuthed`) and accesses domain state via `DomainState<D>`.
3. **Autonomous Domain Slices (`DomainModule` + `DomainHttpContributor`)**:
   - Dismantle `nodectl-dom-admin` to control-plane core only (session, overview, panel, services, operations, jobs, audit, versions, OpenAPI, architecture diagnostics).
   - Move real handlers, private `dto.rs`, `#[utoipa::path]` annotations, and single-owner state paths into each autonomous domain crate (`nodectl-dom-fleet`, `nodectl-dom-proxy-access`, `nodectl-dom-share`, `nodectl-dom-catalogue`, `nodectl-dom-egress`, `nodectl-dom-deploy`, `nodectl-dom-cn-warp`, `nodectl-dom-web-services`).
   - Wire all apply/rollback/backup-restore flows through `nodectl-tx::Transaction` and `BlockingPool`; expose `check`, `apply`, `rollback`, `recover`, `share reveal`, and `share serve` in `nodectl` CLI.
4. **`syn`-AST Governance, 4-Profile Cold Check, v2 Surface Lock & `gate-auto`**:
   - Extend `xtask arch-check` with `syn` AST guards G1–G7 (no detached `doc_*` OpenAPI stubs, single state-path ownership across domains, zero undocumented `let _ =` discards, zero blocking I/O in `async fn`, compile-time auth extractor coverage, zero raw `.to_string()` error leaks, and `contracts/src/api_dto.rs` anti-pileup budget).
   - Add `xtask cold-check` verifying 4 Cargo feature profiles (`minimal`, `no-fleet`, `no-proxy-access`, `full`) for zero transitive dependency leakage and zero orphaned OpenAPI routes.
   - Upgrade `xtask surface-check` to v2 tracking `http_operations`, `openapi_paths`, `node_schema_properties`, and exhaustive `ErrorCode::ALL`.
   - Add `xtask gate-auto` computing reverse-dependency crate impact and `ContextRipple` propagation from `git diff` + `cargo metadata`.
5. **Compile-Time Locked Console SDK & Deep Workbenches**:
   - Constrain `console/sdk/client.ts` methods to `ApiPath` derived from `sdk/generated/openapi.d.ts` so mistyped paths fail `nuxt typecheck` at compile time.
   - Upgrade Console workbenches for Proxy Access, Share Portal, Multi-Node Fleet (grants + live probe), Backups & Recovery (snapshot create, diff preview, Step-Up restore), Routing Simulator, and Microkernel Architecture Diagnostics (`/nc/api/system/architecture`).

## Consequences

- Disabling a Cargo feature (e.g. `--no-default-features --features "preset-dmit,domain-deploy,domain-admin"`) physically removes the disabled domain's crate, HTTP routes, OpenAPI paths, and managed systemd units at compile time.
- Route contracts, authorization requirements, error codes, and frontend SDK calls are verified by `rustc`, `xtask`, and `vue-tsc` rather than manual checklists.
- All one-way-door contracts (`install.sh`, single static Linux binary, `webui/` + `webui-manifest.json`, `/nc/api/*`, `/admin/api/*`, `/nodes/*`, `node.toml` v1, and persisted state formats) remain backward compatible.
