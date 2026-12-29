# Architecture Evolution Plan — Completed Status (2026-12-29)

- **Scope**: Full repository deep architectural evolution modeled after `kanri` (top-level workspace layering) and `project-dokidoki` (microkernel DAG, OpenAPI 3.1 contract truth, single-package Nuxt 4 console, and `.agents/` skills governance).
- **Status**: **Completed & Verified**

## Wave Summary

| Wave | Focus | Status | Key Verification |
|---|---|---|---|
| Wave 0 | Root `AGENTS.md`, 4 workspace guides, 35 `.agents/skills/`, 2 specialist reviewer agents, 4 lifecycle hooks | Done | `node --test .agents/hooks/hooks.test.mjs` (4/4 pass), 0 hook lint errors |
| Wave 1 | `dev-scaffold/` Linux Rust 1.99.1 Docker image, `deploy/` layout, `backend/` kernel + contracts + `nodectl-preset-dmit` + `xtask` | Done | `nodectl-kernel` (9/9), `nodectl-preset-dmit` (1/1), `xtask` negative-control tests (3/3) |
| Wave 2–3 | Full 21-crate 4-quadrant Rust microkernel DAG decomposition (Q1 System, Q2 Platform, Q3 9 isolated Domains, Q4 2 Integrations, App Assembly + thin CLI) | Done | `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --workspace`, `RUSTFLAGS="-D warnings" cargo check -p nodectl-assemble --no-default-features` |
| Wave 4 | `utoipa` OpenAPI 3.1 single source of truth (38 routes) + JSON Schema + surface lock | Done | `xtask arch-check`, `openapi-check`, `schema-check`, `surface-check`, `check-workflows`, `check-native` |
| Wave 5 | Direct port of `dokidoki/console` -> `console/` (`@nodectl/console`, 5 layers, 6 isolated domains, pure-static `/nc/` export) + retirement of legacy `webui/` (237 MB archive removed) | Done | `pnpm run verify` (OpenAPI sync, `depcruise`, `oxlint`, `eslint`, 8 arch guard files / 13 tests, unit tests, `nuxt typecheck`, `nuxt generate`), `NODECTL_EXCLUDE_DOMAINS=operations,traffic`, `package-console.mjs` (61 static assets) |
| Wave 6 | Retire legacy flattened root Rust files, update `deploy/` & `.github/workflows/*`, refresh ADRs / docs / root `README.md` with light/dark SVG covers, final end-to-end verification | Done | Full `backend/` Linux Docker verify + `console/` verify + `xtask doccheck` + `.agents/hooks` tests + `sh -n install.sh` / `bash -n deploy/scripts/*.sh` |
