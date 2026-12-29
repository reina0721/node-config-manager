# Admin HTTP API, Session Security & Error Contract

## Dual Prefix Mount (Backward Compatibility)

`nodectl-dom-admin::build_router` mounts all 38 OpenAPI routes identically under:
- `/nc/api/*` — Default shared-443 console endpoint
- `/admin/api/*` — Legacy separate-port compatibility endpoint

## Authentication & Step-Up Choreography

1. **Login (`POST /nc/api/login`)**: Validates strict `Origin` header and constant-time SHA-256 admin token hash, sets `HttpOnly; SameSite=Strict; Secure` cookie (`__Secure-nodectl_nc`), and returns `{ csrf, expires_in, idle_timeout }`.
2. **State-Changing Requests**: Every `POST` mutation verifies both the session cookie and `X-CSRF-Token` header, plus strict `Origin` equality and 128 KiB body cap.
3. **300-Second Step-Up Unlock (`POST /nc/api/unlock`)**: Modifying protected fields (ports, TLS settings, transport paths, policy relaxation) without an active unlock ticket returns `403` with `error: "protected_field"`. The console intercepts this cleanly, prompts for token verification in-place without losing drafts, and replays the preview request with the issued `unlock` ticket.

## Contract Generation

- Machine specification: `cargo run -p xtask -- openapi-export` -> `backend/.cache/final-openapi.json`
- TypeScript client derivation: `pnpm run sync:openapi` inside `console/` -> `console/sdk/generated/openapi.d.ts`
- Drift verification: `xtask openapi-check` + `xtask surface-check` + `console` Arch Guard 07
