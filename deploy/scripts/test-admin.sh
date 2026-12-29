#!/bin/bash
# Reproducible static console build, OpenAPI drift check, and package verification.
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$repo_root"

(cd backend && cargo run --locked -p xtask -- openapi-export)
pnpm -C console run verify
node deploy/scripts/package-console.mjs
test -s dist/admin-static/webui-manifest.json
test -s dist/admin-static/webui/index.html
test -s dist/admin-static/webui/200.html
tar -C dist/admin-static -czf dist/admin-test-static.tar.gz webui webui-manifest.json
printf '%s\n' CONSOLE_STATIC_ACCEPTANCE_PASS
