# Deployment, Packaging & Verification Scripts (`deploy/`)

`deploy/` isolates release packaging, Docker release builds, upstream proxy adapter patches, and host integration scripts outside `backend/` and `console/`.

## Layout

- `docker/Dockerfile.release` — Debian 12 baseline glibc builder for release Linux binaries (`x86_64` and `aarch64`)
- `patches/` — Upstream protocol adapter patches (`xray-amneziawg`, `xray-masque`, `mtg-multi`)
- `scripts/package-console.mjs` — Packages `console/.output/public/` into `dist/admin-static/{webui/,webui-manifest.json}`
- `scripts/release-package.sh` — Builds release `nodectl` binary + CycloneDX SBOM + pure-static `webui/` tarball
- `scripts/build-proxy-adapter.sh` — Builds pinned patched proxy adapter runtimes
- `scripts/test-admin.sh` / `test-integration.sh` / `test-installer.sh` / `test-udp-quic.sh` — Live host and systemd verification suites

Note: The public one-liner installer [`install.sh`](../install.sh) intentionally remains at the repository root to preserve its stable raw GitHub URL.
