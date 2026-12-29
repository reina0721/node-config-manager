# deploy/AGENTS.md — 生产打包、补丁构建与交付流水线指南

本文件说明 `deploy/` 下确定性发行构建、上游代理补丁与控制台静态打包脚本的职责边界。

## 一、不可破坏的单向门交付契约

1. **根目录 `install.sh` 保持独立自包含**：公网用户通过 `raw.githubusercontent.com/.../main/install.sh` 直接拉取，任何 `deploy/` 调整不得破坏其下载、pinned `cosign v3.1.3` OIDC 验签、归档结构校验与回滚逻辑。
2. **发行归档外部布局向后兼容**：`deploy/scripts/package-console.mjs` 将 `console/.output/public/` 打包至 `dist/admin-static/webui/` 并生成 `webui-manifest.json`（`{ version, files: { path: sha256 } }`）；`deploy/scripts/release-package.sh` 在 Debian 12 glibc 容器内产出确定性 `nodectl-v<ver>-<target>.tar.gz`（含单一静态 `nodectl`、`webui/`、`webui-manifest.json`、`sbom.cdx.json`、`licenses/`）。
3. **上游代理补丁与版本锁 1:1 绑定**：`deploy/patches/`（`xray-amneziawg.patch`、`xray-masque-peer-isolation.patch`、`mtg-browser-gateway.patch`、`amneziawg-parameters.conf`）的源码提交、补丁 SHA-256 与产物 SHA-256 严格锚定 `backend/versions.lock.toml`。
4. **与开发环境物理隔离**：`deploy/` 仅承载生产发行与验收脚本，本地热重载联调容器一律隔离于 `dev-scaffold/`。
