<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/cover-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/cover-light.svg" />
    <img alt="node-config-manager / nodectl" src=".github/assets/cover-light.svg" width="100%" />
  </picture>
</p>

<p align="center">
  <strong>nodectl</strong> — 面向 Debian / Ubuntu 裸金属节点的事务化配置与生命周期引擎，配套零运行时纯静态 <code>/nc/</code> 控制台。
</p>

<p align="center">
  <a href="https://github.com/reina0721/node-config-manager/releases"><img alt="Releases" src="https://img.shields.io/badge/release-v0.16.0-2563eb?style=flat-square" /></a>
  <img alt="Rust 1.99.1" src="https://img.shields.io/badge/Rust-1.99.1%20(21%20crates)-0f172a?style=flat-square" />
  <img alt="Nuxt 4 Static" src="https://img.shields.io/badge/Console-Nuxt%204%20Pure--Static-16a34a?style=flat-square" />
  <img alt="OpenAPI 3.1" src="https://img.shields.io/badge/Contract-OpenAPI%203.1%20(utoipa)-7c3aed?style=flat-square" />
  <img alt="Zero Python" src="https://img.shields.io/badge/Runtime-Zero%20Node%20%2F%20Zero%20Python-0284c7?style=flat-square" />
</p>

<p align="center">
  <a href="#功能">功能</a> ·
  <a href="#架构">架构</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#仓库结构">仓库结构</a> ·
  <a href="#文档">文档</a>
</p>

---

## 功能

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>原子事务与自动回滚</h3>
      <ul>
        <li>基于不可变发布快照（<code>releases/&lt;digest&gt;</code>）与 Typestate 事务机驱动 Nginx、Xray Core 与 systemd 单元切换。</li>
        <li>任一步骤失败自动按持久化事务日志恢复旧指针与服务，提供版本安全降级底线保护。</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>内置默认 DMIT 预设（开箱即用，绝不锁死）</h3>
      <ul>
        <li>首次部署默认启用 DMIT 最佳实践（TLS 1.3 + H2/H3、双 UDS XHTTP/WS、8443 REALITY、非默认路由劫持 WARP）。</li>
        <li>所有预设参数物化为标准通用 <code>node.toml</code> 字段并受可编辑 <code>SafetyPolicy</code> 约束，随时按需自定义或切换通用预设。</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>零 VPS Node 运行时的 <code>/nc/</code> 控制台</h3>
      <ul>
        <li>单包 Nuxt 4 + Vue 3 + Reka UI + Material 3 HCT 主题，构建期导出 100% 纯静态文件挂载至共享 HTTPS <code>/nc/</code>。</li>
        <li>原生 300 秒二次解锁（保留未提交草稿）、<code>Ctrl+K</code> 命令面板、多节点集群切换与中英双语映射。</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>多协议接入、集群与最新 Clash/Xray 订阅生态</h3>
      <ul>
        <li>独立支持 <code>/nodes/</code> 订阅分发、浏览器领取凭证（<code>proxy-access</code>）、CN WARP 策略分流、LibreSpeed / OpenList 伴生服务。</li>
        <li>确定性导出对齐 Xray Core v26.12+（扁平 outbound）与 Mihomo v1.19.36（完整 <code>xhttp-opts</code>/<code>ws-opts</code>/<code>reality-opts</code> 与加权分流）的标准配置，兼容最新版 Clash Verge Rev、FlClash、Clash Party 等客户端。</li>
      </ul>
    </td>
  </tr>
</table>

## 架构

```mermaid
graph LR
    classDef fe fill:#dbeafe,stroke:#2563eb,color:#1e3a8a
    classDef contract fill:#dcfce7,stroke:#16a34a,color:#14532d
    classDef domain fill:#fef9c3,stroke:#ca8a04,color:#713f12
    classDef preset fill:#fce7f3,stroke:#db2777,color:#831843
    classDef kernel fill:#e2e8f0,stroke:#475569,color:#0f172a

    Console["console/ (Nuxt 4 Pure-Static /nc/)<br/>ui &lt;- sdk &lt;- platform &lt;- 6 domains"]:::fe
    OpenAPI["OpenAPI 3.1 (utoipa -&gt; openapi-ts)<br/>41 Routes · 27 Machine ErrorCodes"]:::contract
    Domains["backend/crates/domains/*<br/>9 Isolated Domain Crates"]:::domain
    Preset["backend/crates/presets/nodectl-preset-dmit<br/>Default DMIT + Generic PresetProvider"]:::preset
    Core["nodectl-kernel + nodectl-contracts<br/>Pure Layer 0 (Zero OS / Tokio / Axum)"]:::kernel

    Console --> OpenAPI
    OpenAPI --> Domains
    Domains --> Core
    Preset --> Core
```

- **单向依赖硬围栏**：Rust 21-crate 4 象限 DAG（`xtask arch-check`）与前端 5 层边界（`depcruise` + `oxlint` + ESLint + 8 组 Vitest 架构门禁）均采用编译期与自动化负控校验，禁止跨业务域直连。
- **契约单一真相**：Rust `utoipa` 编译期导出 `backend/.cache/final-openapi.json`，`console/` 自动派生 `sdk/generated/openapi.d.ts` 并禁止手写影子 DTO。
- **可物理剥离验证**：后端支持 `cargo check -p nodectl-assemble --no-default-features`，前端支持 `NODECTL_EXCLUDE_DOMAINS=operations,traffic pnpm run build`。
- **生产零运行时侵入**：目标 VPS 仅需单个静态 Linux `nodectl` 二进制与纯静态 `webui/`，不依赖 Node.js、Python 或 Docker。

## 快速开始

### Linux 一键安装与部署

```bash
curl -fL --proto '=https' --proto-redir '=https' \
  --connect-timeout 20 --max-time 1800 \
  -o node-config-manager-setup.sh \
  https://raw.githubusercontent.com/reina0721/node-config-manager/main/install.sh &&
bash node-config-manager-setup.sh
```

> [!TIP]
> 脚本默认**直接验签部署**并交给 `nodectl bootstrap` 编排：全新主机自动选择 `443`（占用时回退 `9443`）启动 HTTPS 引导控制台，并打印一条带一次性免密链接的 URL（`https://<VPS_IP>/nc/setup#claim=...`）。浏览器点击即可自动登录，仅填域名并选择 TLS 模式（Cloudflare 自动 / 手动 HTTP-01 / 仅配置）即可完成 5 步初始化；已有节点重跑同一命令自动执行原地升级并保留全部配置与密钥。

<details>
<summary>本地研发与全量验证门禁</summary>

```bash
# 1. Linux Rust 后端全量验证（或使用 dev-scaffold/compose.yaml）
cd backend && make verify

# 2. 同步 OpenAPI 3.1 契约并验证 Nuxt 4 纯静态控制台
cd console
pnpm install --config.strict-dep-builds=false
pnpm run sync:openapi
pnpm run verify

# 3. 打包与 install.sh 兼容的纯静态产物 (dist/admin-static/{webui/,webui-manifest.json})
node deploy/scripts/package-console.mjs
```

</details>

## 仓库结构

| 工作区 | 技术栈 | 职责与交付产物 |
| --- | --- | --- |
| [`backend/`](backend/README.md) | Rust 1.99.1（21 crates） | 4 象限微内核控制面、`nodectl` 单二进制、Built-in DMIT 预设与 `xtask` 架构门禁 |
| [`console/`](console/README.md) | Nuxt 4 · Vue 3 · Reka UI | 5 层单包控制台，构建期导出纯静态 `/nc/` 资源，零生产 Node 运行时 |
| [`deploy/`](deploy/README.md) | Bash · Docker · Node 打包 | 发行镜像、静态资源打包、协议补丁与宿主机集成验证脚本 |
| [`dev-scaffold/`](dev-scaffold/README.md) | Docker Compose | 统一 Linux Rust / Console 本地编译与验证环境 |
| [`docs/`](docs/architecture.md) | Markdown · ADR | 部署教程、运维手册、架构决策记录（ADR）与安全边界 |
| [`install.sh`](install.sh) | POSIX sh | 根目录公开一键安装器（Cosign OIDC 验签 + 原子安装） |

## 文档

- **部署与日常运维**：[首次部署](docs/getting-started.md) · [安装与验签](docs/installation.md) · [交互部署细节](docs/automated-deployment.md) · [日常运维](docs/operations.md) · [节点分发](docs/node-access.md) · [CN WARP 与伴生服务](docs/cn-warp-web-services.md) · [排错](docs/troubleshooting.md)
- **架构与契约**：[后端架构总览](backend/docs/architecture/overview.md) · [后端领域清单](backend/docs/specs/domain-catalog.md) · [HTTP/认证与契约](backend/docs/specs/http-and-auth.md) · [控制台架构](console/docs/architecture/overview.md) · [ADR-0001 生命周期边界](docs/decisions/0001-lifecycle-boundaries.md) · [ADR-0002 Rust 微内核与预设解耦](docs/decisions/0002-rust-microkernel-and-preset-decoupling.md) · [ADR-0003 纯静态控制台与 OpenAPI 真源](docs/decisions/0003-console-static-spa-and-openapi-truth.md) · [ADR-0004 直接部署、极简 Setup 与客户端退役](docs/decisions/0004-direct-deploy-minimal-setup-and-client-retirement.md)
- **安全与贡献**：[安全策略](SECURITY.md) · [第三方许可](THIRD_PARTY.md) · [贡献指南](CONTRIBUTING.md) · [Agent 协作契约](AGENTS.md)
