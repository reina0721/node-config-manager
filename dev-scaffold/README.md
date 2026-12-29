# dev-scaffold — 本地容器化开发与全栈联调脚手架

`dev-scaffold/` 与生产交付镜像（`deploy/`）物理隔离，用于在任意宿主机提供一致的 Debian 12 + Rust 1.99.1 与 Node 22 + pnpm 12 本地开发及验证环境。

## 快速开始

```sh
cd dev-scaffold
cp .env.example .env
docker compose up --watch
```

启动后访问管理控制台 `http://127.0.0.1:3100/nc/`，开发态 Nitro 代理自动将 `/nc/api/**` 转发至容器内 Rust 后端 `backend:9080`。

## 独立后端 Linux 验证镜像

```sh
docker build -f dev-scaffold/toolchain.Dockerfile -t nodectl-dev-rust:1.99.1 .
docker run --rm -v "$PWD:/workspace" -w /workspace/backend nodectl-dev-rust:1.99.1 make verify
```
