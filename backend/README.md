# nodectl Rust 后端工作区（`backend/`）

`backend/` 是 `node-config-manager` 的 Rust 2024 多 Crate 微内核四象限 Cargo Workspace，最终编译产出单一静态 Linux 二进制 `nodectl` 与统一工程工具 `xtask`。

## 快速开始

在 Linux（原生 Linux、WSL2 或 `dev-scaffold/` 容器）与 Rust 1.99.1 下执行：

```sh
cd backend
make arch-check
make test
make verify
```

## 目录结构

```text
backend/
├── Cargo.toml                 # 多 Crate Cargo Workspace 根配置
├── Makefile                   # 唯一后端工程任务入口
├── versions.lock.toml         # 上游依赖与补丁产物 SHA-256 锁定真源（由 nodectl-kernel 单点解析）
├── schemas/                   # 生成的 node.schema.json 与语义约束说明
├── crates/
│   ├── kernel/                # Layer 0：纯内核原语 (nodectl-kernel) 与共享窄契约 (nodectl-contracts)
│   ├── system/                # 象限 1：宿主机 OS/systemd/遥测/锁定资产 (sys-host) 与内容寻址仓库 (sys-store)
│   ├── platform/              # 象限 2：确定性渲染引擎 (render) 与 Typestate 事务/作业/HTTP 策略底座 (tx)
│   ├── domains/               # 象限 3：9 个零横向互导的自治业务域 Crate
│   ├── integrations/          # 象限 4：外部基础设施 (int-infra) 与代理运行时适配器 (int-proxy-adapters)
│   ├── presets/               # 场景默认预设层 (nodectl-preset-dmit：部署即开箱配置好且全程可改)
│   └── app/                   # 组合根：显式静态装配 (nodectl-assemble) 与单二进制 CLI 入口 (nodectl)
├── tools/xtask/               # 统一 Rust 工程 CLI（arch/schema/openapi/surface/doccheck/release 辅助）
├── tests/                     # 静态架构守卫 (arch/)、契约兼容夹具 (contract/) 与 Docker systemd 验收 (integration/)
└── docs/                      # 后端架构、协议/配置/状态规范与升级指南
```

## 文档

- [后端工程指南](AGENTS.md)
- [后端文档索引](docs/README.md)
