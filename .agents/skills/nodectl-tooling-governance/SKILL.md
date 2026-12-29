---
name: nodectl-tooling-governance
description: Use when adding, modifying, renaming, or retiring build/test/check tasks, backend/Makefile targets, backend/tools/xtask subcommands, deploy/scripts packaging helpers, or documented CLI commands in node-config-manager.
---

# nodectl 工程工具收口与命令存活治理工作流

## 1. 单一工程入口与零野生脚本原则

- **日常研发与门禁唯一入口**：后端构建、架构守卫、契约导出、文档核验与测试编排统一收口于 `backend/Makefile` 与强类型 Rust 工具 Crate `backend/tools/xtask/`；控制台统一收口于 `console/package.json`；发行与上游补丁构建统一收口于 `deploy/scripts/`；公开一键安装入口唯一保留于根目录 `install.sh`。
- **禁止散落野生脚本**：严禁在仓库任意目录新增 `.py`、`.ps1`、`.cmd`、`.bat` 或职责重叠的零散 `.sh` 包装脚本（项目自身开发、构建、测试、发布与运行严格保持零 Python 依赖，由 `xtask check-native` 强制守卫）。
- **新增研发工具全部入 `xtask`**：凡新增架构检查、契约对账、协议夹具或发布核验能力，一律作为 `backend/tools/xtask/` 子命令实现并随 `cargo clippy --workspace -- -D warnings` 接受编译期检查。

## 2. 命令存活闭环

凡增删或重命名 `backend/Makefile` 目标、`xtask` 子命令、`nodectl` CLI 子命令或 `console/package.json` 脚本，必须在同一提交内运行：

```sh
make -C backend doccheck
```

确保根 `README.md`、`AGENTS.md`、各子工作区 `AGENTS.md`/`README.md` 与 `.agents/skills/**/*.md` 中引用的每一条命令与真实源码 100% 同步存活。
