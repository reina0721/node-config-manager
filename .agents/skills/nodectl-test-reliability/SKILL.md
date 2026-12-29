---
name: nodectl-test-reliability
description: Use when writing, debugging, or auditing unit, contract, architecture, browser E2E, or Docker systemd integration tests in node-config-manager to eliminate flakiness, host-state leakage, and weak assertions.
---

# nodectl 测试可靠性、确定性与隔离验收工作流

## 1. 分层测试隔离边界

- **纯内核与契约单测（`nodectl-kernel`、`nodectl-contracts`、`nodectl-render`、`nodectl-preset-dmit`）**：100% 内存与临时目录确定性运行，零 root、零 systemd、零公网访问、零固定宿主机端口占用，任意平台毫秒级通过。
- **宿主机与域协作单测**：经 `ProcessRunner` / `SystemdPort` / `PromptPort` 内存替身验证正常流与失败回滚流，不触碰宿主机 `/etc`、`/var/lib` 或真实进程。
- **故障注入与历史兼容契约测试（`backend/tests/contract/`）**：锁定 `node.toml` v1、历史状态 JSON（`installation.json`/`transaction.json`/`deployment.json` v1–v3）及模板 v1–v5 渲染结果；使用 `--features integration-test` 验证断电/故障点逆序恢复。
- **真实 systemd 与网络验收（`backend/tests/integration/`）**：全部在隔离 Docker systemd 容器内执行，避免宿主机状态串味。

## 2. 零脆弱等待与外部契约断言

- 严禁靠盲目 `sleep(N)` 赌异步状态就绪；使用事件同步、健康探针轮询（带明确上限与失败诊断）或可控时钟；
- 监听套接字测试一律绑定 `127.0.0.1:0` 动态端口，绝不硬编码争用端口；
- 断言必须检查真实外部可观测结果（HTTP 状态、响应 JSON Schema、落盘文件权限 `0600`/`0700`、符号链接原子目标、回滚后系统状态），不以内部私有函数返回值替代外部验收。
