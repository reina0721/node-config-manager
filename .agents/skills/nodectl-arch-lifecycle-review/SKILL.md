---
name: nodectl-arch-lifecycle-review
description: Use when reviewing PRs or self-auditing changes in node-config-manager for Rust four-quadrant DAG hygiene, zero global mutable state, transactional rollback and quiescent shutdown ordering, subprocess/FD lease cleanup, preset isolation, and negative-control test strength.
---

# nodectl 架构与生命周期防御审查工作流

审查前先确认变更波及的 Crate 与单向门清单，回到真实源码、依赖图与 `surface-lock.json` 核验，绝不凭印象放行。

## 1. 四大 P0 阻塞项（细则见 [lifecycle-p0-rules.md](references/lifecycle-p0-rules.md)）

1. **P0-1 越界依赖与隐式全局状态**：出现跨叶互导、下层反向依赖上层、纯内核/契约层引入 OS/HTTP 副作用、可变全局单例或 `ctor`/`inventory` 隐式注册，或在通用内核/业务域硬编码 `"dmit"` 特判。
2. **P0-2 未达完全停稳与孤儿进程/租约泄漏**：关闭 `nodectl-admin`、`nodectl-share`、`nodectl-proxy-access` 或子进程执行器时，仅发取消信号而未有界等待在途任务结清、未回收子进程组或未按 LIFO 释放锁与临时入口。
3. **P0-3 事务回滚链或单向门不变量破损**：`apply` 失败未完整恢复入口与服务态、覆写首次 `installation.json`、破坏历史 v1–v5 快照验证或破坏根目录 `install.sh` / 发行归档 `webui-manifest.json` 契约。
4. **P0-4 凭据外泄或错误语义污染**：密钥/Token 经命令行参数暴露、第三方原始错误进入公开响应、通过字符串子串匹配错误、或在 Rust API 响应硬编码中文文案。

## 2. 测试强度与负向对照复核

- 测试必须验证可观测外部状态（文件权限、原子替换、真实 HTTP 状态与 JSON 载荷、回滚后系统快照、资源释放），不以复述内部实现充数；
- 新增架构守卫与回归用例须具备负向对照证据。

## 3. 输出分级

按「阻塞缺陷（Blocker）→ 架构风险 → 可选改进」输出，每条注明精确 `文件:行号`、触发交错或故障链路、可观测后果与最小修复建议。
