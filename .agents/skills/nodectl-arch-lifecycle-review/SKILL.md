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

## 2. 重构语义等价与反幻觉复核（Refactor Parity Protocol）

- **门禁凭据与全装配闭环**：核验 `.agents/scratch/last-gate-receipt.json` 的 `exit_code == 0` 且 `git_tree_sha` 与当前工作区指纹一致；单叶或多叶域改动必须同时跑通 `-p nodectl-assemble`（含 [behavior_parity.rs](../../../backend/crates/app/nodectl-assemble/tests/behavior_parity.rs)）。
- **跨产物引用完整性与预设锁**：核对 [surface-lock.json](../../../backend/docs/specs/surface-lock.json) 的 `preset_defaults_sha256` 与 `http_operations`（含 `parameters`、`requestBody`、全部 `responses`）无非预期漂移；核验 Nginx `proxy_pass`/`grpc_pass` 的全部 UDS 套接字与回环端口均与 `xray.json`、`web/librespeed.toml`、OpenList 及 `nodectl-share` 单元一一闭合。
- **AST 语义守卫与删行审计**：确认全文件 `syn` AST（含内联 `#[cfg(test)]` 之后的生产代码）通过 G1–G9，无静默渲染回退（G8）与零生产调用的悬空域 `pub fn`（G9）；对缩减 `>30%` 的代码块或触碰 `limit_req`、`Content-Security-Policy`、`RollbackLedger`、`WizardDefaults` 的改动，结合只读伙伴 `behavior-parity-auditor` 构造输入反例核验行为等价。
- **测试强度与负向对照复核**：测试必须验证可观测外部状态（文件权限、原子替换、真实 HTTP 状态与 JSON 载荷、跨产物引用闭合、回滚后系统快照、资源释放），新增架构守卫与回归用例须具备红转绿负向对照证据。

## 3. 输出分级

按「阻塞缺陷（Blocker）→ 架构风险 → 可选改进」输出，每条注明精确 `文件:行号`、触发交错或故障链路、可观测后果与最小修复建议。
