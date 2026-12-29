---
name: nodectl-prose-and-cot-hygiene
description: Use when writing or auditing README files, architecture docs, specs, ADRs, console copy, or agent handoff notes in node-config-manager to enforce current-tense clarity, zero AI/PRD slop, and zero leakage of real operator deployment identifiers.
---

# nodectl 技术写作卫生与运维隐私脱敏准则

## 1. 现在时事实写作与零自嗨腔

- 架构与规范文档（`docs/`、`backend/docs/{architecture,specs}/`、`console/docs/`）严格使用**现在时**描述当前真实运行机制，不在当前态文档里堆砌“以前是 X、本次改成 Y”的变更流水账（历史取舍归档至 ADR 或 release notes）；
- 控制台界面词包与错误提示使用克制、清晰、面向运维人员的平实措辞，严禁出现“演示模式”“契约已连通”“模拟数据”等 AI/PRD 自嗨黑话，也严禁在用户界面直接暴露裸 `/nc/api/...` 路径字符串。

## 2. 运维敏感标识零泄露硬红线

公开文档、示例配置、测试夹具与提交记录中严禁出现：
- 真实 Cloudflare Zone/Account 32 位十六进制标识（`dash.cloudflare.com/<32hex>`）；
- 真实公网服务器 IP、真实生产域名、真实 API Token、真实私钥/UUID 凭据或本机绝对个人路径（如 Windows 盘符用户目录、`/home/<user>/...`）；
- 公开示例一律使用 RFC 2606 保留域名（`example.com`）与 RFC 5737 / RFC 3849 文档保留地址段（`203.0.113.0/24`、`2001:db8::/32`），由 `xtask doccheck` 静态扫描守卫。
