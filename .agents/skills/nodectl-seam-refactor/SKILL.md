---
name: nodectl-seam-refactor
description: Use when refactoring Rust workspace boundaries, breaking crate dependency cycles, moving files across quadrants, evolving shared contracts, or retiring legacy modules in node-config-manager. Enforces Expand-Migrate-Contract, negative-control arch tests, and zero lingering dual-track code.
---

# nodectl 架构重构与拆包演进工作流

## 1. 严格遵循 `Expand → Migrate → Contract`

1. **接缝先行（Seam-First）**：触碰 `nodectl-kernel`、`nodectl-contracts`、共享状态文件格式或外部 CLI/HTTP 协议时，先落盘最小窄 Trait、Typestate 包装或 `compat` 适配层并通过 `cargo check --workspace`。
2. **垂直切片验证**：先让单个真实业务域或单条 CLI/HTTP 路径端到端切上新接缝并跑通契约测试，校准设计后再批量迁移其余消费方。
3. **同波次物理清退**：当旧模块已被新底座 100% 接管且门禁全绿，必须在同一演进波次内物理删除旧文件、旧兼容桥与冗余配置，绝不留下新旧双轨长期并存。

## 2. 守卫先行与「负向对照（Negative Control）」铁律

凡新增依赖边界规则、禁止旧耦合写法或新增静态检查：
1. 先在 `backend/tests/arch/` 或 `console/tests/arch/` 编写守卫测试；
2. **必须执行负向对照**：在未修复代码或临时违规样本上亲手运行守卫，确认其准确报出预期违规文件与原因；
3. 严禁提交从未在违规输入上变红过的常绿假守卫。

## 3. 单向门零破坏与行为等价分刀

- 涉及磁盘持久化结构（`node.toml`、`secrets.json`、`installation.json`、`transaction.json`、`uninstall.json`、`deployment.json`、`proxy-access/access.json`）、v1–v5 历史快照校验、根目录 `install.sh` 与发行归档内 `webui/` + `webui-manifest.json` 布局的改动，必须先通过 `backend/tests/contract/` 黄金夹具验证双向兼容。
- 纯目录搬迁/拆 Crate 提交尽量不夹杂隐蔽的外部语义变更，便于 `git bisect` 快速定位；顺手发现的独立逻辑缺陷单独修复并附回归测试。

## 4. 重构语义等价协议（Refactor Parity Protocol）

跨 Crate 拆分、平台渲染整理或接缝迁移前后，必须逐项闭合四层行为等价对账，杜绝“测试绿但生产能力静默缩水”：

1. **预设默认值与全量协议表面锁对账**：运行 `make -C backend surface-check` 核验 [surface-lock.json](../../../backend/docs/specs/surface-lock.json) 中的 `preset_defaults_sha256` 与全元组 `http_operations`（`parameters` + `requestBody` + 全状态码 `responses`），确保伪装站 `web_services`、`cn_warp`、`warp`、`http3`、`80/15/5` 权重及错误码响应未在重构中发生静默漂移。
2. **全装配跨产物引用完整性（Referential Integrity）**：任何涉及 `domains/*`、`presets/*`、`nodectl-render` 或 `nodectl-assemble` 的改动，必须联动运行 `-p nodectl-assemble`（含 [behavior_parity.rs](../../../backend/crates/app/nodectl-assemble/tests/behavior_parity.rs)），验证渲染出的每条 Nginx `proxy_pass`/`grpc_pass` UDS 路径与回环端口均真实对应 `xray.json`、伴生服务配置与 systemd 单元，且 `/downloads/test.bin` 与 `Content-Security-Policy` 完整存活。
3. **零悬空域导出与零静默回退（G8 / G9）**：`domains/*/src/` 新增或迁移的 `pub fn` 必须在 `backend/crates/` 生产代码中真实接入（G9 `unwired-domain-pub-fn`，单测自调不算完成装配）；`nodectl-render` 与 `nodectl-tx` 中可失败模板/恢复调用不得以无注释 `.unwrap_or_else(...)` 吞错降级（G8 `silent-render-fallback`）。
4. **大幅删行与关键护栏符号逐行交代**：当单次编辑使生产代码行数缩减超过 30%（`>= 20` 行块）或移除 `limit_req`、`Content-Security-Policy`、`RollbackLedger`、`WizardDefaults` 等关键护栏符号时，须逐条核对旧分支是否已在下游等价承接，必要时唤起只读审计伙伴 `behavior-parity-auditor` 构造反例复核。
