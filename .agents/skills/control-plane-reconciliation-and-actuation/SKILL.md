---
name: control-plane-reconciliation-and-actuation
description: >-
  Use when designing, implementing, or auditing control-plane policy enforcement
  (quotas, expirations, certificates), telemetry/counter scraping, or legacy-to-canonical
  config adapters to enforce closed-loop live actuation, crash-safe monotonic delta
  collection, single state-write sovereignty, and edge-only config adaptation.
disable-slash-command: true
---

# 控制面闭环对账、崩溃安全遥测与边缘适配准则

提炼自 **Oxide Omicron Reconfigurator**、**Tailscale `LocalBackend`**、**Caddy `adapt` / `/load`**、**Stalwart** 与 **Remnawave** 等一手开源控制面架构。用于在多协议基础设施控制面中消灭“账本已超限但数据面仍在放行”、“崩溃丢统计增量”以及“旧配置与新模型双轨分裂”三类隐蔽系统缺陷。

## 一、单一资格真源与闭环策略执行（Closed-Loop Policy Actuation）

基于时间或累积计数器的策略（如账号到期 `expires_at`、流量配额 `quota_bytes`、证书过期窗口）如果只在静态配置渲染或前端徽章展示阶段求值，会在运行期沦为“视觉装饰”：

1. **单一资格判定函数**：在领域内核提炼唯一的纯函数判定入口（如 `is_account_eligible(account, usage, now)`），同步驱动全部四条链路，禁止各入口只检查 `disabled` 布尔位：
   - 认证与认领准入（Login / Claim / Token 校验）；
   - 订阅与客户端配置导出（Share / Profile / URI 编译）；
   - 静态配置渲染（`xray.json` / 网关配置生成）；
   - 运行期对账执行器（Reconciler）。
2. **数据面闭环驱动（Actuation）**：后台遥测或时钟周期检测到活跃实体的资格状态由有效转为失效（首次越过 `quota_bytes` 或 `expires_at`）时，必须触发确定性的**有界防抖数据面收敛**（通过代理运行时动态 API 摘除会话，或触发合并去重的零中断重载），确保策略在秒级内真实生效，而不是等待管理员手动点“部署”。

## 二、崩溃安全的单调遥测采集（Crash-Safe Monotonic Scraping）

采集数据面流量或连接统计时，严禁在结果安全落盘前向数据面发送破坏性清零指令（例如 `xray api statsquery -reset`）：

- **破坏性清零的丢失窗口**：若子进程或 RPC 执行 `-reset` 清零了数据面内存计数器，但控制面在获取文件锁或 `atomic_write` 落盘前崩溃、超时或遇 I/O 错误，该窗口内的全部流量增量永久丢失。
- **单调快照差分法**：以只读模式查询数据面累计单调计数器，在持久账本或内存中记录每个计数器的 `last_raw_value`：
  - 若 `current >= last_raw`：增量 `delta = current - last_raw`；
  - 若 `current < last_raw`（数据面进程重启归零）：增量 `delta = current`；
  - 仅在 `atomic_write` 成功落盘后推进 `last_raw = current`，保证任意时刻崩溃重启均不丢增量、不双计。

## 三、单点状态写主权与窄端口跨叶协作（No Quadrant-2 State Smuggling）

在四象限微内核架构中，当两个同层业务域（如 `admin` 与 `proxy-access`）都需要读写同一份运行态账本（如 `traffic-stats.json`）时，禁止为了绕过“同层业务域零互导”门禁而把状态文件路径和写逻辑偷渡进底层 `system/*` 或 `platform/*` 并通过 `pub use` 向上转导：

- 底层 `system/*` 只保留无状态协议解析与单次宿主查询原语（禁止硬编码领域标签别名如特定预设入站名）；
- 状态文件的物理所有权与互斥写锁归属唯一域或窄端口实现，其他域一律通过 `contracts` 中的窄 Trait（如 `TrafficMeterPort`）经 `assemble` 静态注入访问。

## 四、边缘 `adapt` 与核心单一规范模型（Edge Adapt, Canonical Core）

面对必须永久保持向后兼容的外部配置文件（如 `node.toml` v1）与新一代正交资源模型：

- 遵循 Caddy `adapt` 原则，将历史格式兼容集中收口在**加载/落盘边界的纯适配器**中，向内存核心投影为单一规范资源模型；
- 避免将“旧内建实体补丁（`Builtin*Patch`）”与“新通用实体”作为两套并行数据流贯穿渲染器、遥测归一化和前端抽屉，否则每一项新特性都将被迫编写双份分支并持续产生行为漂移。
