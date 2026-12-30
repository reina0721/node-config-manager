---
name: proxy-panel-resource-modeling
description: >-
  Use when designing, refactoring, or auditing multi-protocol proxy control planes,
  declarative node schemas, subscription compilers, or admin console resource drawers
  to separate server listening physics (Inbound), client edge projection (Host),
  identity authorization (Clients/Groups), and data-plane routing, handle reverse-proxy
  TLS-to-UDS security overrides, compose hybrid schema-driven drawers, and materialize
  editable presets without kernel hardcoding.
disable-slash-command: true
---

# 多协议代理控制面资源建模与预设物化准则

面向多协议代理与边缘网关的控制面在演进中极易掉入“一张扁平入站表包办监听端口、TLS 证书、分享域名与内嵌用户列表”的早期面板陷阱：一旦引入前置反向代理分流、多域名/多栈边缘入口或分组订阅，数据模型便被迫通过复制整条入站记录与客户端 UUID 来凑数。本文件提炼经 `3x-ui v3.13.5`、`Remnawave`、`Marzban` 与 `Stalwart` 一手开源架构验证的四维正交资源分解、边缘安全投影覆盖、混合式 Schema 抽屉编排与无特判预设物化规律。

## 一、四维正交资源解耦（监听物理、边缘投影、身份授权与数据面执行）

将单条代理链路的生命周期按变更频率与物理归属拆分为四个正交一等资源，消除跨层耦合与凭据孤岛：

1. **服务端监听物理（`Inbound`）**：
   - 仅描述宿主机与代理内核真实绑定的本地监听载体（TCP/UDP 套接字地址、Unix Domain Socket 路径及文件权限、独立网络命名空间）、应用层解封装协议（VLESS、Trojan、TUIC、WireGuard、MASQUE）以及本机侧传输解包与握手参数（XHTTP、WebSocket、REALITY 服务端私钥与校验目标）。
   - `Inbound` 回答“服务端进程在宿主机哪里收包、按什么字节流协议解包”，不掺杂外部公网域名、CDN 边缘端口或客户端订阅排序权重。
2. **客户端边缘投影（`Host`：`1 Inbound -> N Hosts`）**：
   - 描述外部客户端通过哪条公网路径抵达目标 `Inbound`，承载连接地址（域名、IPv4 或 IPv6 字面量）、外部端口、SNI、ALPN、HTTP Host/Path 覆盖、uTLS 指纹分布及订阅分配权重。
   - 一个 `Inbound` 可挂载任意数量的 `Host`（例如同一条后端 UDS XHTTP `Inbound` 同时投射出主域名 H2、主域名 H3、备用直连 IPv6 或中转入口等多个 `Host`）。新增边缘入口、调整客户端指纹配比或灰度切换外部域名时，只增改 `Host` 投影记录，底层代理监听与会话无须中断或复制。
3. **身份与配额授权（`Clients` / `Groups`）**：
   - 客户端主体（UUID、派生密钥材料、公钥、流量/到期/设备策略）与权限分组（`Groups`）独立于具体监听端口维护，通过多对多关联绑定至允许访问的 `Inbound` 或 `Host` 集合。
   - 轮换单个成员凭据、吊销泄露设备或向分组批量开放新协议入口时，服务端鉴权列表与全部关联 `Host` 订阅产物单点收敛更新，彻底根除同一用户在十几个入站里各自散落一份不同 UUID 的同步漂移。
4. **数据面拓扑与出站执行（`Nodes` / `Outbounds` / `Routing`）**：
   - 将受管执行节点（`Nodes`）、出站链路载体（直连出口、运行在独立路由表与策略路由标记下的 WARP 隧道、上游链式出口）与声明式分流规则（按入站标签、域名/IP 集合、协议特征路由至目标 `Outbound`）与入站接入面解耦，使接入协议调整与出口分流策略互不牵连。

## 二、前置 TLS 卸载至明文 UDS 的 `Host.security` 显式覆盖因果

在前置反向代理（如 Nginx）统一终结公网 `443` 端口 `TLS 1.3`（承载 HTTP/2、HTTP/3 与伪装站点复用）并经本机私有 Unix Domain Socket（`0660`）向后端 Xray 转发分流明文流（如 XHTTP 或 WebSocket）的拓扑中，**服务端监听安全层与客户端拨号安全层天然不对称**：

- 服务端 `Inbound` 绑定在本机 UDS 上，其 `Inbound.security` 客观为 `none`（前置 Nginx 已完成 TLS 握手与 ALPN 协商，后端重复套 TLS 只会浪费算力并破坏七层路径分流）。
- 若订阅导出器直接照搬 `Inbound.security` 生成客户端配置，导出的 Clash/Mihomo/Xray 节点将变成向公网 `443` 端口发送明文流量（`security=none`），导致全量客户端握手即刻失败；反之若为迁就订阅而在 `Inbound` 上伪造 `security=tls`，服务端渲染器又会生成错误的后端监听配置。
- 因此 `Host` 资源需持有独立的 `security` 投影覆盖枚举（`same | tls | reality | none`）：
  - `same`（公网直连监听默认项，如 `8443` REALITY 或直连 QUIC TUIC）：订阅编译器直接继承关联 `Inbound` 的加密模式与公钥/ShortId/SNI 参数，保持零重复配置；
  - `tls`（反向代理卸载至本机明文 UDS/回环监听的标准项）：服务端 `Inbound` 保持 `none` 明文解包，而 `Host` 显式声明客户端外层连接采用 `TLS 1.3` 并提供边缘端口 `443`、外部 SNI、ALPN（`h2` / `h3`）与客户端指纹参数；
  - `reality` / `none`：覆盖专用四层转发网关或内网调试入口等外层封装与内层监听不一致的拓扑，无需在模板引擎里拼凑隐式猜测规则。

## 三、混合式 Schema 驱动控制台抽屉（高密度策展主表 + 能力矩阵多态子表单）

参考 `Stalwart` 管理台与现代代理控制面的高密度界面实践，资源管理界面避开“全自动 JSON Schema 平铺渲染”与“全手写笛卡尔积条件表单”两个极端：

- **纯 Schema 自动整页渲染的退化**：将完整配置 Schema 原样交给通用表单生成器，会把低频底层参数与核心运维字段平权堆成冗长折叠框，丢失协议徽标、UDS/端口物理拓扑、关联 `Hosts` 计数与实时运行态的一屏扫视密度。
- **纯手写协议×传输组合分支的退化**：当 `M` 种协议 × `N` 种传输层 × `K` 种安全模式全靠组件内手写 `v-if` 拼接时，分支数量呈乘法膨胀；用户在抽屉内从 `VLESS + REALITY + TCP` 切向 `VLESS + None + XHTTP (UDS)` 时，极易遗留旧分支的隐藏脏字段并在提交时触发后端校验冲突。
- **混合式分层编排**：
  1. **主表与抽屉顶层骨架人工高密度策展**：列表视图聚焦运维高频决策列（启用态、监听物理载体、协议与传输摘要、关联 `Hosts` 投影标签、授权分组），抽屉首屏固定名称、监听载体选择与关联关系；
  2. **多态协议与传输配置区由判别联合 Schema + 能力矩阵（Capability Matrix）驱动**：后端单一机器契约导出各协议支持的传输层、安全封装合法组合矩阵及对应子结构 Schema；抽屉切换 `protocol`、`transport` 或 `security` 时，依据能力矩阵自动过滤非法选项，并按目标判别分支确定性裁剪与初始化专属参数块，确保任意切换路径产出的载荷均干净闭合。

## 四、场景预设物化与零内核特判（Preset Materialization）

成熟机房最佳实践（例如共享 `443` 站点伪装、`TLS 1.3` H2/H3、双 UDS XHTTP/WS、`8443` REALITY、`80/15/5` 入口权重、`5/2/3/1` 多浏览器指纹配比与独立路由表 WARP 出站）应通过**初始化物化（Materialization）**而非内核硬编码落地：

- 预设模块仅在首次初始化或管理员显式选用模板时运行，将推荐拓扑展开为一组标准、完整的声明式 `Inbound`、`Host`、`Client/Group`、`Outbound` 与 `Routing` 资源写入常规配置存储。
- 一旦物化落盘，校验器、配置渲染引擎、订阅编译器与前端抽屉对预设生成的资源与管理员手建资源一视同仁——内核、平台与业务域代码中零 `"preset_name"` 条件分支。管理员可随时在控制台中微调预设生成的某个 `Host` 权重、增删备用域名、替换传输路径或停用某条入站，享受开箱即用默认值的同时保有 100% 通用编排自由度。

## 五、内在张力与交互平衡

- **模型正交归一化 vs 单端口极简建站的心智步数**：拆分 `Inbound` 与 `Host` 解开了多入口复用死结，但管理员在仅需新建一个公网直连端口（如单独开一个 `8443` REALITY 端口）时，若被迫分两步先建 `Inbound` 再手动去另一张表建 `Host`，会感到流程繁琐。解法是在新建 `Inbound` 抽屉内提供“同步创建默认同名 `Host`（`security = same`）”的原子快捷开关：底层存储依然严格落盘正交分离的 `Inbound` 与 `Host` 记录，表层操作则保持一步到位。
- **跨技能协同**：Linux 宿主策略路由、UDS 权限边界与事务回滚协同 [master-networking-proxy-ops](../master-networking-proxy-ops/SKILL.md)；单一 OpenAPI 契约派生与零手写影子 DTO 协同 [api-contract-and-usage-design](../api-contract-and-usage-design/SKILL.md)；高密度运维工作台主表与抽屉扫视节奏协同 [master-design-karri-jobs](../master-design-karri-jobs/SKILL.md)。
