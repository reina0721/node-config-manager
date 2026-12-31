---
name: proxy-panel-resource-modeling
description: >-
  Use when designing, refactoring, or auditing multi-protocol proxy control planes,
  declarative node schemas, unified inbound compilers, subscription exporters, or
  admin console resource drawers to separate server listening physics (Inbound),
  client edge projection (Host), identity authorization (Clients/Groups), and
  data-plane routing, handle reverse-proxy TLS-to-UDS security overrides, materialize
  editable presets via idempotent edge adaptation without welded built-ins or
  split-brain renderers, and structure flat object-noun console navigation with
  6-tab inbound editors.
disable-slash-command: true
---

# 多协议代理控制面资源建模与预设物化准则

面向多协议代理与边缘网关的控制面若采用“单张扁平入站表包办监听端口、TLS 证书、分享域名与内嵌用户列表”的早期面板结构，一旦引入前置反向代理分流、多域名/多栈边缘入口或分组订阅，数据模型便只能靠复制整条入站记录与客户端 UUID 维持运转。参照 `3x-ui v3.13.5`、`Remnawave`、`Marzban` 与 `Stalwart` 的一手开源架构，多协议控制面应建立在四维正交资源解耦、边缘安全投影覆盖、幂等预设物化、单轨统一编译与扁平对象名词工作台之上。

## 四维正交资源模型

按变更频率与物理职责将单条代理链路的生命周期拆分为四个正交一等资源，消除跨层耦合与凭据孤岛：

1. **服务端监听物理（`Inbound`）**：
   - 仅描述宿主机与代理内核真实绑定的本地监听载体（TCP/UDP 套接字地址、Unix Domain Socket 路径及文件权限、独立网络命名空间）、应用层解封装协议（VLESS、Trojan、TUIC、WireGuard、MASQUE）以及本机侧传输解包与握手参数（XHTTP、WebSocket、REALITY 服务端私钥与校验目标）。
   - `Inbound` 仅定义服务端进程在宿主机何处收包、按何种字节流协议解包，不掺杂外部公网域名、CDN 边缘端口或客户端订阅排序权重。
2. **客户端边缘投影（`Host`：`1 Inbound -> N Hosts`）**：
   - 描述外部客户端通过哪条公网路径抵达目标 `Inbound`，承载连接地址（域名、IPv4 或 IPv6 字面量）、外部端口、SNI、ALPN、HTTP Host/Path 覆盖、uTLS 指纹分布及订阅分配权重。
   - 单个 `Inbound` 可挂载任意数量的 `Host`（例如同一条后端 UDS XHTTP `Inbound` 同时投射出主域名 H2、主域名 H3、备用直连 IPv6 或中转入口等多个 `Host`）。新增边缘入口、调整客户端指纹配比或灰度切换外部域名时，仅增改 `Host` 投影记录，底层代理监听与活跃会话保持连续。
3. **身份与配额授权（`Clients` / `Groups`）**：
   - 客户端主体（UUID、派生密钥材料、公钥、流量/到期/设备策略）与权限分组（`Groups`）独立于具体监听端口维护，通过多对多关联绑定至允许访问的 `Inbound` 或 `Host` 集合。
   - 轮换单个成员凭据、吊销泄露设备或向分组批量开放新协议入口时，服务端鉴权列表与全部关联 `Host` 订阅产物单点收敛更新，避免同一用户在多条入站中散落不同 UUID 引发同步漂移。
4. **数据面拓扑与出站执行（`Nodes` / `Outbounds` / `Routing`）**：
   - 将受管执行节点（`Nodes`）、出站链路载体（直连出口、运行在独立路由表与策略路由标记下的 WARP 隧道、上游链式出口）与声明式分流规则（按入站标签、域名/IP 集合、协议特征路由至目标 `Outbound`）同入站接入面解耦，使接入协议调整与出口分流策略互不牵连。

## 前置 TLS 卸载至明文 UDS 的 `Host.security` 投影覆盖

在前置反向代理（如 Nginx）统一终结公网 `443` 端口 `TLS 1.3`（承载 HTTP/2、HTTP/3 与站点复用）并经本机私有 Unix Domain Socket（`0660`）向后端 Xray 转发分流明文流（如 XHTTP 或 WebSocket）的拓扑中，**服务端监听安全层与客户端拨号安全层天然不对称**：

- 服务端 `Inbound` 绑定在本机 UDS 上，其 `Inbound.security` 客观为 `none`（前置 Nginx 已完成 TLS 握手与 ALPN 协商，后端重复套 TLS 会损耗算力并破坏七层路径分流）。
- 若订阅导出器直接照搬 `Inbound.security` 生成客户端配置，导出的 Clash/Mihomo/Xray 节点会向公网 `443` 端口发送明文流量（`security=none`）导致握手失败；反之若为迁就订阅而在 `Inbound` 上伪造 `security=tls`，服务端渲染器又会生成错误的后端监听配置。
- `Host` 资源因此持有独立的 `security` 投影覆盖枚举（`same | tls | reality | none`）：
  - `same`（公网直连监听默认项，如 `8443` REALITY 或直连 QUIC TUIC）：订阅编译器直接继承关联 `Inbound` 的加密模式与公钥/ShortId/SNI 参数，保持零重复配置；
  - `tls`（反向代理卸载至本机明文 UDS/回环监听的标准项）：服务端 `Inbound` 保持 `none` 明文解包，而 `Host` 显式声明客户端外层连接采用 `TLS 1.3` 并提供边缘端口 `443`、外部 SNI、ALPN（`h2` / `h3`）与客户端指纹参数；
  - `reality` / `none`：覆盖专用四层转发网关或内网调试入口等外层封装与内层监听不一致的拓扑，无需在模板层拼凑隐式猜测规则。

## 预设物化、零焊死内建资源与幂等边缘适配

成熟机房拓扑（例如共享 `443` 站点复用、`TLS 1.3` H2/H3、双 UDS XHTTP/WS、`8443` REALITY、`80/15/5` 入口权重、`5/2/3/1` 多浏览器指纹配比与独立路由表 WARP 出站）应通过**初始化物化（Preset Materialization）**落入标准资源表，消除内核硬编码与“二等公民”补丁模型：

- **警惕“焊死核心入站 + 外挂扩展列表 + `BuiltinInboundPatch`”反模式**：将预设默认入站硬编码为不可删除的固定结构体字段，另开一张受管扩展入站表，再用 `BuiltinInboundPatch` 覆盖少数开关或路径参数，会制造永久割裂的两套资源体系——管理员无法像管理普通记录那样修改预设入站的传输参数或彻底移除不需要的默认端口，而校验器、流量统计归一化、订阅编译器与控制台界面被迫为每一项能力维护双份分支。
- **新鲜初始化直接物化真实行**：预设模块仅在首次建站或管理员显式选用模板时执行，将完整拓扑一次性展开为标准声明式 `Inbound`、`Host`、`Client/Group`、`Outbound` 与 `Routing` 记录并置 `materialized_builtins = true`。落盘后内核、平台与业务域零 `"preset_name"` 特判分支，预设生成的记录与手建记录拥有完全对等的编辑、停用与删除语义。
- **`materialized_builtins: bool` 与幂等 `adapt_legacy_v1_to_catalogue` 边缘适配**：
  - 存量旧版配置（`materialized_builtins == false`）在加载边界经幂等纯函数 `adapt_legacy_v1_to_catalogue` 透明映射为内存中的标准目录行，读路径无需预先改写磁盘即可呈现完整统一模型；
  - 首次发生任何配置变更落盘时，持久化标准目录行并同步将 `materialized_builtins` 翻转为 `true`；一旦置为 `true`，加载器不再运行旧版默认行合成逻辑，确保管理员主动停用或删除的默认入站/投影在后续重启与重载中**永不诈尸复活**；
  - 历史发布包快照校验（`verify_release`）按归档记录的模板版本号（template-version gating）分流，使引入物化目录前的历史快照继续保持逐字节一致的哈希校验能力，同时不锁死现行可编辑配置的演进。

## 单轨统一入站编译链路

服务端配置生成阶段将全部入站资源收敛于单一编译器，不按资源来源拆分双套渲染实现：

- **双轨渲染（Split-Brain Renderer）的必然漂移**：若将“预设/内建入站”放在旧核心渲染模块生成，而将“用户受管入站”放在另一目录域模块独立拼接，两套代码在演进中必然出现特性失步——例如一侧遗漏 `streamSettings` 细节、后量子密钥交换（PQ）参数、IPv6 双栈监听标志或加固版 Nginx UDS 反代指令（缓冲控制、真实客户端 IP 透传、超时与权限边界），甚至在多设备凭据派生上产生不一致的客户端 UUID。
- **单一 `Inbound -> XrayInbound + NginxLocation` 编译器**：无论一条 `Inbound` 来自首次预设物化、旧配置边缘适配还是管理员在控制台新建，均输入同一个 `Inbound -> XrayInbound + NginxLocation` 统一编译管线，集中产出后端代理监听块与配对的前置反向代理分流块，从根源上保证安全加固基线、传输层能力与客户端身份注入在全量入站上完全一致。

## 扁平对象名词导航与六分页入站编辑器

控制台信息架构与资源编辑界面参照 `3x-ui v3.13.5` 的一跳直达对象导航与 `Stalwart` 的混合式能力矩阵表单组织，兼顾运维扫视速度与多协议参数完整性：

1. **一跳扁平对象名词侧栏（`3x-ui v3.13.5` 导航基线）**：
   - 顶层侧边栏直接平铺核心运维对象名词：`Overview`、`Inbounds`、`Clients`、`Groups`、`Hosts`、`Outbounds`、`Routing`、`Xray`、`Nodes`、`Settings`，任意一等资源一次点击直达主表。
   - 避免将核心代理资源深埋在多级嵌套水平 Tab 之下，亦避免将正交的“协议 + 传输 + 安全”字段黑盒压缩成不可拆解的合成三元组下拉项而剥夺细粒度调参能力。
2. **六分页入站编辑器（6-Tab Inbound Editor）**：
   - 入站新增/编辑弹窗或抽屉按物理职责划分为六个稳定分页：`Basic`（备注、启用态、监听地址/端口或 UDS 路径与权限）、`Protocol`（协议选择、流控/解密等协议专属参数、授权访问分组）、`Transport`（`tcp` / `xhttp` / `ws` / `grpc` 帧封装、路径/Host 标头与套接字选项）、`Security`（`none` / `tls` / `reality` 证书链、私钥、`dest`、`serverNames`、`shortIds`）、`Sniffing`（流量嗅探开关、目标覆盖与仅元数据路由）以及 `Advanced JSON`（实时编译产物只读预览或受控底层检视）。
3. **混合式高密度主表与能力矩阵裁剪**：
   - 主表人工策展高频运维决策列（启用态、监听载体、协议/传输/安全徽标、关联 `Hosts` 投影计数、授权分组与实时流量），避开把整份 JSON Schema 平铺成冗长通用折叠表单的退化；
   - 编辑器内部的多态参数区由后端单一机器契约导出的判别联合 Schema 与能力矩阵（Capability Matrix）驱动：切换 `protocol`、`transport` 或 `security` 时自动过滤非法组合，并确定性裁剪与初始化目标分支参数块，防止手写笛卡尔积 `v-if` 残留旧分支脏字段引发提交校验冲突。

## 单端口快捷建站与跨模块协同

- **Stalwart 轴向正交谓词（严禁硬编码 `Stack` 组合白名单）**：
  - 入站校验与能力矩阵（`/catalogue/capabilities`）必须按 `Protocol::allowed_transports()`、`allowed_securities(protocol, transport)`、`allowed_listeners(protocol, transport, security)` 正交谓词派生，仅编码上游内核客观物理约束（例如 `Xray-core v26` `REALITY` 仅支持 `raw|xhttp|grpc`、`Vision` 仅支持 `vless + raw + {tls, reality}`、`Hysteria2` 绑定 `tls`），**严禁**将 `ws`/`xhttp`/`grpc`/`httpupgrade`/`raw` 人为绑死到 Nginx `443` 共享端口或强制 `TLS`。独立端口明文（`Dedicated + Security::None`，如 Cloudflare CDN 源站 `8080`/`8880`）、独立端口 TLS、UDS（`port = 0` + `uds_socket`）与可选 Nginx 443 共享（`SharedHttps`）均须作为一等自由组合放行。
  - 前端入站编辑器必须将 `协议` 前置至 `基础` 标签页、默认创建独立端口 + 明文（`none`），严禁跨标签页静默劫持用户的监听模式、端口或安全层选择；在 `shared-https` 模式下隐藏 `Listen IP` 并在 `安全` 页明确展示 Nginx 443 终结 TLS 的边界提示。
- **3x-ui 四分页主机投影与多地址 `:port` 芯片输入**：
  - 主机编辑器按 `基本` / `安全` / `高级` / `Clash (Mihomo)` 四分页组织：`地址` 与 `标签` 采用多条目芯片输入（支持 `domain`、`domain:port`、`ipv4:port`、`[ipv6]:port` 覆盖 `Host.port`，且允许 `Host.port = 0` 继承入站端口），`节点` 使用真实节点下拉框；禁止破坏性 watcher 覆盖用户输入端口或清空已填字段；所有四大订阅导出器（`Xray`、`Mihomo`、`Sing-box`、`Share URI`）在明文（`none`）下必须输出 `tls: false` 并零注入 `alpn`/`servername`/`fingerprint`，在 `SharedHttps` 下默认 `HostSecurity::Same` 必须投影为 `tls`，并在 `TLS` 覆写下按传输层补齐默认 ALPN（`ws`/`httpupgrade` -> `http/1.1`、`grpc` -> `h2`、`hysteria` -> `h3`）。
- **每版上线双面板实操验收清单（Adversarial Live Scenario QA）**：
  - 每次发版升级线上节点后，必须实操走通四类高频端到端场景并校验零 4xx/5xx、零 JS 异常、零 `1015px`/`1440px` 主表操作列截断：(1) Cloudflare CDN 加速闭环（独立端口明文 `vless + ws + none` + 多地址 `:port` 优选芯片主机 + `Host` 头与 `same`/`tls` 双模式导出验证）；(2) 独立端口直连 REALITY；(3) 独立端口直连 TLS；(4) Nginx 443 共享反代（验证既有物化入站与新建 `shared-https` 边界）。
- **正交落盘与一步建站兼顾**：拆分 `Inbound` 与 `Host` 解开了多入口复用耦合；针对“仅需新建一个公网直连端口（如 `8443` REALITY）”的高频单步场景，在入站编辑器 `Basic` 分页提供“同步创建同名默认 `Host`（`security = same`）”原子快捷开关，使底层继续落盘正交分离的 `Inbound` 与 `Host` 记录，表层操作保持一步闭环。
- **后端单一权威 `ProtocolCapabilityMatrix` 与上游一手版本演进防漂移**：
  - 所有协议支持的传输层、按传输层约束的安全层（例如 `Xray-core v26` 严格限定 `REALITY` 仅允许 `raw | xhttp | grpc`，`Hysteria2` 绑定 `tls`，`http`/`mixed` 默认允许 `none` 与 `tls`）、流控/回落/嗅探/Sockopt 支持态、以及各订阅格式（`xray` / `mihomo` / `sing-box` / `uri`）导出支持矩阵，统一在后端契约层声明并经 OpenAPI 导出至控制台消费，杜绝前后端双份硬编码表漂移。
  - 新增协议或升级代理内核前，必须直接核查锁定版本的一手源码（而非沿用旧面板惯性字段）：对上游已移除项（如 `Xray-core v26` 移除的 `allowInsecure`、`echForceQuery`、`security=xtls`、`h2`/`quic`/`domainsocket` 传输、`vmess.alterId`/`detour`、`shadowsocks:none`/`ivCheck`、`inbound.allocate`、`outbound.proxySettings`/`mux`、以及 `mKCP` 旧内联加密迁至 `finalmask.udp` `mkcp-aes128gcm`/`mkcp-original` + `header-*`）建立负向对照单测，并在入站/出站渲染器中零输出；同时对非流式入站（`wireguard`/`tunnel`/`tun`）省略 `streamSettings.network`，对非对称密钥材料（`mldsa65_seed`、`ech_server_keys`）统一落入加密 `Secrets`（`0600`）而绝不写入明文 `node.toml`。
  - 非特权 `User=xray, Group=<nginx_user>` 守护进程若需加载宿主机独占端口 TLS 证书，须在运行期前置准备与 `renew-hook` 中将证书目录对齐为 `0750`、证书与私钥对齐为 `0640 root:<nginx_user>`，避免 `xray run -test`（root）通过而 `systemd` 实机启动 `permission denied` 的盲区。
- **关联准则**：宿主机策略路由、UDS 权限边界与两阶段事务回滚见 [master-networking-proxy-ops](../master-networking-proxy-ops/SKILL.md)；加载边界边缘适配与单点状态写主权见 [control-plane-reconciliation-and-actuation](../control-plane-reconciliation-and-actuation/SKILL.md)；单一 OpenAPI 契约派生与零手写影子 DTO 见 [api-contract-and-usage-design](../api-contract-and-usage-design/SKILL.md)；高密度运维工作台主表与扫视节奏见 [master-design-karri-jobs](../master-design-karri-jobs/SKILL.md)。
