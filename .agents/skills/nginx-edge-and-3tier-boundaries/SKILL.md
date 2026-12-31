---
name: nginx-edge-and-3tier-boundaries
description: >-
  Use when designing, refactoring, or auditing bare-metal Nginx/TLS edge gateways,
  shared port-443 SNI/path multiplexers, declarative virtual-host and location
  schemas, or control-plane configuration compilers to classify capabilities across
  Tier-1 auto-managed invariants, Tier-2 materialized editable defaults, and Tier-3
  visual resources, eliminate raw Nginx directive injection and alias traversal via
  strictly typed EdgeBackend models, and preserve byte-identical historical snapshot
  parity via template-version gating.
disable-slash-command: true
---

# 裸机边缘网关三层控制面定界、强类型反代编译与模板版本门控准则

当裸机节点在同一个公网 `443` 端口上复用管理控制台、订阅分发端点、多条代理传输路径（H2/H3 + Unix Domain Socket）以及多个 SNI 虚拟主机与伴生 Web 服务时，最常见的两种架构退化是：**把所有 Nginx 片段以原始字符串跨模块拼接并藏在底层配置背后**，或者反过来**把原始 `nginx.conf` 文本框直接暴露给管理台表单**。前者让管理员看不见端口复用全貌、改不动默认站点；后者则会把控制面接口直接退化为任意指令注入、目录穿越与内网 SSRF 跳板，并极易因一处语法或路径冲突把管理台自身锁死在公网之外。

面向裸机边缘网关的控制面通过**三层职责定界矩阵**、**零原始指令注入的强类型 `EdgeBackend` 模型**与**单调模板版本门控（`TEMPLATE_VERSION` Gating）**消解表达力、运维防锁死与历史快照校验之间的张力。

## 三层裸机控制面职责定界矩阵（Three-Tier Boundary Matrix）

在决定一项网关或节点能力应当“内核自动兜底”、“初始化物化为普通可删改记录”还是“暴露为控制台一等可视化工作台”前，按破坏半径与运维高频度将其归入三层边界：

### 1. Tier 1：隐式自动守护不变量（Implicit Auto-Managed Invariants）

凡写错一次就会引发**管理面自锁死、宿主机 SSH 失联、内核套接字绑定失败或凭据泄露**的底层运行物理，由控制面编译器与事务层无条件内建守护，不对用户暴露关闭开关或手工覆盖入口：

- **管理台与系统保留路径防锁死**：共享 `443` 控制台激活时，校验器要求至少存在一个启用态 `Primary` 站点承载节点主域名并自动挂载 `/nc/` 路由；任何站点（含 `Primary`、`Companion` 与 `IpDefault`）上的用户 Location 均不得遮蔽 `/.well-known/`（ACME HTTP-01 续期生命线）、主站 `/nc/` 或已启用的 `/nodes/` 订阅分发前缀。
- **80 端口 ACME 续期与 HTTPS 收敛**：`80` 端口服务器块统一由编译器自动生成，固定承载 `^~ /.well-known/acme-challenge/` 静态验证目录并将其余流量 `301` 重定向至 HTTPS 端口。
- **单点发射 `quic reuseport`**：Linux 内核与 Nginx 要求同一监听地址族（IPv4 `443` 与 IPv6 `[::]:443`）在整个配置中仅能有一个 `server` 块声明 `reuseport`，重复声明会直接导致 `nginx -t` / 启动失败。编译器将 `quic reuseport` 唯一绑定在兜底 `IpDefault`（`default_server`）块上，其余虚拟主机统一输出不含 `reuseport` 的 `listen <port> quic;`。
- **共享入站 UDS `0660` 自动挂载**：所有声明为共享 HTTPS 入口的代理入站均绑定本机 `0660` 权限私有 Unix Domain Socket；凡开启 `attach_shared_inbounds` 的虚拟主机，由编译器按协议特征确定性挂载对应 `location ^~`（如 XHTTP）或 `location =`（如 WebSocket）反代块，无需手动维护双端 socket 路径同步。
- **查询串脱敏日志（`node_safe`）**：开启订阅分发或伴生站点时，使用仅记录 `$request_method $uri`（剥离 `?token=...` 查询参数）且将 `error_log` 定向至 `/dev/null` 的 `node_safe` 日志格式，防止客户端订阅令牌或探测载荷落盘泄露。
- **预检先行与 RAII 事务回滚栈**：每次边缘配置落盘前依次通过结构化冲突校验、临时文件 `nginx -t` 与 `xray run -test` 预检（临时预检文件的 RAII 清理守卫在 `fs::write` 之前构造，并在测试草稿 `draft_edge` 上显式置位 `materialized_edge = true`，确保测到的是真实候选载荷而非回退合成的旧默认值）；切换运行态入口时压入 RAII `RollbackStack`，任一环节异常即按 LIFO 逆序无损恢复上一版配置与服务句柄。纯 `EdgeSite` / `EdgeLocation` 变更经制品差异计划精确收敛为单次 `nginx` 平滑 `reload`，零 `xray` 进程重启。
- **非劫持式宿主机策略路由**：辅助出站隧道（如独立 WARP 接口）运行在专用路由表与 `fwmark` 策略路由规则之下，表尾配置高 metric `unreachable` 实现 Fail-Closed，从不改写宿主机 `main` 路由表默认网关，确保隧道抖动时 SSH 与公网直连入站始终可达。

### 2. Tier 2：一次性物化的可编辑默认项（Materialized Editable Defaults）

开箱即用的推荐拓扑（默认代理入站与 `Host` 投影、主域名站点、伴生服务虚拟主机、兜底 IP `default_server` 及默认分流规则）若硬编码为不可删除的内核字段或靠 `Builtin*Patch` 打补丁，会迫使校验器、编译器与前端长期维护割裂的双套分支；应统一通过**边缘适配 + 单向物化水位线**落入常规 CRUD 表：

- **确定性种子 UUID 与幂等读路径适配**：未物化的存量 v1 配置在加载边界通过纯函数（`adapt_legacy_v1_to_catalogue` / `adapt_legacy_v1_to_edge`）按固定槽位名派生确定性 UUID，在内存中无副作用地投影为标准站点、Location 与入站行，读请求无需提前改写磁盘。
- **`materialized_builtins` / `materialized_edge` 防复活水位线**：全新预设建站或存量节点首次提交编辑时，将合成行正式写入配置并将对应 `materialized_*` 布尔水位线翻转为 `true`。一旦水位线为 `true`，加载器直接返回持久化的资源列表，彻底跳过默认合成逻辑——管理员主动停用或删除的任何默认站点、伴生反代或默认入站在后续重启、升级与重渲染中**永远不会静默复活**。
- **显式出厂重置动作**：当管理员确实希望找回初始推荐站点结构时，通过独立的显式 `ResetDefaults` 变更动作调用纯合成函数重新生成默认行并保持 `materialized_edge = true`，把“日常删除不诈尸”与“按需一键恢复默认”清晰分开。

### 3. Tier 3：显式可视化一等资源（Explicit Visual First-Class Resources）

将原本散落在多个业务模块中的 `NginxFragments` 字符串拼接，收敛为单一自治域持有的声明式资源与四视图运维工作台：

- **虚拟主机与优先级 Location（`EdgeSite` / `EdgeLocation`）**：以结构化实体表达站点类型（`Primary` / `Companion` / `Custom` / `IpDefault`）、SNI 域名列表、证书引用、是否挂载共享入站、`Alt-Svc` H3 宣告、日志策略及显式匹配优先级（`Exact` `=`、`PrefixPriority` `^~`、`Prefix` 与 `/` 兜底）。
- **443 端口生效路由图与分级冲突检测（`Effective443RouteMap`）**：单一纯函数按 Nginx 真实求值顺序（`Exact` → `PrefixPriority` → 最长 `Prefix` → `/` 兜底）合并展示 Tier-1 锁定系统路由、已挂载的共享 UDS 入站与 Tier-3 站点 Location，令同一 `443` 端口上的全部流量去向一屏可见并支持一键跳转源资源编辑器；冲突检测将阻塞提交的硬错误（`Error`：保留路径碰撞、同站点路径遮蔽、跨站点域名重复、主控制台站点缺失）与非阻塞运维提醒（`Warning`：存在共享入站但无站点挂载、自定义站点域名尚未纳入当前证书 SAN）明确分级，仅返回稳定结构化 `detail_code` 供前端国际化渲染。
- **证书总览与脱敏渲染预检**：统一检视域名证书、IP 证书及无证书 `421` 拒绝握手（`RejectHandshake`，防御未知 SNI 探测与域名前置）状态；提供整份或单站点级 `nginx.conf` 实时编译预览（附行数、SHA-256 摘要及针对敏感凭据的二次脱敏）与在线 `nginx -t` 试运行反馈。

## 强类型 `EdgeBackend` 与零原始指令注入

在 Web 控制台中开放“自定义 Nginx 配置片段”或“用户自定义正则 Location（`~` / `~*`）”，本质上是向管理接口开放了宿主机代码执行与任意文件读取原语（利用 `; }` 闭合逃逸注入 `lua_*` / `ssl_engine`、覆盖 `access_log` 写任意路径、利用 `$variable` 拼接泄露运行上下文，或构造灾难性回溯正则阻塞 Worker 线程）。

用封闭判别联合 `EdgeBackend` 替代原始指令字符串，在保持裸机边缘网关完整表达力的同时从根源上消除三类高频高危漏洞：

1. **`StaticDir`（消除 `alias` 目录穿越与敏感目录越界）**：
   - **路径沙箱**：`root` 仅接受归一化后严格位于 `/var/www/` 下的绝对路径（禁止 `..`、`//`，并在校验期显式排除证书私钥目录、`/etc/`、控制面状态目录及应用数据目录重叠）。
   - **弃用前缀 `alias`，统一编译为 `root` + `try_files`**：Nginx 中前缀匹配 `location /static` 搭配 `alias /var/www/app/` 是经典的 off-by-slash 目录穿越温床（请求 `/static../secret` 会越界读取 `/var/www/secret`）。编译器对前缀目录一律输出 `root <root>; index <index>; try_files $uri $uri/ <spa_fallback | =404>;`（非根前缀要求 `path` 以 `/` 结尾）；单文件精确映射（`file` 字段）仅允许在 `match_kind == Exact`（`location =`）时声明，并编译为 `root <root>; try_files /<file> =404;`，零 `alias` 指令发射。
   - **响应头字符集白名单**：`cache_control` 与仅限纯文件名的 `attachment_filename` 均执行严格 ASCII 令牌字符集校验，剥离引号、分号、换行符与 `$` 变量展开符，阻断 HTTP 响应拆分与配置块逃逸。
2. **`LoopbackProxy`（消除外网/元数据 SSRF 与本机内部特权端口越权反代）**：
   - **主机字面量锁死回环地址**：编译器固定输出 `proxy_pass http://127.0.0.1:<upstream_port>...;`，数据结构中根本不存在上游 Host 字符串字段，从构造上杜绝借 Nginx 反代探测云厂商元数据地址（`169.254.169.254`）、内网网段或 IPv4 映射 IPv6 地址（`::ffff:127.0.0.1`）的 SSRF 通道。
   - **特权端口与内部控制端口黑名单**：校验器要求 `upstream_port >= 1024`，拒绝控制面与 SSH 保留端口（如 `22`、`9080`、`9443`）、当前活跃的 HTTP/HTTPS 监听端口及所有独占 TCP 代理入站端口，并**显式封禁代理内核未鉴权的本地统计/管理端口（如 Xray gRPC API `10085`）**，防止管理员误建反代规则将内部控制句柄直接暴露到公网 `443`。
   - **复杂加固策略类型化封装（`LoopbackProxyProfile`）**：伴生服务所需的深度 Nginx 防护（例如测速服务的客户端 IP 回显端点 `404` 隐私拦截与禁用缓冲，或网盘服务的下载路径强制 `Content-Disposition: attachment`、`Content-Security-Policy: sandbox` 隔离头与登录接口 `limit_req` 限流——后者因需派生子路径正则保护块，在校验期禁止搭配 `Exact` 匹配）封装为强类型 `profile` 枚举分支，由编译器确定性展开，无需用户手写嵌套正则块。
3. **`Redirect` 与 `Status`（封闭枚举与无转义字面量）**：
   - `Redirect` 仅开放 `301 | 302 | 307 | 308` 状态码及不含空白符、分号、花括号、引号、反斜杠与 `$` 的 `https://...` 或 `/...` 目标地址；
   - `Status` 仅开放受控状态码集合（`200 | 204 | 403 | 404 | 410 | 421 | 451 | 503`）、封闭 `Content-Type` 白名单（`text/plain | text/html | application/json`）与剥离控制字符及指令元字符的短文本响应体，彻底切断经响应体逃逸单引号拼接指令的路径。

## 单调模板版本门控与历史快照逐字节对齐（`TEMPLATE_VERSION` Gating）

当渲染引擎从“静态模板 + 多模块 `NginxFragments` 拼接”升级为“统一声明式 `inbound_compile` / `edge_compile` 编译器”时，已部署节点的状态目录中仍保存着历史发布版本（`v1`..`vN-1`）的内容寻址快照与 Merkle 摘要收据。若直接改写旧版本渲染路径，存量节点执行 `verify_release` 完整性核验或回滚校验时就会因单字节空白或指令顺序变化而误报篡改故障。

通过**单调递增的 `TEMPLATE_VERSION` 能力谓词函数**解耦现行编译器演进与历史快照重放：

1. **按语义里程碑提炼纯能力谓词**：在渲染平台入口维护显式版本门控函数（如 `trusted_transport_origin(v)`、`xray_stats_enabled(v)`、`unified_inbounds_enabled(v)`、`edge_sites_enabled(v)`），而非在各处散落裸字符串比较。
2. **新旧渲染管线按归档记录的 `template_version` 精确分流**：
   - 当重放历史版本（如 `v1`..`v7`，`!edge_sites_enabled(v)`）时，渲染器执行冻结的历史模板路径，保留原有的 `NginxFragments` 贡献片段，并忽略后续版本新增的可选配置节（如 `Config.edge`、`Config.xray`），确保历史快照的每一个字节与当年落盘时的 SHA-256 / Merkle 摘要 100% 一致；
   - 当渲染当前新事务（`TEMPLATE_VERSION = "8"`，`edge_sites_enabled(v)`）时，旧业务域的 `contribute_nginx` 字符串拼接自动短路为空操作，由单一确定性编译器（`edge_compile::compile_nginx_conf`）全权接管 `nginx.conf` 生成，彻底消除新旧两套逻辑在现行版本上的叠加干扰。
3. **双向负控回归锁死（Negative-Control Parity Tests）**：每次递增 `TEMPLATE_VERSION` 时，同步配备双向回归测试——正向断言新版本编译器输出及越界安全拦截（如拦截 `/var/www/../etc`、`/nc/`、`10085` 端口与分号注入），反向固定断言 `v1`..`vN-1` 全量历史快照摘要零漂移。

## 跨技能协同

- 多协议 `Inbound` / `Host` / `Clients` / `Groups` 四维正交建模、`Host.security` 投影覆盖与 `materialized_builtins` 入站物化见 [proxy-panel-resource-modeling](../proxy-panel-resource-modeling/SKILL.md)；
- 宿主机默认路由保护、Fail-Closed 策略路由、UDS 最小特权与两阶段事务回滚见 [master-networking-proxy-ops](../master-networking-proxy-ops/SKILL.md)；
- 加载边界 `adapt` 纯函数归一化与单点状态写主权见 [control-plane-reconciliation-and-actuation](../control-plane-reconciliation-and-actuation/SKILL.md)；
- 机器契约单一真源与双向负控验证门禁见 [zero-hallucination-empirical-verification](../zero-hallucination-empirical-verification/SKILL.md)。
