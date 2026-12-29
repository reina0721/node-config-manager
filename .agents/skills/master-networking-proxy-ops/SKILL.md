---
name: master-networking-proxy-ops
description: >-
  Use when designing, modifying, or auditing bare-metal Linux networking, Nginx/Xray
  reverse proxy and UDS topologies, TLS 1.3/H2/H3/REALITY configurations, ACME/DNS
  provisioning, Linux RPDB/netns policy routing, WARP tunnels, captive-portal auth
  gateways, or transactional host takeover and rollback mechanisms.
disable-slash-command: true
---

# 裸机网络拓扑、代理网关与宿主事务运维准则

本文件提炼面向 Linux + systemd 裸机代理与反向代理基础设施的跨项目客观规律，守住公网对抗环境下的连接韧性、路由安全与无损回滚底线。

## 一、默认路由红线与 Fail-Closed 策略路由

- **辅助隧道绝不劫持宿主机默认路由**：任何可选出站隧道（如 WARP / CN WARP / 外部 WireGuard 接口）必须运行在独立接口与独立路由表中，严禁改写或覆盖宿主机 `main` 路由表的默认网关，保障 SSH 管理面与原生直连流量永不断联。
- **定向策略路由默认 Fail-Closed**：需要按标记（fwmark）走特定隧道的流量，在专用路由表尾部设置高 metric `unreachable` 兜底路由，并在 RPDB 规则链中显式配对 IPv4/IPv6 双栈规则；隧道未就绪或异常退出时宁可阻断该定向流量，也不静默泄漏至宿主机默认出口。
- **特权最小化与网络隔离**：内部控制面 API 与管理服务严格绑定 `127.0.0.1` 或权限受控（`0660`）私有 Unix Domain Socket（UDS），不直接暴露公网监听；隧道内认证门户保持零第三方脚本与最小严格 CSP。

## 二、确定性配置合成、事务收据与不可猜测回滚

- **快照完全确定性**：相同逻辑输入必须产生逐字节一致的渲染产物与内容寻址摘要；渲染阶段零网络请求、零外部命令执行、零非确定性时间戳或随机熵注入。
- **不可覆盖的首次基线与两阶段提交**：
  - 首次接管宿主机前落盘不可覆写的初始基线记录（原始文件摘要与服务激活态）；
  - 每次变更遵循「校验 → 渲染快照 → 预检收据 → 独占锁重查 → 写事务日志 → 原子切入口 → 真实协议握手与默认路由核验 → 提交指针」；任何一步失败按日志逆序恢复入口与服务状态，恢复失败时显式置脏锁并阻断后续写操作，绝不凭猜测继续覆盖。
- **区分可撤销本地状态与不可撤销外部副作用**：DNS 记录、ACME 已签发证书、APT 软件包升级与 WARP 注册属于外部状态——在执行前显式展示变更计划并保存准备日志，失败回滚遵守最小破坏边界（如默认保留已创建 DNS 记录与未过期证书以防触发上游频率限制）。

## 三、TLS、端口复用与实时热更新安全

- **ACME 端口生命周期严密闭合**：临时 80 端口 HTTP-01 验证服务须正确设置 IPv4/IPv6 复用与 `IPV6_V6ONLY`，并在退出前确认监听套接字完全释放，避免紧随其后的 Nginx 重载触发 `Address already in use`。
- **凭据隔离与脱敏底线**：私钥、UUID、API Token、PBKDF2 摘要与订阅密钥均采用 `0600` owner-only 存储或 systemd `LoadCredential` 传递，绝不进入命令行参数列表（`ps` 可见）、公开日志或普通错误输出；向外部工具（如 `curl`）传秘钥走 stdin 配置文件而非 CLI flag。
- **配置通用化与场景预设分离**：协议矩阵、监听端口、证书策略、客户端权重与分流规则在引擎内核中均建模为通用一等公民；特定机房或部署形态（如固定 H2/H3/REALITY/双 UDS 组合）作为显式预设蓝图在初始化时注入，绝不将其写死成阻碍后续自定义的内核特判。
