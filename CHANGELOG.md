# Changelog

## 0.18.0 — 2026-12-29

- 完整还原 `project-dokidoki/console` 外壳与全部 4 个设置面板（外观/布局/动效/系统诊断）、快捷键体系与遮罩安全守卫，清除侧栏写死版本。
- 彻底重写全部 6 大业务域 19 个页面，消灭全部原始 JSON 裸页，提供分页签可视化节点配置表单、Clash/Xray 一键复制与下载、DNS/TLS 在线签发、服务一键重启、任务步骤抽屉与在线改密。
- 后端 `HostProvisioner` 自动安装 Debian/Ubuntu 缺失的 `nginx`/`unzip`，并真正接入 `CloudflareClient` DNS 同步与 `acme.sh` TLS 证书签发。

## 0.17.0 — 2026-12-29

- 取消首次部署的 `#claim=` 与 64 位令牌登录：全新主机免令牌直达 `/nc/setup`，由用户自行设置管理员用户名与密码（PBKDF2-HMAC-SHA256 存密）和域名，初始化完成后自动登录并永久锁定 `/nc/setup`。
- `/nc/login`、会话重登弹窗与 300 秒二次解锁全部切换为标准用户名/密码表单，新增 `nodectl admin reset-password` 宿主机改密命令，后端保持向后兼容既有 `token` 登录。

## 0.16.5 — 2026-12-29

- 补齐并挂载控制台前端调用的全部 10 个后端 API 路由（`/proxy-access`、`/operations`、`/fleet`、`/versions`、`/nodes`、`/network`、`/dns`、`/routing/match`），消除控制台内页 404。
- 净化 `auth.global.ts` 跳转 `/login` 的 `redirect` 参数避免携带 `#claim=`；Setup 渲染完成后自动更新 `current` 指针并在未签发正式证书时安全跳过 `nginx -t`。

## 0.16.4 — 2026-12-29

- 修复 HTTPS/HTTP2 请求因缺少 HTTP/1.1 `Host` 头（改用 `:authority`）导致 `OriginPolicy::SameHost` 误返 `origin_denied` 拦截 `#claim=` 免密登录与令牌登录的问题。
- 补齐并挂载控制台前端调用的全部 10 个后端 API 路由（`/proxy-access`、`/operations`、`/fleet`、`/versions`、`/nodes`、`/network`、`/dns`、`/routing/match`），消除控制台内页 404。
- 净化 `auth.global.ts` 跳转 `/login` 的 `redirect` 参数避免携带 `#claim=`；Setup 渲染完成后自动更新 `current` 指针并在未签发正式证书时安全跳过 `nginx -t`。

## 0.16.3 — 2026-12-29

- 修复 `install.sh` 在 `/etc/dmit-node` 目录存在但尚未生成 `node.toml` 时误执行 `nodectl validate` 导致重跑安装失败的问题。
- 修复 `nodectl bootstrap` 重跑时未先释放旧 `nodectl-admin` 占用导致 `443` 回退 `9443` 的问题，并补齐 `nodectl-admin.service` 所需的 `ReadWritePaths`。
- `/nc/setup` 默认采用 `config_only` 极速初始化模式，填写域名后即可立即进入完整控制台。

## 0.16.2 — 2026-12-29

- 修复 `nodectl-dom-admin` 直出静态 `/nc/` 控制台误用 API 专用 `Content-Security-Policy: default-src 'none'` 导致 `/nc/setup` 白屏的问题，改为基于 HTML 内联 `<script>` SHA-256 哈希生成严格的 SPA CSP。

## 0.16.1 — 2026-12-29

- 修复 `nodectl-dom-admin` 与 `nodectl-sys-host` 中朴素 `contains("..")` 误拒 Nuxt 4 静态资源 `_nuxt/_...slug_-*.js` 的问题，改为基于 `std::path::Component::Normal` 的严格路径段校验。
- 修复全新主机 `nodectl bootstrap` 尚未创建 `/etc/dmit-node` 时 `nodectl-admin.service` 可能因 `ReadWritePaths` 触发 `226/NAMESPACE` 的隐患，并改为显式上报 `systemctl` 错误。

## 0.16.0 — 2026-12-29

- 建立强类型 `NodePhase` / `OriginPolicy` / `TlsBootstrapMode` / `AdminUnitSpec` 生命周期契约；`install.sh` 精简为纯 Cosign OIDC 验签安装器并直接移交 `nodectl bootstrap`。
- 新增 30 分钟一次性 `#claim=` 令牌（`POST /nc/api/setup/claim`），全新部署打印一条可点击的 `/nc/setup#claim=...` URL，浏览器自动兑换会话并清除 hash，免去手动复制管理员令牌。
- 新增 5 步 Setup 流水线（`config -> dependencies -> dns_tls -> render_verify -> cutover`）与结构化 `JobStep` 进度回显；`/nc/setup` 动态读取预设 `wizard_defaults` 并支持 Cloudflare 自动 / 手动 HTTP-01 / 仅配置三种 TLS 模式。
- 将 HTTP/TLS 监听与优雅排空收口至 `nodectl-dom-admin::server`，将宿主机自签名证书与端口探测收口至 Q1 `nodectl-sys-host::provision`，`nodectl` 回归极薄 CLI。

## 0.15.0 — 2026-12-29

- 后端演进为 Rust 21-crate 四象限微内核，默认 DMIT 预设解耦至 `nodectl-preset-dmit`，OpenAPI 3.1 单一契约真源驱动 Nuxt 4 纯静态 `/nc/` 控制台。
- 更新依赖至 Xray Core v26.12.22、Mihomo v1.19.36、sing-box v1.14.12、usque v5.0.0、acme.sh v3.1.8；对齐最新 Clash/Xray 导出格式并退役 `clients/clash-verge/` Windows 客户端生产。

## 0.10.0

- 补齐 WireGuard、TUIC v5、AmneziaWG、MASQUE、MTProto、Tunnel 和 TUN 入口。
- 新增跨节点资源复制、入站到期、流量周期重置、出站链路和轮询组。

## 0.7.4

- 认证页支持 Mihomo 发出的 HEAD 健康检查。配置了浏览器认证的按比例分流组可在设备登录前检查三个入口的连通性。

## 0.7.3

- 配置中心可调整 XHTTP、WebSocket 和 REALITY 的分流比例。新增按比例分流的 Mihomo 完整配置及设备订阅。

## 0.7.2

- 浏览器认证与节点分发可以同时使用。管理员可下载绑定到单台设备的 Mihomo 和 Xray 订阅。
- 在线切换程序版本时重新加载已启用的节点分发服务。

## 0.7.1

- 修复浏览器提交代理登录表单时被同源检查误拒的问题。
- 切换程序版本时重新加载已启用的代理认证服务。开启认证的后台要求目标版本为 v0.7.1 或更新版本。

## 0.7.0

- 项目改名为 `node-config-manager`，应用名保留 `nodectl`。
- 增加节点浏览器认证、用户和设备管理及用户名单导入导出。
- 后台可验签升级、重新安装和回退程序及对应 WebUI。

## 0.2.0 — 2026-10-16

- 新增带精确版本、Sigstore 签名和摘要检查的安装器及工具升级入口。
- 新增 doctor/status、可预览的交互/非交互 setup、显式 schema 兼容检查。
- 保存首次入口及服务状态，新增安全卸载与卸载中断恢复；外部证书和用户数据保留。
- 修复以 root 试读 Xray 配置创建不可写日志的问题。
- 固定 Rust 1.99.1；分层文档、通用示例、社区与安全规范、发布供应链及验证门禁。

兼容：schema/template v1，完整重生成验证旧 0.1 快照；不自动升级代理依赖。0.1 历史安装缺少完整基线时拒绝猜测卸载，须依原记录恢复。发布资产/系统矩阵的实际完成状态见版本 CI 和缺口结果报告。

## 0.1.0

初始 Rust 配置生成、校验收据、接管、应用、回滚、事务恢复、证书重载及客户端导出。历史源码版本，原始交付没有正式 Release 资产。
