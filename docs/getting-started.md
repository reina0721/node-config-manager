# 首次部署

从 [README 的一键命令](../README.md#linux-一键安装与部署) 开始。脚本默认直接验签部署 `nodectl` 与纯静态 `/nc/` 引导控制台，不再在终端弹出十几步配置问答。

## 准备

使用支持的 Debian/Ubuntu + systemd，以 root 或可 sudo 的用户连接。准备可用域名及公网 IP，保留第二个 SSH 会话与供应商控制台。核实 HTTP TCP 80、HTTPS TCP/UDP 443、REALITY TCP 8443 与实际 SSH 端口公网可达；程序不擅自重置防火墙。

## 两步完成上线

### 1. 脚本直接部署

执行一键脚本后，程序自动完成系统校验、Cosign OIDC 验签、原子安装 `nodectl` 与纯静态 `/nc/` 控制台资源，并启动 `nodectl-admin` 引导服务。首次部署会在终端私密输出一次性管理员令牌。

### 2. 在 `setup` 初始化必要数据（仅填域名）

以下两种入口共用同一套极简初始化内核，只需提供**域名**（公网 IPv4/IPv6 自动探测、主域 `speedtest.<domain>` 与 REALITY 域 `files.<domain>` 自动派生、传输路径与密钥自动生成）：

- **方式 A — Web 控制台 `/nc/setup`（推荐）**：
  1. 在本机建立安全 SSH 隧道：`ssh -L 9080:127.0.0.1:9080 root@<VPS-IP>`
  2. 浏览器打开 `http://127.0.0.1:9080/nc/setup`，粘贴管理员令牌登录后，仅输入域名（可选展开填写 Cloudflare DNS Token 与 ACME 邮箱）点击初始化。
- **方式 B — 极简 CLI 命令**：
  ```sh
  sudo nodectl setup --domain example.com --execute
  ```

初始化完成后，所有其余可选功能（WARP、CN WARP、LibreSpeed / OpenList 伴生服务、VLESS ML-KEM-768 加密、客户端分流权重、多协议目录与用户管理）均在 `/nc/` 控制台中按需启用和调整。

## 客户端导入与更新

- 在 `/nc/` 控制台「节点与订阅 -> 客户端导出」或 `/nodes/` 页面获取最新 **Clash / Mihomo 完整配置**（兼容最新 Clash Verge Rev、FlClash、Clash Party 等主流 Mihomo v1.19.36 内核客户端）或 **Xray Core v26.12+ 扁平配置**。
- 后续版本升级直接重跑同一安装命令；已有 `node.toml`、密钥与服务状态会被自动保留，不会覆盖既有配置。

更多运维与高级参数见 [交互部署细节](automated-deployment.md) 与 [节点访问教程](node-access.md)。
