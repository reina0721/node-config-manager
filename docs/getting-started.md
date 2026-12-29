# 首次部署

从 [README 的一键命令](../README.md#linux-一键安装与部署) 开始。`install.sh` 仅负责 Cosign OIDC 验签与原子安装 `nodectl`，随后直接交由 `nodectl bootstrap` 接管 Day-0 引导或原地升级。

## 准备

使用支持的 Debian/Ubuntu + systemd，以 root 或可 sudo 的用户连接。准备可用域名及公网 IP，保留第二个 SSH 会话与供应商控制台。核实 HTTP TCP 80、HTTPS TCP/UDP 443、REALITY TCP 8443 与实际 SSH 端口公网可达；程序不擅自重置防火墙。

## 两步完成上线

### 1. 一键安装与引导

在 VPS 上执行一键命令：

- **全新节点**：`nodectl bootstrap` 自动检测 `443` 端口空闲情况（空闲用 `443`，占用回退 `9443`），生成临时引导 TLS 证书、启动 `nodectl-admin`，并签发 30 分钟有效的一次性 `#claim=` 链接：

```text
Setup URL : https://<你的VPS_IP>/nc/setup#claim=<一次性令牌>
```

- **已有节点**：自动识别已配置的 `Active` 状态，仅更新二进制与静态控制台并平滑重启服务，零覆盖既有 `node.toml` 与密钥。

### 2. 点开链接，填域名完成初始化

在浏览器中打开上面打印的链接（首次自签名证书点击继续）：

1. 页面自动通过 `POST /nc/api/setup/claim` 兑换一次性令牌为 HttpOnly 会话，并立即从地址栏清除 `#claim=`（无需手动复制粘贴 64 位管理员令牌）。
2. 输入根域名（如 `example.com`），选择 DNS 与 TLS 证书模式（Cloudflare 自动 / 手动解析 + HTTP-01 / 仅初始化配置）。公网 IPv4、子域名与密钥均按预设自动派生。
3. 点击「完成初始化」，页面展示 5 步执行进度（生成配置 → 准备组件 → DNS/TLS → 渲染校验 → 服务切换），完成后直接进入主控制台。

> 若偏好纯终端自动化，也可直接运行 `sudo nodectl setup --domain example.com --execute`（或安装时附加 `--domain example.com`）。

## 客户端导入与更新

- 在 `/nc/` 控制台「节点与订阅 -> 客户端导出」或 `/nodes/` 页面获取最新 **Clash / Mihomo 完整配置**（兼容最新 Clash Verge Rev、FlClash、Clash Party 等 Mihomo v1.19.36 内核客户端）或 **Xray Core v26.12+ 扁平配置**。
- 后续版本升级直接重跑同一安装命令即可。

更多运维与高级参数见 [交互部署细节](automated-deployment.md) 与 [节点访问教程](node-access.md)。
