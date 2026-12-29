# 首次部署

从 [README 的一键命令](../README.md#linux-一键安装与部署) 开始。`install.sh` 仅负责 Cosign OIDC 验签与原子安装 `nodectl`，随后直接交由 `nodectl bootstrap` 接管 Day-0 引导或原地升级。

## 准备

使用支持的 Debian/Ubuntu + systemd，以 root 或可 sudo 的用户连接。准备可用域名及公网 IP，保留第二个 SSH 会话与供应商控制台。核实 HTTP TCP 80、HTTPS TCP/UDP 443、REALITY TCP 8443 与实际 SSH 端口公网可达；程序不擅自重置防火墙。

## 两步完成上线

### 1. 一键安装与引导

在 VPS 上执行一键命令：

- **全新节点**：`nodectl bootstrap` 自动检测 `443` 端口空闲情况（空闲用 `443`，占用回退 `9443`），生成临时引导 TLS 证书并启动 `nodectl-admin`，终端直接打印：

```text
Open Setup : https://<你的VPS_IP>/nc/setup
```

- **已有节点**：自动识别已配置的 `Active` 状态，仅更新二进制与静态控制台并平滑重启服务，零覆盖既有 `node.toml` 与密钥。

### 2. 打开 `/nc/setup`，自设用户名密码与域名

直接在浏览器打开上面打印的 `https://<你的VPS_IP>/nc/setup`（首次自签名证书点击继续，**无需任何令牌**）：

1. 填写自定义的**管理员用户名**与**管理员密码**（至少 8 位），输入节点**域名**（如 `example.com`）。公网 IPv4、主域名与 REALITY 域名均按预设自动派生。
2. 点击「完成初始化」，系统自动写入账号哈希（PBKDF2-HMAC-SHA256）、生成节点配置与密钥快照并自动签发登录会话，点击「进入控制台」即可直接使用。
3. 初始化完成后 `/nc/setup` 自动永久锁定；后续访问 `/nc/login` 使用自己设置的用户名和密码登录。忘记密码可在宿主机执行：
   ```bash
   sudo nodectl admin reset-password --username admin --password <新密码>
   ```

## 客户端导入与更新

- 在 `/nc/` 控制台「节点与订阅 -> 客户端导出」或 `/nodes/` 页面获取最新 **Clash / Mihomo 完整配置**（兼容最新 Clash Verge Rev、FlClash、Clash Party 等 Mihomo v1.19.36 内核客户端）或 **Xray Core v26.12+ 扁平配置**。
- 后续版本升级直接重跑同一安装命令即可。

更多运维与高级参数见 [交互部署细节](automated-deployment.md) 与 [节点访问教程](node-access.md)。
