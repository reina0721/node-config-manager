# 运维生命周期

完整安装和保留配置更新使用 [统一安装入口](../README.md#linux-一键安装与部署)。以下为显式分层诊断和维护命令。

## 状态、诊断与变更

```sh
nodectl status
nodectl status --json
nodectl doctor --json
nodectl validate
nodectl render
# 对生成 ID 执行 diff、check、apply
```

status 汇总当前/上一版本、服务、收据、24 小时证书门槛和中断事务。doctor 聚合依赖、证书、权限、首次端口冲突并给出建议。收据存在不代表刚完成健康检查；上线仍须 check/apply。diff 给出脱敏差异及受影响服务。

## 工具升级及回退

```sh
nodectl upgrade --version v0.4.0
sudo nodectl upgrade --version v0.4.0 --execute
```

升级沿用精确版本签名安装器，先验证已有输入兼容性，失败不替换旧程序。不升级代理依赖、不重启服务。此命令只更新程序；完整向导还会审阅并执行部署计划。旧二进制按摘要保存在 `/usr/local/lib/nodectl/versions/`，回退先核对摘要，用同目录临时文件与原子替换恢复，再用原版本管理对应快照。

## 卸载与撤销接管

```sh
nodectl uninstall
sudo nodectl uninstall --execute
nodectl recover
```

默认只预览。执行前验证首次基线、备份摘要与当前入口，恢复原文件/链接、启用状态及运行状态。失败恢复安装状态，中断由 recover 撤销卸载；恢复失败保留两个日志并阻止新写入。证书、WARP、用户输入、快照、日志、程序默认保留。

0.1 历史安装没有完整的首次状态记录，升级不能补造事实。缺少 installation.json 时安全拒绝自动卸载，必须根据原始记录恢复入口和原服务状态。不能删除状态目录来绕过检查。

## 证书与告警

首次 apply 成功后为两套 acme.sh 证书配置 `--reloadcmd '/usr/local/bin/nodectl renew-hook'`。webroot 保持公网 80 可达；每 6 小时运行 cron 检查，IP 约三天更新，实际以 CA/ARI 和 notAfter 为准。监控 48 小时余量，不能等到 24 小时上线门槛。

```sh
openssl x509 -in /etc/ssl/dmit/ip/fullchain.pem -noout -checkend 172800
systemctl --failed
journalctl -u nginx -u xray -u usque-warp --since '1 hour ago'
nodectl renew-hook
```

告警接入现有监控接收端，项目没有默认外部联系人。本地失败日志不代表已发送告警。首次续期后检查 serial/notAfter 更新，“未到期跳过”仅证明调度成功。

## 备份、回滚和恢复

私密备份涵盖输入、状态/backups、原工具、双证书、acme.sh、WARP 与摘要。传出主机前加密，隔离环境演练恢复。失败先 recover，再判断 rollback；保留事务和原始证据。完整步骤见 [参考第 11–13 节](deployment.md#11-无人值守续期与监控)。

## 预发布应急恢复平面（Break-Glass）

预发布 `0.x` 演进阶段提供独立于 `nodectl-admin`、常规会话鉴权与共享 `/nc/` 反向代理链路的带外认证应急恢复平面，用于在主控制面服务故障、会话状态异常或代理配置失误锁死常规管理入口时执行受控自救。

```sh
sudo nodectl rescue-init --ttl-hours 72 --listen 127.0.0.1:9089
nodectl rescue-serve --config /etc/nodectl/rescue.json
sudo nodectl rescue-disable
```

`rescue-init`（`--ttl-hours` 有效范围 `1..=720`）通过系统随机数生成器签发 32 字节一次性明文令牌并在终端仅输出一次，磁盘端向 `0600` 非符号链接私密文件 `/etc/nodectl/rescue.json` 原子写入 `enabled`、`token_sha256`、`expires_at` 与 `listen`，同时安装并启动 `nodectl-rescue.service`（`Type=notify`、`NotifyAccess=main`、`WatchdogSec=30s`、`Restart=always`、`MemoryHigh=192M`、`MemoryMax=320M`）。`rescue-serve` 由该单元托管运行，支持 `sd_notify` 就绪、看门狗心跳及 10 秒有界优雅排空停机。`rescue-disable` 停止并移除 `nodectl-rescue.service`，重载 `systemd` 并删除 `/etc/nodectl/rescue.json`。

所有请求通过 `X-Rescue-Token` 请求头鉴权：先执行单 IP 滑动窗口失败限流（60 秒内连续失败 5 次返回 `429`），再读取 `0600` `/etc/nodectl/rescue.json` 校验 `enabled == true`、当前时间未超过 `expires_at`（停用或过期返回 `403`），并对请求令牌的 SHA-256 摘要执行恒定时间比对（缺失或错误返回 `401`）。服务全局限制请求体上限为 `16 KiB`，写操作共享单飞互斥锁（并发变更或存在在途 `admin/version-switch.json` 时返回 `409`），仅暴露以下 5 个固定恢复端点，不接受任意 Shell 命令或动态脚本输入：

| 端点 | 作用 |
| --- | --- |
| `GET /rescue/status` | 返回当前二进制版本、`dirty_journals`（`transaction.json`、`deployment.json`、`uninstall.json`、`admin-input.json`）、`current_release` 指针与核心 `systemd` 单元激活态 |
| `POST /rescue/recover` | 在互斥保护下执行中断事务与部署账本对账恢复，归位最近一次已知完好状态 |
| `POST /rescue/upgrade` | 校验目标发行标签签名与归档（请求体 `{"version": "v0.25.0", "clear_dirty_journals": false}`），按需清理脏账本，备份并替换二进制、静态控制台、`nodectl-admin.service` 与共享 `console.conf`，调度带自动回滚保护的服务重启 |
| `POST /rescue/rollback-binary` | 校验 `/usr/local/lib/nodectl/versions/` 中上一代备份二进制的宿主架构 64 字节 ELF 头，原子恢复二进制、`webui/current`、`nodectl-admin.service`（早于 `0.24.0` 自动降级为 `Type=simple`）与 `console.conf`，重载 `systemd` 并重启 `nodectl-admin` |
| `GET /rescue/logs` | 读取受管单元与诊断日志（默认 `?source=journal:nodectl-admin&lines=120`，行数收敛于 `1..=500`，包含 `nodectl-rescue`） |

### 带外应急自救操作手册

`nodectl-rescue.service` 默认仅监听本地回环 `127.0.0.1:9089`，严禁暴露公网。常规操作流程如下：

1. **通过 SSH 本地端口转发接入回环应急平面**：

   ```sh
   ssh -L 9089:127.0.0.1:9089 root@<host>
   ```

2. **检查节点状态、脏账本与核心单元**：

   ```sh
   curl -fsS -H "X-Rescue-Token: <RESCUE_TOKEN>" \
     http://127.0.0.1:9089/rescue/status | jq .
   ```

   若 `dirty_journals` 非空，可先调用 `POST /rescue/recover` 归位中断事务：

   ```sh
   curl -fsS -X POST -H "X-Rescue-Token: <RESCUE_TOKEN>" \
     http://127.0.0.1:9089/rescue/recover | jq .
   ```

3. **带外升级至目标发行版本**（校验签名与归档，按需清理脏账本并调度自动回滚重启）：

   ```sh
   curl -fsS -X POST \
     -H "X-Rescue-Token: <RESCUE_TOKEN>" \
     -H "Content-Type: application/json" \
     -d '{"version":"v0.27.3","clear_dirty_journals":false}' \
     http://127.0.0.1:9089/rescue/upgrade | jq .
   ```

4. **紧急回退至上一代备份二进制**：

   ```sh
   curl -fsS -X POST -H "X-Rescue-Token: <RESCUE_TOKEN>" \
     http://127.0.0.1:9089/rescue/rollback-binary | jq .
   ```

5. **恢复正常后及 `1.0.0` GA 发布前必须停用并清理应急平面**：

   ```sh
   sudo nodectl rescue-disable
   systemctl status nodectl-rescue.service || true
   test ! -e /etc/nodectl/rescue.json
   ```

该平面受 `pre-release-rescue` Cargo Feature 门控，`nodectl-sys-host::rescue` 内置 `CARGO_PKG_VERSION_MAJOR == "0"` 编译期硬断言，`xtask arch-check` 同步执行 GA 日落检查；主版本号进入 `1.0.0` 正式版时若未停用或移除该特性，编译与架构门禁将直接报错阻断发布。


## 客户端导出与材料恢复

一键向导成功后自动输出私密客户端目录，也可运行 `nodectl export-clients --format all --output /root/client-bundle`。profiles.json 是 Xray profiles，proxies.yaml 是 Mihomo 节点片段，weights.json 保留分配权重；合并节点时保留自己的规则。

自动部署的 rollback/recover 同时处理配置、证书、首页、续期、DNS 和服务；需要非交互 DNS 恢复时增加 `--token-file /etc/dmit-node/credentials/cloudflare-token`，也可使用原有私密 Token 文件。完成记录绑定材料指纹，现场漂移时拒绝覆盖。先用新程序完成材料恢复，再核对摘要并恢复旧程序，不能直接降级后删除新恢复记录。

## 可选协议运行时

| 入口 | 运行时 | 设备下载 |
| --- | --- | --- |
| WireGuard | 现有锁定 Xray | Xray、WireGuard |
| TUIC v5 | sing-box v1.13.13 | Mihomo、sing-box |
| AmneziaWG | 使用 amneziawg-go v3.1.20260828 的独立 Xray | Mihomo、AmneziaWG |
| MASQUE CONNECT-IP | 使用对等端隔离补丁的独立 Xray | Xray |
| MTProto | 使用统一认证网关的 mtg-multi v1.16.1 | Telegram 链接及二维码 |
| Tunnel | 现有锁定 Xray | 按来源 IP 及固定目标授权 |
| TUN | 专用网络命名空间内的 Xray | 按来源及目标路由授权 |

启用 TUIC 前运行 `sudo nodectl install-sing-box`。其他可选运行时可以从本版本源码构建。构建脚本核对上游提交、补丁、Go 版本及当前架构的二进制摘要。

```sh
bash scripts/build-proxy-adapter.sh xray-masque /tmp/nodectl-xray-masque
sudo install -o root -g root -m 0755 /tmp/nodectl-xray-masque /usr/local/bin/nodectl-xray-masque
bash scripts/build-proxy-adapter.sh xray-amneziawg /tmp/nodectl-xray-amneziawg
sudo install -o root -g root -m 0755 /tmp/nodectl-xray-amneziawg /usr/local/bin/nodectl-xray-amneziawg
bash scripts/build-proxy-adapter.sh mtg-multi /tmp/nodectl-mtg
sudo install -o root -g root -m 0755 /tmp/nodectl-mtg /usr/local/bin/nodectl-mtg
```

MASQUE 的健康探测使用可经隧道转发的 HTTPS 地址。设备通过浏览器登录后可导入原生配置。所有启用的运行时和入口都参加配置检查和应用。

TUN 表单使用专用命名空间及其接入网卡。管理员先准备命名空间内的接入链路，并启用所选地址族的转发。填写虚拟网卡的 IP 与前缀、允许来源和目标前缀。应用时 Xray 在该命名空间创建虚拟网卡并安装目标路由。

节点复制需要来源的读取权限及目标的管理权限。预览会显示依赖与重新分配的 ID。检查并应用后，配置以禁用草稿保存。目标节点可按任务 ID 查回进度和结果。
