# 自治业务域 Crate `README.md` 标准骨架

每个位于 `backend/crates/domains/nodectl-dom-<name>/` 的自治业务域须维护同目录 `README.md`，保持现在时简洁事实陈述，包含以下标准章节：

```markdown
# nodectl-dom-<name>

<1-2 句：本域的单一写主权边界与核心能力。>

## 职责与边界

- **独占写主权**：<持久化文件/目录、运行时 Socket 或 systemd 单元列表>
- **消费的窄端口**：<`nodectl-contracts` 中的宿主/跨域 Trait>
- **实现的贡献槽**：<`RenderContributor` / `LifecycleContributor` / `DowngradeFloorContributor` 等>
- **可拔除性**：在 `nodectl-assemble` 关闭 feature `dom-<name>` 后，其余系统零编译错误、零残留配置。

## 对外契约与状态文件

<列出本域管理的持久化 JSON/TOML 文件格式版本、HTTP 端点或 UDS 协议摘要；HTTP 域须显式链接至公共协议基座 `../../../docs/specs/http-and-auth.md`。>

## 错误码与恢复语义

| ErrorCode | 触发根因 | 消费方/运维恢复动作 |
|---|---|---|
| `<domain>.<code>` | <源自真实源码拒绝分支的精确条件> | <明确可执行的修复或重试动作> |

## 快速验证

\`\`\`sh
cargo test -p nodectl-dom-<name> --locked
\`\`\`
```
