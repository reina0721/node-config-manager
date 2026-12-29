---
name: nodectl-domain-crate
description: Use when creating or modifying an autonomous domain crate under backend/crates/domains/ in node-config-manager, ensuring zero cross-leaf dependencies, pure core logic, typed SPI contributions, utoipa OpenAPI parity, and colocated README and tests.
---

# nodectl 自治业务域 Crate 开发工作流

所有业务域均作为独立自治 Crate 位于 `backend/crates/domains/nodectl-dom-<name>/`。**任意两个业务域 Crate 之间严禁在 `Cargo.toml` 中互相依赖（含 `dev-dependencies`）**，跨叶协作一律通过 `nodectl-contracts` 声明窄 Trait，并由 `nodectl-assemble` 在启动期静态装配。

## 单域 Crate 标准开发五步

1. **边界与目录解剖**：
   ```text
   backend/crates/domains/nodectl-dom-<name>/
   ├── Cargo.toml        # 仅可依赖 kernel / contracts / system / platform 与受管三方库；严禁依赖其他 dom-* 或 preset-*
   ├── README.md         # 职责边界、实现的 SPI 贡献、持久化状态文件、对外端点与错误码表（骨架见 references/domain-crate-readme-skeleton.md）
   ├── assets/           # 【按需】本域独有的内嵌静态资产（如 dom-share/assets/、dom-web-services/assets/）
   ├── templates/        # 【按需】本域独有的 MiniJinja / systemd 模板
   └── src/
       ├── lib.rs        # 薄公开入口：导出领域服务与 SPI Contributor 实现（零全局状态、零 init 魔法）
       ├── model.rs      # 领域内部状态机与不变量（纯 Rust，支持内存单元测试）
       └── ...           # 按子职责拆分模块，单文件克制体量（常规 <= 500 LOC）
   ```
2. **纯逻辑与宿主机副作用分离**：
   - 纯规则校验、配置合成与状态推演严禁直接调用 `std::process::Command` 或写系统路径，统一经 `nodectl-contracts` 窄端口（`ProcessRunner`、`SystemdPort`、`PromptPort`）注入，在单测中以内存替身跑通核心分支与异常路径。
3. **错误码纯净与脱敏底线**：
   - 返回 `nodectl_kernel::DomainError` 及本域稳定 `ErrorCode` 变体，**严禁硬编码面向用户的中文错误文案**，严禁将第三方原始 stdout/stderr 或密钥原文直接拼接进公开错误。
4. **SPI 贡献与预设零侵入**：
   - 通过实现 `RenderContributor`、`LifecycleContributor`、`HealthContributor`、`DowngradeFloorContributor` 等窄 Trait 接入系统；严禁在本域代码中硬编码 `"dmit"` 等特定场景预设判断。
5. **就近文档、契约同步与单叶快验**：
   - 按 [domain-crate-readme-skeleton.md](references/domain-crate-readme-skeleton.md) 同步更新本域 `README.md`；若涉及 HTTP DTO/路由，确保 `utoipa` 注解完备并运行：
     ```sh
     cargo test -p nodectl-dom-<name> --locked
     make -C backend arch-check
     ```
   - 接入 `nodectl-assemble` 后补跑冷拔除检查 `cargo check -p nodectl-assemble --no-default-features --locked`，验证本域具备物理可拔除性。
