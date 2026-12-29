---
name: master-rust-systems
description: >-
  Use when designing, writing, or reviewing Rust workspaces, crate dependency graphs,
  typestate APIs, structured error taxonomies, Tokio async/blocking boundaries,
  RAII resource teardown, subprocess or Linux syscall isolation, and release binaries.
disable-slash-command: true
---

# Rust 系统工程与编译期防呆架构准则

本文件定义面向长生命周期 Rust 系统程序与基础设施守护进程的工程第一性原理，发挥 Rust 类型系统与 Cargo Workspace 的编译期强制力，而非机械复刻其他语言的运行时间接层。

## 一、Cargo Workspace 即编译期强架构边界

- **让 `rustc` 替人守边界**：单向无环层级（`kernel ← contracts ← system ← platform ← domains / integrations ← presets ← assemble ← bin`）直接通过多 Crate `Cargo.toml` 声明落盘。兄弟业务域之间在 `Cargo.toml` 中零直接依赖；跨域协作通过下层 `contracts` 窄 Trait 或代数事件类型衔接，由组合根 `assemble` 在启动期显式装配。
- **拒绝隐式全局与链接期魔法**：严禁包级可变全局单例（如 `OnceLock<Mutex<...>>` 充当业务服务定位器）以及 `ctor` / `inventory` 隐藏自注册。所有状态、时钟、子进程执行器与持久化存储句柄均通过显式构造参数传入不可变 `Arc` 装配图，确保并发测试完全隔离、启动与停机顺序 100% 可追踪。
- **按深模块切分，兼顾孤儿规则**：每个 Crate 应承载完整内聚的状态主权与业务语义（典型 500–3,500 行），避免为薄透传包装拆出数十个微型 Crate 导致孤儿规则（Orphan Rule）摩擦与构建膨胀。

## 二、Typestate 与代数类型令非法状态不可构造

- **把运行期前置条件前移至类型系统**：凡存在严格前置阶段的状态流（如 `Config -> ValidatedConfig`、`Transaction<Prepared> -> Transaction<Checked> -> Transaction<Applied> -> Transaction<Committed>`），通过私有字段封装与消费所有权的状态迁移方法确保未校验配置无法进入渲染、未通过预检收据无法进入应用。
- **枚举闭合优先于布尔标志组合**：拒绝在结构体中堆砌 `is_legacy`、`is_shared`、`is_advanced` 等互相冲突的布尔组合，改用显式状态枚举承载各分支专属字段，配合 `match` 穷尽检查在编译期兜底新增变体。

## 三、错误语义与文案彻底解耦

- **库层 `thiserror`，边缘 `anyhow`**：所有内核、系统、平台与领域 Crate 返回结构化 `DomainError`（含稳定机器 `ErrorCode`、结构化字段错误与 `#[source]` 原因链）；`anyhow::Result` 仅允许存在于最外层 CLI 二进制或开发工具入口。
- **零字符串匹配、零文案渗漏、零生产 `unwrap`**：严禁通过 `err.to_string().contains(...)` 分支判断业务错误；严禁在领域或 API 错误响应中硬编码面向用户的自然语言长句（本地化提示由消费端按 `ErrorCode` 映射）；生产路径严禁裸 `.unwrap()` / `.expect()`，显式处理或向上传播。

## 四、Tokio 异步边界、RAII 兜底与进程组停稳

- **异步执行器绝不被阻塞调用饿死**：所有同步磁盘重 I/O、PBKDF2 密码哈希、子进程阻塞等待或 `fs2` 文件锁获取必须隔离在 `tokio::task::spawn_blocking`（并受有界信号量背压保护）或专用 OS 线程中执行，禁止在 Tokio worker 线程中持跨 `.await` 的 `std::sync::Mutex`。
- **双保险资源回收（显式排空 + `Drop` 兜底）**：
  - 正常关闭严格执行 `CancellationToken` 停准入 → `TaskTracker` 有界排空在途任务 → 逆序释放底层锁/句柄；
  - 对外层文件锁、临时目录、维护模式标记与外部子进程配齐 RAII Guard，确保 Panic 或提前 `?` 返回时仍能自动收尾；
  - 派生外部子进程统一清理继承环境（`env_clear`）、绑定独立进程组并带硬超时，超时先 `SIGTERM` 再 `SIGKILL` 整组回收，杜绝僵尸/孤儿进程霸占端口或文件锁。

## 五、最小 `unsafe`、静态依赖卫生与单二进制确定性

- **`unsafe` 严控在最底层系统 Crate**：每一处 `unsafe`（如 `libc::statvfs`、`tcgetattr`、FD `CLOEXEC` 操作）必须封装为安全 Rust 抽象并附 `// SAFETY:` 不变量注释，领域与平台 Crate 保持 `#![forbid(unsafe_code)]`。
- **单一锁定真源与可复现构建**：编译期 `include_str!` 的全局清单（如版本锁文件）仅在底层单点解析一次，禁止在多个模块重复嵌入与反复反序列化；发布构建使用 `--locked`、`lto = true`、`strip = true` 与 `cargo-deny` 锁死供应链。
