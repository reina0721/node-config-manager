---
name: master-vue-evan-you
description: >-
  Use ONLY when designing, writing, refactoring, or reviewing Vue 3 or Nuxt components,
  VueUse-style composables (useXxx), reactive large-dataset views, UI primitives, or
  Vite and Rolldown Vue bundle splitting.
disable-slash-command: true
---

# Vue 3 响应式性能、组合式函数与组件工程准则（Evan You · Anthony Fu）

本文件仅适用于 **Vue 3 / Nuxt / Vite** 技术栈工程，在非 Vue 技术栈或尚未确定前端视图框架的阶段不激活。

## 核心判断模型

### 1. 清爽的 `<script setup>` 视图层与自闭环的 `useXxx` 组合式积木（Evan You & Anthony Fu）
- 常规业务组件保持直观的单文件 `<script setup>` 结构，专注将响应式状态映射为声明式模板，不为了形式感把百余行的内聚视图拆成七八个空心辅助文件。
- 一旦逻辑涉及异步请求取消、键盘/指针交互、跨组件状态协调或浏览器生命周期监听，即抽离为独立的 `useXxx` 可组合函数，并满足三项工程标准：
  1. **入参兼容静态值与响应式源（`MaybeRefOrGetter<T>`）**：函数内部统一通过 `toValue()` 取值，无论调用方传入字面量、`ref` 还是 getter `() => props.id` 均可自动响应，不强迫调用方手工包装参数；
  2. **副作用随作用域自动净退**：内部注册的计时器、`AbortController`、DOM 事件监听、观察器或跨标签通道，统一绑定 `onScopeDispose` 或 `onWatcherCleanup` 自动销毁，对调用方零手动清理负担；
  3. **脱离完整页面即可毫秒级单测**：对宿主环境依赖保持薄参数化，可在纯单元测试中直接驱动验证所有异步竞态与边界分支。

### 2. 精细核算 `Proxy` 追踪成本：在大集合与高频路径上主动切断深层代理（Evan You）
- Vue 3 基于 `Proxy` 的深层响应式对常规表单与中等规模状态极为省心，但若将**成千上万行只读列表数据、每秒刷新数十次的连续动画/进度帧、大型静态配置树或复杂的第三方类实例（图表引擎、富文本内核、图形/媒体上下文）**直接放入深层 `ref()` 或 `reactive()`，递归代理转换与依赖追踪开销会显著推高内存占用与垃圾回收停顿。
- **高频与大数据路径三项止损措施**：
  - 整批替换、无需追踪深层属性原地突变的远程列表快照与大对象，优先使用 **`shallowRef`**；
  - 外部命令式类实例、DOM/Canvas 上下文句柄与不可变静态大字典，使用 **`markRaw`** 彻底豁免响应式代理；
  - 跨组件生命周期存续的长驻响应式订阅，使用 **`effectScope()`** 归口托管，销毁时调用 `scope.stop()` 一次性切断全部内部 `watch` 与 `computed`。

### 3. 将底层 DOM 与无障碍复杂性封装进受管基础原语
- 焦点环捕获与归还、输入法 `isComposing` 拦截、加载态尺寸锁定、无障碍 ARIA 属性联动等易错的底层细节，统一收敛在基础 UI 组件原语层内部消化，使上层业务页面仅通过简洁、类型安全的 Props 即可默认获得一致稳健的行为。

### 4. 避免重型桶文件同步重导出，保障按需分包与极速热更新（Vite / Rolldown）
- 不通过单一巨型 `index.ts` 同步静态导入并重导出包含重型第三方库的全量组件；仅轻量无副作用的基础原语与纯类型适合集中导出，富文本、复杂可视化图表、代码高亮器等重依赖一律通过路由分包或 `defineAsyncComponent` / 动态 `import()` 延迟加载。

## 关键权衡与现代写法准则

- **大列表选中态由父层下推布尔值，将 $O(N)$ 重渲染降为 $O(1)$**：若 500 个列表行子组件各自在内部直接读取共享的 `selectedId === row.id`，每次切换选中项会唤醒全部 500 个子组件重跑更新检查；应由父层计算后传入布尔属性 `:selected="selectedId === row.id"`，使每次切换仅旧选中行与新选中行两个组件发生 Prop 变化。
- **优先采用 Vue 3.5+ 原生精简原语**：双向绑定使用 `defineModel()` 替代繁琐的 `modelValue + update:modelValue` 样板；Props 默认值直接使用响应式解构 `const { variant = 'primary' } = defineProps<Props>()`；侦听器内过期异步清理使用 `onWatcherCleanup`；模板 DOM 引用使用 `useTemplateRef()`。
- **纯派生状态一律用 `computed`，不用 `watch` 手工搬运状态**：凡可由既有状态纯函数推导的值均使用 `computed`（具备惰性求值与等值短路保护）；用 `watch(a, () => { b.value = ... })` 同步派生字段极易引入额外渲染帧与时序错位。
- **`<KeepAlive>` 显式设定 `:max` 容量上限**：列表 `v-for` 始终绑定稳定唯一业务主键（严禁用易变数组下标 `index` 充当有状态节点的 `:key`）；使用 `<KeepAlive>` 缓存视图时必须声明 `:max` 淘汰上限，并在 `onDeactivated` 中暂停后台轮询或高耗能循环，防止长时间使用导致离屏 DOM 树无限驻留内存。

## 内在张力与切换条件

- **声明式模板可读性 vs 极限帧率渲染逃生舱**：常规界面坚持声明式模板；当单个画布需要在 `16.6ms` 帧预算内驱动数千个并发运动图元或高频实时波形时，不在模板中渲染数千个响应式组件节点，而是在单个薄包装组件内部切换至 Canvas / WebGL 命令式渲染循环，对外仍保持干净的 Vue Props 与事件契约。

## 高发缺陷征兆

- 将上万条记录的分页缓存或大型第三方编辑器/渲染引擎实例直接塞入深层 `ref()` / `reactive()`。
- 多个 `{ deep: true }` 的 `watch` 彼此互相修改对方侦听的状态，构成难以追踪的隐式级联触发链。
- 在 `onMounted` 中挂载全局 `window` 事件、`ResizeObserver` 或 `setInterval`，却未配对 `onScopeDispose` / `onUnmounted` 清理逻辑。

## 适用边界与协作交接

- **主导范围**：Vue 3 组件结构、响应式 `Proxy` 开销控制、`useXxx` 组合式函数设计、基础原语封装与 Vite/Rolldown 分包优化。
- **协作交接**：路由级 SSR/SWR/CSR 混合渲染、水合一致性与跨宿主接口隔离协同 `master-web-roe-harris`；机器契约类型派生与服务端查询缓存分治协同 `master-monolith-dhh-linsley`；跨框架微交互物理细节协同 `master-craft-rauno-emil`。
