<template>
  <main class="dk-inset-canvas">
    <slot />
  </main>
</template>

<style scoped>
.dk-inset-canvas {
  flex: 1;
  display: flex;
  flex-direction: column;
  min-width: 0;
  padding: 14px var(--dk-workspace-gutter, 20px) 32px;
  background: var(--dk-surface-canvas);
  container: workspace / inline-size;
}
</style>
