<script setup lang="ts">
withDefaults(
  defineProps<{
    cols?: 1 | 2 | 3 | 4 | 'auto'
    minItemWidth?: string
    gap?: 'sm' | 'md' | 'lg'
  }>(),
  {
    cols: 'auto',
    minItemWidth: '200px',
    gap: 'md',
  },
)
</script>

<template>
  <div
    class="dk-grid"
    :class="[
      `dk-grid--cols-${cols}`,
      `dk-grid--gap-${gap}`,
    ]"
    :style="{ '--dk-grid-min': minItemWidth }"
  >
    <slot />
  </div>
</template>

<style scoped>
.dk-grid {
  display: grid;
  min-inline-size: 0;
}

.dk-grid--cols-auto {
  grid-template-columns: repeat(auto-fit, minmax(min(100%, var(--dk-grid-min, 200px)), 1fr));
}

.dk-grid--cols-1 {
  grid-template-columns: minmax(0, 1fr);
}

.dk-grid--cols-2 {
  grid-template-columns: repeat(2, minmax(0, 1fr));
}

.dk-grid--cols-3 {
  grid-template-columns: repeat(3, minmax(0, 1fr));
}

.dk-grid--cols-4 {
  grid-template-columns: repeat(4, minmax(0, 1fr));
}

.dk-grid--gap-sm {
  gap: var(--dk-space-2, 8px);
}

.dk-grid--gap-md {
  gap: var(--dk-space-3, 12px);
}

.dk-grid--gap-lg {
  gap: var(--dk-space-4, 16px);
}

@media (max-width: 1099px) {
  .dk-grid--cols-4 {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 700px) {
  .dk-grid--cols-2,
  .dk-grid--cols-3,
  .dk-grid--cols-4 {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
