<script setup lang="ts">
withDefaults(
  defineProps<{
    as?: 'div' | 'section' | 'article' | 'header' | 'footer' | 'nav'
    direction?: 'column' | 'row'
    gap?: 'none' | 'xs' | 'sm' | 'md' | 'lg' | 'xl'
    align?: 'stretch' | 'start' | 'center' | 'end' | 'baseline'
    justify?: 'start' | 'center' | 'end' | 'between'
    wrap?: boolean
  }>(),
  {
    as: 'div',
    direction: 'column',
    gap: 'md',
    align: 'stretch',
    justify: 'start',
    wrap: false,
  },
)
</script>

<template>
  <component
    :is="as"
    class="dk-stack"
    :class="[
      `dk-stack--${direction}`,
      `dk-stack--gap-${gap}`,
      `dk-stack--align-${align}`,
      `dk-stack--justify-${justify}`,
      { 'dk-stack--wrap': wrap },
    ]"
  >
    <slot />
  </component>
</template>

<style scoped>
.dk-stack {
  display: flex;
  min-inline-size: 0;
}

.dk-stack--column {
  flex-direction: column;
}

.dk-stack--row {
  flex-direction: row;
}

.dk-stack--wrap {
  flex-wrap: wrap;
}

.dk-stack--gap-none {
  gap: 0;
}

.dk-stack--gap-xs {
  gap: var(--dk-space-1, 4px);
}

.dk-stack--gap-sm {
  gap: var(--dk-space-2, 8px);
}

.dk-stack--gap-md {
  gap: var(--dk-section-gap, 14px);
}

.dk-stack--gap-lg {
  gap: var(--dk-space-4, 16px);
}

.dk-stack--gap-xl {
  gap: var(--dk-space-5, 20px);
}

.dk-stack--align-stretch {
  align-items: stretch;
}

.dk-stack--align-start {
  align-items: flex-start;
}

.dk-stack--align-center {
  align-items: center;
}

.dk-stack--align-end {
  align-items: flex-end;
}

.dk-stack--align-baseline {
  align-items: baseline;
}

.dk-stack--justify-start {
  justify-content: flex-start;
}

.dk-stack--justify-center {
  justify-content: center;
}

.dk-stack--justify-end {
  justify-content: flex-end;
}

.dk-stack--justify-between {
  justify-content: space-between;
}
</style>
