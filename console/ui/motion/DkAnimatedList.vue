<script setup lang="ts">
import { computed } from 'vue'
import { useUiPreferences } from '../components/preference-context.ts'
import { isReducedMotionActive } from '../motion-ripple/directive.ts'

withDefaults(
  defineProps<{
    tag?: string
    direction?: 'row' | 'column'
    gap?: 'xs' | 'sm' | 'md'
    wrap?: boolean
  }>(),
  {
    tag: 'div',
    direction: 'row',
    gap: 'sm',
    wrap: true,
  },
)

const prefs = useUiPreferences()
const quiet = computed(() => prefs.reducedMotion.value || isReducedMotionActive())
</script>

<template>
  <TransitionGroup
    :tag="tag"
    :name="quiet ? '' : 'dk-list-motion'"
    :css="!quiet"
    type="transition"
    class="dk-animated-list"
    :class="[
      `dk-animated-list--${direction}`,
      `dk-animated-list--gap-${gap}`,
      { 'dk-animated-list--wrap': wrap },
    ]"
  >
    <slot />
  </TransitionGroup>
</template>

<style scoped>
.dk-animated-list {
  display: flex;
  min-inline-size: 0;
}

.dk-animated-list--row {
  flex-direction: row;
  align-items: center;
}

.dk-animated-list--column {
  flex-direction: column;
}

.dk-animated-list--wrap {
  flex-wrap: wrap;
}

.dk-animated-list--gap-xs {
  gap: var(--dk-space-1, 4px);
}

.dk-animated-list--gap-sm {
  gap: var(--dk-space-2, 8px);
}

.dk-animated-list--gap-md {
  gap: var(--dk-section-gap, 14px);
}
</style>
