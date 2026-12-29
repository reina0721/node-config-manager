<script setup lang="ts">
import type { SkeletonAnimationStyle } from '../tokens/types.ts'
import { computed } from 'vue'
import { useUiPreferences } from '../components/preference-context.ts'

const props = withDefaults(
  defineProps<{
    shape?: 'line' | 'pill' | 'circle' | 'rect'
    width?: string
    height?: string
    aspectRatio?: string
    radius?: 'xs' | 'sm' | 'md' | 'lg' | 'pill' | 'circle'
    animation?: 'inherit' | SkeletonAnimationStyle
  }>(),
  {
    shape: 'line',
    width: undefined,
    height: undefined,
    aspectRatio: undefined,
    radius: undefined,
    animation: 'inherit',
  },
)

const prefs = useUiPreferences()

const resolvedAnim = computed<SkeletonAnimationStyle>(() => {
  if (prefs.reducedMotion.value || prefs.loadingStyle.value === 'minimal') return 'static'
  if (props.animation !== 'inherit') return props.animation
  return prefs.skeletonAnimation.value
})
</script>

<template>
  <span
    class="dk-skeleton dk-skeleton-bone"
    :class="[
      `dk-skeleton-bone--${shape}`,
      `dk-skeleton--anim-${resolvedAnim}`,
      radius ? `dk-skeleton-bone--rad-${radius}` : '',
    ]"
    :style="{
      width,
      height,
      aspectRatio,
    }"
    aria-hidden="true"
  />
</template>

<style scoped>
.dk-skeleton-bone {
  display: block;
  flex-shrink: 0;
  min-inline-size: 0;
  background-color: var(--dk-skeleton-base, var(--md-sys-color-surface-container));
}

.dk-skeleton--anim-shimmer {
  background-image: linear-gradient(
    90deg,
    transparent 0%,
    color-mix(in srgb, var(--dk-skeleton-highlight, #ffffff) 58%, transparent) 50%,
    transparent 100%
  );
  background-size: 220% 100%;
  animation: dk-shimmer-wave var(--dk-duration-shimmer, 1450ms) var(--dk-ease-in-out-smooth) infinite;
}

.dk-skeleton--anim-pulse {
  background-image: none;
  animation: dk-skeleton-pulse 1600ms var(--dk-ease-in-out-smooth) infinite;
}

.dk-skeleton--anim-static {
  background-image: none;
  animation: none;
}

:root[data-skeleton-anim='pulse'] .dk-skeleton--anim-shimmer {
  background-image: none;
  animation: dk-skeleton-pulse 1600ms var(--dk-ease-in-out-smooth) infinite;
}

:root[data-skeleton-anim='static'] .dk-skeleton-bone,
:root[data-reduced-motion='true'] .dk-skeleton-bone {
  background-image: none;
  animation: none;
}

@media (prefers-reduced-motion: reduce) {
  .dk-skeleton-bone {
    background-image: none;
    animation: none;
  }
}

.dk-skeleton-bone--line {
  inline-size: 100%;
  block-size: 13px;
  border-radius: var(--dk-radius-sm);
}

.dk-skeleton-bone--pill {
  inline-size: 64px;
  block-size: 20px;
  border-radius: var(--dk-radius-pill);
}

.dk-skeleton-bone--circle {
  inline-size: 32px;
  block-size: 32px;
  border-radius: 50%;
}

.dk-skeleton-bone--rect {
  inline-size: 100%;
  block-size: 36px;
  border-radius: var(--dk-radius-md);
}

.dk-skeleton-bone--rad-xs { border-radius: var(--dk-radius-xs); }
.dk-skeleton-bone--rad-sm { border-radius: var(--dk-radius-sm); }
.dk-skeleton-bone--rad-md { border-radius: var(--dk-radius-md); }
.dk-skeleton-bone--rad-lg { border-radius: var(--dk-radius-lg); }
.dk-skeleton-bone--rad-pill { border-radius: var(--dk-radius-pill); }
.dk-skeleton-bone--rad-circle { border-radius: 50%; }
</style>
