<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import DkIcon from './DkIcon.vue'
import { useUiPreferences } from './preference-context.ts'

const props = withDefaults(
  defineProps<{
    src?: string | null
    alt?: string
    width?: number
    height?: number
    rounded?: 'sm' | 'md' | 'full'
    dataSaver?: boolean
    previewVariant?: 'thumb' | 'medium' | 'large' | 'original'
  }>(),
  {
    alt: '',
    width: 48,
    height: 36,
    rounded: 'sm',
    dataSaver: undefined,
    previewVariant: 'thumb',
  },
)

function resolveThumbSrc(raw: string | null | undefined, variant: 'thumb' | 'medium' | 'large' | 'original'): string | null {
  const trimmed = raw?.trim()
  if (!trimmed) return null
  if (/^(https?:\/\/|\/|data:|blob:)/i.test(trimmed)) {
    return trimmed
  }
  return `/api/v1/admin/media/preview?assetKey=${encodeURIComponent(trimmed)}&variant=${encodeURIComponent(variant)}`
}

const resolvedSrc = computed(() => resolveThumbSrc(props.src, props.previewVariant))

const uiPrefs = useUiPreferences()
const effectiveDataSaver = computed(() => props.dataSaver ?? uiPrefs.dataSaver.value)
const failed = ref(false)
const loaded = ref(false)
const cachedOnMount = ref(false)
const imgEl = ref<HTMLImageElement | null>(null)

function syncCachedState() {
  const el = imgEl.value
  if (el && el.complete && el.naturalWidth > 0) {
    loaded.value = true
    cachedOnMount.value = true
  }
}

watch(
  () => props.src,
  () => {
    failed.value = false
    loaded.value = false
    cachedOnMount.value = false
  },
)

function onImgLoad() {
  loaded.value = true
}
</script>

<template>
  <div
    class="dk-thumb"
    :class="[
      `dk-thumb--${rounded}`,
      { 'dk-thumb--pending': Boolean(resolvedSrc && !failed && !effectiveDataSaver && !loaded) },
    ]"
    :style="{ width: `${width}px`, height: `${height}px` }"
  >
    <img
      v-if="resolvedSrc && !failed && !effectiveDataSaver"
      ref="imgEl"
      :src="resolvedSrc"
      :alt="alt"
      loading="lazy"
      decoding="async"
      class="dk-thumb__img"
      :class="{
        'dk-thumb__img--pending': !loaded,
        'dk-thumb__img--revealed': loaded && !cachedOnMount,
      }"
      @vue:mounted="syncCachedState"
      @load="onImgLoad"
      @error="failed = true"
    />
    <DkIcon v-else name="image" :size="16" class="dk-thumb__fallback" />
  </div>
</template>

<style scoped>
.dk-thumb {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  overflow: hidden;
  flex-shrink: 0;
  background-color: var(--md-sys-color-surface-container);
}

.dk-thumb--pending {
  background-color: var(--dk-skeleton-base, var(--md-sys-color-surface-container));
  background-image: linear-gradient(
    90deg,
    transparent 0%,
    color-mix(in srgb, var(--dk-skeleton-highlight, #ffffff) 52%, transparent) 50%,
    transparent 100%
  );
  background-size: 220% 100%;
  animation: dk-shimmer-wave var(--dk-duration-shimmer, 1450ms) var(--dk-ease-in-out-smooth) infinite;
}

:root[data-reduced-motion='true'] .dk-thumb--pending {
  background-image: none;
}

@media (prefers-reduced-motion: reduce) {
  .dk-thumb--pending {
    background-image: none;
  }
}

.dk-thumb--sm {
  border-radius: var(--dk-radius-sm);
}

.dk-thumb--md {
  border-radius: var(--dk-radius-md);
}

.dk-thumb--full {
  border-radius: 50%;
}

.dk-thumb__img {
  width: 100%;
  height: 100%;
  object-fit: cover;
  display: block;
}

.dk-thumb__img--pending {
  opacity: 0;
}

.dk-thumb__img--revealed {
  animation: dk-thumb-reveal var(--dk-duration-fast, 150ms) var(--dk-ease-out-smooth);
}

.dk-thumb__fallback {
  color: var(--md-sys-color-on-surface-variant);
  opacity: 0.65;
}

@keyframes dk-thumb-reveal {
  from {
    opacity: 0;
  }
  to {
    opacity: 1;
  }
}
</style>
