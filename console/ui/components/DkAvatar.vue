<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useUiPreferences } from './preference-context.ts'

const props = withDefaults(
  defineProps<{
    name?: string | null
    src?: string | null
    alt?: string
    size?: 'xs' | 'sm' | 'md' | 'lg'
    tone?: 'primary' | 'neutral' | 'sidebar'
  }>(),
  {
    name: undefined,
    src: undefined,
    alt: '',
    size: 'sm',
    tone: 'primary',
  },
)

const prefs = useUiPreferences()
const loaded = ref(false)
const failed = ref(false)

watch(
  () => props.src,
  () => {
    loaded.value = false
    failed.value = false
  },
)

const initial = computed(() => {
  const raw = (props.name || props.alt || '?').trim()
  return (raw.slice(0, 1) || '?').toUpperCase()
})

function resolveAvatarSrc(raw: string | null | undefined): string | null {
  const trimmed = raw?.trim()
  if (!trimmed) return null
  if (/^(https?:\/\/|\/|data:|blob:)/i.test(trimmed)) return trimmed
  return `/api/v1/admin/media/preview?assetKey=${encodeURIComponent(trimmed)}&variant=thumb`
}

const resolvedSrc = computed(() => resolveAvatarSrc(props.src))

const showImage = computed(
  () => Boolean(resolvedSrc.value) && !failed.value && !prefs.dataSaver.value,
)
</script>

<template>
  <span
    class="dk-avatar"
    :class="[`dk-avatar--${size}`, `dk-avatar--${tone}`]"
    :aria-label="alt || undefined"
  >
    <span class="dk-avatar__initial" aria-hidden="true">{{ initial }}</span>
    <img
      v-if="showImage"
      :src="resolvedSrc!"
      :alt="alt"
      loading="lazy"
      decoding="async"
      class="dk-avatar__img"
      :class="{ 'dk-avatar__img--loaded': loaded }"
      @load="loaded = true"
      @error="failed = true"
    >
  </span>
</template>

<style scoped>
.dk-avatar {
  position: relative;
  overflow: hidden;
  flex-shrink: 0;
  border-radius: 50%;
  display: inline-grid;
  place-items: center;
  font-weight: var(--dk-weight-bold);
  line-height: var(--dk-leading-none);
  user-select: none;
}

.dk-avatar--xs {
  inline-size: 24px;
  block-size: 24px;
  font-size: var(--dk-text-2xs);
}

.dk-avatar--sm {
  inline-size: 30px;
  block-size: 30px;
  font-size: var(--dk-text-sm);
}

.dk-avatar--md {
  inline-size: 36px;
  block-size: 36px;
  font-size: var(--dk-text-subhead);
}

.dk-avatar--lg {
  inline-size: 44px;
  block-size: 44px;
  font-size: var(--dk-text-lg);
}

.dk-avatar--primary {
  background: var(--md-sys-color-primary-container);
  color: var(--md-sys-color-on-primary-container);
}

.dk-avatar--neutral {
  background: var(--md-sys-color-surface-container-high);
  color: var(--md-sys-color-on-surface-variant);
}

.dk-avatar--sidebar {
  background: var(--dk-sidebar-avatar-bg);
  color: var(--dk-sidebar-avatar-fg);
}

.dk-avatar__img {
  position: absolute;
  inset: 0;
  inline-size: 100%;
  block-size: 100%;
  object-fit: cover;
  opacity: 0;
  transition: opacity var(--dk-duration-fast) var(--dk-ease-out-smooth);
}

.dk-avatar__img--loaded {
  opacity: 1;
}
</style>
