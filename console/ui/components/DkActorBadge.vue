<script setup lang="ts">
import { computed } from 'vue'
import DkCopyable from '../typography/DkCopyable.vue'
import DkIcon from './DkIcon.vue'

const props = withDefaults(
  defineProps<{
    actor?: string | null
    systemLabel?: string
    copyLabel?: string
    copiedToast?: string
    shortLength?: number
  }>(),
  {
    systemLabel: 'System',
    copyLabel: 'Copy ID',
    copiedToast: 'Copied',
    shortLength: 8,
  },
)

const UUID_OR_HASH_RE = /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{24,64})$/i

const raw = computed(() => (props.actor ?? '').trim())
const isSystem = computed(() => !raw.value || raw.value.toLowerCase() === 'system')
const isLongIdentifier = computed(() => UUID_OR_HASH_RE.test(raw.value) || raw.value.length > 20)
const shortDisplay = computed(() => {
  if (!isLongIdentifier.value) return raw.value
  return `${raw.value.slice(0, props.shortLength)}…`
})
</script>

<template>
  <span v-if="isSystem" class="dk-actor-badge dk-actor-badge--system">
    <DkIcon name="bot" :size="12" />
    <span>{{ systemLabel }}</span>
  </span>
  <span v-else-if="isLongIdentifier" class="dk-actor-badge dk-actor-badge--id" :title="raw">
    <DkIcon name="user" :size="12" />
    <DkCopyable :value="raw" :label="copyLabel" :copied-toast="copiedToast" mono>
      {{ shortDisplay }}
    </DkCopyable>
  </span>
  <span v-else class="dk-actor-badge">
    <DkIcon name="user" :size="12" />
    <span>{{ raw }}</span>
  </span>
</template>

<style scoped>
.dk-actor-badge {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 8px;
  border-radius: var(--dk-radius-pill);
  background: var(--dk-surface-inset);
  color: var(--md-sys-color-on-surface-variant);
  font-size: var(--dk-text-xs);
  font-weight: var(--dk-weight-medium);
  max-inline-size: 100%;
  vertical-align: middle;
}

.dk-actor-badge--system {
  background: color-mix(in srgb, var(--md-sys-color-primary-container) 55%, var(--dk-surface-inset));
  color: var(--md-sys-color-on-primary-container);
}
</style>
