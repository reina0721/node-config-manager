<script setup lang="ts">
import { useControlLabels } from '../overlays-adapter/control-labels.ts'
import DkButton from './DkButton.vue'
import DkField from './DkField.vue'
import { provideInlineToolbar } from './toolbar-context.ts'

provideInlineToolbar()
const labels = useControlLabels()

withDefaults(
  defineProps<{
    search?: string
    searchPlaceholder?: string
    showSearch?: boolean
    showReset?: boolean
    loading?: boolean
    resetLabel?: string
    refreshLabel?: string
  }>(),
  {
    search: '',
    searchPlaceholder: undefined,
    showSearch: true,
    showReset: false,
    loading: false,
    resetLabel: undefined,
    refreshLabel: undefined,
  },
)

const emit = defineEmits<{
  'update:search': [value: string]
  reset: []
  refresh: []
}>()
</script>

<template>
  <div class="dk-filter-bar">
    <DkField
      v-if="showSearch"
      type="search"
      class="dk-filter-bar__search"
      :model-value="search"
      :placeholder="searchPlaceholder ?? labels.searchPlaceholder"
      :aria-label="searchPlaceholder ?? labels.searchPlaceholder"
      @enter="!loading && emit('refresh')"
      @update:model-value="value => emit('update:search', value)"
    />

    <div v-if="$slots.default" class="dk-filter-bar__controls">
      <slot />
    </div>

    <div class="dk-filter-bar__actions">
      <DkButton v-if="showReset" variant="text" size="sm" icon="rotate-ccw" @click="emit('reset')">
        {{ resetLabel ?? labels.reset }}
      </DkButton>
      <DkButton variant="tonal" size="sm" icon="refresh" :loading="loading" @click="emit('refresh')">
        {{ refreshLabel ?? labels.refresh }}
      </DkButton>
      <slot name="actions" />
    </div>
  </div>
</template>

<style scoped>
.dk-filter-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  min-width: 0;
  --dk-button-height: var(--dk-control-height);
  padding: 12px 14px;
  border-radius: var(--dk-radius-lg);
  background: var(--dk-surface-card);
}

.dk-filter-bar__search {
  flex: 1 1 220px;
  min-width: min(100%, 12rem);
  max-width: 380px;
}

.dk-filter-bar__controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  min-width: 0;
  flex: 1 1 auto;
}

.dk-filter-bar__actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  margin-inline-start: auto;
}
.dk-filter-bar__controls :slotted(*) { max-inline-size: 100%; }
</style>
