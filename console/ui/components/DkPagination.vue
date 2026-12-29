<script setup lang="ts">
import { computed, getCurrentInstance } from 'vue'
import DkIconButton from './DkIconButton.vue'
import DkSelect from './DkSelect.vue'
import { useTableLabels } from './table-labels.ts'

const props = withDefaults(
  defineProps<{
    page: number
    pageSize?: number
    pageSizeOptions?: readonly number[]
    hasMore?: boolean
    totalPages?: number
    busy?: boolean
    compact?: boolean
    surface?: 'plain' | 'inset'
    resetPageOnSizeChange?: boolean
    perPageLabel?: string
    previousLabel?: string
    nextLabel?: string
  }>(),
  {
    pageSize: 20,
    pageSizeOptions: () => [20, 50, 100],
    hasMore: false,
    totalPages: undefined,
    busy: false,
    compact: false,
    surface: 'plain',
    resetPageOnSizeChange: true,
    perPageLabel: undefined,
    previousLabel: undefined,
    nextLabel: undefined,
  },
)

const emit = defineEmits<{
  'update:page': [page: number]
  'update:pageSize': [pageSize: number]
  next: []
}>()

const instance = getCurrentInstance()
const labels = useTableLabels()

const selectOptions = computed(() =>
  props.pageSizeOptions.map(size => ({ value: String(size), label: String(size) })),
)

const canPrev = computed(() => props.page > 1 && !props.busy)
const canNext = computed(() => {
  if (props.busy) return false
  if (props.totalPages !== undefined) return props.page < props.totalPages
  return props.hasMore
})

function onSizeChange(val: string) {
  const parsed = Number(val)
  if (Number.isFinite(parsed) && parsed > 0) {
    emit('update:pageSize', parsed)
    if (props.resetPageOnSizeChange) {
      emit('update:page', 1)
    }
  }
}

function onNextClick() {
  const vnodeProps = instance?.vnode.props
  if (vnodeProps?.onNext || vnodeProps?.onNextOnce) {
    emit('next')
    return
  }
  emit('update:page', props.page + 1)
}
</script>

<template>
  <footer
    class="dk-pagination"
    :class="[
      `dk-pagination--${surface}`,
      { 'dk-pagination--compact': compact },
    ]"
  >
    <div v-if="$slots.leading" class="dk-pagination__leading">
      <slot name="leading" />
    </div>

    <div
      class="dk-pagination__controls"
      :class="{ 'dk-pagination__controls--split': !$slots.leading && !compact }"
    >
      <div v-if="!compact && pageSizeOptions.length > 0" class="dk-pagination__size">
        <DkSelect
          inline
          :model-value="String(pageSize)"
          :aria-label="perPageLabel ?? labels.perPage"
          :options="selectOptions"
          :disabled="busy"
          @update:model-value="onSizeChange"
        />
      </div>

      <div class="dk-pagination__nav">
        <DkIconButton
          :variant="surface === 'inset' ? 'standard' : 'tonal'"
          icon="chevron-left"
          :label="previousLabel ?? labels.previous"
          :disabled="!canPrev"
          @click="emit('update:page', Math.max(1, page - 1))"
        />
        <span class="dk-pagination__num dk-tabular">
          #{{ page }}<template v-if="totalPages !== undefined && totalPages > 0"> / {{ totalPages }}</template>
        </span>
        <DkIconButton
          :variant="surface === 'inset' ? 'standard' : 'tonal'"
          icon="chevron-right"
          :label="nextLabel ?? labels.next"
          :disabled="!canNext"
          @click="onNextClick"
        />
      </div>
    </div>
  </footer>
</template>

<style scoped>
.dk-pagination {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px 12px;
  padding-block-start: 6px;
  min-inline-size: 0;
}

.dk-pagination--inset {
  --dk-surface-field: var(--dk-surface-card);
  padding: 10px 16px;
  background: var(--dk-surface-inset);
}

.dk-pagination--compact {
  justify-content: flex-end;
}

.dk-pagination__leading {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
  min-inline-size: 0;
}

.dk-pagination__controls {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.dk-pagination__controls--split {
  display: contents;
}

.dk-pagination__size {
  min-inline-size: 68px;
}

.dk-pagination__size :deep(.dk-select--inline) {
  min-inline-size: 68px;
  min-width: 68px;
}

.dk-pagination__nav {
  --dk-icon-target: var(--dk-control-height);
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.dk-pagination__num {
  min-inline-size: 28px;
  text-align: center;
  font-size: var(--dk-text-sm);
  font-weight: var(--dk-weight-semibold);
  color: var(--md-sys-color-on-surface-variant);
}

.dk-pagination--inset .dk-pagination__num {
  color: var(--md-sys-color-on-surface);
}
</style>
