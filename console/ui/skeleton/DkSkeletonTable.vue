<script setup lang="ts">
import { computed } from 'vue'
import DkSkeletonBone from './DkSkeletonBone.vue'
import DkSkeletonCell, { type DkColumnSkeletonKind } from './DkSkeletonCell.vue'

export interface DkSkeletonColumnSpec {
  readonly key?: string
  readonly width?: string
  readonly minWidth?: string
  readonly align?: 'left' | 'center' | 'right'
  readonly skeleton?: DkColumnSkeletonKind
}

const props = withDefaults(
  defineProps<{
    columns?: number | readonly DkSkeletonColumnSpec[]
    rows?: number
    rowHeight?: number
    showHeader?: boolean
    card?: boolean
  }>(),
  {
    columns: 5,
    rows: 5,
    rowHeight: 46,
    showHeader: true,
    card: false,
  },
)

const resolvedCols = computed<DkSkeletonColumnSpec[]>(() => {
  if (typeof props.columns === 'number') {
    const count = Math.max(1, props.columns)
    return Array.from({ length: count }, (_, idx) => ({
      key: `col-${idx}`,
      skeleton: idx === 0 ? 'text' : idx === count - 1 && count >= 4 ? 'mono' : 'text',
      align: idx > 0 && idx === count - 1 ? 'right' : 'left',
    }))
  }
  return [...props.columns]
})
</script>

<template>
  <div class="dk-skeleton-table" :class="{ 'dk-skeleton-table--card': card }" aria-hidden="true">
    <div v-if="showHeader" class="dk-skeleton-table__head">
      <div
        v-for="(col, idx) in resolvedCols"
        :key="col.key ?? idx"
        class="dk-skeleton-table__cell"
        :class="`dk-skeleton-table__cell--${col.align ?? 'left'}`"
        :style="{
          width: col.width,
          minWidth: col.minWidth ?? col.width ?? '90px',
          flex: col.width ? '0 0 auto' : '1 1 0',
        }"
      >
        <DkSkeletonBone shape="line" width="52%" height="11px" />
      </div>
    </div>

    <div
      v-for="rowIdx in rows"
      :key="rowIdx"
      class="dk-skeleton-table__row"
      :style="{ minBlockSize: `${rowHeight}px` }"
    >
      <div
        v-for="(col, colIdx) in resolvedCols"
        :key="col.key ?? colIdx"
        class="dk-skeleton-table__cell"
        :class="`dk-skeleton-table__cell--${col.align ?? 'left'}`"
        :style="{
          width: col.width,
          minWidth: col.minWidth ?? col.width ?? '90px',
          flex: col.width ? '0 0 auto' : '1 1 0',
        }"
      >
        <slot name="cell" :column="col" :col-index="colIdx" :row-index="rowIdx - 1">
          <DkSkeletonCell
            :kind="col.skeleton ?? 'text'"
            :row-index="rowIdx - 1"
            :col-index="colIdx"
            :align="col.align ?? 'left'"
          />
        </slot>
      </div>
    </div>
  </div>
</template>

<style scoped>
.dk-skeleton-table {
  display: flex;
  flex-direction: column;
  min-inline-size: 0;
  border-radius: var(--dk-radius-md);
  overflow: hidden;
}

.dk-skeleton-table--card {
  background: var(--dk-surface-card);
  box-shadow: var(--dk-shadow-card);
  border-radius: var(--dk-radius-lg);
}

.dk-skeleton-table__head {
  display: flex;
  align-items: center;
  min-block-size: 40px;
  padding-inline: 8px;
  background: var(--dk-surface-table-head, var(--dk-surface-inset));
}

.dk-skeleton-table__row {
  display: flex;
  align-items: center;
  padding-inline: 8px;
}

.dk-skeleton-table__row:nth-child(even) {
  background: color-mix(in srgb, var(--dk-surface-subtle) 65%, transparent);
}

.dk-skeleton-table__cell {
  display: flex;
  align-items: center;
  padding: var(--dk-table-cell-py, 6px) 10px;
  min-inline-size: 0;
}

.dk-skeleton-table__cell--center {
  justify-content: center;
}

.dk-skeleton-table__cell--right {
  justify-content: flex-end;
}
</style>
