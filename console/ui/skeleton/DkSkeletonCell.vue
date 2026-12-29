<script setup lang="ts">
import DkSkeletonAvatar from './DkSkeletonAvatar.vue'
import DkSkeletonBone from './DkSkeletonBone.vue'
import DkSkeletonControl from './DkSkeletonControl.vue'

export type DkColumnSkeletonKind =
  | 'text'
  | 'avatar-meta'
  | 'meta'
  | 'badge'
  | 'badges'
  | 'mono'
  | 'switch'
  | 'actions'

const TEXT_WIDTHS = ['74%', '56%', '82%', '64%', '68%'] as const
const SUB_WIDTHS = ['52%', '44%', '60%', '48%'] as const

const props = withDefaults(
  defineProps<{
    kind?: DkColumnSkeletonKind
    rowIndex?: number
    colIndex?: number
    align?: 'left' | 'center' | 'right'
  }>(),
  {
    kind: 'text',
    rowIndex: 0,
    colIndex: 0,
    align: 'left',
  },
)

function textWidth(): string {
  return TEXT_WIDTHS[(props.rowIndex + props.colIndex) % TEXT_WIDTHS.length]!
}

function subWidth(): string {
  return SUB_WIDTHS[(props.rowIndex + props.colIndex) % SUB_WIDTHS.length]!
}
</script>

<template>
  <div class="dk-skeleton-cell" :class="`dk-skeleton-cell--${align}`" aria-hidden="true">
    <div v-if="kind === 'avatar-meta'" class="dk-skeleton-cell__identity">
      <DkSkeletonAvatar size="sm" />
      <div class="dk-skeleton-cell__meta">
        <DkSkeletonBone shape="line" :width="textWidth()" height="13px" />
        <DkSkeletonBone shape="line" :width="subWidth()" height="10px" />
      </div>
    </div>

    <div v-else-if="kind === 'meta'" class="dk-skeleton-cell__meta">
      <DkSkeletonBone shape="line" :width="textWidth()" height="13px" />
      <DkSkeletonBone shape="line" :width="subWidth()" height="10px" />
    </div>

    <DkSkeletonControl v-else-if="kind === 'badge'" kind="badge" width="58px" />

    <div v-else-if="kind === 'badges'" class="dk-skeleton-cell__pills">
      <DkSkeletonControl kind="badge" width="54px" />
      <DkSkeletonControl v-if="rowIndex % 2 === 0" kind="badge" width="44px" />
    </div>

    <DkSkeletonBone v-else-if="kind === 'mono'" shape="line" width="68px" height="12px" radius="xs" />

    <DkSkeletonControl v-else-if="kind === 'switch'" kind="switch" />

    <div v-else-if="kind === 'actions'" class="dk-skeleton-cell__actions">
      <DkSkeletonBone shape="rect" radius="sm" width="52px" height="24px" />
    </div>

    <DkSkeletonBone v-else shape="line" :width="textWidth()" height="13px" />
  </div>
</template>

<style scoped>
.dk-skeleton-cell {
  display: flex;
  align-items: center;
  width: 100%;
  min-inline-size: 0;
}

.dk-skeleton-cell--center {
  justify-content: center;
}

.dk-skeleton-cell--right {
  justify-content: flex-end;
}

.dk-skeleton-cell__identity {
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
  min-inline-size: 0;
}

.dk-skeleton-cell__meta {
  display: flex;
  flex-direction: column;
  gap: 5px;
  flex: 1 1 auto;
  min-inline-size: 0;
}

.dk-skeleton-cell__pills,
.dk-skeleton-cell__actions {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
</style>
