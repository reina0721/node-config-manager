<script setup lang="ts">
import DkIcon from '../components/DkIcon.vue'
import DkRefreshVeil from '../motion/DkRefreshVeil.vue'

withDefaults(
  defineProps<{
    masterWidth?: string
    railSizing?: 'fixed' | 'fluid'
    minHeight?: string
    stickyTop?: string
    sticky?: boolean
    detailHidden?: boolean
    masterAriaLabel?: string
    masterTitle?: string
    masterGroupLabel?: string
    masterGroupIcon?: string
    masterBusy?: boolean
    masterVariant?: 'card' | 'subtle' | 'plain'
  }>(),
  {
    masterWidth: '296px',
    railSizing: 'fixed',
    minHeight: undefined,
    stickyTop: 'calc(var(--dk-topbar-height, 56px) + var(--dk-layout-gap, 18px))',
    sticky: true,
    detailHidden: false,
    masterAriaLabel: undefined,
    masterTitle: undefined,
    masterGroupLabel: undefined,
    masterGroupIcon: undefined,
    masterBusy: false,
    masterVariant: 'card',
  },
)
</script>

<template>
  <div
    class="dk-master-detail"
    :class="[
      `dk-master-detail--${railSizing}`,
      {
        'dk-master-detail--sticky': sticky,
        'dk-master-detail--master-only': detailHidden,
      },
    ]"
    :style="{
      '--dk-md-width': masterWidth,
      '--dk-md-sticky-top': stickyTop,
      '--dk-md-min-height': minHeight,
    }"
  >
    <aside
      class="dk-master-detail__rail"
      :class="`dk-master-detail__rail--${masterVariant}`"
      :aria-label="masterAriaLabel || masterTitle"
    >
      <template v-if="masterVariant === 'card' || masterVariant === 'subtle'">
        <DkRefreshVeil :active="masterBusy" class="dk-master-detail__rail-veil">
          <div
            v-if="masterTitle || $slots['master-actions'] || $slots['master-header'] || masterGroupLabel"
            class="dk-master-detail__rail-header"
          >
            <div v-if="masterTitle || $slots['master-actions']" class="dk-master-detail__title-row">
              <h2 v-if="masterTitle" class="dk-master-detail__title">{{ masterTitle }}</h2>
              <div v-if="$slots['master-actions']" class="dk-master-detail__actions">
                <slot name="master-actions" />
              </div>
            </div>

            <slot name="master-header" />

            <div v-if="masterGroupLabel" class="dk-master-detail__group-label">
              <DkIcon v-if="masterGroupIcon" :name="masterGroupIcon" :size="13" />
              <span>{{ masterGroupLabel }}</span>
            </div>
          </div>

          <div class="dk-master-detail__rail-scroll">
            <slot name="master" />
          </div>

          <div v-if="$slots['master-footer']" class="dk-master-detail__rail-footer">
            <slot name="master-footer" />
          </div>
        </DkRefreshVeil>
      </template>

      <template v-else>
        <slot name="master" />
      </template>
    </aside>

    <div v-if="!detailHidden" class="dk-master-detail__detail">
      <slot name="detail">
        <slot />
      </slot>
    </div>
  </div>
</template>

<style scoped>
.dk-master-detail {
  display: grid;
  grid-template-columns: minmax(min(220px, var(--dk-md-width, 296px)), var(--dk-md-width, 296px)) minmax(0, 1fr);
  gap: var(--dk-layout-gap, 18px);
  align-items: start;
  min-inline-size: 0;
  min-block-size: var(--dk-md-min-height, 0);
}

.dk-master-detail--fluid {
  grid-template-columns: minmax(260px, min(42%, var(--dk-md-width, 380px))) minmax(0, 1fr);
}

.dk-master-detail--master-only {
  grid-template-columns: minmax(0, 1fr);
}

.dk-master-detail__rail {
  min-inline-size: 0;
  display: flex;
  flex-direction: column;
  z-index: 2;
}

.dk-master-detail--sticky .dk-master-detail__rail {
  position: sticky;
  top: var(--dk-md-sticky-top);
  max-block-size: calc(100dvh - var(--dk-md-sticky-top) - var(--dk-layout-gap, 18px));
}

.dk-master-detail--sticky .dk-master-detail__rail--plain {
  overflow-y: auto;
  overscroll-behavior: contain;
}

.dk-master-detail__rail--card {
  background: var(--dk-surface-card);
  border-radius: var(--dk-radius-xl);
  box-shadow: var(--dk-shadow-card);
}

.dk-master-detail__rail--subtle {
  background: var(--dk-surface-subtle);
  border-radius: var(--dk-radius-lg);
}

.dk-master-detail__rail-veil {
  display: flex;
  flex-direction: column;
  flex: 1 1 auto;
  min-block-size: 0;
  max-block-size: inherit;
  border-radius: inherit;
}

.dk-master-detail__rail--card .dk-master-detail__rail-header {
  padding: 16px 16px 10px;
}

.dk-master-detail__rail--subtle .dk-master-detail__rail-header {
  padding: 10px 10px 6px;
}

.dk-master-detail__rail-header {
  flex-shrink: 0;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.dk-master-detail__title-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  min-inline-size: 0;
}

.dk-master-detail__title {
  margin: 0;
  font-size: var(--dk-text-md);
  font-weight: var(--dk-weight-bold);
  color: var(--md-sys-color-primary);
  letter-spacing: var(--dk-tracking-tight);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.dk-master-detail__actions {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  flex-shrink: 0;
}

.dk-master-detail__group-label {
  display: flex;
  align-items: center;
  gap: 6px;
  padding-inline: 4px;
  padding-block-start: 2px;
  font-size: var(--dk-text-xs);
  font-weight: var(--dk-weight-semibold);
  color: var(--md-sys-color-on-surface-variant);
}

.dk-master-detail__rail-scroll {
  flex: 1 1 auto;
  min-block-size: 0;
  overflow-y: auto;
  overscroll-behavior: contain;
  scrollbar-gutter: stable;
}

.dk-master-detail__rail--card .dk-master-detail__rail-scroll {
  padding: 2px 10px 14px 14px;
}

.dk-master-detail__rail--subtle .dk-master-detail__rail-scroll {
  padding: 6px;
}

.dk-master-detail__rail-footer {
  flex-shrink: 0;
  padding: 10px 16px 14px;
  background: var(--dk-surface-subtle);
  border-end-start-radius: inherit;
  border-end-end-radius: inherit;
}

.dk-master-detail__detail {
  min-inline-size: 0;
  display: flex;
  flex-direction: column;
  gap: var(--dk-layout-gap, 18px);
}

.dk-master-detail__rail--plain > :slotted(:only-child),
.dk-master-detail__detail > :slotted(:only-child) {
  flex: 1;
}

.dk-master-detail :deep(.dk-elevated-card:has(> .dk-empty:only-of-type)) {
  display: flex;
  flex-direction: column;
}

.dk-master-detail :deep(.dk-elevated-card > .dk-empty) {
  flex: 1;
}

@media (max-width: 960px) {
  .dk-master-detail {
    grid-template-columns: minmax(0, 1fr);
    min-block-size: 0;
  }

  .dk-master-detail--sticky .dk-master-detail__rail {
    position: static;
    max-block-size: 320px;
  }

  .dk-master-detail--sticky .dk-master-detail__rail--plain {
    max-block-size: none;
    overflow-y: visible;
  }
}
</style>
