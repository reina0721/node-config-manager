<script lang="ts">
const BYTE_UNITS = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'] as const

/**
 * Format a byte counter into a compact human-readable string:
 * `0 B`, `512 B`, `1.2 KB`, `45.8 MB`, `12.4 GB`, `1.05 TB`.
 */
export function formatBytesCompact(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return '0 B'
  }
  let value = bytes
  let unitIndex = 0
  while (value >= 1024 && unitIndex < BYTE_UNITS.length - 1) {
    value /= 1024
    unitIndex += 1
  }
  if (unitIndex === 0) {
    return `${Math.round(value)} B`
  }
  let decimals = unitIndex >= 4 && value < 10 ? 2 : value >= 100 ? 0 : 1
  if (Number(value.toFixed(decimals)) >= 1024 && unitIndex < BYTE_UNITS.length - 1) {
    value /= 1024
    unitIndex += 1
    decimals = unitIndex >= 4 && value < 10 ? 2 : value >= 100 ? 0 : 1
  }
  return `${value.toFixed(decimals)} ${BYTE_UNITS[unitIndex]}`
}
</script>

<script setup lang="ts">
import { computed } from 'vue'

const props = withDefaults(
  defineProps<{
    upBytes: number
    downBytes: number
    quotaBytes?: number | null
    online?: boolean
    compact?: boolean
    ariaLabel?: string
  }>(),
  {
    quotaBytes: undefined,
    online: undefined,
    compact: false,
    ariaLabel: undefined,
  },
)

const safeUp = computed(() => (Number.isFinite(props.upBytes) && props.upBytes > 0 ? props.upBytes : 0))
const safeDown = computed(() => (Number.isFinite(props.downBytes) && props.downBytes > 0 ? props.downBytes : 0))
const totalBytes = computed(() => safeUp.value + safeDown.value)

const upText = computed(() => formatBytesCompact(safeUp.value))
const downText = computed(() => formatBytesCompact(safeDown.value))
const totalText = computed(() => formatBytesCompact(totalBytes.value))

const hasQuota = computed(
  () => typeof props.quotaBytes === 'number' && Number.isFinite(props.quotaBytes) && props.quotaBytes > 0,
)
const quotaText = computed(() => (hasQuota.value ? formatBytesCompact(props.quotaBytes as number) : ''))
const quotaRatio = computed(() =>
  hasQuota.value ? Math.min(1, totalBytes.value / (props.quotaBytes as number)) : 0,
)
const quotaPercent = computed(() => Math.round(quotaRatio.value * 100))
const barFillWidth = computed(() => Number((quotaRatio.value * 100).toFixed(2)))

const quotaTone = computed<'neutral' | 'primary' | 'warning' | 'danger'>(() => {
  if (!hasQuota.value) return 'neutral'
  if (totalBytes.value >= (props.quotaBytes as number)) return 'danger'
  if (quotaRatio.value >= 0.8) return 'warning'
  return 'primary'
})

const resolvedAriaLabel = computed(() => {
  if (props.ariaLabel) return props.ariaLabel
  const base = `↑ ${upText.value} ↓ ${downText.value}`
  return hasQuota.value ? `${base} / ${quotaText.value}` : base
})
</script>

<template>
  <span
    class="dk-traffic-pill"
    :class="[
      `dk-traffic-pill--${quotaTone}`,
      {
        'dk-traffic-pill--compact': compact,
        'dk-traffic-pill--has-quota': hasQuota,
      },
    ]"
    :aria-label="resolvedAriaLabel"
  >
    <span class="dk-traffic-pill__row">
      <span
        v-if="online !== undefined"
        class="dk-traffic-pill__dot"
        :class="online ? 'dk-traffic-pill__dot--online' : 'dk-traffic-pill__dot--offline'"
        aria-hidden="true"
      />
      <span class="dk-traffic-pill__metric dk-traffic-pill__metric--up">
        <span class="dk-traffic-pill__arrow" aria-hidden="true">↑</span>
        <span class="dk-traffic-pill__value dk-tabular">{{ upText }}</span>
      </span>
      <span class="dk-traffic-pill__sep" aria-hidden="true">/</span>
      <span class="dk-traffic-pill__metric dk-traffic-pill__metric--down">
        <span class="dk-traffic-pill__arrow" aria-hidden="true">↓</span>
        <span class="dk-traffic-pill__value dk-tabular">{{ downText }}</span>
      </span>
      <span v-if="hasQuota" class="dk-traffic-pill__quota dk-tabular">
        <span class="dk-traffic-pill__quota-sep" aria-hidden="true">·</span>
        <span>{{ quotaText }}</span>
      </span>
    </span>

    <svg
      v-if="hasQuota"
      class="dk-traffic-pill__bar"
      viewBox="0 0 100 4"
      preserveAspectRatio="none"
      role="progressbar"
      :aria-valuenow="quotaPercent"
      aria-valuemin="0"
      aria-valuemax="100"
      :aria-label="`${totalText} / ${quotaText}`"
    >
      <rect class="dk-traffic-pill__bar-track" x="0" y="0" width="100" height="4" rx="2" />
      <rect
        v-if="quotaRatio > 0"
        class="dk-traffic-pill__bar-fill"
        x="0"
        y="0"
        :width="barFillWidth"
        height="4"
        rx="2"
      />
    </svg>
  </span>
</template>

<style scoped>
.dk-traffic-pill {
  display: inline-flex;
  flex-direction: column;
  gap: 4px;
  min-inline-size: 0;
  padding: 4px 10px;
  border-radius: var(--dk-radius-pill);
  background: var(--md-sys-color-surface-container-high);
  color: var(--md-sys-color-on-surface);
  font-size: var(--dk-text-xs);
  font-weight: var(--dk-weight-medium);
  line-height: 1.35;
  vertical-align: middle;
  white-space: nowrap;
}

.dk-traffic-pill--has-quota {
  border-radius: var(--dk-radius-sm);
}

.dk-traffic-pill--compact {
  gap: 3px;
  padding: 2px 7px;
  font-size: var(--dk-text-2xs);
  line-height: 1.3;
}

.dk-traffic-pill__row {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  min-inline-size: 0;
}

.dk-traffic-pill__dot {
  flex: none;
  inline-size: 7px;
  block-size: 7px;
  border-radius: 50%;
}

.dk-traffic-pill--compact .dk-traffic-pill__dot {
  inline-size: 6px;
  block-size: 6px;
}

.dk-traffic-pill__dot--online {
  background: var(--dk-color-success);
  box-shadow: 0 0 0 2px color-mix(in srgb, var(--dk-color-success) 24%, transparent);
}

.dk-traffic-pill__dot--offline {
  background: var(--md-sys-color-outline-variant);
}

.dk-traffic-pill__metric {
  display: inline-flex;
  align-items: baseline;
  gap: 2px;
}

.dk-traffic-pill__arrow {
  font-weight: var(--dk-weight-bold, 700);
}

.dk-traffic-pill__metric--up .dk-traffic-pill__arrow {
  color: var(--dk-color-info);
}

.dk-traffic-pill__metric--down .dk-traffic-pill__arrow {
  color: var(--dk-color-success);
}

.dk-traffic-pill__value {
  font-variant-numeric: tabular-nums;
  font-weight: var(--dk-weight-semibold);
}

.dk-traffic-pill__sep,
.dk-traffic-pill__quota-sep {
  color: var(--md-sys-color-on-surface-variant);
  opacity: 0.55;
}

.dk-traffic-pill__quota {
  display: inline-flex;
  align-items: baseline;
  gap: 4px;
  color: var(--md-sys-color-on-surface-variant);
  font-variant-numeric: tabular-nums;
}

.dk-traffic-pill--warning .dk-traffic-pill__quota {
  color: var(--dk-color-warning);
}

.dk-traffic-pill--danger .dk-traffic-pill__quota {
  color: var(--md-sys-color-error);
  font-weight: var(--dk-weight-semibold);
}

.dk-traffic-pill__bar {
  display: block;
  inline-size: 100%;
  block-size: 4px;
  overflow: hidden;
  border-radius: var(--dk-radius-pill);
}

.dk-traffic-pill--compact .dk-traffic-pill__bar {
  block-size: 3px;
}

.dk-traffic-pill__bar-track {
  fill: color-mix(in srgb, var(--md-sys-color-on-surface) 12%, transparent);
}

.dk-traffic-pill__bar-fill {
  fill: var(--md-sys-color-primary);
  transition: width var(--dk-duration-spatial, 230ms) var(--dk-ease-out-smooth);
}

.dk-traffic-pill--warning .dk-traffic-pill__bar-fill {
  fill: var(--dk-color-warning);
}

.dk-traffic-pill--danger .dk-traffic-pill__bar-fill {
  fill: var(--md-sys-color-error);
}
</style>
