<script setup lang="ts">
import { computed, useId } from 'vue'

export type SparklineTone = 'primary' | 'success' | 'warning' | 'danger' | 'info'
export type SparklineSize = 'compact' | 'md' | 'chart'

const props = withDefaults(
  defineProps<{
    data: readonly number[]
    secondaryData?: readonly number[]
    tone?: SparklineTone
    secondaryTone?: SparklineTone
    size?: SparklineSize
    showArea?: boolean
    showMean?: boolean
    smooth?: boolean
    min?: number
    max?: number
    ariaLabel?: string
  }>(),
  {
    secondaryData: undefined,
    tone: 'primary',
    secondaryTone: 'success',
    size: 'compact',
    showArea: true,
    showMean: false,
    smooth: true,
    min: undefined,
    max: undefined,
    ariaLabel: 'Trend sparkline',
  },
)

const VIEW_W = 240
const VIEW_H = 100
const PAD_X = 2
const PAD_TOP = 6
const PAD_BOTTOM = 6

const uid = useId()
const primaryGradId = computed(() => `dk-spark-grad-p-${uid}`)
const secondaryGradId = computed(() => `dk-spark-grad-s-${uid}`)

function sanitizeSeries(series?: readonly number[]): number[] {
  if (!series || series.length === 0) return []
  return series.map(v => (Number.isFinite(v) ? v : 0))
}

const primaryValues = computed(() => sanitizeSeries(props.data))
const secondaryValues = computed(() => sanitizeSeries(props.secondaryData))

const bounds = computed(() => {
  const combined = [...primaryValues.value, ...secondaryValues.value]
  if (combined.length === 0) {
    return { min: 0, max: 1 }
  }
  const rawMin = props.min ?? Math.min(...combined)
  const rawMax = props.max ?? Math.max(...combined)
  if (rawMax <= rawMin) {
    const pad = rawMin === 0 ? 1 : Math.abs(rawMin) * 0.1
    return { min: rawMin - pad, max: rawMax + pad }
  }
  return { min: rawMin, max: rawMax }
})

interface Point {
  x: number
  y: number
}

function toPoints(values: readonly number[]): Point[] {
  const n = values.length
  if (n === 0) return []
  const usableW = VIEW_W - PAD_X * 2
  const usableH = VIEW_H - PAD_TOP - PAD_BOTTOM
  const span = bounds.value.max - bounds.value.min || 1
  if (n === 1) {
    const y = PAD_TOP + usableH * (1 - (values[0]! - bounds.value.min) / span)
    return [
      { x: PAD_X, y },
      { x: VIEW_W - PAD_X, y },
    ]
  }
  return values.map((val, idx) => {
    const x = PAD_X + (idx / (n - 1)) * usableW
    const ratio = (val - bounds.value.min) / span
    const clamped = Math.max(0, Math.min(1, ratio))
    const y = PAD_TOP + usableH * (1 - clamped)
    return { x: Number(x.toFixed(2)), y: Number(y.toFixed(2)) }
  })
}

function buildLinePath(pts: readonly Point[], smooth: boolean): string {
  if (pts.length === 0) return ''
  const first = pts[0]!
  if (pts.length === 1) return `M ${first.x} ${first.y}`
  if (!smooth || pts.length === 2) {
    return pts.map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x} ${p.y}`).join(' ')
  }
  const segments: string[] = [`M ${first.x} ${first.y}`]
  for (let i = 0; i < pts.length - 1; i += 1) {
    const p0 = pts[Math.max(0, i - 1)]!
    const p1 = pts[i]!
    const p2 = pts[i + 1]!
    const p3 = pts[Math.min(pts.length - 1, i + 2)]!
    const cp1x = Number((p1.x + (p2.x - p0.x) / 6).toFixed(2))
    const cp1y = Number((p1.y + (p2.y - p0.y) / 6).toFixed(2))
    const cp2x = Number((p2.x - (p3.x - p1.x) / 6).toFixed(2))
    const cp2y = Number((p2.y - (p3.y - p1.y) / 6).toFixed(2))
    segments.push(`C ${cp1x} ${cp1y}, ${cp2x} ${cp2y}, ${p2.x} ${p2.y}`)
  }
  return segments.join(' ')
}

function buildAreaPath(linePath: string, pts: readonly Point[]): string {
  if (!linePath || pts.length === 0) return ''
  const first = pts[0]!
  const last = pts[pts.length - 1]!
  const baseY = VIEW_H - PAD_BOTTOM
  return `${linePath} L ${last.x} ${baseY} L ${first.x} ${baseY} Z`
}

const primaryPoints = computed(() => toPoints(primaryValues.value))
const secondaryPoints = computed(() => toPoints(secondaryValues.value))

const primaryLinePath = computed(() => buildLinePath(primaryPoints.value, props.smooth))
const primaryAreaPath = computed(() =>
  props.showArea ? buildAreaPath(primaryLinePath.value, primaryPoints.value) : '',
)

const secondaryLinePath = computed(() => buildLinePath(secondaryPoints.value, props.smooth))
const secondaryAreaPath = computed(() =>
  props.showArea ? buildAreaPath(secondaryLinePath.value, secondaryPoints.value) : '',
)

const meanY = computed<number | null>(() => {
  if (!props.showMean || primaryValues.value.length === 0) return null
  const sum = primaryValues.value.reduce((acc, v) => acc + v, 0)
  const avg = sum / primaryValues.value.length
  const usableH = VIEW_H - PAD_TOP - PAD_BOTTOM
  const span = bounds.value.max - bounds.value.min || 1
  const ratio = Math.max(0, Math.min(1, (avg - bounds.value.min) / span))
  return Number((PAD_TOP + usableH * (1 - ratio)).toFixed(2))
})

const lastPrimaryPoint = computed(() =>
  primaryPoints.value.length > 0 ? primaryPoints.value[primaryPoints.value.length - 1] : null,
)
</script>

<template>
  <div
    class="dk-sparkline"
    :class="[`dk-sparkline--${size}`, `dk-sparkline--${tone}`]"
  >
    <svg
      class="dk-sparkline__svg"
      :viewBox="`0 0 ${VIEW_W} ${VIEW_H}`"
      preserveAspectRatio="none"
      role="img"
      :aria-label="ariaLabel"
    >
      <defs>
        <linearGradient :id="primaryGradId" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="currentColor" stop-opacity="0.28" />
          <stop offset="100%" stop-color="currentColor" stop-opacity="0.01" />
        </linearGradient>
        <linearGradient v-if="secondaryLinePath" :id="secondaryGradId" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="currentColor" stop-opacity="0.22" />
          <stop offset="100%" stop-color="currentColor" stop-opacity="0.01" />
        </linearGradient>
      </defs>

      <line
        v-if="meanY !== null"
        class="dk-sparkline__mean"
        :x1="PAD_X"
        :x2="VIEW_W - PAD_X"
        :y1="meanY"
        :y2="meanY"
        stroke="currentColor"
        stroke-width="1.2"
        stroke-dasharray="4 4"
        vector-effect="non-scaling-stroke"
      />

      <g v-if="secondaryLinePath" class="dk-sparkline__series-secondary" :class="`dk-sparkline__tone--${secondaryTone}`">
        <path
          v-if="secondaryAreaPath"
          class="dk-sparkline__area"
          :d="secondaryAreaPath"
          :fill="`url(#${secondaryGradId})`"
        />
        <path
          class="dk-sparkline__line dk-sparkline__line--secondary"
          :d="secondaryLinePath"
          fill="none"
          stroke="currentColor"
          stroke-width="1.75"
          stroke-linecap="round"
          stroke-linejoin="round"
          vector-effect="non-scaling-stroke"
        />
      </g>

      <g v-if="primaryLinePath" class="dk-sparkline__series-primary">
        <path
          v-if="primaryAreaPath"
          class="dk-sparkline__area"
          :d="primaryAreaPath"
          :fill="`url(#${primaryGradId})`"
        />
        <path
          class="dk-sparkline__line"
          :d="primaryLinePath"
          fill="none"
          stroke="currentColor"
          stroke-width="2"
          stroke-linecap="round"
          stroke-linejoin="round"
          vector-effect="non-scaling-stroke"
        />
        <circle
          v-if="lastPrimaryPoint && primaryValues.length > 0"
          class="dk-sparkline__dot"
          :cx="lastPrimaryPoint.x"
          :cy="lastPrimaryPoint.y"
          r="2.6"
          fill="currentColor"
        />
      </g>
    </svg>
  </div>
</template>

<style scoped>
.dk-sparkline {
  display: block;
  inline-size: 100%;
  min-inline-size: 0;
  color: var(--md-sys-color-primary);
}

.dk-sparkline--compact {
  block-size: 36px;
}

.dk-sparkline--md {
  block-size: 72px;
}

.dk-sparkline--chart {
  block-size: 140px;
}

.dk-sparkline--primary,
.dk-sparkline__tone--primary {
  color: var(--md-sys-color-primary);
}

.dk-sparkline--success,
.dk-sparkline__tone--success {
  color: var(--dk-color-success);
}

.dk-sparkline--warning,
.dk-sparkline__tone--warning {
  color: var(--dk-color-warning);
}

.dk-sparkline--danger,
.dk-sparkline__tone--danger {
  color: var(--md-sys-color-error);
}

.dk-sparkline--info,
.dk-sparkline__tone--info {
  color: var(--dk-color-info);
}

.dk-sparkline__svg {
  display: block;
  inline-size: 100%;
  block-size: 100%;
  overflow: visible;
}

.dk-sparkline__mean {
  opacity: 0.45;
}

.dk-sparkline__line--secondary {
  opacity: 0.85;
}
</style>
