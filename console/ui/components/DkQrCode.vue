<script setup lang="ts">
import { renderSVG } from 'uqr'
import { computed } from 'vue'

const props = withDefaults(
  defineProps<{
    value: string
    size?: number
    border?: number
    ecc?: 'L' | 'M' | 'Q' | 'H'
    label?: string
  }>(),
  {
    size: 152,
    border: 2,
    ecc: 'M',
    label: 'QR Code',
  },
)

interface ParsedQrSvg {
  viewBox: string
  pathD: string
  width: number
  height: number
}

const VIEWBOX_RE = /viewBox="([^"]+)"/
const PATH_D_RE = /<path[^>]*\sd="([^"]*)"/

const qrSvg = computed<ParsedQrSvg | null>(() => {
  const payload = props.value.trim()
  if (!payload) return null
  try {
    const raw = renderSVG(payload, {
      border: props.border,
      ecc: props.ecc,
      pixelSize: 10,
      whiteColor: '#ffffff',
      blackColor: '#111827',
    })
    const viewBox = VIEWBOX_RE.exec(raw)?.[1]
    const pathD = PATH_D_RE.exec(raw)?.[1]
    if (!viewBox || !pathD) return null
    const parts = viewBox.split(/\s+/).map(Number)
    const width = parts[2] ?? 0
    const height = parts[3] ?? 0
    if (width <= 0 || height <= 0) return null
    return { viewBox, pathD, width, height }
  } catch {
    return null
  }
})
</script>

<template>
  <div
    class="dk-qr"
    :style="{ width: `${size}px`, height: `${size}px` }"
    role="img"
    :aria-label="label"
  >
    <svg
      v-if="qrSvg"
      class="dk-qr__svg"
      xmlns="http://www.w3.org/2000/svg"
      :viewBox="qrSvg.viewBox"
      :width="size"
      :height="size"
      shape-rendering="crispEdges"
      aria-hidden="true"
    >
      <rect fill="#ffffff" :width="qrSvg.width" :height="qrSvg.height" />
      <path fill="#111827" :d="qrSvg.pathD" />
    </svg>
    <span v-else class="dk-qr__empty" aria-hidden="true">—</span>
  </div>
</template>

<style scoped>
.dk-qr {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  padding: 6px;
  border-radius: var(--dk-radius-sm, 8px);
  background: #ffffff;
  border: 1px solid color-mix(in srgb, var(--md-sys-color-outline-variant, #cbd5e1) 70%, #0f172a 12%);
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.06);
  box-sizing: border-box;
}

.dk-qr__svg {
  display: block;
  width: 100%;
  height: 100%;
}

.dk-qr__empty {
  font-size: var(--dk-text-xs, 12px);
  color: #64748b;
}
</style>
