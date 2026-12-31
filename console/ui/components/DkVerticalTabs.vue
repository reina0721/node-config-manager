<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { isReducedMotionActive, vRipple } from '../motion-ripple/directive.ts'
import DkBadge from './DkBadge.vue'
import DkIcon from './DkIcon.vue'

export interface DkVerticalTabItem {
  readonly id: string
  readonly label: string
  readonly subtitle?: string
  readonly code?: string
  readonly icon?: string
  readonly badge?: string
  readonly badgeTone?: 'neutral' | 'primary' | 'success' | 'warning' | 'danger' | 'info'
  readonly badgeIcon?: string
  readonly href?: string
  readonly disabled?: boolean
}

const props = defineProps<{
  modelValue: string
  items: readonly DkVerticalTabItem[]
  label?: string
}>()

const emit = defineEmits<{
  'update:modelValue': [id: string]
  navigate: [item: DkVerticalTabItem, event?: MouseEvent | KeyboardEvent]
}>()

const BAR_MIN_REST_LENGTH = 16
const BAR_MAX_REST_LENGTH = 22
const BAR_PROPORTION = 0.42

function resolveBarRestLength(itemHeight: number): number {
  if (itemHeight <= 42) return BAR_MIN_REST_LENGTH
  return Math.round(
    Math.min(BAR_MAX_REST_LENGTH, Math.max(BAR_MIN_REST_LENGTH, itemHeight * BAR_PROPORTION)),
  )
}

/**
 * Pure CSS box-model offset of `item` relative to `host` (`.dk-vtabs`),
 * completely immune to ancestor page transitions and descendant ripple circles.
 */
function measureItemWithinHost(item: HTMLElement, host: HTMLElement): { top: number; height: number } {
  let y = 0
  let cur: HTMLElement | null = item
  while (cur && cur !== host) {
    y += cur.offsetTop
    const parent: Element | null = cur.offsetParent
    cur = parent instanceof HTMLElement ? parent : null
  }
  if (cur === host) {
    return {
      top: y,
      height: item.offsetHeight,
    }
  }
  const hostBox = host.getBoundingClientRect()
  const itemBox = item.getBoundingClientRect()
  const sy = hostBox.height > 0 ? host.offsetHeight / hostBox.height : 1
  return {
    top: (itemBox.top - hostBox.top) * sy,
    height: item.offsetHeight || itemBox.height * sy,
  }
}

const hostEl = ref<HTMLElement>()
const listEl = ref<HTMLElement>()
const indicatorEl = ref<HTMLElement>()
const indicatorVisible = ref(false)

const isLinkMode = computed(() => props.items.some(item => Boolean(item.href)))

let observer: ResizeObserver | undefined
let resizeRaf: number | undefined
let mounted = false
let lastPos: { id: string; top: number; bottom: number; barLen: number; hostH: number } | undefined
const observedNodes = new Set<HTMLElement>()

function scheduleSyncIndicator() {
  if (typeof requestAnimationFrame === 'undefined') {
    syncIndicator(false)
    return
  }
  if (resizeRaf !== undefined) cancelAnimationFrame(resizeRaf)
  resizeRaf = requestAnimationFrame(() => {
    resizeRaf = undefined
    syncIndicator(false)
  })
}

function syncIndicator(animateHint: boolean) {
  const host = hostEl.value
  const list = listEl.value
  const bar = indicatorEl.value
  if (!mounted || !host || !list || !bar) return

  const nodes = [...list.querySelectorAll<HTMLElement>('[data-vtab-id]')]
  for (const node of observedNodes) {
    if (!nodes.includes(node)) {
      observer?.unobserve(node)
      observedNodes.delete(node)
    }
  }
  for (const node of nodes) {
    if (!observedNodes.has(node)) {
      observer?.observe(node)
      observedNodes.add(node)
    }
  }

  const activeNode = props.modelValue
    ? nodes.find(node => node.dataset.vtabId === props.modelValue)
    : undefined

  const hostH = host.offsetHeight
  if (!activeNode || hostH <= 0) {
    indicatorVisible.value = false
    bar.dataset.dir = 'snap'
    lastPos = undefined
    return
  }

  const { top: itemTop, height: itemH } = measureItemWithinHost(activeNode, host)
  if (itemH <= 0) {
    indicatorVisible.value = false
    bar.dataset.dir = 'snap'
    return
  }

  const barLen = resolveBarRestLength(itemH)
  const pad = Math.max(4, (itemH - barLen) / 2)
  const top = Math.round((itemTop + pad) * 10) / 10
  // Exact algebraic invariant: top + barLen + bottom === hostH -> bar rendered height === barLen (never 0px)
  const bottom = Math.round(Math.max(0, hostH - top - barLen) * 10) / 10

  const reduced = isReducedMotionActive(host.ownerDocument)
  const prev = lastPos

  if (
    prev
    && prev.id === props.modelValue
    && Math.abs(prev.top - top) < 0.25
    && Math.abs(prev.bottom - bottom) < 0.25
    && Math.abs(prev.hostH - hostH) < 0.5
  ) {
    return
  }

  const shouldAnimate =
    animateHint
    && !reduced
    && indicatorVisible.value
    && prev !== undefined
    && prev.id !== props.modelValue

  if (!shouldAnimate) {
    bar.dataset.dir = 'snap'
    bar.style.top = `${top}px`
    bar.style.bottom = `${bottom}px`
    indicatorVisible.value = true
  } else {
    if (Math.abs(prev.hostH - hostH) > 1) {
      // List filtered/resized simultaneously with selection change: rebase previous bar onto current hostH first
      const rebasedTop = Math.min(prev.top, Math.max(0, hostH - prev.barLen))
      const rebasedBottom = Math.max(0, hostH - rebasedTop - prev.barLen)
      bar.dataset.dir = 'snap'
      bar.style.top = `${rebasedTop}px`
      bar.style.bottom = `${rebasedBottom}px`
      void bar.offsetHeight
    }
    const nextDir = top >= prev.top ? 'down' : 'up'
    bar.dataset.dir = nextDir
    // Force style recalc on data-dir so asymmetric head-lead vs tail-follow transitions engage deterministically
    void bar.offsetHeight
    bar.style.top = `${top}px`
    bar.style.bottom = `${bottom}px`
    indicatorVisible.value = true
  }

  lastPos = { id: props.modelValue, top, bottom, barLen, hostH }
}

function resolveTabIndex(item: DkVerticalTabItem, index: number): number | undefined {
  if (item.href) return item.disabled ? -1 : undefined
  if (item.disabled) return -1
  if (props.modelValue === item.id) return 0
  const hasActive = props.items.some(candidate => !candidate.disabled && candidate.id === props.modelValue)
  if (!hasActive) {
    const firstEnabled = props.items.findIndex(candidate => !candidate.disabled)
    return index === firstEnabled ? 0 : -1
  }
  return -1
}

function onItemClick(ev: MouseEvent, item: DkVerticalTabItem) {
  if (item.disabled) {
    ev.preventDefault()
    return
  }
  if (item.href) {
    if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey || ev.button !== 0) {
      return
    }
    ev.preventDefault()
    if (item.id !== props.modelValue) {
      emit('update:modelValue', item.id)
    }
    emit('navigate', item, ev)
    return
  }
  if (item.id !== props.modelValue) {
    emit('update:modelValue', item.id)
  }
  emit('navigate', item, ev)
}

function onKeydown(ev: KeyboardEvent) {
  if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(ev.key)) return
  const list = listEl.value
  if (!list) return
  const enabledNodes = [...list.querySelectorAll<HTMLElement>('[data-vtab-id]:not([disabled]):not([aria-disabled="true"])')]
  if (enabledNodes.length === 0) return

  const currentIdx = enabledNodes.findIndex(node => node === ev.target || node.contains(ev.target as Node))
  let nextIdx = 0
  if (ev.key === 'Home') {
    nextIdx = 0
  } else if (ev.key === 'End') {
    nextIdx = enabledNodes.length - 1
  } else if (ev.key === 'ArrowDown') {
    nextIdx = currentIdx < 0 ? 0 : (currentIdx + 1) % enabledNodes.length
  } else if (ev.key === 'ArrowUp') {
    nextIdx = currentIdx <= 0 ? enabledNodes.length - 1 : currentIdx - 1
  }

  const targetNode = enabledNodes[nextIdx]
  const nextId = targetNode?.dataset.vtabId
  if (!targetNode || !nextId) return
  ev.preventDefault()
  targetNode.focus()
  const matched = props.items.find(item => item.id === nextId)
  if (matched) {
    if (nextId !== props.modelValue) {
      emit('update:modelValue', nextId)
    }
    if (matched.href) {
      emit('navigate', matched, ev)
    }
  }
}

onMounted(() => {
  const host = hostEl.value
  const list = listEl.value
  if (!host || !list) return
  mounted = true
  if (typeof ResizeObserver !== 'undefined') {
    observer = new ResizeObserver(scheduleSyncIndicator)
    observer.observe(host)
    observer.observe(list)
  }
  syncIndicator(false)
})

watch(
  () => props.modelValue,
  () => {
    syncIndicator(true)
  },
  { flush: 'post' },
)

watch(
  () => props.items,
  () => {
    void nextTick(() => syncIndicator(false))
  },
  { flush: 'post', deep: true },
)

onBeforeUnmount(() => {
  mounted = false
  if (resizeRaf !== undefined && typeof cancelAnimationFrame !== 'undefined') {
    cancelAnimationFrame(resizeRaf)
    resizeRaf = undefined
  }
  observer?.disconnect()
  observedNodes.clear()
})
</script>

<template>
  <component
    :is="isLinkMode ? 'nav' : 'div'"
    ref="hostEl"
    class="dk-vtabs"
    :aria-label="isLinkMode ? label : undefined"
  >
    <div
      ref="listEl"
      class="dk-vtabs__list"
      :role="isLinkMode ? undefined : 'tablist'"
      :aria-orientation="isLinkMode ? undefined : 'vertical'"
      :aria-label="isLinkMode ? undefined : label"
      @keydown="onKeydown"
    >
      <component
        :is="item.href ? 'a' : 'button'"
        v-for="(item, idx) in items"
        :key="item.id"
        v-ripple="!item.disabled"
        :type="item.href ? undefined : 'button'"
        :href="item.href"
        :role="item.href ? undefined : 'tab'"
        :aria-selected="item.href ? undefined : (modelValue === item.id)"
        :aria-current="item.href && modelValue === item.id ? 'page' : undefined"
        :aria-disabled="item.disabled ? 'true' : undefined"
        :disabled="item.href ? undefined : (item.disabled || undefined)"
        :tabindex="resolveTabIndex(item, idx)"
        :data-vtab-id="item.id"
        class="dk-vtabs__item dk-press-row"
        :class="{
          'dk-vtabs__item--active': modelValue === item.id,
          'dk-vtabs__item--rich': Boolean(item.subtitle || item.code || item.badge),
          'dk-vtabs__item--disabled': item.disabled,
        }"
        @click="onItemClick($event, item)"
      >
        <span class="dk-vtabs__content">
          <DkIcon v-if="item.icon" :name="item.icon" :size="16" class="dk-vtabs__icon" />
          <span class="dk-vtabs__copy">
            <span class="dk-vtabs__top">
              <span class="dk-vtabs__label">{{ item.label }}</span>
              <DkBadge
                v-if="item.badge"
                :tone="item.badgeTone ?? 'neutral'"
                :icon="item.badgeIcon"
                size="sm"
              >
                {{ item.badge }}
              </DkBadge>
            </span>
            <span v-if="item.code || item.subtitle" class="dk-vtabs__sub">
              <code v-if="item.code" class="dk-vtabs__code">{{ item.code }}</code>
              <span v-if="item.code && item.subtitle" aria-hidden="true">·</span>
              <span v-if="item.subtitle">{{ item.subtitle }}</span>
            </span>
          </span>
        </span>
      </component>
    </div>

    <span
      ref="indicatorEl"
      class="dk-vtabs__indicator"
      data-dir="snap"
      :data-visible="indicatorVisible ? 'true' : undefined"
      aria-hidden="true"
    />
  </component>
</template>

<style scoped>
.dk-vtabs {
  position: relative;
  min-inline-size: 0;
}

.dk-vtabs__list {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-inline-size: 0;
}

.dk-vtabs__item {
  position: relative;
  display: flex;
  align-items: center;
  inline-size: 100%;
  min-inline-size: 0;
  min-block-size: 38px;
  padding: 8px 12px 8px 14px;
  border: 0;
  border-radius: var(--dk-radius-md);
  background: transparent;
  color: var(--md-sys-color-on-surface-variant);
  font: inherit;
  font-size: var(--dk-text-base);
  font-weight: var(--dk-weight-medium);
  line-height: var(--dk-leading-snug);
  text-align: start;
  text-decoration: none;
  cursor: pointer;
  user-select: none;
  transition:
    background-color var(--dk-duration-fast) var(--dk-ease-out-smooth),
    color var(--dk-duration-fast) var(--dk-ease-out-smooth);
}

.dk-vtabs__item--rich {
  padding-block: 9px;
}

.dk-vtabs__item--disabled {
  opacity: 0.48;
  cursor: default;
}

.dk-vtabs__content {
  display: flex;
  align-items: center;
  gap: 10px;
  inline-size: 100%;
  min-inline-size: 0;
  transition: translate var(--dk-duration-fast) var(--dk-ease-out-smooth);
}

@media (hover: hover) {
  .dk-vtabs__item:not(.dk-vtabs__item--disabled, .dk-vtabs__item--active):hover {
    background: var(--dk-surface-subtle);
    color: var(--md-sys-color-on-surface);
  }

  .dk-vtabs__item:not(.dk-vtabs__item--disabled):hover > .dk-vtabs__content {
    translate: 3px 0;
  }

  .dk-vtabs__item--active:not(.dk-vtabs__item--disabled):hover {
    background: color-mix(in srgb, var(--md-sys-color-primary-container) 92%, var(--dk-surface-card));
  }
}

.dk-vtabs__item--active {
  --ripple: color-mix(in srgb, var(--md-sys-color-primary) 20%, transparent);
  background: color-mix(in srgb, var(--md-sys-color-primary-container) 76%, var(--dk-surface-card));
  color: var(--dk-color-primary-strong, var(--md-sys-color-primary));
  font-weight: var(--dk-weight-semibold);
}

.dk-vtabs__icon {
  flex-shrink: 0;
  color: var(--md-sys-color-on-surface-variant);
  transition: color var(--dk-duration-fast) var(--dk-ease-out-smooth);
}

.dk-vtabs__item--active .dk-vtabs__icon {
  color: var(--md-sys-color-primary);
}

.dk-vtabs__copy {
  display: flex;
  flex-direction: column;
  gap: 2px;
  flex: 1 1 auto;
  min-inline-size: 0;
}

.dk-vtabs__top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  min-inline-size: 0;
}

.dk-vtabs__label {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.dk-vtabs__sub {
  display: flex;
  align-items: center;
  gap: 5px;
  font-size: var(--dk-text-2xs);
  font-weight: var(--dk-weight-regular);
  color: var(--md-sys-color-on-surface-variant);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.dk-vtabs__code {
  font-family: var(--dk-font-mono);
  font-size: var(--dk-text-2xs);
  overflow: hidden;
  text-overflow: ellipsis;
}

/* KIRAKIRA-Cerasus shared vertical elastic indicator bar (3px x 16~22px oval pill, leading-head + trailing-tail physics) */
.dk-vtabs__indicator {
  position: absolute;
  inset-inline-start: 3px;
  top: 0;
  bottom: 100%;
  inline-size: 3px;
  border-radius: 999px;
  background: var(--md-sys-color-primary);
  pointer-events: none;
  z-index: 2;
  opacity: 0;
  scale: 1 0.35;
  transform-origin: center;
}

.dk-vtabs__indicator[data-visible='true'] {
  opacity: 1;
  scale: 1 1;
}

.dk-vtabs__indicator[data-dir='snap'] {
  transition:
    scale calc(190ms * var(--dk-motion-scale, 1)) var(--dk-ease-out-expo) 0ms,
    opacity var(--dk-duration-fast) var(--dk-ease-out-smooth) 0ms;
}

.dk-vtabs__indicator[data-dir='down'] {
  transition:
    scale calc(190ms * var(--dk-motion-scale, 1)) var(--dk-ease-out-expo) 0ms,
    opacity var(--dk-duration-fast) var(--dk-ease-out-smooth) 0ms,
    bottom calc(240ms * var(--dk-motion-scale, 1)) var(--dk-ease-out-circ) 0ms,
    top calc(400ms * var(--dk-motion-scale, 1)) var(--dk-ease-emphasized) calc(35ms * var(--dk-motion-scale, 1));
}

.dk-vtabs__indicator[data-dir='up'] {
  transition:
    scale calc(190ms * var(--dk-motion-scale, 1)) var(--dk-ease-out-expo) 0ms,
    opacity var(--dk-duration-fast) var(--dk-ease-out-smooth) 0ms,
    top calc(240ms * var(--dk-motion-scale, 1)) var(--dk-ease-out-circ) 0ms,
    bottom calc(400ms * var(--dk-motion-scale, 1)) var(--dk-ease-emphasized) calc(35ms * var(--dk-motion-scale, 1));
}

/* KIRAKIRA active press micro-contraction: 16px -> 10px (10 / 16 = 0.625) */
.dk-vtabs:has(.dk-vtabs__item--active[data-dk-pressed]) > .dk-vtabs__indicator[data-visible='true'] {
  scale: 1 0.625;
}

:root[data-reduced-motion='true'] .dk-vtabs__item:hover > .dk-vtabs__content {
  translate: none;
}

:root[data-reduced-motion='true'] .dk-vtabs:has(.dk-vtabs__item--active[data-dk-pressed]) > .dk-vtabs__indicator {
  scale: 1 1;
}

@media (prefers-reduced-motion: reduce) {
  .dk-vtabs__item:hover > .dk-vtabs__content {
    translate: none;
  }

  .dk-vtabs:has(.dk-vtabs__item--active[data-dk-pressed]) > .dk-vtabs__indicator {
    scale: 1 1;
  }
}

@media (forced-colors: active) {
  .dk-vtabs__item--active {
    outline: 2px solid Highlight;
    outline-offset: -2px;
  }
  .dk-vtabs__indicator {
    background: Highlight;
  }
}
</style>
