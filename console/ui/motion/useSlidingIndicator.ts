import { nextTick, onBeforeUnmount, onMounted, watch, type Ref } from 'vue'
import { isReducedMotionActive } from '../motion-ripple/directive.ts'

export interface SlidingIndicatorOptions {
  readonly shellRef?: Ref<HTMLElement | undefined>
  readonly trackRef: Ref<HTMLElement | undefined>
  readonly listRef: Ref<{ $el?: HTMLElement } | HTMLElement | undefined>
  readonly indicatorRef: Ref<HTMLElement | undefined>
  readonly itemSelector: string
  readonly activeIndex: () => number
  readonly activeKey: () => string
  readonly watchDeps?: () => unknown
  readonly folded?: Ref<boolean>
  readonly foldFocusSelector?: string
}

export function resolveElement(raw: { $el?: HTMLElement } | HTMLElement | null | undefined): HTMLElement | null {
  if (!raw) return null
  if (raw instanceof HTMLElement) return raw
  return raw.$el instanceof HTMLElement ? raw.$el : null
}

/**
 * Computes pure CSS box-model coordinates of `item` relative to `ancestor` (`trackRef`),
 * completely immune to ancestor CSS transforms (`scale`/`translate3d`) and child animations.
 */
function measureLayoutBoxWithin(
  item: HTMLElement,
  ancestor: HTMLElement,
): { x: number; y: number; width: number; height: number } {
  let x = 0
  let y = 0
  let cur: HTMLElement | null = item
  while (cur && cur !== ancestor) {
    x += cur.offsetLeft
    y += cur.offsetTop
    const parent: Element | null = cur.offsetParent
    cur = parent instanceof HTMLElement ? parent : null
  }
  if (cur === ancestor) {
    return {
      x,
      y,
      width: item.offsetWidth,
      height: item.offsetHeight,
    }
  }
  const box = ancestor.getBoundingClientRect()
  const rect = item.getBoundingClientRect()
  const sx = box.width > 0 ? ancestor.offsetWidth / box.width : 1
  const sy = box.height > 0 ? ancestor.offsetHeight / box.height : 1
  return {
    x: (rect.left - box.left) * sx,
    y: (rect.top - box.top) * sy,
    width: item.offsetWidth || rect.width * sx,
    height: item.offsetHeight || rect.height * sy,
  }
}

export function useSlidingIndicator(options: SlidingIndicatorOptions) {
  let observer: ResizeObserver | undefined
  let resizeRaf: number | undefined
  let mounted = false
  let last: { id: string; x: number; y: number; width: number; height: number } | undefined
  const observedItems = new Set<HTMLElement>()

  function scheduleMeasure() {
    if (typeof requestAnimationFrame === 'undefined') {
      measure()
      return
    }
    if (resizeRaf !== undefined) cancelAnimationFrame(resizeRaf)
    resizeRaf = requestAnimationFrame(() => {
      resizeRaf = undefined
      measure()
    })
  }

  function measure() {
    const listEl = resolveElement(options.listRef.value)
    const rail = options.trackRef.value
    const pill = options.indicatorRef.value
    const container = options.shellRef?.value ?? rail
    if (!mounted || !container || !listEl || !rail || !pill) return

    const items = [...listEl.querySelectorAll<HTMLElement>(options.itemSelector)]
    for (const item of observedItems) {
      if (!items.includes(item)) {
        observer?.unobserve(item)
        observedItems.delete(item)
      }
    }
    for (const item of items) {
      if (!observedItems.has(item)) {
        observer?.observe(item)
        observedItems.add(item)
      }
    }

    const railW = rail.offsetWidth
    const railH = rail.offsetHeight
    let narrow = false
    if (options.folded && options.shellRef?.value) {
      const intrinsicWidth = Math.max(railW, rail.scrollWidth, listEl.scrollWidth)
      narrow = container.clientWidth > 0 && intrinsicWidth > container.clientWidth + 1
      if (narrow !== options.folded.value) {
        const doc = container.ownerDocument
        const menuId = container.querySelector('[aria-expanded="true"][aria-controls]')?.getAttribute('aria-controls')
        const hadFocus =
          container.contains(doc.activeElement)
          || Boolean(menuId && doc.getElementById(menuId)?.contains(doc.activeElement))
        options.folded.value = narrow
        if (hadFocus) {
          void nextTick(() => {
            const target = narrow
              ? container.querySelector<HTMLElement>(options.foldFocusSelector ?? '.dk-select-tool')
              : (container.querySelector<HTMLElement>(`${options.itemSelector}[aria-selected="true"], ${options.itemSelector}[aria-checked="true"]`)
                ?? container.querySelector<HTMLElement>(options.itemSelector))
            target?.focus()
          })
        }
      }
    }

    const idx = options.activeIndex()
    const item = idx >= 0 ? items[idx] : undefined
    if (narrow || !item || !railW || !railH) {
      pill.style.visibility = 'hidden'
      pill.removeAttribute('data-moving')
      last = undefined
      return
    }

    const box = measureLayoutBoxWithin(item, rail)
    if (!box.width || !box.height) {
      pill.style.visibility = 'hidden'
      pill.removeAttribute('data-moving')
      last = undefined
      return
    }

    const currentId = options.activeKey()
    const next = {
      id: currentId,
      x: box.x,
      y: box.y,
      width: box.width,
      height: box.height,
    }
    if (
      last
      && last.id === next.id
      && Math.abs(last.x - next.x) < 0.25
      && Math.abs(last.y - next.y) < 0.25
      && Math.abs(last.width - next.width) < 0.25
      && Math.abs(last.height - next.height) < 0.25
    ) {
      return
    }

    const reduced = isReducedMotionActive(rail.ownerDocument)
    const sliding = !reduced && typeof pill.getAnimations === 'function' && pill.getAnimations().some(a => a.playState === 'running')
    const shouldAnimate = !reduced && Boolean(last && (last.id !== next.id || sliding))

    pill.toggleAttribute('data-moving', shouldAnimate)
    pill.style.transform = `translate(${next.x}px, ${next.y}px)`
    pill.style.width = `${next.width}px`
    pill.style.height = `${next.height}px`
    pill.style.visibility = 'visible'
    last = next
  }

  onMounted(() => {
    const listEl = resolveElement(options.listRef.value)
    const container = options.shellRef?.value ?? options.trackRef.value
    if (!container || !listEl) return
    mounted = true
    if (typeof ResizeObserver !== 'undefined') {
      observer = new ResizeObserver(scheduleMeasure)
      observer.observe(container)
      if (options.trackRef.value && options.trackRef.value !== container) {
        observer.observe(options.trackRef.value)
      }
      observer.observe(listEl)
    }
    measure()
  })

  watch(
    () => [options.activeKey(), options.activeIndex(), options.watchDeps?.()],
    measure,
    { flush: 'post', deep: true },
  )

  onBeforeUnmount(() => {
    mounted = false
    if (resizeRaf !== undefined && typeof cancelAnimationFrame !== 'undefined') {
      cancelAnimationFrame(resizeRaf)
      resizeRaf = undefined
    }
    observer?.disconnect()
    observedItems.clear()
  })

  return { measure }
}
