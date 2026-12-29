const portalListeners = new Set<() => void>()
let microtaskQueued = false

export function subscribeOverlayPortalChanged(listener: () => void): () => void {
  portalListeners.add(listener)
  return () => portalListeners.delete(listener)
}

function flushPortalListeners(): void {
  for (const listener of portalListeners) {
    try {
      listener()
    } catch {
      // Ignore subscriber errors
    }
  }
}

export function notifyOverlayPortalChanged(): void {
  if (portalListeners.size === 0) return
  flushPortalListeners()
  if (!microtaskQueued) {
    microtaskQueued = true
    queueMicrotask(() => {
      microtaskQueued = false
      flushPortalListeners()
    })
  }
}

export function overlayPortalTarget(element: Element | null | undefined): HTMLElement | 'body' {
  for (let current = element; current;) {
    const nearest = current.closest<HTMLElement>('dialog[open], :is([role="dialog"], [role="alertdialog"])[data-state="open"]')
    if (nearest) return nearest
    const root = current.getRootNode()
    current = root instanceof ShadowRoot ? root.host : null
  }
  return 'body'
}
