type PressEvent = PointerEvent | KeyboardEvent

export function isNestedAction(event: Event, host: HTMLElement): boolean {
  const root = host.getRootNode()
  const ownControl = host instanceof HTMLLabelElement ? host.control : null
  for (const part of event.composedPath()) {
    if (part === host) break
    if (!(part instanceof Element) || part.getRootNode() !== root) continue
    if (part === ownControl || part.hasAttribute('data-dk-primary-input')) continue
    if (part.matches(
      'a[href], button, input, select, textarea, label, [tabindex], [contenteditable="true"], [role="button"], [role="link"], [role="switch"], [role="checkbox"], [role="radio"], [role="combobox"], [data-dk-ripple-host]',
    )) return true
  }
  return false
}

export function trackPress(host: HTMLElement, options: {
  disabled?: () => boolean | undefined
  start?: (event: PressEvent) => void
  end?: () => void
} = {}) {
  let active: string | number | undefined
  let held: AbortController | undefined
  const stop = new AbortController()
  const listener = { signal: stop.signal }

  function start(event: PressEvent, source: string | number) {
    if (active !== undefined || options.disabled?.() ||
        host.matches(':disabled, [disabled], [aria-disabled="true"]') || isNestedAction(event, host)) return
    active = source
    held = new AbortController()
    const capture = { signal: held.signal, capture: true }
    const doc = host.ownerDocument
    doc.defaultView?.addEventListener('blur', end, { signal: held.signal })
    doc.addEventListener('visibilitychange', () => { if (doc.hidden) end() }, capture)
    for (const type of ['pointerup', 'pointercancel'] as const) {
      doc.addEventListener(type, e => { if (active === e.pointerId) end() }, capture)
    }
    host.setAttribute('data-dk-pressed', '')
    options.start?.(event)
  }
  function end() {
    if (active === undefined) return
    held?.abort()
    held = undefined
    active = undefined
    host.removeAttribute('data-dk-pressed')
    options.end?.()
  }
  host.addEventListener('pointerdown', event => {
    if (event.button === 0) start(event, event.pointerId)
  }, listener)
  for (const type of ['pointerup', 'pointerleave', 'pointercancel', 'lostpointercapture'] as const) {
    host.addEventListener(type, event => {
      if (active === event.pointerId) end()
    }, listener)
  }
  host.addEventListener('keydown', event => {
    if (event.target !== host || event.repeat) return
    if (event.key === 'Enter' || (event.key === ' ' && !host.matches('a[href], [role="link"]'))) {
      start(event, event.key)
    }
  }, listener)
  host.addEventListener('keyup', event => {
    if (event.target === host && active === event.key) end()
  }, listener)
  host.addEventListener('blur', end, listener)
  return () => {
    stop.abort()
    end()
  }
}
