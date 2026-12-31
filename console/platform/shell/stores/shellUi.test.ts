import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { useShellUiStore } from './shellUi.ts'

function createMemoryStorage() {
  const map = new Map<string, string>()
  return {
    getItem: (key: string) => map.get(key) ?? null,
    setItem: (key: string, value: string) => { map.set(key, String(value)) },
    removeItem: (key: string) => { map.delete(key) },
    clear: () => { map.clear() },
    key: (idx: number) => Array.from(map.keys())[idx] ?? null,
    get length() { return map.size },
  }
}

let storage: ReturnType<typeof createMemoryStorage>

beforeEach(() => {
  storage = createMemoryStorage()
  vi.stubGlobal('localStorage', storage)
  vi.stubGlobal('window', { localStorage: storage })
  setActivePinia(createPinia())
})

afterEach(() => {
  vi.unstubAllGlobals()
})

it('persists sidebarCollapsed in localStorage across store re-initialization', () => {
  const store1 = useShellUiStore()
  expect(store1.sidebarCollapsed).toBe(false)

  store1.toggleSidebar(false)
  expect(store1.sidebarCollapsed).toBe(true)
  expect(storage.getItem('nodectl.sidebarCollapsed')).toBe('true')

  // Simulate full page reload with a fresh Pinia instance
  setActivePinia(createPinia())
  const store2 = useShellUiStore()
  expect(store2.sidebarCollapsed).toBe(true)
  expect(store2.hasExplicitSidebarPref).toBe(true)

  // Expanding again persists false and overrides narrow auto-collapse
  store2.toggleSidebar(false)
  expect(store2.sidebarCollapsed).toBe(false)
  expect(storage.getItem('nodectl.sidebarCollapsed')).toBe('false')

  setActivePinia(createPinia())
  const store3 = useShellUiStore()
  store3.autoCollapseForNarrow()
  expect(store3.sidebarCollapsed).toBe(false)
})

it('handles missing window/localStorage safely in SSR or restricted contexts', () => {
  vi.unstubAllGlobals()
  setActivePinia(createPinia())
  const store = useShellUiStore()
  expect(store.sidebarCollapsed).toBe(false)
  expect(() => store.toggleSidebar(false)).not.toThrow()
  expect(store.sidebarCollapsed).toBe(true)
})
