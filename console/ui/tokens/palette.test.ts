import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  PREFERENCE_COOKIE_KEY,
  PREFERENCE_STORAGE_KEY,
  PRESET_THEME_SEEDS,
  THEME_STORAGE_KEY,
  applyVisualSettingsToDocument,
  generateMd3Tokens,
  getThemeHydrationInlineScript,
  readPreferenceStorage,
  readVisualSettingsMirror,
  updateWorkbenchPreferences,
  writePendingPreferenceSync,
} from './palette.ts'

function rgbSpread(hex: string): number {
  const r = Number.parseInt(hex.slice(1, 3), 16)
  const g = Number.parseInt(hex.slice(3, 5), 16)
  const b = Number.parseInt(hex.slice(5, 7), 16)
  return Math.max(r, g, b) - Math.min(r, g, b)
}

describe('zero-chroma neutral surfaces and OKLab brand accent fidelity', () => {
  const surfaceKeys = [
    '--md-sys-color-background',
    '--md-sys-color-surface',
    '--md-sys-color-surface-container-lowest',
    '--md-sys-color-surface-container-low',
    '--md-sys-color-surface-container',
    '--md-sys-color-surface-container-high',
    '--md-sys-color-surface-container-highest',
    '--md-sys-color-secondary-container',
  ] as const

  it('keeps neutral surfaces untinted and invariant across all preset and custom theme seeds', () => {
    const baseLight = generateMd3Tokens('#f06e8e', false)
    const baseDark = generateMd3Tokens('#f06e8e', true)

    for (const key of surfaceKeys) {
      expect(rgbSpread(baseLight[key]!), `light ${key}=${baseLight[key]}`).toBe(0)
      expect(rgbSpread(baseDark[key]!), `dark ${key}=${baseDark[key]}`).toBe(0)
    }

    for (const seed of [...PRESET_THEME_SEEDS.map(s => s.hex), '#197650', '#ffeb3b']) {
      const light = generateMd3Tokens(seed, false)
      const dark = generateMd3Tokens(seed, true)
      for (const key of surfaceKeys) {
        expect(light[key]).toBe(baseLight[key])
        expect(dark[key]).toBe(baseDark[key])
      }
    }
  })

  it('preserves authentic vivid brand primaries while clamping extreme black/white custom inputs', () => {
    for (const preset of PRESET_THEME_SEEDS) {
      expect(generateMd3Tokens(preset.hex, false)['--md-sys-color-primary']).toBe(preset.hex)
    }
    expect(generateMd3Tokens('#f06e8e', false)['--md-sys-color-primary']).not.toBe('#a63555')
    expect(generateMd3Tokens('#ffffff', false)['--md-sys-color-primary']).not.toBe('#ffffff')
    expect(generateMd3Tokens('#000000', true)['--md-sys-color-primary']).not.toBe('#000000')
  })

  it('keeps static surfaces.css fallback tokens 1:1 aligned with generateMd3Tokens(#f06e8e) in light and dark modes', () => {
    const surfacesPath = path.join(path.dirname(fileURLToPath(import.meta.url)), 'surfaces.css')
    const css = fs.readFileSync(surfacesPath, 'utf8')
    const rootBlock = /:root\s*\{([\s\S]*?)\n\}/.exec(css)?.[1] ?? ''
    const darkBlock = /:root\[data-theme='dark'\]\s*\{([\s\S]*?)\n\}/.exec(css)?.[1] ?? ''

    const parseDecls = (block: string) => {
      const map: Record<string, string> = {}
      for (const m of block.matchAll(/(--(?:md-sys-color|dk-color-primary)-[a-z-]+)\s*:\s*(#[0-9a-f]{6})\s*;/gi)) {
        map[m[1]!] = m[2]!.toLowerCase()
      }
      return map
    }

    expect(parseDecls(rootBlock)).toEqual(generateMd3Tokens('#f06e8e', false))
    expect(parseDecls(darkBlock)).toEqual(generateMd3Tokens('#f06e8e', true))
  })
})

describe('first paint appearance and v2 preference storage', () => {
  afterEach(() => vi.unstubAllGlobals())
  beforeEach(() => {
    const values = new Map<string, string>()
    vi.stubGlobal('localStorage', {
      getItem: (key: string) => values.get(key) ?? null,
      setItem: (key: string, value: string) => values.set(key, value),
      removeItem: (key: string) => values.delete(key),
    })
    document.documentElement.removeAttribute('style')
    document.documentElement.removeAttribute('lang')
    document.documentElement.removeAttribute('data-theme')
    document.documentElement.removeAttribute('data-sidebar-collapsed')
    document.documentElement.removeAttribute('data-reduced-motion')
  })

  it.each([false, true])('restores custom colors, locale, and sidebar state before Vue starts (dark=%s)', dark => {
    vi.spyOn(window, 'matchMedia').mockImplementation((query: string) => ({
      matches: query.includes('color-scheme') ? dark : false,
    }) as MediaQueryList)
    try {
      applyVisualSettingsToDocument({
        locale: 'ja',
        timezone: 'Asia/Tokyo',
        themeType: 'system',
        themeColorCustom: '#169887',
        coloredSidebar: true,
      })
      updateWorkbenchPreferences({ sidebarCollapsed: true, tablePageSizes: { '/identity/users': 50 } })
      document.documentElement.removeAttribute('style')
      document.documentElement.removeAttribute('lang')
      document.documentElement.removeAttribute('data-sidebar-collapsed')

      new Function(getThemeHydrationInlineScript())()

      const root = document.documentElement
      expect(root.lang).toBe('ja')
      expect(root.style.getPropertyValue('--md-sys-color-primary')).toBe(generateMd3Tokens('#169887', dark)['--md-sys-color-primary'])
      expect(root.style.getPropertyValue('--dk-color-primary-strong')).toBe(generateMd3Tokens('#169887', dark)['--dk-color-primary-strong'])
      expect(root.dataset.coloredSidebar).toBe('true')
      expect(root.dataset.sidebarCollapsed).toBe('true')
      expect(root.style.colorScheme).toBe(dark ? 'dark' : 'light')
      expect(document.cookie).toContain(`${PREFERENCE_COOKIE_KEY}=`)
    } finally {
      vi.restoreAllMocks()
    }
  })

  it('ignores stale paletteVersion 2 tinted snapshots during first-paint hydration', () => {
    localStorage.setItem(PREFERENCE_STORAGE_KEY, JSON.stringify({
      schemaVersion: 2,
      active: {
        themeType: 'light',
        paletteVersion: 2,
        light: { '--md-sys-color-primary': '#a63555', '--md-sys-color-surface-container-low': '#f9f2f2' },
        dark: { '--md-sys-color-primary': '#ffb1c0' },
      },
      guest: { values: {}, explicitFields: [], updatedAt: 0 },
      accounts: {},
      workbench: { sidebarCollapsed: false, tablePageSizes: {} },
    }))
    new Function(getThemeHydrationInlineScript())()
    expect(document.documentElement.style.getPropertyValue('--md-sys-color-primary')).toBe('')
    expect(document.documentElement.style.getPropertyValue('--md-sys-color-surface-container-low')).toBe('')
  })

  it('honors OS prefers-reduced-motion in first paint script even when stored preference is false', () => {
    vi.spyOn(window, 'matchMedia').mockImplementation((query: string) => ({
      matches: query.includes('reduced-motion'),
    }) as MediaQueryList)
    try {
      applyVisualSettingsToDocument({ themeType: 'light', reducedMotion: false })
      document.documentElement.removeAttribute('data-reduced-motion')
      new Function(getThemeHydrationInlineScript())()
      expect(document.documentElement.dataset.reducedMotion).toBe('true')
    } finally {
      vi.restoreAllMocks()
    }
  })

  it('migrates legacy theme + locale keys into v2 storage and prunes legacy keys on write', () => {
    localStorage.setItem(THEME_STORAGE_KEY, JSON.stringify({ themeType: 'dark', seed: '#14b8a6' }))
    localStorage.setItem('dokidoki:console:locale', 'ko')

    const migrated = readPreferenceStorage()
    expect(migrated.schemaVersion).toBe(2)
    expect(migrated.guest.values).toMatchObject({ themeType: 'dark', themeColor: '#14b8a6', locale: 'ko' })
    expect(migrated.guest.explicitFields).toContain('locale')

    applyVisualSettingsToDocument({ themeType: 'dark', themeColor: '#14b8a6', locale: 'ko' }, { accountId: null })
    expect(localStorage.getItem(PREFERENCE_STORAGE_KEY)).toBeTruthy()
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBeNull()
    expect(localStorage.getItem('dokidoki:console:locale')).toBeNull()
  })

  it('caps per-account local mirrors at 5 entries using LRU eviction', () => {
    let now = 1000
    vi.spyOn(Date, 'now').mockImplementation(() => ++now)
    try {
      for (let i = 1; i <= 7; i++) {
        applyVisualSettingsToDocument({ locale: 'en', themeType: i % 2 ? 'dark' : 'light' }, { accountId: `acc-${i}` })
      }
      const storage = readPreferenceStorage()
      const keys = Object.keys(storage.accounts)
      expect(keys).toHaveLength(5)
      expect(keys).not.toContain('acc-1')
      expect(keys).not.toContain('acc-2')
      expect(readVisualSettingsMirror('acc-7').themeType).toBe('dark')
    } finally {
      vi.restoreAllMocks()
    }
  })

  it('applies the system mode even when the stored mirror is malformed', () => {
    localStorage.setItem(THEME_STORAGE_KEY, '{')
    document.documentElement.removeAttribute('data-theme')
    new Function(getThemeHydrationInlineScript())()
    expect(document.documentElement.dataset.theme).toBe(window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')
  })

  it('overlays matching pendingSync changes and marks data-booting during first paint', () => {
    applyVisualSettingsToDocument({ locale: 'en', themeType: 'light' }, { accountId: 'acc-1' })
    writePendingPreferenceSync('acc-1', { locale: 'zh-Hans', themeType: 'dark' })
    document.documentElement.removeAttribute('lang')
    document.documentElement.removeAttribute('data-theme')
    document.documentElement.removeAttribute('data-booting')

    new Function(getThemeHydrationInlineScript())()

    expect(document.documentElement.lang).toBe('zh-Hans')
    expect(document.documentElement.dataset.theme).toBe('dark')
    expect(document.documentElement.dataset.booting).toBe('true')
  })

  it('activates data-theme-transitioning only on interactive palette changes outside booting and reduced motion', () => {
    vi.useFakeTimers()
    try {
      document.documentElement.removeAttribute('data-booting')
      document.documentElement.removeAttribute('data-theme-transitioning')
      applyVisualSettingsToDocument({ themeType: 'light', reducedMotion: false })
      expect(document.documentElement.dataset.themeTransitioning).toBeUndefined()

      applyVisualSettingsToDocument({ themeType: 'dark', reducedMotion: false })
      expect(document.documentElement.dataset.themeTransitioning).toBe('true')

      vi.advanceTimersByTime(240)
      expect(document.documentElement.dataset.themeTransitioning).toBeUndefined()

      // Reduced motion suppresses transient theme transition marker immediately
      applyVisualSettingsToDocument({ themeType: 'light', reducedMotion: true })
      expect(document.documentElement.dataset.themeTransitioning).toBeUndefined()
    } finally {
      vi.useRealTimers()
    }
  })

  it('delegates day/night flips to document.startViewTransition while keeping data-theme-transitioning for same-mode seed changes', () => {
    const startVt = vi.fn((cb: () => void) => {
      cb()
      return {
        ready: Promise.resolve(),
        finished: Promise.resolve(),
        skipTransition: vi.fn(),
      }
    })
    ;(document as unknown as Record<string, unknown>).startViewTransition = startVt
    try {
      document.documentElement.removeAttribute('data-booting')
      applyVisualSettingsToDocument({ themeType: 'light', themeColor: '#f06e8e', reducedMotion: false })
      expect(startVt).not.toHaveBeenCalled()

      // Same-mode seed change -> smooth 220ms surface transition, no full-screen View Transition
      applyVisualSettingsToDocument({ themeType: 'light', themeColor: '#3b82f6', reducedMotion: false })
      expect(startVt).not.toHaveBeenCalled()
      expect(document.documentElement.dataset.themeTransitioning).toBe('true')

      // Day -> Night flip -> circular View Transition, data-theme-transitioning cleared so snapshots stay crisp
      applyVisualSettingsToDocument({ themeType: 'dark', themeColor: '#3b82f6', reducedMotion: false })
      expect(startVt).toHaveBeenCalledTimes(1)
      expect(document.documentElement.dataset.themeTransitioning).toBeUndefined()
      expect(document.documentElement.dataset.theme).toBe('dark')
    } finally {
      Reflect.deleteProperty(document, 'startViewTransition')
    }
  })
})
