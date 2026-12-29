import type {
  AccountPreferenceMirror,
  BootPreferenceSnapshot,
  ConsolePreferenceStorageV2,
  CornerRadiusPreset,
  DefaultPageSizePreset,
  FontScalePreset,
  InterfaceDensity,
  LoadingFeedbackStyle,
  MotionScalePreset,
  PageTransitionStyle,
  SkeletonAnimationStyle,
  SupportedLocale,
  UserVisualSettings,
  VisualSettingKey,
  WorkbenchDevicePreferences,
} from './types.ts'

import {
  canRunThemeCircleViewTransition,
  cancelActiveThemeViewTransition,
  coalesceSameThemeDomUpdate,
  getScheduledThemeMode,
  installThemeTransitionOriginTracker,
  runThemeCircleViewTransition,
} from '../motion/theme-view-transition.ts'
import {
  LEGACY_GUEST_THEME_STORAGE_KEY,
  LEGACY_LOCALE_STORAGE_KEY,
  LEGACY_PREFERENCE_COOKIE_KEY,
  PREFERENCE_COOKIE_KEY,
  PREFERENCE_STORAGE_KEY,
  THEME_STORAGE_KEY,
  getThemeHydrationInlineScript,
  injectBootScriptIntoHead,
} from './boot-script.ts'

export {
  PREFERENCE_COOKIE_KEY,
  PREFERENCE_STORAGE_KEY,
  THEME_STORAGE_KEY,
  getThemeHydrationInlineScript,
  injectBootScriptIntoHead,
}

const MAX_CACHED_ACCOUNTS = 5
const MAX_TABLE_PAGE_SIZES = 32
const SUPPORTED_LOCALE_SET = new Set<string>(['en', 'zh-Hans', 'zh-Hant', 'ja', 'ko'])
const TOKEN_KEY_RE = /^--(?:md-sys-color|dk-color-primary)-[a-z-]+$/

export const PRESET_THEME_SEEDS = [
  { id: 'sakura', label: 'Sakura Pink', hex: '#f06e8e', glow: '#ffd9e4', aura: '#ffeef3' },
  { id: 'sky', label: 'Sky Blue', hex: '#3b82f6', glow: '#d6e8ff', aura: '#eef5ff' },
  { id: 'violet', label: 'Lilac Violet', hex: '#8b5cf6', glow: '#e7ddff', aura: '#f5f0ff' },
  { id: 'emerald', label: 'Matcha Emerald', hex: '#10b981', glow: '#ccf7e7', aura: '#ecfdf5' },
  { id: 'amber', label: 'Warm Amber', hex: '#d97706', glow: '#fde8b8', aura: '#fff8e7' },
  { id: 'mint', label: 'Mint Teal', hex: '#14b8a6', glow: '#cbf5ef', aura: '#eefdfa' },
  { id: 'coral', label: 'Coral Rose', hex: '#f43f5e', glow: '#ffd6de', aura: '#fff0f3' },
  { id: 'iris', label: 'Starry Indigo', hex: '#6366f1', glow: '#dce0ff', aura: '#eef2ff' },
] as const

const VALID_VISUAL_KEYS = new Set<string>([
  'locale',
  'timezone',
  'unitSystem',
  'reducedMotion',
  'themeType',
  'themeColor',
  'themeColorCustom',
  'coloredSidebar',
  'dataSaverMode',
  'sharpAppearanceMode',
  'flatAppearanceMode',
])

type RgbTuple = readonly [number, number, number]
type OklabTuple = readonly [number, number, number]

const LIGHT_ACHROMATIC_SURFACES: Readonly<Record<string, string>> = {
  '--md-sys-color-background': '#f6f6f6',
  '--md-sys-color-on-background': '#1a1a1a',
  '--md-sys-color-surface': '#f6f6f6',
  '--md-sys-color-on-surface': '#1a1a1a',
  '--md-sys-color-surface-variant': '#ededed',
  '--md-sys-color-on-surface-variant': '#595959',
  '--md-sys-color-surface-container-lowest': '#ffffff',
  '--md-sys-color-surface-container-low': '#f6f6f6',
  '--md-sys-color-surface-container': '#f0f0f0',
  '--md-sys-color-surface-container-high': '#e8e8e8',
  '--md-sys-color-surface-container-highest': '#e0e0e0',
  '--md-sys-color-secondary': '#595959',
  '--md-sys-color-on-secondary': '#ffffff',
  '--md-sys-color-secondary-container': '#f0f0f0',
  '--md-sys-color-on-secondary-container': '#262626',
  '--md-sys-color-outline': '#9e9e9e',
  '--md-sys-color-outline-variant': '#e3e3e3',
  '--md-sys-color-inverse-surface': '#212121',
  '--md-sys-color-inverse-on-surface': '#fafafa',
  '--md-sys-color-error': '#dc2626',
  '--md-sys-color-on-error': '#ffffff',
  '--md-sys-color-error-container': '#fef2f2',
  '--md-sys-color-on-error-container': '#b91c1c',
  '--md-sys-color-shadow': '#000000',
  '--md-sys-color-scrim': '#000000',
}

const DARK_ACHROMATIC_SURFACES: Readonly<Record<string, string>> = {
  '--md-sys-color-background': '#151515',
  '--md-sys-color-on-background': '#f5f5f5',
  '--md-sys-color-surface': '#151515',
  '--md-sys-color-on-surface': '#f5f5f5',
  '--md-sys-color-surface-variant': '#262626',
  '--md-sys-color-on-surface-variant': '#a3a3a3',
  '--md-sys-color-surface-container-lowest': '#101010',
  '--md-sys-color-surface-container-low': '#151515',
  '--md-sys-color-surface-container': '#1c1c1c',
  '--md-sys-color-surface-container-high': '#222222',
  '--md-sys-color-surface-container-highest': '#2b2b2b',
  '--md-sys-color-secondary': '#a3a3a3',
  '--md-sys-color-on-secondary': '#1a1a1a',
  '--md-sys-color-secondary-container': '#2a2a2a',
  '--md-sys-color-on-secondary-container': '#e5e5e5',
  '--md-sys-color-outline': '#737373',
  '--md-sys-color-outline-variant': '#363636',
  '--md-sys-color-inverse-surface': '#f5f5f5',
  '--md-sys-color-inverse-on-surface': '#1a1a1a',
  '--md-sys-color-error': '#f87171',
  '--md-sys-color-on-error': '#450a0a',
  '--md-sys-color-error-container': '#3b1418',
  '--md-sys-color-on-error-container': '#fca5a5',
  '--md-sys-color-shadow': '#000000',
  '--md-sys-color-scrim': '#000000',
}

function hexToSrgb(hex: string): RgbTuple {
  const clean = hex.slice(1)
  return [
    Number.parseInt(clean.slice(0, 2), 16) / 255,
    Number.parseInt(clean.slice(2, 4), 16) / 255,
    Number.parseInt(clean.slice(4, 6), 16) / 255,
  ]
}

function toHexByte(c: number): string {
  return Math.max(0, Math.min(255, Math.round(c * 255))).toString(16).padStart(2, '0')
}

function srgbToHex([r, g, b]: RgbTuple): string {
  return `#${toHexByte(r)}${toHexByte(g)}${toHexByte(b)}`
}

function srgbToLinear(c: number): number {
  return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4
}

function linearToSrgb(c: number): number {
  const clamped = Math.max(0, Math.min(1, c))
  return clamped <= 0.0031308 ? 12.92 * clamped : 1.055 * clamped ** (1 / 2.4) - 0.055
}

function relativeLuminance([r, g, b]: RgbTuple): number {
  return 0.2126 * srgbToLinear(r) + 0.7152 * srgbToLinear(g) + 0.0722 * srgbToLinear(b)
}

function srgbToOklab([r, g, b]: RgbTuple): OklabTuple {
  const lr = srgbToLinear(r)
  const lg = srgbToLinear(g)
  const lb = srgbToLinear(b)
  const l = Math.cbrt(0.4122214708 * lr + 0.5363325363 * lg + 0.0514459929 * lb)
  const m = Math.cbrt(0.2119034982 * lr + 0.6806995451 * lg + 0.1073969566 * lb)
  const s = Math.cbrt(0.0883024619 * lr + 0.2817188376 * lg + 0.6299787005 * lb)
  return [
    0.2104542553 * l + 0.7936177850 * m - 0.0040720468 * s,
    1.9779984951 * l - 2.4285922050 * m + 0.4505937099 * s,
    0.0259040371 * l + 0.7827717662 * m - 0.8086757660 * s,
  ]
}

function oklabToSrgb([L, a, b]: OklabTuple): RgbTuple {
  const l = (L + 0.3963377774 * a + 0.2158037573 * b) ** 3
  const m = (L - 0.1055613458 * a - 0.0638541728 * b) ** 3
  const s = (L - 0.0894841775 * a - 1.2914855480 * b) ** 3
  return [
    linearToSrgb(4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s),
    linearToSrgb(-1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s),
    linearToSrgb(-0.0041960863 * l - 0.7034186147 * m + 1.7076147010 * s),
  ]
}

function mixOklab(hexA: string, hexB: string, weightB: number): string {
  const a = srgbToOklab(hexToSrgb(hexA))
  const b = srgbToOklab(hexToSrgb(hexB))
  const wA = 1 - weightB
  return srgbToHex(oklabToSrgb([a[0] * wA + b[0] * weightB, a[1] * wA + b[1] * weightB, a[2] * wA + b[2] * weightB]))
}

function clampOklabLightness(hex: string, minL: number, maxL: number): string {
  const [L, a, b] = srgbToOklab(hexToSrgb(hex))
  if (L >= minL && L <= maxL) return hex
  return srgbToHex(oklabToSrgb([Math.max(minL, Math.min(maxL, L)), a, b]))
}

function shiftOklabLightness(hex: string, deltaL: number, minL: number, maxL: number): string {
  const [L, a, b] = srgbToOklab(hexToSrgb(hex))
  const nextL = Math.max(minL, Math.min(maxL, L + deltaL))
  return srgbToHex(oklabToSrgb([nextL, a, b]))
}

export function normalizeHexColor(raw?: string | null, fallback = '#f06e8e'): string {
  if (!raw) return fallback.toLowerCase()
  const trimmed = raw.trim()
  if (/^#[0-9a-f]{6}$/i.test(trimmed)) return trimmed.toLowerCase()
  const preset = PRESET_THEME_SEEDS.find(p => p.id === trimmed.toLowerCase())
  return preset ? preset.hex : fallback.toLowerCase()
}

export function generateMd3Tokens(seedHex: string, isDark: boolean): Record<string, string> {
  return schemeTokens(normalizeHexColor(seedHex), isDark)
}

function schemeTokens(normalizedSeed: string, isDark: boolean): Record<string, string> {
  const lightPrimary = clampOklabLightness(normalizedSeed, 0.34, 0.75)
  if (!isDark) {
    const onPrimary = relativeLuminance(hexToSrgb(lightPrimary)) > 0.46 ? '#18181b' : '#ffffff'
    const primaryContainer = mixOklab(lightPrimary, '#ffffff', 0.89)
    const primaryStrong = shiftOklabLightness(lightPrimary, -0.08, 0.36, 0.61)
    const primaryHover = mixOklab(lightPrimary, '#ffffff', 0.14)
    const primaryPressed = mixOklab(lightPrimary, '#000000', 0.10)
    const inversePrimary = mixOklab(lightPrimary, '#ffffff', 0.30)

    return {
      ...LIGHT_ACHROMATIC_SURFACES,
      '--md-sys-color-primary': lightPrimary,
      '--md-sys-color-on-primary': onPrimary,
      '--md-sys-color-primary-container': primaryContainer,
      '--md-sys-color-on-primary-container': primaryStrong,
      '--md-sys-color-inverse-primary': inversePrimary,
      '--md-sys-color-tertiary': lightPrimary,
      '--md-sys-color-on-tertiary': onPrimary,
      '--md-sys-color-tertiary-container': primaryContainer,
      '--md-sys-color-on-tertiary-container': primaryStrong,
      '--dk-color-primary-hover': primaryHover,
      '--dk-color-primary-pressed': primaryPressed,
      '--dk-color-primary-strong': primaryStrong,
      '--dk-color-primary-soft': primaryContainer,
    }
  }

  const darkPrimary = clampOklabLightness(normalizedSeed, 0.68, 0.82)
  const onPrimary = relativeLuminance(hexToSrgb(darkPrimary)) > 0.44 ? '#161616' : '#ffffff'
  const primaryContainer = mixOklab(darkPrimary, '#161616', 0.80)
  const primaryStrong = clampOklabLightness(mixOklab(darkPrimary, '#ffffff', 0.26), 0.74, 0.90)
  const primaryHover = mixOklab(darkPrimary, '#ffffff', 0.12)
  const primaryPressed = mixOklab(darkPrimary, '#000000', 0.12)

  return {
    ...DARK_ACHROMATIC_SURFACES,
    '--md-sys-color-primary': darkPrimary,
    '--md-sys-color-on-primary': onPrimary,
    '--md-sys-color-primary-container': primaryContainer,
    '--md-sys-color-on-primary-container': primaryStrong,
    '--md-sys-color-inverse-primary': lightPrimary,
    '--md-sys-color-tertiary': darkPrimary,
    '--md-sys-color-on-tertiary': onPrimary,
    '--md-sys-color-tertiary-container': primaryContainer,
    '--md-sys-color-on-tertiary-container': primaryStrong,
    '--dk-color-primary-hover': primaryHover,
    '--dk-color-primary-pressed': primaryPressed,
    '--dk-color-primary-strong': primaryStrong,
    '--dk-color-primary-soft': primaryContainer,
  }
}

export function resolveEffectiveDarkMode(themeType: 'system' | 'light' | 'dark'): boolean {
  if (themeType === 'dark') return true
  if (themeType === 'light') return false
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    return window.matchMedia('(prefers-color-scheme: dark)').matches
  }
  return false
}

export function resolveSystemReducedMotion(): boolean {
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    try {
      return window.matchMedia('(prefers-reduced-motion: reduce)').matches
    } catch {
      return false
    }
  }
  return false
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value)
}

function normalizeStoredLocale(raw: unknown): SupportedLocale | undefined {
  if (typeof raw !== 'string') return undefined
  const trimmed = raw.trim()
  if (SUPPORTED_LOCALE_SET.has(trimmed)) return trimmed as SupportedLocale
  const lower = trimmed.toLowerCase().replaceAll('_', '-')
  if (lower.startsWith('zh-hant') || lower.startsWith('zh-tw') || lower.startsWith('zh-hk') || lower.startsWith('zh-mo')) {
    return 'zh-Hant'
  }
  if (lower.startsWith('zh')) return 'zh-Hans'
  if (lower.startsWith('ja')) return 'ja'
  if (lower.startsWith('ko')) return 'ko'
  if (lower.startsWith('en')) return 'en'
  return undefined
}

function sanitizeVisualPartial(raw: unknown): Partial<UserVisualSettings> {
  if (!isRecord(raw)) return {}
  const out: Record<string, unknown> = {}
  const { themeType, themeColor, themeColorCustom, seed, locale, unitSystem, timezone } = raw
  if (themeType === 'system' || themeType === 'light' || themeType === 'dark') out.themeType = themeType
  if (typeof themeColor === 'string' && themeColor.trim()) {
    out.themeColor = normalizeHexColor(themeColor)
  } else if (typeof seed === 'string' && seed.trim()) {
    out.themeColor = normalizeHexColor(seed)
  }
  if (typeof themeColorCustom === 'string') {
    const trimmed = themeColorCustom.trim()
    if (trimmed === '' || /^#[0-9a-f]{6}$/i.test(trimmed)) out.themeColorCustom = trimmed
  }
  const normalizedLocale = normalizeStoredLocale(locale)
  if (normalizedLocale) out.locale = normalizedLocale
  if (typeof timezone === 'string' && timezone.trim()) out.timezone = timezone.trim()
  if (unitSystem === 'metric' || unitSystem === 'imperial') out.unitSystem = unitSystem
  for (const key of ['sharpAppearanceMode', 'flatAppearanceMode', 'coloredSidebar', 'reducedMotion', 'dataSaverMode'] as const) {
    if (typeof raw[key] === 'boolean') out[key] = raw[key]
  }
  return out as Partial<UserVisualSettings>
}

function sanitizeExplicitFields(raw: unknown): VisualSettingKey[] {
  if (!Array.isArray(raw)) return []
  const seen = new Set<VisualSettingKey>()
  for (const item of raw) {
    if (typeof item === 'string' && VALID_VISUAL_KEYS.has(item)) {
      seen.add(item as VisualSettingKey)
    }
  }
  return [...seen]
}

function normalizeLoadingStyle(raw: unknown): LoadingFeedbackStyle {
  return raw === 'skeleton' || raw === 'minimal' || raw === 'veil' ? raw : 'veil'
}

function normalizeSkeletonAnimation(raw: unknown): SkeletonAnimationStyle {
  return raw === 'pulse' || raw === 'static' || raw === 'shimmer' ? raw : 'shimmer'
}

function normalizeDensity(raw: unknown): InterfaceDensity {
  return raw === 'comfortable' || raw === 'spacious' || raw === 'compact' ? raw : 'compact'
}

function normalizeRadiusPreset(raw: unknown): CornerRadiusPreset {
  return raw === 'sharp' || raw === 'subtle' || raw === 'soft' || raw === 'default' ? raw : 'default'
}

function normalizeFontScale(raw: unknown): FontScalePreset {
  const n = typeof raw === 'number' ? raw : Number(raw)
  return n === 0.92 || n === 1 || n === 1.08 || n === 1.15 ? n : 1
}

function normalizeMotionScale(raw: unknown): MotionScalePreset {
  const n = typeof raw === 'number' ? raw : Number(raw)
  return n === 0.75 || n === 1 || n === 1.3 ? n : 1
}

function normalizePageTransitionStyle(raw: unknown): PageTransitionStyle {
  return raw === 'fade' || raw === 'scale' || raw === 'none' || raw === 'slide' ? raw : 'slide'
}

function normalizeDefaultPageSize(raw: unknown): DefaultPageSizePreset {
  const n = typeof raw === 'number' ? raw : Number(raw)
  return n === 10 || n === 20 || n === 50 || n === 100 ? n : 20
}

function defaultWorkbench(): WorkbenchDevicePreferences {
  return {
    sidebarCollapsed: false,
    tablePageSizes: {},
    loadingStyle: 'veil',
    skeletonAnimation: 'shimmer',
    density: 'compact',
    radiusPreset: 'default',
    fontScale: 1,
    motionScale: 1,
    pageTransitionStyle: 'slide',
    rippleEnabled: true,
    defaultPageSize: 20,
  }
}

function sanitizeWorkbench(raw: unknown): WorkbenchDevicePreferences {
  if (!isRecord(raw)) return defaultWorkbench()
  const tablePageSizes: Record<string, number> = {}
  if (isRecord(raw.tablePageSizes)) {
    const entries = Object.entries(raw.tablePageSizes)
      .filter(([routePath, size]) => routePath.startsWith('/') && typeof size === 'number' && Number.isInteger(size) && size >= 5 && size <= 200)
      .slice(-MAX_TABLE_PAGE_SIZES)
    for (const [routePath, size] of entries) {
      tablePageSizes[routePath] = size as number
    }
  }
  return {
    sidebarCollapsed: raw.sidebarCollapsed === true,
    tablePageSizes,
    loadingStyle: normalizeLoadingStyle(raw.loadingStyle),
    skeletonAnimation: normalizeSkeletonAnimation(raw.skeletonAnimation),
    density: normalizeDensity(raw.density),
    radiusPreset: normalizeRadiusPreset(raw.radiusPreset),
    fontScale: normalizeFontScale(raw.fontScale),
    motionScale: normalizeMotionScale(raw.motionScale),
    pageTransitionStyle: normalizePageTransitionStyle(raw.pageTransitionStyle),
    rippleEnabled: raw.rippleEnabled !== false,
    defaultPageSize: normalizeDefaultPageSize(raw.defaultPageSize),
  }
}

function sanitizeTokenMap(raw: unknown): Record<string, string> | undefined {
  if (!isRecord(raw)) return undefined
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(raw)) {
    if (TOKEN_KEY_RE.test(k) && typeof v === 'string' && /^#[0-9a-f]{6}$/i.test(v)) {
      out[k] = v.toLowerCase()
    }
  }
  return Object.keys(out).length ? out : undefined
}

function sanitizeBootSnapshot(raw: unknown): Partial<BootPreferenceSnapshot> {
  if (!isRecord(raw)) return {}
  const base = sanitizeVisualPartial(raw)
  const ownerAccountId = typeof raw.ownerAccountId === 'string' && raw.ownerAccountId.trim()
    ? raw.ownerAccountId.trim()
    : raw.ownerAccountId === null
      ? null
      : undefined
  const light = sanitizeTokenMap(raw.light)
  const dark = sanitizeTokenMap(raw.dark)
  return {
    ...base,
    ...(ownerAccountId !== undefined ? { ownerAccountId } : {}),
    ...(typeof raw.sidebarCollapsed === 'boolean' ? { sidebarCollapsed: raw.sidebarCollapsed } : {}),
    ...(raw.loadingStyle !== undefined ? { loadingStyle: normalizeLoadingStyle(raw.loadingStyle) } : {}),
    ...(raw.skeletonAnimation !== undefined ? { skeletonAnimation: normalizeSkeletonAnimation(raw.skeletonAnimation) } : {}),
    ...(raw.density !== undefined ? { density: normalizeDensity(raw.density) } : {}),
    ...(raw.radiusPreset !== undefined ? { radiusPreset: normalizeRadiusPreset(raw.radiusPreset) } : {}),
    ...(raw.fontScale !== undefined ? { fontScale: normalizeFontScale(raw.fontScale) } : {}),
    ...(raw.motionScale !== undefined ? { motionScale: normalizeMotionScale(raw.motionScale) } : {}),
    ...(raw.pageTransitionStyle !== undefined ? { pageTransitionStyle: normalizePageTransitionStyle(raw.pageTransitionStyle) } : {}),
    ...(typeof raw.rippleEnabled === 'boolean' ? { rippleEnabled: raw.rippleEnabled } : {}),
    ...(raw.defaultPageSize !== undefined ? { defaultPageSize: normalizeDefaultPageSize(raw.defaultPageSize) } : {}),
    ...(typeof raw.seed === 'string' && /^#[0-9a-f]{6}$/i.test(raw.seed) ? { seed: raw.seed.toLowerCase() } : {}),
    ...(raw.paletteVersion === 3 && light && dark ? { paletteVersion: 3 as const, light, dark } : {}),
  }
}

type StoredPendingSyncSlot = NonNullable<ConsolePreferenceStorageV2['pendingSync']>

function sanitizePendingSync(raw: unknown): StoredPendingSyncSlot | null {
  if (!isRecord(raw) || typeof raw.accountId !== 'string' || !raw.accountId.trim()) return null
  const patch = sanitizeVisualPartial(raw.patch)
  if (!Object.keys(patch).length) return null
  return {
    accountId: raw.accountId.trim(),
    patch,
    updatedAt: typeof raw.updatedAt === 'number' ? raw.updatedAt : Date.now(),
  }
}

function emptyStorage(): ConsolePreferenceStorageV2 {
  return {
    schemaVersion: 2,
    active: {},
    guest: { values: {}, explicitFields: [], updatedAt: 0 },
    accounts: {},
    workbench: defaultWorkbench(),
    pendingSync: null,
  }
}

function readRawJson(key: string): Record<string, unknown> | null {
  if (typeof localStorage === 'undefined') return null
  try {
    const text = localStorage.getItem(key)
    if (!text) return null
    const parsed: unknown = JSON.parse(text)
    return isRecord(parsed) ? parsed : null
  } catch {
    return null
  }
}

function readLegacyLocale(): SupportedLocale | undefined {
  if (typeof localStorage === 'undefined') return undefined
  try {
    return normalizeStoredLocale(localStorage.getItem(LEGACY_LOCALE_STORAGE_KEY))
  } catch {
    return undefined
  }
}

function migrateLegacyStorage(): ConsolePreferenceStorageV2 {
  const legacyActive = readRawJson(THEME_STORAGE_KEY)
  const legacyGuest = readRawJson(LEGACY_GUEST_THEME_STORAGE_KEY)
  const legacyLocale = readLegacyLocale()

  if (!legacyActive && !legacyGuest && !legacyLocale) return emptyStorage()

  const accounts: Record<string, AccountPreferenceMirror> = {}
  let guestValues: Partial<UserVisualSettings>
  let activeSnapshot: Partial<BootPreferenceSnapshot>
  const now = Date.now()

  const activeAccountId = typeof legacyActive?.accountId === 'string' && legacyActive.accountId.trim()
    ? legacyActive.accountId.trim()
    : null

  if (activeAccountId && legacyActive) {
    const accValues = sanitizeVisualPartial(legacyActive)
    accounts[activeAccountId] = { values: accValues, updatedAt: now }
    activeSnapshot = { ...sanitizeBootSnapshot(legacyActive), ownerAccountId: activeAccountId }
    guestValues = sanitizeVisualPartial(legacyGuest)
    if (legacyLocale && !guestValues.locale) {
      guestValues = { ...guestValues, locale: legacyLocale }
    }
  } else {
    guestValues = sanitizeVisualPartial(legacyActive ?? legacyGuest)
    if (legacyLocale && !guestValues.locale) {
      guestValues = { ...guestValues, locale: legacyLocale }
    }
    activeSnapshot = {
      ...sanitizeBootSnapshot(legacyActive ?? legacyGuest),
      ...guestValues,
      ownerAccountId: null,
    }
  }

  return {
    schemaVersion: 2,
    active: activeSnapshot,
    guest: {
      values: guestValues,
      explicitFields: Object.keys(guestValues) as VisualSettingKey[],
      updatedAt: Object.keys(guestValues).length ? now : 0,
    },
    accounts,
    workbench: defaultWorkbench(),
  }
}

function pruneAccountsLru(
  accounts: Readonly<Record<string, AccountPreferenceMirror>>,
): Record<string, AccountPreferenceMirror> {
  const entries = Object.entries(accounts)
    .filter(([id, entry]) => Boolean(id.trim()) && isRecord(entry))
    .toSorted(([, a], [, b]) => (b.updatedAt || 0) - (a.updatedAt || 0))
    .slice(0, MAX_CACHED_ACCOUNTS)
  const out: Record<string, AccountPreferenceMirror> = {}
  for (const [id, entry] of entries) {
    out[id] = {
      values: sanitizeVisualPartial(entry.values),
      updatedAt: typeof entry.updatedAt === 'number' ? entry.updatedAt : 0,
    }
  }
  return out
}

function writePreferenceCookie(snapshot: Partial<BootPreferenceSnapshot>): void {
  if (typeof document === 'undefined') return
  try {
    const payload = JSON.stringify({
      l: snapshot.locale ?? 'zh-Hans',
      t: snapshot.themeType ?? 'system',
      tz: snapshot.timezone ?? 'UTC',
    })
    const secure = typeof location !== 'undefined' && location.protocol === 'https:' ? '; Secure' : ''
    document.cookie = `${PREFERENCE_COOKIE_KEY}=${encodeURIComponent(payload)}; Path=/; Max-Age=31536000; SameSite=Lax${secure}`
    if (document.cookie.includes(`${LEGACY_PREFERENCE_COOKIE_KEY}=`)) {
      document.cookie = `${LEGACY_PREFERENCE_COOKIE_KEY}=; Path=/; Max-Age=0; SameSite=Lax`
    }
  } catch {
    // Ignore restricted cookie contexts
  }
}

export function readPreferenceStorage(): ConsolePreferenceStorageV2 {
  const v2 = readRawJson(PREFERENCE_STORAGE_KEY)
  if (!v2 || v2.schemaVersion !== 2) {
    return migrateLegacyStorage()
  }
  const guestRaw = isRecord(v2.guest) ? v2.guest : {}
  const guestValues = sanitizeVisualPartial(guestRaw.values)
  const explicitFields = sanitizeExplicitFields(guestRaw.explicitFields)
  const rawAccounts = isRecord(v2.accounts) ? (v2.accounts as Record<string, AccountPreferenceMirror>) : {}

  return {
    schemaVersion: 2,
    active: sanitizeBootSnapshot(v2.active),
    guest: {
      values: guestValues,
      explicitFields: explicitFields.length ? explicitFields : (Object.keys(guestValues) as VisualSettingKey[]),
      updatedAt: typeof guestRaw.updatedAt === 'number' ? guestRaw.updatedAt : 0,
    },
    accounts: pruneAccountsLru(rawAccounts),
    workbench: sanitizeWorkbench(v2.workbench),
    pendingSync: sanitizePendingSync(v2.pendingSync),
  }
}

export function writePreferenceStorage(storage: ConsolePreferenceStorageV2): void {
  const bounded: ConsolePreferenceStorageV2 = {
    schemaVersion: 2,
    active: sanitizeBootSnapshot(storage.active),
    guest: {
      values: sanitizeVisualPartial(storage.guest.values),
      explicitFields: sanitizeExplicitFields(storage.guest.explicitFields),
      updatedAt: storage.guest.updatedAt || 0,
    },
    accounts: pruneAccountsLru(storage.accounts),
    workbench: sanitizeWorkbench(storage.workbench),
    pendingSync: sanitizePendingSync(storage.pendingSync),
  }

  if (typeof localStorage !== 'undefined') {
    try {
      localStorage.setItem(PREFERENCE_STORAGE_KEY, JSON.stringify(bounded))
      localStorage.removeItem?.(THEME_STORAGE_KEY)
      localStorage.removeItem?.(LEGACY_GUEST_THEME_STORAGE_KEY)
      localStorage.removeItem?.(LEGACY_LOCALE_STORAGE_KEY)
    } catch {
      // Ignore restricted storage contexts
    }
  }
  writePreferenceCookie(bounded.active)
}

type WorkbenchListener = (prefs: WorkbenchDevicePreferences) => void
const workbenchListeners = new Set<WorkbenchListener>()

export function subscribeWorkbenchPreferences(listener: WorkbenchListener): () => void {
  workbenchListeners.add(listener)
  return () => workbenchListeners.delete(listener)
}

function notifyWorkbenchListeners(prefs: WorkbenchDevicePreferences): void {
  for (const listener of workbenchListeners) {
    try {
      listener(prefs)
    } catch {
      // Ignore subscriber errors
    }
  }
}

export function applyWorkbenchPreferencesToDocument(wb: WorkbenchDevicePreferences): void {
  if (typeof document === 'undefined') return
  const root = document.documentElement
  root.dataset.sidebarCollapsed = wb.sidebarCollapsed ? 'true' : 'false'
  root.dataset.loadingStyle = wb.loadingStyle
  root.dataset.skeletonAnim = wb.skeletonAnimation
  root.dataset.density = wb.density
  root.dataset.radius = root.dataset.sharp === 'true' ? 'sharp' : wb.radiusPreset
  root.dataset.pageTransition = wb.pageTransitionStyle
  root.dataset.ripple = wb.rippleEnabled ? 'true' : 'false'
  root.style.setProperty('--dk-font-scale', String(wb.fontScale))
  root.style.setProperty('--dk-motion-scale', String(wb.motionScale))
}

export function readWorkbenchPreferences(): WorkbenchDevicePreferences {
  return readPreferenceStorage().workbench
}

export function updateWorkbenchPreferences(patch: {
  sidebarCollapsed?: boolean
  tablePageSizes?: Readonly<Record<string, number>>
  clearTablePageSizes?: boolean
  loadingStyle?: LoadingFeedbackStyle
  skeletonAnimation?: SkeletonAnimationStyle
  density?: InterfaceDensity
  radiusPreset?: CornerRadiusPreset
  fontScale?: FontScalePreset
  motionScale?: MotionScalePreset
  pageTransitionStyle?: PageTransitionStyle
  rippleEnabled?: boolean
  defaultPageSize?: DefaultPageSizePreset
}): WorkbenchDevicePreferences {
  const storage = readPreferenceStorage()
  const nextTableSizes = patch.clearTablePageSizes
    ? {}
    : patch.tablePageSizes
      ? { ...storage.workbench.tablePageSizes, ...patch.tablePageSizes }
      : { ...storage.workbench.tablePageSizes }
  const nextWorkbench = sanitizeWorkbench({
    sidebarCollapsed: patch.sidebarCollapsed ?? storage.workbench.sidebarCollapsed,
    tablePageSizes: nextTableSizes,
    loadingStyle: patch.loadingStyle ?? storage.workbench.loadingStyle,
    skeletonAnimation: patch.skeletonAnimation ?? storage.workbench.skeletonAnimation,
    density: patch.density ?? storage.workbench.density,
    radiusPreset: patch.radiusPreset ?? storage.workbench.radiusPreset,
    fontScale: patch.fontScale ?? storage.workbench.fontScale,
    motionScale: patch.motionScale ?? storage.workbench.motionScale,
    pageTransitionStyle: patch.pageTransitionStyle ?? storage.workbench.pageTransitionStyle,
    rippleEnabled: patch.rippleEnabled ?? storage.workbench.rippleEnabled,
    defaultPageSize: patch.defaultPageSize ?? storage.workbench.defaultPageSize,
  })
  const nextStorage: ConsolePreferenceStorageV2 = {
    ...storage,
    active: {
      ...storage.active,
      sidebarCollapsed: nextWorkbench.sidebarCollapsed,
      loadingStyle: nextWorkbench.loadingStyle,
      skeletonAnimation: nextWorkbench.skeletonAnimation,
      density: nextWorkbench.density,
      radiusPreset: nextWorkbench.radiusPreset,
      fontScale: nextWorkbench.fontScale,
      motionScale: nextWorkbench.motionScale,
      pageTransitionStyle: nextWorkbench.pageTransitionStyle,
      rippleEnabled: nextWorkbench.rippleEnabled,
      defaultPageSize: nextWorkbench.defaultPageSize,
    },
    workbench: nextWorkbench,
  }
  writePreferenceStorage(nextStorage)
  applyWorkbenchPreferencesToDocument(nextWorkbench)
  notifyWorkbenchListeners(nextWorkbench)
  return nextWorkbench
}

export function resetWorkbenchPreferences(): WorkbenchDevicePreferences {
  const storage = readPreferenceStorage()
  const nextWorkbench: WorkbenchDevicePreferences = {
    ...defaultWorkbench(),
    sidebarCollapsed: storage.workbench.sidebarCollapsed,
    tablePageSizes: {},
  }
  writePreferenceStorage({
    ...storage,
    active: {
      ...storage.active,
      loadingStyle: nextWorkbench.loadingStyle,
      skeletonAnimation: nextWorkbench.skeletonAnimation,
      density: nextWorkbench.density,
      radiusPreset: nextWorkbench.radiusPreset,
      fontScale: nextWorkbench.fontScale,
      motionScale: nextWorkbench.motionScale,
      pageTransitionStyle: nextWorkbench.pageTransitionStyle,
      rippleEnabled: nextWorkbench.rippleEnabled,
      defaultPageSize: nextWorkbench.defaultPageSize,
    },
    workbench: nextWorkbench,
  })
  applyWorkbenchPreferencesToDocument(nextWorkbench)
  notifyWorkbenchListeners(nextWorkbench)
  return nextWorkbench
}

export function readPendingPreferenceSync(accountId: string): Partial<UserVisualSettings> | null {
  const pending = readPreferenceStorage().pendingSync
  if (!pending || pending.accountId !== accountId) return null
  return Object.keys(pending.patch).length ? pending.patch : null
}

export function writePendingPreferenceSync(
  accountId: string,
  patch: Partial<UserVisualSettings> | null,
): void {
  const storage = readPreferenceStorage()
  const sanitized = patch ? sanitizeVisualPartial(patch) : null
  const nextPending: StoredPendingSyncSlot | null = sanitized && Object.keys(sanitized).length
    ? { accountId, patch: sanitized, updatedAt: Date.now() }
    : null
  const nextActive = nextPending && storage.active.ownerAccountId === accountId
    ? { ...storage.active, ...nextPending.patch }
    : storage.active
  writePreferenceStorage({
    ...storage,
    active: nextActive,
    pendingSync: nextPending,
  })
}

export function readVisualSettingsMirror(accountId?: string | null): Partial<UserVisualSettings> {
  const storage = readPreferenceStorage()
  if (accountId === undefined) {
    const active = sanitizeVisualPartial(storage.active)
    return Object.keys(active).length ? active : storage.guest.values
  }
  if (accountId === null) {
    return storage.guest.values
  }
  const cached = storage.accounts[accountId]?.values
  if (cached && Object.keys(cached).length) return cached
  if (storage.active.ownerAccountId === accountId) {
    return sanitizeVisualPartial(storage.active)
  }
  return {}
}

export interface ApplyVisualSettingsOptions {
  accountId?: string | null
  persist?: boolean
  systemReducedMotion?: boolean
  explicitGuestFields?: readonly VisualSettingKey[]
  updateGuest?: boolean
  guestValues?: Partial<UserVisualSettings>
  animateTheme?: boolean
}

let themeTransitionTimer: ReturnType<typeof setTimeout> | undefined

export function applyVisualSettingsToDocument(
  settings: Partial<UserVisualSettings>,
  {
    accountId = null,
    persist = true,
    systemReducedMotion,
    explicitGuestFields,
    updateGuest = false,
    guestValues,
    animateTheme = true,
  }: ApplyVisualSettingsOptions = {},
): void {
  const themeType = settings.themeType ?? 'system'
  const isDark = resolveEffectiveDarkMode(themeType)
  const effectiveReducedMotion = Boolean(settings.reducedMotion) || (systemReducedMotion ?? resolveSystemReducedMotion())
  const seed = normalizeHexColor(settings.themeColorCustom || settings.themeColor, '#f06e8e')
  const tokens = schemeTokens(seed, isDark)
  const nextTheme = isDark ? 'dark' : 'light'
  const nextColoredSidebar = settings.coloredSidebar ? 'true' : 'false'

  if (typeof document !== 'undefined') {
    installThemeTransitionOriginTracker(document)
    const root = document.documentElement
    const domTheme = root.dataset.theme === 'dark' || root.dataset.theme === 'light' ? root.dataset.theme : undefined
    const prevTheme = getScheduledThemeMode(document) ?? domTheme
    const prevPrimary = root.style.getPropertyValue('--md-sys-color-primary').trim().toLowerCase()
    const prevColoredSidebar = root.dataset.coloredSidebar
    const themeFlipped = Boolean(prevTheme) && prevTheme !== nextTheme
    const seedOrSidebarChanged =
      Boolean(prevTheme)
      && !themeFlipped
      && ((prevPrimary !== '' && prevPrimary !== tokens['--md-sys-color-primary']?.toLowerCase())
        || (prevColoredSidebar !== undefined && prevColoredSidebar !== nextColoredSidebar))

    const clearThemeTransitionMarker = () => {
      if (themeTransitionTimer !== undefined) {
        clearTimeout(themeTransitionTimer)
        themeTransitionTimer = undefined
      }
      delete root.dataset.themeTransitioning
    }

    const applyDomChanges = () => {
      for (const [k, v] of Object.entries(tokens)) {
        root.style.setProperty(k, v)
      }
      root.dataset.theme = nextTheme
      root.dataset.sharp = settings.sharpAppearanceMode ? 'true' : 'false'
      if (settings.sharpAppearanceMode) {
        root.dataset.radius = 'sharp'
      } else if (root.dataset.radius === 'sharp') {
        const savedRadius = readPreferenceStorage().workbench.radiusPreset
        root.dataset.radius = savedRadius === 'sharp' ? 'default' : savedRadius
      }
      root.dataset.flat = settings.flatAppearanceMode ? 'true' : 'false'
      root.dataset.coloredSidebar = nextColoredSidebar
      root.dataset.reducedMotion = effectiveReducedMotion ? 'true' : 'false'
      root.style.colorScheme = nextTheme
    }

    if (effectiveReducedMotion || root.dataset.booting === 'true') {
      clearThemeTransitionMarker()
      cancelActiveThemeViewTransition(document, false)
      applyDomChanges()
    } else if (!animateTheme) {
      clearThemeTransitionMarker()
      if (!coalesceSameThemeDomUpdate(document, nextTheme, applyDomChanges)) {
        cancelActiveThemeViewTransition(document, false)
        applyDomChanges()
      }
    } else if (themeFlipped && canRunThemeCircleViewTransition(document)) {
      clearThemeTransitionMarker()
      runThemeCircleViewTransition({
        doc: document,
        targetTheme: nextTheme,
        applyDomChanges,
      })
    } else if (coalesceSameThemeDomUpdate(document, nextTheme, applyDomChanges)) {
      clearThemeTransitionMarker()
    } else {
      if (themeFlipped || seedOrSidebarChanged) {
        root.dataset.themeTransitioning = 'true'
        if (themeTransitionTimer !== undefined) {
          clearTimeout(themeTransitionTimer)
        }
        themeTransitionTimer = setTimeout(() => {
          themeTransitionTimer = undefined
          if (typeof document !== 'undefined') {
            delete document.documentElement.dataset.themeTransitioning
          }
        }, 220)
      }
      applyDomChanges()
    }
  }

  if (!persist) return

  const storage = readPreferenceStorage()
  const now = Date.now()
  const sanitized = sanitizeVisualPartial(settings)
  const light = isDark ? schemeTokens(seed, false) : tokens
  const dark = isDark ? tokens : schemeTokens(seed, true)

  const nextActive: Partial<BootPreferenceSnapshot> = {
    ...sanitized,
    themeType,
    ownerAccountId: accountId ?? null,
    sidebarCollapsed: storage.workbench.sidebarCollapsed,
    loadingStyle: storage.workbench.loadingStyle,
    skeletonAnimation: storage.workbench.skeletonAnimation,
    density: storage.workbench.density,
    radiusPreset: storage.workbench.radiusPreset,
    fontScale: storage.workbench.fontScale,
    motionScale: storage.workbench.motionScale,
    pageTransitionStyle: storage.workbench.pageTransitionStyle,
    rippleEnabled: storage.workbench.rippleEnabled,
    defaultPageSize: storage.workbench.defaultPageSize,
    seed,
    paletteVersion: 3,
    light,
    dark,
  }

  const nextAccounts: Record<string, AccountPreferenceMirror> = { ...storage.accounts }
  let nextGuest = storage.guest

  if (accountId) {
    nextAccounts[accountId] = { values: sanitized, updatedAt: now }
  }
  if (!accountId || updateGuest) {
    const mergedGuestValues = guestValues ? sanitizeVisualPartial(guestValues) : { ...storage.guest.values, ...sanitized }
    const mergedExplicit = explicitGuestFields
      ? [...new Set([...storage.guest.explicitFields, ...explicitGuestFields])]
      : storage.guest.explicitFields
    nextGuest = {
      values: mergedGuestValues,
      explicitFields: mergedExplicit,
      updatedAt: now,
    }
  }

  writePreferenceStorage({
    schemaVersion: 2,
    active: nextActive,
    guest: nextGuest,
    accounts: nextAccounts,
    workbench: storage.workbench,
    pendingSync: storage.pendingSync,
  })
}
