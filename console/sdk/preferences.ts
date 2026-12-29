import type {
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
} from '~/ui/tokens/types.ts'
import { z } from 'zod'

export type {
  CornerRadiusPreset,
  DefaultPageSizePreset,
  FontScalePreset,
  InterfaceDensity,
  LoadingFeedbackStyle,
  MotionScalePreset,
  PageTransitionStyle,
  SkeletonAnimationStyle,
  UserVisualSettings,
  VisualSettingKey,
  WorkbenchDevicePreferences,
}

const CURATED_TIMEZONES = [
  'UTC',
  'Asia/Shanghai',
  'Asia/Hong_Kong',
  'Asia/Taipei',
  'Asia/Tokyo',
  'Asia/Seoul',
  'Asia/Singapore',
  'Europe/London',
  'Europe/Berlin',
  'America/Los_Angeles',
  'America/New_York',
  'Australia/Sydney',
] as const

export function detectDevicePreferences(): { timezone: string; locale: SupportedLocale } {
  const tz = typeof Intl !== 'undefined'
    ? Intl.DateTimeFormat().resolvedOptions().timeZone || 'Asia/Shanghai'
    : 'Asia/Shanghai'
  const nav = typeof navigator !== 'undefined' ? navigator.language : 'zh-Hans'
  return { timezone: tz, locale: normalizeSupportedLocale(nav) }
}

export function listAvailableTimezones(extra: Array<string | null | undefined> = []): string[] {
  const set = new Set<string>(CURATED_TIMEZONES)
  for (const zone of extra) {
    if (zone && zone.trim()) set.add(zone.trim())
  }
  return Array.from(set)
}

export const VISUAL_SETTING_KEYS: readonly VisualSettingKey[] = Object.freeze([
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

export const DEFAULT_VISUAL_SETTINGS: UserVisualSettings = Object.freeze({
  locale: 'zh-Hans',
  timezone: 'Asia/Shanghai',
  unitSystem: 'metric',
  reducedMotion: false,
  themeType: 'system',
  themeColor: '#3b82f6',
  themeColorCustom: '',
  coloredSidebar: false,
  dataSaverMode: false,
  sharpAppearanceMode: false,
  flatAppearanceMode: false,
})

export function matchSupportedLocale(raw?: string | null): SupportedLocale | null {
  if (!raw) return null
  const lower = raw.trim().toLowerCase().replaceAll('_', '-')
  if (!lower) return null
  if (lower.startsWith('zh')) return 'zh-Hans'
  if (lower.startsWith('en')) return 'en'
  return null
}

export function normalizeSupportedLocale(raw?: string | null): SupportedLocale {
  return matchSupportedLocale(raw) ?? 'zh-Hans'
}

export function normalizeSupportedTimezone(raw?: string | null, fallback = 'UTC'): string {
  const trimmed = raw?.trim()
  if (!trimmed || trimmed.toLowerCase() === 'auto') return fallback
  try {
    return Intl.DateTimeFormat(undefined, { timeZone: trimmed }).resolvedOptions().timeZone || trimmed
  } catch {
    return fallback
  }
}

export function humanizeIdentifier(raw: string): string {
  const cleaned = raw
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/[._/-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
  if (!cleaned) return raw
  return cleaned
    .split(' ')
    .map((word) => {
      const upper = word.toUpperCase()
      if (['ID', 'UUID', 'URL', 'API', 'TTL', 'TLS', 'DNS', 'IP', 'SNI', 'WARP', 'CN', 'WS', 'XHTTP', 'VLESS', 'REALITY', 'CSRF', 'CSP', 'HTTP', 'HTTPS', 'TUIC', 'MTPROTO', 'MASQUE', 'DMIT', 'VPS', 'JSON', 'TOML'].includes(upper)) {
        return upper
      }
      return word.charAt(0).toUpperCase() + word.slice(1).toLowerCase()
    })
    .join(' ')
}

export const consolePublicConfigSchema = z.object({
  appName: z.string().min(1).default('nodectl Console'),
  apiBase: z.string().default('/nc/api'),
  defaultLocale: z.enum(['zh-Hans', 'en']).default('zh-Hans'),
  environment: z.enum(['development', 'staging', 'production']).default('production'),
  excludedDomains: z.array(z.string()).default([]),
})

export type ConsolePublicConfig = z.infer<typeof consolePublicConfigSchema>
