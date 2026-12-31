import {
  CONSOLE_LOCALES,
  humanizeIdentifier,
  normalizeSupportedLocale,
  normalizeSupportedTimezone,
  type ConsoleLocale,
} from '~/sdk'
import { computed, reactive, ref } from 'vue'

export { humanizeIdentifier }

export const LOCALE_LABELS: Record<ConsoleLocale, string> = {
  'zh-Hans': '简体中文',
  en: 'English',
}

const rawLocaleModules = import.meta.glob<{ default?: Record<string, unknown> }>([
  '../../*/locales/*.json',
  '../../../domains/*/locales/*.json',
])

const domainOverlayLocaleModules = import.meta.glob<{ default?: Record<string, unknown> }>([
  '../locales/domains/*.json',
])

const localeLoadersByLocale: Record<ConsoleLocale, Array<() => Promise<Record<string, unknown>>>> = {
  'zh-Hans': [],
  en: [],
}

for (const [filePath, loader] of Object.entries(rawLocaleModules).sort(([a], [b]) => a.localeCompare(b))) {
  const match = /\/locales\/([^/]+)\.json$/.exec(filePath)
  const loc = match?.[1] as ConsoleLocale | undefined
  if (loc && CONSOLE_LOCALES.includes(loc)) {
    localeLoadersByLocale[loc].push(async () => {
      const mod = await loader()
      return (mod?.default ?? mod ?? {}) as Record<string, unknown>
    })
  }
}

for (const [filePath, loader] of Object.entries(domainOverlayLocaleModules).sort(([a], [b]) =>
  a.localeCompare(b),
)) {
  const match = /\/locales\/domains\/[^/]+\.([^/.]+)\.json$/.exec(filePath)
  const loc = match?.[1] as ConsoleLocale | undefined
  if (loc && CONSOLE_LOCALES.includes(loc)) {
    localeLoadersByLocale[loc].push(async () => {
      const mod = await loader()
      return (mod?.default ?? mod ?? {}) as Record<string, unknown>
    })
  }
}

const currentLocale = ref<ConsoleLocale>('zh-Hans')
const currentTimezone = ref<string>('Asia/Shanghai')
const bundles = reactive<Record<ConsoleLocale, Record<string, string>>>({
  'zh-Hans': {},
  en: {},
})
const loadedLocales = new Set<ConsoleLocale>()

function flattenMessages(
  input: Record<string, unknown>,
  prefix = '',
  out: Record<string, string> = {},
): Record<string, string> {
  for (const [key, val] of Object.entries(input)) {
    const fullKey = prefix ? `${prefix}.${key}` : key
    if (typeof val === 'string') {
      out[fullKey] = val
    } else if (val && typeof val === 'object' && !Array.isArray(val)) {
      flattenMessages(val as Record<string, unknown>, fullKey, out)
    }
  }
  return out
}

export async function loadLocaleBundle(locale: ConsoleLocale): Promise<void> {
  if (loadedLocales.has(locale)) return
  const loaders = localeLoadersByLocale[locale] ?? []
  const merged: Record<string, string> = {}
  const results = await Promise.allSettled(loaders.map(l => l()))
  for (const res of results) {
    if (res.status === 'fulfilled' && res.value) {
      flattenMessages(res.value, '', merged)
    }
  }
  bundles[locale] = merged
  loadedLocales.add(locale)
}

export async function initConsoleI18n(locale?: string, timezone?: string): Promise<void> {
  const norm = normalizeSupportedLocale(locale) as ConsoleLocale
  const resolved: ConsoleLocale = CONSOLE_LOCALES.includes(norm) ? norm : 'zh-Hans'
  if (timezone) {
    currentTimezone.value = normalizeSupportedTimezone(timezone, currentTimezone.value)
  }
  await Promise.all([loadLocaleBundle('en'), loadLocaleBundle(resolved)])
  currentLocale.value = resolved
  if (typeof document !== 'undefined') {
    document.documentElement.lang = resolved
  }
}

export async function setConsoleLocale(locale: string): Promise<void> {
  const norm = normalizeSupportedLocale(locale) as ConsoleLocale
  const resolved: ConsoleLocale = CONSOLE_LOCALES.includes(norm) ? norm : 'zh-Hans'
  await loadLocaleBundle(resolved)
  currentLocale.value = resolved
  if (typeof document !== 'undefined') {
    document.documentElement.lang = resolved
  }
}

export function translateKey(key: string, params?: Record<string, string | number>): string {
  const template = bundles[currentLocale.value]?.[key] ?? bundles.en?.[key] ?? key
  if (!params) return template
  return template.replace(/\{([a-zA-Z0-9_]+)\}/g, (_, name: string) =>
    params[name] !== undefined ? String(params[name]) : `{${name}}`,
  )
}

export function translateErrorCode(
  code: string,
  fallback?: string,
  params?: Record<string, string | number>,
): string {
  const key = `i18n.error.${code}`
  const found = bundles[currentLocale.value]?.[key] ?? bundles.en?.[key]
  const template = found ?? fallback ?? humanizeIdentifier(code)
  if (!params) return template
  return template.replace(/\{([a-zA-Z0-9_]+)\}/g, (_, name: string) =>
    params[name] !== undefined ? String(params[name]) : `{${name}}`,
  )
}

export function useConsoleI18n() {
  const locale = computed(() => currentLocale.value)
  const timezone = computed(() => currentTimezone.value)

  function formatDateTime(input?: string | number | Date | null): string {
    if (!input) return '—'
    const date = input instanceof Date ? input : new Date(input)
    if (Number.isNaN(date.getTime())) return String(input)
    try {
      return new Intl.DateTimeFormat(currentLocale.value, {
        dateStyle: 'medium',
        timeStyle: 'short',
        timeZone: currentTimezone.value || 'UTC',
      }).format(date)
    } catch {
      return date.toISOString().replace('T', ' ').slice(0, 19)
    }
  }

  function formatBytes(bytes?: number | null): string {
    if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) return '—'
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
    let value = bytes
    let idx = 0
    while (value >= 1024 && idx < units.length - 1) {
      value /= 1024
      idx++
    }
    return `${idx === 0 ? Math.round(value) : value.toFixed(1)} ${units[idx]}`
  }

  return {
    locale,
    timezone,
    supportedLocales: CONSOLE_LOCALES,
    localeLabels: LOCALE_LABELS,
    t: translateKey,
    tError: translateErrorCode,
    humanize: humanizeIdentifier,
    formatDateTime,
    formatBytes,
  }
}
